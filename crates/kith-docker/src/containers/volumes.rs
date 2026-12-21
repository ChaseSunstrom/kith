//! Docker's named volumes as kith Volumes (T-1269): a Volume in namespace `docker`, labelled
//! `kith.dev/docker` with the Docker name, on the node `kith docker serve --node` names (none when
//! it names none). A bind
//! `NAME:PATH` in a create is a volumeMount of that Volume; a host path or an anonymous volume is
//! refused. `rm` of a volume a container mounts answers 409.

use super::*;

/// The volume calls, or None when the call is not one of them.
pub(super) fn route(c: &Containers, method: &str, path: &str, body: &[u8]) -> Option<Out> {
    let parts: Vec<&str> = path.split('/').collect();
    match (method, parts.as_slice()) {
        ("GET", ["", "volumes"]) => Some(c.volume_list()),
        ("POST", ["", "volumes", "create"]) => Some(c.volume_create(body)),
        ("GET", ["", "volumes", name]) => Some(c.volume_inspect(name)),
        ("DELETE", ["", "volumes", name]) => Some(c.volume_remove(name)),
        _ => None,
    }
}

/// The kith name of a Docker volume name: kith names have no `_`, so each `_` is `--`. The label
/// keeps the Docker name, and a clash with another volume's kith name is a 409.
pub(super) fn kith_name(docker: &str) -> String {
    docker.replace('_', "--")
}

/// The Docker volume document a kith Volume answers as.
fn volume_json(docker: &str, kith: &str) -> Value {
    json!({
        "Name": docker,
        "Driver": "local",
        "Mountpoint": format!("/var/lib/kith/docker/{kith}"),
        "Labels": {LABEL: docker},
        "Scope": "local",
        "CreatedAt": ZERO_TIME,
        "Options": {},
    })
}

/// The Volume's Docker name, if it is one `docker volume` made (labelled with its name).
fn docker_name_of(doc: &Value) -> Option<&str> {
    doc["metadata"]["labels"][LABEL].as_str()
}

impl Containers {
    /// The Volume at `docker`'s kith name, when it is kith's and labelled with that Docker name.
    fn volume_at(&self, docker: &str) -> Result<Option<Value>, Reply> {
        let at = key("Volume", &kith_name(docker));
        Ok(self.get(&at)?.filter(|doc| docker_name_of(doc) == Some(docker)))
    }

    /// The Volume a new one of `docker` would take, refused (409) when another name has it.
    fn volume_free(&self, docker: &str) -> Result<(), Reply> {
        match self.get(&key("Volume", &kith_name(docker)))? {
            Some(doc) if docker_name_of(&doc) != Some(docker) => Err(message(
                409,
                format!("volume name {docker} clashes with another volume's kith name"),
            )),
            _ => Ok(()),
        }
    }

    /// Make the Volume `docker` names, unless it is there; the node is the one `serve` was given.
    /// Returns the kith key when it made one (so a failed create can take it back).
    pub(super) fn volume_ensure(&self, docker: &str) -> Result<Option<String>, Reply> {
        if self.volume_at(docker)?.is_some() {
            return Ok(None);
        }
        self.volume_free(docker)?;
        let kith = kith_name(docker);
        check_name("volume", docker, &kith)?;
        // A kith Volume lives on one node: the one `kith docker serve --node` named.
        let Some(node) = self.store.node().filter(|node| !node.is_empty()) else {
            return Err(message(
                400,
                "kith: a volume lives on one node: start kith docker serve with --node NAME",
            ));
        };
        let spec = json!({"path": format!("/var/lib/kith/docker/{kith}"), "node": node});
        let doc = resource("Volume", &kith, json!({LABEL: docker}), annotations(&[]), spec);
        self.put(doc).map_err(|e| message(400, e))?;
        Ok(Some(key("Volume", &kith)))
    }

    /// The volumeMounts of a create's `Binds`: `NAME:PATH[:ro|rw]`. Each named volume that is not
    /// there yet is made (its key goes in `made`, so a failed create takes it back).
    pub(super) fn bind_mounts(&self, binds: &Value, made: &mut Vec<String>) -> Result<Vec<Value>, Reply> {
        let mut mounts = Vec::new();
        for bind in string_list(binds, "Binds")? {
            let parts: Vec<&str> = bind.split(':').collect();
            let (source, path, mode) = match parts.as_slice() {
                [source, path] => (*source, *path, "rw"),
                [source, path, mode] => (*source, *path, *mode),
                _ => {
                    return Err(message(
                        400,
                        format!("kith: bind {bind} is refused: an anonymous volume is not kept; name it, NAME:PATH"),
                    ));
                }
            };
            if source.is_empty() || source.contains('/') || source.starts_with('.') || source.starts_with('~') {
                return Err(message(
                    400,
                    format!(
                        "kith: bind {bind} is refused: a host path changes what the container sees of the node; name a volume, NAME:PATH"
                    ),
                ));
            }
            if !path.starts_with('/') {
                return Err(message(
                    400,
                    format!("kith: bind {bind}: the container path must be absolute"),
                ));
            }
            let read_only = match mode {
                "ro" => true,
                "rw" => false,
                _ => return Err(message(400, format!("kith: bind mode {mode} is not ro or rw"))),
            };
            if let Some(at) = self.volume_ensure(source)? {
                made.push(at);
            }
            let mut mount = json!({"volume": kith_name(source), "path": path});
            if read_only {
                mount["readOnly"] = json!(true);
            }
            mounts.push(mount);
        }
        Ok(mounts)
    }

    /// `GET /volumes/json`: the volumes `docker volume` made.
    fn volume_list(&self) -> Out {
        let mut volumes = Vec::new();
        for doc in self.store.list("Volume", NAMESPACE).map_err(store_failed)? {
            if let Some(name) = docker_name_of(&doc) {
                volumes.push(volume_json(name, name_of(&doc)));
            }
        }
        Ok(json_reply(
            200,
            json!({"Volumes": volumes, "Warnings": null}).to_string(),
        ))
    }

    /// `POST /volumes/create`: the Volume named in the body, or a generated name.
    fn volume_create(&self, body: &[u8]) -> Out {
        let config: Value = if body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(body).map_err(|e| message(400, format!("kith: the body is not JSON: {e}")))?
        };
        // (A driver or its options would say where the data lives: kith keeps it in a Volume of its own.)
        match config["Driver"].as_str() {
            None | Some("") | Some("local") => {}
            Some(driver) => {
                return Err(message(
                    400,
                    format!("kith: volume driver {driver} is refused: kith keeps volumes itself"),
                ));
            }
        }
        if config["DriverOpts"].as_object().is_some_and(|opts| !opts.is_empty()) {
            return Err(message(
                400,
                "kith: volume DriverOpts are refused: a kith Volume is a directory on its node",
            ));
        }
        let docker = match config["Name"].as_str().filter(|n| !n.is_empty()) {
            Some(name) => name.to_string(),
            None => generated_name(),
        };
        let _held = self.lock()?;
        let made = self.volume_ensure(&docker)?;
        if made.is_none() && self.volume_at(&docker)?.is_none() {
            return Err(message(500, "kith: the volume was not made"));
        }
        Ok(json_reply(201, volume_json(&docker, &kith_name(&docker)).to_string()))
    }

    /// `GET /volumes/{name}`.
    fn volume_inspect(&self, docker: &str) -> Out {
        match self.volume_at(docker)? {
            Some(_) => Ok(json_reply(200, volume_json(docker, &kith_name(docker)).to_string())),
            None => Err(message(404, format!("get {docker}: no such volume"))),
        }
    }

    /// `DELETE /volumes/{name}`: 409 while a container mounts it; its data stays on the node
    /// otherwise, as kith keeps a Volume until it is deleted.
    fn volume_remove(&self, docker: &str) -> Out {
        let _held = self.lock()?;
        let Some(_) = self.volume_at(docker)? else {
            return Err(message(404, format!("get {docker}: no such volume")));
        };
        let kith = kith_name(docker);
        for kind in ["Workload", "Job", "CronJob"] {
            for doc in self.store.list(kind, NAMESPACE).map_err(store_failed)? {
                if mounts(&doc["spec"], &kith) {
                    return Err(message(
                        409,
                        format!("remove {docker}: volume is in use by container {}", name_of(&doc)),
                    ));
                }
            }
        }
        self.store.delete(&key("Volume", &kith)).map_err(store_failed)?;
        Ok(empty(204))
    }
}

/// Whether any `volumeMounts` under `spec` names `volume`: containers, init containers and a
/// CronJob's Job template alike.
fn mounts(spec: &Value, volume: &str) -> bool {
    match spec {
        Value::Object(fields) => fields.iter().any(|(name, value)| {
            (name == "volumeMounts"
                && value
                    .as_array()
                    .is_some_and(|all| all.iter().any(|m| m["volume"].as_str() == Some(volume))))
                || mounts(value, volume)
        }),
        Value::Array(items) => items.iter().any(|item| mounts(item, volume)),
        _ => false,
    }
}
