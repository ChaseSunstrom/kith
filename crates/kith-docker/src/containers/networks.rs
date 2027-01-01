//! Named networks group containers for discovery on kith's shared network.
//! ConfigMaps hold network labels. Each container owns its endpoints, so a
//! kind conversion preserves aliases and a removal cannot leave stale members.

use super::volumes::kith_name;
use super::*;

/// The label of a network's record, with its Docker name.
const NETWORK_LABEL: &str = "kith.dev/docker-network";
/// The one network every container is on.
const BRIDGE: &str = "bridge";

/// The network calls, or None when the call is not one of them.
pub(super) fn route(c: &Containers, method: &str, path: &str, query: &str, body: &[u8]) -> Option<Out> {
    let parts: Vec<&str> = path.split('/').collect();
    match (method, parts.as_slice()) {
        ("GET", ["", "networks"]) => Some(c.network_list(query)),
        ("POST", ["", "networks", "create"]) => Some(c.network_create(body)),
        ("GET", ["", "networks", name]) => Some(c.network_inspect(name)),
        ("POST", ["", "networks", name, "connect"]) => Some(c.change_network(name, body, true)),
        ("POST", ["", "networks", name, "disconnect"]) => Some(c.change_network(name, body, false)),
        ("DELETE", ["", "networks", name]) => Some(c.network_remove(name)),
        _ => None,
    }
}

/// The network as `docker network inspect` shows it.
fn network_json(name: &str, labels: &Value) -> Value {
    json!({
        "Name": name,
        "Id": id(name),
        "Created": ZERO_TIME,
        "Scope": "local",
        "Driver": "bridge",
        "EnableIPv6": false,
        "IPAM": {"Driver": "default", "Options": null, "Config": []},
        "Internal": false,
        "Attachable": false,
        "Ingress": false,
        "ConfigFrom": {"Network": ""},
        "ConfigOnly": false,
        "Containers": {},
        "Options": {},
        "Labels": labels,
    })
}

/// A network's record, under the kith name of its Docker name.
fn record(name: &str, config: &Value) -> Value {
    let kith = kith_name(name);
    resource(
        "ConfigMap",
        &kith,
        labels_of(config, NETWORK_LABEL, name),
        annotations(&[]),
        json!({}),
    )
}

/// The Docker name a record was made for, if it is one.
fn network_name_of(doc: &Value) -> Option<&str> {
    doc["metadata"]["labels"][NETWORK_LABEL].as_str()
}

const ENDPOINTS: &str = "kith.dev/docker-networks";
const MODE: &str = "kith.dev/docker-network-mode";

fn id(name: &str) -> String {
    sha256_hex(&[name.as_bytes()])
}

fn endpoints(doc: &Value) -> Map<String, Value> {
    let raw = annotation(doc, ENDPOINTS);
    if raw.is_empty() {
        return Map::new();
    }
    serde_json::from_str(raw).unwrap_or_default()
}

pub(super) fn settings(doc: &Value) -> Value {
    let mut all = endpoints(doc);
    for (name, aliases) in &mut all {
        *aliases = json!({"NetworkID":id(name), "Aliases":aliases});
    }
    Value::Object(all)
}

pub(super) fn mode(doc: &Value) -> &str {
    match annotation(doc, MODE) {
        "" => "default",
        name => name,
    }
}

fn aliases(name: &str, config: &Value) -> Result<Value, Reply> {
    if !config.is_null() && !config.is_object() {
        return Err(message(400, "kith: expected a network endpoint object"));
    }
    let network = &config["NetworkID"];
    if !network.is_null() && network != "" && network != &id(name) {
        return Err(message(400, "kith: NetworkID does not match the requested network"));
    }
    for (field, value) in config.as_object().into_iter().flatten() {
        if !matches!(field.as_str(), "Aliases" | "NetworkID") && set(value) {
            return Err(message(
                501,
                format!("kith: unsupported network endpoint field {field}"),
            ));
        }
    }
    let aliases = string_list(&config["Aliases"], "network aliases")?;
    if aliases.iter().any(|s| {
        s.len() > 253
            || s.split('.').any(|part| {
                part.is_empty()
                    || part.len() > 63
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
    }) {
        return Err(message(400, "kith: invalid DNS alias"));
    }
    Ok(json!(aliases))
}

impl Containers {
    /// A Docker network name or the full ID returned by network create.
    fn network_record(&self, name: &str) -> Result<Value, Reply> {
        let found = if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.store
                .list("ConfigMap", NAMESPACE)
                .map_err(store_failed)?
                .into_iter()
                .find(|doc| network_name_of(doc).is_some_and(|n| id(n) == name))
        } else {
            check_name("network", name, &kith_name(name))?;
            self.get(&key("ConfigMap", &kith_name(name)))?
                .filter(|doc| network_name_of(doc) == Some(name))
        };
        found.ok_or_else(|| message(404, format!("network {name} not found")))
    }

    /// Validate the entire request under the mutation lock, before any writes.
    pub(super) fn join_networks(&self, config: &Value, own: &mut Vec<(&'static str, String)>) -> Result<bool, Reply> {
        let requested = &config["NetworkingConfig"]["EndpointsConfig"];
        if !requested.is_null() && !requested.is_object() {
            return Err(message(400, "kith: expected a map of network endpoints"));
        }
        let mut all = Map::new();
        for (name, options) in requested.as_object().into_iter().flatten() {
            // Docker sends an empty default endpoint even without --network.
            if matches!(name.as_str(), "default" | BRIDGE) {
                if set(&aliases(name, options)?) {
                    return Err(message(400, "kith: network aliases need a named network"));
                }
                continue;
            }
            let record = self.network_record(name)?;
            let canonical = network_name_of(&record).unwrap();
            if all.insert(canonical.to_owned(), aliases(canonical, options)?).is_some() {
                return Err(message(400, "kith: duplicate network endpoint"));
            }
        }
        let mode = &config["HostConfig"]["NetworkMode"];
        let primary = match mode.as_str() {
            None if !mode.is_null() => return Err(message(400, "kith: NetworkMode must be a string")),
            None | Some("" | "default" | BRIDGE) => all.keys().next().cloned(),
            Some("none") => return Err(message(501, "kith: disabling networking is unsupported")),
            Some(name) if all.contains_key(name) => Some(name.to_owned()),
            Some(name) => {
                let doc = self.network_record(name)?;
                let canonical = network_name_of(&doc).unwrap();
                all.entry(canonical).or_insert(json!([]));
                Some(canonical.to_owned())
            }
        };
        if let Some(primary) = primary {
            own.push((MODE, primary));
            own.push((ENDPOINTS, Value::Object(all).to_string()));
            return Ok(true);
        }
        Ok(false)
    }

    fn change_network(&self, name: &str, body: &[u8], connect: bool) -> Out {
        let request: Value = serde_json::from_slice(body).map_err(|e| message(400, e.to_string()))?;
        let container = request["Container"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| message(400, "kith: missing Container"))?;
        let _held = self.lock()?;
        let network = self.network_record(name)?;
        let name = network_name_of(&network).unwrap();
        let mut doc = self.find(container)?;
        let mut all = endpoints(&doc);
        if connect {
            if doc["spec"]["template"]["pod"] != true {
                if state(&doc).running {
                    return Err(message(
                        409,
                        "kith: stop the container before switching it to pod networking",
                    ));
                }
                doc["spec"]["template"]["pod"] = json!(true);
            }
            if all
                .insert(name.to_owned(), aliases(name, &request["EndpointConfig"])?)
                .is_some()
            {
                return Err(message(409, format!("container is already on {name}")));
            }
        } else if all.remove(name).is_none() {
            return Err(message(404, format!("container is not on {name}")));
        }
        if !all.contains_key(mode(&doc)) {
            set_annotation(&mut doc, MODE, all.keys().next().map_or("default", String::as_str));
        }
        set_annotation(&mut doc, ENDPOINTS, &Value::Object(all).to_string());
        self.put(doc).map_err(store_failed)?;
        Ok(empty(200))
    }

    /// `GET /networks`: the bridge, then the records.
    fn network_list(&self, query: &str) -> Out {
        let filter = ListFilter::parse(query)?;
        let mut networks = Vec::new();
        if filter.matches(BRIDGE, &Value::Null) {
            networks.push(network_json(BRIDGE, &json!({})));
        }
        for doc in self.store.list("ConfigMap", NAMESPACE).map_err(store_failed)? {
            if let Some(name) = network_name_of(&doc)
                && filter.matches(name, &doc["metadata"]["labels"])
            {
                networks.push(network_json(name, &doc["metadata"]["labels"]));
            }
        }
        Ok(json_reply(200, Value::Array(networks).to_string()))
    }

    /// `GET /networks/{name}`.
    fn network_inspect(&self, name: &str) -> Out {
        if name == BRIDGE {
            return Ok(json_reply(200, network_json(name, &json!({})).to_string()));
        }
        let record = self.network_record(name)?;
        let name = network_name_of(&record).unwrap();
        let mut result = network_json(name, &record["metadata"]["labels"]);
        for doc in self.records()? {
            if endpoints(&doc).contains_key(name) {
                let container = name_of(&doc);
                result["Containers"][container_id(NAMESPACE, container)] = json!({"Name":container});
            }
        }
        Ok(json_reply(200, result.to_string()))
    }

    /// `POST /networks/create`: a record, unless the name is taken or the driver is not the bridge.
    fn network_create(&self, body: &[u8]) -> Out {
        let config: Value = serde_json::from_slice(body)
            .map_err(|e| message(400, format!("kith: the create body is not JSON: {e}")))?;
        let name = config["Name"].as_str().unwrap_or("");
        check_name("network", name, &kith_name(name))?;
        match config["Driver"].as_str() {
            None | Some("") | Some(BRIDGE) => {}
            Some(driver) => {
                return Err(message(
                    501,
                    format!("kith: network driver {driver} is not supported yet: the bridge is"),
                ));
            }
        }
        // (kith has one network: a network that says it isolates would say what kith does not do.)
        if config["Internal"].as_bool() == Some(true) {
            return Err(message(
                400,
                "kith: an internal network is refused: kith's one network isolates nothing",
            ));
        }
        let _held = self.lock()?;
        if matches!(name, BRIDGE | "none" | "host" | "default") {
            return Err(message(409, format!("network with name {name} already exists")));
        }
        // Any doc at the key is taken, not only a record: a foreign ConfigMap is never overwritten.
        if let Some(doc) = self.get(&key("ConfigMap", &kith_name(name)))? {
            return Err(message(
                409,
                match network_name_of(&doc) {
                    Some(held) if held != name => format!(
                        "kith: network {name} is kept as {}, which network {held} holds already",
                        kith_name(name)
                    ),
                    _ => format!("network with name {name} already exists"),
                },
            ));
        }
        self.put(record(name, &config)).map_err(|e| message(400, e))?;
        Ok(json_reply(201, json!({"Id": id(name), "Warning": ""}).to_string()))
    }

    /// `DELETE /networks/{name}`: the bridge is kith's own; a record goes.
    fn network_remove(&self, name: &str) -> Out {
        let _held = self.lock()?;
        if name == BRIDGE {
            return Err(message(403, "bridge is a pre-defined network and cannot be removed"));
        }
        let doc = self.network_record(name)?;
        let name = network_name_of(&doc).unwrap();
        if self.records()?.iter().any(|doc| endpoints(doc).contains_key(name)) {
            return Err(message(409, format!("network {name} is still in use")));
        }
        self.store
            .delete(&key("ConfigMap", &kith_name(name)))
            .map_err(store_failed)?;
        Ok(empty(204))
    }
}
