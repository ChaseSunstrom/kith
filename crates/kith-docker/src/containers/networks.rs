//! Docker's networks as records over kith's one network (T-1269): `bridge` is the network every
//! container is on, and a network `docker network create` makes is a ConfigMap labelled with its
//! Docker name, kept for `ls`, `inspect` and `rm` only. A container joins none of them yet: its
//! NetworkMode other than the default is still answered 501.

use super::volumes::kith_name;
use super::*;

/// The label of a network's record, with its Docker name.
const NETWORK_LABEL: &str = "kith.dev/docker-network";
/// The one network every container is on.
const BRIDGE: &str = "bridge";

/// The network calls, or None when the call is not one of them.
pub(super) fn route(c: &Containers, method: &str, path: &str, body: &[u8]) -> Option<Out> {
    let parts: Vec<&str> = path.split('/').collect();
    match (method, parts.as_slice()) {
        ("GET", ["", "networks"]) => Some(c.network_list()),
        ("POST", ["", "networks", "create"]) => Some(c.network_create(body)),
        ("GET", ["", "networks", name]) => Some(c.network_inspect(name)),
        ("DELETE", ["", "networks", name]) => Some(c.network_remove(name)),
        _ => None,
    }
}

/// The network as `docker network inspect` shows it.
fn network_json(name: &str) -> Value {
    json!({
        "Name": name,
        "Id": sha256_hex(&[name.as_bytes()]),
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
        "Labels": {},
    })
}

/// A network's record, under the kith name of its Docker name.
fn record(name: &str) -> Value {
    let kith = kith_name(name);
    resource(
        "ConfigMap",
        &kith,
        json!({NETWORK_LABEL: name}),
        annotations(&[]),
        json!({}),
    )
}

/// The Docker name a record was made for, if it is one.
fn network_name_of(doc: &Value) -> Option<&str> {
    doc["metadata"]["labels"][NETWORK_LABEL].as_str()
}

impl Containers {
    /// The record of network `name`, or None.
    fn network_record(&self, name: &str) -> Result<Option<Value>, Reply> {
        let at = key("ConfigMap", &kith_name(name));
        Ok(self.get(&at)?.filter(|doc| network_name_of(doc) == Some(name)))
    }

    /// `GET /networks`: the bridge, then the records.
    fn network_list(&self) -> Out {
        let mut networks = vec![network_json(BRIDGE)];
        for doc in self.store.list("ConfigMap", NAMESPACE).map_err(store_failed)? {
            if let Some(name) = network_name_of(&doc) {
                networks.push(network_json(name));
            }
        }
        Ok(json_reply(200, Value::Array(networks).to_string()))
    }

    /// `GET /networks/{name}`.
    fn network_inspect(&self, name: &str) -> Out {
        if name == BRIDGE || self.network_record(name)?.is_some() {
            return Ok(json_reply(200, network_json(name).to_string()));
        }
        Err(message(404, format!("network {name} not found")))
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
        if name == BRIDGE {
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
        self.put(record(name)).map_err(|e| message(400, e))?;
        Ok(json_reply(
            201,
            json!({"Id": network_json(name)["Id"], "Warning": ""}).to_string(),
        ))
    }

    /// `DELETE /networks/{name}`: the bridge is kith's own; a record goes.
    fn network_remove(&self, name: &str) -> Out {
        let _held = self.lock()?;
        if name == BRIDGE {
            return Err(message(403, "bridge is a pre-defined network and cannot be removed"));
        }
        if self.network_record(name)?.is_none() {
            return Err(message(404, format!("network {name} not found")));
        }
        self.store
            .delete(&key("ConfigMap", &kith_name(name)))
            .map_err(store_failed)?;
        Ok(empty(204))
    }
}
