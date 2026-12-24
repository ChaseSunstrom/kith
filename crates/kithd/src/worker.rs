//! What a worker (`spec.trust: worker`) may write to the store.
//!
//! A node sends its writes to the node that leads (`/v1/raft/write`), which gives them to
//! Raft as they come. From a worker each one is held to the list here first, against the
//! store of the control node that was asked: what a node says about itself, and nothing
//! of anyone else's (docs/adr-workers.md, "Writes"). A control node's own writes (no caller
//! named) are held to the list in `own_writes.rs` instead, which reuses these checks for
//! the kinds a control node holds and refuses the rest.

use kith_api::Resource;
use kith_api::store::Store;
use kith_store::Command;
use serde_json::{Map, Value};
use std::net::Ipv6Addr;

/// The annotation a control node puts on a Blob a worker made: the worker's name.
pub const MADE_ON: &str = "kith.dev/made-on";
use crate::blobs::{BACKUP, IMAGE, MADE_BY};
const DISCOVERED: &str = "kith.dev/discovered";

// (What a report may say of a unit: `hostUsers` is whether a container keeps the node's users, which
// the node says of its own unit; `gen` is which generation of a replica it is, the second where a
// rolling update started it beside the old; `pull` is how far the pull of its image is, said while it
// goes on; `restarted` is when a `kubectl delete` restarted the replica, in seconds. A stored unit's
// `node` is not in it.)
pub(crate) const UNIT: [&str; 13] = [
    "pull",
    "gen",
    "name",
    "replica",
    "state",
    "ready",
    "restarts",
    "revision",
    "exitCode",
    "message",
    "address",
    "hostUsers",
    "restarted",
];

/// The kinds the write handlers of a worker take (`patch`, `status`, `report`, `apply` and `delete`
/// below): the ones `own_writes::CLASSES` marks as a control node's own (a test holds the two equal).
#[cfg(test)]
pub(crate) const WRITES: &[&str] = &[
    "Node",
    "Workload",
    "NodeWorkload",
    "Job",
    "Volume",
    "Blob",
    "Backup",
    "Image",
    "Seat",
    "Device",
    "NodeKey",
];

/// Who sent the write, as the node that checks it knows them.
pub struct Worker<'a> {
    /// The name in its certificate.
    pub name: &'a str,
    /// The mesh's prefix, where there is one: a unit's address has to be in the worker's part.
    pub prefix: Option<Ipv6Addr>,
    /// Does this node have a blob's file of that name? (Bytes a Blob may not be made for.)
    pub held: &'a dyn Fn(&str) -> bool,
}

type Fields = Map<String, Value>;

fn refused(what: impl std::fmt::Display, why: impl std::fmt::Display) -> String {
    format!("{what}: {why}: a worker writes only what it says of itself")
}

/// The status fields a worker may write on an Image or a Backup of its own Volume: every field
/// the loops that write them send is one of these, or `oversize` on a Backup (joined by a test).
pub(crate) const IMAGE_BACKUP_FIELDS: &[&str] = &[
    "digest", "size", "blobs", "of", "backups", "message", "tried", "failures",
];

/// Are all of `fields`' names among `allowed`?
fn only(key: &str, fields: &Fields, allowed: &[&str]) -> Result<(), String> {
    match fields.keys().find(|field| !allowed.contains(&field.as_str())) {
        Some(field) => Err(refused(key, format!("the field `{field}` is not a worker's to write"))),
        None => Ok(()),
    }
}

fn namespace(resource: &Resource) -> &str {
    resource.metadata.namespace.as_deref().unwrap_or("default")
}

/// Is the Volume `volume` of `namespace` on the node `node`, as the store has it?
fn has_volume(store: &Store, namespace: &str, volume: &str, node: &str) -> bool {
    crate::volumes::dir(store, namespace, volume).is_some_and(|dir| dir.node == node)
}

/// The copies `resource` raises the Blob `held` of its key to: where it changes nothing but a
/// higher `copies` (an absent count is the default, as a Blob's is), and `None` where it does not.
fn raised_copies(held: &Resource, resource: &Resource) -> Option<u64> {
    let asked = resource.spec["copies"].as_u64()?;
    let holds = held.spec["copies"].as_u64().unwrap_or(crate::blobs::COPIES as u64);
    let rest = |spec: &Value| {
        let mut spec = spec.clone();
        spec.as_object_mut()?.remove("copies");
        Some(spec)
    };
    let same = rest(&resource.spec)? == rest(&held.spec)?
        && resource.metadata.labels == held.metadata.labels
        && resource.metadata.annotations == held.metadata.annotations;
    (asked > holds && same).then_some(asked)
}

/// Does an Image or a Backup of `namespace` on `node` ask for at least `copies` of its Blobs?
/// Either kind may ask for any Blob of its Volume (the same bytes are one Blob for both). An
/// absent count is the default.
fn asks_for(store: &Store, namespace: &str, node: &str, copies: u64) -> bool {
    store.list(Some("Image")).chain(store.list(Some("Backup"))).any(|of| {
        self::namespace(of) == namespace
            && of_its_volume(store, of, node)
            && of.spec["copies"].as_u64().unwrap_or(crate::blobs::COPIES as u64) >= copies
    })
}

/// Does an Image or a Backup of a Volume on `node` in `namespace` list the Blob `name` in its status?
fn lists(store: &Store, namespace: &str, node: &str, name: &str) -> bool {
    store.list(Some("Image")).chain(store.list(Some("Backup"))).any(|of| {
        let named = of.status.as_ref().is_some_and(|status| {
            status["blobs"]
                .as_object()
                .is_some_and(|blobs| blobs.values().any(|blob| blob == name))
                || status["backups"]
                    .as_array()
                    .is_some_and(|backups| backups.iter().any(|backup| backup["blob"] == name))
        });
        self::namespace(of) == namespace && of_its_volume(store, of, node) && named
    })
}

/// Why `node` may not raise the Blob `held` to `copies` (`None`: it may). Only a Blob with its
/// maker's mark is raised; the node that made it, or an Image or Backup of its Volume on this node
/// that lists it, may raise it; and an Image or Backup of its Volume on this node must ask for
/// that many copies.
pub(crate) fn raise_refused(store: &Store, node: &str, held: &Resource, copies: u64) -> Option<String> {
    let made_by_a_maker = held
        .metadata
        .annotations
        .get(MADE_BY)
        .is_some_and(|by| by == BACKUP || by == crate::blobs::IMAGE);
    if !made_by_a_maker {
        return Some("it was not made by an Image or a Backup, so its copies stay as they are".into());
    }
    let (namespace, name) = (self::namespace(held), held.metadata.name.as_str());
    let made_here = held.metadata.annotations.get(MADE_ON).is_some_and(|on| on == node);
    if !made_here && !lists(store, namespace, node, name) {
        return Some(
            "only the node that made it, or an Image or Backup of its Volume here that lists it, may raise it".into(),
        );
    }
    if !asks_for(store, namespace, node, copies) {
        return Some(format!(
            "no Image or Backup of its Volume on this node asks for {copies} copies of it"
        ));
    }
    None
}

/// Is `resource` an Image or a Backup of a Volume that is on `node`?
pub(crate) fn of_its_volume(store: &Store, resource: &Resource, node: &str) -> bool {
    let volume = resource.spec["volume"].as_str();
    volume.is_some_and(|volume| has_volume(store, namespace(resource), volume, node))
}

/// May `node` name the blob `blob` of `namespace` in a status that named `before`? One it
/// made, or one that status named already.
fn its_blob(store: &Store, namespace: &str, blob: &str, node: &str, before: &[&str]) -> bool {
    let made = store.get(&format!("Blob/{namespace}/{blob}"));
    before.contains(&blob)
        || made.is_some_and(|made| made.metadata.annotations.get(MADE_ON).is_some_and(|on| on == node))
}

/// Is a replica (or a copy, or the run) of the template `template` placed on `node`?
pub(crate) fn on(template: &Resource, node: &str) -> bool {
    let placed = template.status.as_ref().and_then(|status| status["nodes"].as_object());
    placed.is_some_and(|placed| placed.values().any(|on| on == node))
}

/// Does the reference `image` of a template name the cluster's Image `wanted` (`NAMESPACE/NAME`)
/// at a node's own registry (`localhost:PORT/NAMESPACE/NAME`, a tag or a digest after it)?
fn names_image(image: &str, wanted: &str) -> bool {
    let Some((registry, rest)) = image.split_once('/') else {
        return false;
    };
    let local = ["localhost:", "127.0.0.1:"]
        .iter()
        .any(|host| registry.starts_with(host));
    let repository = rest.split('@').next().unwrap_or_default();
    // (A tag is after the last `/`: a `:` before it would be a port, and there is none here.)
    let repository = match repository.rsplit_once(':') {
        Some((repository, tag)) if !tag.contains('/') => repository,
        _ => repository,
    };
    local && repository == wanted
}

/// Does a template of the Image's namespace that is placed on `node` run the Image `image`?
fn runs(store: &Store, image: &Resource, node: &str) -> bool {
    let wanted = format!("{}/{}", namespace(image), image.metadata.name);
    let kinds = ["Workload", "NodeWorkload", "Job"];
    let mut templates = kinds.iter().flat_map(|kind| store.list(Some(kind)));
    templates.any(|template| {
        let units = |list: &str| template.spec["template"][list].as_array().cloned().unwrap_or_default();
        let mut units = units("containers").into_iter().chain(units("initContainers"));
        namespace(template) == namespace(image)
            && on(template, node)
            && units.any(|unit| unit["image"].as_str().is_some_and(|image| names_image(image, &wanted)))
    })
}

/// May the worker `node` be sent the bytes of the blob `name`? Where the status of an Image
/// or a Backup names it, and that one's Volume is on the worker or it is an Image that a
/// template placed on the worker runs. Not every blob of a namespace the worker has something
/// in: one small unit on a worker would then be the backups of every Volume beside it.
pub fn may_fetch(store: &Store, node: &str, name: &str) -> bool {
    let mut of = store.list(Some("Image")).chain(store.list(Some("Backup")));
    of.any(|of| {
        named(of.status.as_ref()).contains(&name)
            && (of_its_volume(store, of, node) || (of.kind == "Image" && runs(store, of, node)))
    })
}

/// The blobs an Image's or a Backup's status names.
fn named(status: Option<&Value>) -> Vec<&str> {
    let Some(status) = status else { return Vec::new() };
    let image = status["blobs"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, blob)| blob.as_str());
    let backups = status["backups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|backup| backup["blob"].as_str());
    image.chain(backups).collect()
}

/// A node's own `alone` status: null, or the unix seconds it ran alone (`since`, `until`) and the
/// risks it says, and nothing else.
fn alone_shape(key: &str, alone: &Value) -> Result<(), String> {
    let well = match alone {
        Value::Null => true,
        Value::Object(fields) => {
            fields.len() <= 3
                && fields.iter().all(|(name, value)| match (name.as_str(), value) {
                    ("since" | "until", Value::Number(n)) => n.is_u64(),
                    ("risks", Value::String(risks)) => risks.len() <= 1024 && !risks.chars().any(char::is_control),
                    _ => false,
                })
        }
        _ => false,
    };
    if well {
        Ok(())
    } else {
        Err(refused(
            key,
            "`alone` is null or the times a node ran alone (since, until) and its risks",
        ))
    }
}

/// The two advisory reports sent alongside serves and policy. Each may
/// be null before the first check, or on a node that does not run it.
fn report_text(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| s.len() <= 4096 && !s.chars().any(char::is_control))
}

fn clock_shape(clock: &Value) -> bool {
    let Some(fields) = clock.as_object() else {
        return clock.is_null();
    };
    if !clock["checked"].is_i64() {
        return false;
    }
    if fields.len() == 2 {
        return report_text(&clock["error"]);
    }
    report_text(&clock["server"])
        && clock["offsetMs"].is_i64()
        && clock["delayMs"].is_i64()
        && clock["stepped"].is_boolean()
        && fields.iter().all(|(name, value)| match name.as_str() {
            "error" | "rtcError" => report_text(value),
            "server" | "offsetMs" | "delayMs" | "stepped" | "checked" => true,
            _ => false,
        })
}

fn modules_shape(modules: &Value) -> bool {
    let Some(fields) = modules.as_object() else {
        return modules.is_null();
    };
    match fields.len() {
        1 => report_text(&modules["error"]),
        2 | 3 => {
            report_text(&modules["image"])
                && modules["loaded"].is_u64()
                && (fields.len() == 2 || report_text(&modules["note"]))
        }
        _ => false,
    }
}

/// What a node says it serves (`status.serves`): null, or `dns` a port and `ingress` true (with `waiting`,
/// why it has not got its ports yet), and nothing else.
fn serving_shape(key: &str, serves: &Value) -> Result<(), String> {
    let fields = match serves {
        Value::Null => return Ok(()),
        Value::Object(fields) => fields,
        _ => return Err(refused(key, "`serves` is null or an object of dns and ingress")),
    };
    let known = |key: &str| matches!(key, "dns" | "ingress" | "waiting");
    if let Some(other) = fields.keys().find(|key| !known(key)) {
        return Err(refused(key, format!("serves has no {other}")));
    }
    let port = fields
        .get("dns")
        .map(|dns| dns.as_u64().filter(|port| (1..=65535).contains(port)));
    if port == Some(None) {
        return Err(refused(key, "`dns` is a port from 1 to 65535"));
    }
    if fields
        .get("ingress")
        .is_some_and(|ingress| *ingress != Value::Bool(true))
    {
        return Err(refused(key, "`ingress` is true or not said"));
    }
    if let Some(why) = fields.get("waiting")
        && !(fields.contains_key("ingress") && report_text(why))
    {
        return Err(refused(key, "`waiting` is text: why the ingress has not got its ports"));
    }
    Ok(())
}

/// Refused where the mesh key `fields` say is another node's: two nodes that say one key are both
/// left out of the mesh, so saying another's cuts it off. The key a node is to take next
/// (`next`, T-1017) is the same: it may be neither another node's key nor its next one. (A Node's
/// own patch, by a worker or a control node alike: `own_writes` calls it too.)
pub(crate) fn mesh_key_elsewhere(store: &Store, node: &str, key: &str, fields: &Fields) -> Result<(), String> {
    // (Keys, not their texts: what reads a key reads only the one text of it, `key_of`.)
    let text = |field: &str| fields.get("mesh").and_then(|mesh| mesh[field].as_str());
    for field in ["key", "next"] {
        if text(field).is_some_and(|said| crate::mesh::key_of(said).is_none()) {
            return Err(refused(key, format!("mesh.{field} is a key: 64 lower-case hex digits")));
        }
    }
    // (And what it says of a rotation is small: the name asked, and the new keys it holds.)
    let mesh = fields.get("mesh");
    for field in ["rotated", "failed"] {
        let value = mesh.map(|mesh| &mesh[field]).filter(|value| !value.is_null());
        if value.is_some_and(|value| !value.as_str().is_some_and(crate::mesh::rotate_name)) {
            return Err(refused(key, format!("mesh.{field} is a short name")));
        }
    }
    let takes = mesh.map(|mesh| &mesh["takes"]).filter(|takes| !takes.is_null());
    let keys = |takes: &Value| {
        let list = takes.as_array()?;
        (list.len() <= 64
            && list
                .iter()
                .all(|key| key.as_str().is_some_and(|k| crate::mesh::key_of(k).is_some())))
        .then_some(())
    };
    if takes.is_some_and(|takes| keys(takes).is_none()) {
        return Err(refused(key, "mesh.takes is up to 64 keys"));
    }
    let said = |field: &str| text(field).and_then(crate::mesh::key_of);
    let has = |other: &Resource, field: &str| {
        other
            .status
            .as_ref()
            .and_then(|status| crate::mesh::key_of(status["mesh"][field].as_str()?))
    };
    for other in store.list(Some("Node")).filter(|other| other.metadata.name != node) {
        // (The same field is another's, and so is the other's current key for a next.)
        let same = |mine: &str, theirs: &str| said(mine).is_some() && has(other, theirs) == said(mine);
        if same("key", "key") || same("next", "next") || same("next", "key") || same("key", "next") {
            return Err(refused(key, format!("the mesh key is node {}'s", other.metadata.name)));
        }
    }
    Ok(())
}

/// What a node says of its people's device (`status.people`): null, or the device's public key
/// (32 bytes, base64), its port and its endpoint (a string or null), and nothing else.
fn people_shape(key: &str, people: &Value) -> Result<(), String> {
    use base64::Engine as _;
    let fields = match people {
        Value::Null => return Ok(()),
        Value::Object(fields) => fields,
        _ => {
            return Err(refused(
                key,
                "`people` is null or the people's device: publicKey, port, endpoint",
            ));
        }
    };
    if let Some(other) = fields
        .keys()
        .find(|key| !matches!(key.as_str(), "publicKey" | "port" | "endpoint"))
    {
        return Err(refused(key, format!("people has no {other}")));
    }
    let public = fields.get("publicKey").and_then(Value::as_str);
    let public = public.and_then(|public| base64::engine::general_purpose::STANDARD.decode(public).ok());
    if public.is_none_or(|public| public.len() != 32) {
        return Err(refused(key, "`publicKey` is a 32-byte key in base64"));
    }
    if !fields
        .get("port")
        .and_then(Value::as_u64)
        .is_some_and(|port| (1..=65535).contains(&port))
    {
        return Err(refused(key, "`port` is a port from 1 to 65535"));
    }
    if !fields
        .get("endpoint")
        .is_some_and(|endpoint| endpoint.is_null() || endpoint.is_string())
    {
        return Err(refused(key, "`endpoint` is a string or null"));
    }
    Ok(())
}

/// What a node says of what its levels could not give (`status.peopleNotes`): null, or a few short
/// lines of text.
fn notes_shape(key: &str, notes: &Value) -> Result<(), String> {
    let few = match notes {
        Value::Null => true,
        Value::Array(lines) => {
            lines.len() <= 16
                && lines
                    .iter()
                    .all(|line| line.as_str().is_some_and(|line| line.chars().count() <= 200))
        }
        _ => false,
    };
    if few {
        Ok(())
    } else {
        Err(refused(key, "`peopleNotes` is null or up to 16 lines of text"))
    }
}

pub(crate) fn patch(store: &Store, who: &Worker, key: &str, fields: &Fields) -> Result<(), String> {
    let node = who.name;
    let Some(live) = store.get(key) else {
        // (A key that is gone is skipped by the store: nothing to refuse.)
        return Ok(());
    };
    match live.kind.as_str() {
        "Node" if live.metadata.name == node => {
            let allowed = [
                "os",
                "mesh",
                "serves",
                "clock",
                "modules",
                "policy",
                "thumbprint",
                "people",
                "peopleNotes",
                "alone",
                "shares",
                "encrypted",
                "seen",
                "wake",
                "vms",
            ];
            // (`vms` came with format 11: a build from before refuses it at apply.)
            let told = crate::own_writes::decided_at(store, kith_store::FIELDS);
            only(key, fields, if told { &allowed } else { &allowed[..14] })?;
            // (What machines it can run, in a few short words: [`crate::vm::says`].)
            let words = |said: &Value| {
                let short = |word: &Value| {
                    word.as_str()
                        .is_some_and(|word| word.len() <= 256 && !word.chars().any(char::is_control))
                };
                let word = |(name, word): (&String, &Value)| {
                    ["cpu", "model", "qemu", "confidential"].contains(&name.as_str()) && short(word)
                };
                said.as_object().is_some_and(|said| said.iter().all(word))
            };
            if !fields.get("vms").is_none_or(words) {
                return Err(refused(
                    key,
                    "`vms` is this node's cpu, model, qemu and confidential, in words",
                ));
            }
            // (The volume files it holds, by `NAMESPACE/NAME` (a name is at most 63 characters): its keepers
            // keep their copies of the key while it holds one.)
            if let Some(files) = fields.get("encrypted") {
                let names = files.as_array().filter(|names| names.len() <= crate::encrypted::HELD);
                if !files.is_null()
                    && !names.is_some_and(|names| names.iter().all(|n| n.as_str().is_some_and(|n| n.len() <= 127)))
                {
                    return Err(refused(key, "`encrypted` is null or up to 1024 names"));
                }
            }
            // (Which Services it met a connection to, and holds one for: the leader sleeps and wakes by them.)
            for field in ["seen", "wake"] {
                if let Some(said) = fields.get(field) {
                    crate::services::wake::shape(said).map_err(|why| refused(key, format!("`{field}` {why}")))?;
                }
            }
            // (The Shares it serves over NFS, by name: for the leader to say a Share is served.)
            if let Some(shares) = fields.get("shares") {
                let names = shares.as_array().filter(|names| names.len() <= 256);
                if !shares.is_null()
                    && !names
                        .is_some_and(|names| names.iter().all(|name| name.as_str().is_some_and(|n| n.len() <= 253)))
                {
                    return Err(refused(key, "`shares` is null or up to 256 names"));
                }
            }
            if let Some(people) = fields.get("people") {
                people_shape(key, people)?;
            }
            if let Some(notes) = fields.get("peopleNotes") {
                notes_shape(key, notes)?;
            }
            if let Some(alone) = fields.get("alone") {
                alone_shape(key, alone)?;
            }
            // (Its own policy, as it says it: null, or a small object of yes and no and the classes of Device.)
            let small = |policy: &Value| match policy {
                Value::Null => true,
                Value::Object(keys) => {
                    keys.len() <= 16
                        && keys.iter().all(|(key, value)| match value {
                            Value::Bool(_) => key.len() <= 32,
                            // (The classes of Device, or the capabilities it holds, by name.)
                            Value::Array(names) => {
                                let most = match key.as_str() {
                                    "devices" => 8,
                                    "capabilities" => 64,
                                    _ => 0,
                                };
                                names.len() <= most && names.iter().all(|c| c.as_str().is_some_and(|c| c.len() <= 24))
                            }
                            _ => false,
                        })
                }
                _ => false,
            };
            if !fields.get("policy").is_none_or(small) {
                return Err(refused(key, "`policy` is null or a node's own policy as it says it"));
            }
            // The ACME account's thumbprint its view holds: the leader orders once each ingress
            // worker says it has it. (Wrong, it holds up orders, as a wrong answer to the
            // authority's challenge would.)
            let print = fields.get("thumbprint");
            if print.is_some_and(|print| {
                !print.is_null()
                    && !print
                        .as_str()
                        .is_some_and(|print| print.len() <= 64 && crate::acme::token_like(print))
            }) {
                return Err(refused(key, "`thumbprint` is a thumbprint or null"));
            }
            if !fields.get("clock").is_none_or(clock_shape) {
                return Err(refused(key, "`clock` is a clock check or null"));
            }
            if !fields.get("modules").is_none_or(modules_shape) {
                return Err(refused(key, "`modules` is a module loading report or null"));
            }
            if let Some(serves) = fields.get("serves") {
                serving_shape(key, serves)?;
                // A worker that joined to run from a view answers ingress only when its token let
                // it: the node that admitted it wrote `spec.ingress` (its view holds the certificates).
                let viewed = live.status.as_ref().is_some_and(|status| status["view"] == true);
                if viewed && serves.get("ingress").is_some() && live.spec["ingress"] != true {
                    return Err(refused(
                        key,
                        "ingress is served by a worker that joined with a token from `kith node token --worker --ingress`",
                    ));
                }
            }
            mesh_key_elsewhere(store, node, key, fields)
        }
        "Blob" => {
            only(key, fields, &["nodes"])?;
            let names = |nodes: Option<&Value>| -> Option<std::collections::BTreeSet<String>> {
                let nodes = nodes.map_or(Some(Vec::new()), |nodes| nodes.as_array().cloned())?;
                nodes.iter().map(|node| node.as_str().map(str::to_string)).collect()
            };
            let was = names(
                live.status
                    .as_ref()
                    .map(|status| &status["nodes"])
                    .filter(|nodes| !nodes.is_null()),
            );
            let (Some(was), Some(now)) = (was, names(fields.get("nodes"))) else {
                return Err(refused(key, "`nodes` is a list of names"));
            };
            match was.symmetric_difference(&now).find(|changed| *changed != node) {
                Some(other) => Err(refused(
                    key,
                    format!("whether node {other} holds it is for that node to say"),
                )),
                None => Ok(()),
            }
        }
        "Image" | "Backup" if of_its_volume(store, live, node) => {
            let mut allowed = IMAGE_BACKUP_FIELDS.to_vec();
            if live.kind == "Backup" {
                allowed.push("oversize");
            }
            only(key, fields, &allowed)?;
            if let Some(oversize) = fields.get("oversize")
                && !(oversize.is_null() || oversize.is_boolean())
            {
                return Err(refused(
                    key,
                    "`oversize` is whether a Backup's archive is too big, or null",
                ));
            }
            if let Some(n) = fields.get("failures")
                && (live.kind != "Image" || !(n.is_null() || n.as_u64().is_some_and(|v| u32::try_from(v).is_ok())))
            {
                return Err(refused(key, "`failures` is an Image retry count or null"));
            }
            let before = named(live.status.as_ref());
            let said = Value::Object(fields.clone());
            match named(Some(&said))
                .into_iter()
                .find(|blob| !its_blob(store, namespace(live), blob, node, &before))
            {
                Some(blob) => Err(refused(key, format!("the blob {blob} is not one this node made"))),
                None => Ok(()),
            }
        }
        "Workload"
            if fields.contains_key(crate::vm_migrate::RECORDS)
                && crate::own_writes::decided_at(store, kith_store::FIELDS) =>
        {
            // A replica's migration record, said by the two nodes it is between: its phase moves
            // on (or it failed, with why), what was asked stays as it was, one replica at a time, and no
            // record is dropped.
            only(key, fields, &[crate::vm_migrate::RECORDS])?;
            let status = live.status.as_ref();
            let empty = Map::new();
            let was = status
                .and_then(|status| status[crate::vm_migrate::RECORDS].as_object())
                .unwrap_or(&empty);
            let Some(now) = fields[crate::vm_migrate::RECORDS].as_object() else {
                return Err(refused(key, "`migrations` is a record for each replica"));
            };
            if was.keys().any(|replica| !now.contains_key(replica)) {
                return Err(refused(key, "a node does not drop a migration record"));
            }
            let mut changed = now
                .iter()
                .filter(|(replica, record)| was.get(replica.as_str()) != Some(*record));
            let Some((replica, record)) = changed.next() else {
                return Ok(());
            };
            if changed.next().is_some() {
                return Err(refused(key, "a node says one replica's migration at a time"));
            }
            let held = status.is_some_and(|status| status["nodes"][replica.as_str()].as_str() == Some(node));
            let Some(stored) = was.get(replica.as_str()) else {
                return Err(refused(key, "there is no migration of this replica to say"));
            };
            // The target (the node the record names) says that it waits, that the machine runs once it is
            // its own, and, at any point before that, that it cannot; the holder says the stream (T-1270).
            let target = stored["to"] == node;
            let moves = match (stored["phase"].as_str(), record["phase"].as_str()) {
                (Some("asked"), Some("listening")) | (Some("starting"), Some("running")) => target,
                (Some("listening"), Some("streaming")) | (Some("streaming"), Some("completed")) => held,
                (Some("asked" | "completed" | "starting"), Some("failed")) => target,
                (Some("listening" | "streaming"), Some("failed")) => target || held,
                _ => false,
            };
            // (All else of it is as it was: `to`, `at`, `spec`, and once it is switched `from`.)
            let rest = |record: &Value| {
                let fields = record.as_object().into_iter().flatten();
                let fields = fields.filter(|(field, _)| !["phase", "reason"].contains(&field.as_str()));
                fields
                    .map(|(field, value)| (field.clone(), value.clone()))
                    .collect::<Map<_, _>>()
            };
            // (Text a terminal shows: `kith get` prints it, so no control character.)
            let reason = match record.get("reason") {
                Some(why) => why
                    .as_str()
                    .is_some_and(|why| why.len() <= 1024 && !why.chars().any(char::is_control)),
                None => true,
            };
            let failed = record["phase"] == "failed";
            match moves && rest(record) == rest(stored) && reason && record.get("reason").is_some() == failed {
                true => Ok(()),
                false => Err(refused(
                    key,
                    "a replica's migration is said by its two nodes, phase by phase",
                )),
            }
        }
        // Why its encrypted Volume is not open ([`crate::encrypted`]): the node it is on says it,
        // as text of up to 1 KiB or null, and nothing beside it in that write.
        "Volume" if fields.contains_key("reason") => {
            let mine = crate::volumes::encrypted(store, node)
                .iter()
                .any(|(dir, _)| key == format!("Volume/{}/{}", dir.namespace, dir.name))
                // (And one it does not give to others, or keep a copy of, with `--split`.)
                || crate::unserved::has_a_part(store, node, key);
            // (Text a terminal shows: `kith get` prints it, so no control character.)
            let text = |why: &str| why.len() <= 1024 && !why.chars().any(char::is_control);
            let shaped = fields.len() == 1 && fields["reason"].as_str().is_none_or(text);
            match mine && shaped && (fields["reason"].is_null() || fields["reason"].is_string()) {
                true => Ok(()),
                false => Err(refused(key, "`reason` is the text a Volume's node says, written alone")),
            }
        }
        "Volume" => {
            // (`synced-NODE` is the node's own time, written alone so two replicas never overwrite
            // each other's; `synced` is the whole object an older kithd wrote.)
            let own = format!("{}{node}", crate::replicas::SYNCED);
            only(
                key,
                fields,
                &["synced", own.as_str(), "handover-done", "handover-error"],
            )?;
            let status = live.status.as_ref();
            let replica = status.and_then(|status| status["replicas"].as_array());
            if !replica.is_some_and(|replicas| replicas.iter().any(|replica| replica == node)) {
                return Err(refused(key, "this node is no replica of it"));
            }
            // The answer to a drain's ask of this node, with its time or alone: that it is current
            // (the very ask, `to` and `at` as made) or that it failed.
            let asked = status.map(|status| &status["handover"]).filter(|ask| ask["to"] == node);
            if fields.keys().any(|field| field.starts_with("handover")) {
                let times = fields
                    .keys()
                    .all(|field| field.starts_with("handover") || *field == own);
                let said = match (fields.get("handover-done"), fields.get("handover-error")) {
                    (Some(done), None) => Some(done) == asked,
                    // (`{to, at, why}`: of this very ask, so that a late word of one long gone does
                    // not end the ask made since; `why` is at most 1 KiB.)
                    (None, Some(error)) => asked.is_some_and(|ask| {
                        let why = error["why"].as_str();
                        error["to"] == node
                            && error["at"] == ask["at"]
                            && why.is_some_and(|why| why.len() <= 1024)
                            && error.as_object().is_some_and(|error| error.len() == 3)
                    }),
                    _ => false,
                };
                let time = fields.get(&own).is_none_or(Value::is_u64);
                return match times && said && time {
                    true => Ok(()),
                    false => Err(refused(
                        key,
                        "a replica answers only the drain's ask of it, with its own time",
                    )),
                };
            }
            if let Some(at) = fields.get(&own) {
                return match at.is_u64() && fields.len() == 1 {
                    true => Ok(()),
                    false => Err(refused(key, "a replica's `synced-NODE` is a time, written alone")),
                };
            }
            let empty = Map::new();
            let was = status.and_then(|status| status["synced"].as_object()).unwrap_or(&empty);
            let Some(now) = fields.get("synced").and_then(Value::as_object) else {
                return Err(refused(key, "`synced` is a time for each replica"));
            };
            let others = |synced: &Fields| -> Vec<(String, Value)> {
                let rest = synced.iter().filter(|(replica, _)| *replica != node);
                rest.map(|(replica, at)| (replica.clone(), at.clone())).collect()
            };
            match (others(was) == others(now), now.get(node).is_none_or(Value::is_u64)) {
                (true, true) => Ok(()),
                _ => Err(refused(key, "when another replica synced is for that replica to say")),
            }
        }
        _ => Err(refused(key, "its status is not this node's")),
    }
}

pub(crate) fn status(store: &Store, who: &Worker, key: &str, said: Option<&Value>) -> Result<(), String> {
    let Some(live) = store.get(key) else { return Ok(()) };
    let fields = match said {
        Some(Value::Object(fields)) => fields.clone(),
        None => Map::new(),
        Some(_) => return Err(refused(key, "a status is an object")),
    };
    match live.kind.as_str() {
        "NodeKey" if live.metadata.name == who.name => only(
            key,
            &fields,
            &[
                "sealed",
                "message",
                "passphrase",
                "pin",
                "fido2",
                "recoverySeen",
                "duress",
                "duressAll",
            ],
        ),
        // What its session does (`activity`), and nothing else of the status.
        "Seat" if live.spec["node"] == who.name => {
            let rest = |status: &Fields| -> Vec<(String, Value)> {
                let rest = status.iter().filter(|(field, _)| *field != "activity");
                rest.map(|(field, value)| (field.clone(), value.clone())).collect()
            };
            let empty = Map::new();
            let was = live.status.as_ref().and_then(Value::as_object).unwrap_or(&empty);
            match rest(was) == rest(&fields) {
                true => Ok(()),
                false => Err(refused(key, "only what its session does is this node's to say")),
            }
        }
        _ => Err(refused(key, "its status is not this node's")),
    }
}

/// What is taken of what the worker says of the units of `key`: `Err` when none of it is
/// its to say, and the units of replicas the scheduler gave another node are left out.
pub(crate) fn report(store: &Store, who: &Worker, key: &str, said: Option<Value>) -> Result<Option<Value>, String> {
    let (Some(live), Some(said)) = (store.get(key), said) else {
        // (Gone: skipped by the store. Nothing said: its own units are taken out.)
        return Ok(None);
    };
    if !["Workload", "NodeWorkload", "Job"].contains(&live.kind.as_str()) {
        return Err(refused(key, "it runs no units"));
    }
    let Value::Object(mut said) = said else {
        return Err(refused(key, "a report is an object"));
    };
    // What a report has today: a Job's is the word of the one node that runs it.
    // (This list decides a node's signed report at apply too (`own_writes`), so a field it gains is taken
    // from the format that brought it on: a build from before refuses the whole report.)
    let job = [
        "state",
        "succeeded",
        "failed",
        "observedRevision",
        "containers",
        "message",
        "notes",
        "hookRun",
    ];
    let hooked = crate::own_writes::decided_at(store, kith_store::HOOKS_FORMAT);
    match live.kind.as_str() {
        "Job" => only(key, &said, if hooked { &job } else { &job[..7] })?,
        // (Not `asleep`: the leader's word (T-1210), which a report keeps as the store has it.)
        _ => only(key, &said, &["replicas", "containers", "notes"])?,
    }
    // (A NodeWorkload's copies too: the scheduler gives each node it selects a number.)
    let placed = live.status.as_ref().and_then(|status| status["nodes"].as_object());
    // (A Job is placed as one replica, `0`, on the one node that runs all its runs: that node reports
    // runs 0 up to its `completions`, and only those, as the controller numbers them.)
    let completions = live.spec["completions"].as_u64().unwrap_or(1);
    let given = |unit: &Value| {
        if live.kind == "Job" {
            let run = unit["replica"].as_u64();
            let runs_on_it = placed
                .and_then(|placed| placed.get("0"))
                .is_some_and(|node| node == who.name);
            return runs_on_it && run.is_some_and(|run| run < completions);
        }
        let replica = unit["replica"].as_u64().map(|replica| replica.to_string());
        replica.is_some_and(|replica| {
            placed.is_some_and(|placed| placed.get(&replica).is_some_and(|node| node == who.name))
        })
    };
    let within = |unit: &Value| match (unit.get("address"), who.prefix) {
        (None, _) => true,
        (Some(address), Some(prefix)) => {
            let address = address.as_str().and_then(|address| address.parse::<Ipv6Addr>().ok());
            let net = kith_mesh::node_net(prefix, who.name).segments();
            address.is_some_and(|address| address.segments()[..5] == net[..5])
        }
        (Some(_), None) => false,
    };
    let units = said.remove("containers");
    let units: Vec<Value> = units.as_ref().and_then(Value::as_array).cloned().unwrap_or_default();
    for unit in &units {
        match unit.as_object() {
            Some(unit) => {
                only(key, unit, &UNIT)?;
                if unit.get("restarted").is_some_and(|at| at.as_u64().is_none()) {
                    return Err(refused(key, "`restarted` is a time in seconds"));
                }
                if let Some(pull) = unit.get("pull") {
                    // Four counts, each a small number: it is shown as it is.
                    let counts = pull.as_object().filter(|p| p.len() == 4);
                    let sane = |field: &str, most: u64| {
                        counts
                            .and_then(|p| p.get(field))
                            .and_then(Value::as_u64)
                            .is_some_and(|n| n <= most)
                    };
                    if !(sane("layers", 1 << 16)
                        && sane("layersTotal", 1 << 16)
                        && sane("bytes", 1 << 50)
                        && sane("bytesTotal", 1 << 50))
                    {
                        return Err(refused(
                            key,
                            "`pull` is four counts: layers, layersTotal, bytes, bytesTotal",
                        ));
                    }
                }
            }
            None => return Err(refused(key, "a unit is an object")),
        }
    }
    if let Some(unit) = units.iter().find(|unit| given(unit) && !within(unit)) {
        return Err(refused(
            key,
            format!("the address {} is not in this node's part of the mesh", unit["address"]),
        ));
    }
    let units: Vec<Value> = units.into_iter().filter(given).collect();
    // Nothing of it is placed here: the rest of a report (a Job's state, the notes) is the
    // word of a node that runs it, so all that is taken is that this one runs none.
    if !on(live, who.name) {
        return Ok(None);
    }
    // How many replicas there are follows from the spec, as this node reads it: where only
    // workers run a Workload, theirs is the one word on it.
    if said.contains_key("replicas") {
        let replicas = crate::controller::template_of(live).map_or(0, |(_, replicas)| replicas);
        said.insert("replicas".into(), replicas.into());
    }
    said.insert("containers".into(), units.into());
    Ok(Some(said.into()))
}

pub(crate) fn apply(store: &Store, who: &Worker, resource: &mut Resource, request: bool) -> Result<(), String> {
    let (key, node) = (resource.key(), who.name);
    let live = store.get(&key);
    let spec = resource.spec.as_object().cloned().unwrap_or_default();
    match resource.kind.as_str() {
        // The key of its encrypted state, given to the cluster to hold: once. What is
        // changed on it after (locked, wiped, sealed) is the owner's word, not the node's.
        "NodeKey" if resource.metadata.name == node && live.is_none() => only(&key, &spec, &["id", "wrapped"]),
        "Device" | "Seat" => {
            let own = |resource: &Resource| {
                resource.spec["node"] == node
                    && resource
                        .metadata
                        .labels
                        .get(DISCOVERED)
                        .is_some_and(|made| made == "true")
            };
            // A worker can report discovery labels for its node, but it cannot
            // add, change or remove an admin's selectors or namespace grants.
            let class = resource.spec["class"].as_str();
            let labels = &resource.metadata.labels;
            if !own(resource)
                || !live.is_none_or(own)
                || labels.get("kith.dev/node").is_some_and(|value| value != node)
                || labels.get("class").is_some_and(|value| Some(value.as_str()) != class)
            {
                return Err(refused(&key, "it is not one this node's hardware made"));
            }
            // The one exception: discovery's relabel of a labelled Device whose identity changed to
            // kith-system (`devices::relabelled_to_system`), which a worker may make of its own.
            // (A worker's request for it must come from a labelled Device: the admin's label is what it
            // would otherwise add. Replayed entries are decided as they were: `request` is false there.)
            let relabel = live.is_some_and(|live| {
                crate::devices::relabelled_to_system(live, resource)
                    && (!request || live.metadata.labels.contains_key(crate::claims::NAMESPACES))
            });
            if !relabel
                && !crate::devices::admin_labels(resource).eq(live.into_iter().flat_map(crate::devices::admin_labels))
            {
                return Err(refused(
                    &key,
                    "only an admin can set labels outside discovery, including kith.dev/namespaces",
                ));
            }
            if resource.kind == "Seat"
                && crate::devices::SEAT_SOCKETS
                    .iter()
                    .any(|field| resource.spec.get(*field) != live.and_then(|seat| seat.spec.get(*field)))
            {
                return Err(refused(&key, "only an admin can set the seat's socket names"));
            }
            // A Device's class is what its hardware was found to be: a live one keeps the class it has.
            if live.is_some_and(|live| live.spec["class"] != resource.spec["class"]) {
                return Err(refused(&key, "its class is the one its hardware was found with"));
            }
            match crate::devices::whose(store, &resource.metadata.name) {
                theirs if theirs.contains(&node) => Ok(()),
                theirs if theirs.is_empty() => Err(refused(&key, "it is not one this node's hardware made")),
                theirs => {
                    let theirs = theirs.join(", ");
                    let why = format!("its name is node {theirs}'s (the longest name that starts it), not {node}'s");
                    Err(refused(&key, why))
                }
            }
        }
        "Blob" => {
            only(&key, &spec, &["size", "copies"])?;
            let (namespace, name) = (namespace(resource).to_string(), resource.metadata.name.clone());
            if !crate::blobs::named(&name) {
                return Err(refused(&key, "that is no name a blob can have"));
            }
            let wanted = |kind: &'static str| store.list(Some(kind)).filter(|of| self::namespace(of) == namespace);
            let mut volumes = wanted("Image").chain(wanted("Backup"));
            let by_a_maker = resource
                .metadata
                .annotations
                .get(MADE_BY)
                .is_some_and(|by| by == BACKUP || by == IMAGE);
            if !by_a_maker || !volumes.any(|of| of_its_volume(store, of, node)) {
                return Err(refused(
                    &key,
                    "no Image or Backup of that namespace is of a Volume on this node",
                ));
            }
            // The Blob of this key, there already: only its copies may go up, where a maker of this
            // node asks for them. (Its marks stay as they are, and nothing else is written.)
            if let Some(held) = live {
                let Some(copies) = raised_copies(held, resource) else {
                    return Err(refused(
                        &key,
                        "a blob of that name is there already, and only its copies may go up",
                    ));
                };
                if let Some(why) = raise_refused(store, node, held, copies) {
                    return Err(refused(&key, why));
                }
                return Ok(());
            }
            // The same bytes are one blob under one name everywhere: a Blob for a name a
            // worker has only heard of would be a way to be sent those bytes.
            let there = store.list(Some("Blob")).any(|blob| blob.metadata.name == name);
            if there || (who.held)(&name) {
                return Err(refused(&key, "a blob of that name is there already"));
            }
            // The copies a new Blob asks for are held to what an Image or Backup of its Volume here asks
            // for, as a raise is: an absent count is the default.
            let copies = resource.spec["copies"].as_u64().unwrap_or(crate::blobs::COPIES as u64);
            if !asks_for(store, &namespace, node, copies) {
                let why = format!("no Image or Backup of its Volume on this node asks for {copies} copies of it");
                return Err(refused(&key, why));
            }
            resource.metadata.annotations.insert(MADE_ON.into(), node.into());
            Ok(())
        }
        _ => Err(refused(&key, "it is not a worker's to apply: ask a control node")),
    }
}

/// Is the Volume `key` one `node` removes the data of ([`crate::volumes::wipes`]) that no
/// workload placed on `node` mounts?
fn is_wiped_here(store: &Store, node: &str, key: &str) -> bool {
    let named = |dir: &crate::volumes::Dir| key == format!("Volume/{}/{}", dir.namespace, dir.name);
    crate::volumes::wipes(store, node).iter().any(named)
        && !crate::volumes::mounts(store, node)
            .values()
            .flat_map(|dirs| dirs.values())
            .any(named)
}

pub(crate) fn delete(store: &Store, who: &Worker, key: &str) -> Result<(), String> {
    let Some(live) = store.get(key) else { return Ok(()) };
    let discovered = live.metadata.labels.get(DISCOVERED).is_some_and(|made| made == "true");
    let made_here = live.metadata.annotations.get(MADE_ON).is_some_and(|on| on == who.name);
    match live.kind.as_str() {
        // (A Device or Seat an admin gave namespaces is kept while its hardware is gone: a worker does not delete it.)
        "Device" | "Seat" if live.metadata.labels.contains_key(crate::claims::NAMESPACES) => {
            Err(refused(key, "its kith.dev/namespaces label is an admin's: it is kept"))
        }
        "Device" | "Seat" if discovered && live.spec["node"] == who.name => Ok(()),
        "Blob" if made_here => Ok(()),
        // A Volume made for a claim that is gone, whose data is here: the node that removed the
        // data deletes it (the same list that node removes from, `volumes::wipes`), and not while
        // a unit placed on it still mounts it (as `tend_wipes` waits).
        "Volume" if is_wiped_here(store, who.name, key) => Ok(()),
        _ => Err(refused(key, "it is not this node's to delete")),
    }
}

/// `command` as it is given to Raft for the worker `who`, or why none of it is.
pub fn checked(store: &Store, who: &Worker, command: Command) -> Result<Command, String> {
    match command {
        Command::Patch { statuses } => {
            statuses
                .iter()
                .try_for_each(|(key, fields)| patch(store, who, key, fields))?;
            Ok(Command::Patch { statuses })
        }
        Command::Status { statuses } => {
            statuses
                .iter()
                .try_for_each(|(key, said)| status(store, who, key, said.as_ref()))?;
            Ok(Command::Status { statuses })
        }
        Command::Report { node, statuses } if node == who.name => {
            let taken = statuses
                .into_iter()
                .map(|(key, said)| report(store, who, &key, said).map(|said| (key, said)));
            let statuses = taken.collect::<Result<_, _>>()?;
            Ok(Command::Report { node, statuses })
        }
        Command::Report { node, .. } => Err(refused(
            format!("a report in node {node}'s name"),
            "it is not this node",
        )),
        Command::Apply { mut resources, at } => {
            resources
                .iter_mut()
                .try_for_each(|resource| apply(store, who, resource, true))?;
            Ok(Command::Apply { resources, at })
        }
        Command::Delete { key } => delete(store, who, &key).map(|()| Command::Delete { key }),
        Command::Rollback { key, .. } => Err(refused(key, "a rollback is asked of a control node")),
        Command::Import { .. } => Err(refused("a whole store", "only a control node brings one in")),
        Command::Mark
        | Command::MarkSigned
        | Command::MarkChecked
        | Command::MarkTimed
        | Command::MarkGuarded
        | Command::MarkWitnessed
        | Command::MarkHooks
        | Command::MarkRegistration
        | Command::MarkDrain
        | Command::MarkFields => Err(refused("the store's format", "only the leader changes it")),
        Command::Register { node, .. } => Err(refused(node.key(), "a worker cannot admit a Node")),
        Command::CaCopy { .. } => Err(refused("a copy of the CA's key", "no worker holds the CA")),
        Command::DeleteVolume { key } => Err(refused(key, "a worker does not delete a volume")),
        Command::Install { release: key, .. } | Command::DeleteNow { key } => {
            Err(refused(key, "a worker neither installs nor removes a Release"))
        }
        Command::Signed { .. } => Err(refused("a signed entry", "no worker writes one")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Control node `a`, workers `w` and `w-b`. A Workload with replica 0 on `w` and 1 on `a`,
    /// a Job on `a`, a Volume on `w` with an Image and a Backup of it, a Volume on `a` with a
    /// Backup, and a Volume with replicas whose primary is `a` and whose replica is `w`.
    const CLUSTER: &str = "\
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: w }
spec: { trust: worker }
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: w-b }
spec: { trust: worker }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: web }
spec: { replicas: 2, template: { containers: [{ name: run, image: img }] } }
---
apiVersion: kith.dev/v1
kind: Job
metadata: { name: once }
spec: { template: { containers: [{ name: run, image: img }] } }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: here }
spec: { node: w, path: here }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: there }
spec: { node: a, path: there }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: kept }
spec: { node: a, path: kept, replicas: 2 }
---
apiVersion: kith.dev/v1
kind: Image
metadata: { name: packed }
spec: { volume: here }
---
apiVersion: kith.dev/v1
kind: Backup
metadata: { name: nightly }
spec: { volume: here, every: 1d }
---
apiVersion: kith.dev/v1
kind: Backup
metadata: { name: theirs }
spec: { volume: there, every: 1d }
";

    const OTHERS: &str = "1111111111111111111111111111111111111111111111111111111111111a";
    const OWN: &str = "2222222222222222222222222222222222222222222222222222222222222b";

    fn store() -> Store {
        let mut store = Store::default();
        for resource in Resource::from_source(CLUSTER).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let mut set = |key: &str, status: Value| store.set_status(key, Some(status)).unwrap();
        set(
            "Node/a",
            json!({ "address": "10.0.0.1:7443", "raftId": "1", "mesh": { "key": "ab".repeat(32), "port": 51820 } }),
        );
        set(
            "Node/w",
            json!({ "address": "10.0.0.2:7443", "raftId": "2", "mesh": { "key": "bc".repeat(32), "port": 51820 } }),
        );
        set(
            "Workload/default/web",
            json!({ "nodes": { "0": "w", "1": "a" }, "replicas": 2 }),
        );
        set("Job/default/once", json!({ "nodes": { "0": "a" }, "state": "running" }));
        set(
            "Volume/default/kept",
            json!({ "primary": "a", "replicas": ["w"], "synced": { "w": 100 } }),
        );
        set(
            "Backup/default/theirs",
            json!({ "backups": [{ "at": 1, "size": 9, "blob": OTHERS }] }),
        );
        store
    }

    fn blob(namespace: &str, name: &str, on: Option<&str>) -> Resource {
        let mut annotations = json!({ MADE_BY: BACKUP });
        if let Some(on) = on {
            annotations[MADE_ON] = on.into();
        }
        let blob = json!({
            "apiVersion": "kith.dev/v1", "kind": "Blob",
            "metadata": { "name": name, "namespace": namespace, "annotations": annotations },
            "spec": { "size": 9 },
        });
        serde_json::from_value(blob).unwrap()
    }

    #[test]
    fn every_field_a_loop_sends_on_an_image_or_backup_is_one_a_worker_may_write() {
        use crate::backups::{made_fields, patch_failed_fields, refused_fields};
        // A Backup: made, refused for its size, a refusal that clears an old one, and the fallback.
        let made = made_fields(vec![json!({ "at": 5, "size": 9, "blob": OWN })], false);
        let refused = refused_fields("the archive is too big", true, 9, false);
        let cleared = refused_fields("gone", false, 9, true);
        let fallback = patch_failed_fields("kithd stopped", 9, true);
        // An Image: a failed make.
        let failed = crate::images::failed_fields("no blob", 2, 9);
        // Only the Backup's `oversize` is sent when it is true or has to be cleared.
        assert!(made.get("oversize").is_none(), "{made}");
        assert_eq!(cleared["oversize"], Value::Null);
        assert_eq!(fallback["oversize"], Value::Null);
        assert_eq!(refused["oversize"], true);
        for sent in [&made, &refused, &cleared, &fallback, &failed] {
            for name in sent.as_object().unwrap().keys() {
                assert!(
                    IMAGE_BACKUP_FIELDS.contains(&name.as_str()) || name == "oversize",
                    "{name} is sent but not a worker's to write"
                );
            }
        }
        // Each one, as the loop sends it, passes the worker's check and the own-writes check.
        let mut store = store();
        store.apply(blob("default", OWN, Some("w"))).unwrap();
        let nothing = |_: &str| false;
        let prefix = Some(kith_mesh::prefix(b"a cluster"));
        for (key, sent) in [
            ("Backup/default/nightly", made),
            ("Backup/default/nightly", refused),
            ("Backup/default/nightly", cleared),
            ("Backup/default/nightly", fallback),
            ("Image/default/packed", failed),
        ] {
            let command = patch_of(key, sent.clone());
            assert!(try_as(&store, "w", command.clone()).is_ok(), "worker refused {sent}");
            let own = crate::own_writes::checked(&store, prefix, &nothing, "w", command);
            assert!(own.is_ok(), "own writes refused {sent}: {own:?}");
        }
    }

    #[test]
    fn every_field_the_replica_loop_sends_on_a_volume_is_a_copy_field() {
        // The Volume's primary is lost, so the leader writes its copies: every field it sends is one
        // the status keeps when it is worked out again.
        let store = store();
        let lost = |node: &str| (node == "a").then(|| std::time::Duration::from_secs(3600));
        let writes = crate::replicas::writes(&store, &lost, std::time::Duration::from_secs(60));
        assert!(!writes.is_empty(), "the join is vacuous: nothing was written");
        for (key, fields) in &writes {
            for name in fields.keys() {
                assert!(
                    crate::replicas::is_copy_field(name),
                    "{key} sends {name}, which a status recomputation drops"
                );
            }
        }
    }

    fn try_as(store: &Store, name: &str, command: Command) -> Result<Command, String> {
        let nothing = |_: &str| false;
        let who = Worker {
            name,
            prefix: Some(kith_mesh::prefix(b"a cluster")),
            held: &nothing,
        };
        checked(store, &who, command)
    }

    fn patch_of(key: &str, fields: Value) -> Command {
        let Value::Object(fields) = fields else {
            panic!("an object")
        };
        Command::Patch {
            statuses: vec![(key.to_string(), fields)],
        }
    }

    #[test]
    fn a_worker_says_its_people_device_in_its_shape() {
        use base64::Engine as _;
        let store = store();
        let people = |said: Value| patch_of("Node/w", json!({ "people": said }));
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let device = |public: Value, port: Value, endpoint: Value| json!({ "publicKey": public, "port": port, "endpoint": endpoint });
        // Its device, with or without an endpoint; null when the device is taken away.
        for said in [
            device(json!(key), json!(51821), Value::Null),
            device(json!(key), json!(65535), json!("203.0.113.5:51821")),
            Value::Null,
        ] {
            assert!(try_as(&store, "w", people(said.clone())).is_ok(), "{said}");
        }
        // Outside its shape: a key that is not 32 bytes in base64, a port out of range or not a
        // number, an endpoint that is neither a string nor null, another field, a field missing.
        let short = base64::engine::general_purpose::STANDARD.encode([7u8; 31]);
        let outside = [
            device(json!(short), json!(51821), Value::Null),
            device(json!("not base64!"), json!(51821), Value::Null),
            device(json!(7), json!(51821), Value::Null),
            device(json!(key), json!(0), Value::Null),
            device(json!(key), json!(65536), Value::Null),
            device(json!(key), json!("51821"), Value::Null),
            device(json!(key), json!(51821), json!(5)),
            json!({ "publicKey": key, "port": 51821, "endpoint": null, "lan": "192.0.2.5" }),
            json!({ "publicKey": key, "port": 51821 }),
            json!("yes"),
        ];
        for said in outside {
            assert!(try_as(&store, "w", people(said.clone())).is_err(), "{said}");
        }
        // Another node's device.
        let theirs = patch_of(
            "Node/w",
            json!({ "people": device(json!(key), json!(51821), Value::Null) }),
        );
        assert!(try_as(&store, "w-b", theirs).is_err());
    }

    #[test]
    fn a_worker_says_what_its_levels_left_out_in_a_few_lines() {
        let store = store();
        let notes = |said: Value| patch_of("Node/w", json!({ "peopleNotes": said }));
        let long = "x".repeat(201);
        let many: Vec<String> = (0..17).map(|n| n.to_string()).collect();
        for said in [
            json!(["peer a: refused"]),
            json!([]),
            Value::Null,
            json!(["é".repeat(200)]),
        ] {
            assert!(try_as(&store, "w", notes(said.clone())).is_ok(), "{said}");
        }
        for said in [
            json!([long]),
            json!(many),
            json!("text"),
            json!([1]),
            json!({ "a": "b" }),
        ] {
            assert!(try_as(&store, "w", notes(said.clone())).is_err(), "{said}");
        }
        assert!(try_as(&store, "w-b", notes(json!(["x"]))).is_err(), "another node's");
    }

    #[test]
    fn the_barrier_and_what_a_node_says_of_itself_pass() {
        let store = store();
        assert!(try_as(&store, "w", Command::Patch { statuses: Vec::new() }).is_ok());
        assert!(try_as(&store, "w", patch_of("Node/w", json!({ "os": { "version": "1.0.1" } }))).is_ok());
        let mesh = json!({ "mesh": { "key": "cd".repeat(32), "port": 51820, "reaches": ["a"] } });
        assert!(try_as(&store, "w", patch_of("Node/w", mesh)).is_ok());
    }

    /// A worker that ran alone writes its own `alone` status (what it runs alone since, and its
    /// risks), in that shape and no other.
    #[test]
    fn a_worker_says_its_own_alone_status_in_its_shape() {
        let store = store();
        let ran = json!({ "since": 1_700_000_000u64, "until": 1_700_000_090u64, "risks": "a replica runs twice" });
        assert!(try_as(&store, "w", patch_of("Node/w", json!({ "alone": ran.clone() }))).is_ok());
        assert!(try_as(&store, "w", patch_of("Node/w", json!({ "alone": null }))).is_ok());
        for said in [
            json!("yes"),
            json!({ "since": "x" }),
            json!({ "since": 1, "until": 2, "risks": "r", "more": 1 }),
            json!({ "risks": 5 }),
            json!({ "since": -1, "until": 2 }),
            json!({ "since": 1, "until": 2.5 }),
            json!({ "risks": "a replica runs twice\u{7}" }),
            json!({ "risks": "two lines\nin one status" }),
        ] {
            assert!(
                try_as(&store, "w", patch_of("Node/w", json!({ "alone": said.clone() }))).is_err(),
                "{said}"
            );
        }
        // Another node's status is not its own to say.
        assert!(try_as(&store, "w-b", patch_of("Node/w", json!({ "alone": ran }))).is_err());
    }

    /// A worker says which Shares it serves over NFS in its own Node: names, or null.
    #[test]
    fn a_worker_says_which_shares_it_serves_as_names() {
        let store = store();
        for ok in [json!(["default/films"]), json!([]), json!(null)] {
            assert!(try_as(&store, "w", patch_of("Node/w", json!({ "shares": ok }))).is_ok());
        }
        for bad in [
            json!("default/films"),
            json!([1]),
            json!({ "a": 1 }),
            json!(["x".repeat(300)]),
        ] {
            assert!(try_as(&store, "w", patch_of("Node/w", json!({ "shares": bad }))).is_err());
        }
        assert!(
            try_as(
                &store,
                "w-b",
                patch_of("Node/w", json!({ "shares": ["default/films"] }))
            )
            .is_err()
        );
    }

    /// A worker says which Services it met a connection to (`seen`) and which it holds one for
    /// (`wake`) in its own Node: an object of unix seconds by Service, or null (T-1210).
    #[test]
    fn a_worker_says_which_services_it_met_connections_to_and_holds_one_for() {
        let store = store();
        for field in ["seen", "wake"] {
            for ok in [json!({ "default/web": 5 }), json!({}), json!(null)] {
                assert!(try_as(&store, "w", patch_of("Node/w", json!({ field: ok }))).is_ok());
            }
            // One more than the most a node may say (`wake::SAID_MAX`): refused whole.
            let many: serde_json::Map<String, Value> = (0..=crate::services::wake::SAID_MAX)
                .map(|i| (format!("ns/s{i}"), json!(1)))
                .collect();
            for bad in [json!(["default/web"]), json!({ "default/web": "now" }), json!(many)] {
                assert!(try_as(&store, "w", patch_of("Node/w", json!({ field: bad }))).is_err());
            }
            let said = json!({ field: { "default/web": 5 } });
            assert!(try_as(&store, "w-b", patch_of("Node/w", said)).is_err());
        }
    }

    #[test]
    fn another_nodes_status_and_the_fields_a_join_wrote_are_refused() {
        let store = store();
        // The same write in another node's name.
        let os = json!({ "os": { "version": "1.0.1" } });
        assert!(try_as(&store, "w", patch_of("Node/a", os.clone())).is_err());
        assert!(try_as(&store, "w-b", patch_of("Node/w", os)).is_err());
        // Which key stands for it, where it is, that it holds the CA key, that it is there.
        for forged in ["certificate", "address", "raftId", "ca", "state"] {
            let said = try_as(&store, "w", patch_of("Node/w", json!({ forged: "x" })));
            assert!(said.unwrap_err().contains(forged), "{forged}");
        }
        // Another node's mesh key: both would be left out of the mesh.
        let copied = json!({ "mesh": { "key": "ab".repeat(32), "port": 51820 } });
        assert!(
            try_as(&store, "w", patch_of("Node/w", copied))
                .unwrap_err()
                .contains("node a's")
        );
        // Nothing of a spec: a worker cannot make itself a control node.
        let node: Resource = serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": "w" }, "spec": {},
        }))
        .unwrap();
        let apply = Command::Apply {
            resources: vec![node],
            at: 0,
        };
        assert!(try_as(&store, "w", apply).is_err());
        assert!(try_as(&store, "w", Command::Delete { key: "Node/a".into() }).is_err());
        let rollback = Command::Rollback {
            key: "Workload/default/web".into(),
            to: 1,
            at: 0,
        };
        assert!(try_as(&store, "w", rollback).is_err());
        assert!(
            try_as(
                &store,
                "w",
                Command::Import {
                    store: Store::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn images_a_worker_reports_failures_only_for_its_own_image() {
        let store = store();
        let report = |n: Value| patch_of("Image/default/packed", json!({"failures": n, "tried": 9}));
        assert!(try_as(&store, "w", report(2.into())).is_ok());
        assert!(try_as(&store, "w", report(Value::Null)).is_ok());
        assert!(try_as(&store, "w-b", report(2.into())).is_err());
        assert!(try_as(&store, "w", report((-1).into())).is_err());
        assert!(try_as(&store, "w", patch_of("Backup/default/nightly", json!({"failures": 2}))).is_err());
    }

    /// What machines a node runs is its own word from format 11 on, in a few short words and no other.
    #[test]
    fn worker_says_what_machines_it_runs_once_every_member_takes_it() {
        let mut store = store();
        let says = |store: &Store, node: &str, vms: Value| try_as(store, "w", patch_of(node, json!({ "vms": vms })));
        let said = json!({ "cpu": "1f", "model": "AMD EPYC 7313", "qemu": "9.1.0", "confidential": "sev-snp" });
        assert!(
            says(&store, "Node/w", said.clone()).is_err(),
            "a build of before refuses it at apply"
        );
        store.mark_fields();
        assert!(says(&store, "Node/w", said.clone()).is_ok());
        assert!(says(&store, "Node/w", json!({})).is_ok());
        assert!(says(&store, "Node/a", said).is_err(), "another node's");
        for bad in [
            Value::Null,
            json!({ "more": "x" }),
            json!({ "cpu": 1 }),
            json!({ "cpu": "a\nb" }),
            json!({ "cpu": "x".repeat(257) }),
        ] {
            assert!(says(&store, "Node/w", bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn worker_reports_its_clock_and_modules() {
        let store = store();
        let report = |clock: Value, modules: Value| {
            patch_of(
                "Node/w",
                json!({
                    "serves": { "dns": 53 }, "policy": null, "clock": clock, "modules": modules,
                }),
            )
        };
        let sample = json!({
            "server": "time.example", "offsetMs": -1, "delayMs": 2, "stepped": false,
            "checked": 10, "error": "cannot set time", "rtcError": "no rtc"
        });
        let loaded = json!({"image": "os/modules-a.img", "loaded": 1});
        for (clock, modules) in [
            (Value::Null, Value::Null),
            (sample.clone(), loaded.clone()),
            (json!({"error":"no response","checked":5}), json!({"error":"missing"})),
            (
                Value::Null,
                json!({"image":"os/modules-a.img","loaded":0,"note":"none needed"}),
            ),
        ] {
            try_as(&store, "w", report(clock, modules)).unwrap();
        }
        for bad in [
            report(json!({"checked": 1, "error": true}), Value::Null),
            report(json!({"checked": 1, "error": "x".repeat(4097)}), Value::Null),
            report(sample.clone(), json!({"image":"x","loaded":-1})),
            report(sample.clone(), json!({"error":"x","state":"other"})),
            patch_of("Node/a", json!({"clock": sample, "modules": loaded})),
        ] {
            assert!(try_as(&store, "w", bad).is_err());
        }
    }

    #[test]
    fn a_worker_says_what_it_serves_of_its_own_node_in_its_shape() {
        let mut store = store();
        let serves = |fields: Value| patch_of("Node/w", json!({ "serves": fields }));
        // What it serves on its own Node, and null to take it off.
        let fine = [
            json!({ "dns": 53 }),
            json!({ "dns": 65535, "ingress": true }),
            json!({ "ingress": true }),
            json!({ "ingress": true, "waiting": "port 80: another process listens on 127.0.0.1:80" }),
            Value::Null,
        ];
        for said in fine {
            assert!(try_as(&store, "w", serves(said.clone())).is_ok(), "{said}");
        }
        // Outside its shape: a port out of range or not a number, ingress that is not true, another key.
        let outside = [
            json!({ "dns": 0 }),
            json!({ "dns": 65536 }),
            json!({ "dns": "53" }),
            json!({ "ingress": false }),
            json!({ "dns": 53, "lan": "192.0.2.5" }),
            json!({ "dns": 53, "waiting": "no ingress waits" }),
            json!({ "ingress": true, "waiting": true }),
            json!({ "ingress": true, "waiting": "x".repeat(4097) }),
            json!("yes"),
        ];
        for said in outside {
            assert!(try_as(&store, "w", serves(said.clone())).is_err(), "{said}");
        }
        // Another node's serves.
        let theirs = patch_of("Node/w", json!({ "serves": { "dns": 53 } }));
        assert!(try_as(&store, "w-b", theirs).is_err());
        // Its own policy, as a node says it; nothing else under that name, and not another node's.
        let policy = |said: Value| patch_of("Node/w", json!({ "policy": said }));
        for said in [
            json!({ "run": false, "vms": true, "devices": ["gpu"] }),
            json!({ "run": false, "capabilities": ["CHOWN", "SYS_ADMIN"] }),
            Value::Null,
        ] {
            assert!(try_as(&store, "w", policy(said.clone())).is_ok(), "{said}");
        }
        for said in [
            json!({ "run": "no" }),
            json!({ "devices": [1] }),
            json!({ "devices": vec!["gpu"; 9] }),
            json!({ "capabilities": [1] }),
            json!({ "other": ["gpu"] }),
            json!("hardened"),
        ] {
            assert!(try_as(&store, "w", policy(said.clone())).is_err(), "{said}");
        }
        assert!(try_as(&store, "w-b", policy(json!({ "run": false }))).is_err());
        // A viewed worker: the control node that let it join to view did not let it serve ingress.
        store
            .set_status(
                "Node/w-b",
                Some(json!({ "address": "192.0.2.9:7443", "raftId": "3", "view": true })),
            )
            .unwrap();
        let ingress = patch_of("Node/w-b", json!({ "serves": { "ingress": true } }));
        assert!(try_as(&store, "w-b", ingress.clone()).unwrap_err().contains("ingress"));
        let dns = patch_of("Node/w-b", json!({ "serves": { "dns": 53 } }));
        assert!(try_as(&store, "w-b", dns).is_ok());
        // Unless it joined with a token for an ingress worker: its Node says so.
        ingress_worker(&mut store, "w-b");
        assert!(try_as(&store, "w-b", ingress).is_ok());
        // `view` is a control node's to write, as its address is.
        let view = patch_of("Node/w", json!({ "view": true }));
        assert!(try_as(&store, "w", view).unwrap_err().contains("view"));
        // The store's format is the leader's to change.
        assert!(
            try_as(&store, "w", Command::Mark)
                .unwrap_err()
                .contains("only the leader")
        );
        // The ACME account's thumbprint its view holds (the leader orders once each ingress
        // worker says it has it): a thumbprint's shape, or null; on its own Node only.
        let print = |said: Value| patch_of("Node/w", json!({ "thumbprint": said }));
        let thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
        assert!(try_as(&store, "w", print(thumbprint.into())).is_ok());
        assert!(try_as(&store, "w", print(Value::Null)).is_ok());
        for said in [
            json!(7),
            json!("a b"),
            json!("a.b"),
            json!(""),
            json!("x".repeat(65)),
            json!({}),
        ] {
            assert!(try_as(&store, "w", print(said.clone())).is_err(), "{said}");
        }
        assert!(try_as(&store, "w-b", print(thumbprint.into())).is_err());
    }

    /// Make `node` a worker that joined to serve ingress from a view, as its join writes it.
    fn ingress_worker(store: &mut Store, node: &str) {
        let mut live = store.get(&format!("Node/{node}")).unwrap().clone();
        live.spec["ingress"] = true.into();
        store.put(live);
    }

    fn resource(of: Value) -> Resource {
        serde_json::from_value(of).unwrap()
    }

    /// Every write the ingress loop makes (`crate::ingress`): an ACME account key, a host's
    /// certificate, the thumbprint a worker answers challenges with, and a Service's `tls` status.
    /// Each is a control node's: a worker, even one that serves ingress, makes none of them. It
    /// says of its own Node that it serves ingress, and that alone.
    #[test]
    fn ingress_writes_are_a_control_nodes_and_an_ingress_worker_says_only_that_it_serves() {
        let mut store = store();
        let service = resource(json!({
            "apiVersion": "kith.dev/v1", "kind": "Service", "metadata": { "name": "web" },
            "spec": { "selector": { "app": "web" }, "ports": [{ "port": 80 }], "expose": { "host": "web.example.test", "via": "edge" } },
        }));
        store.apply(service).unwrap();
        ingress_worker(&mut store, "w");
        store
            .set_status(
                "Node/w",
                Some(json!({ "address": "10.0.0.2:7443", "raftId": "2", "view": true })),
            )
            .unwrap();
        let secret = |name: &str, namespace: &str, data: Value| {
            resource(json!({
                "apiVersion": "kith.dev/v1", "kind": "Secret",
                "metadata": { "name": name, "namespace": namespace }, "spec": { "data": data },
            }))
        };
        // A certificate already ordered, which the control node renews or replaces.
        let ordered = secret(
            "tls-web.example.test",
            "default",
            json!({ "tls.crt": "c", "tls.key": "k" }),
        );
        store.apply(ordered).unwrap();
        let apply = |resource: Resource| Command::Apply {
            resources: vec![resource],
            at: 0,
        };
        let writes = [
            (
                "the ACME account key",
                apply(secret("acme-account", "kith-system", json!({ "key": "k" }))),
            ),
            (
                "a host's certificate",
                apply(secret(
                    "tls-web.example.test",
                    "default",
                    json!({ "tls.crt": "c", "tls.key": "k" }),
                )),
            ),
            (
                "the thumbprint",
                apply(resource(json!({
                    "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
                    "metadata": { "name": "acme", "namespace": "kith-system" }, "spec": { "data": { "thumbprint": "t" } },
                }))),
            ),
            (
                "a Service's tls status",
                patch_of(
                    "Service/default/web",
                    json!({ "tls": { "state": "ordering", "by": "w" } }),
                ),
            ),
            (
                "a certificate's deletion",
                Command::Delete {
                    key: "Secret/default/tls-web.example.test".into(),
                },
            ),
        ];
        for (what, write) in writes {
            assert!(
                try_as(&store, "w", write).is_err(),
                "{what} is a control node's to write"
            );
        }
        // What it serves, on its own Node; not on another worker's that joined without ingress.
        let serves = |node: &str| patch_of(&format!("Node/{node}"), json!({ "serves": { "ingress": true } }));
        assert!(try_as(&store, "w", serves("w")).is_ok());
        store
            .set_status("Node/w-b", Some(json!({ "address": "10.0.0.3:7443", "view": true })))
            .unwrap();
        assert!(try_as(&store, "w-b", serves("w-b")).is_err());
        assert!(try_as(&store, "w", serves("w-b")).is_err());
        // And the one write the ingress loop makes on a worker: the thumbprint its view holds,
        // on its own Node (the leader orders once each ingress worker has it), on no other.
        let holds = |node: &str| patch_of(&format!("Node/{node}"), json!({ "thumbprint": "t" }));
        assert!(try_as(&store, "w", holds("w")).is_ok());
        assert!(try_as(&store, "w", holds("w-b")).is_err());
    }

    fn unit(replica: u64, more: Value) -> Value {
        let mut unit = json!({ "name": "run", "replica": replica, "state": "running", "ready": true });
        unit.as_object_mut().unwrap().extend(more.as_object().cloned().unwrap());
        unit
    }

    fn report_of(node: &str, key: &str, said: Value) -> Command {
        Command::Report {
            node: node.into(),
            statuses: vec![(key.to_string(), Some(said))],
        }
    }

    fn reported(command: Command) -> Option<Value> {
        let Command::Report { mut statuses, .. } = command else {
            panic!("a report")
        };
        statuses.pop().unwrap().1
    }

    #[test]
    fn a_node_deletes_the_volume_it_removed_the_data_of_and_no_other() {
        let mut store = store();
        // A Volume on `node`, made for a claim (or not), with the annotations and spec fields given.
        let volume = |name: &str, node: &str, made: bool, retain: bool, encrypted: bool| -> Resource {
            let mut marks = serde_json::Map::new();
            if made {
                marks.insert(crate::volumes::MADE_FOR_CLAIM.into(), "true".into());
            }
            if retain {
                marks.insert(crate::volumes::RECLAIM.into(), "retain".into());
            }
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Volume",
                "metadata": { "name": name, "annotations": marks },
                "spec": { "node": node, "path": name, "encrypted": encrypted, "size": "8Mi" },
            }))
            .unwrap()
        };
        let plain = |name: &str, node: &str| volume(name, node, true, false, false);
        let more = [
            plain("gone-w", "w"),
            plain("gone-a", "a"),
            volume("by-hand", "w", false, false, false),
            volume("kept-w", "w", true, true, false),
            volume("sealed-w", "w", true, false, true),
            plain("claimed-w", "w"),
            plain("mounted-w", "w"),
        ];
        for resource in more {
            store.apply(resource).unwrap();
        }
        let from = |source: &str| Resource::from_source(source).unwrap().remove(0).unwrap();
        // A claim that is still there, and a unit placed on `w` that mounts a Volume by its name.
        store
            .apply(from(
                "apiVersion: kith.dev/v1\nkind: VolumeClaim\nmetadata: { name: claimed-w }\nspec: { size: 1Gi }",
            ))
            .unwrap();
        store
            .apply(from("apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: user }\nspec: { template: { containers: [{ name: run, image: img, volumeMounts: [{ volume: mounted-w, path: /d }] }] } }"))
            .unwrap();
        let delete = |key: &str| Command::Delete { key: key.into() };
        let allowed = |name: &str| try_as(&store, "w", delete(&format!("Volume/default/{name}"))).is_ok();
        assert!(allowed("gone-w"));
        // Not a node's to delete where the data is on another, nobody made it for a claim, its
        // data is to stay (retain) or is in a file only a control node tends (encrypted), its
        // claim is there, or a unit on this node still mounts it.
        for name in [
            "gone-a",
            "by-hand",
            "here",
            "kept-w",
            "sealed-w",
            "claimed-w",
            "mounted-w",
        ] {
            assert!(!allowed(name), "{name}");
        }
    }

    #[test]
    fn a_job_report_may_carry_the_notes_kithd_writes_of_it() {
        // A Job from `kubectl create job` has a restartPolicy, and the controller says so in its
        // notes: the node that runs it must be able to send them with the rest.
        let mut store = store();
        let said = json!({ "state": "running", "succeeded": 0, "failed": 0, "containers": [], "notes": ["restartPolicy is ignored"] });
        assert!(try_as(&store, "a", report_of("a", "Job/default/once", said)).is_ok());
        // And from format 8 which run of a delete hook it is: what it came to counts only with that. Below
        // it no Job is one, and the build before this one refuses the word.
        let said =
            || json!({ "state": "succeeded", "succeeded": 1, "failed": 0, "containers": [], "hookRun": "9-100" });
        let report = || report_of("a", "Job/default/once", said());
        assert!(try_as(&store, "a", report()).is_err());
        kith_store::run(&mut store, Command::MarkHooks).unwrap();
        assert!(try_as(&store, "a", report()).is_ok());
    }

    /// `asleep` is the leader's word (T-1210): no report carries it, and none that leaves it out or
    /// says otherwise changes what the store has (`kith_store::reported` keeps it).
    #[test]
    fn a_report_cannot_set_or_clear_asleep() {
        let mut store = store();
        let report = |store: &Store, said: Value| try_as(store, "w", report_of("w", "Workload/default/web", said));
        for asleep in [json!(true), json!(false), json!("yes")] {
            let said = json!({ "containers": [], "asleep": asleep });
            assert!(report(&store, said).unwrap_err().contains("asleep"), "{asleep}");
        }
        for was in [true, false] {
            let status = json!({ "nodes": { "0": "w" }, "asleep": was });
            store.set_status("Workload/default/web", Some(status)).unwrap();
            let taken = reported(report(&store, json!({ "containers": [] })).unwrap()).unwrap();
            let live = store.get("Workload/default/web").unwrap().status.clone();
            assert_eq!(kith_store::reported(live, "w", Some(taken))["asleep"], was);
        }
    }

    #[test]
    fn a_report_may_carry_how_far_a_pull_is_and_nothing_else_in_its_place() {
        let store = store();
        let pull = json!({ "layers": 1, "layersTotal": 2, "bytes": 5, "bytesTotal": 10 });
        let said = |pull: Value| json!({ "containers": [unit(0, json!({ "pull": pull }))] });
        let try_pull = |pull: Value| try_as(&store, "w", report_of("w", "Workload/default/web", said(pull)));
        let taken = reported(try_pull(pull.clone()).unwrap()).unwrap();
        assert_eq!(taken["containers"][0]["pull"], pull);
        for bad in [
            json!("lots"),
            json!({ "layers": 1 }),
            json!({ "layers": -1, "layersTotal": 2, "bytes": 5, "bytesTotal": 10 }),
            json!({ "layers": 1, "layersTotal": 2, "bytes": 5, "bytesTotal": 1e30 }),
            json!({ "layers": 1, "layersTotal": 2, "bytes": 5, "bytesTotal": 10, "more": 1 }),
            json!({ "layers": 1, "layersTotal": 2, "bytes": "5", "bytesTotal": 10 }),
        ] {
            assert!(try_pull(bad.clone()).is_err(), "{bad}");
        }
    }

    /// A unit carries every optional field the controller writes of a replica (`restarted` of a
    /// hand restart among them): the node's report is not refused for any of them, but for a
    /// `restarted` that is not a time.
    #[test]
    fn a_report_may_carry_every_field_the_controller_writes_of_a_unit() {
        let store = store();
        let said = |restarted: Value| {
            let unit = unit(
                0,
                json!({
                    "exitCode": 1,
                    "restarted": restarted,
                    "message": "m",
                    "gen": 1,
                    "hostUsers": true,
                    "pull": { "layers": 1, "layersTotal": 2, "bytes": 5, "bytesTotal": 10 },
                }),
            );
            report_of("w", "Workload/default/web", json!({ "containers": [unit] }))
        };
        let taken = reported(try_as(&store, "w", said(json!(1_700_000_000))).unwrap()).unwrap();
        assert_eq!(taken["containers"][0]["restarted"], json!(1_700_000_000));
        assert!(try_as(&store, "w", said(json!("yesterday"))).is_err());
    }

    #[test]
    fn a_report_is_taken_for_the_replicas_the_node_was_given() {
        let store = store();
        // One replica saying it is both: only its own is taken, and the replicas stay 2.
        let said = json!({ "replicas": 9, "containers": [unit(0, json!({})), unit(1, json!({}))] });
        let taken = reported(try_as(&store, "w", report_of("w", "Workload/default/web", said)).unwrap()).unwrap();
        assert_eq!(taken["containers"].as_array().unwrap().len(), 1);
        assert_eq!(
            (&taken["containers"][0]["replica"], &taken["replicas"]),
            (&json!(0), &json!(2))
        );
        // In another node's name.
        let said = json!({ "containers": [unit(1, json!({}))] });
        assert!(try_as(&store, "w", report_of("a", "Workload/default/web", said.clone())).is_err());
        // By a worker nothing of it is on: all that is taken is that it runs none.
        assert_eq!(
            reported(try_as(&store, "w-b", report_of("w-b", "Workload/default/web", said)).unwrap()),
            None
        );
        // A Job on another node: its state is not this node's to say.
        let over = json!({ "state": "succeeded", "succeeded": 1, "failed": 0, "containers": [] });
        assert_eq!(
            reported(try_as(&store, "w", report_of("w", "Job/default/once", over)).unwrap()),
            None
        );
        // A field no report has, and a resource that runs nothing.
        let more = json!({ "containers": [], "nodes": { "1": "w" } });
        assert!(try_as(&store, "w", report_of("w", "Workload/default/web", more)).is_err());
        assert!(
            try_as(
                &store,
                "w",
                report_of("w", "Volume/default/here", json!({ "containers": [] }))
            )
            .is_err()
        );
        // A NodeWorkload's copies are numbered by the scheduler: its own number, not another's.
        let every: Resource = serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "NodeWorkload", "metadata": { "name": "every" },
            "spec": { "template": { "containers": [{ "name": "run", "image": "img" }] } },
        }))
        .unwrap();
        let mut store = store;
        store.apply(every).unwrap();
        store
            .set_status(
                "NodeWorkload/default/every",
                Some(json!({ "nodes": { "0": "a", "3": "w" } })),
            )
            .unwrap();
        let said = json!({ "containers": [unit(0, json!({})), unit(3, json!({}))] });
        let taken = reported(try_as(&store, "w", report_of("w", "NodeWorkload/default/every", said)).unwrap()).unwrap();
        assert_eq!(taken["containers"], json!([unit(3, json!({}))]));
        // A Workload that says a `state` would have its ready replicas counted by no one.
        let stated = json!({ "state": "succeeded", "containers": [unit(0, json!({}))] });
        assert!(try_as(&store, "w", report_of("w", "Workload/default/web", stated)).is_err());
        // A unit that says which node runs it, or anything else a unit does not say today.
        let elsewhere = json!({ "containers": [unit(0, json!({ "node": "a" }))] });
        assert!(try_as(&store, "w", report_of("w", "Workload/default/web", elsewhere)).is_err());
    }

    /// Whether a unit keeps the node's users (`hostUsers`, where kithd is root) is the node's to say.
    #[test]
    fn a_unit_says_whether_it_keeps_the_nodes_users() {
        let store = store();
        let said = json!({ "containers": [unit(0, json!({ "hostUsers": false }))] });
        let taken = reported(try_as(&store, "w", report_of("w", "Workload/default/web", said)).unwrap()).unwrap();
        assert_eq!(taken["containers"], json!([unit(0, json!({ "hostUsers": false }))]));
    }

    /// Which generation of a replica a unit is (`gen`: the one a rolling update started beside the
    /// old) is the node's to say of its own unit.
    #[test]
    fn a_unit_says_which_generation_of_its_replica_it_is() {
        let store = store();
        let said = json!({ "containers": [unit(0, json!({ "gen": 1 }))] });
        let taken = reported(try_as(&store, "w", report_of("w", "Workload/default/web", said)).unwrap()).unwrap();
        assert_eq!(taken["containers"], json!([unit(0, json!({ "gen": 1 }))]));
    }

    #[test]
    fn a_blobs_bytes_go_to_a_worker_only_where_something_on_it_names_them() {
        let mut store = store();
        let image = json!({ "digest": "sha256:0", "blobs": { "0": OWN } });
        store.set_status("Image/default/packed", Some(image)).unwrap();
        // The Image of a Volume that is on it; the backup of one that is not.
        assert!(may_fetch(&store, "w", OWN));
        assert!(!may_fetch(&store, "w", OTHERS));
        assert!(!may_fetch(&store, "w-b", OWN));
        // Run by a template placed on it: by that worker, and by no other.
        let runs: Resource = serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Workload", "metadata": { "name": "runs" },
            "spec": { "template": { "containers": [{ "name": "run", "image": "localhost:5000/default/packed:1" }] } },
        }))
        .unwrap();
        store.apply(runs).unwrap();
        assert!(!may_fetch(&store, "w-b", OWN));
        store
            .set_status("Workload/default/runs", Some(json!({ "nodes": { "0": "w-b" } })))
            .unwrap();
        assert!(may_fetch(&store, "w-b", OWN));
        // A name it has only heard: no status names it.
        assert!(!may_fetch(&store, "w", &"3".repeat(62)));
        for (image, named) in [
            ("localhost:5000/default/packed", true),
            ("127.0.0.1:5000/default/packed@sha256:00", true),
            ("localhost:5000/default/packed:1", true),
            ("localhost:5000/other/packed:1", false),
            ("localhost:5000/default/packed-more:1", false),
            ("registry.example:5000/default/packed:1", false),
            ("default/packed", false),
        ] {
            assert_eq!(names_image(image, "default/packed"), named, "{image}");
        }
    }

    #[test]
    fn a_units_address_is_in_its_nodes_part_of_the_mesh() {
        let store = store();
        let prefix = kith_mesh::prefix(b"a cluster");
        let mut own = kith_mesh::node_net(prefix, "w").segments();
        own[7] = 5;
        let own = Ipv6Addr::from(own).to_string();
        let said = |address: &str| json!({ "containers": [unit(0, json!({ "address": address }))] });
        assert!(try_as(&store, "w", report_of("w", "Workload/default/web", said(&own))).is_ok());
        let others = kith_mesh::node_address(prefix, "a").to_string();
        for forged in [others.as_str(), "::1", "10.0.0.1", "not an address"] {
            let refused = try_as(&store, "w", report_of("w", "Workload/default/web", said(forged)));
            assert!(refused.is_err(), "{forged}");
        }
    }

    #[test]
    fn a_worker_can_only_echo_the_admins_device_labels() {
        let mut store = store();
        let mut device: Resource = serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Device",
            "metadata": { "name": "w-gpu-card0", "labels": { DISCOVERED: "true", "kith.dev/node": "w", "rack": "east" } },
            "spec": { "node": "w", "class": "gpu", "path": "/dev/dri/card0" },
        })).unwrap();
        let ask = |store: &Store, device: &Resource| {
            try_as(
                store,
                "w",
                Command::Apply {
                    resources: vec![device.clone()],
                    at: 0,
                },
            )
            .is_ok()
        };
        assert!(!ask(&store, &device));
        store.apply(device.clone()).unwrap();
        device.metadata.labels.insert("driver".into(), "amdgpu".into());
        assert!(ask(&store, &device));
        device.metadata.labels.insert("rack".into(), "west".into());
        assert!(!ask(&store, &device));
        device.metadata.labels.remove("rack");
        assert!(!ask(&store, &device));
    }

    #[test]
    fn a_namespaces_label_is_an_admins_and_a_worker_keeps_the_one_it_has() {
        let mut store = store();
        let device = |name: &str, namespaces: Option<&str>| -> Resource {
            let mut labels = json!({ DISCOVERED: "true", "kith.dev/node": "w" });
            if let Some(namespaces) = namespaces {
                labels["kith.dev/namespaces"] = namespaces.into();
            }
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Device",
                "metadata": { "name": name, "labels": labels },
                "spec": { "node": "w", "class": "gpu", "path": "/dev/dri/card0" },
            }))
            .unwrap()
        };
        let seat = |name: &str, namespaces: Option<&str>| -> Resource {
            let mut labels = json!({ DISCOVERED: "true", "kith.dev/node": "w" });
            if let Some(namespaces) = namespaces {
                labels["kith.dev/namespaces"] = namespaces.into();
            }
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Seat",
                "metadata": { "name": name, "labels": labels },
                "spec": { "node": "w", "devices": ["w-gpu-card0"] },
            }))
            .unwrap()
        };
        let apply = |resource: Resource| Command::Apply {
            resources: vec![resource],
            at: 0,
        };
        // An admin gave the GPU and the Seat the label: the store holds it.
        store.apply(device("w-gpu-card0", Some("ops"))).unwrap();
        store.apply(seat("w-seat0", Some("ops"))).unwrap();
        // This node's discovery writes them back with the label they have: kept.
        assert!(try_as(&store, "w", apply(device("w-gpu-card0", Some("ops")))).is_ok());
        assert!(try_as(&store, "w", apply(seat("w-seat0", Some("ops")))).is_ok());
        // Changed, or taken away, by the worker: refused.
        assert!(try_as(&store, "w", apply(device("w-gpu-card0", Some("dev")))).is_err());
        assert!(try_as(&store, "w", apply(device("w-gpu-card0", None))).is_err());
        assert!(try_as(&store, "w", apply(seat("w-seat0", None))).is_err());
        // Added by the worker, to a Device or Seat that has none: refused, too.
        assert!(try_as(&store, "w", apply(device("w-gpu-card1", Some("ops")))).is_err());
        assert!(try_as(&store, "w", apply(seat("w-seat1", Some("ops")))).is_err());
        // Without the label, a worker's own Device is as it was.
        assert!(try_as(&store, "w", apply(device("w-gpu-card1", None))).is_ok());
    }

    /// A worker deletes none of its Devices that carry the label, and changes the class of none
    /// of its live Devices: what an admin gave a Device, and what a claim's selector reads, is kept.
    #[test]
    fn a_worker_neither_deletes_a_labelled_device_nor_changes_a_live_devices_class() {
        let mut store = store();
        let device = |name: &str, class: &str, labelled: bool| -> Resource {
            let mut labels = json!({ DISCOVERED: "true", "kith.dev/node": "w", "class": class });
            if labelled {
                labels["kith.dev/namespaces"] = "ops".into();
            }
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Device",
                "metadata": { "name": name, "labels": labels },
                "spec": { "node": "w", "class": class, "path": "/dev/dri/card0" },
            }))
            .unwrap()
        };
        let apply = |resource: Resource| Command::Apply {
            resources: vec![resource],
            at: 0,
        };
        let delete = |key: &str| Command::Delete { key: key.into() };
        store.apply(device("w-gpu-card0", "gpu", true)).unwrap();
        store.apply(device("w-gpu-card1", "gpu", false)).unwrap();
        // Its labelled Device is not the worker's to delete; its unlabelled one is.
        assert!(try_as(&store, "w", delete("Device/w-gpu-card0")).is_err());
        assert!(try_as(&store, "w", delete("Device/w-gpu-card1")).is_ok());
        // A live Device keeps its class, whatever its label says (the two are written together).
        assert!(try_as(&store, "w", apply(device("w-gpu-card1", "display", false))).is_err());
        assert!(try_as(&store, "w", apply(device("w-gpu-card0", "display", true))).is_err());
        assert!(try_as(&store, "w", apply(device("w-gpu-card1", "gpu", false))).is_ok());
        // A Device the store does not have yet may be of any class its node finds.
        assert!(try_as(&store, "w", apply(device("w-gpu-card2", "display", false))).is_ok());
    }

    #[test]
    fn devices_and_seats_are_held_to_their_node_not_their_name() {
        let mut store = store();
        let device = |name: &str, node: &str| -> Resource {
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Device",
                "metadata": { "name": name, "labels": { DISCOVERED: "true", "kith.dev/node": node } },
                "spec": { "node": node, "class": "gpu", "path": "/dev/dri/card0" },
            }))
            .unwrap()
        };
        let apply = |device: Resource| Command::Apply {
            resources: vec![device],
            at: 0,
        };
        assert!(try_as(&store, "w", apply(device("w-gpu-card0", "w"))).is_ok());
        // Another node's name in the spec, whatever the Device is called.
        assert!(try_as(&store, "w", apply(device("w-gpu-card0", "w-b"))).is_err());
        // Over another node's Device: `w` is the start of `w-b`'s name.
        store.apply(device("w-b-gpu-card0", "w-b")).unwrap();
        assert!(try_as(&store, "w", apply(device("w-b-gpu-card0", "w"))).is_err());
        // Under a name another node's discovery would give: node `a` would then leave its own out.
        assert!(try_as(&store, "w", apply(device("a-gpu-card0", "w"))).is_err());
        // With a label discovery does not write, or one that says another node or class: a
        // claim's selector would then come to this node's Device beside the one it was for.
        let labelled = |label: &str, value: &str| {
            let mut device = device("w-gpu-card1", "w");
            device.metadata.labels.insert(label.into(), value.into());
            apply(device)
        };
        assert!(try_as(&store, "w", labelled("vram", "17163091968")).is_ok());
        assert!(try_as(&store, "w", labelled("class", "gpu")).is_ok());
        assert!(try_as(&store, "w", labelled("room", "office")).is_err());
        assert!(try_as(&store, "w", labelled("kith.dev/node", "a")).is_err());
        assert!(try_as(&store, "w", labelled("class", "display")).is_err());
        let seat = |name: &str| -> Resource {
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Seat",
                "metadata": { "name": name, "labels": { DISCOVERED: "true", "kith.dev/node": "w" } },
                "spec": { "node": "w", "devices": ["w-gpu-card0"] },
            }))
            .unwrap()
        };
        assert!(try_as(&store, "w", apply(seat("w-seat0"))).is_ok());
        assert!(try_as(&store, "w", apply(seat("a-seat0"))).is_err());
        // (A node whose name is long has its Devices' names cut: they start as its name does.)
        let long = "n".repeat(60);
        let cut = format!("{long}-gp");
        store.apply(serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": long }, "spec": { "trust": "worker" },
        })).unwrap()).unwrap();
        assert!(try_as(&store, &long, apply(device(&cut, &long))).is_ok());
        assert!(
            try_as(
                &store,
                "w",
                Command::Delete {
                    key: "Device/w-b-gpu-card0".into()
                }
            )
            .is_err()
        );
        assert!(
            try_as(
                &store,
                "w-b",
                Command::Delete {
                    key: "Device/w-b-gpu-card0".into()
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn seat_sockets_of_a_discovered_seat_are_the_admins_to_choose() {
        let mut store = store();
        let seat = |socket: Option<&str>| {
            let mut resource: Resource = serde_json::from_value(json!({
                "apiVersion":"kith.dev/v1","kind":"Seat",
                "metadata":{"name":"w-seat0","labels":{DISCOVERED:"true"}},
                "spec":{"node":"w","devices":[]}
            }))
            .unwrap();
            if let Some(name) = socket {
                resource.spec["wayland"] = json!(name);
            }
            resource
        };
        let change = |store: &Store, socket| {
            try_as(
                store,
                "w",
                Command::Apply {
                    resources: vec![seat(socket)],
                    at: 0,
                },
            )
        };
        assert!(change(&store, None).is_ok());
        assert!(change(&store, Some("app")).is_err());
        store.apply(seat(Some("desk"))).unwrap();
        assert!(change(&store, Some("desk")).is_ok());
        assert!(change(&store, Some("app")).is_err());
        assert!(change(&store, None).is_err());
    }

    /// A discovered name is the node's with the longest name that starts it: `w` cannot make
    /// `w-b`'s Device or Seat before `w-b` does (it would then skip its own).
    #[test]
    fn longest_name_has_a_discovered_name_and_a_shorter_one_is_refused() {
        let mut store = store();
        let node = |name: &str| -> Resource {
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": name }, "spec": { "trust": "worker" },
            }))
            .unwrap()
        };
        let made = |kind: &str, name: &str, by: &str| -> Command {
            let spec = match kind {
                "Seat" => json!({ "node": by, "devices": [] }),
                _ => json!({ "node": by, "class": "gpu", "path": "/dev/dri/card0" }),
            };
            let resource = json!({
                "apiVersion": "kith.dev/v1", "kind": kind,
                "metadata": { "name": name, "labels": { DISCOVERED: "true", "kith.dev/node": by } },
                "spec": spec,
            });
            Command::Apply {
                resources: vec![serde_json::from_value(resource).unwrap()],
                at: 0,
            }
        };
        let (long_a, long_b) = (format!("{}aaa", "n".repeat(57)), format!("{}bbb", "n".repeat(57)));
        for name in ["w-b", "w-b-x", "w-b-x-y", &long_a, &long_b] {
            store.apply(node(name)).unwrap();
        }
        // Its own, as before.
        assert!(try_as(&store, "w", made("Device", "w-gpu-card0", "w")).is_ok());
        assert!(try_as(&store, "w-b", made("Device", "w-b-gpu-card0", "w-b")).is_ok());
        // Another node's, though it starts as this node's do: refused, naming both.
        for (kind, name) in [("Device", "w-b-gpu-card0"), ("Seat", "w-b-seat0")] {
            let why = try_as(&store, "w", made(kind, name, "w")).unwrap_err();
            assert!(why.contains("w-b") && why.contains("longest name"), "{why}");
        }
        assert!(try_as(&store, "w-b-x", made("Device", "w-b-x-y-gpu-card0", "w-b-x")).is_err());
        assert!(try_as(&store, "w-b-x-y", made("Device", "w-b-x-y-gpu-card0", "w-b-x-y")).is_ok());
        assert!(try_as(&store, "w-b", made("Seat", "w-b-x-seat0", "w-b")).is_err());
        // Two long names cut to one stem: the name is both's (the first to make it keeps it).
        let seat = format!("{}-seat0", "n".repeat(57));
        assert!(try_as(&store, &long_a, made("Seat", &seat, &long_a)).is_ok());
        assert!(try_as(&store, &long_b, made("Seat", &seat, &long_b)).is_ok());
        // (Not where the whole of one's name starts it.)
        let cut = format!("{long_a}-gp");
        assert!(try_as(&store, &long_a, made("Device", &cut, &long_a)).is_ok());
        assert!(try_as(&store, &long_b, made("Device", &cut, &long_b)).is_err());
    }

    #[test]
    fn a_blob_is_one_the_worker_made_and_no_one_elses() {
        let mut store = store();
        store.apply(blob("default", OTHERS, None)).unwrap();
        let apply = |blob: Resource| Command::Apply {
            resources: vec![blob],
            at: 0,
        };
        // A new one, for a backup of its own Volume: the control node writes whose it is.
        let Command::Apply { resources, .. } = try_as(&store, "w", apply(blob("default", OWN, Some("a")))).unwrap()
        else {
            panic!("an apply")
        };
        assert_eq!(resources[0].metadata.annotations[MADE_ON], "w");
        // Only a maker's name is the mark: an image's passes, a person's own word does not.
        let by = |who: &str| {
            let mut blob = blob("default", OWN, Some("a"));
            blob.metadata.annotations.insert(MADE_BY.into(), who.into());
            apply(blob)
        };
        assert!(try_as(&store, "w", by(IMAGE)).is_ok());
        assert!(try_as(&store, "w", by("mine")).is_err());
        // For a name a Blob has already, here or in any namespace; where it has no Volume.
        assert!(try_as(&store, "w", apply(blob("default", OTHERS, None))).is_err());
        assert!(try_as(&store, "w", apply(blob("other", OTHERS, None))).is_err());
        assert!(try_as(&store, "w-b", apply(blob("default", OWN, None))).is_err());
        // For a name the node that is asked still has a file of.
        let lingers = |name: &str| name == OWN;
        let who = Worker {
            name: "w",
            prefix: None,
            held: &lingers,
        };
        assert!(checked(&store, &who, apply(blob("default", OWN, None))).is_err());
        // Naming a Blob in its Backup's status: its own, not one it has heard of.
        store.apply(blob("default", OWN, Some("w"))).unwrap();
        let names =
            |blob: &str| json!({ "backups": [{ "at": 2, "size": 9, "blob": blob }], "message": null, "tried": null });
        assert!(try_as(&store, "w", patch_of("Backup/default/nightly", names(OWN))).is_ok());
        assert!(try_as(&store, "w", patch_of("Backup/default/nightly", names(OTHERS))).is_err());
        let image = json!({ "digest": "sha256:0", "size": 9, "blobs": { "0": OTHERS }, "of": "x", "message": null, "tried": null });
        assert!(try_as(&store, "w", patch_of("Image/default/packed", image)).is_err());
        // (That it failed is said on it all the same, so it is tried again later and not each round.)
        let failed = json!({ "message": "the blob is not one this node made", "tried": 9 });
        assert!(try_as(&store, "w", patch_of("Image/default/packed", failed)).is_ok());
        // The Backup of a Volume that is on another node.
        assert!(try_as(&store, "w", patch_of("Backup/default/theirs", names(OWN))).is_err());
        // Deleting: only one it made.
        assert!(
            try_as(
                &store,
                "w",
                Command::Delete {
                    key: format!("Blob/default/{OWN}")
                }
            )
            .is_ok()
        );
        assert!(
            try_as(
                &store,
                "w",
                Command::Delete {
                    key: format!("Blob/default/{OTHERS}")
                }
            )
            .is_err()
        );
        assert!(
            try_as(
                &store,
                "w-b",
                Command::Delete {
                    key: format!("Blob/default/{OWN}")
                }
            )
            .is_err()
        );
    }

    /// A Blob of a worker's own Backup gets more copies, where that Backup asks for at least that
    /// many: the same Blob with only a higher count. A lower count, a changed size or mark, a count
    /// nobody asks for and another node are refused.
    #[test]
    fn a_blob_gets_more_copies_where_its_backup_asks_for_them() {
        let mut store = store();
        let mut held = blob("default", OWN, Some("w"));
        held.spec["copies"] = 1.into();
        store.apply(held.clone()).unwrap();
        let raised = |held: &Resource, copies: u64| {
            let mut next = held.clone();
            next.spec["copies"] = copies.into();
            next
        };
        let apply = |blob: Resource| Command::Apply {
            resources: vec![blob],
            at: 0,
        };
        // The Backup asks for the default two: three is asked for by no one.
        let why = try_as(&store, "w", apply(raised(&held, 3))).unwrap_err();
        assert!(why.contains("copies"), "{why}");
        // Two is asked for: it is the Blob it was, with its marks as they were.
        let Command::Apply { resources, .. } = try_as(&store, "w", apply(raised(&held, 2))).unwrap() else {
            panic!("an apply")
        };
        assert_eq!(resources[0].metadata.annotations, held.metadata.annotations);
        assert_eq!(resources[0].spec["copies"], 2);
        store.apply(raised(&held, 2)).unwrap();
        held = raised(&held, 2);
        // The Backup asks for three now.
        let backup = Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: Backup\nmetadata: { name: nightly }\nspec: { volume: here, every: 1d, copies: 3 }\n",
        )
        .unwrap()
        .remove(0)
        .unwrap();
        store.apply(backup).unwrap();
        assert!(try_as(&store, "w", apply(raised(&held, 3))).is_ok());
        store.apply(raised(&held, 3)).unwrap();
        held = raised(&held, 3);
        // Lower than it holds, a changed size, a changed label, a dropped mark: all refused.
        assert!(try_as(&store, "w", apply(raised(&held, 2))).is_err());
        let mut bigger = raised(&held, 4);
        bigger.spec["size"] = 10.into();
        assert!(try_as(&store, "w", apply(bigger)).is_err());
        let mut labelled = raised(&held, 4);
        labelled.metadata.labels.insert("kith.dev/x".into(), "y".into());
        assert!(try_as(&store, "w", apply(labelled)).is_err());
        let mut unmarked = raised(&held, 4);
        unmarked.metadata.annotations.remove(MADE_ON);
        assert!(try_as(&store, "w", apply(unmarked)).is_err());
        // Four, which the Backup does not ask for; and the same count on a node that has no such Backup.
        assert!(try_as(&store, "w", apply(raised(&held, 4))).is_err());
        assert!(try_as(&store, "w-b", apply(raised(&held, 4))).is_err());
    }

    /// A new Blob, for bytes of a worker's own, asks for no more copies than an Image or Backup of its
    /// Volume on this node asks for: the limit on a raise holds for a creation too.
    #[test]
    fn a_new_blob_asks_for_no_more_copies_than_an_image_or_backup_here_asks_for() {
        let store = store();
        let name = format!("{:062x}", 0x70);
        let made = |copies: u64| {
            let mut blob = blob("default", &name, None);
            blob.spec["copies"] = copies.into();
            Command::Apply {
                resources: vec![blob],
                at: 0,
            }
        };
        let why = try_as(&store, "w", made(1000)).unwrap_err();
        assert!(why.contains("copies"), "{why}");
        assert!(try_as(&store, "w", made(2)).is_ok());
    }

    /// A Blob is raised for an Image or a Backup of its Volume on this node that asks for the
    /// copies, whichever kind made the Blob: all four pairs of maker and asker are admitted.
    #[test]
    fn a_blob_is_raised_for_an_image_or_a_backup_whichever_kind_made_it() {
        let askers = [
            (
                "Image",
                "kind: Image\nmetadata: { name: packed }\nspec: { volume: here, copies: 3 }\n",
            ),
            (
                "Backup",
                "kind: Backup\nmetadata: { name: nightly }\nspec: { volume: here, every: 1d, copies: 3 }\n",
            ),
        ];
        for (n, maker) in [IMAGE, BACKUP].into_iter().enumerate() {
            for (asker, source) in askers {
                let mut store = store();
                let name = format!("{:062x}", 0x40 + n);
                let mut held = blob("default", &name, Some("w"));
                held.metadata.annotations.insert(MADE_BY.into(), maker.into());
                held.spec["copies"] = 1.into();
                store.apply(held.clone()).unwrap();
                let asking = Resource::from_source(&format!("apiVersion: kith.dev/v1\n{source}"))
                    .unwrap()
                    .remove(0)
                    .unwrap();
                store.apply(asking).unwrap();
                let mut raised = held.clone();
                raised.spec["copies"] = 3.into();
                let admitted = try_as(
                    &store,
                    "w",
                    Command::Apply {
                        resources: vec![raised],
                        at: 0,
                    },
                );
                assert!(
                    admitted.is_ok(),
                    "made by {maker}, asked for by {asker}: {:?}",
                    admitted.as_ref().err()
                );
            }
        }
    }

    /// A raise is for the node that made the Blob, or an Image or Backup of a Volume on this node
    /// that lists it. Another node's Blob that nothing here lists is not raised, though a Backup
    /// here asks for the copies: a Blob listed only by another node's Volume is not this node's.
    #[test]
    fn a_blob_is_raised_only_by_the_node_that_made_it_or_a_listing_here() {
        let mut store = store();
        let name = format!("{:062x}", 0x50);
        let mut held = blob("default", &name, Some("w-b"));
        held.spec["copies"] = 1.into();
        store.apply(held.clone()).unwrap();
        let raised = |held: &Resource| {
            let mut next = held.clone();
            next.spec["copies"] = 3.into();
            next
        };
        let apply = |blob: Resource| Command::Apply {
            resources: vec![blob],
            at: 0,
        };
        let asking = Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: Backup\nmetadata: { name: nightly }\nspec: { volume: here, every: 1d, copies: 3 }\n",
        )
        .unwrap()
        .remove(0)
        .unwrap();
        store.apply(asking).unwrap();
        assert!(
            try_as(&store, "w", apply(raised(&held))).is_err(),
            "nothing here lists it"
        );
        // An Image of this node's Volume lists it: raised.
        store
            .set_status("Image/default/packed", Some(json!({ "blobs": { "0": name } })))
            .unwrap();
        assert!(try_as(&store, "w", apply(raised(&held))).is_ok());
        // Listed only by a Backup of another node's Volume (`theirs` lists OTHERS): not raised here.
        let mut others = blob("default", OTHERS, Some("w-b"));
        others.spec["copies"] = 1.into();
        store.apply(others.clone()).unwrap();
        assert!(
            try_as(&store, "w", apply(raised(&others))).is_err(),
            "listed by another node's Volume"
        );
    }

    /// T-1270: the target says `listening` once its incoming replica runs, and no other node does; the holder
    /// says nothing at `asked` but `listening` is not its phase to say.
    #[test]
    fn the_target_says_listening_once_its_incoming_replica_runs() {
        let mut store = store();
        let web = "Workload/default/web";
        let asked = json!({ "0": { "to": "a", "phase": "asked", "at": 1000, "spec": 1 } });
        store
            .set_status(
                web,
                Some(json!({ "nodes": { "0": "w" }, "replicas": 1, "migrations": asked })),
            )
            .unwrap();
        let listening = json!({ "migrations": { "0": { "to": "a", "phase": "listening", "at": 1000, "spec": 1 } } });
        // Before every member takes the word of a node on it, none may say it: a member of an older
        // build would refuse the entry that this one applies.
        assert!(try_as(&store, "a", patch_of(web, listening.clone())).is_err());
        store.mark_fields();
        // Or that it cannot take it, and why (its hypervisor did not start).
        let cannot = json!({ "0": { "to": "a", "phase": "failed", "at": 1000, "spec": 1, "reason": "no qemu" } });
        for (node, may) in [("a", true), ("w", false), ("b", false)] {
            let said = try_as(&store, node, patch_of(web, json!({ "migrations": cannot })));
            assert_eq!(said.is_ok(), may, "{node}");
        }
        assert!(
            try_as(&store, "a", patch_of(web, listening.clone())).is_ok(),
            "the target says listening"
        );
        assert!(
            try_as(&store, "w", patch_of(web, listening.clone())).is_err(),
            "the holder does not say it"
        );
        assert!(
            try_as(&store, "b", patch_of(web, listening)).is_err(),
            "nor does another node"
        );
        let streaming = json!({ "migrations": { "0": { "to": "a", "phase": "streaming", "at": 1000, "spec": 1 } } });
        assert!(
            try_as(&store, "a", patch_of(web, streaming)).is_err(),
            "asked goes to listening first"
        );
    }

    #[test]
    fn a_node_says_its_replicas_migrate_phase_and_nothing_else() {
        let mut store = store();
        let web = "Workload/default/web";
        let record = |phase: &str| json!({ "to": "a", "phase": phase, "at": 1000, "spec": 1 });
        // Replica 0 is w's, moving to a; replica 1 is a's, moving to w.
        let moving = json!({ "nodes": { "0": "w", "1": "a" }, "replicas": 2, "migrations": {
            "0": record("listening"),
            "1": { "to": "w", "phase": "listening", "at": 1000, "spec": 1 },
        } });
        let base = moving["migrations"].as_object().unwrap().clone();
        store.set_status(web, Some(moving)).unwrap();
        store.mark_fields();
        // A node's write is the whole `migrations` map (a patch replaces the field): its changes laid over `base`.
        let says = |node: &str, changes: Value| {
            let mut whole = base.clone();
            whole.extend(changes.as_object().unwrap().clone());
            try_as(&store, node, patch_of(web, json!({ "migrations": whole })))
        };
        // The holder moves its replica's phase on, one replica at a time, with `to`, `at` and `spec` as they were.
        assert!(says("w", json!({ "0": record("streaming") })).is_ok());
        assert!(
            says("a", json!({ "1": record("streaming") })).is_err(),
            "the replica's `to` is w"
        );
        assert!(
            says(
                "a",
                json!({ "1": { "to": "w", "phase": "streaming", "at": 1000, "spec": 1 } })
            )
            .is_ok()
        );
        assert!(
            says("w", json!({ "0": record("completed") })).is_err(),
            "completed comes after streaming"
        );
        assert!(
            says(
                "w",
                json!({ "0": { "to": "w", "phase": "streaming", "at": 1000, "spec": 1 } })
            )
            .is_err()
        );
        assert!(
            says(
                "w",
                json!({ "0": { "to": "a", "phase": "streaming", "at": 9, "spec": 1 } })
            )
            .is_err()
        );
        assert!(says("w", json!({ "0": { "to": "a", "phase": "streaming", "at": 1000 } })).is_err());
        assert!(says("w", json!({ "0": record("streaming"), "1": record("streaming") })).is_err());
        assert!(
            try_as(
                &store,
                "w",
                patch_of(web, json!({ "migrations": { "0": record("streaming") } }))
            )
            .is_err(),
            "a node does not drop a record"
        );
        assert!(
            says("w", json!({ "2": record("streaming") })).is_err(),
            "no node holds replica 2"
        );
        assert!(
            says("a", json!({ "0": record("failed") })).is_err(),
            "replica 0 is w's to say"
        );
        // A failure says why, in at most 1 KiB of plain text, and no other phase carries a reason.
        let failed =
            |why: Value| json!({ "0": { "to": "a", "phase": "failed", "at": 1000, "spec": 1, "reason": why } });
        assert!(says("w", failed(json!("boom"))).is_ok());
        assert!(
            says(
                "w",
                json!({ "0": { "to": "a", "phase": "failed", "at": 1000, "spec": 1 } })
            )
            .is_err()
        );
        assert!(says("w", failed(json!("x".repeat(1025)))).is_err());
        assert!(says("w", failed(json!("a\nb"))).is_err());
        assert!(
            says(
                "w",
                json!({ "0": { "to": "a", "phase": "streaming", "at": 1000, "spec": 1, "reason": "no" } })
            )
            .is_err()
        );
        // Its status is written alone: other fields of the Workload are not a node's to write here.
        assert!(
            try_as(
                &store,
                "w",
                patch_of(
                    web,
                    json!({ "migrations": { "0": record("streaming") }, "replicas": 3 })
                )
            )
            .is_err()
        );
    }

    /// What came of the machine is the target's word: that it runs, once it is its own, or that it cannot, at any
    /// point before. The source says how its stream went, and nothing once it is switched.
    #[test]
    fn the_target_says_that_a_moved_machine_runs_or_cannot() {
        let mut store = store();
        store.mark_fields();
        let web = "Workload/default/web";
        let record = |phase: &str| {
            let mut record = json!({ "to": "a", "phase": phase, "at": 1000, "spec": 1 });
            if phase == "failed" {
                record["reason"] = "boom".into();
            }
            record
        };
        // (The node that holds it, the phase, who says what: the target a, the source w, and b, neither.)
        for (held, was, said, may) in [
            ("w", "asked", "failed", "a"),
            ("w", "listening", "failed", "a w"),
            ("w", "streaming", "failed", "a w"),
            ("w", "streaming", "running", ""),
            ("w", "completed", "failed", "a"),
            ("w", "completed", "running", ""),
            ("a", "starting", "running", "a"),
            ("a", "starting", "failed", "a"),
            ("a", "starting", "completed", ""),
            ("a", "running", "failed", ""),
        ] {
            let (mut before, mut after) = (record(was), record(said));
            if held == "a" {
                (before["from"], after["from"]) = ("w".into(), "w".into());
            }
            let status = json!({ "nodes": { "0": held }, "replicas": 1, "migrations": { "0": before } });
            store.set_status(web, Some(status)).unwrap();
            for node in ["a", "w", "b"] {
                let says =
                    |record: &Value| try_as(&store, node, patch_of(web, json!({ "migrations": { "0": record } })));
                assert_eq!(says(&after).is_ok(), may.contains(node), "{node}: {was}, then {said}");
                // Where it came from is the leader's to say.
                let mut other = after.clone();
                other["from"] = "b".into();
                assert!(says(&other).is_err());
            }
        }
    }

    #[test]
    fn who_holds_a_blob_and_when_a_replica_synced_is_each_nodes_own_word() {
        let mut store = store();
        store.apply(blob("default", OTHERS, None)).unwrap();
        let key = format!("Blob/default/{OTHERS}");
        store.set_status(&key, Some(json!({ "nodes": ["a"] }))).unwrap();
        assert!(try_as(&store, "w", patch_of(&key, json!({ "nodes": ["a", "w"] }))).is_ok());
        // Taking a control node's name out (it would be fetched again), or putting one in
        // (a node that should hold it would be believed to).
        assert!(try_as(&store, "w", patch_of(&key, json!({ "nodes": ["w"] }))).is_err());
        assert!(try_as(&store, "w", patch_of(&key, json!({ "nodes": ["a", "w", "w-b"] }))).is_err());
        assert!(try_as(&store, "w", patch_of(&key, json!({ "nodes": ["a"], "size": 1 }))).is_err());
        // Its own time as a replica; not another's, and not of a Volume it is no replica of.
        let kept = "Volume/default/kept";
        assert!(try_as(&store, "w", patch_of(kept, json!({ "synced": { "w": 200 } }))).is_ok());
        assert!(try_as(&store, "w", patch_of(kept, json!({ "synced": { "w": 200, "a": 900 } }))).is_err());
        assert!(try_as(&store, "w", patch_of(kept, json!({ "primary": "w" }))).is_err());
        assert!(
            try_as(
                &store,
                "w-b",
                patch_of(kept, json!({ "synced": { "w": 100, "w-b": 200 } }))
            )
            .is_err()
        );
        // The same, as the node's own field: a time, alone, and its own.
        assert!(try_as(&store, "w", patch_of(kept, json!({ "synced-w": 200 }))).is_ok());
        assert!(try_as(&store, "w", patch_of(kept, json!({ "synced-w": "late" }))).is_err());
        assert!(try_as(&store, "w", patch_of(kept, json!({ "synced-a": 900 }))).is_err());
        assert!(try_as(&store, "w", patch_of(kept, json!({ "synced-w": 200, "primary": "w" }))).is_err());
        assert!(try_as(&store, "w-b", patch_of(kept, json!({ "synced-w-b": 200 }))).is_err());
    }

    /// A worker's copy answers a drain's ask in one Patch with its time: that it is current for the
    /// very ask made of it, or that it failed. Not another worker's, not an older ask's.
    #[test]
    fn a_worker_copy_answers_the_handover_asked_of_it() {
        let mut store = store();
        let kept = "Volume/default/kept";
        let asked = json!({ "primary": "a", "replicas": ["w"], "synced": { "w": 100 },
            "handover": { "to": "w", "at": 1000 } });
        store.set_status(kept, Some(asked)).unwrap();
        let done = json!({ "to": "w", "at": 1000 });
        assert!(
            try_as(
                &store,
                "w",
                patch_of(kept, json!({ "synced-w": 200, "handover-done": done }))
            )
            .is_ok()
        );
        let error = |to: &str, at: u64| json!({ "handover-error": { "to": to, "at": at, "why": "no" } });
        assert!(try_as(&store, "w", patch_of(kept, error("w", 1000))).is_ok());
        // Not a late error of an ask gone (it would end the one made since), not another node's.
        assert!(try_as(&store, "w", patch_of(kept, error("w", 999))).is_err());
        assert!(try_as(&store, "w", patch_of(kept, error("w-b", 1000))).is_err());
        let long = json!({ "handover-error": { "to": "w", "at": 1000, "why": "x".repeat(1025) } });
        assert!(try_as(&store, "w", patch_of(kept, long)).is_err());
        let extra = json!({ "handover-error": { "to": "w", "at": 1000, "why": "no", "more": 1 } });
        assert!(try_as(&store, "w", patch_of(kept, extra)).is_err());
        // Not an older ask's answer, not another node's, not a time that is not its own.
        let old = json!({ "to": "w", "at": 999 });
        assert!(
            try_as(
                &store,
                "w",
                patch_of(kept, json!({ "synced-w": 200, "handover-done": old }))
            )
            .is_err()
        );
        let other = json!({ "to": "w-b", "at": 1000 });
        assert!(
            try_as(
                &store,
                "w",
                patch_of(kept, json!({ "synced-w": 200, "handover-done": other }))
            )
            .is_err()
        );
        assert!(try_as(&store, "w-b", patch_of(kept, error("w", 1000))).is_err());
        assert!(try_as(&store, "w-b", patch_of(kept, error("w-b", 1000))).is_err());
        assert!(
            try_as(
                &store,
                "w",
                patch_of(kept, json!({ "handover-done": done, "primary": "w" }))
            )
            .is_err()
        );
        assert!(try_as(&store, "w", patch_of(kept, json!({ "handover-error": 3 }))).is_err());
        assert!(try_as(&store, "w", patch_of(kept, json!({ "handover-error": "no" }))).is_err());
        // Nothing is asked of it: no answer.
        store
            .set_status(kept, Some(json!({ "primary": "a", "replicas": ["w"] })))
            .unwrap();
        assert!(try_as(&store, "w", patch_of(kept, json!({ "handover-done": done }))).is_err());
    }

    #[test]
    fn a_node_key_is_given_once_and_its_lock_is_not_the_nodes_to_lift() {
        let mut store = store();
        let key = |name: &str, spec: Value| -> Resource {
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "NodeKey", "metadata": { "name": name }, "spec": spec,
            }))
            .unwrap()
        };
        let apply = |key: Resource| Command::Apply {
            resources: vec![key],
            at: 0,
        };
        let held = json!({ "id": "00", "wrapped": "11" });
        assert!(try_as(&store, "w", apply(key("w", held.clone()))).is_ok());
        assert!(try_as(&store, "w", apply(key("a", held.clone()))).is_err());
        // Locked by its owner: the node cannot put a key that is not locked in its place.
        let mut locked = held.clone();
        locked["locked"] = true.into();
        store.apply(key("w", locked)).unwrap();
        assert!(try_as(&store, "w", apply(key("w", held))).is_err());
        let sealed = Command::Status {
            statuses: vec![("NodeKey/w".into(), Some(json!({ "sealed": true })))],
        };
        assert!(try_as(&store, "w", sealed.clone()).is_ok());
        assert!(try_as(&store, "w-b", sealed).is_err());
        // Every flag crypt.rs's sealed_status says (a PIN's too: the VM test --test tpm found it refused, T-1180).
        let said = json!({ "sealed": false, "passphrase": true, "pin": true, "recoverySeen": true, "duress": true, "duressAll": true });
        let all = Command::Status {
            statuses: vec![("NodeKey/w".into(), Some(said))],
        };
        assert!(try_as(&store, "w", all).is_ok());
    }

    /// A Job with `completions: 3` is placed as one unit, on `w` (`nodes` says {"0": "w"}): every run
    /// `w` reports below `completions` is kept, since each run of a Job is the one node's to say
    /// (runs 1 and 2 were dropped, and the report was sent again on every pass). A run past
    /// `completions` is not kept.
    #[test]
    fn a_job_keeps_every_run_its_node_reports_below_its_completions() {
        let mut store = store();
        let job: Resource = serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Job", "metadata": { "name": "many" },
            "spec": { "completions": 3, "template": { "containers": [{ "name": "run", "image": "img" }] } },
        }))
        .unwrap();
        store.apply(job).unwrap();
        store
            .set_status(
                "Job/default/many",
                Some(json!({ "nodes": { "0": "w" }, "state": "running" })),
            )
            .unwrap();
        let said = json!({
            "state": "running",
            "containers": [unit(0, json!({})), unit(1, json!({})), unit(2, json!({})), unit(3, json!({}))],
        });
        let taken = reported(try_as(&store, "w", report_of("w", "Job/default/many", said)).unwrap()).unwrap();
        assert_eq!(
            taken["containers"],
            json!([unit(0, json!({})), unit(1, json!({})), unit(2, json!({}))])
        );
    }

    /// The kinds a worker may write, by any of its five write handlers (`WRITES`), and no other
    /// kind: for every kind kith knows that is not in `WRITES`, each handler (patch, status, report,
    /// apply, delete), reached through admission (`checked`), refuses a write of a resource of that
    /// kind the store holds (T-1410).
    #[test]
    fn a_worker_writes_no_kind_outside_writes_by_any_of_its_handlers() {
        let mut missing = Vec::new();
        for info in kith_api::KINDS.iter().filter(|info| !WRITES.contains(&info.kind)) {
            let metadata = match info.namespaced {
                true => json!({ "name": "x", "namespace": "default" }),
                false => json!({ "name": "x" }),
            };
            let shaped = json!({
                "apiVersion": "kith.dev/v1", "kind": info.kind, "metadata": metadata, "spec": {},
            });
            let resource: Resource = serde_json::from_value(shaped).unwrap();
            let key = resource.key();
            // (Held as given, as a view keeps what the leader checked: a kind's spec needs no more than
            // a valid one here.)
            let mut store = Store::default();
            store.put(resource.clone());
            if store.get(&key).is_none() {
                missing.push(info.kind);
                continue;
            }
            let commands = [
                Command::Patch {
                    statuses: vec![(key.clone(), Map::from_iter([("state".to_string(), json!("x"))]))],
                },
                Command::Status {
                    statuses: vec![(key.clone(), Some(json!({ "state": "x" })))],
                },
                Command::Report {
                    node: "w".into(),
                    statuses: vec![(key.clone(), Some(json!({ "containers": [] })))],
                },
                Command::Apply {
                    resources: vec![resource],
                    at: 0,
                },
                Command::Delete { key: key.clone() },
            ];
            for command in commands {
                let said = format!("{command:?}");
                assert!(try_as(&store, "w", command).is_err(), "{}: {said}", info.kind);
            }
        }
        assert!(
            missing.is_empty(),
            "kinds the store holds no test resource of: {missing:#?}"
        );
    }
}
