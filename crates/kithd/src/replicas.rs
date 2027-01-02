//! Copies of a volume on other nodes, one of which takes over when its node is lost.
//!
//! GET  /v1/volume-copy/NS/NAME[?have=HASH]  the volume as a tar, or 304      nodes only
//! POST /v1/volume-copy/NS/NAME?have=HASH    what changed since HASH, or 304  nodes only
//!
//! A Volume with `replicas: N` is on N nodes: the one that has it now (`status.primary`,
//! its `spec.node` to begin with) and N-1 the leader picks (`status.replicas`). Every
//! `sync` (5m unless said) each replica asks the primary for an archive of the directory,
//! unpacks it beside its own copy and puts it in its place, and writes when in its own
//! field of the status, `synced-NODE` (the whole `synced` object is what an older kithd wrote,
//! and is read still). When the primary is not heard from for as long as a lost node's
//! workloads wait (`--lost-after`), the leader makes the replica that synced last the
//! primary: workloads that mount the volume are placed there, on the copy as it was then.
//!
//! What was written after the last sync is not on the replica: a failover loses it.
//
// ponytail: each sync reads the whole volume on the primary, and when anything changed the
// replica reads its whole copy too; only what changed is sent (see `delta.rs`). A
// filesystem's snapshots would spare the reading, where there is one that has them.

use crate::Shared;
use crate::backups::Destination;
use crate::blobs::Incoming;
use crate::cluster::Peer;
use crate::volumes::Dir;
use axum::extract::{ConnectInfo, Path as UrlPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use kith_api::store::Store;
use kith_store::Command;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Where a copy is made to be sent, while it is: a transit directory of the sync state.
fn sending(state: &Path) -> PathBuf {
    state.join(COPIES).join(".sending")
}

/// Where a copy is received into, while it is: a transit directory of the sync state.
fn receiving(state: &Path) -> PathBuf {
    state.join(COPIES).join(".receiving")
}

/// The status field that names the Volume's primary epoch: new each time the primary changes.
pub const EPOCH: &str = "primary-epoch";
/// The handover fields of a Volume's status: an admin's request (`kith volume move`), the ask of the
/// copy (a drain's too), its answer, and its error. The leader works handovers out while any is there.
pub const HANDOVER: [&str; 4] = ["move", "handover", "handover-done", "handover-error"];
/// What a Volume's status says of its copies (kept when the rest of it is worked out again).
/// (`handover*`: a drain's request that a copy take the Volume over, and its answer: see
/// [`handover_writes`].)
const FIELDS: &[&str] = &[
    "primary",
    EPOCH,
    "replicas",
    "synced",
    "handover",
    "handover-done",
    "handover-error",
    "move",
    "move-error",
    SHORTFALL,
];

/// A new primary epoch for `primary`: its name and the time now, which no earlier epoch of the
/// Volume has.
fn epoch(primary: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{primary}-{nanos}")
}
/// How long the node asked to take a Volume over has to say its copy is current: one transfer
/// (a sync's request is given 600 s, and says so when it fails), as it is asked for one Volume at
/// a time and its asks go before its other syncs.
const HANDOVER_WAIT: u64 = 900;
/// How long a Volume whose handover failed `failures` times in a row is left before the leader asks
/// again: 60 s, 5 min, 25 min, then 30 min (one that cannot succeed, such as data above the
/// Volume's `size`, is tried twice an hour, not for ever at once). It starts over once it works.
pub fn retry_after(failures: u32) -> Duration {
    // (Past the fourth the limit holds, so the power stays small whatever the count.)
    Duration::from_secs(
        60u64
            .saturating_mul(5u64.saturating_pow(failures.saturating_sub(1).min(4)))
            .min(1800),
    )
}
/// A node's word that the ask `to`/`at` failed: the ask itself, so that a late word of an ask long
/// gone is known for what it is; `why` is cut at 1 KiB.
pub fn handover_error(to: &str, at: u64, why: &str) -> Value {
    let end = (0..=1024.min(why.len()))
        .rev()
        .find(|&i| why.is_char_boundary(i))
        .unwrap_or(0);
    json!({ "to": to, "at": at, "why": &why[..end] })
}
/// How often a node looks at what it should bring up to date.
const ROUND: Duration = Duration::from_secs(5);
/// How often a copy is brought up to date, when the Volume does not say.
const SYNC: u64 = 300;
/// How long a copy is left after a try that failed: this, and twice as long each time, to the Volume's own `sync`.
/// (Often the primary has not read yet that it is one, or starts. One that can never succeed, a Volume past its
/// size say, comes to be tried no more often than by `sync`: each try may read and send all of it.)
const AGAIN: Duration = Duration::from_secs(10);
/// A primary that sends nothing for this long is given up on, for this time.
const QUIET: Duration = Duration::from_secs(30);

/// A replica's own field of the status: `synced-NODE`, when it last synced. One field a node,
/// so that two replicas writing at once (each a Patch of its own field) never put the other's
/// time back, as one `synced` object written whole by each could.
pub const SYNCED: &str = "synced-";

/// Is `field` one of a Volume's status fields that say where its copies are (kept when the
/// rest of the status is worked out again)?
pub fn is_copy_field(field: &str) -> bool {
    FIELDS.contains(&field) || field.starts_with(SYNCED)
}

/// The Volume's status field that says it has fewer copies than it asks for, and why: null when
/// it has them all.
pub const SHORTFALL: &str = "short";

fn names(value: &Value) -> Vec<String> {
    let names = value.as_array().into_iter().flatten().filter_map(Value::as_str);
    names.map(String::from).collect()
}

/// When each replica synced, by node: each node's own `synced-NODE`, and what an older kithd
/// wrote in the whole `synced` object (the later of the two where a node has both).
fn synced_at(status: &Value) -> BTreeMap<String, u64> {
    let mut at: BTreeMap<String, u64> = BTreeMap::new();
    let mut note = |node: &str, time: Option<u64>| {
        if let Some(time) = time {
            let known = at.entry(node.to_string()).or_default();
            *known = (*known).max(time);
        }
    };
    for (node, time) in status["synced"].as_object().into_iter().flatten() {
        note(node, time.as_u64());
    }
    for (field, time) in status.as_object().into_iter().flatten() {
        if let Some(node) = field.strip_prefix(SYNCED) {
            note(node, time.as_u64());
        }
    }
    at
}

/// The leader's part: for each replicated Volume whose `primary` or `replicas` should be
/// other than its status says, what they should be. `lost`: for how long a node has not been
/// heard from (none: it is there).
pub fn writes(
    store: &Store,
    lost: &dyn Fn(&str) -> Option<Duration>,
    grace: Duration,
) -> Vec<(String, Map<String, Value>)> {
    let nodes: Vec<String> = store
        .list(Some("Node"))
        .map(|node| node.metadata.name.clone())
        .collect();
    let there = |node: &str| nodes.iter().any(|name| name == node) && lost(node).is_none();
    let gone = |node: &str| !nodes.iter().any(|name| name == node) || lost(node).is_some_and(|lost| lost >= grace);
    let mut writes = Vec::new();
    for (key, dir, copies) in crate::volumes::replicated(store) {
        let status = store
            .get(&key)
            .and_then(|volume| volume.status.clone())
            .unwrap_or_default();
        let (mut primary, mut replicas) = (dir.node.clone(), names(&status["replicas"]));
        replicas.retain(|node| *node != primary);
        if gone(&primary) {
            // The copy brought up to date last, of those on nodes that are there.
            let times = synced_at(&status);
            let synced = |node: &&String| times.get(node.as_str()).copied();
            let ready = replicas
                .iter()
                .filter(|node| there(node))
                .filter(|node| synced(node).is_some());
            // A worker's copy only when no control node has one, whatever time it says: when
            // it synced is the worker's own word.
            let trusted = |node: &&String| (!crate::access::is_worker(store, node), synced(node));
            if let Some(next) = ready.max_by_key(trusted).cloned() {
                replicas.retain(|node| *node != next);
                primary = next;
            }
        }
        // A replica that is gone gives way to a node that is there, picked the same way
        // whoever leads; one that is only quiet for a moment stays.
        replicas.retain(|node| !gone(node));
        let free: Vec<&str> = nodes.iter().map(String::as_str).filter(|node| there(node)).collect();
        let free: Vec<&str> = free
            .into_iter()
            .filter(|node| *node != primary && !replicas.iter().any(|r| r == node))
            .collect();
        let short = (copies as usize - 1).saturating_sub(replicas.len());
        if short > 0 && !free.is_empty() {
            replicas.extend(crate::blobs::holders(&key, &free, short).into_iter().map(String::from));
        }
        replicas.truncate(copies as usize - 1);
        kith_sort::all(&mut replicas);
        // (Said once, while the Volume asks for more copies than the nodes there can hold.)
        let held = 1 + replicas.len();
        let short = (held < copies as usize)
            .then(|| format!("{held} of {copies} copies: no other node for the rest"))
            .map_or(Value::Null, Value::from);
        let mut was = names(&status["replicas"]);
        kith_sort::all(&mut was);
        // (When a node synced counts only while it is a replica: one picked again starts over.)
        let mut synced = status["synced"].as_object().cloned().unwrap_or_default();
        let before = synced.len();
        synced.retain(|node, _| replicas.contains(node));
        // (A node's own field goes with it: nothing to remove from a Patch but to null it.)
        let own = status.as_object().into_iter().flatten();
        let stale: Vec<&String> = own
            .filter(|(field, time)| !time.is_null() && field.starts_with(SYNCED))
            .map(|(field, _)| field)
            .filter(|field| !replicas.iter().any(|node| format!("{SYNCED}{node}") == **field))
            .collect();
        let promoted = status["primary"].as_str() != Some(&primary);
        if promoted || was != replicas || synced.len() != before || !stale.is_empty() || status[SHORTFALL] != short {
            let fields = json!({ "primary": primary, "replicas": replicas, "synced": synced, (SHORTFALL): short });
            let mut fields = fields.as_object().expect("an object").clone();
            // (A new primary is a new epoch: what was synced under the old one is not a copy of this now.)
            if promoted {
                fields.insert(EPOCH.into(), json!(epoch(&primary)));
            }
            fields.extend(stale.into_iter().map(|field| (field.clone(), Value::Null)));
            writes.push((key, fields));
        }
    }
    writes
}

/// The copy of the Volume `key` (now at `dir`) that is to take it over when its node is drained:
/// a replica that is there, not drained or cordoned, and (of those) a control node's before a
/// worker's, then the one that synced last. Or why there is none. `away`: is the node drained;
/// `lost`: for how long it has not been heard from.
pub fn handover_target(
    store: &Store,
    key: &str,
    dir: &Dir,
    away: &dyn Fn(&str) -> bool,
    lost: &dyn Fn(&str) -> Option<Duration>,
) -> Result<String, String> {
    let status = store
        .get(key)
        .and_then(|volume| volume.status.clone())
        .unwrap_or_default();
    let requested = status["move"].as_str();
    let others: Vec<String> = names(&status["replicas"])
        .into_iter()
        .filter(|r| requested.is_none_or(|to| r == to))
        .filter(|r| *r != dir.node)
        .collect();
    let (mut able, mut not) = (Vec::new(), Vec::new());
    for node in others {
        let spec = store.get(&format!("Node/{node}")).map(|node| &node.spec);
        let why = match spec {
            None => "gone",
            Some(_) if lost(&node).is_some() => "down",
            Some(_) if away(&node) => "draining",
            Some(spec) if spec["unschedulable"] == true => "cordoned",
            Some(_) => {
                able.push(node);
                continue;
            }
        };
        not.push(format!("{node} is {why}"));
    }
    let times = synced_at(&status);
    let best = able
        .into_iter()
        .max_by_key(|node| (!crate::access::is_worker(store, node), times.get(node).copied()));
    best.ok_or_else(|| match not.is_empty() {
        true => "no other copy of it yet".to_string(),
        false => format!("its other copies cannot take it: {}", not.join(", ")),
    })
}

/// The leader's part of a drain's handover, one step at a time (the plan, `drain_lines`, says
/// what it comes to; `plan`: for each Volume on a drained node, the copy to take it or why none):
/// ask the copy to come up to date now (`handover`, at `now`); make it the primary once it has
/// said that copy is current (`handover-done`, the very ask it answers, not an older one); let the
/// ask go, with the reason kept, when the copy says it failed, says nothing for `HANDOVER_WAIT`
/// seconds, or is no longer the plan. Never the primary before then, so nothing is lost on the
/// way. The old primary becomes a copy, to sync from the new one and keep what it had as
/// `.PATH.was-TIME`. `blocked`: a Volume asked of lately that failed, not asked again yet.
pub fn handover_writes(
    store: &Store,
    plan: &BTreeMap<String, Result<String, String>>,
    now: u64,
    blocked: &dyn Fn(&str) -> bool,
) -> Vec<(String, Map<String, Value>)> {
    let mut writes = Vec::new();
    // The copies being asked now, each of one Volume at a time (and the ones to ask this round).
    let volumes = crate::volumes::replicated(store);
    let status_of = |key: &str| store.get(key).and_then(|volume| volume.status.as_ref());
    let mut busy: BTreeSet<&str> = volumes
        .iter()
        .filter_map(|(key, ..)| status_of(key)?["handover"]["to"].as_str())
        .collect();
    for (key, dir, _) in &volumes {
        let (key, dir) = (key.clone(), dir.clone());
        let status = status_of(&key).cloned().unwrap_or_default();
        let (to, at) = (status["handover"]["to"].as_str(), status["handover"]["at"].as_u64());
        let target = plan.get(&key).and_then(|target| target.as_ref().ok());
        // Null what is there of these fields (`Patch` removes a field set to null).
        let nulled = |fields: &[&str]| -> Map<String, Value> {
            let there = fields.iter().filter(|field| !status[**field].is_null());
            there.map(|field| (field.to_string(), Value::Null)).collect()
        };
        let mut fields = match (to, at) {
            (Some(to), Some(at)) => {
                let replicas = names(&status["replicas"]);
                // (An error of an older ask, arrived late, is not this ask's.)
                if status["handover-error"]["at"] == status["handover"]["at"] || target.map(String::as_str) != Some(to)
                {
                    nulled(&["handover", "handover-done"])
                } else if status["handover-done"] == status["handover"] && replicas.iter().any(|r| r == to) {
                    // ponytail: no freeze of the Workload, so what it writes between that sync and
                    // its stop stays in the old node's `.PATH.was-TIME`; a freeze if that matters.
                    let mut replicas: Vec<String> = replicas.into_iter().filter(|r| r != to).collect();
                    replicas.push(dir.node.clone());
                    kith_sort::all(&mut replicas);
                    let mut fields = nulled(&["handover", "handover-done", "handover-error"]);
                    fields.insert("primary".into(), to.into());
                    fields.insert(EPOCH.into(), json!(epoch(to)));
                    fields.insert("replicas".into(), json!(replicas));
                    // (No copy any more: its time goes, as `writes` would have it.)
                    if !status[format!("{SYNCED}{to}")].is_null() {
                        fields.insert(format!("{SYNCED}{to}"), Value::Null);
                    }
                    fields
                } else if now > at + HANDOVER_WAIT {
                    let mut fields = nulled(&["handover", "handover-done"]);
                    let why = format!("node {to} did not say its copy was current within {HANDOVER_WAIT} s");
                    fields.insert("handover-error".into(), handover_error(to, at, &why));
                    fields
                } else {
                    Map::new()
                }
            }
            _ => match (plan.get(&key), target) {
                (_, Some(to)) if !blocked(&key) && !busy.contains(to.as_str()) => {
                    busy.insert(to.as_str());
                    let mut fields = nulled(&["handover-done", "handover-error"]);
                    fields.insert("handover".into(), json!({ "to": to, "at": now }));
                    fields
                }
                // (Said in the plan while it lasts; gone with the drain.)
                (None, _) => nulled(&["handover-done", "handover-error"]),
                _ => Map::new(),
            },
        };
        if let Some(requested) = status["move"].as_str() {
            let failure = plan
                .get(&key)
                .and_then(|result| result.as_ref().err())
                .map(String::as_str)
                .or_else(|| fields.get("handover-error")?.get("why")?.as_str())
                .or_else(|| {
                    let error = &status["handover-error"];
                    (at.is_some() && error["at"].as_u64() == at && error["to"] == requested)
                        .then(|| error["why"].as_str())
                        .flatten()
                });
            // (Where it was asked to be, by this or because the old primary was lost: no failure then.)
            if fields.get("primary").is_some_and(|primary| primary == requested) || dir.node == requested {
                fields.insert("move".into(), Value::Null);
            } else if let Some(why) = failure {
                let error = handover_error(requested, now, why);
                fields.insert("move-error".into(), error);
                fields.insert("move".into(), Value::Null);
            }
        }
        if !fields.is_empty() {
            writes.push((key, fields));
        }
    }
    // A Volume no longer kept on several nodes (its replicas lowered, or it is refused) keeps no
    // handover field: the leader looks at those while any is left.
    let kept: BTreeSet<&str> = volumes.iter().map(|(key, ..)| key.as_str()).collect();
    for volume in store
        .list(Some("Volume"))
        .filter(|volume| !kept.contains(volume.key().as_str()))
    {
        let status = volume.status.as_ref();
        let there = HANDOVER
            .iter()
            .filter(|field| status.is_some_and(|status| !status[**field].is_null()));
        let fields: Map<String, Value> = there.map(|field| (field.to_string(), Value::Null)).collect();
        if !fields.is_empty() {
            writes.push((volume.key(), fields));
        }
    }
    writes
}

/// The Volumes whose last handover failed, with what the copy said.
pub fn failed(store: &Store) -> BTreeMap<String, String> {
    let said = |(key, ..): (String, Dir, u32)| {
        let status = store.get(&key)?.status.as_ref()?;
        Some((key, status["handover-error"]["why"].as_str()?.to_string()))
    };
    crate::resource_index(crate::volumes::replicated(store).into_iter().filter_map(said))
}

/// What this node is asked to bring up to date now, to take the Volume over: the Volume, where it
/// is now and the ask's time (its answer is `handover-done` of that time).
pub fn asked(store: &Store, me: &str) -> Vec<(String, Dir, u64)> {
    let mine = |(key, dir, _): (String, Dir, u32)| {
        let status = store.get(&key)?.status.as_ref()?;
        let at = status["handover"]["at"].as_u64()?;
        let open =
            status["handover-done"] != status["handover"] && status["handover-error"]["at"] != status["handover"]["at"];
        let replica = names(&status["replicas"]).iter().any(|r| r == me);
        (status["handover"]["to"] == me && dir.node != me && open && replica).then_some((key, dir, at))
    };
    crate::volumes::replicated(store).into_iter().filter_map(mine).collect()
}

/// Where a sync keeps its own state under the state directory: outside `replicas/`, which
/// [`files::sweep`](crate::files::sweep) clears of everything but the replicas it keeps, each pass.
const COPIES: &str = "volume-copies";

/// Where this node keeps what it last synced of each volume it is a replica of: a file per
/// volume with the archive's hash in it. None: what is in the volume's directory here is not
/// a copy the primary sent (it was the primary's own, once), and is set aside, not replaced.
fn marker(state: &Path, dir: &Dir) -> PathBuf {
    state.join(COPIES).join(&dir.namespace).join(&dir.name)
}

/// Where this node keeps the pieces of its copy of `dir`, as it was put here by the last sync
/// ([`crate::delta`]):
/// `.NAME.pieces` beside its marker (a Volume's name starts with no dot).
fn pieces(state: &Path, dir: &Dir) -> PathBuf {
    marker(state, dir).with_file_name(format!(".{}.pieces", dir.name))
}

/// Writes `text` to `path` as a whole: to a temp file beside it, synced, then renamed over `path`
/// and the directory synced, so that a crash leaves the old text or the new, never a part of one.
pub(crate) fn write_synced(path: &Path, text: impl AsRef<[u8]>) -> std::io::Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let temp = path.with_file_name(format!(".{name}.new"));
    let mut file = std::fs::File::create(&temp)?;
    std::io::Write::write_all(&mut file, text.as_ref())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, path)?;
    std::fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

/// The hash of the copy last synced of `dir`, if its marker was written under `epoch` (the
/// Volume's primary epoch now): a copy synced under another primary is not one of this Volume.
fn recorded(state: &Path, dir: &Dir, epoch: &str) -> Option<String> {
    let text = std::fs::read_to_string(marker(state, dir)).ok()?;
    let (then, hash) = text.split_once('\n')?;
    (then == epoch).then(|| hash.to_string())
}

/// Removes the marker of each Volume this node is not a replica of now: promoted, demoted,
/// unreplicated or deleted, so that its copy is not kept on disk as one of the Volume. Run each
/// round before its syncs, under the store lock (which it holds only for these removals). What
/// it keeps is also checked by epoch in `recorded`, so a change between two rounds is not missed.
pub fn settle(state: &Path, store: &Store, me: &str) {
    let kept: BTreeSet<PathBuf> = crate::volumes::replicated(store)
        .into_iter()
        .filter(|(_, dir, _)| replica(store, dir, me))
        .flat_map(|(_, dir, _)| [marker(state, &dir), pieces(state, &dir)])
        .collect();
    let Ok(namespaces) = std::fs::read_dir(state.join(COPIES)) else {
        return;
    };
    for namespace in namespaces.flatten() {
        // (The transit directories `.sending` and `.receiving`, and the `scratch.*` levels, are not namespaces.)
        let name = namespace.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name.starts_with("scratch.") {
            continue;
        }
        for entry in std::fs::read_dir(namespace.path()).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_file() && !kept.contains(&path) {
                let _ = std::fs::remove_file(&path);
            }
        }
        // (Only if it is empty now.)
        let _ = std::fs::remove_dir(namespace.path());
    }
}

/// The primary epoch of the Volume `dir` in `store`: stamped on each change of primary, so a
/// copy synced under one epoch is not one of a later one. Empty when there is none yet.
pub fn epoch_of(store: &Store, dir: &Dir) -> String {
    let key = format!("Volume/{}/{}", dir.namespace, dir.name);
    store
        .get(&key)
        .and_then(|volume| volume.status.as_ref()?[EPOCH].as_str().map(String::from))
        .unwrap_or_default()
}

/// Where what is in the directory `dir` goes when a copy replaces it: `.NAME.old`, or
/// `.NAME.was-AT` for a copy that is not this node's to replace (`aside`).
fn beside_copy(dir: &Path, aside: Option<u64>) -> std::io::Result<PathBuf> {
    // (A dot name, as `backups::beside` gives `.NAME.restoring`: `NAME.old` may be another Volume's.)
    let mut name = std::ffi::OsString::from(".");
    name.push(
        dir.file_name()
            .ok_or_else(|| std::io::Error::other("a directory with no name"))?,
    );
    name.push(aside.map_or(".old".to_string(), |at| format!(".was-{at}")));
    Ok(dir.with_file_name(name))
}

/// The copy a swap that died between its renames left beside `target`, removed once `target` is
/// there with data in it. With no `target`, or an empty one that may have just been made, the
/// copy beside it may be the only one, and stays.
fn clear_leftover(target: &Destination) -> std::io::Result<()> {
    match target.empty() {
        Ok(false) => {}
        Ok(true) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    let old = beside_copy(&target.path, None)?;
    match crate::controller::storage::remove_tree(&old, &|| false) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Keep the parent descriptor alive until cleanup through its path is complete.
fn leftover_before_sync(open: impl FnOnce() -> Result<Destination, String>) -> Result<(), String> {
    let target = open()?;
    clear_leftover(&target).map_err(|e| e.to_string())
}

/// Puts the directory at `new` in the place of `target`: renames only. What was in `target` is
/// set beside it, and returned when it is to go (it is not kept: no `aside`, or it was empty);
/// the caller removes it once the store is let go.
fn swap(new: &Path, target: &Destination, aside: Option<u64>) -> std::io::Result<Option<PathBuf>> {
    let dir = &target.path;
    let old = beside_copy(dir, aside)?;
    let empty = match target.empty() {
        Ok(empty) => empty,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(e),
    };
    match target.rename(dir, &old) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Err(e) = target.rename(new, dir) {
        let _ = target.rename(&old, dir);
        return Err(e);
    }
    Ok((aside.is_none() || empty).then_some(old))
}

#[derive(serde::Deserialize)]
pub struct Have {
    have: Option<String>,
}

/// Does the store name `node` among the replicas of the Volume `key`?
fn replica_of(store: &Store, key: &str, node: &str) -> bool {
    let status = store.get(key).and_then(|volume| volume.status.as_ref());
    status.is_some_and(|status| names(&status["replicas"]).iter().any(|replica| replica == node))
}

/// `GET /v1/volume-copy/NS/NAME` (members only): the volume as it is now, if this node has it.
pub async fn copy(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath((namespace, name)): UrlPath<(String, String)>,
    Query(have): Query<Have>,
) -> Response {
    send(shared, peer, namespace, name, have, None).await
}

/// `POST /v1/volume-copy/NS/NAME?have=HASH` (members only): 304 where the volume is still the archive
/// HASH, else its archive now, as what is not among the pieces of the asker's copy, whose hashes the
/// body lists. (An older kithd answers 405.)
pub async fn changes(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath((namespace, name)): UrlPath<(String, String)>,
    Query(have): Query<Have>,
    listed: axum::body::Bytes,
) -> Response {
    match crate::delta::hashes_in(&listed) {
        Some(base) => send(shared, peer, namespace, name, have, Some(base)).await,
        None => (StatusCode::BAD_REQUEST, "the body is no list of an archive's pieces").into_response(),
    }
}

/// The directory `from` as an archive, made in `temp`: none if it is the archive `have`; the
/// changes since the archive whose pieces are `base`, where it is said, or else the whole.
/// Nothing is left in `temp`: what is sent is read through its open handle.
fn packed(
    from: &Path,
    temp: &Path,
    have: Option<&str>,
    base: Option<&[crate::delta::Hash]>,
) -> Result<Option<std::fs::File>, String> {
    let take = |name: &str| {
        let file = std::fs::File::open(temp.join(name)).map_err(|e| e.to_string());
        let _ = std::fs::remove_file(temp.join(name));
        file
    };
    let (hash, _) = crate::backups::archive(from, temp)?;
    let file = take(&hash)?;
    if have == Some(&hash) {
        return Ok(None);
    }
    let Some(base) = base else { return Ok(Some(file)) };
    let changed = crate::delta::pieces(&file)
        .and_then(|pieces| crate::delta::write(base, &file, &pieces, &hash, Incoming::new(temp)?));
    let (changed, _) = changed.map_err(|e| format!("what changed: {e}"))?.keep(None)?;
    take(&changed).map(Some)
}

async fn send(
    shared: Arc<Shared>,
    peer: Peer,
    namespace: String,
    name: String,
    have: Have,
    base: Option<Vec<crate::delta::Hash>>,
) -> Response {
    let key = format!("Volume/{namespace}/{name}");
    let dir = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        // Only a node the store names among its replicas has a use for the whole of it.
        let asks = match &peer.subject {
            Some(crate::pki::Subject::Node(node, ..)) => node.as_str(),
            _ => "",
        };
        if !replica_of(&state.store, &key, asks) {
            drop(state);
            let why = format!("node {asks} is no replica of {key}");
            let who = crate::access::Caller::Node(asks.to_string());
            let what = vec![format!("/v1/volume-copy/{namespace}/{name}")];
            let how = if base.is_some() { "POST" } else { "GET" };
            shared.audit.record(&who, how, what, Err(why.clone()));
            return (StatusCode::FORBIDDEN, why).into_response();
        }
        let mine = |(_, dir, _): &(String, Dir, u32)| dir.node == shared.members.me();
        crate::volumes::replicated(&state.store)
            .into_iter()
            .filter(|(k, ..)| *k == key)
            .find(mine)
    };
    let (Some((_, dir, _)), Some(state)) = (dir, shared.logs.parent()) else {
        return (StatusCode::NOT_FOUND, "this node does not have that volume").into_response();
    };
    let state = state.to_path_buf();
    // ponytail: one archive at a time on a node, each of the whole volume even when the
    // answer is that nothing changed; see the top of this file.
    static SENDING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = SENDING.lock().await;
    let archived = tokio::task::spawn_blocking(move || {
        let from = crate::root_part::volume(&state, &dir)?;
        packed(from.held(), &sending(&state), have.have.as_deref(), base.as_deref())
    });
    match archived.await.map_err(|e| e.to_string()).and_then(|archived| archived) {
        Ok(None) => StatusCode::NOT_MODIFIED.into_response(),
        Ok(Some(file)) => {
            let size = file.metadata().map_or(0, |file| file.len());
            let body = axum::body::Body::from_stream(crate::blobs::chunks(file));
            ([(axum::http::header::CONTENT_LENGTH, size)], body).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

/// Whether `me` is a replica of the volume `dir` was (and not the node that has it).
fn replica(store: &Store, dir: &Dir, me: &str) -> bool {
    let now = crate::volumes::dir(store, &dir.namespace, &dir.name);
    let key = format!("Volume/{}/{}", dir.namespace, dir.name);
    let replicas = store
        .get(&key)
        .and_then(|volume| Some(names(&volume.status.as_ref()?["replicas"])));
    now.is_some_and(|now| now.node != me) && replicas.is_some_and(|replicas| replicas.iter().any(|r| r == me))
}

/// How many bytes a sync of `dir` may take: its Volume's size, or no end where it says none.
/// A Volume that is gone, or whose spec does not parse, is not synced at all.
fn cap_of(store: &Store, dir: &Dir) -> Result<u64, String> {
    let size = crate::volumes::size_of(store, &dir.namespace, &dir.name).map_err(|e| format!("{e}: not synced"))?;
    Ok(size.unwrap_or(u64::MAX))
}

/// The archive that the changes `delta` make of the copy in `from`, whose pieces are `base`.
/// That archive or an error: a copy something wrote to is not the one the pieces are of.
fn rebuilt(
    delta: &Incoming,
    base: &[crate::delta::Piece],
    from: &Path,
    temp: &Path,
    most: u64,
) -> Result<Incoming, String> {
    let made = || {
        let delta = std::fs::File::open(delta.path())?;
        let plan = crate::delta::read(&delta, base, most)?;
        let mut whole = Incoming::new(temp)?;
        whole.filled(|into| plan.build(&delta, base, into, |out| crate::backups::stream(from, out).map(drop)))?;
        match whole.name() == plan.name {
            true => Ok(whole),
            false => Err(std::io::Error::other("the copy here is not the one they were made for")),
        }
    };
    made().map_err(|e| format!("the changes sent: {e}"))
}

/// What was taken in, unpacked beside `into` (to at most `cap` bytes) and then given to
/// `finish`, which puts it in its place: the archive's hash. The archive does not stay, and
/// when it unpacks to more than `cap` the copy in `into` is as it was.
fn place(
    incoming: Incoming,
    temp: &Path,
    into: &Destination,
    cap: u64,
    finish: impl FnOnce(PathBuf) -> Result<(), String>,
) -> Result<String, String> {
    let (hash, _) = incoming.keep(None)?;
    let archive = temp.join(&hash);
    // (From this cluster's own node, as it is there: modes and all.)
    let placed = crate::backups::unpack_beside(&archive, into, 0, cap).and_then(finish);
    let _ = std::fs::remove_file(&archive);
    placed.map(|()| hash)
}

/// Puts the unpacked copy `new` in place of `into`, unless this node was made the primary
/// while it came: what is here is the volume itself then, in use, and stays, and `new` is
/// given to `remove`. The store is held for the renames only, and what they replace is given to
/// `remove` after it is let go: a copy of many files takes long to remove, and every other part
/// of this node waits for the store. (Nothing leans on the copy being gone before the store is
/// let go: syncs run one at a time from `run`, and this one does not return before the removal
/// is done, so the next sync of the Volume finds the directory gone.)
#[allow(clippy::too_many_arguments)]
fn put_in(
    store: &std::sync::Mutex<kith_store::State>,
    dir: &Dir,
    me: &str,
    new: &Path,
    into: &Destination,
    marker: &Path,
    aside: Option<u64>,
    epoch: &str,
    remove: impl FnOnce(&Path),
) -> Result<(), String> {
    // (A leftover of an earlier swap goes before the store is held: it is no part of the Volume.)
    let leftover = beside_copy(&into.path, aside).map_err(|e| format!("{}: {e}", into.path.display()))?;
    if let Err(e) = crate::controller::storage::remove_tree(&leftover, &|| false)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("kithd: removing {}: {e}", leftover.display());
    }
    let held = store.lock().expect("a handler panicked holding the store");
    if !replica(&held.store, dir, me) {
        drop(held);
        remove(new);
        return Err("this node is not a replica of it any more".to_string());
    }
    // (The primary changed while this copy came: it was made of another epoch, so it is sent again.)
    if epoch_of(&held.store, dir) != epoch {
        drop(held);
        remove(new);
        return Err("the Volume's primary changed while its copy came: it is sent again".to_string());
    }
    // (No marker while the two are changing places: a crash there starts over.)
    let _ = std::fs::remove_file(marker);
    let replaced = swap(new, into, aside);
    drop(held);
    let replaced = replaced.map_err(|e| format!("{}: {e}", into.path.display()))?;
    if let Some(old) = replaced {
        remove(&old);
    }
    Ok(())
}

/// What a primary answered.
enum Taken {
    /// Nothing changed since the copy here.
    Same,
    /// It is an older kithd, which does not know the question.
    No,
    Came(Box<Incoming>),
}

/// Asks a primary for a copy or for what changed, and takes in what it sends: no more than `most`.
async fn taken(asked: reqwest::RequestBuilder, temp: &Path, most: u64) -> Result<Taken, String> {
    let slow = |_| format!("nothing came for {} s", QUIET.as_secs());
    let answer = tokio::time::timeout(QUIET * 20, asked.send()).await.map_err(slow)?;
    let answer = answer.map_err(|e| crate::cluster::why(&e))?;
    match answer.status() {
        StatusCode::NOT_MODIFIED => return Ok(Taken::Same),
        StatusCode::METHOD_NOT_ALLOWED => return Ok(Taken::No),
        _ => {}
    }
    let mut answer = answer.error_for_status().map_err(|e| crate::cluster::why(&e))?;
    let mut incoming = Incoming::new(temp).map_err(|e| e.to_string())?;
    crate::backups::receive(&mut answer, &mut incoming, QUIET, most).await?;
    Ok(Taken::Came(Box::new(incoming)))
}

/// Brings this node's copy of `dir` up to date from the node at `address`. The hash of what
/// it has now.
async fn sync(
    shared: &Arc<Shared>,
    client: &reqwest::Client,
    address: &str,
    state: &Path,
    dir: &Dir,
    now: u64,
) -> Result<String, String> {
    // (A swap that died between its renames left the copy it replaced beside the Volume: that goes
    // now, once the Volume is there with data in it, not only at the next changed copy.)
    let (state_path, volume) = (state.to_path_buf(), dir.clone());
    let leftover = tokio::task::spawn_blocking(move || {
        leftover_before_sync(|| {
            let into = crate::root_part::open(&state_path, &volume)?;
            Destination::for_volume(&into)
        })
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|done| done);
    if let Err(e) = leftover {
        eprintln!("kithd: a copy left by a swap of {} was not removed: {e}", dir.name);
    }
    let epoch = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        epoch_of(&state.store, dir)
    };
    let have = recorded(state, dir, &epoch);
    let have = have.as_deref().map(str::trim).filter(|have| crate::blobs::named(have));
    let query = have.map_or(String::new(), |have| format!("?have={have}"));
    let url = format!("https://{address}/v1/volume-copy/{}/{}{query}", dir.namespace, dir.name);
    let temp = receiving(state);
    // (No more than the Volume may hold, where it says: what is sent is another node's say.)
    let cap = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        cap_of(&state.store, dir)?
    };
    let most = crate::backups::download_cap(cap);
    // What changed since the copy here, where its pieces are known and the primary can say.
    let listed = pieces(state, dir);
    let mut whole = None;
    if let Some(base) = have.and_then(|have| crate::delta::recall(&listed, have)) {
        let asked = client.post(&url).body(crate::delta::hashes(&base));
        match taken(asked, &temp, most).await {
            // (It may have room for the archive and not for the changes beside it.)
            Err(e) => eprintln!(
                "kithd: volume {}/{} is asked for whole: what changed: {e}",
                dir.namespace, dir.name
            ),
            Ok(Taken::Same) => return Ok(have.unwrap_or_default().to_string()),
            Ok(Taken::No) => {}
            Ok(Taken::Came(delta)) => {
                let (state, volume, temp) = (state.to_path_buf(), dir.clone(), temp.clone());
                let made = tokio::task::spawn_blocking(move || {
                    let from = crate::root_part::open(&state, &volume)?;
                    rebuilt(&delta, &base, from.held(), &temp, most)
                });
                match made.await.map_err(|e| e.to_string())? {
                    Ok(made) => whole = Some(made),
                    // (Something wrote to the copy here: sent whole, it is the primary's again.)
                    Err(e) => eprintln!("kithd: volume {}/{} is sent whole: {e}", dir.namespace, dir.name),
                }
            }
        }
    }
    let incoming = match whole {
        Some(whole) => whole,
        None => match taken(client.get(&url), &temp, most).await? {
            Taken::Came(whole) => *whole,
            Taken::Same => return Ok(have.unwrap_or_default().to_string()),
            Taken::No => return Err("the node that has it sends no copies".to_string()),
        },
    };
    let (state, dir, aside, epoch) = (state.to_path_buf(), dir.clone(), have.is_none().then_some(now), epoch);
    let shared = shared.clone();
    let placed = tokio::task::spawn_blocking(move || {
        let into = crate::root_part::open(&state, &dir)?;
        let marker = self::marker(&state, &dir);
        let into = Destination::for_volume(&into)?;
        let hash = place(incoming, &temp, &into, cap, |new| {
            let me = shared.members.me();
            put_in(&shared.store, &dir, me, &new, &into, &marker, aside, &epoch, |new| {
                crate::backups::remove_unpacked(new);
            })
        })?;
        // (The copy's files and its rename reach the disk before the marker says they did: a crash
        // after the marker must not leave a short copy that the next sync takes for the Volume's.)
        let target = into.path.parent().unwrap_or(&state);
        let flushed =
            std::fs::File::open(target).and_then(|dir| nix::unistd::syncfs(dir.as_raw_fd()).map_err(Into::into));
        flushed.map_err(|e| format!("{}: {e}", target.display()))?;
        // (Under the epoch the sync began in: a primary change since then makes it set the copy aside.)
        let wrote = std::fs::create_dir_all(marker.parent().unwrap_or(&state))
            .and_then(|()| write_synced(&marker, format!("{epoch}\n{hash}")));
        wrote.map_err(|e| format!("{}: {e}", marker.display()))?;
        // (Of the copy as it is here, which is what the next changes are put on, and not of the archive it
        // came as: that has the time and the owner of the volume's own directory, say, which this one has
        // not. A list that cannot be made or kept costs the next sync the whole volume, not this one its
        // copy.)
        let cut = crate::root_part::open(&state, &dir).and_then(|copy| {
            let cut = crate::backups::stream(copy.held(), crate::delta::Cutter::new());
            cut.map(crate::delta::Cutter::finish).map_err(|e| e.to_string())
        });
        let kept = cut.and_then(|cut| crate::delta::remember(&listed, &hash, &cut).map_err(|e| e.to_string()));
        if let Err(e) = kept {
            eprintln!("kithd: {}: {e}", listed.display());
        }
        Ok::<_, String>(hash)
    });
    placed.await.map_err(|e| e.to_string())?
}

/// Removes what a stop in the middle of a sync left: a volume's files, which a container wrote.
fn clear_unfinished(state: &Path) {
    fn remove(path: &Path) {
        if let Err(e) = crate::controller::storage::remove_tree(path, &|| false)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("kithd: removing {}: {e}", path.display());
        }
    }
    let copies = state.join(COPIES);
    // (What an older kithd left in `replicas/`: `files::sweep` clears that as it always did.)
    let older = state.join(crate::files::REPLICAS);
    for path in [
        sending(state),
        receiving(state),
        older.join(".sending"),
        older.join(".receiving"),
    ] {
        remove(&path);
    }
    // (A removal that fails leaves its levels beside it: `scratch.*` in the copies directory.)
    let levels: Vec<PathBuf> = std::fs::read_dir(&copies)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("scratch."))
        })
        .collect();
    for level in levels {
        remove(&level);
    }
}

/// A previous primary can hold writes that never reached the new one.
/// Keep it unless retention was explicitly set. Only visit the canonical
/// names written by swap in the directory held for this volume.
fn clean_previous(into: &Destination, now: u64, age: Option<u64>) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let Some(threshold) = age.filter(|age| *age > 0).and_then(|age| now.checked_sub(age)) else {
        return Ok(());
    };
    let Some(base) = into.path.file_name() else {
        return Ok(());
    };
    let mut prefix = vec![b'.'];
    prefix.extend_from_slice(base.as_bytes());
    prefix.extend_from_slice(b".was-");
    for entry in std::fs::read_dir(into.path.parent().expect("held volume parent"))? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(suffix) = name.as_bytes().strip_prefix(prefix.as_slice()) else {
            continue;
        };
        let Some(stamp) = std::str::from_utf8(suffix).ok().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        if stamp < threshold && stamp.to_string().as_bytes() == suffix && entry.file_type()?.is_dir() {
            crate::backups::remove_unpacked(&entry.path());
            if entry.path().try_exists()? {
                return Err(std::io::Error::other("a previous copy could not be removed"));
            }
        }
    }
    Ok(())
}

async fn expire_previous(shared: &Shared, state: &Path, dir: &Dir, key: &str, now: u64) {
    let age = {
        let held = shared.store.lock().expect("a handler panicked holding the store");
        let Some(volume) = held.store.get(key) else { return };
        let Some(age) = volume.spec["keepPrevious"].as_str().and_then(kith_api::kinds::every) else {
            return;
        };
        if !replica(&held.store, dir, shared.members.me())
            || crate::volumes::dir(&held.store, &dir.namespace, &dir.name).as_ref() != Some(dir)
        {
            return;
        }
        age
    };
    let state = state.to_owned();
    let dir = dir.clone();
    let cleaned = tokio::task::spawn_blocking(move || {
        let held = crate::root_part::open(&state, &dir)?;
        let target = Destination::for_volume(&held)?;
        clean_previous(&target, now, Some(age)).map_err(|e| e.to_string())
    })
    .await;
    if let Err(why) = cleaned.unwrap_or_else(|e| Err(e.to_string())) {
        eprintln!("kithd: volume {key}: keeping a previous copy: {why}");
    }
}

/// What a copy is of: the node that has the Volume now, and its epoch as the primary.
type Of = (String, String);

/// The last try of this node to bring its copy of a Volume up to date, where it failed. (One that came through is
/// in the Volume's status, `synced-NODE`, and nowhere else: a failure never counts as one.)
struct Failed {
    of: Of,
    /// The handover ask it was an answer to, if there was one.
    ask: Option<u64>,
    /// When it was over: it can take minutes to fail.
    at: u64,
    /// How long the copy is left then.
    pause: Duration,
}

impl Failed {
    /// The one that is over at `at`, after `last`. `every`: the Volume's `sync`.
    fn after(last: Option<&Failed>, of: Of, ask: Option<u64>, at: u64, every: u64) -> Failed {
        // (A new ask starts over: it is given up on after a while, which a pause of older failures could outlast.)
        let last = last.filter(|last| last.of == of && (ask.is_none() || last.ask == ask));
        let last = last.map(|last| last.pause);
        let pause = crate::renew::pause_after(last, AGAIN, Duration::from_secs(every));
        Failed { of, ask, at, pause }
    }
}

/// Is the copy here of the Volume `key`, which is one of `of`, to be brought up to date at `now`? `synced`: when it
/// last was; `ask`: a handover's, not answered yet; `every`: the Volume's `sync`. After a failure the pause is up
/// to a quarter longer, by the Volume's name: of many that failed at once (their node was away) not all are asked
/// for again in the same round.
fn is_due(
    (key, of): (&str, &Of),
    (synced, ask): (Option<u64>, Option<u64>),
    failed: Option<&Failed>,
    every: u64,
    now: u64,
) -> bool {
    use std::hash::{DefaultHasher, Hash, Hasher};
    // (Another node has it now, or it is asked for by an ask that was not tried: the failure holds nothing back.)
    let failed = failed.filter(|failed| failed.of == *of && (ask.is_none() || failed.ask == ask));
    let Some(failed) = failed else {
        return ask.is_some() || synced.is_none_or(|last| now >= last + every);
    };
    let mut name = DefaultHasher::new();
    key.hash(&mut name);
    let pause = failed.pause.as_secs();
    now >= failed.at + (pause + name.finish() % (pause / 4 + 1)).min(every)
}

/// Keeps this node's copies of other nodes' volumes up to date.
pub async fn run(shared: Arc<Shared>, state: PathBuf, mut stopping: watch::Receiver<bool>) {
    let mut known = Known::default();
    // (What a stop in the middle of a sync left behind.)
    clear_unfinished(&state);
    let mut hurry = false;
    loop {
        if !hurry {
            tokio::select! {
                _ = tokio::time::sleep(ROUND) => {}
                _ = stopping.changed() => return,
            }
        }
        hurry = round(&shared, &state, &mut known, kith_api::store::now()).await;
    }
}

/// What this node knows of its copies from one round to the next, each by its Volume.
#[derive(Default)]
struct Known {
    /// So that one that fails is not asked for every round.
    failed: BTreeMap<String, Failed>,
    /// And what went wrong with each, said once and not every round.
    said: BTreeMap<String, String>,
    /// The handover asks this node has answered, done or not, in the Volume's status: each is answered once.
    answered: BTreeMap<String, u64>,
}

/// One round, begun at `now`: brings up to date each copy that is due. Whether the next is to be made at once.
async fn round(shared: &Arc<Shared>, state: &Path, known: &mut Known, now: u64) -> bool {
    let Some(cluster) = &shared.cluster else { return false };
    let (me, begun) = (shared.members.me().to_string(), std::time::Instant::now());
    let Known { failed, said, answered } = known;
    let mut due = {
        let held = shared.store.lock().expect("a handler panicked holding the store");
        let store = &held.store;
        // (What this node is not a copy of any more goes first: a primary's own, or a Volume gone.)
        settle(state, store, &me);
        let mut due = Vec::new();
        // A drain asks for a copy now, whatever the interval: only the primary's own node
        // is a copy's source, and the ask is answered at most once.
        let asks: BTreeMap<String, u64> = asked(store, &me).into_iter().map(|(key, _, at)| (key, at)).collect();
        answered.retain(|key, _| asks.contains_key(key));
        let mut copies = BTreeSet::new();
        for (key, dir, _) in crate::volumes::replicated(store) {
            if dir.node == me {
                continue;
            }
            let Some(volume) = store.get(&key) else { continue };
            let status = volume.status.clone().unwrap_or_default();
            if !names(&status["replicas"]).contains(&me) {
                continue;
            }
            let every = volume.spec["sync"]
                .as_str()
                .and_then(kith_api::kinds::every)
                .unwrap_or(SYNC);
            copies.insert(key.clone());
            let of = (dir.node.clone(), epoch_of(store, &dir));
            let synced = synced_at(&status).get(&me).copied();
            let ask = asks.get(&key).copied().filter(|at| answered.get(&key) != Some(at));
            let time = is_due((&key, &of), (synced, ask), failed.get(&key), every, now);
            let there = store.get(&format!("Node/{}", dir.node));
            let there = there.and_then(crate::view::Upstream::of);
            if let (true, Some(there)) = (time, there) {
                due.push((key, dir, there, (of, every), ask));
            }
        }
        // (What is a copy no more, a Volume that came here or is gone, starts over if it is one again.)
        failed.retain(|key, _| copies.contains(key));
        said.retain(|key, _| copies.contains(key));
        due
    };
    // (What a drain waits for goes before the rest: its wait is for one transfer.)
    kith_sort::by_key(&mut due, |(.., ask)| ask.is_none());
    for (key, dir, there, (of, every), ask) in due {
        // (The node that has the Volume, and not another at its address: its files are its own.)
        let synced = match cluster.to(&there) {
            Ok(client) => sync(shared, &client, &there.address, state, &dir, now).await,
            Err(why) => Err(why),
        };
        let mut fields = Map::new();
        let mut wrong = None;
        match synced {
            Ok(_) => {
                // Only this node's own field: a Patch of the whole `synced` would, with two
                // replicas writing at once, put the other's time back.
                fields.insert(format!("{SYNCED}{me}"), Value::from(now));
                // The answer to a drain's ask: this copy is current, as of a sync begun after it.
                // (The ask itself, so that it names this node and that very ask.)
                fields.extend(ask.map(|at| ("handover-done".to_string(), json!({ "to": me, "at": at }))));
            }
            Err(e) => {
                // (The leader lets the ask go, with this said in the plan.)
                fields.extend(ask.map(|at| ("handover-error".to_string(), handover_error(&me, at, &e))));
                wrong = Some(format!(
                    "the copy here was not brought up to date from node {}: {e}",
                    dir.node
                ));
            }
        }
        if !fields.is_empty() {
            let statuses = vec![(key.clone(), fields)];
            match shared.submit(Command::Patch { statuses }).await {
                // (A copy nobody knows is current is no copy to take over from, and an ask is answered when the
                // leader can read it: both are said again, by the next try.)
                Err(e) => wrong = wrong.or(Some(format!("that its copy is up to date was not said: {e}"))),
                Ok(_) => {
                    answered.extend(ask.map(|at| (key.clone(), at)));
                    if wrong.is_none() {
                        expire_previous(shared, state, &dir, &key, now).await;
                    }
                }
            }
        }
        if wrong.is_some() {
            let over = now + begun.elapsed().as_secs();
            let this = Failed::after(failed.get(&key), of, ask, over, every);
            failed.insert(key.clone(), this);
        } else {
            failed.remove(&key);
        }
        // (Each reason once, however often it is tried again, and then that it is over.)
        match (wrong, said.get(&key)) {
            (Some(wrong), was) if was != Some(&wrong) => {
                eprintln!("kithd: volume {key}: {wrong} (it is tried again)");
                said.insert(key.clone(), wrong);
            }
            (None, Some(_)) => {
                eprintln!("kithd: volume {key}: the copy here is up to date again");
                said.remove(&key);
            }
            _ => {}
        }
        // An ask made while this round ran goes now, not after the rest of it (each may take
        // 600 s, the ask's wait is 900): the round is made again at once, asks first.
        // ponytail: an ask this node cannot run (no way to its primary) makes a round at once
        // for each sync that happens, no more: the others are not due again.
        // (One that was tried and not answered, as nothing could be written, waits for its pause.)
        let waiting = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            let tried = |key: &str, at| failed.get(key).is_some_and(|failed| failed.ask == Some(at));
            asked(&state.store, &me)
                .iter()
                .any(|(key, _, at)| answered.get(key) != Some(at) && !tried(key, *at))
        };
        if waiting {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A volume's files left by a stop in a sync, a chain 2,000 directories deep (more than
    /// `remove_dir_all` holds descriptors for), are freed, and no level is left beside them.
    #[test]
    fn a_deep_chain_left_by_a_stopped_sync_is_freed() {
        crate::controller::storage::tests::few_files(
            concat!(module_path!(), "::a_deep_chain_left_by_a_stopped_sync_is_freed"),
            || {
                let state = crate::scratch::Scratch::new("kith-replica-deep");
                let replicas = state.join("replicas");
                for left in [".sending", ".receiving"] {
                    std::fs::create_dir_all(replicas.join(left)).unwrap();
                    crate::controller::storage::tests::chain(&replicas.join(left), 2000);
                }
                clear_unfinished(&state);
                let left: Vec<_> = std::fs::read_dir(&replicas)
                    .unwrap()
                    .flatten()
                    .map(|e| e.file_name())
                    .collect();
                assert!(left.is_empty(), "{left:?}");
            },
        );
    }

    /// A sweep of the replica directories (each pass of the controller) removes the copies of
    /// replicas that are gone, and keeps what a sync keeps: the marker of the last sync of a
    /// Volume, and the archive a sync is receiving. Without them each sync sends the whole
    /// Volume again and sets its copy aside.
    #[test]
    fn a_sweep_of_the_replica_directories_keeps_what_a_sync_keeps() {
        let state = crate::scratch::Scratch::new("kith-replica-sweep");
        let dir = Dir {
            namespace: "default".into(),
            name: "data".into(),
            path: "d".into(),
            node: "a".into(),
            encrypted: false,
        };
        let marker = marker(&state, &dir);
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        std::fs::write(&marker, "hash").unwrap();
        let receiving = receiving(&state);
        std::fs::create_dir_all(&receiving).unwrap();
        std::fs::write(receiving.join("archive"), "part").unwrap();
        crate::files::sweep(&[&state], &BTreeSet::new());
        let kept = (marker.is_file(), receiving.join("archive").is_file());
        assert_eq!(kept, (true, true));
    }

    /// The marker a sync writes: the primary epoch it synced under, then the archive's hash.
    fn write_marker(state: &Path, dir: &Dir, epoch: &str, hash: &str) {
        let marker = marker(state, dir);
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        std::fs::write(&marker, format!("{epoch}\n{hash}")).unwrap();
    }

    /// What a stopped sync left in the sync state is freed at start: the transit directories, deep
    /// chains in them, and the `scratch.*` levels a failed removal left beside them.
    #[test]
    fn a_stopped_sync_leaves_nothing_in_the_sync_state() {
        crate::controller::storage::tests::few_files(
            concat!(module_path!(), "::a_stopped_sync_leaves_nothing_in_the_sync_state"),
            || {
                let state = crate::scratch::Scratch::new("kith-replica-transit");
                for transit in [sending(&state), receiving(&state)] {
                    std::fs::create_dir_all(&transit).unwrap();
                    crate::controller::storage::tests::chain(&transit, 2000);
                }
                let level = state.join(COPIES).join("scratch.1");
                std::fs::create_dir_all(level.join("a")).unwrap();
                std::fs::write(level.join("a/file"), "left").unwrap();
                clear_unfinished(&state);
                let left: Vec<_> = std::fs::read_dir(state.join(COPIES))
                    .unwrap()
                    .flatten()
                    .map(|e| e.file_name())
                    .collect();
                assert!(left.is_empty(), "{left:?}");
            },
        );
    }

    /// A replica says the hashes of its copy's pieces and is sent what changed: the copy it makes
    /// is the primary's to the byte, and what came is a small part of it. A copy that is not the
    /// one the pieces are of makes an error (the sync asks for the whole then), never a mixture.
    #[test]
    fn a_sync_of_a_volume_that_changed_a_little_sends_a_little() {
        let root = crate::scratch::Scratch::new("kith-replica-delta");
        let (primary, copy, temp) = (root.join("p"), root.join("c"), root.join("temp"));
        std::fs::create_dir_all(primary.join("sub")).unwrap();
        std::fs::create_dir_all(&copy).unwrap();
        let mut noise = vec![0; 12 << 20];
        blake3::Hasher::new().finalize_xof().fill(&mut noise);
        std::fs::write(primary.join("big"), &noise).unwrap();
        std::fs::write(primary.join("sub/z"), "z").unwrap();
        // (First in the archive, and never changed: the piece it begins with has the volume's own directory
        // too, and is taken from the copy.)
        std::fs::write(primary.join("0-first"), &noise[..2 << 20]).unwrap();
        std::os::unix::fs::symlink("big", primary.join("link")).unwrap();
        let taken = |file: std::fs::File| {
            let mut incoming = Incoming::new(&temp).unwrap();
            std::io::copy(&mut &file, &mut incoming).unwrap();
            incoming
        };
        let install = |archive: Incoming| {
            let target = Destination::open(&copy).unwrap();
            place(archive, &temp, &target, u64::MAX, |new| {
                let old = swap(&new, &target, None).map_err(|e| e.to_string())?;
                std::fs::remove_dir_all(old.unwrap()).map_err(|e| e.to_string())
            })
            .unwrap()
        };
        // (The volume's own directory has an old time, which the copy's has not.)
        let old = std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000));
        std::fs::File::open(&primary).unwrap().set_times(old).unwrap();
        let first = taken(packed(&primary, &temp, None, None).unwrap().unwrap());
        let have = install(first);
        let base = crate::backups::stream(&copy, crate::delta::Cutter::new())
            .unwrap()
            .finish();
        let hashes = crate::delta::hashes_in(&crate::delta::hashes(&base)).unwrap();
        assert!(packed(&primary, &temp, Some(&have), Some(&hashes)).unwrap().is_none());
        // A file more before the big one, one byte in the big one, and one file gone.
        std::fs::write(primary.join("a-new"), "new").unwrap();
        noise[6 << 20] ^= 1;
        std::fs::write(primary.join("big"), &noise).unwrap();
        std::fs::remove_file(primary.join("sub/z")).unwrap();
        // (As where only what is further down changed: the first piece is the copy's own.)
        std::fs::File::open(&primary).unwrap().set_times(old).unwrap();
        let delta = packed(&primary, &temp, Some(&have), Some(&hashes)).unwrap().unwrap();
        let sent = delta.metadata().unwrap().len();
        assert!(sent < 9 << 20, "{sent} of 12 MiB");
        let delta = taken(delta);
        assert!(rebuilt(&delta, &base, &copy, &temp, 1 << 20).is_err());
        let now = install(rebuilt(&delta, &base, &copy, &temp, u64::MAX).unwrap());
        assert!(packed(&primary, &temp, Some(&now), None).unwrap().is_none());
        assert!(std::fs::read(copy.join("big")).unwrap() == noise);
        assert_eq!(std::fs::read_to_string(copy.join("a-new")).unwrap(), "new");
        assert!(copy.join("sub").is_dir() && !copy.join("sub/z").exists());
        // The copy is another now than the one the pieces are of.
        let said = rebuilt(&delta, &base, &copy, &temp, u64::MAX).err().unwrap();
        assert!(said.contains("not the one they were made for"), "{said}");
        drop(delta);
        assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 0);
    }

    /// A sync as it goes between two nodes, by the routes a node has: the first copy whole, then what
    /// changed and that alone; the whole again from a primary of an older kithd, which has no such
    /// route, and from one that cannot make the list. (Were the route lost, every sync would send all
    /// there is and say nothing.)
    #[tokio::test]
    async fn a_sync_asks_for_what_changed_and_takes_the_whole_where_it_cannot_have_that() {
        use crate::cluster::pinned_peer::{at, node, shared_of};
        use crate::cluster::{Cluster, Peer};
        use axum::response::IntoResponse;
        let ca = crate::pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "a"), node(&ca, "b"));
        let print = |id: &crate::pki::Identity| Some(crate::pki::print_of(&id.cert).unwrap());
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = crate::cluster::listen(tcp, crate::pki::server_config(&a).unwrap()).unwrap();
        let (there, here) = (at("a", &address, print(&a)), at("b", "", print(&b)));
        let primary = shared_of("sync-primary", Cluster::new(a, None).unwrap(), &[here]).await;
        let replica = shared_of("sync-replica", Cluster::new(b, None).unwrap(), &[]).await;
        let volume = json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "data", "namespace": "default" },
                             "spec": { "node": "a", "path": "d", "replicas": 2 } });
        let status = json!({ "primary": "a", "replicas": ["b"], "primary-epoch": "a-1" });
        let dir = |shared: &Shared| {
            let mut held = shared.store.lock().unwrap();
            held.store.put(serde_json::from_value(volume.clone()).unwrap());
            held.store.set_status(KEY, Some(status.clone())).unwrap();
            crate::volumes::replicated(&held.store).remove(0).1
        };
        let (from, to) = (dir(&primary), dir(&replica));
        let state = |shared: &Shared| shared.logs.parent().unwrap().to_path_buf();
        // What the primary was asked, and how long its answer was; and what is to be answered instead.
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let instead = Arc::new(std::sync::Mutex::new(None::<StatusCode>));
        let (noted, answers) = (asked.clone(), instead.clone());
        let note = move |request: axum::extract::Request, next: axum::middleware::Next| {
            let (noted, answers) = (noted.clone(), answers.clone());
            async move {
                let method = request.method().to_string();
                let refused = answers.lock().unwrap().filter(|_| method == "POST");
                let answer = match refused {
                    Some(status) => status.into_response(),
                    None => next.run(request).await,
                };
                let length = answer
                    .headers()
                    .get("content-length")
                    .and_then(|n| n.to_str().ok()?.parse::<u64>().ok());
                noted
                    .lock()
                    .unwrap()
                    .push((method, answer.status().as_u16(), length.unwrap_or(0)));
                answer
            }
        };
        let app = crate::cluster::node_router(primary.clone()).layer(axum::middleware::from_fn(note));
        let app = app.into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let client = replica.cluster.as_ref().unwrap().to(&there).unwrap();
        let synced = async || {
            sync(&replica, &client, &address, &state(&replica), &to, 9)
                .await
                .unwrap();
            let read = |shared: &Shared, dir: &Dir| {
                let held = crate::root_part::volume(&state(shared), dir).unwrap();
                (
                    std::fs::read(held.held().join("big")).unwrap(),
                    std::fs::read(held.held().join("note")).unwrap(),
                )
            };
            assert!(read(&primary, &from) == read(&replica, &to));
            std::mem::take(&mut *asked.lock().unwrap())
        };
        let mut noise = vec![0; 12 << 20];
        blake3::Hasher::new().finalize_xof().fill(&mut noise);
        let files = crate::root_part::volume(&state(&primary), &from).unwrap();
        std::fs::write(files.held().join("big"), &noise).unwrap();
        // (First in the archive, and never changed: the piece it begins with has the volume's own directory
        // too, and is taken from the copy.)
        std::fs::write(files.held().join("0-first"), &noise[..2 << 20]).unwrap();
        let mut change = |note: &str| {
            noise[6 << 20] ^= 1;
            std::fs::write(files.held().join("big"), &noise).unwrap();
            std::fs::write(files.held().join("note"), note).unwrap();
            // (Made long ago, as a volume's own directory mostly is: its copy's is not.)
            let old = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
            let old = std::fs::FileTimes::new().set_modified(old);
            std::fs::File::open(files.held()).unwrap().set_times(old).unwrap();
        };
        change("first");
        let first = synced().await;
        assert!(
            matches!(&first[..], [(how, 200, size)] if how == "GET" && *size > 12 << 20),
            "{first:?}"
        );
        change("second");
        let second = synced().await;
        assert!(
            matches!(&second[..], [(how, 200, size)] if how == "POST" && *size < 9 << 20),
            "{second:?}"
        );
        // After a crash the old copy may still be beside the new one. Even a
        // no-change reply must leave it cleaned up, without another swap.
        let copy = crate::root_part::volume(&state(&replica), &to).unwrap();
        let old = beside_copy(copy.real(), None).unwrap();
        std::fs::create_dir(&old).unwrap();
        std::fs::write(old.join("file"), "replaced").unwrap();
        let same = synced().await;
        assert!(matches!(&same[..], [(how, 304, _)] if how == "POST"), "{same:?}");
        assert!(!old.try_exists().unwrap(), "stale copy left after an unchanged sync");
        for refused in [StatusCode::METHOD_NOT_ALLOWED, StatusCode::INTERNAL_SERVER_ERROR] {
            *instead.lock().unwrap() = Some(refused);
            change(refused.as_str());
            let whole = synced().await;
            assert!(
                matches!(&whole[..], [(ask, no, _), (how, 200, size)]
                    if ask == "POST" && *no == refused.as_u16() && how == "GET" && *size > 12 << 20),
                "{whole:?}"
            );
        }
        // (The other route that a node writes by and that is quietly done without when it is not there.)
        let put = client.put(format!("https://{address}/v1/blob-copy/x")).body("x").send();
        assert_ne!(put.await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    /// A marker is replaced as a whole: its text is the new one, and no temp file is left beside it.
    #[test]
    fn a_marker_is_replaced_whole_with_no_temp_file_left_beside_it() {
        let root = crate::scratch::Scratch::new("kith-replica-whole");
        let path = root.join("default").join("data");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        write_synced(&path, "a-1\nhash").unwrap();
        write_synced(&path, "a-2\nhash2").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let names: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!((text.as_str(), names), ("a-2\nhash2", vec!["data".to_string()]));
    }

    fn volume_dir() -> Dir {
        Dir {
            namespace: "default".into(),
            name: "data".into(),
            path: "d".into(),
            node: "a".into(),
            encrypted: false,
        }
    }

    /// A copy synced while the primary was `a` is not one of the Volume once its primary has gone
    /// to another node and back in between, with no look at it: the epoch has moved on, so the
    /// next sync sets the directory aside (its writes, if any, stay in `.PATH.was-TIME`).
    #[test]
    fn a_copy_synced_under_an_earlier_epoch_is_not_trusted_after_a_promotion_and_a_demotion() {
        let state = crate::scratch::Scratch::new("kith-replica-epoch");
        let dir = volume_dir();
        let before = store(json!({ "primary": "a", "replicas": ["b"], "primary-epoch": "a-1" }));
        write_marker(&state, &dir, &epoch_of(&before, &dir), "hash");
        let kept = recorded(&state, &dir, &epoch_of(&before, &dir));
        // Promoted to b and demoted back to a between two looks: the epoch is a new one.
        let after = store(json!({ "primary": "a", "replicas": ["b"], "primary-epoch": "a-3" }));
        let demoted = recorded(&state, &dir, &epoch_of(&after, &dir));
        assert_eq!((kept.as_deref(), demoted), (Some("hash"), None));
    }

    /// A marker is kept only while this node is a replica of the Volume: once it is the primary,
    /// or no longer one of its replicas, the marker goes, outside the sync loop.
    #[test]
    fn settle_drops_the_marker_of_a_volume_this_node_is_not_a_replica_of() {
        let state = crate::scratch::Scratch::new("kith-replica-settle");
        let dir = volume_dir();
        write_marker(&state, &dir, "a-1", "hash");
        std::fs::write(pieces(&state, &dir), "list").unwrap();
        settle(
            &state,
            &store(json!({ "primary": "a", "replicas": ["b"], "primary-epoch": "a-1" })),
            "b",
        );
        let kept = marker(&state, &dir).is_file() && pieces(&state, &dir).is_file();
        settle(
            &state,
            &store(json!({ "primary": "b", "replicas": ["a"], "primary-epoch": "b-2" })),
            "b",
        );
        let gone = !marker(&state, &dir).is_file() && !pieces(&state, &dir).is_file();
        assert_eq!((kept, gone), (true, true));
    }

    /// A promotion stamps the Volume with a new primary epoch, and a status that does not change
    /// the primary is not given one.
    #[test]
    fn a_new_primary_gets_a_new_epoch() {
        let copy = store(json!({ "primary": "a", "replicas": ["b"], "primary-epoch": "a-1", "synced": { "b": 100 } }));
        let lost = |node: &str| (node == "a").then(|| Duration::from_secs(600));
        let (key, fields) = writes(&copy, &lost, GRACE).pop().unwrap();
        assert_eq!(key, KEY);
        let epoch = fields["primary-epoch"].as_str().unwrap_or_default();
        assert!(fields["primary"] == "b" && epoch.starts_with("b-"), "{fields:?}");
    }

    /// A copy that could not be brought up to date is tried again soon, not after the Volume's whole `sync`: one was
    /// left for an hour because the new primary had not read yet that it is one. The pauses grow, and none is
    /// longer than `sync`. One that came through is left for `sync`, as before.
    #[test]
    fn a_copy_that_failed_is_tried_again_soon_and_one_that_came_through_after_its_sync() {
        let of = |node: &str, epoch: &str| (node.to_string(), epoch.to_string());
        let (hour, day, a) = (3600, 86_400, of("a", "a-1"));
        let due = |of: &Of, at: (Option<u64>, Option<u64>), failed: Option<&Failed>, every: u64, now: u64| {
            is_due((KEY, of), at, failed, every, now)
        };
        // How long it is left after each of `n` failures in a row, each a minute long.
        let waits = |every: u64, n: usize| -> Vec<u64> {
            let (mut now, mut failed, mut waits) = (1000, None, Vec::new());
            for _ in 0..n {
                now += 60;
                failed = Some(Failed::after(failed.as_ref(), a.clone(), None, now, every));
                let wait = (0..).find(|wait| due(&a, (None, None), failed.as_ref(), every, now + wait));
                waits.extend(wait);
                now += wait.unwrap();
            }
            waits
        };
        let long = waits(hour, 12);
        assert!((10..=12).contains(&long[0]) && (20..=25).contains(&long[1]), "{long:?}");
        assert!(long.is_sorted() && long[11] == hour, "{long:?}");
        assert!(waits(30, 12).iter().all(|wait| *wait <= 30), "longer than its `sync`");
        // (Each try may read and send the whole volume: one that can never succeed costs in the end what it did.)
        assert_eq!(
            waits(day, 16)[15],
            day,
            "one that fails for good is tried more often than by `sync`"
        );

        // One that came through is left for `sync`, and one that never did is due; also where this node had the
        // Volume itself meanwhile, which takes the time of its own last sync out of the status.
        assert!(!due(&a, (Some(1020), None), None, hour, 1020 + hour - 1));
        assert!(due(&a, (Some(1020), None), None, hour, 1020 + hour));
        assert!(due(&a, (None, None), None, hour, 1021));
        // The Volume is at another node now, or at this one again: what was said before holds nothing back.
        let mut lasting = Failed::after(None, a.clone(), None, 6000, hour);
        for _ in 0..9 {
            lasting = Failed::after(Some(&lasting), a.clone(), None, 6000, hour);
        }
        assert!(!due(&a, (None, None), Some(&lasting), hour, 6001));
        for now_at in [of("c", "c-2"), of("a", "a-3")] {
            assert!(due(&now_at, (None, None), Some(&lasting), hour, 6001));
            let first = Failed::after(Some(&lasting), now_at, None, 6001, hour);
            assert_eq!(first.pause, AGAIN);
        }
        // An ask goes at once, whatever failed before it; but one that was tried itself waits for the pause.
        assert!(due(&a, (Some(5999), Some(6000)), Some(&lasting), hour, 6001));
        // (Its own first one, however long the copy failed before.)
        let asked = Failed::after(Some(&lasting), a.clone(), Some(6000), 6001, hour);
        assert_eq!(asked.pause, AGAIN);
        assert_eq!(
            Failed::after(Some(&asked), a.clone(), Some(6000), 6001, hour).pause,
            2 * AGAIN
        );
        assert!(!due(&a, (Some(5999), Some(6000)), Some(&asked), hour, 6002));
        assert!(due(&a, (Some(5999), Some(6000)), Some(&asked), hour, 6016));
        assert!(due(&a, (Some(5999), Some(6005)), Some(&asked), hour, 6006));
    }

    /// The new primary has not read yet that it is one, and refuses the node that is to have a copy (which led, and
    /// knew first): that one asks again once the pause is over, not after the Volume's `sync` of an hour. Until it
    /// is over nobody is asked; and the copy counts as brought up to date only when it was.
    #[tokio::test]
    async fn a_copy_refused_by_a_primary_that_does_not_know_yet_is_brought_up_to_date_soon_after() {
        use crate::cluster::pinned_peer::{at, node, shared_of};
        use crate::cluster::{Cluster, Peer};
        let ca = crate::pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "a"), node(&ca, "b"));
        let print = |id: &crate::pki::Identity| Some(crate::pki::print_of(&id.cert).unwrap());
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = crate::cluster::listen(tcp, crate::pki::server_config(&a).unwrap()).unwrap();
        let (there, here) = (at("a", &address, print(&a)), at("b", "", print(&b)));
        let primary = shared_of("retry-primary", Cluster::new(a, None).unwrap(), &[here]).await;
        let replica = shared_of("retry-replica", Cluster::new(b, None).unwrap(), &[there]).await;
        // (The copy's node writes when it was brought up to date: it leads a cluster of its own here, once it does.)
        let id = replica.raft.metrics().borrow().id;
        let alone = BTreeMap::from([(id, kith_store::openraft::BasicNode::new(""))]);
        let volume = json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "data", "namespace": "default" },
                             "spec": { "node": "a", "path": "d", "replicas": 2, "sync": "1h" } });
        let says = |shared: &Shared, status: Value| {
            let mut held = shared.store.lock().unwrap();
            held.store.put(serde_json::from_value(volume.clone()).unwrap());
            held.store.set_status(KEY, Some(status)).unwrap();
            crate::volumes::replicated(&held.store).remove(0).1
        };
        let from = says(
            &primary,
            json!({ "primary": "a", "replicas": [], "primary-epoch": "a-1" }),
        );
        let to = says(
            &replica,
            json!({ "primary": "a", "replicas": ["b"], "primary-epoch": "a-1" }),
        );
        let state = |shared: &Shared| shared.logs.parent().unwrap().to_path_buf();
        let files = crate::root_part::volume(&state(&primary), &from).unwrap();
        std::fs::write(files.held().join("file"), "before").unwrap();
        let answers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let noted = answers.clone();
        let note = move |request: axum::extract::Request, next: axum::middleware::Next| {
            let noted = noted.clone();
            async move {
                let answer = next.run(request).await;
                noted.lock().unwrap().push(answer.status().as_u16());
                answer
            }
        };
        let app = crate::cluster::node_router(primary.clone()).layer(axum::middleware::from_fn(note));
        let app = app.into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });

        let mut known = Known::default();
        let asked = async |known: &mut Known, now: u64| {
            round(&replica, &state(&replica), known, now).await;
            std::mem::take(&mut *answers.lock().unwrap())
        };
        let synced = || {
            let held = replica.store.lock().unwrap();
            synced_at(held.store.get(KEY).unwrap().status.as_ref().unwrap())
                .get("b")
                .copied()
        };
        // It is asked to take the Volume over, and comes up to date; but nothing can be written, with no leader. So the
        // ask is not answered, and stays; and it is not tried again at once, for as long as that lasts.
        let ask = json!({ "to": "b", "at": 500 });
        let copied = |epoch: &str| json!({ "primary": "a", "replicas": ["b"], "primary-epoch": epoch });
        says(&primary, copied("a-0"));
        let mut handover = copied("a-0");
        handover["handover"] = ask.clone();
        says(&replica, handover);
        let given = asked(&mut known, 1000).await;
        assert!(given.contains(&200), "{given:?}");
        assert!(
            known.answered.is_empty() && synced().is_none(),
            "answered, and nobody can read it"
        );
        let over = known.failed[KEY].at;
        let state_of = state(&replica);
        assert!(
            !round(&replica, &state_of, &mut known, over + 5).await,
            "a round after a round"
        );
        assert_eq!(std::mem::take(&mut *answers.lock().unwrap()), [0u16; 0]);
        replica.raft.initialize(alone).await.unwrap();
        let leads = replica.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        assert!(!asked(&mut known, over + 15).await.is_empty());
        let done = replica
            .store
            .lock()
            .unwrap()
            .store
            .get(KEY)
            .unwrap()
            .status
            .clone()
            .unwrap();
        assert_eq!(done["handover-done"], ask, "the ask is lost: {done}");
        assert_eq!(synced(), Some(over + 15));

        // The Volume was elsewhere meanwhile, and is at `a` again, which has not read that yet.
        std::fs::write(files.held().join("file"), "fresh").unwrap();
        says(
            &primary,
            json!({ "primary": "b", "replicas": [], "primary-epoch": "b-0" }),
        );
        says(&replica, copied("a-1"));
        let refused = asked(&mut known, 1000).await;
        assert!(refused.contains(&403) && !refused.contains(&200), "{refused:?}");
        assert_eq!(synced(), None, "a try that failed is no sync");
        // (When it is over is what the round itself put down: this machine may have taken a while for it.)
        let over = known.failed[KEY].at;
        assert_eq!(
            asked(&mut known, over + 5).await,
            [0u16; 0],
            "asked before the pause was over"
        );
        // It has read now that it is the primary, and of whom.
        says(
            &primary,
            json!({ "primary": "a", "replicas": ["b"], "primary-epoch": "a-1" }),
        );
        let soon = over + 15;
        let given = asked(&mut known, soon).await;
        assert!(
            given.contains(&200),
            "not asked again for the Volume's whole `sync`: {given:?}"
        );
        let copy = crate::root_part::volume(&state(&replica), &to).unwrap();
        assert_eq!(std::fs::read_to_string(copy.held().join("file")).unwrap(), "fresh");
        assert_eq!(synced(), Some(soon));
        assert!(known.said.is_empty(), "{:?}", known.said);
        // And then as the Volume says.
        assert_eq!(asked(&mut known, soon + 3599).await, [0u16; 0]);
        assert!(!asked(&mut known, soon + 3600).await.is_empty());
    }

    /// Of many copies that failed at once not all are due again at once.
    #[test]
    fn copies_that_failed_together_are_not_all_tried_again_together() {
        let (mut failed, of) = (None, ("a".to_string(), "a-1".to_string()));
        for _ in 0..5 {
            failed = Some(Failed::after(failed.as_ref(), of.clone(), None, 1000, 3600));
        }
        let wait = |n: u64| {
            let key = format!("Volume/default/v{n}");
            (0..).find(|wait| is_due((&key, &of), (None, None), failed.as_ref(), 3600, 1000 + wait))
        };
        let waits: BTreeSet<Option<u64>> = (0..40).map(wait).collect();
        assert!(waits.len() > 10, "{waits:?}");
    }

    fn store(status: Value) -> Store {
        let mut store = Store::default();
        let node = |name: &str| json!({ "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": name }, "spec": {} });
        let volume = json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "data" },
            "spec": { "node": "a", "path": "d", "replicas": 2 } });
        let alone = json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "alone" },
            "spec": { "node": "a", "path": "e" } });
        let resources = [node("a"), node("b"), node("c"), volume, alone];
        let resources = resources
            .into_iter()
            .map(|r| serde_json::from_value(r).unwrap())
            .collect();
        kith_store::run(&mut store, Command::Apply { resources, at: 0 }).unwrap();
        let statuses = vec![("Volume/default/data".to_string(), status.as_object().unwrap().clone())];
        kith_store::run(&mut store, Command::Patch { statuses }).unwrap();
        store
    }

    const KEY: &str = "Volume/default/data";
    const GRACE: Duration = Duration::from_secs(60);

    fn decided(store: &Store, lost: &[(&str, u64)]) -> Option<(String, Vec<String>)> {
        let lost = |node: &str| {
            lost.iter()
                .find(|(name, _)| *name == node)
                .map(|(_, secs)| Duration::from_secs(*secs))
        };
        let mut writes = writes(store, &lost, GRACE);
        assert!(writes.len() <= 1, "only the volume with replicas is written of");
        let (key, fields) = writes.pop()?;
        assert_eq!(key, KEY);
        Some((
            fields["primary"].as_str().unwrap().to_string(),
            names(&fields["replicas"]),
        ))
    }

    #[test]
    fn a_volumes_replica_is_another_node_that_is_there_and_stays_the_same() {
        let (primary, replicas) = decided(&store(json!({})), &[]).unwrap();
        assert_eq!((primary.as_str(), replicas.len()), ("a", 1));
        assert!(replicas[0] == "b" || replicas[0] == "c");
        // Written once: nothing more to say when the status says it.
        let said = store(json!({ "primary": "a", "replicas": replicas }));
        assert_eq!(decided(&said, &[]), None);
        // Never on a node that is not there, never the primary itself.
        let other = if replicas[0] == "b" { "c" } else { "b" };
        let (_, without) = decided(&store(json!({})), &[(&replicas[0], 0)]).unwrap();
        assert_eq!(without, [other]);
        assert_eq!(
            decided(&store(json!({})), &[("b", 0), ("c", 0)]).unwrap().1,
            Vec::<String>::new()
        );
        // A replica quiet for a moment stays; one gone for the grace gives way to another.
        assert_eq!(decided(&said, &[(&replicas[0], 59)]), None);
        assert_eq!(decided(&said, &[(&replicas[0], 60)]).unwrap().1, [other]);
    }

    #[test]
    fn the_replica_synced_last_takes_over_when_the_primary_is_lost_for_the_grace() {
        let synced = store(json!({ "primary": "a", "replicas": ["b"], "synced": { "b": 100 } }));
        assert_eq!(decided(&synced, &[("a", 59)]), None);
        // b has it now; the copy that is short is made on c (a is not there to be one).
        assert_eq!(
            decided(&synced, &[("a", 60)]).unwrap(),
            ("b".to_string(), vec!["c".to_string()])
        );
        // When a node that is no replica any more synced is forgotten: picked again, it starts over.
        let stale = store(json!({ "primary": "a", "replicas": ["b"], "synced": { "b": 100, "c": 50 } }));
        let (_, fields) = writes(&stale, &|_| None, GRACE).pop().unwrap();
        assert_eq!(fields["synced"], json!({ "b": 100 }));
        // A replica that never had a copy takes nothing over: the volume waits for its node.
        let never = store(json!({ "primary": "a", "replicas": ["b"] }));
        assert_eq!(decided(&never, &[("a", 600)]), None);
        // Of two, the one synced last; of those, only one that is there.
        let mut two = store(json!({ "primary": "a", "replicas": ["b", "c"], "synced": { "b": 100, "c": 200 } }));
        let more = json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "data" },
            "spec": { "node": "a", "path": "d", "replicas": 3 } });
        let resources = vec![serde_json::from_value(more).unwrap()];
        kith_store::run(&mut two, Command::Apply { resources, at: 1 }).unwrap();
        assert_eq!(
            decided(&two, &[("a", 60)]).unwrap(),
            ("c".to_string(), vec!["b".to_string()])
        );
        assert_eq!(decided(&two, &[("a", 60), ("c", 0)]).unwrap().0, "b");
        // A worker's copy takes over only when no control node has one, whatever time it says.
        let worker = json!({ "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": "c" },
            "spec": { "trust": "worker" } });
        let resources = vec![serde_json::from_value(worker).unwrap()];
        kith_store::run(&mut two, Command::Apply { resources, at: 2 }).unwrap();
        assert_eq!(decided(&two, &[("a", 60)]).unwrap().0, "b");
        assert_eq!(decided(&two, &[("a", 60), ("b", 0)]).unwrap().0, "c");
    }

    #[test]
    fn a_volumes_copy_is_for_its_replicas() {
        let said = store(json!({ "primary": "a", "replicas": ["b"], "synced": { "b": 100 } }));
        assert!(replica_of(&said, KEY, "b"));
        // Not a node that is none, not one with no name, not for a Volume with no replicas.
        for (key, node) in [
            (KEY, "c"),
            (KEY, ""),
            ("Volume/default/alone", "b"),
            ("Volume/default/gone", "b"),
        ] {
            assert!(!replica_of(&said, key, node), "{key} {node}");
        }
    }

    #[test]
    fn a_volume_is_where_its_replica_took_over_and_its_status_keeps_saying_so() {
        let moved = store(json!({ "primary": "b", "replicas": ["c"], "synced": { "c": 5 } }));
        assert_eq!(crate::volumes::dir(&moved, "default", "data").unwrap().node, "b");
        // The rest of the status is worked out again each round: what is said of the copies stays.
        let again = crate::volumes::resolve(&moved).status;
        assert_eq!(
            again[KEY],
            Some(json!({ "primary": "b", "replicas": ["c"], "synced": { "c": 5 } }))
        );
        // With `replicas` lowered again it stays where it took over, and says only that:
        // never back, by itself, to the old copy on the node it was made on.
        let mut lowered = moved;
        let one = |node: &str| {
            let volume = json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "data" },
                "spec": { "node": node, "path": "d" } });
            let resources = vec![serde_json::from_value(volume).unwrap()];
            Command::Apply { resources, at: 2 }
        };
        kith_store::run(&mut lowered, one("a")).unwrap();
        assert_eq!(crate::volumes::dir(&lowered, "default", "data").unwrap().node, "b");
        assert_eq!(
            crate::volumes::resolve(&lowered).status[KEY],
            Some(json!({ "primary": "b" }))
        );
        assert!(!replica(
            &lowered,
            &crate::volumes::dir(&lowered, "default", "data").unwrap(),
            "b"
        ));
        // Until its `node` names where it is: then nothing more is said.
        kith_store::run(&mut lowered, one("b")).unwrap();
        assert_eq!(crate::volumes::resolve(&lowered).status[KEY], None);
    }

    #[test]
    fn replica_swap_after_parent_replaced_by_link_touches_nothing_outside() {
        let root = crate::scratch::Scratch::new("kith-replica-parent");
        let (parent, moved, outside) = (root.join("parent"), root.join("moved"), root.join("outside"));
        for folder in [&parent, &outside] {
            std::fs::create_dir_all(folder.join("d")).unwrap();
            std::fs::write(folder.join("d/old"), "original").unwrap();
            std::fs::create_dir_all(folder.join(".d.restoring")).unwrap();
            std::fs::write(folder.join(".d.restoring/new"), "copy").unwrap();
        }
        let into = Destination::open(&parent.join("d")).unwrap();
        let new = parent.join(".d.restoring");
        std::fs::rename(&parent, &moved).unwrap();
        std::os::unix::fs::symlink(&outside, &parent).unwrap();
        swap(&new, &into, Some(7)).unwrap();
        assert!(outside.join("d/old").exists() && outside.join(".d.restoring/new").exists());
        assert!(!outside.join(".d.was-7").exists());
        assert!(moved.join("d/new").exists() && moved.join(".d.was-7/old").exists());
    }

    /// `put_in`'s part after the store is let go: a swap, and the copy it sets aside removed.
    fn swap_and_remove(new: &Path, dir: &Path, aside: Option<u64>) -> std::io::Result<()> {
        let target = Destination::open(dir)?;
        if let Some(gone) = swap(new, &target, aside)? {
            let _ = crate::controller::storage::remove_tree(&gone, &|| false);
        }
        Ok(())
    }

    #[test]
    fn a_replica_swaps_in_what_it_was_sent_and_sets_aside_what_it_was_not() {
        let root = crate::scratch::Scratch::new("kith-replica-swap");
        let (dir, new) = (root.join("d"), root.join(".d.restoring"));
        let fill = |at: &Path, text: &str| {
            std::fs::create_dir_all(at).unwrap();
            std::fs::write(at.join("file"), text).unwrap();
        };
        // The first copy, where there was nothing; then the next, in its place.
        fill(&new, "one");
        swap_and_remove(&new, &dir, Some(7)).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("file")).unwrap(), "one");
        fill(&new, "two");
        swap_and_remove(&new, &dir, None).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("file")).unwrap(), "two");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        // What was this node's own (it was the primary) is kept beside the copy.
        fill(&new, "three");
        swap_and_remove(&new, &dir, Some(9)).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("file")).unwrap(), "three");
        assert_eq!(std::fs::read_to_string(root.join(".d.was-9/file")).unwrap(), "two");
    }

    /// A Volume named `data.old` or `data.was-1` is another Volume's directory beside `data`:
    /// swapping `data` leaves it as it is, and what it sets aside is `.data.old` or `.data.was-N`,
    /// a name no Volume has (a Volume's name starts with a letter or a digit).
    #[test]
    fn a_swap_leaves_a_sibling_volume_named_like_its_set_aside_directories() {
        let root = crate::scratch::Scratch::new("kith-replica-sibling");
        let (dir, new) = (root.join("data"), root.join(".data.restoring"));
        let fill = |at: &Path, text: &str| {
            std::fs::create_dir_all(at).unwrap();
            std::fs::write(at.join("file"), text).unwrap();
        };
        fill(&root.join("data.old"), "sibling old");
        fill(&root.join("data.was-1"), "sibling was");
        fill(&dir, "copy");
        fill(&new, "sent");
        swap_and_remove(&new, &dir, None).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("file")).unwrap(), "sent");
        assert_eq!(
            std::fs::read_to_string(root.join("data.old/file")).unwrap(),
            "sibling old"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("data.was-1/file")).unwrap(),
            "sibling was"
        );
        assert!(!root.join(".data.old").exists());
        // What was this node's own is kept as `.data.was-9`, and the sibling is still there.
        fill(&new, "kept");
        swap_and_remove(&new, &dir, Some(9)).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("file")).unwrap(), "kept");
        assert_eq!(std::fs::read_to_string(root.join(".data.was-9/file")).unwrap(), "sent");
        assert!(!root.join("data.was-9").exists());
        assert_eq!(
            std::fs::read_to_string(root.join("data.old/file")).unwrap(),
            "sibling old"
        );
    }

    /// What a primary sends: a tar of one file of `size` bytes, as bytes taken in.
    fn sent(temp: &Path, size: usize) -> Incoming {
        let mut tar = tar::Builder::new(Incoming::new(temp).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_size(size as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, "big", &vec![5u8; size][..]).unwrap();
        tar.into_inner().unwrap()
    }

    #[test]
    fn replica_put_in_removes_a_copy_it_was_not_to_keep_after_it_lets_go_of_the_store() {
        let root = crate::scratch::Scratch::new("kith-replica-putin");
        let (into, new, marker) = (root.join("d"), root.join(".d.restoring"), root.join("marker"));
        std::fs::create_dir_all(&new).unwrap();
        let mut state = kith_store::State::default();
        state.store = store(json!({}));
        let state = std::sync::Mutex::new(state);
        let dir = Dir {
            namespace: "default".into(),
            name: "data".into(),
            path: String::new(),
            node: "a".into(),
            encrypted: false,
        };
        // (This node, "a", has the Volume: it is no replica of it, and the copy goes.)
        let (running, running_in) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (state, dir, new, into, marker) = (&state, &dir, &new, &into, &marker);
        std::thread::scope(|scope| {
            let put = scope.spawn(move || {
                put_in(
                    state,
                    dir,
                    "a",
                    new,
                    &Destination::open(into).unwrap(),
                    marker,
                    None,
                    "",
                    |new| {
                        running.send(()).unwrap();
                        released.recv().unwrap();
                        std::fs::remove_dir_all(new).unwrap();
                    },
                )
            });
            // The removal is running and held: the store answers.
            running_in.recv().unwrap();
            assert!(state.try_lock().is_ok(), "the store is held while a copy is removed");
            assert!(new.exists());
            release.send(()).unwrap();
            let refused = put.join().unwrap().unwrap_err();
            assert!(refused.contains("not a replica"), "{refused}");
        });
        assert!(!new.exists());
    }

    /// A copy whose Volume's primary changed while it came is not put in: it is of another epoch,
    /// so it is removed (and sent again), and what is held stays as it was.
    #[test]
    fn replica_put_in_drops_a_copy_whose_primary_epoch_moved_while_it_came() {
        let root = crate::scratch::Scratch::new("kith-replica-epoch-putin");
        let (into, new, marker) = (root.join("d"), root.join(".d.restoring"), root.join("marker"));
        std::fs::create_dir_all(&into).unwrap();
        std::fs::write(into.join("file"), "held").unwrap();
        let fill = || {
            std::fs::create_dir_all(&new).unwrap();
            std::fs::write(new.join("file"), "sent").unwrap();
        };
        let mut state = kith_store::State::default();
        state.store = store(json!({ "primary": "a", "replicas": ["b"], "primary-epoch": "a-2" }));
        let state = std::sync::Mutex::new(state);
        let dir = Dir {
            namespace: "default".into(),
            name: "data".into(),
            path: String::new(),
            node: "a".into(),
            encrypted: false,
        };
        let remove = |path: &Path| std::fs::remove_dir_all(path).unwrap();
        fill();
        let refused = put_in(
            &state,
            &dir,
            "b",
            &new,
            &Destination::open(&into).unwrap(),
            &marker,
            Some(9),
            "a-1",
            remove,
        )
        .unwrap_err();
        let (kept, gone) = (std::fs::read_to_string(into.join("file")).unwrap(), !new.exists());
        fill();
        put_in(
            &state,
            &dir,
            "b",
            &new,
            &Destination::open(&into).unwrap(),
            &marker,
            Some(9),
            "a-2",
            remove,
        )
        .unwrap();
        let placed = std::fs::read_to_string(into.join("file")).unwrap();
        assert!(refused.contains("primary changed"), "{refused}");
        assert_eq!((kept.as_str(), gone, placed.as_str()), ("held", true, "sent"));
    }

    #[test]
    fn replica_put_in_lets_go_of_the_store_before_it_removes_the_copy_it_replaces() {
        let root = crate::scratch::Scratch::new("kith-replica-letgo");
        let (into, new, marker) = (root.join("d"), root.join(".d.restoring"), root.join("marker"));
        std::fs::create_dir_all(&into).unwrap();
        std::fs::write(into.join("file"), b"old").unwrap();
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("file"), b"new").unwrap();
        // This node, "b", is a replica of the Volume that "a" has: the copy it has is replaced.
        let mut state = kith_store::State::default();
        state.store = store(json!({ "replicas": ["b"], (EPOCH): "a-1" }));
        let state = std::sync::Mutex::new(state);
        let dir = Dir {
            namespace: "default".into(),
            name: "data".into(),
            path: String::new(),
            node: "a".into(),
            encrypted: false,
        };
        let (running, running_in) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (state, dir, new, into, marker) = (&state, &dir, &new, &into, &marker);
        let (removing, free) = std::thread::scope(|scope| {
            let put = scope.spawn(move || {
                put_in(
                    state,
                    dir,
                    "b",
                    new,
                    &Destination::open(into).unwrap(),
                    marker,
                    None,
                    "a-1",
                    |old| {
                        running.send(()).unwrap();
                        released.recv().unwrap();
                        std::fs::remove_dir_all(old).unwrap();
                    },
                )
            });
            // (A bounded wait: a removal that never comes is the failure, not a hang.)
            let removing = running_in.recv_timeout(Duration::from_secs(20)).is_ok();
            let free = state.try_lock().is_ok();
            let _ = release.send(());
            put.join().unwrap().unwrap();
            (removing, free)
        });
        assert!(removing, "the copy it replaces is not removed");
        assert!(free, "the store is held while the copy it replaces is removed");
        assert_eq!(std::fs::read_to_string(into.join("file")).unwrap(), "new");
        assert!(!root.join(".d.old").exists());
    }

    #[test]
    fn a_copy_a_swap_left_beside_a_volume_goes_once_the_volume_is_there() {
        let root = crate::scratch::Scratch::new("kith-replica-leftover");
        let (dir, old, own) = (root.join("d"), root.join(".d.old"), root.join(".d.was-9"));
        let fill = |at: &Path, text: &str| {
            std::fs::create_dir_all(at).unwrap();
            std::fs::write(at.join("file"), text).unwrap();
        };
        fill(&old, "replaced");
        fill(&own, "own");
        let target = Destination::open(&dir).unwrap();
        // A link in place of the Volume is no evidence that a good copy is present.
        std::os::unix::fs::symlink(&own, &dir).unwrap();
        assert!(clear_leftover(&target).is_err(), "followed a replacement link");
        assert!(old.exists());
        std::fs::remove_file(&dir).unwrap();
        // No Volume, or one just made empty: the copy beside it may be the only one, and stays.
        clear_leftover(&target).unwrap();
        assert!(old.exists(), "the only copy was removed");
        std::fs::create_dir_all(&dir).unwrap();
        clear_leftover(&target).unwrap();
        assert!(old.exists(), "the only copy was removed beside an empty Volume");
        // The Volume is there: what the swap replaced goes; what was this node's own stays.
        fill(&dir, "volume");
        clear_leftover(&target).unwrap();
        assert!(!old.exists(), "the replaced copy is left behind");
        assert!(own.exists());
        assert_eq!(std::fs::read_to_string(dir.join("file")).unwrap(), "volume");
    }

    #[test]
    fn a_sync_takes_the_copy_a_swap_left_out_before_it_asks_for_anything() {
        let root = crate::scratch::Scratch::new("kith-replica-sync-leftover");
        let (dir, old) = (root.join("d"), root.join(".d.old"));
        for (at, text) in [(&dir, "volume"), (&old, "replaced")] {
            std::fs::create_dir_all(at).unwrap();
            std::fs::write(at.join("file"), text).unwrap();
        }
        // (The call sync makes: the Volume's directory as `root_part` names it.)
        leftover_before_sync(|| Destination::open(&dir).map_err(|e| e.to_string())).unwrap();
        assert!(
            !old.exists(),
            "the copy a swap left is still there at the start of a sync"
        );
        assert_eq!(std::fs::read_to_string(dir.join("file")).unwrap(), "volume");
        // A Volume that cannot be opened is said, not taken for an empty one.
        assert!(leftover_before_sync(|| Err("no such Volume".to_string())).is_err());
    }

    #[test]
    fn a_volume_with_fewer_copies_than_asked_says_so_until_a_node_is_there_for_them() {
        let alone = |status: Value| {
            let mut store = Store::default();
            let resources = [
                json!({ "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": "a" }, "spec": {} }),
                json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "data" },
                        "spec": { "node": "a", "path": "d", "replicas": 2 } }),
            ];
            let resources = resources
                .into_iter()
                .map(|r| serde_json::from_value(r).unwrap())
                .collect();
            kith_store::run(&mut store, Command::Apply { resources, at: 0 }).unwrap();
            if !status.is_null() {
                let statuses = vec![(KEY.to_string(), status.as_object().unwrap().clone())];
                kith_store::run(&mut store, Command::Patch { statuses }).unwrap();
            }
            store
        };
        // Round one writes the primary and the shortfall together.
        let mut store = alone(Value::Null);
        let round = |store: &Store| writes(store, &|_| None, GRACE).pop().map(|(_, fields)| fields);
        let first = round(&store).expect("the first round writes");
        assert_eq!(first["short"], "1 of 2 copies: no other node for the rest");
        // Written as it is, a second round writes nothing.
        let statuses = vec![(KEY.to_string(), first.clone())];
        kith_store::run(&mut store, Command::Patch { statuses }).unwrap();
        assert!(round(&store).is_none(), "a second round writes nothing");
        // A node comes: the copy goes there and the shortfall is cleared.
        let node_b = json!({ "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": "b" }, "spec": {} });
        let resources = vec![serde_json::from_value(node_b).unwrap()];
        kith_store::run(&mut store, Command::Apply { resources, at: 0 }).unwrap();
        let later = round(&store).expect("a node is there: written");
        assert_eq!(later["short"], Value::Null);
        assert_eq!(names(&later["replicas"]), ["b"]);
    }

    #[test]
    fn replica_capped_keeps_the_copy_it_had_when_what_is_sent_unpacks_past_the_size() {
        let root = crate::scratch::Scratch::new("kith-replica-capped");
        let (temp, into) = (root.join("temp"), root.join("d"));
        std::fs::create_dir_all(&into).unwrap();
        std::fs::write(into.join("old"), "before").unwrap();
        let target = Destination::open(&into).unwrap();
        // (As `put_in` does: what the swap sets aside is removed after it, not by it.)
        let swapped = |new: PathBuf| {
            let gone = swap(&new, &target, None).map_err(|e| e.to_string())?;
            if let Some(gone) = gone {
                let _ = crate::controller::storage::remove_tree(&gone, &|| false);
            }
            Ok(())
        };
        let refused = place(sent(&temp, 98_304), &temp, &target, 98_303, swapped).unwrap_err();
        assert!(refused.contains("more than 98303 bytes"), "{refused}");
        // The copy as it was, nothing beside it and no archive left.
        assert_eq!(std::fs::read_to_string(into.join("old")).unwrap(), "before");
        assert!(!root.join(".d.restoring").exists() && !root.join(".d.old").exists());
        assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 0);
        // As much as the volume holds: the copy.
        place(sent(&temp, 98_304), &temp, &target, 98_304, swapped).unwrap();
        assert_eq!(std::fs::metadata(into.join("big")).unwrap().len(), 98_304);
        assert!(!into.join("old").exists());
    }

    #[test]
    fn replica_capped_does_not_sync_a_volume_that_is_gone_or_unreadable() {
        let mut store = store(json!({}));
        let dir = |name: &str| Dir {
            namespace: "default".into(),
            name: name.into(),
            path: String::new(),
            node: "a".into(),
            encrypted: false,
        };
        // No size: no cap, as before.
        assert_eq!(cap_of(&store, &dir("data")), Ok(u64::MAX));
        let gone = cap_of(&store, &dir("nope")).unwrap_err();
        assert!(gone.contains("Volume default/nope is gone"), "{gone}");
        // (A spec that does not parse cannot be applied, so only a gone one is tried.)
        let sized = json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "sized" },
            "spec": { "node": "a", "path": "f", "size": "1Mi" } });
        let resources = vec![serde_json::from_value(sized).unwrap()];
        kith_store::run(&mut store, Command::Apply { resources, at: 0 }).unwrap();
        assert_eq!(cap_of(&store, &dir("sized")), Ok(1 << 20));
    }

    #[tokio::test]
    async fn replica_capped_stops_a_primary_that_sends_more_than_the_volume_may_hold() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let serve = || async {
            let chunks = (0..400).map(|_| Ok::<_, std::io::Error>(vec![1u8; 10_000]));
            axum::body::Body::from_stream(futures_util::stream::iter(chunks))
        };
        tokio::spawn(async move { axum::serve(listener, axum::Router::new().fallback(serve)).await });
        let temp = crate::scratch::Scratch::new("kith-replica-sent");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut answer = reqwest::get(url).await.unwrap();
        let mut incoming = Incoming::new(&temp).unwrap();
        // (A volume of 1 MB is sent as much as 3 MB and a bit: 4 MB are more.)
        let most = crate::backups::download_cap(1_000_000);
        let said = crate::backups::receive(&mut answer, &mut incoming, QUIET, most).await;
        assert!(said.unwrap_err().contains("more than 3048576 bytes"));
        drop(incoming);
        assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 0);
    }

    /// Two replicas that write when they synced at once, each having read the status before the
    /// other's write came in, leave both times: each writes its own field and no other.
    #[test]
    fn two_replicas_writing_when_they_synced_at_once_keep_both_times() {
        let mut store = store(json!({ "primary": "a", "replicas": ["b", "c"] }));
        let patch = |node: &str, at: u64| Command::Patch {
            statuses: vec![(
                KEY.to_string(),
                Map::from_iter([(format!("{SYNCED}{node}"), Value::from(at))]),
            )],
        };
        // (Both made their write from the same view of the status; the store runs them one
        // after the other, in whichever order they arrive.)
        for order in [[("b", 100), ("c", 200)], [("c", 200), ("b", 100)]] {
            for (node, at) in order {
                kith_store::run(&mut store, patch(node, at)).unwrap();
            }
            let status = store.get(KEY).unwrap().status.clone().unwrap();
            assert_eq!(
                synced_at(&status),
                BTreeMap::from([("b".to_string(), 100), ("c".to_string(), 200)])
            );
            assert_eq!(status["primary"], "a", "the rest of the status stays");
        }
        // A later sync of one moves its time alone.
        kith_store::run(&mut store, patch("b", 300)).unwrap();
        let status = store.get(KEY).unwrap().status.clone().unwrap();
        assert_eq!(synced_at(&status)["b"], 300);
        assert_eq!(synced_at(&status)["c"], 200);
    }

    /// What an older kithd wrote (the whole `synced`) is read as before, the later of two times
    /// counts, and a node that stops being a replica loses both kinds of time.
    #[test]
    fn a_nodes_own_field_and_the_older_whole_object_are_read_together() {
        let both = store(json!({ "primary": "a", "replicas": ["b"], "synced": { "b": 100 }, "synced-b": 90 }));
        let status = both.get(KEY).unwrap().status.clone().unwrap();
        assert_eq!(synced_at(&status)["b"], 100);
        let newer = store(json!({ "primary": "a", "replicas": ["b"], "synced": { "b": 100 }, "synced-b": 150 }));
        let status = newer.get(KEY).unwrap().status.clone().unwrap();
        assert_eq!(synced_at(&status)["b"], 150);
        // A takeover goes to the replica with a time in its own field, as to one in the object.
        let own = store(json!({ "primary": "a", "replicas": ["b"], "synced-b": 100 }));
        assert_eq!(
            decided(&own, &[("a", 60)]).unwrap(),
            ("b".to_string(), vec!["c".to_string()])
        );
        // A node no replica any more: its field is nulled, once.
        let gone = store(json!({ "primary": "a", "replicas": ["b"], "synced-b": 100, "synced-c": 50 }));
        let (_, fields) = writes(&gone, &|_| None, GRACE).pop().unwrap();
        assert_eq!(fields["synced-c"], Value::Null);
        assert!(!fields.contains_key("synced-b"));
        let cleared = store(json!({ "primary": "a", "replicas": ["b"], "synced-b": 100, "synced-c": null }));
        assert_eq!(decided(&cleared, &[]), None);
        // The status the Volume's controller works out again keeps the fields of the copies.
        let again = crate::volumes::resolve(&gone).status;
        assert_eq!(again[KEY].as_ref().unwrap()["synced-b"], 100);
        assert!(is_copy_field(EPOCH) && is_copy_field("move") && is_copy_field("move-error"));
        assert!(is_copy_field("synced-w-b") && is_copy_field("primary") && !is_copy_field("claim"));
        assert!(is_copy_field("handover") && is_copy_field("handover-done") && is_copy_field("handover-error"));
    }

    fn patch(store: &mut Store, fields: Vec<(String, Map<String, Value>)>) {
        kith_store::run(store, Command::Patch { statuses: fields }).unwrap();
    }

    #[test]
    fn was_cleanup_expires_only_old_directories_for_this_volume() {
        let root = crate::scratch::Scratch::new("kith-was-clean");
        for name in [
            "data",
            ".data.was-9",
            ".data.was-10",
            ".data.was-23",
            ".other.was-8",
            ".data.was-1.tmp",
            ".data.was-+2",
            "data.was-3",
        ] {
            std::fs::create_dir_all(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("file"), b"kept").unwrap();
        }
        std::os::unix::fs::symlink("data", root.join(".data.was-1")).unwrap();
        let into = Destination::open(&root.join("data")).unwrap();
        clean_previous(&into, 20, None).unwrap();
        assert!(root.join(".data.was-9/file").is_file());
        clean_previous(&into, 20, Some(10)).unwrap();
        assert!(!root.join(".data.was-9").exists());
        assert!(root.join(".data.was-1").is_symlink());
        for name in [
            "data",
            ".data.was-10",
            ".data.was-23",
            ".other.was-8",
            ".data.was-1.tmp",
            ".data.was-+2",
            "data.was-3",
        ] {
            assert!(root.join(name).join("file").is_file(), "{name}");
        }
    }

    #[test]
    fn replicas_move_hands_a_volume_to_the_requested_copy_only_after_its_ack() {
        let mut s = store(json!({
            "primary":"a", "primary-epoch":"a-100", "replicas":["b","c"], "synced-c":800, "move":"b"
        }));
        let seen = |_: &str| (Some((4.0, 8e9)), None);
        let plan = crate::sched::handovers(&s, &seen, Duration::from_secs(300), None, false);
        assert_eq!(plan.get(KEY), Some(&Ok("b".into())));
        let asks = handover_writes(&s, &plan, 1000, &|_| false);
        patch(&mut s, asks);
        let state = |s: &Store| s.get(KEY).unwrap().status.clone().unwrap();
        assert_eq!(state(&s)["primary"], "a");
        assert_eq!(state(&s)[EPOCH], "a-100");
        assert_eq!(state(&s)["handover"]["to"], "b");
        assert!(handover_writes(&s, &plan, 1001, &|_| false).is_empty());
        let fields = serde_json::Map::from_iter([("handover-done".into(), state(&s)["handover"].clone())]);
        patch(&mut s, vec![(KEY.into(), fields)]);
        let switched = handover_writes(&s, &plan, 1002, &|_| false);
        patch(&mut s, switched);
        assert_eq!(state(&s)["primary"], "b");
        assert!(state(&s)[EPOCH].as_str().unwrap().starts_with("b-"));
        assert!(state(&s)["move"].is_null());
        assert!(state(&s)["move-error"].is_null());
    }

    #[test]
    fn replicas_move_a_failed_sync_leaves_the_old_primary_in_place() {
        let s = store(json!({
            "primary":"a","replicas":["b"],"move":"b",
            "handover":{"to":"b","at":100},
            "handover-error":{"to":"b","at":100,"why":"archive unavailable"}
        }));
        let fields = &handover_writes(&s, &to_b(), 101, &|_| false)[0].1;
        assert!(!fields.contains_key("primary") && fields["move"].is_null());
        assert_eq!(fields["move-error"]["why"], "archive unavailable");
        assert!(fields["handover"].is_null());
    }

    #[test]
    fn replicas_move_a_lost_destination_cannot_select_another_copy() {
        let s = store(json!({"primary":"a","replicas":["b","c"],"move":"b"}));
        let seen = |n: &str| (Some((4.0, 8e9)), (n == "b").then_some(Duration::from_secs(300)));
        let plan = crate::sched::handovers(&s, &seen, Duration::from_secs(300), None, false);
        assert!(plan[KEY].is_err());
        let fields = &handover_writes(&s, &plan, 1000, &|_| false)[0].1;
        assert!(!fields.contains_key("primary") && fields["move"].is_null());
        assert_eq!(fields["move-error"]["to"], "b");
    }

    /// The old primary was lost and the copy asked for took over by that: the move came about.
    #[test]
    fn replicas_move_that_a_failover_finished_is_no_failure() {
        let s = store(json!({"primary":"b","replicas":["c"],"move":"b"}));
        let seen = |n: &str| (Some((4.0, 8e9)), (n == "a").then_some(Duration::from_secs(300)));
        let plan = crate::sched::handovers(&s, &seen, Duration::from_secs(300), None, false);
        assert!(plan[KEY].is_err());
        let fields = &handover_writes(&s, &plan, 1000, &|_| false)[0].1;
        assert!(
            fields["move"].is_null() && !fields.contains_key("move-error"),
            "{fields:?}"
        );
    }

    /// What the plan says of a drained `a`: the Volume goes to `b`.
    fn to_b() -> BTreeMap<String, Result<String, String>> {
        BTreeMap::from([(KEY.to_string(), Ok("b".to_string()))])
    }

    /// A drain asks the other copy to come up to date now; the primary changes only once that copy
    /// says it is current, and not before; then the old node is a copy that syncs from the new one
    /// (and what it had is kept as `.PATH.was-TIME`, as in a failover: `swap` above).
    #[test]
    fn drain_hands_a_volume_over() {
        let mut said = store(json!({ "primary": "a", "replicas": ["b"], "synced-b": 100, "primary-epoch": "a-1" }));
        let ask = |store: &Store, at: u64| handover_writes(store, &to_b(), at, &|_| false);
        // 1. Asked of b, as of this moment; the primary is not touched.
        let mut asked = ask(&said, 1000);
        assert_eq!(asked.len(), 1);
        assert!(!asked[0].1.contains_key("primary"), "{asked:?}");
        assert_eq!(asked[0].1["handover"], json!({ "to": "b", "at": 1000 }));
        patch(&mut said, asked.split_off(0));
        assert_eq!(wanted(&said, "a"), None);
        assert_eq!(wanted(&said, "c"), None);
        assert_eq!(wanted(&said, "b"), Some((KEY.to_string(), 1000)));
        // 2. b is syncing: still a, a moment later too.
        assert!(ask(&said, 1001).is_empty());
        assert_eq!(crate::volumes::dir(&said, "default", "data").unwrap().node, "a");
        // 3. b says it is current (the answer to this very ask): now it is the primary, and a is
        // the copy, so that it syncs from b and keeps what it had as `.PATH.was-TIME`.
        let done = Map::from_iter([("handover-done".to_string(), json!({ "to": "b", "at": 1000 }))]);
        patch(&mut said, vec![(KEY.to_string(), done)]);
        assert_eq!(wanted(&said, "b"), None, "answered: not asked again");
        let switched = ask(&said, 1002);
        assert_eq!(switched.len(), 1);
        let fields = &switched[0].1;
        // The change of primary is a new epoch: a copy synced under the old one is not of it now.
        let before = epoch_of(&said, &crate::volumes::dir(&said, "default", "data").unwrap());
        let after = fields["primary-epoch"].as_str().unwrap_or_default();
        assert!(after.starts_with("b-") && after != before, "{before} -> {after}");
        assert_eq!(fields["primary"], "b");
        assert_eq!(names(&fields["replicas"]), vec!["a".to_string()]);
        assert!(fields["handover"].is_null() && fields["handover-done"].is_null());
        patch(&mut said, switched);
        assert_eq!(crate::volumes::dir(&said, "default", "data").unwrap().node, "b");
        // Nothing more is asked once it is over, and the leader's failover has nothing to add.
        // (The plan no longer names it: b is the primary and not drained.)
        assert!(handover_writes(&said, &BTreeMap::new(), 1003, &|_| false).is_empty());
        assert_eq!(decided(&said, &[]), None);
    }

    /// A node that is asked for one Volume is not asked for a second until it has answered (it
    /// syncs one at a time, and the wait is for one transfer), and a failed Volume is left longer
    /// each time, to a limit.
    #[test]
    fn drain_asks_a_copy_for_one_volume_at_a_time_and_waits_longer_after_each_failure() {
        let mut two = store(json!({ "primary": "a", "replicas": ["b"] }));
        let more = json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "more" },
            "spec": { "node": "a", "path": "f", "replicas": 2 } });
        let more = serde_json::from_value(more).unwrap();
        kith_store::run(
            &mut two,
            Command::Apply {
                resources: vec![more],
                at: 0,
            },
        )
        .unwrap();
        let status = json!({ "primary": "a", "replicas": ["b"] })
            .as_object()
            .unwrap()
            .clone();
        patch(&mut two, vec![("Volume/default/more".into(), status)]);
        let plan = BTreeMap::from([
            (KEY.to_string(), Ok("b".to_string())),
            ("Volume/default/more".to_string(), Ok("b".to_string())),
        ]);
        let writes = handover_writes(&two, &plan, 1000, &|_| false);
        assert_eq!(writes.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(), [KEY]);
        // Once the first is answered and switched, the second is asked.
        patch(&mut two, writes);
        assert!(handover_writes(&two, &plan, 1001, &|_| false).is_empty());
        let secs: Vec<u64> = (1..=5).map(|n| retry_after(n).as_secs()).collect();
        assert_eq!(secs, [60, 300, 1500, 1800, 1800]);
        // (However many failures: no overflow, still the limit.)
        for many in [100, u32::MAX] {
            assert_eq!(retry_after(many).as_secs(), 1800);
        }
    }

    /// An error says which ask it is of, and is cut at 1 KiB (a copy's own words are not trusted).
    #[test]
    fn a_handover_error_names_its_ask_and_is_cut_short() {
        let error = handover_error("b", 1000, "no");
        assert_eq!(error, json!({ "to": "b", "at": 1000, "why": "no" }));
        let long = "é".repeat(2000);
        let cut = handover_error("b", 1000, &long);
        let why = cut["why"].as_str().unwrap();
        assert!(
            why.len() <= 1024 && !why.is_empty() && long.starts_with(why),
            "{}",
            why.len()
        );
    }

    /// A late error of an ask long gone does not end the ask made since; a Volume that is no longer
    /// kept on several nodes keeps nothing of a handover (or the leader asks about it for ever).
    #[test]
    fn drain_ignores_a_late_error_and_cleans_a_volume_no_longer_replicated() {
        let live = json!({ "primary": "a", "replicas": ["b"], "handover": { "to": "b", "at": 2000 },
            "handover-error": { "to": "b", "at": 1000, "why": "late" } });
        let late = store(live);
        assert!(handover_writes(&late, &to_b(), 2001, &|_| false).is_empty());
        assert_eq!(wanted(&late, "b"), Some((KEY.to_string(), 2000)));
        // `alone` is on one node (its replicas were lowered): what a handover left on it goes.
        let mut lowered = store(json!({ "primary": "a", "replicas": ["b"] }));
        let left = json!({ "move": "b", "handover": { "to": "b", "at": 1 }, "handover-done": { "to": "b", "at": 1 },
            "handover-error": { "to": "b", "at": 1, "why": "x" } });
        patch(
            &mut lowered,
            vec![("Volume/default/alone".into(), left.as_object().unwrap().clone())],
        );
        let writes = handover_writes(&lowered, &BTreeMap::new(), 5, &|_| false);
        let alone: Vec<_> = writes.iter().filter(|(key, _)| key == "Volume/default/alone").collect();
        assert_eq!(alone.len(), 1, "{writes:?}");
        assert!(
            alone[0].1.values().all(Value::is_null) && alone[0].1.len() == 4,
            "{writes:?}"
        );
        patch(&mut lowered, writes);
        assert!(handover_writes(&lowered, &BTreeMap::new(), 6, &|_| false).is_empty());
    }

    /// What this node is asked to bring up to date now: the Volume and the ask's time.
    fn wanted(store: &Store, me: &str) -> Option<(String, u64)> {
        asked(store, me).pop().map(|(key, _, at)| (key, at))
    }

    /// A copy that cannot be brought up to date (it says so, says nothing, or is on a node that is
    /// down) leaves the Volume where it is: the primary is never written.
    #[test]
    fn drain_handover_that_fails_changes_nothing() {
        let asked = json!({ "primary": "a", "replicas": ["b"], "handover": { "to": "b", "at": 1000 } });
        // b says its sync failed: the ask is let go, the error stays to be shown, a is the primary.
        let mut failed = store(asked.clone());
        let error = Map::from_iter([(
            "handover-error".to_string(),
            handover_error("b", 1000, "nothing came for 30 s"),
        )]);
        patch(&mut failed, vec![(KEY.to_string(), error)]);
        let fields = handover_writes(&failed, &to_b(), 1001, &|_| false).pop().unwrap().1;
        assert!(
            !fields.contains_key("primary") && !fields.contains_key("replicas"),
            "{fields:?}"
        );
        assert!(fields["handover"].is_null() && !fields.contains_key("handover-error"));
        patch(&mut failed, vec![(KEY.to_string(), fields)]);
        // ... and not asked again at once.
        assert!(handover_writes(&failed, &to_b(), 1002, &|key| key == KEY).is_empty());
        assert_eq!(crate::volumes::dir(&failed, "default", "data").unwrap().node, "a");
        // Once the wait is over it is asked again, with the error cleared.
        let again = handover_writes(&failed, &to_b(), 1100, &|_| false).pop().unwrap().1;
        assert_eq!(again["handover"], json!({ "to": "b", "at": 1100 }));
        assert!(again["handover-error"].is_null());
        // b says nothing at all: after the wait the ask is let go with the reason, still no switch.
        let silent = store(asked.clone());
        assert!(handover_writes(&silent, &to_b(), 1000 + HANDOVER_WAIT, &|_| false).is_empty());
        let fields = handover_writes(&silent, &to_b(), 1001 + HANDOVER_WAIT, &|_| false)
            .pop()
            .unwrap()
            .1;
        assert!(!fields.contains_key("primary"), "{fields:?}");
        assert!(fields["handover"].is_null());
        assert!(fields["handover-error"]["why"].as_str().unwrap().contains("node b"));
        // The plan no longer names b (it went down, or the drain ended): the ask is let go.
        let fields = handover_writes(&silent, &BTreeMap::new(), 1001, &|_| false)
            .pop()
            .unwrap()
            .1;
        assert!(
            !fields.contains_key("primary") && fields["handover"].is_null(),
            "{fields:?}"
        );
        // A done that answers an older ask is no answer to this one.
        let mut old = store(asked);
        patch(
            &mut old,
            vec![(
                KEY.into(),
                Map::from_iter([("handover-done".to_string(), json!({ "to": "b", "at": 900 }))]),
            )],
        );
        assert!(handover_writes(&old, &to_b(), 1001, &|_| false).is_empty());
        // ... nor does an answer of the same second from another node.
        let mut other = store(json!({ "primary": "a", "replicas": ["b"], "handover": { "to": "b", "at": 1000 } }));
        let said = Map::from_iter([("handover-done".to_string(), json!({ "to": "c", "at": 1000 }))]);
        patch(&mut other, vec![(KEY.into(), said)]);
        assert!(handover_writes(&other, &to_b(), 1001, &|_| false).is_empty());
        // A Volume that is on a node that is not drained is not touched, whatever its status says.
        let calm =
            store(json!({ "primary": "a", "replicas": ["b"], "handover-error": { "to": "b", "at": 1, "why": "old" } }));
        let fields = handover_writes(&calm, &BTreeMap::new(), 1, &|_| false).pop().unwrap().1;
        assert!(fields["handover-error"].is_null() && fields.len() == 1, "{fields:?}");
        // The target: a replica that is down or drained is no target, and says why.
        let said = store(json!({ "primary": "a", "replicas": ["b"] }));
        let (key, dir, _) = crate::volumes::replicated(&said).pop().unwrap();
        let there = |_: &str| None;
        assert_eq!(
            handover_target(&said, &key, &dir, &|_| false, &there),
            Ok("b".to_string())
        );
        let down = |node: &str| (node == "b").then_some(Duration::from_secs(90));
        let why = handover_target(&said, &key, &dir, &|_| false, &down).unwrap_err();
        assert!(why.contains("b is down"), "{why}");
        let why = handover_target(&said, &key, &dir, &|node| node == "b", &there).unwrap_err();
        assert!(why.contains("b is draining"), "{why}");
        let none = store(json!({ "primary": "a", "replicas": [] }));
        assert!(
            handover_target(&none, &key, &dir, &|_| false, &there)
                .unwrap_err()
                .contains("no other copy")
        );
    }
}
