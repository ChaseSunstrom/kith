//! What the store asks of a node with `--split` and it does not do (`split::NOT_YET`), said on the object
//! that asks it: a Backup that is due, a Volume it gives to other nodes or keeps copies of, a Source it
//! would fetch, an update of its system. Else each would look as it last was, and nobody would know
//! that nothing is done. (What its arguments or its state directory ask, it is not split for at all:
//! `split::unsplittable`; what a request asks is refused there.)
//!
//! WHO CALLS IT: `main::serve`, on every node: one that is one process again takes back what it said.
use kith_api::Resource;
use kith_api::store::Store;
use kith_store::Command;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

const ROUND: Duration = Duration::from_secs(60);

/// What every word of this file about a Volume holds, whichever node says it.
const SPLIT: &str = "started with --split";

/// Says it for as long as kithd runs: `split`, this node has a root part of its own.
pub async fn run(shared: Arc<crate::Shared>, split: bool, mut stopping: tokio::sync::watch::Receiver<bool>) {
    let me = shared.members.me().to_string();
    let (mut checked, mut failed, mut homeless) = (0, String::new(), false);
    loop {
        let now = kith_api::store::now();
        let leads = {
            let metrics = shared.raft.metrics().borrow().clone();
            metrics.current_leader == Some(metrics.id)
        };
        let (writes, house) = {
            let held = shared.store.lock().expect("a handler panicked holding the store");
            let mut clusters = held.store.list(Some("Cluster"));
            let house = clusters.any(|cluster| cluster.spec["home"]["address"].is_string());
            let system = crate::split::told().and_then(|told| told.system.as_ref());
            let trial = crate::os::on_trial();
            (
                writes(&held.store, &me, split, leads, (checked, now), (trial, system)),
                house,
            )
        };
        // (Held by the leader alone, and no object says who holds it but once somebody does.)
        if std::mem::replace(&mut homeless, split && leads && house) != homeless && homeless {
            eprintln!(
                "kithd: {}: this node leads the cluster, and nobody has it until another does",
                crate::split::lacks("the house's address")
            );
        }
        checked = now;
        // (Each alone: one that is refused holds back no other.)
        for (key, fields) in writes {
            let statuses = vec![(key.clone(), fields)];
            if let Err(e) = shared.submit(Command::Patch { statuses }).await {
                let why = format!("kithd: saying what is not done here with --split: {key}: {e}");
                if why != failed {
                    eprintln!("{why}");
                    failed = why;
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(ROUND) => {}
            _ = stopping.changed() => return,
        }
    }
}

type Write = (String, Map<String, Value>);

fn fields(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(fields) => fields,
        _ => unreachable!("an object"),
    }
}

/// What is to be written for the node `me`: `leads`, it is the leader; `since` the instant the last look
/// was for, and now; `system` as [`update`] has it.
fn writes(
    store: &Store,
    me: &str,
    split: bool,
    leads: bool,
    since: (u64, u64),
    system: (bool, Option<&(String, char)>),
) -> Vec<Write> {
    let mut writes = volumes(store, me, split);
    if split {
        let why = crate::split::lacks("a backup of a Volume that is on this node");
        writes.extend(
            crate::backups::undone(store, me, since, &why)
                .into_iter()
                .map(|(key, said)| (key, fields(said))),
        );
        if leads {
            writes.extend(store.list(Some("Source")).filter_map(source));
        }
        writes.extend(update(store, me, system));
    }
    writes
}

fn status<'a>(of: &'a Resource, field: &str) -> &'a Value {
    of.status.as_ref().map_or(&Value::Null, |status| &status[field])
}

/// The Volumes `me` would give to other nodes, or keep a copy of, by key, and what it would do with each.
fn parts(store: &Store, me: &str) -> BTreeMap<String, &'static str> {
    let mut parts = BTreeMap::new();
    for dir in crate::volumes::served(store, me).iter().filter(|dir| !dir.encrypted) {
        let key = format!("Volume/{}/{}", dir.namespace, dir.name);
        parts.insert(key, "giving it to other nodes");
    }
    for (key, dir, _) in crate::volumes::replicated(store) {
        let copies = store.get(&key).map(|volume| status(volume, "replicas"));
        let copy = copies
            .and_then(Value::as_array)
            .is_some_and(|nodes| nodes.iter().any(|node| node == me));
        if !dir.encrypted && (dir.node == me || copy) {
            parts.insert(key, "keeping copies of it on several nodes");
        }
    }
    parts
}

/// Whether the node `me` is one that may say why it does not do its part in the Volume `key`.
pub fn has_a_part(store: &Store, me: &str, key: &str) -> bool {
    parts(store, me).contains_key(key)
}

/// `reason` in the status of each Volume `me` has a part in, and gone again once it does it. Two nodes may
/// each have something to say of one: the first is said, and stays.
fn volumes(store: &Store, me: &str, split: bool) -> Vec<Write> {
    let ours = format!("node {me}: ");
    let wanted: BTreeMap<String, String> = match split {
        true => {
            let said = |(key, what)| (key, format!("{ours}{}", crate::split::lacks(what)));
            parts(store, me).into_iter().map(said).collect()
        }
        false => BTreeMap::new(),
    };
    let write = |volume: &Resource| {
        let said = status(volume, "reason").as_str();
        let key = volume.key();
        match (wanted.get(&key), said) {
            (Some(want), Some(said)) if said == want || (said.contains(SPLIT) && !said.starts_with(&ours)) => None,
            (Some(want), _) => Some((key, fields(json!({ "reason": want })))),
            (None, Some(said)) if said.starts_with(&ours) && said.contains(SPLIT) => {
                Some((key, fields(json!({ "reason": null }))))
            }
            (None, _) => None,
        }
    };
    store.list(Some("Volume")).filter_map(write).collect()
}

/// A Source, which the leader fetches.
fn source(source: &Resource) -> Option<Write> {
    let why = crate::split::lacks("fetching a Source, which the leader does,");
    let said = json!({ "state": "error", "message": why, "observedRevision": source.metadata.revision });
    let same = ["state", "message", "observedRevision"]
        .iter()
        .all(|field| *status(source, field) == said[*field]);
    (!same).then(|| (source.key(), fields(said)))
}

/// This node's turn in an UpdatePlan: that it failed is said at once, and the plan does not wait for it.
/// (`update::node` says it of a node that is one process, and what else is in `os`.)
///
/// `system`: the one that runs is on trial, and its version and slot where they are known. A node that
/// restarted into an update as one process and came up as two still says there that it is on trial (every
/// other voter waits for the end of that), or, from a kithd that did not say so, that it runs the system
/// before. Which one runs is said here once the trial is over, and nothing until then.
fn update(store: &Store, me: &str, (trial, system): (bool, Option<&(String, char)>)) -> Option<Write> {
    if trial {
        return None;
    }
    let node = store.get(&format!("Node/{me}"))?;
    let os = status(node, "os");
    let mut said = os.as_object()?.clone();
    if let Some((version, slot)) = system {
        said.remove("trialVersion");
        said.insert("version".into(), version.as_str().into());
        said.insert("slot".into(), slot.to_string().into());
        // (An update that was said to have failed, and is what runs.)
        if said.get("failed").is_some_and(|failed| failed == version) {
            said.remove("failed");
            said.remove("why");
        }
    } else if said.contains_key("trialVersion") {
        return None;
    }
    let turn = |plan: &&Resource| status(plan, "nodes")[me] == "updating";
    let release = store
        .list(Some("UpdatePlan"))
        .find(turn)
        .and_then(|plan| store.get(&format!("OSRelease/{}", plan.spec["release"].as_str()?)));
    let named = store.list(Some("UpdatePlan")).any(|plan| {
        ["updating", "failed"]
            .iter()
            .any(|state| status(plan, "nodes")[me] == *state)
    });
    let ours = os["why"].as_str().is_some_and(|why| why.contains(SPLIT));
    match release.and_then(|release| release.spec["version"].as_str()) {
        Some(wanted) if said.get("version").is_none_or(|version| version != wanted) => {
            said.insert("failed".into(), wanted.into());
            said.insert("why".into(), crate::split::lacks("an update of kith OS").into());
        }
        // (No plan speaks of this node any more.)
        _ if ours && !named => {
            said.remove("failed");
            said.remove("why");
        }
        _ => {}
    }
    let said = Value::Object(said);
    (said != *os).then(|| (node.key(), fields(json!({ "os": said }))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(objects: &[(Value, Value)]) -> Store {
        let mut store = Store::default();
        for (object, status) in objects {
            let resource: Resource = serde_json::from_value(object.clone()).unwrap();
            let key = resource.key();
            store.apply(resource).unwrap();
            store.set_status(&key, Some(status.clone())).unwrap();
        }
        store
    }

    fn object(kind: &str, name: &str, spec: Value) -> Value {
        let namespace = match kind {
            "Node" | "UpdatePlan" | "OSRelease" => Value::Null,
            _ => "default".into(),
        };
        json!({ "apiVersion": "kith.dev/v1", "kind": kind, "metadata": { "name": name, "namespace": namespace }, "spec": spec })
    }

    /// Written, as the leader would: what a second look writes is what was not said yet.
    fn carried_out(store: &mut Store, writes: &[Write]) {
        for (key, fields) in writes {
            let mut status = store.get(key).unwrap().status.clone().unwrap_or(json!({}));
            for (field, value) in fields {
                status[field] = value.clone();
            }
            store.set_status(key, Some(status)).unwrap();
        }
    }

    #[test]
    fn a_volume_a_split_node_gives_to_others_says_so_once_and_no_more_once_it_does() {
        let mut store = store(&[
            (
                object("Volume", "given", json!({ "node": "a", "path": "d", "shared": true })),
                json!({}),
            ),
            (object("Volume", "own", json!({ "node": "a", "path": "d" })), json!({})),
            (
                object("Volume", "copied", json!({ "node": "b", "path": "d", "replicas": 2 })),
                json!({ "primary": "b", "replicas": ["a"] }),
            ),
        ]);
        let said = volumes(&store, "a", true);
        assert_eq!(
            said.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(),
            ["Volume/default/copied", "Volume/default/given"]
        );
        for (_, fields) in &said {
            let why = fields["reason"].as_str().unwrap();
            assert!(why.starts_with("node a: ") && why.contains("--split"), "{why}");
        }
        carried_out(&mut store, &said);
        assert!(volumes(&store, "a", true).is_empty(), "said again");
        // Another split node of the same Volume leaves it as it is said, and does not take it back.
        assert!(volumes(&store, "b", true).is_empty());
        assert!(volumes(&store, "b", false).is_empty());
        // One process again: it is served, and no more said.
        let back = volumes(&store, "a", false);
        assert_eq!(back.len(), 2);
        assert!(back.iter().all(|(_, fields)| fields["reason"].is_null()));
        carried_out(&mut store, &back);
        assert!(volumes(&store, "a", false).is_empty());
    }

    #[test]
    fn a_source_and_a_backup_of_a_split_node_say_that_they_are_not_made() {
        let mut store = store(&[
            (object("Volume", "data", json!({ "node": "a", "path": "d" })), json!({})),
            (
                object("Backup", "nightly", json!({ "volume": "data", "every": "1h" })),
                json!({}),
            ),
            (
                object(
                    "Source",
                    "site",
                    json!({ "git": { "url": "https://example.org/a.git" } }),
                ),
                json!({}),
            ),
        ]);
        let now = kith_api::store::now();
        let said = writes(&store, "a", true, false, (0, now), (false, None));
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, "Backup/default/nightly");
        assert!(said[0].1["message"].as_str().unwrap().contains("--split"));
        assert_eq!(said[0].1["tried"], now);
        carried_out(&mut store, &said);
        assert!(
            writes(&store, "a", true, false, (now, now + 60), (false, None)).is_empty(),
            "said every minute"
        );
        // (A Source is the leader's.)
        let said = writes(&store, "a", true, true, (now, now + 60), (false, None));
        assert_eq!((said.len(), said[0].0.as_str()), (1, "Source/default/site"));
        assert_eq!(said[0].1["state"], "error");
        carried_out(&mut store, &said);
        assert!(writes(&store, "a", true, true, (now, now + 60), (false, None)).is_empty());
        // Neither is said by a node that does them, nor by one that has no part in them.
        assert!(writes(&store, "a", false, true, (0, now), (false, None)).is_empty());
        assert!(writes(&store, "b", true, false, (0, now), (false, None)).is_empty());
    }

    #[test]
    fn a_split_nodes_turn_in_an_update_fails_at_once_and_is_forgotten_with_the_plan() {
        let plan = object("UpdatePlan", "to-2", json!({ "release": "two" }));
        let mut store = store(&[
            (
                object("Node", "a", json!({})),
                json!({ "os": { "version": "1", "slot": "a" } }),
            ),
            (
                object(
                    "OSRelease",
                    "two",
                    json!({ "version": "2", "image": "https://example.org/two" }),
                ),
                json!({}),
            ),
            (plan.clone(), json!({ "nodes": { "a": "waiting" } })),
        ]);
        assert_eq!(update(&store, "a", (false, None)), None);
        store
            .set_status("UpdatePlan/to-2", Some(json!({ "nodes": { "a": "updating" } })))
            .unwrap();
        let said: Vec<_> = update(&store, "a", (false, None)).into_iter().collect();
        let os = &said[0].1["os"];
        assert_eq!(
            (&os["failed"], &os["version"], &os["slot"]),
            (&json!("2"), &json!("1"), &json!("a"))
        );
        assert!(os["why"].as_str().unwrap().contains("--split"), "{os}");
        carried_out(&mut store, &said);
        assert_eq!(update(&store, "a", (false, None)), None);
        store
            .set_status("UpdatePlan/to-2", Some(json!({ "nodes": { "a": "failed" } })))
            .unwrap();
        assert_eq!(update(&store, "a", (false, None)), None, "a plan still speaks of it");
        store
            .set_status("UpdatePlan/to-2", Some(json!({ "nodes": {} })))
            .unwrap();
        let said = update(&store, "a", (false, None)).unwrap();
        assert_eq!(said.1["os"], json!({ "version": "1", "slot": "a" }));
    }

    /// The mark is `update::node`'s, left before the restart: it is no more there once the trial is over,
    /// whichever of the two systems then runs, and stays until that is known.
    #[test]
    fn a_split_node_says_that_the_trial_it_restarted_into_is_over() {
        let release = json!({ "version": "2", "image": "https://example.org/two" });
        let marked = json!({ "version": "trial/2", "trialVersion": "2", "slot": "a", "releaseKeys": "kept" });
        let store = store(&[
            (object("Node", "a", json!({})), json!({ "os": marked })),
            (object("OSRelease", "two", release), json!({})),
            (
                object("UpdatePlan", "to-2", json!({ "release": "two" })),
                json!({ "nodes": { "a": "updating" } }),
            ),
        ]);
        let (two, one) = (("2".to_string(), 'b'), ("1".to_string(), 'a'));
        assert_eq!(update(&store, "a", (true, Some(&two))), None, "it is on trial");
        assert_eq!(update(&store, "a", (false, None)), None, "nobody knows what runs");
        let (_, said) = update(&store, "a", (false, Some(&two))).unwrap();
        assert_eq!(
            said["os"],
            json!({ "version": "2", "slot": "b", "releaseKeys": "kept" })
        );
        // The boot loader went back to the system before: the update failed, and the plan hears it.
        let (_, said) = update(&store, "a", (false, Some(&one))).unwrap();
        let os = &said["os"];
        assert_eq!(
            (&os["failed"], &os["version"], &os["slot"], os.get("trialVersion")),
            (&json!("2"), &json!("1"), &json!("a"), None)
        );
    }

    /// A kithd from before the mark leaves the version it ran itself.
    #[test]
    fn a_split_node_says_which_system_runs_where_no_trial_was_marked() {
        let release = json!({ "version": "2", "image": "https://example.org/two" });
        let mut store = store(&[
            (
                object("Node", "a", json!({})),
                json!({ "os": { "version": "1", "slot": "a" } }),
            ),
            (object("OSRelease", "two", release), json!({})),
            (
                object("UpdatePlan", "to-2", json!({ "release": "two" })),
                json!({ "nodes": { "a": "updating" } }),
            ),
        ]);
        let two = ("2".to_string(), 'b');
        let runs = json!({ "version": "2", "slot": "b" });
        assert_eq!(update(&store, "a", (true, Some(&two))), None, "it is on trial");
        assert_eq!(update(&store, "a", (false, Some(&two))).unwrap().1["os"], runs);
        // Nor does it stay failed, where that was said of it before what runs was known.
        let failed: Vec<_> = update(&store, "a", (false, None)).into_iter().collect();
        assert_eq!(failed[0].1["os"]["failed"], "2");
        carried_out(&mut store, &failed);
        let said: Vec<_> = update(&store, "a", (false, Some(&two))).into_iter().collect();
        assert_eq!(said[0].1["os"], runs);
        carried_out(&mut store, &said);
        assert_eq!(update(&store, "a", (false, Some(&two))), None, "said again");
    }
}
