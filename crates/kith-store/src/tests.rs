use crate::{Command, Done, Log, Machine, PreviewError, TypeConfig, came_in, node_id, reported, run};
use kith_api::store::{Error, Store};
use openraft::StorageError;
use openraft::testing::{StoreBuilder, Suite};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

mod ca_copies;
mod delete_hooks;
mod drain;
mod fields;
mod install;
mod register;

/// A directory under the system's temporary one, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "kith-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A check at apply that takes every entry.
pub(crate) fn any() -> crate::Check {
    Arc::new(|_, _, _| Ok(()))
}

/// `command`, signed by `who` until `expires`, with the nonce `nonce` (as 32 hex).
fn signed(who: &str, expires: u64, nonce: u8, command: Command) -> Command {
    Command::Signed {
        proposed_at: None,
        header: format!("v1; who={who}; target=*; expires={expires}; nonce={nonce:032x}; sig=AAAA"),
        method: "POST".into(),
        path: "/v1/apply".into(),
        body: String::new(),
        command: Box::new(command),
    }
}

struct Builder;

impl StoreBuilder<TypeConfig, Log, Machine, Scratch> for Builder {
    async fn build(&self) -> Result<(Scratch, Log, Machine), StorageError<u64>> {
        let scratch = Scratch::new();
        let log = Log::open(&scratch.0.join("log.redb")).unwrap();
        let machine = Machine::open(&scratch.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
        Ok((scratch, log, machine))
    }
}

/// openraft's own checks of what a log store and a state machine must do.
#[test]
fn storage_passes_the_openraft_suite() {
    Suite::test_all(Builder).unwrap();
}

fn config(name: &str, value: &str) -> kith_api::Resource {
    serde_json::from_value(serde_json::json!({
        "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
        "metadata": { "name": name }, "spec": { "data": { "value": value } },
    }))
    .unwrap()
}

/// A resource at the deepest kith submits must read back from the log it is written to: the Raft
/// log wraps it in some levels of its own, and serde_json reads at most 127 (`log.rs` reads with
/// `from_slice`). Past the limit it is written and then fails to read, at every restart.
#[test]
fn a_resource_at_the_depth_limit_reads_back_from_the_log() {
    use kith_api::{MAX_DEPTH, nesting};
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    use serde_json::json;
    let kept = |levels: usize| {
        let mut object = json!(0);
        for _ in 0..levels {
            object = json!({ "x": object });
        }
        let object = json!({ "kind": "ServiceAccount", "deep": object });
        serde_json::from_value::<kith_api::Resource>(json!({
            "apiVersion": "kith.dev/v1", "kind": "KubeObject",
            "metadata": { "name": "sa", "namespace": "default" }, "spec": { "object": object },
        }))
        .unwrap()
    };
    let deepest = (0usize..)
        .find(|&levels| nesting(&serde_json::to_value(kept(levels)).unwrap(), MAX_DEPTH + 1) > MAX_DEPTH)
        .unwrap()
        - 1;
    let entry = Entry::<TypeConfig> {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), 2),
        payload: EntryPayload::Normal(Command::Apply {
            resources: vec![kept(deepest)],
            at: 1,
        }),
    };
    let bytes = serde_json::to_vec(&entry).unwrap();
    let back: Entry<TypeConfig> = serde_json::from_slice(&bytes).expect("an entry at the limit reads back");
    assert_eq!(serde_json::to_vec(&back).unwrap(), bytes);
}

#[test]
fn commands_replay_to_the_same_store() {
    let commands = [
        Command::Apply {
            resources: vec![config("a", "1"), config("b", "1")],
            at: 100,
        },
        Command::Apply {
            resources: vec![config("a", "2")],
            at: 200,
        },
        Command::Rollback {
            key: "ConfigMap/default/a".into(),
            to: 1,
            at: 300,
        },
        Command::Status {
            statuses: vec![
                ("ConfigMap/default/b".into(), Some(serde_json::json!({ "seen": true }))),
                ("ConfigMap/default/gone".into(), None),
            ],
        },
        Command::Delete {
            key: "ConfigMap/default/b".into(),
        },
    ];
    let replay = || {
        let mut store = Store::default();
        let replies: Vec<_> = commands
            .iter()
            .cloned()
            .map(|command| run(&mut store, command))
            .collect();
        (store, replies)
    };
    // A patch sets its fields and leaves the others; a key that is gone is skipped.
    let patch = |key: &str, field: &str| Command::Patch {
        statuses: vec![(
            key.into(),
            serde_json::Map::from_iter([(field.to_string(), true.into())]),
        )],
    };
    let mut store = Store::default();
    for command in [
        commands[0].clone(),
        patch("ConfigMap/default/a", "x"),
        patch("ConfigMap/default/a", "y"),
    ] {
        run(&mut store, command).unwrap();
    }
    run(&mut store, patch("ConfigMap/default/gone", "x")).unwrap();
    let status = store.get("ConfigMap/default/a").unwrap().status.clone();
    assert_eq!(status, Some(serde_json::json!({ "x": true, "y": true })));

    let (first, replies) = replay();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    // Later, on another node: the same store, to the second.
    assert_eq!(replay().0, first);
    assert_eq!(first.history("ConfigMap/default/a").unwrap().last().unwrap().at, 300);
    assert!(matches!(&replies[4], Ok(Done::Deleted(gone)) if gone.metadata.name == "b"));

    // A refused command changes nothing and says why; an import replaces everything.
    let mut store = first.clone();
    let refused = run(
        &mut store,
        Command::Delete {
            key: "ConfigMap/default/nope".into(),
        },
    );
    assert!(matches!(refused, Err(Error::NotFound(_))) && store == first);
    let imported = run(
        &mut store,
        Command::Import {
            store: Store::default(),
        },
    );
    assert!(imported.is_ok() && store == Store::default());
}

#[test]
fn node_ids_are_stable_and_distinct() {
    assert_eq!(node_id("alpha"), node_id("alpha"));
    let ids: std::collections::BTreeSet<u64> = (0..1000).map(|n| node_id(&format!("node-{n}"))).collect();
    assert_eq!(ids.len(), 1000);
}

/// `reported`'s rule, pinned as literal outputs: what a node's report keeps of the scheduler's
/// `nodes` and `unschedulable` and the leader's `asleep`, and what it takes from the node's own.
/// The rule runs at every replica's apply, so a member on another build would store another
/// status for the same entry. A change to it needs a format gate first (a mark, and `came_in`
/// for the command it changes), so an older build keeps the rule it reads. Then, and only then,
/// the literals move (T-1373).
#[test]
fn reported_keeps_the_scheduler_and_the_leaders_fields_pinned() {
    use serde_json::json;
    let unit = |node: &str, replica: u32, ready: bool| json!({ "node": node, "replica": replica, "ready": ready });
    let old = json!({
        "nodes": ["n1"], "unschedulable": true, "asleep": false,
        "containers": [unit("n1", 0, true)], "ready": 1,
    });
    let said = json!({ "containers": [{ "replica": 1, "ready": false }], "nodes": ["n9"], "asleep": true });
    assert_eq!(
        reported(Some(old.clone()), "n2", Some(said)),
        json!({
            "containers": [unit("n1", 0, true), unit("n2", 1, false)],
            "nodes": ["n1"], "unschedulable": true, "asleep": false, "ready": 1,
        }),
        "reported() changed: gate it behind a format first (T-1373)"
    );
    assert_eq!(
        reported(Some(old.clone()), "n1", None),
        json!({
            "nodes": ["n1"], "unschedulable": true, "asleep": false,
            "containers": [], "ready": 0,
        }),
        "reported() changed: gate it behind a format first (T-1373)"
    );
    // A status that has none of them keeps none, whatever the node says of them.
    assert_eq!(
        reported(
            Some(json!({})),
            "n1",
            Some(json!({ "state": "running", "asleep": true, "nodes": ["x"] }))
        ),
        json!({ "state": "running", "containers": [] }),
        "reported() changed: gate it behind a format first (T-1373)"
    );
    // From format 11 on: how far each move is, and what is off, are no node's report's to say or to take away.
    let old = json!({ "nodes": { "0": "a" }, "migrations": { "0": { "phase": "streaming" } }, "off": { "1/vm": 7 } });
    let said = json!({ "containers": [], "migrations": {}, "off": {}, "replicas": 2 });
    for said in [Some(said), None] {
        let now = reported(Some(old.clone()), "a", said);
        assert_eq!((&now["migrations"], &now["off"]), (&old["migrations"], &old["off"]));
    }
}

#[test]
fn nodes_report_on_one_status() {
    use serde_json::json;
    let unit = |replica: u32, ready: bool| json!({ "name": "main", "replica": replica, "ready": ready });
    let says = |units: Vec<serde_json::Value>| Some(json!({ "replicas": 3, "containers": units }));
    // The scheduler's part is there first, and stays whatever a node says.
    let bound = json!({ "nodes": { "0": "a", "1": "b", "2": "b" }, "replicas": 3 });
    let status = reported(Some(bound), "b", says(vec![unit(2, true), unit(1, false)]));
    let status = reported(Some(status), "a", says(vec![unit(0, true)]));
    assert_eq!(status["nodes"]["2"], "b");
    assert_eq!((&status["replicas"], &status["ready"]), (&json!(3), &json!(2)));
    let places = |status: &serde_json::Value| {
        let units = status["containers"].as_array().unwrap().iter();
        units
            .map(|unit| format!("{}{}", unit["replica"], unit["node"].as_str().unwrap()))
            .collect::<Vec<_>>()
    };
    assert_eq!(places(&status), ["0a", "1b", "2b"]);
    // A node replaces only its own, and a node that runs nothing any more is taken out.
    let status = reported(Some(status), "b", says(vec![unit(1, true)]));
    assert_eq!(
        (places(&status), &status["ready"]),
        (vec!["0a".to_string(), "1b".into()], &json!(2))
    );
    let status = reported(Some(status), "a", None);
    assert_eq!(
        (places(&status), &status["ready"], &status["replicas"]),
        (vec!["1b".to_string()], &json!(1), &json!(3))
    );
    // Units from before nodes were named go when a node reports; a replica that two nodes
    // say they run is ready once, and only when both say so.
    let old = json!({ "containers": [unit(0, true), unit(1, true)] });
    let status = reported(Some(old), "a", says(vec![unit(0, true)]));
    assert_eq!((places(&status), &status["ready"]), (vec!["0a".to_string()], &json!(1)));
    let status = reported(Some(status), "b", says(vec![unit(0, false)]));
    assert_eq!(
        (places(&status), &status["ready"]),
        (vec!["0a".to_string(), "0b".into()], &json!(0))
    );
    // A Job (it has a state) is as its one node says; what is no unit is dropped, not a panic.
    let job = json!({ "state": "running", "containers": [unit(0, true), 7, "x"] });
    let status = reported(None, "a", Some(job));
    assert_eq!((places(&status), status.get("ready")), (vec!["0a".to_string()], None));
    assert_eq!(
        reported(None, "a", Some(json!("nonsense"))),
        json!({ "containers": [], "ready": 0 })
    );
}

/// `asleep` is the leader's word (T-1210): a node's report neither sets, clears nor flips it.
#[test]
fn a_report_leaves_asleep_as_the_store_has_it() {
    use serde_json::json;
    for was in [json!(true), json!(false)] {
        let old = json!({ "nodes": { "0": "a" }, "asleep": was });
        for said in [
            json!({ "containers": [] }),
            json!({ "containers": [], "asleep": !was.as_bool().unwrap() }),
        ] {
            assert_eq!(reported(Some(old.clone()), "a", Some(said))["asleep"], was);
        }
    }
    let status = reported(None, "a", Some(json!({ "containers": [], "asleep": true })));
    assert_eq!(status.get("asleep"), None);
}

/// A state as format 1's builds wrote it. Later formats get a directory of their own, and
/// this one stays: a build that cannot read it has broken every node that updates to it.
const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-1");
/// How far the fixture's snapshot goes, and how far its log was purged: only the blank
/// entry it starts with is gone, so every kind of entry is still in the file.
const SNAPSHOT: usize = 6;
const PURGED: usize = 1;

fn block<T>(work: impl Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    runtime.block_on(work)
}

fn fixture_vote() -> openraft::Vote<u64> {
    openraft::Vote::new_committed(3, 7)
}

/// The fixture's log, from index 1: a blank, who is in the cluster, every kind of command, a blank.
fn fixture_entries() -> Vec<openraft::Entry<TypeConfig>> {
    use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership};
    use serde_json::json;
    let mut old = Store::default();
    let apply = |names: &[(&str, &str)], at| Command::Apply {
        resources: names.iter().map(|(name, value)| config(name, value)).collect(),
        at,
    };
    run(&mut old, apply(&[("old", "0")], 50)).unwrap();
    let a = || "ConfigMap/default/a".to_string();
    let members = std::collections::BTreeMap::from([(7, BasicNode::new("n1"))]);
    let payloads = vec![
        EntryPayload::Blank,
        EntryPayload::Membership(Membership::new(vec![[7].into()], members)),
        EntryPayload::Normal(Command::Import { store: old }),
        EntryPayload::Normal(apply(&[("a", "1"), ("b", "1")], 100)),
        EntryPayload::Normal(apply(&[("a", "2")], 200)),
        EntryPayload::Normal(Command::Status {
            statuses: vec![("ConfigMap/default/b".into(), Some(json!({ "seen": true })))],
        }),
        // (The snapshot ends here.)
        EntryPayload::Normal(Command::Rollback {
            key: a(),
            to: 1,
            at: 300,
        }),
        EntryPayload::Normal(Command::Patch {
            statuses: vec![(a(), serde_json::Map::from_iter([("x".to_string(), true.into())]))],
        }),
        EntryPayload::Normal(Command::Report {
            node: "n1".into(),
            statuses: vec![(
                a(),
                Some(json!({ "containers": [{ "name": "main", "replica": 0, "ready": true }] })),
            )],
        }),
        EntryPayload::Normal(Command::Delete {
            key: "ConfigMap/default/b".into(),
        }),
        EntryPayload::Blank,
    ];
    let entry = |(index, payload)| Entry {
        log_id: LogId::new(CommittedLeaderId::new(3, 7), index as u64 + 1),
        payload,
    };
    payloads.into_iter().enumerate().map(entry).collect()
}

/// A state as format 2's builds wrote it: format 1's log, then the mark, and a resource
/// made after it. Its snapshot goes that far, so both files hold what format 1 has not.
const FIXTURE_2: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-2");
const SNAPSHOT_2: usize = 13;

fn fixture_2_entries() -> Vec<openraft::Entry<TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let mut entries = fixture_entries();
    let made = Command::Apply {
        resources: vec![config("c", "1")],
        at: 400,
    };
    for payload in [
        EntryPayload::Normal(Command::Mark),
        EntryPayload::Normal(made),
        EntryPayload::Blank,
    ] {
        let log_id = LogId::new(CommittedLeaderId::new(3, 7), entries.len() as u64 + 1);
        entries.push(Entry { log_id, payload });
    }
    entries
}

/// A state that reads as format 3: format 2's log, then the entry that starts the signers' book,
/// two signed writes and a blank. The two signed entries were put in by this test, not by a
/// build: no real format-3 build applied one (a T-0779 kithd refuses every Signed entry,
/// docs/adr-taken-node.md). Its snapshot ends after the first signed write, so both files hold
/// what format 2 has not.
const FIXTURE_3: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-3");
const SNAPSHOT_3: usize = 16;

fn fixture_3_entries() -> Vec<openraft::Entry<TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let mut entries = fixture_2_entries();
    let made = |name: &str, at| Command::Apply {
        resources: vec![config(name, "1")],
        at,
    };
    for payload in [
        EntryPayload::Normal(Command::MarkSigned),
        EntryPayload::Normal(signed("local socket", 1000, 1, made("d", 500))),
        EntryPayload::Normal(signed("local socket", 1100, 2, made("e", 600))),
        EntryPayload::Blank,
    ] {
        let log_id = LogId::new(CommittedLeaderId::new(3, 7), entries.len() as u64 + 1);
        entries.push(Entry { log_id, payload });
    }
    entries
}

/// A state as format 4's builds wrote it: format 3's log, then the entry from which every
/// node checks signed entries, a signed write and a blank. Its snapshot ends after the signed
/// write, so both files hold what format 3 has not.
const FIXTURE_4: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-4");
const SNAPSHOT_4: usize = 20;

fn fixture_4_entries() -> Vec<openraft::Entry<TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let mut entries = fixture_3_entries();
    let made = Command::Apply {
        resources: vec![config("f", "1")],
        at: 700,
    };
    for payload in [
        EntryPayload::Normal(Command::MarkChecked),
        EntryPayload::Normal(signed("local socket", 1200, 3, made)),
        EntryPayload::Blank,
    ] {
        let log_id = LogId::new(CommittedLeaderId::new(3, 7), entries.len() as u64 + 1);
        entries.push(Entry { log_id, payload });
    }
    entries
}

const FIXTURE_5: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-5");
const SNAPSHOT_5: usize = 23;

fn timed(mut command: Command, time: u64) -> Command {
    let Command::Signed { proposed_at, .. } = &mut command else {
        unreachable!()
    };
    *proposed_at = Some(time);
    command
}

fn fixture_5_entries() -> Vec<openraft::Entry<TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let mut entries = fixture_4_entries();
    for command in [
        Command::MarkTimed,
        timed(signed("local socket", 1500, 4, Command::Mark), 1300),
        timed(signed("local socket", 1550, 5, Command::Mark), 1350),
    ] {
        let log_id = LogId::new(CommittedLeaderId::new(4, 7), entries.len() as u64 + 1);
        entries.push(Entry {
            log_id,
            payload: EntryPayload::Normal(command),
        });
    }
    entries
}

/// Every command of `entries` run in turn, each as its place in the log.
fn whole(entries: Vec<openraft::Entry<TypeConfig>>) -> Store {
    let mut whole = Store::default();
    for entry in entries {
        if let openraft::EntryPayload::Normal(command) = entry.payload {
            whole.entry(entry.log_id.index);
            run(&mut whole, command).unwrap();
        }
    }
    whole.entry(0);
    whole
}

/// The format the files in `dir` say they are in: the log's, the snapshot's.
fn formats(dir: &std::path::Path) -> (u32, u32) {
    let meta: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("meta");
    let db = redb::Database::create(dir.join("log.redb")).unwrap();
    let txn = redb::ReadableDatabase::begin_read(&db).unwrap();
    let log = txn.open_table(meta).unwrap().get("format").unwrap().unwrap();
    let log = serde_json::from_slice(log.value()).unwrap();
    let snapshot = std::fs::read(dir.join("snapshot.json")).unwrap();
    let snapshot: serde_json::Value = serde_json::from_slice(&snapshot).unwrap();
    (log, snapshot["format"].as_u64().unwrap() as u32)
}

/// Writes the fixture: `cargo test -p kith-store -- --ignored format_fixture`. Once per
/// format: it is what that format's builds wrote, so one that is there is never written again.
#[test]
#[ignore = "writes fixtures/format-N, once per format"]
fn format_fixture_is_written() {
    use openraft::RaftSnapshotBuilder;
    use openraft::storage::{RaftLogStorage, RaftStateMachine};
    let dir = std::path::Path::new(FIXTURE_5);
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    std::fs::create_dir(dir).expect("this format's fixture is there already, and stays as it was written");
    let mut log = Log::open(&dir.join("log.redb")).unwrap();
    let mut machine = Machine::open(dir, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    let entries = fixture_5_entries();
    log.put(entries.clone()).unwrap();
    block(async {
        log.save_vote(&fixture_vote()).await.unwrap();
        log.save_committed(entries.last().map(|entry| entry.log_id))
            .await
            .unwrap();
        machine.apply(entries[..SNAPSHOT_5].to_vec()).await.unwrap();
        machine.build_snapshot().await.unwrap();
        log.purge(entries[PURGED - 1].log_id).await.unwrap();
    });
}

#[test]
fn format_1_state_is_read_whole_by_this_build() {
    let (read, dir) = read_whole(FIXTURE, fixture_entries(), SNAPSHOT);
    let a = read.get("ConfigMap/default/a").unwrap();
    let status = a.status.as_ref().unwrap();
    assert_eq!(
        (&status["ready"], &status["containers"][0]["node"]),
        (&1.into(), &"n1".into())
    );
    assert_eq!(read.history("ConfigMap/default/a").unwrap().last().unwrap().at, 300);
    assert!(read.get("ConfigMap/default/old").is_some() && read.get("ConfigMap/default/b").is_none());
    // And left as it was: nothing of this build is in it, so the kithd that wrote it reads it still.
    assert!(!read.marked() && read.born("ConfigMap/default/a").is_none());
    assert_eq!(formats(&dir.0), (1, 1));
}

#[test]
fn format_2_state_is_read_whole_by_this_build() {
    let (read, dir) = read_whole(FIXTURE_2, fixture_2_entries(), SNAPSHOT_2);
    // What there was at the mark: of entry 0, at its oldest kept revision. What was made
    // after: of the entry that made it.
    assert_eq!(read.born("ConfigMap/default/a"), Some((0, 100)));
    assert_eq!(read.born("ConfigMap/default/old"), Some((0, 50)));
    assert_eq!(read.born("ConfigMap/default/c"), Some((13, 400)));
    assert_eq!(read.born("ConfigMap/default/b"), None);
    // Both files say so: a kithd from before reads up to format 1, and refuses a file that
    // says more by that number (the rule `format_newer_than_this_build…` holds this build to).
    assert_eq!(formats(&dir.0), (2, 2));
}

#[test]
fn format_3_state_is_read_whole_by_this_build() {
    let (read, dir) = read_whole(FIXTURE_3, fixture_3_entries(), SNAPSHOT_3);
    // What the signed writes made, at their place in the log; the mark before kept.
    assert_eq!(read.born("ConfigMap/default/d"), Some((16, 500)));
    assert_eq!(read.born("ConfigMap/default/e"), Some((17, 600)));
    assert_eq!(read.born("ConfigMap/default/c"), Some((13, 400)));
    // The signer's book, `[newest, {nonce: expires}]`: its newest expires, both nonces.
    let book = serde_json::to_value(&read).unwrap()["signers"]["local socket"].clone();
    assert_eq!(book[0], 1100);
    let nonces = book[1].as_object().unwrap();
    assert_eq!(
        nonces.keys().map(|nonce| &nonce[30..]).collect::<Vec<_>>(),
        ["01", "02"]
    );
    assert!(read.signing());
    assert_eq!(formats(&dir.0), (3, 3));
}

#[test]
fn format_4_state_is_read_whole_by_this_build() {
    let (read, dir) = read_whole(FIXTURE_4, fixture_4_entries(), SNAPSHOT_4);
    assert_eq!(read.born("ConfigMap/default/f"), Some((20, 700)));
    assert_eq!(read.born("ConfigMap/default/d"), Some((16, 500)));
    let book = serde_json::to_value(&read).unwrap()["signers"]["local socket"].clone();
    assert_eq!(book[0], 1200);
    assert!(read.checking() && read.signing());
    assert_eq!(formats(&dir.0), (4, 4));
}

#[test]
fn format_5_entry_time_survives_the_snapshot_and_log_tail() {
    let (read, dir) = read_whole(FIXTURE_5, fixture_5_entries(), SNAPSHOT_5);
    assert_eq!(read.entry_time(), Some(1350));
    assert_eq!(formats(&dir.0), (5, 5));
}

/// A state as format 6's builds wrote it: format 5's log, then the mark that keeps the rules of
/// format 6, a Volume, a Workload that mounts it and a blank. Its snapshot ends after the Workload.
const FIXTURE_6: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-6");
const SNAPSHOT_6: usize = 27;

fn fixture_6_entries() -> Vec<openraft::Entry<TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let mut entries = fixture_5_entries();
    let volume_apply = Command::Apply {
        resources: vec![volume("scratch")],
        at: 1600,
    };
    let workload_apply = Command::Apply {
        resources: vec![mounting("runner", "scratch")],
        at: 1601,
    };
    for payload in [
        EntryPayload::Normal(Command::MarkGuarded),
        EntryPayload::Normal(volume_apply),
        EntryPayload::Normal(workload_apply),
        EntryPayload::Blank,
    ] {
        let log_id = LogId::new(CommittedLeaderId::new(5, 7), entries.len() as u64 + 1);
        entries.push(Entry { log_id, payload });
    }
    entries
}

/// A Volume `name` in the default namespace.
fn volume(name: &str) -> kith_api::Resource {
    serde_json::from_value(serde_json::json!({
        "apiVersion": "kith.dev/v1", "kind": "Volume",
        "metadata": { "name": name, "namespace": "default" }, "spec": { "node": "n1", "path": "/var/lib/kith/vol" },
    }))
    .unwrap()
}

/// A Workload `name` in the default namespace that mounts Volume `volume` at /data.
fn mounting(name: &str, volume: &str) -> kith_api::Resource {
    serde_json::from_value(serde_json::json!({
        "apiVersion": "kith.dev/v1", "kind": "Workload",
        "metadata": { "name": name, "namespace": "default" },
        "spec": { "template": { "containers": [{ "name": "run", "image": "img",
            "volumeMounts": [{ "volume": volume, "path": "/data" }] }] } },
    }))
    .unwrap()
}

#[test]
fn format_6_state_is_read_whole_by_this_build() {
    let (read, dir) = read_whole(FIXTURE_6, fixture_6_entries(), SNAPSHOT_6);
    assert!(read.guarded() && read.entry_time().is_some());
    assert!(read.get("Volume/default/scratch").is_some());
    assert!(read.get("Workload/default/runner").is_some());
    assert_eq!(formats(&dir.0), (6, 6));
}

/// Format 6's fixture, written once by this ignored test (`-- --ignored format_6_fixture`).
#[test]
#[ignore = "writes fixtures/format-6, once"]
fn format_6_fixture_is_written() {
    write_fixture(FIXTURE_6, fixture_6_entries(), SNAPSHOT_6);
}

fn write_fixture(path: &str, entries: Vec<openraft::Entry<TypeConfig>>, snapshot: usize) {
    use openraft::RaftSnapshotBuilder;
    use openraft::storage::{RaftLogStorage, RaftStateMachine};
    let dir = std::path::Path::new(path);
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    std::fs::create_dir(dir).expect("this format's fixture is there already, and stays as it was written");
    let mut log = Log::open(&dir.join("log.redb")).unwrap();
    let mut machine = Machine::open(dir, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    log.put(entries.clone()).unwrap();
    block(async {
        log.save_vote(&fixture_vote()).await.unwrap();
        log.save_committed(entries.last().map(|entry| entry.log_id))
            .await
            .unwrap();
        machine.apply(entries[..snapshot].to_vec()).await.unwrap();
        machine.build_snapshot().await.unwrap();
        log.purge(entries[PURGED - 1].log_id).await.unwrap();
    });
}

const FIXTURE_7: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-7");
const SNAPSHOT_7: usize = 30;

fn required_cluster() -> kith_api::Resource {
    serde_json::from_value(serde_json::json!({
        "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": {"name": "home"},
        "spec": {"signing": "required", "adminKey": "ab".repeat(32)}
    }))
    .unwrap()
}

fn fixture_7_entries() -> Vec<openraft::Entry<TypeConfig>> {
    witnessed_entries(required_cluster())
}

fn witnessed_entries(home: kith_api::Resource) -> Vec<openraft::Entry<TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let mut entries = fixture_6_entries();
    let cluster = Command::Apply {
        resources: vec![home],
        at: 1700,
    };
    for payload in [
        EntryPayload::Normal(Command::MarkWitnessed),
        EntryPayload::Normal(timed(signed("local socket", 1800, 6, cluster), 1700)),
        EntryPayload::Blank,
    ] {
        let log_id = LogId::new(CommittedLeaderId::new(6, 7), entries.len() as u64 + 1);
        entries.push(Entry { log_id, payload });
    }
    entries
}

/// Comparing a restarted store with a live one must detect a missing format mark.
#[test]
fn store_equality_distinguishes_each_signing_mark() {
    let mut current = Store::default();
    for mark in [
        Command::MarkSigned,
        Command::MarkChecked,
        Command::MarkTimed,
        Command::MarkGuarded,
        Command::MarkWitnessed,
        Command::MarkHooks,
    ] {
        let previous = current.clone();
        run(&mut current, mark.clone()).unwrap();
        assert!(previous != current, "{mark:?}");
    }
}

#[test]
fn format_7_state_is_read_whole_by_this_build() {
    let (read, dir) = read_whole(FIXTURE_7, fixture_7_entries(), SNAPSHOT_7);
    assert!(read.witnessed() && read.guarded());
    assert_eq!(read.entry_time(), Some(1700));
    assert_eq!(read.get("Cluster/home").unwrap().spec["signing"], "required");
    assert_eq!(formats(&dir.0), (7, 7));
}

#[test]
#[ignore = "writes fixtures/format-7, once"]
fn format_7_fixture_is_written() {
    write_fixture(FIXTURE_7, fixture_7_entries(), SNAPSHOT_7);
}

#[test]
fn signed_header_survives_status_and_snapshot() {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftSnapshotBuilder};
    let dir = Scratch::new();
    let mut machine = Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
    let mut entries = fixture_7_entries();
    entries.push(Entry {
        log_id: LogId::new(CommittedLeaderId::new(6, 7), entries.len() as u64 + 1),
        payload: EntryPayload::Normal(Command::Status {
            statuses: vec![("Cluster/home".into(), Some(serde_json::json!({"state": "ready"})))],
        }),
    });
    block(async {
        for reply in machine.apply(entries).await.unwrap() {
            reply.unwrap();
        }
        let saved = machine.build_snapshot().await.unwrap();
        let text = std::str::from_utf8(saved.snapshot.get_ref()).unwrap();
        assert_eq!(text.matches("v1; who=local socket; target=*; expires=1800").count(), 1);
    });
}

/// A store in format 5 (MarkTimed) with a Volume and a Workload that mounts it.
fn mounted_at_5() -> Store {
    let mut store = Store::default();
    run(&mut store, Command::MarkTimed).unwrap();
    let both = vec![volume("scratch"), mounting("runner", "scratch")];
    run(
        &mut store,
        Command::Apply {
            resources: both,
            at: 10,
        },
    )
    .unwrap();
    store
}

/// DeleteVolume is format 6's: before it, the store refuses it and changes nothing, as a build
/// that cannot read it would (the leader sends none until every member reads 6).
#[test]
fn delete_volume_is_refused_before_format_6() {
    let mut store = Store::default();
    run(&mut store, Command::MarkTimed).unwrap();
    run(
        &mut store,
        Command::Apply {
            resources: vec![volume("scratch")],
            at: 10,
        },
    )
    .unwrap();
    let key = "Volume/default/scratch";
    assert!(run(&mut store, Command::DeleteVolume { key: key.into() }).is_err());
    assert!(store.get(key).is_some(), "a refused volume delete removed it");
    assert_eq!(crate::format_of(&store), 5);
}

/// At format 6 a Volume that a Workload mounts is kept, and once nothing mounts it the same
/// command deletes it.
#[test]
fn delete_volume_keeps_a_mounted_volume_and_deletes_an_unmounted_one() {
    let mut store = mounted_at_5();
    run(&mut store, Command::MarkGuarded).unwrap();
    assert_eq!(crate::format_of(&store), 6);
    let key = "Volume/default/scratch";
    let refused = run(&mut store, Command::DeleteVolume { key: key.into() });
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
    assert!(store.get(key).is_some());
    run(
        &mut store,
        Command::Delete {
            key: "Workload/default/runner".into(),
        },
    )
    .unwrap();
    let gone = run(&mut store, Command::DeleteVolume { key: key.into() });
    assert!(matches!(gone, Ok(crate::Done::Deleted(_))), "{gone:?}");
    assert!(store.get(key).is_none());
}

/// Delete keeps its meaning at every format: a mounted Volume goes at 5 and at 6, since its
/// replay is what an old log says. Only DeleteVolume asks about mounts.
#[test]
fn delete_is_unchanged_by_mounts_at_every_format() {
    for guarded in [false, true] {
        let mut store = mounted_at_5();
        if guarded {
            run(&mut store, Command::MarkGuarded).unwrap();
        }
        let gone = run(
            &mut store,
            Command::Delete {
                key: "Volume/default/scratch".into(),
            },
        );
        assert!(
            matches!(gone, Ok(crate::Done::Deleted(_))),
            "guarded {guarded}: {gone:?}"
        );
    }
}

/// The format-6 mark survives a snapshot and an Import that brings a store whole. A store with
/// no mark (format 5) stays 5 through the same round trip.
#[test]
fn guard_survives_import_and_snapshot() {
    let mut store = mounted_at_5();
    run(&mut store, Command::MarkGuarded).unwrap();
    let json = serde_json::to_value(&store).unwrap();
    assert_eq!(json["guarded"], true);
    let back: Store = serde_json::from_value(json).unwrap();
    assert_eq!(crate::format_of(&back), 6);
    run(
        &mut store,
        Command::Import {
            store: Store::default(),
        },
    )
    .unwrap();
    assert_eq!(crate::format_of(&store), 6, "an import dropped the mark");
    let plain: Store = serde_json::from_value(serde_json::to_value(mounted_at_5()).unwrap()).unwrap();
    assert_eq!(crate::format_of(&plain), 5);
}

/// A resource as the store holds it (no validation: this checks what a name resolves to, not the kinds).
fn raw(
    kind: &str,
    namespace: &str,
    name: &str,
    spec: serde_json::Value,
    status: Option<serde_json::Value>,
) -> kith_api::Resource {
    serde_json::from_value(serde_json::json!({
        "apiVersion": "kith.dev/v1", "kind": kind,
        "metadata": { "name": name, "namespace": namespace },
        "spec": spec, "status": status,
    }))
    .unwrap()
}

/// DeleteVolume refuses a Volume that a user reaches by any name kithd resolves (its own name, a
/// per-replica mount's `name-N`, a VolumeClaim bound to it or not yet bound, a VM disk, a
/// NodeWorkload), and deletes one none of them reaches: a claim bound elsewhere, another namespace,
/// a name that only looks like a replica's.
#[test]
fn delete_volume_refuses_every_way_a_name_resolves_to_it() {
    use serde_json::json;
    let mount = |volume: &str| {
        json!({"template": {"containers": [{"name": "run", "image": "img",
            "volumeMounts": [{"volume": volume, "path": "/d"}]}]}})
    };
    let each = |volume: &str| {
        json!({"template": {"containers": [{"name": "run", "image": "img",
            "volumeMounts": [{"volume": volume, "path": "/d", "perReplica": true}]}]}})
    };
    let vms =
        |volume: &str| json!({"template": {"vms": [{"name": "vm", "disks": [{"volume": volume, "size": "1Gi"}]}]}});
    // (what it is, the Volume deleted, the resources beside it, whether that is refused)
    let cases: Vec<(&str, &str, Vec<kith_api::Resource>, bool)> = vec![
        (
            "its own name",
            "fast",
            vec![raw("Workload", "default", "web", mount("fast"), None)],
            true,
        ),
        (
            "a per-replica mount",
            "data-1",
            vec![raw("Workload", "default", "web", each("data"), None)],
            true,
        ),
        (
            "a plain mount does not reach a numbered name",
            "data-1",
            vec![raw("Workload", "default", "web", mount("data"), None)],
            false,
        ),
        (
            "a Job that is over holds nothing",
            "fast",
            vec![raw(
                "Job",
                "default",
                "once",
                mount("fast"),
                Some(json!({"state": "succeeded"})),
            )],
            false,
        ),
        (
            "a Job that runs holds its Volume",
            "fast",
            vec![raw(
                "Job",
                "default",
                "once",
                mount("fast"),
                Some(json!({"state": "running"})),
            )],
            true,
        ),
        (
            "a claim bound to it",
            "fast",
            vec![
                raw("Workload", "default", "web", mount("db"), None),
                raw(
                    "VolumeClaim",
                    "default",
                    "db",
                    json!({}),
                    Some(json!({"volume": "fast"})),
                ),
            ],
            true,
        ),
        (
            "a claim not yet bound",
            "fast",
            vec![
                raw("Workload", "default", "web", mount("db"), None),
                raw("VolumeClaim", "default", "db", json!({}), None),
            ],
            true,
        ),
        (
            "a VM disk",
            "fast",
            vec![raw("Workload", "default", "vm", vms("fast"), None)],
            true,
        ),
        (
            "a NodeWorkload",
            "fast",
            vec![raw("NodeWorkload", "default", "n", mount("fast"), None)],
            true,
        ),
        (
            "a claim bound elsewhere",
            "fast",
            vec![
                raw("Workload", "default", "web", mount("db"), None),
                raw(
                    "VolumeClaim",
                    "default",
                    "db",
                    json!({}),
                    Some(json!({"volume": "other"})),
                ),
            ],
            false,
        ),
        (
            "a user in another namespace",
            "fast",
            vec![raw("Workload", "elsewhere", "web", mount("fast"), None)],
            false,
        ),
        (
            "a name that only looks like a replica's",
            "fastish",
            vec![raw("Workload", "default", "web", mount("fast"), None)],
            false,
        ),
    ];
    for (what, target, beside, refused) in cases {
        let mut store = Store::default();
        run(&mut store, Command::MarkTimed).unwrap();
        run(&mut store, Command::MarkGuarded).unwrap();
        store.put(raw(
            "Volume",
            "default",
            target,
            json!({"node": "n1", "path": "/v"}),
            None,
        ));
        for resource in beside {
            store.put(resource);
        }
        let key = format!("Volume/default/{target}");
        let answer = run(&mut store, Command::DeleteVolume { key: key.clone() });
        assert_eq!(answer.is_err(), refused, "{what}: {answer:?}");
        assert_eq!(
            store.get(&key).is_some(),
            refused,
            "{what}: the Volume is still there, or not"
        );
    }
}

/// The refusal names the user, and the claim the match goes through, and says when the claim is not
/// bound yet (so an operator can see what to do).
#[test]
fn the_refusal_names_the_claim_a_mount_goes_through() {
    use serde_json::json;
    let mount = json!({"template": {"containers": [{"name": "run", "image": "img",
        "volumeMounts": [{"volume": "db", "path": "/d"}]}]}});
    let mut store = Store::default();
    run(&mut store, Command::MarkTimed).unwrap();
    run(&mut store, Command::MarkGuarded).unwrap();
    store.put(raw(
        "Volume",
        "default",
        "fast",
        json!({"node": "n1", "path": "/v"}),
        None,
    ));
    store.put(raw("Workload", "default", "web", mount.clone(), None));
    store.put(raw("VolumeClaim", "default", "db", json!({}), None));
    let refused = run(
        &mut store,
        Command::DeleteVolume {
            key: "Volume/default/fast".into(),
        },
    )
    .unwrap_err();
    let said = refused.to_string();
    assert!(
        said.contains("Workload/default/web through VolumeClaim/default/db"),
        "{said}"
    );
    assert!(said.contains("not bound yet"), "{said}");
    store.put(raw(
        "VolumeClaim",
        "default",
        "db",
        json!({}),
        Some(json!({"volume": "fast"})),
    ));
    let refused = run(
        &mut store,
        Command::DeleteVolume {
            key: "Volume/default/fast".into(),
        },
    )
    .unwrap_err();
    let said = refused.to_string();
    assert!(
        said.contains("VolumeClaim/default/db") && !said.contains("not bound"),
        "{said}"
    );
}

/// A build that knows only format 5 is given a snapshot stamped 6 by a sender: it refuses the snapshot,
/// as it refuses the file, with the same message (`newer_than`, which install_snapshot makes with its
/// own format); a build that knows 6 takes it, and a format-5 state is taken by both.
#[test]
fn a_build_that_knows_five_refuses_a_snapshot_stamped_six() {
    let file = std::path::Path::new("snapshot.json");
    let mut six = crate::State::default();
    run(&mut six.store, Command::MarkTimed).unwrap();
    run(&mut six.store, Command::MarkGuarded).unwrap();
    let refused = crate::machine::newer_than(&six, file, 5).expect("a build that knows 5 refuses 6");
    assert!(
        refused.contains("format 6") && refused.contains("up to format 5"),
        "{refused}"
    );
    assert!(crate::machine::newer_than(&six, file, 6).is_none());
    let mut five = crate::State::default();
    run(&mut five.store, Command::MarkTimed).unwrap();
    assert!(crate::machine::newer_than(&five, file, 5).is_none());
    assert!(crate::machine::newer_than(&five, file, 6).is_none());
}

/// A build that knows only format 5 refuses a file or snapshot stamped 6: the same call every older
/// build makes with its own number, which is what keeps the leader from moving a store to 6 while a
/// member reads 5 (its READS header says 5, and `tend_format` waits for it).
#[test]
fn a_build_that_knows_five_refuses_six() {
    let file = std::path::Path::new("snapshot.json");
    let refused = crate::refuse_newer(file, 6, 5).unwrap_err();
    assert!(
        refused.contains("format 6") && refused.contains("up to format 5"),
        "{refused}"
    );
    assert!(crate::refuse_newer(file, 5, 5).is_ok());
}

/// A copy of the state in `fixture`, opened by this build: the log reads as `entries`,
/// and the snapshot (which goes `snapshot` entries in) with the log after it ends where
/// running every command does. The store that gives, and the copy.
fn read_whole(fixture: &str, entries: Vec<openraft::Entry<TypeConfig>>, snapshot: usize) -> (Store, Scratch) {
    use openraft::RaftLogReader;
    use openraft::RaftSnapshotBuilder;
    use openraft::storage::{RaftLogStorage, RaftStateMachine};
    let scratch = Scratch::new();
    for file in ["log.redb", "snapshot.json"] {
        std::fs::copy(std::path::Path::new(fixture).join(file), scratch.0.join(file)).unwrap();
    }
    let mut log = Log::open(&scratch.0.join("log.redb")).unwrap();
    let mut machine = Machine::open(&scratch.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    let index = |id: Option<openraft::LogId<u64>>| id.map(|id| id.index as usize);
    block(async {
        assert_eq!(log.read_vote().await.unwrap(), Some(fixture_vote()));
        assert_eq!(index(log.read_committed().await.unwrap()), Some(entries.len()));
        let state = log.get_log_state().await.unwrap();
        assert_eq!(
            (index(state.last_purged_log_id), index(state.last_log_id)),
            (Some(PURGED), Some(entries.len()))
        );
        let (applied, membership) = machine.applied_state().await.unwrap();
        assert_eq!(index(applied), Some(snapshot));
        assert_eq!(
            membership
                .nodes()
                .map(|(id, node)| (*id, node.addr.as_str()))
                .collect::<Vec<_>>(),
            [(7, "n1")]
        );
        assert!(machine.get_current_snapshot().await.unwrap().is_some());
        // Every entry the file keeps reads as what was written, the ones the snapshot covers too.
        let kept = log.try_get_log_entries(..).await.unwrap();
        let json = |entries: &[openraft::Entry<TypeConfig>]| serde_json::to_value(entries).unwrap();
        assert_eq!(json(&kept), json(&entries[PURGED..]));
        // The log after the snapshot, run by this build, ends where running every command does.
        machine.apply(kept[snapshot - PURGED..].to_vec()).await.unwrap();
        // (Written again by this build: in the format the store is in, not this build's newest.)
        machine.build_snapshot().await.unwrap();
    });
    let read = machine.state.lock().unwrap().store.clone();
    assert_eq!(read, whole(entries));
    (read, scratch)
}

/// The mark is in the log, so replicas agree on it: one entry at a time, two give the same
/// store; what a resource is first made of outlives its history's trimming, a snapshot and
/// a restart; and a replica that has not come to the mark orders as before it.
#[test]
fn born_is_the_same_on_every_replica_and_kept_through_a_snapshot_and_a_restart() {
    use openraft::RaftSnapshotBuilder;
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let apply = |name: &str, value: String, at| Command::Apply {
        resources: vec![config(name, &value)],
        at,
    };
    let mut commands = vec![
        apply("first", "0".into(), 100),
        Command::Mark,
        apply("held", "0".into(), 200),
    ];
    // (Edited past what a history keeps.)
    let edits = kith_api::store::HISTORY_LIMIT as u64 + 50;
    commands.extend((1..=edits).map(|n| apply("held", n.to_string(), 200 + n)));
    commands.push(apply("late", "0".into(), 150));
    commands.push(Command::Delete {
        key: "ConfigMap/default/first".into(),
    });
    commands.push(apply("first", "1".into(), 900));
    let entry = |(index, command)| Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index as u64 + 1),
        payload: EntryPayload::Normal(command),
    };
    let entries: Vec<Entry<TypeConfig>> = commands.into_iter().enumerate().map(entry).collect();
    let (one, two, behind) = (Scratch::new(), Scratch::new(), Scratch::new());
    let open = |dir: &Scratch| Machine::open(&dir.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    let store = |machine: &Machine| machine.state.lock().unwrap().store.clone();
    let (mut a, mut b, mut c) = (open(&one), open(&two), open(&behind));
    block(async {
        c.apply(entries[..1].to_vec()).await.unwrap();
        for entry in &entries {
            a.apply([entry.clone()]).await.unwrap();
            b.apply([entry.clone()]).await.unwrap();
            assert_eq!(store(&a), store(&b), "at {}", entry.log_id.index);
        }
        a.build_snapshot().await.unwrap();
        c.build_snapshot().await.unwrap();
    });
    let held = "ConfigMap/default/held";
    let checked = |store: &Store| {
        // Made by the log's third entry, whatever its history says now.
        assert_eq!(store.born(held), Some((3, 200)));
        assert!(store.history(held).unwrap().first().unwrap().at > 250);
        // Made later in the log, though its clock said earlier: the log's order is the order.
        assert!(store.born("ConfigMap/default/late").unwrap() > store.born(held).unwrap());
        // Deleted and made again, it is new.
        assert_eq!(store.born("ConfigMap/default/first"), Some((entries.len() as u64, 900)));
    };
    checked(&store(&a));
    // After a restart (the snapshot file), and on a replica sent the snapshot.
    drop(a);
    checked(&store(&open(&one)));
    let sent = std::fs::read(one.0.join("snapshot.json")).unwrap();
    let sent: serde_json::Value = serde_json::from_slice(&sent).unwrap();
    assert_eq!(sent["format"], 2);
    let meta = serde_json::from_value(sent["meta"].clone()).unwrap();
    let state = serde_json::to_vec(&sent["state"]).unwrap();
    block(async {
        let taken = b.install_snapshot(&meta, Box::new(std::io::Cursor::new(state)));
        taken.await.unwrap();
    });
    checked(&store(&b));
    // The one that stopped before the mark keeps none, writes format 1, and so orders by
    // the oldest revision kept: what the marked ones say of what there was then.
    let before = store(&c);
    assert!(!before.marked() && before.born("ConfigMap/default/first").is_none());
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(behind.0.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(written["format"], 1);
    let mut marked = before.clone();
    run(&mut marked, Command::Mark).unwrap();
    let oldest = before.history("ConfigMap/default/first").unwrap()[0].at;
    assert_eq!(marked.born("ConfigMap/default/first"), Some((0, oldest)));
}

/// The log file says format 2 from the entry that marks the store, and not before: a
/// kithd started on a format 1 state leaves a file the kithd before it reads.
#[test]
fn format_of_the_log_is_2_with_the_mark_and_not_before() {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let scratch = Scratch::new();
    let path = scratch.0.join("log.redb");
    std::fs::write(scratch.0.join("snapshot.json"), r#"{"format":1}"#).unwrap();
    let entry = |index, command| Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
        payload: EntryPayload::Normal(command),
    };
    let made = Command::Apply {
        resources: vec![config("a", "1")],
        at: 100,
    };
    let log = Log::open(&path).unwrap();
    log.put([entry(1, made)]).unwrap();
    drop(log);
    assert_eq!(formats(&scratch.0).0, 1);
    let log = Log::open(&path).unwrap();
    log.put([entry(2, Command::Mark)]).unwrap();
    drop(log);
    assert_eq!(formats(&scratch.0).0, 2);
    // And stays: opened again, it is not put back.
    drop(Log::open(&path).unwrap());
    assert_eq!(formats(&scratch.0).0, 2);
}

/// A Mark after the store is in format 3 (the barrier a relayed write ends with) is a no-op
/// to the store, and leaves the log in format 3: a format 2 kithd still cannot read it.
#[test]
fn format_of_the_log_stays_3_after_a_mark_barrier() {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let scratch = Scratch::new();
    let path = scratch.0.join("log.redb");
    std::fs::write(scratch.0.join("snapshot.json"), r#"{"format":1}"#).unwrap();
    let entry = |index, command| Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
        payload: EntryPayload::Normal(command),
    };
    let log = Log::open(&path).unwrap();
    log.put([entry(1, Command::Mark), entry(2, Command::MarkSigned)])
        .unwrap();
    drop(log);
    assert_eq!(formats(&scratch.0).0, 3);
    let log = Log::open(&path).unwrap();
    log.put([entry(3, Command::Mark)]).unwrap();
    drop(log);
    assert_eq!(formats(&scratch.0).0, 3);
    let log = Log::open(&path).unwrap();
    log.put([entry(4, Command::Mark)]).unwrap();
    drop(log);
    assert_eq!(formats(&scratch.0).0, 3);
    // A signed entry is not: before a MarkSigned it is refused at apply, a no-op, and the log
    // stays in the store's format (the leader takes none from another node until then, T-0779).
    let other = Scratch::new();
    std::fs::write(other.0.join("snapshot.json"), r#"{"format":1}"#).unwrap();
    let log = Log::open(&other.0.join("log.redb")).unwrap();
    log.put([entry(1, Command::Mark), entry(2, signed("ann", 1000, 1, Command::Mark))])
        .unwrap();
    drop(log);
    assert_eq!(formats(&other.0).0, 2);
    // And the store: marked again, still in format 3.
    let mut store = Store::default();
    run(&mut store, Command::MarkSigned).unwrap();
    run(&mut store, Command::Mark).unwrap();
    assert_eq!(crate::format_of(&store), 3);
}

/// Format 4 (every node checks signed entries) is the MarkChecked's, in the log and the store,
/// and the marks before it, sent again as barriers, leave both in 4 (T-0783).
#[test]
fn format_of_the_log_is_4_with_mark_checked_and_stays() {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let scratch = Scratch::new();
    let path = scratch.0.join("log.redb");
    std::fs::write(scratch.0.join("snapshot.json"), r#"{"format":1}"#).unwrap();
    let entry = |index, command| Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
        payload: EntryPayload::Normal(command),
    };
    let log = Log::open(&path).unwrap();
    log.put([entry(1, Command::Mark), entry(2, Command::MarkSigned)])
        .unwrap();
    drop(log);
    assert_eq!(formats(&scratch.0).0, 3);
    let log = Log::open(&path).unwrap();
    log.put([
        entry(3, Command::MarkChecked),
        entry(4, Command::Mark),
        entry(5, Command::MarkSigned),
    ])
    .unwrap();
    drop(log);
    assert_eq!(formats(&scratch.0).0, 4);
    let mut store = Store::default();
    run(&mut store, Command::MarkSigned).unwrap();
    assert_eq!(crate::format_of(&store), 3);
    run(&mut store, Command::MarkChecked).unwrap();
    run(&mut store, Command::Mark).unwrap();
    run(&mut store, Command::MarkSigned).unwrap();
    assert!(store.checking() && store.signing() && store.marked());
    assert_eq!(crate::format_of(&store), 4);
    // An import keeps it: what comes in is a store, not the cluster's format.
    run(
        &mut store,
        Command::Import {
            store: Store::default(),
        },
    )
    .unwrap();
    assert_eq!(crate::format_of(&store), 4);
}

#[test]
fn entry_time_survives_import_and_replay_and_advances_only_with_the_nonce() {
    let at = |time, nonce| timed(signed("ann", 2000, nonce, Command::Mark), time);
    assert_eq!(crate::came_in(&at(2000, 1)), 5);
    let mut store = Store::default();
    run(&mut store, Command::MarkChecked).unwrap();
    // A timestamp alone cannot change the format of an old store.
    run(&mut store, at(2000, 0)).unwrap();
    assert_eq!(store.entry_time(), None);
    run(&mut store, Command::MarkTimed).unwrap();
    assert_eq!(crate::format_of(&store), 5);
    assert!(run(&mut store, signed("ann", 2000, 1, Command::Mark)).is_err());
    run(&mut store, at(2000, 1)).unwrap();
    assert!(run(&mut store, at(2300, 1)).is_err());
    let mut store = serde_json::from_slice(&serde_json::to_vec(&store).unwrap()).unwrap();
    run(
        &mut store,
        Command::Import {
            store: Store::default(),
        },
    )
    .unwrap();
    run(&mut store, Command::MarkTimed).unwrap();
    assert!(run(&mut store, at(2000, 1)).is_err());
    run(&mut store, at(1700, 2)).unwrap();
    let why = run(&mut store, at(1699, 3)).unwrap_err().to_string();
    assert!(why.contains("1699") && why.contains("2000"), "{why}");
    assert!(run(&mut store, at(u64::MAX, 3)).is_err());
    run(&mut store, at(2000, 3)).unwrap();
}

/// Two nodes fed one log, a signed entry in it the check at apply refuses: both stores end
/// equal, and equal to one fed the log without that entry. The check is asked of nothing
/// before the store is in format 3: what comes before applies as it did.
#[test]
fn signed_entry_refused_is_nothing_on_both_stores() {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    use std::sync::atomic::AtomicUsize;
    let made = |name: &str, at| Command::Apply {
        resources: vec![config(name, "1")],
        at,
    };
    let commands = vec![
        made("a", 100),
        // (Before the mark: refused by the store itself, the check not asked.)
        signed("ann", 1000, 1, made("early", 150)),
        Command::Mark,
        Command::MarkSigned,
        signed("ann", 1000, 2, made("b", 200)),
        made("c", 300),
        Command::Mark,
    ];
    let entry = |(index, command)| Entry {
        log_id: LogId::new(CommittedLeaderId::new(4, 9), index as u64 + 1),
        payload: EntryPayload::Normal(command),
    };
    let entries: Vec<Entry<TypeConfig>> = commands.into_iter().enumerate().map(entry).collect();
    let asked = Arc::new(AtomicUsize::new(0));
    let refusing = |asked: Arc<AtomicUsize>| -> crate::Check {
        Arc::new(move |store, command, leader| {
            assert!(store.signing() && leader == 9);
            asked.fetch_add(1, Ordering::Relaxed);
            match command {
                Command::Signed { .. } => Err(Error::Invalid("refused: not checked".into())),
                _ => Ok(()),
            }
        })
    };
    let (one, two, without) = (Scratch::new(), Scratch::new(), Scratch::new());
    let store = |machine: &Machine| machine.state.lock().unwrap().store.clone();
    let mut a = Machine::open(&one.0, Arc::new(|_: Option<Vec<String>>| {}), refusing(asked.clone())).unwrap();
    let mut b = Machine::open(
        &two.0,
        Arc::new(|_: Option<Vec<String>>| {}),
        refusing(Arc::new(AtomicUsize::new(0))),
    )
    .unwrap();
    let mut c = Machine::open(&without.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    let replies = block(async {
        // (One at a time on the second node: the same.)
        for entry in &entries {
            b.apply([entry.clone()]).await.unwrap();
        }
        let kept = |entry: &&Entry<TypeConfig>| ![2, 5].contains(&entry.log_id.index);
        c.apply(entries.iter().filter(kept).cloned().collect::<Vec<_>>())
            .await
            .unwrap();
        a.apply(entries.clone()).await.unwrap()
    });
    assert!(
        matches!(&replies[1], Err(Error::Invalid(why)) if why.contains("format 3")),
        "{:?}",
        replies[1]
    );
    assert!(matches!(&replies[4], Err(Error::Invalid(why)) if why == "refused: not checked"));
    assert!(
        replies
            .iter()
            .enumerate()
            .all(|(n, reply)| [1, 4].contains(&n) || reply.is_ok())
    );
    // Asked of the three entries from the mark on, and of nothing before.
    assert_eq!(asked.load(Ordering::Relaxed), 3);
    assert_eq!(store(&a), store(&b));
    assert_eq!(store(&a), store(&c));
    assert!(store(&a).get("ConfigMap/default/b").is_none());
    assert_eq!(store(&a).born("ConfigMap/default/c"), Some((6, 300)));
    // The nonce of the refused entry was not taken.
    assert!(
        serde_json::to_value(store(&a)).unwrap()["signers"]
            .as_object()
            .unwrap()
            .is_empty()
    );
}

/// A signed entry refused changes no key, whatever it wraps: a signed import refused (before
/// format 3, its nonce seen, inside another, or by the check at apply) leaves what a reader
/// reads again as it was, rather than sending every reader to read the whole store.
#[test]
fn signed_refused_changes_no_keys() {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let made = |name: &str| Command::Apply {
        resources: vec![config(name, "1")],
        at: 100,
    };
    let import = || Command::Import {
        store: Store::default(),
    };
    let commands = vec![
        made("a"),
        signed("ann", 1000, 1, import()),
        Command::MarkSigned,
        signed("ann", 1000, 1, made("b")),
        signed("ann", 1000, 1, import()),
        signed("ann", 1000, 2, signed("ann", 1000, 3, import())),
        Command::Signed {
            proposed_at: None,
            header: "v1; who=ann".into(),
            method: "POST".into(),
            path: "/v1/apply".into(),
            body: String::new(),
            command: Box::new(import()),
        },
    ];
    let entry = |(index, command)| Entry {
        log_id: LogId::new(CommittedLeaderId::new(4, 9), index as u64 + 1),
        payload: EntryPayload::Normal(command),
    };
    let entries: Vec<Entry<TypeConfig>> = commands.into_iter().enumerate().map(entry).collect();
    let both = ["ConfigMap/default/a", "ConfigMap/default/b"];
    let dir = Scratch::new();
    let mut machine = Machine::open(&dir.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    let replies = block(async { machine.apply(entries.clone()).await.unwrap() });
    let refused: Vec<_> = replies.iter().map(Result::is_err).collect();
    assert_eq!(refused, [false, true, false, false, true, true, true], "{replies:?}");
    let touched = |machine: &Machine| {
        let state = machine.state.lock().unwrap();
        state
            .touched(0)
            .map(|keys| keys.into_iter().map(String::from).collect::<Vec<_>>())
    };
    assert_eq!(touched(&machine), Some(both.map(String::from).to_vec()));
    // Refused by the check at apply: the same.
    let refusing: crate::Check = Arc::new(|_, command, _| match command {
        Command::Signed { command, .. } if matches!(**command, Command::Import { .. }) => {
            Err(Error::Invalid("refused".into()))
        }
        _ => Ok(()),
    });
    let dir = Scratch::new();
    let mut machine = Machine::open(&dir.0, Arc::new(|_: Option<Vec<String>>| {}), refusing).unwrap();
    let entries = [&entries[..4], &[entry((4, signed("ann", 1000, 9, import())))]].concat();
    let replies = block(async { machine.apply(entries).await.unwrap() });
    assert!(replies[4].is_err());
    assert_eq!(touched(&machine), Some(both.map(String::from).to_vec()));
}

/// The signers' book: a nonce seen is refused and changes nothing, one whose `expires` is
/// five minutes or more before the signer's newest is refused, and nonces that old are dropped.
#[test]
fn signed_nonce_seen_is_a_no_op() {
    let made = |name: &str| Command::Apply {
        resources: vec![config(name, "1")],
        at: 100,
    };
    let mut store = Store::default();
    run(&mut store, Command::MarkSigned).unwrap();
    let nonces = |store: &Store, who: &str| {
        let book = serde_json::to_value(store).unwrap()["signers"][who][1].clone();
        let nonces = book.as_object().cloned().unwrap_or_default();
        nonces.keys().map(|nonce| nonce[30..].to_string()).collect::<Vec<_>>()
    };
    let refused = |store: &mut Store, command: Command, why: &str| {
        let before = store.clone();
        let reply = run(store, command);
        assert!(
            matches!(&reply, Err(Error::Invalid(said)) if said.contains(why)),
            "{reply:?}"
        );
        assert_eq!(*store, before);
    };
    run(&mut store, signed("ann", 1000, 1, made("a"))).unwrap();
    // Seen: refused, and nothing of it is done.
    refused(&mut store, signed("ann", 1000, 1, made("b")), "seen");
    assert!(store.get("ConfigMap/default/b").is_none());
    // Each signer's book is its own.
    run(&mut store, signed("bob", 1000, 1, made("b"))).unwrap();
    // Ann's newest moves on: a nonce five minutes before it is refused, one less is taken,
    // and the nonce of the first (1000, five minutes before 1300) is dropped.
    run(&mut store, signed("ann", 1300, 2, made("c"))).unwrap();
    assert_eq!(nonces(&store, "ann"), ["02"]);
    refused(&mut store, signed("ann", 1000, 3, made("d")), "five minutes");
    run(&mut store, signed("ann", 1001, 4, made("d"))).unwrap();
    assert_eq!(nonces(&store, "ann"), ["02", "04"]);
    // The dropped nonce is still refused: its expires is too old.
    refused(&mut store, signed("ann", 1000, 1, made("e")), "five minutes");
    // Bob's far-future expires spoils only his own key.
    run(&mut store, signed("bob", u64::MAX, 5, made("e"))).unwrap();
    refused(&mut store, signed("bob", 2000, 6, made("f")), "five minutes");
    run(&mut store, signed("ann", 1300, 7, made("f"))).unwrap();
    // A refused command still takes its nonce: it cannot be sent again once it would work.
    let bad = Command::Delete {
        key: "ConfigMap/default/nothing".into(),
    };
    assert!(matches!(
        run(&mut store, signed("ann", 1300, 8, bad)),
        Err(Error::NotFound(_))
    ));
    assert_eq!(nonces(&store, "ann"), ["02", "04", "07", "08"]);
    // A header that does not read, and one signed inside another: refused, nothing taken.
    let mut torn = signed("ann", 1300, 9, made("g"));
    if let Command::Signed { header, .. } = &mut torn {
        *header = header.replace("nonce=", "nonse=");
    }
    refused(&mut store, torn, "x-kith-signed");
    let twice = signed("ann", 1300, 10, signed("ann", 1300, 11, made("g")));
    refused(&mut store, twice, "inside");
    // Below format 3 there is no book: a signed entry is refused, the store left as it was.
    let mut old = Store::default();
    refused(&mut old, signed("ann", 1000, 1, made("a")), "format 3");
}

/// A signed Import replaces the store, not the signers' book: sent again with the same nonce,
/// it is refused as seen (the book came across the first), and the store is still in format 3.
#[test]
fn signed_import_keeps_the_book() {
    let mut store = Store::default();
    run(&mut store, Command::MarkSigned).unwrap();
    let import = || {
        let mut imported = Store::default();
        imported.apply(config("in", "1")).unwrap();
        signed("ann", 1000, 1, Command::Import { store: imported })
    };
    run(&mut store, import()).unwrap();
    assert!(store.signing() && store.get("ConfigMap/default/in").is_some());
    let again = run(&mut store, import());
    assert!(
        matches!(&again, Err(Error::Invalid(said)) if said.contains("seen")),
        "{again:?}"
    );
}

#[test]
fn format_newer_than_this_build_is_refused_and_no_number_is_the_first() {
    use openraft::storage::RaftLogStorage;
    use redb::{Database, TableDefinition};
    let scratch = Scratch::new();
    let newer = crate::FORMAT + 1;
    let refusal = |said: String| {
        let both =
            said.contains(&format!("format {newer}")) && said.contains(&format!("up to format {}", crate::FORMAT));
        assert!(both, "{said}");
    };
    let open = || Machine::open(&scratch.0, Arc::new(|_: Option<Vec<String>>| {}), any());
    let write = |snapshot: &serde_json::Value| {
        std::fs::write(scratch.0.join("snapshot.json"), snapshot.to_string()).unwrap();
    };

    let bytes = std::fs::read(std::path::Path::new(FIXTURE).join("snapshot.json")).unwrap();
    let mut snapshot: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(snapshot["format"], 1);
    // From before formats were numbered: read as the first.
    snapshot.as_object_mut().unwrap().remove("format");
    write(&snapshot);
    let state = open().ok().unwrap().state;
    assert!(state.lock().unwrap().store.get("ConfigMap/default/a").is_some());
    // Newer, and what it keeps is nothing this build knows: the number is what it says.
    snapshot["format"] = newer.into();
    snapshot["state"] = "what a later kithd keeps here".into();
    write(&snapshot);
    refusal(open().err().unwrap());
    // Newer, and it would read: refused all the same, since it may not mean the same.
    snapshot["state"] = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["state"].take();
    write(&snapshot);
    refusal(open().err().unwrap());

    // A log from before formats were numbered (two tables, no number) is the first, and is numbered now.
    let path = scratch.0.join("log.redb");
    let meta: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
    let log: TableDefinition<u64, &[u8]> = TableDefinition::new("log");
    let put = |format: Option<u32>| {
        let db = Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(log).unwrap();
        let vote = serde_json::to_vec(&fixture_vote()).unwrap();
        txn.open_table(meta).unwrap().insert("vote", vote.as_slice()).unwrap();
        if let Some(format) = format {
            let format = format.to_string();
            txn.open_table(meta)
                .unwrap()
                .insert("format", format.as_bytes())
                .unwrap();
        }
        txn.commit().unwrap();
    };
    let format = || {
        let db = Database::create(&path).unwrap();
        let txn = redb::ReadableDatabase::begin_read(&db).unwrap();
        let value = txn.open_table(meta).unwrap().get("format").unwrap();
        value.map(|value| String::from_utf8(value.value().to_vec()).unwrap())
    };
    put(None);
    let mut old = Log::open(&path).ok().unwrap();
    assert_eq!(block(old.read_vote()).unwrap(), Some(fixture_vote()));
    drop(old);
    assert_eq!(format(), Some("1".to_string()));
    // A newer one is refused, and left as it was.
    put(Some(newer));
    refusal(Log::open(&path).err().unwrap());
    assert_eq!(format(), Some(newer.to_string()));
}

#[test]
fn the_keys_commands_changed_are_kept_for_a_reader_that_is_behind() {
    use openraft::RaftSnapshotBuilder;
    use openraft::storage::RaftStateMachine;
    let scratch = Scratch::new();
    let mut machine = Machine::open(&scratch.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    block(async { machine.apply(fixture_entries()).await.unwrap() });
    let (a, b) = ("ConfigMap/default/a", "ConfigMap/default/b");
    {
        let state = machine.state.lock().unwrap();
        assert_eq!(state.index(), 11);
        let keys = |after| state.touched(after).map(|keys| keys.into_iter().collect::<Vec<_>>());
        // From before the store was replaced (the Import at index 3): everything is read again.
        assert_eq!(keys(2), None);
        assert_eq!(keys(3), Some(vec![a, b]));
        assert_eq!(keys(8), Some(vec![a, b]));
        assert_eq!(keys(9), Some(vec![b]));
        assert_eq!(keys(11), Some(vec![]));
    }
    // More changes than are kept: a reader that far behind reads everything, a near one does not.
    let entry = |index: u64| openraft::Entry {
        log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(3, 7), index),
        payload: openraft::EntryPayload::Normal(Command::Status {
            statuses: vec![(a.to_string(), None)],
        }),
    };
    block(async { machine.apply((12..6000).map(entry)).await.unwrap() });
    {
        let state = machine.state.lock().unwrap();
        assert_eq!(state.touched(11), None);
        assert_eq!(state.touched(5990).map(|keys| keys.len()), Some(1));
    }
    // A node that starts again knows nothing of what changed before it did.
    block(async { machine.build_snapshot().await.unwrap() });
    let again = Machine::open(&scratch.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    let state = again.state.lock().unwrap();
    assert_eq!((state.index(), state.touched(5990)), (5999, None));
    assert_eq!(state.touched(5999).map(|keys| keys.len()), Some(0));
}

/// kith says each of Raft's settings itself (openraft's `Default` runs a command line parser):
/// what it does not choose is still what openraft would have.
#[test]
fn settings_are_openrafts_but_for_ours() {
    let ours = crate::settings();
    let theirs = openraft::Config {
        cluster_name: ours.cluster_name.clone(),
        heartbeat_interval: ours.heartbeat_interval,
        election_timeout_min: ours.election_timeout_min,
        election_timeout_max: ours.election_timeout_max,
        snapshot_policy: ours.snapshot_policy.clone(),
        max_in_snapshot_log_to_keep: ours.max_in_snapshot_log_to_keep,
        ..Default::default()
    };
    assert_eq!(format!("{ours:?}"), format!("{theirs:?}"));
}

/// Raft between replicas in one process. A node that is not in the map is down. A node in the
/// set is up, but its append and snapshot calls wait until it is let go: it keeps what it has
/// and falls behind, as a slow follower does (`lag`).
#[derive(Clone, Default)]
struct Net(
    Arc<std::sync::Mutex<std::collections::BTreeMap<u64, crate::Raft>>>,
    Arc<std::sync::Mutex<std::collections::BTreeSet<u64>>>,
);

impl Net {
    /// Waits while `node` is held.
    async fn let_through(&self, node: u64) {
        while self.1.lock().unwrap().contains(&node) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
}

struct Link(Net, u64);

impl openraft::RaftNetworkFactory<TypeConfig> for Net {
    type Network = Link;

    async fn new_client(&mut self, target: u64, _: &openraft::BasicNode) -> Link {
        Link(self.clone(), target)
    }
}

type Rpc<A, E = openraft::error::Infallible> =
    Result<A, openraft::error::RPCError<u64, openraft::BasicNode, openraft::error::RaftError<u64, E>>>;

impl Link {
    fn raft<E: std::error::Error>(&self) -> Rpc<crate::Raft, E> {
        let down = || openraft::error::Unreachable::new(&std::io::Error::other("down"));
        Ok(self.0.0.lock().unwrap().get(&self.1).cloned().ok_or_else(down)?)
    }
}

impl openraft::RaftNetwork<TypeConfig> for Link {
    async fn append_entries(
        &mut self,
        rpc: openraft::raft::AppendEntriesRequest<TypeConfig>,
        _: openraft::network::RPCOption,
    ) -> Rpc<openraft::raft::AppendEntriesResponse<u64>> {
        self.0.let_through(self.1).await;
        let answer = self.raft()?.append_entries(rpc).await;
        answer.map_err(|e| openraft::error::RemoteError::new(self.1, e).into())
    }

    async fn install_snapshot(
        &mut self,
        rpc: openraft::raft::InstallSnapshotRequest<TypeConfig>,
        _: openraft::network::RPCOption,
    ) -> Rpc<openraft::raft::InstallSnapshotResponse<u64>, openraft::error::InstallSnapshotError> {
        self.0.let_through(self.1).await;
        let answer = self.raft()?.install_snapshot(rpc).await;
        answer.map_err(|e| openraft::error::RemoteError::new(self.1, e).into())
    }

    async fn vote(
        &mut self,
        rpc: openraft::raft::VoteRequest<u64>,
        _: openraft::network::RPCOption,
    ) -> Rpc<openraft::raft::VoteResponse<u64>> {
        let answer = self.raft()?.vote(rpc).await;
        answer.map_err(|e| openraft::error::RemoteError::new(self.1, e).into())
    }
}

/// What the test below writes as a node's wrapped key.
const WRAPPED: &str = "5ea1ed0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"; // pragma: allowlist secret

fn node_key(wrapped: &str) -> kith_api::Resource {
    serde_json::from_value(serde_json::json!({
        "apiVersion": "kith.dev/v1", "kind": "NodeKey", "metadata": { "name": "n1" },
        "spec": { "id": "ab".repeat(32), "wrapped": wrapped, "forgotten": wrapped.is_empty() },
    }))
    .unwrap()
}

/// Write `command` through whichever node leads, once one does; the index it is at.
async fn write(net: &Net, command: Command) -> u64 {
    let (index, reply) = written(net, command).await;
    reply.unwrap();
    index
}

/// The same, with the store's answer, refused or not.
async fn written(net: &Net, command: Command) -> (u64, crate::Reply) {
    for _ in 0..100 {
        let rafts: Vec<_> = net.0.lock().unwrap().values().cloned().collect();
        for raft in rafts {
            let leads = raft.metrics().borrow().current_leader == Some(raft.metrics().borrow().id);
            if leads && let Ok(written) = raft.client_write(command.clone()).await {
                return (written.log_id.index, written.data);
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("no node led for 10 s");
}

/// Wait until `raft` has applied `index` and dropped every log entry up to `purged`.
async fn caught_up(raft: &crate::Raft, index: u64, purged: u64) {
    let wait = raft.wait(Some(std::time::Duration::from_secs(20)));
    let done = |m: &openraft::RaftMetrics<u64, openraft::BasicNode>| {
        let dropped = m.purged.map_or(0, |at| at.index);
        m.last_applied.is_some_and(|at| at.index >= index) && dropped >= purged
    };
    let id = raft.metrics().borrow().id;
    wait.metrics(done, "applied and purged").await.unwrap_or_else(|e| {
        panic!("node {id} did not drop the log up to {purged}: {e}");
    });
}

/// Whether the snapshot file in `dir`, or an entry its log gives back, holds `text`. The
/// log's own reader: the file itself keeps freed pages, which are not what is asked here.
async fn holds(dir: &std::path::Path, text: &str) -> bool {
    use openraft::RaftLogReader;
    let snapshot = std::fs::read_to_string(dir.join("snapshot.json")).unwrap_or_default();
    let mut log = Log::open(&dir.join("log.redb")).unwrap();
    let entries = log.try_get_log_entries(..).await.unwrap();
    snapshot.contains(text) || serde_json::to_string(&entries).unwrap().contains(text)
}

/// A NodeKey whose wrapped key is forgotten: every replica snapshots and drops the log up to
/// that write, the one that was down when it was made too, and goes on as before.
#[test]
fn forgotten_key_is_in_no_snapshot_or_log_entry() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dirs = [Scratch::new(), Scratch::new(), Scratch::new()];
        let net = Net::default();
        let start = async |id: u64| {
            let dir = &dirs[id as usize - 1].0;
            let replica = crate::open(dir, id, net.clone(), Arc::new(|_: Option<Vec<String>>| {}), any())
                .await
                .unwrap();
            net.0.lock().unwrap().insert(id, replica.raft.clone());
            replica
        };
        let mut replicas = vec![start(1).await, start(2).await, start(3).await];
        let members = (1..=3).map(|id| (id, openraft::BasicNode::default()));
        replicas[0]
            .raft
            .initialize(members.collect::<std::collections::BTreeMap<_, _>>())
            .await
            .unwrap();
        let resources = vec![node_key(WRAPPED), config("a", "1")];
        let at = write(&net, Command::Apply { resources, at: 1 }).await;
        for replica in &replicas {
            caught_up(&replica.raft, at, 0).await;
        }

        // One follower is down while the key is forgotten.
        let leader = replicas[0].raft.metrics().borrow().current_leader.unwrap();
        let down = replicas.iter().position(|replica| replica.id != leader).unwrap();
        let replica = replicas.remove(down);
        net.0.lock().unwrap().remove(&replica.id);
        replica.raft.shutdown().await.unwrap();
        drop(replica);
        let forgot = write(
            &net,
            Command::Apply {
                resources: vec![node_key("")],
                at: 2,
            },
        )
        .await;
        for replica in &replicas {
            caught_up(&replica.raft, forgot, forgot).await;
            let snapshot = std::fs::read_to_string(dirs[replica.id as usize - 1].0.join("snapshot.json"));
            assert!(!snapshot.unwrap().contains(WRAPPED));
        }
        let last = write(
            &net,
            Command::Apply {
                resources: vec![config("b", "2")],
                at: 3,
            },
        )
        .await;
        replicas.push(start(down as u64 + 1).await);
        for replica in &replicas {
            caught_up(&replica.raft, last, forgot).await;
        }
        let stores = |replicas: &[crate::Replica]| -> Vec<String> {
            let store = |replica: &crate::Replica| serde_json::to_string(&replica.state.lock().unwrap().store);
            replicas.iter().map(|replica| store(replica).unwrap()).collect()
        };
        let before = stores(&replicas);
        assert!(
            before
                .iter()
                .all(|store| *store == before[0] && !store.contains(WRAPPED))
        );
        assert!(before[0].contains("ConfigMap/default/b"));

        // Stopped, no file holds the key; started again, each reads the same store.
        for replica in replicas.drain(..) {
            net.0.lock().unwrap().remove(&replica.id);
            replica.raft.shutdown().await.unwrap();
        }
        for dir in &dirs {
            assert!(!holds(&dir.0, WRAPPED).await, "{} holds the key", dir.0.display());
        }
        for id in 1..=3 {
            replicas.push(start(id).await);
        }
        let after = stores(&replicas);
        assert!(after.iter().all(|store| *store == before[0]), "each reads what it had");
        let more = write(
            &net,
            Command::Apply {
                resources: vec![config("c", "3")],
                at: 4,
            },
        )
        .await;
        for replica in &replicas {
            caught_up(&replica.raft, more, forgot).await;
        }
        let history = replicas[0]
            .state
            .lock()
            .unwrap()
            .store
            .history("NodeKey/n1")
            .map(<[_]>::len);
        assert_eq!(history.ok(), Some(1));
        for replica in replicas {
            replica.raft.shutdown().await.unwrap();
        }
    });
}

/// A follower that is up but behind (its append and snapshot calls held) serves what it had: a
/// delete the leader made is not in its store until the calls get through, and then it is, as
/// on every other replica. The leader and the other follower have the delete at once.
#[test]
fn a_lagging_follower_serves_what_it_had_until_the_delete_reaches_it() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dirs = [Scratch::new(), Scratch::new(), Scratch::new()];
        let net = Net::default();
        let start = async |id: u64| {
            let dir = &dirs[id as usize - 1].0;
            let replica = crate::open(dir, id, net.clone(), Arc::new(|_| {}), any())
                .await
                .unwrap();
            net.0.lock().unwrap().insert(id, replica.raft.clone());
            replica
        };
        let replicas = vec![start(1).await, start(2).await, start(3).await];
        let members = (1..=3).map(|id| (id, openraft::BasicNode::default()));
        replicas[0]
            .raft
            .initialize(members.collect::<std::collections::BTreeMap<_, _>>())
            .await
            .unwrap();
        let key = "ConfigMap/default/a";
        let at = write(
            &net,
            Command::Apply {
                resources: vec![config("a", "1")],
                at: 1,
            },
        )
        .await;
        for replica in &replicas {
            caught_up(&replica.raft, at, 0).await;
        }

        // One follower lags from here on: it has the object, and no call of the leader's gets in.
        let leader = replicas[0].raft.metrics().borrow().current_leader.unwrap();
        let lagging = replicas.iter().find(|replica| replica.id != leader).unwrap().id;
        net.1.lock().unwrap().insert(lagging);
        let gone = write(&net, Command::Delete { key: key.into() }).await;
        for replica in replicas.iter().filter(|replica| replica.id != lagging) {
            caught_up(&replica.raft, gone, 0).await;
            assert!(
                replica.state.lock().unwrap().store.get(key).is_none(),
                "{} still serves it",
                replica.id
            );
        }
        let behind = replicas.iter().find(|replica| replica.id == lagging).unwrap();
        let applied = behind.raft.metrics().borrow().last_applied.map(|at| at.index);
        assert!(
            applied.is_some_and(|at| at < gone),
            "the lagging follower applied the delete: {applied:?}"
        );
        assert!(
            behind.state.lock().unwrap().store.get(key).is_some(),
            "the lagging follower lost the object before the delete reached it"
        );

        // Let through, it applies the delete, and no replica serves the object.
        net.1.lock().unwrap().remove(&lagging);
        caught_up(&behind.raft, gone, 0).await;
        assert!(
            behind.state.lock().unwrap().store.get(key).is_none(),
            "the delete did not reach it"
        );
        for replica in replicas {
            replica.raft.shutdown().await.unwrap();
        }
    });
}

/// Asked to drop the log at any index, openraft neither panics nor stops. Its `unwrap` of the
/// log id at the clamped index (engine_impl.rs, `trigger_purge_log`) always finds one: an index
/// under what was already dropped returns first, one past the snapshot is cut down to the
/// snapshot's last index, and the list of log ids answers for every index from the last purged
/// one to the last log id, which a snapshot built here or installed from a leader never passes.
#[test]
fn purge_asked_at_any_index_leaves_raft_running() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = Scratch::new();
        let net = Net::default();
        let replica = crate::open(&dir.0, 1, net.clone(), Arc::new(|_: Option<Vec<String>>| {}), any())
            .await
            .unwrap();
        net.0.lock().unwrap().insert(1, replica.raft.clone());
        let members = [(1, openraft::BasicNode::default())];
        replica
            .raft
            .initialize(members.into_iter().collect::<std::collections::BTreeMap<_, _>>())
            .await
            .unwrap();
        let mut at = 0;
        for n in 1..=5 {
            at = write(
                &net,
                Command::Apply {
                    resources: vec![config("a", &n.to_string())],
                    at: n,
                },
            )
            .await;
        }
        let raft = &replica.raft;
        raft.trigger().snapshot().await.unwrap();
        let wait = raft.wait(Some(std::time::Duration::from_secs(20)));
        let snapped = |m: &openraft::RaftMetrics<u64, openraft::BasicNode>| m.snapshot.is_some_and(|s| s.index >= at);
        wait.metrics(snapped, "snapshot built").await.unwrap();
        let snapshot = raft.metrics().borrow().snapshot.unwrap().index;

        let mut asks = vec![u64::MAX / 2, snapshot + 1, snapshot, 0, 0, 1, snapshot, u64::MAX / 2];
        asks.push(raft.metrics().borrow().purged.map_or(0, |p| p.index));
        for index in asks {
            raft.trigger().purge_log(index).await.unwrap();
        }
        // The core takes these and the write in order: a panic would fail the write.
        write(
            &net,
            Command::Apply {
                resources: vec![config("b", "1")],
                at: 6,
            },
        )
        .await;
        let state = raft.metrics().borrow().running_state.clone();
        assert!(state.is_ok(), "raft stopped: {state:?}");
        raft.shutdown().await.unwrap();
    });
}

/// Put in `store` (as JSON) an earlier revision of NodeKey/n1 that holds [`WRAPPED`]: what a
/// build from before the one-revision limit kept.
fn keep_the_old_way(store: &mut serde_json::Value) {
    let mut earlier = node_key(WRAPPED);
    earlier.metadata.revision = Some(1);
    let revision = serde_json::json!({ "at": 1, "resource": earlier });
    store["resources"]["NodeKey/n1"]
        .as_array_mut()
        .unwrap()
        .insert(0, revision);
}

/// A store with NodeKey/n1 forgotten, its key in an earlier revision still.
fn old_store() -> Store {
    let mut store = Store::default();
    store.apply(node_key(WRAPPED)).unwrap();
    store.apply(node_key("")).unwrap();
    let mut old = serde_json::to_value(&store).unwrap();
    keep_the_old_way(&mut old);
    serde_json::from_value(old).unwrap()
}

/// A node stopped where its snapshot (at index 3) has the key forgotten and its log has the
/// write of the key (index 2) still; `old_way`: that snapshot keeps the key's earlier revision.
fn stopped_before_the_log_was_dropped(dir: &std::path::Path, old_way: bool) {
    use openraft::storage::{RaftLogStorage, RaftStateMachine};
    use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership, RaftSnapshotBuilder};
    let apply = |resources| EntryPayload::Normal(Command::Apply { resources, at: 1 });
    let members = std::collections::BTreeMap::from([(1, BasicNode::default())]);
    // (As `initialize` writes it: who is in the cluster at index 0, then the first leader's blank.)
    let payloads = vec![
        EntryPayload::Membership(Membership::new(vec![[1].into()], members)),
        EntryPayload::Blank,
        apply(vec![node_key(WRAPPED)]),
        apply(vec![node_key("")]),
    ];
    let entry = |(index, payload)| Entry::<TypeConfig> {
        log_id: LogId::new(
            CommittedLeaderId::new((index > 0).into(), (index > 0).into()),
            index as u64,
        ),
        payload,
    };
    let entries: Vec<_> = payloads.into_iter().enumerate().map(entry).collect();
    block(async {
        let mut log = Log::open(&dir.join("log.redb")).unwrap();
        let mut machine = Machine::open(dir, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
        log.put(entries.clone()).unwrap();
        log.save_vote(&openraft::Vote::new_committed(1, 1)).await.unwrap();
        log.save_committed(Some(entries[3].log_id)).await.unwrap();
        machine.apply(entries).await.unwrap();
        machine.build_snapshot().await.unwrap();
    });
    if old_way {
        let file = dir.join("snapshot.json");
        let mut snapshot: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        keep_the_old_way(&mut snapshot["state"]["store"]);
        std::fs::write(&file, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    }
}

/// A node that stopped after its snapshot took in a forget, but before it dropped its log:
/// nothing applies that write again, so the store drops the log as it is opened. Opened
/// again, with nothing left to drop, it drops nothing: the entries kept for a follower stay.
#[test]
fn forgotten_key_left_in_the_log_is_dropped_at_open() {
    let dir = Scratch::new();
    stopped_before_the_log_was_dropped(&dir.0, false);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        assert!(
            holds(&dir.0, WRAPPED).await,
            "the log holds the key, as a node that stopped there left it"
        );
        let net = Net::default();
        let replica = crate::open(&dir.0, 1, net.clone(), Arc::new(|_: Option<Vec<String>>| {}), any())
            .await
            .unwrap();
        net.0.lock().unwrap().insert(1, replica.raft.clone());
        caught_up(&replica.raft, 3, 3).await;
        // Entries past the snapshot, then one taken at the last of them, which keeps them.
        let last = write(
            &net,
            Command::Apply {
                resources: vec![config("a", "1")],
                at: 2,
            },
        )
        .await;
        replica.raft.trigger().snapshot().await.unwrap();
        let wait = replica.raft.wait(Some(std::time::Duration::from_secs(20)));
        let built = |m: &openraft::RaftMetrics<u64, openraft::BasicNode>| m.snapshot.is_some_and(|s| s.index >= last);
        wait.metrics(built, "a snapshot").await.unwrap();
        replica.raft.shutdown().await.unwrap();
        net.0.lock().unwrap().clear();
        drop(replica);
        assert!(!holds(&dir.0, WRAPPED).await);

        let replica = crate::open(&dir.0, 1, net.clone(), Arc::new(|_: Option<Vec<String>>| {}), any())
            .await
            .unwrap();
        caught_up(&replica.raft, last, 3).await;
        // (What is not done can only be waited for: a drop at open is asked for at once.)
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let purged = replica.raft.metrics().borrow().purged.map(|at| at.index);
        assert_eq!(purged, Some(3), "a second open dropped the log up to {purged:?}");
        replica.raft.shutdown().await.unwrap();
    });
}

/// A snapshot written before a NodeKey kept one revision, with the forgotten key in an
/// earlier one: the store cuts it as it opens, and drops the log that has it.
#[test]
fn forgotten_key_kept_from_before_is_cut_at_open() {
    let dir = Scratch::new();
    stopped_before_the_log_was_dropped(&dir.0, true);
    let snapshot = std::fs::read_to_string(dir.0.join("snapshot.json")).unwrap();
    assert!(snapshot.contains(WRAPPED));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let replica = crate::open(&dir.0, 1, Net::default(), Arc::new(|_: Option<Vec<String>>| {}), any())
            .await
            .unwrap();
        caught_up(&replica.raft, 3, 3).await;
        replica.raft.shutdown().await.unwrap();
        drop(replica);
        assert!(!holds(&dir.0, WRAPPED).await);
    });
}

/// A store that has Node/a at `address`, and one change of its kind.
fn node_at(address: &str) -> Store {
    let mut store = Store::default();
    store.put(
        serde_json::from_value(serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "Node",
            "metadata": { "name": "a" }, "spec": {}, "status": { "address": address },
        }))
        .unwrap(),
    );
    store
}

/// A snapshot another node sends, at `index`, with `store` as its state.
async fn install(machine: &mut Machine, store: &Store, index: u64) {
    use openraft::storage::RaftStateMachine;
    let meta = openraft::SnapshotMeta {
        last_log_id: Some(openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), index)),
        last_membership: Default::default(),
        snapshot_id: format!("sent-{index}"),
    };
    let mut state = serde_json::to_value(crate::State::default()).unwrap();
    state["store"] = serde_json::to_value(store).unwrap();
    let sent = std::io::Cursor::new(serde_json::to_vec(&state).unwrap());
    machine.install_snapshot(&meta, Box::new(sent)).await.unwrap();
}

/// A store brought in whole (Import, or a snapshot) counts the kinds it changes on from the store
/// it replaces: a reader that kept the counts sees a changed Node come in.
#[test]
fn a_brought_in_store_moves_the_counts_of_the_kinds_it_changes() {
    let mut store = node_at("10.1.2.3:7443");
    let before = store.changes("Node");
    run(
        &mut store,
        Command::Import {
            store: node_at("10.9.9.9:7443"),
        },
    )
    .unwrap();
    assert!(
        store.changes("Node") > before,
        "Import: {before} then {}",
        store.changes("Node")
    );

    let dir = Scratch::new();
    block(async {
        let mut machine = Machine::open(&dir.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
        install(&mut machine, &node_at("10.1.2.3:7443"), 3).await;
        let before = machine.state.lock().unwrap().store.changes("Node");
        install(&mut machine, &node_at("10.9.9.9:7443"), 4).await;
        let after = machine.state.lock().unwrap().store.changes("Node");
        assert!(after > before, "a snapshot: {before} then {after}");
    });
}

/// The same of a snapshot another node sends, and of a store brought in whole.
#[test]
fn forgotten_key_kept_from_before_is_cut_as_it_comes_in() {
    use openraft::storage::RaftStateMachine;
    let dir = Scratch::new();
    block(async {
        let mut machine = Machine::open(&dir.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
        let mut state = serde_json::to_value(crate::State::default()).unwrap();
        state["store"] = serde_json::to_value(old_store()).unwrap();
        let meta = openraft::SnapshotMeta {
            last_log_id: Some(openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), 3)),
            last_membership: Default::default(),
            snapshot_id: "sent".into(),
        };
        let sent = std::io::Cursor::new(serde_json::to_vec(&state).unwrap());
        machine.install_snapshot(&meta, Box::new(sent)).await.unwrap();
        assert!(!holds(&dir.0, WRAPPED).await);
        assert!(
            !serde_json::to_string(&machine.state.lock().unwrap().store)
                .unwrap()
                .contains(WRAPPED)
        );
    });
    let dir = Scratch::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let net = Net::default();
        let replica = crate::open(&dir.0, 1, net.clone(), Arc::new(|_: Option<Vec<String>>| {}), any())
            .await
            .unwrap();
        net.0.lock().unwrap().insert(1, replica.raft.clone());
        let alone = std::collections::BTreeMap::from([(1, openraft::BasicNode::default())]);
        replica.raft.initialize(alone).await.unwrap();
        let index = write(&net, Command::Import { store: old_store() }).await;
        caught_up(&replica.raft, index, index).await;
        let history = replica
            .state
            .lock()
            .unwrap()
            .store
            .history("NodeKey/n1")
            .map(<[_]>::len);
        assert_eq!(history.ok(), Some(1));
        replica.raft.shutdown().await.unwrap();
        drop(replica);
        assert!(!holds(&dir.0, WRAPPED).await);
    });
}

/// A batch the store refuses is in the log as it was sent, the wrapped key of a NodeKey in
/// it too: the node drops its log up to there all the same.
#[test]
fn forgotten_key_refused_write_is_in_no_log_entry() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = Scratch::new();
        let net = Net::default();
        let replica = crate::open(&dir.0, 1, net.clone(), Arc::new(|_: Option<Vec<String>>| {}), any())
            .await
            .unwrap();
        net.0.lock().unwrap().insert(1, replica.raft.clone());
        let alone = std::collections::BTreeMap::from([(1, openraft::BasicNode::default())]);
        replica.raft.initialize(alone).await.unwrap();
        let resources = vec![node_key(WRAPPED), config("Not Valid", "1")];
        let (index, reply) = written(&net, Command::Apply { resources, at: 1 }).await;
        assert!(reply.is_err(), "{reply:?}");
        caught_up(&replica.raft, index, index).await;
        replica.raft.shutdown().await.unwrap();
        drop(replica);
        assert!(!holds(&dir.0, WRAPPED).await);
    });
}

/// A number for each variant, 0 up with no gap: the test below holds its samples to every one, so
/// a variant added and mapped but not sampled is caught (no wildcard here either).
fn slot(command: &Command) -> usize {
    match command {
        Command::Apply { .. } => 0,
        Command::Delete { .. } => 1,
        Command::Rollback { .. } => 2,
        Command::Status { .. } => 3,
        Command::Patch { .. } => 4,
        Command::Report { .. } => 5,
        Command::Import { .. } => 6,
        Command::Mark => 7,
        Command::MarkSigned => 8,
        Command::Signed { .. } => 9,
        Command::MarkChecked => 10,
        Command::MarkTimed => 11,
        Command::MarkGuarded => 12,
        Command::DeleteVolume { .. } => 13,
        Command::MarkWitnessed => 14,
        Command::MarkHooks => 15,
        Command::Install { .. } => 16,
        Command::DeleteNow { .. } => 17,
        Command::MarkRegistration => 18,
        Command::Register { .. } => 19,
        Command::MarkDrain => 20,
        Command::MarkFields => 21,
        Command::CaCopy { .. } => 22,
    }
}

/// Every Command variant is mapped to the format that brought it, the newest is FORMAT, and
/// that format has its fixture: a build that adds a variant must raise FORMAT and check in
/// `fixtures/format-N`, or this fails (an old node would read the variant as an error).
#[test]
fn every_command_has_a_format() {
    // Raise this with each variant added: `samples` and `pinned` are typed by it, so a sample or
    // a pin missing after the raise is a compile error, and the set check below fails a sample
    // whose slot is not one of 0..VARIANTS.
    const VARIANTS: usize = 23;
    let one = || vec![("Config/default/a".to_string(), None)];
    let samples: [Command; VARIANTS] = [
        Command::Apply {
            resources: vec![],
            at: 1,
        },
        Command::Delete { key: "k".into() },
        Command::Rollback {
            key: "k".into(),
            to: 1,
            at: 1,
        },
        Command::Status { statuses: one() },
        Command::Patch { statuses: vec![] },
        Command::Report {
            node: "n".into(),
            statuses: one(),
        },
        Command::Import {
            store: Store::default(),
        },
        Command::Mark,
        signed("ann", 1000, 1, Command::Mark),
        Command::MarkSigned,
        Command::MarkChecked,
        Command::MarkTimed,
        Command::MarkGuarded,
        Command::DeleteVolume {
            key: "Volume/default/k".into(),
        },
        Command::MarkWitnessed,
        Command::MarkHooks,
        Command::Install {
            resources: vec![],
            at: 1,
            release: "Release/default/k".into(),
            record: serde_json::Map::new(),
        },
        Command::DeleteNow {
            key: "Release/default/k".into(),
        },
        Command::MarkRegistration,
        register::request(),
        Command::MarkDrain,
        Command::MarkFields,
        ca_copies::copy(1),
    ];
    let slots: std::collections::BTreeSet<usize> = samples.iter().map(slot).collect();
    let all: std::collections::BTreeSet<usize> = (0..VARIANTS).collect();
    assert_eq!(slots, all, "a Command variant has no sample (or `slot` skips a number)");
    // Every format through FORMAT must be understood, with no gaps.
    let known = |format: &u32| *format == 1 || samples.iter().any(|sample| came_in(sample) == *format);
    let newest = (1..).take_while(known).last().unwrap();
    assert_eq!(
        newest,
        crate::FORMAT,
        "a variant came in at a format other than FORMAT: raise FORMAT"
    );
    assert!(samples.iter().all(|command| came_in(command) <= newest));
    // The format each sample came in, written out by hand in the order of `samples`: every
    // variant is held to its own number, not only the marks (a change to `came_in` alone fails).
    let pinned: [u32; VARIANTS] = [1, 1, 1, 1, 1, 1, 1, 2, 3, 3, 4, 5, 6, 6, 7, 8, 8, 8, 9, 9, 10, 11, 11];
    for (sample, format) in samples.iter().zip(pinned) {
        assert_eq!(came_in(sample), format, "{sample:?} came in at another format");
    }
    // A mark is what raises the format of an empty store (found by that, so that one added is held to
    // this unasked). It brings its own format, and all below it with it: every lower mark run after it
    // changes nothing.
    let raised = |mark: &Command| {
        let mut store = Store::default();
        let _ = run(&mut store, mark.clone());
        store
    };
    let marks: Vec<&Command> = samples.iter().filter(|c| crate::format_of(&raised(c)) > 1).collect();
    let formats_marked: Vec<u32> = marks.iter().map(|mark| came_in(mark)).collect();
    let wanted: std::collections::BTreeSet<u32> = samples.iter().map(came_in).filter(|format| *format > 1).collect();
    assert_eq!(
        formats_marked,
        wanted.into_iter().collect::<Vec<_>>(),
        "each format has its one mark, in order"
    );
    for (at, mark) in marks.iter().enumerate() {
        let store = raised(mark);
        assert_eq!(crate::format_of(&store), came_in(mark), "{mark:?}");
        for lower in &marks[..at] {
            let mut again = store.clone();
            run(&mut again, (*lower).clone()).unwrap();
            assert_eq!(
                serde_json::to_value(&again).unwrap(),
                serde_json::to_value(&store).unwrap(),
                "{mark:?} does not bring in what {lower:?} does: it must run the mark before it"
            );
        }
        // (And no two marks leave the same store: a replica that lost one is not taken for the same.)
        assert!(marks[..at].iter().all(|lower| raised(lower) != store), "{mark:?}");
    }
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("fixtures/format-{}", crate::FORMAT));
    assert!(
        fixture.join("log.redb").exists(),
        "{} is not checked in",
        fixture.display()
    );
    // The log's own mark for each of the marks says the same format.
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    for mark in marks {
        let scratch = Scratch::new();
        std::fs::write(scratch.0.join("snapshot.json"), r#"{"format":1}"#).unwrap();
        let log = Log::open(&scratch.0.join("log.redb")).unwrap();
        let log_id = LogId::new(CommittedLeaderId::new(1, 1), 1);
        log.put([Entry {
            log_id,
            payload: EntryPayload::Normal(mark.clone()),
        }])
        .unwrap();
        drop(log);
        assert_eq!(formats(&scratch.0).0, came_in(mark), "{mark:?}");
    }
}

/// Each command's edge inputs, run on a fixed store in each mark state (format 1 to 7): what each
/// leaves, as its reply, the statuses of two resources and the store's format, against literals.
/// The literals are today's meaning. A change to one fails here, and what it needs is a new format
/// (a mark and `came_in`), not an edit of these literals: an older build would read the new meaning
/// as the old one (T-1593). The Patch-with-null row is the one a change to Patch's nulls breaks.
#[test]
fn every_command_keeps_its_meaning_in_each_format() {
    use serde_json::{Value, json};
    // (format, the marks that bring the store to it)
    let states: [(u32, Vec<Command>); 11] = [
        (1, vec![]),
        (2, vec![Command::Mark]),
        (3, vec![Command::MarkSigned]),
        (4, vec![Command::MarkChecked]),
        (5, vec![Command::MarkTimed]),
        (6, vec![Command::MarkTimed, Command::MarkGuarded]),
        (7, vec![Command::MarkWitnessed]),
        (8, vec![Command::MarkHooks]),
        (9, vec![Command::MarkRegistration]),
        (10, vec![Command::MarkDrain]),
        (11, vec![Command::MarkFields]),
    ];
    // Each row: a name, the command, and what it leaves for the store's format `n` (the signed
    // row is refused below 3 and at 5, where its proposal time is missing).
    let a = config("a", "1").key();
    let b = config("b", "2").key();
    // (What a row is: a name, the command, and what it leaves for each format.)
    type Row = (&'static str, Command, fn(u32) -> Value);
    let rows: Vec<Row> = vec![
        (
            "patch: a null over a field",
            Command::Patch {
                statuses: vec![(a.clone(), serde_json::from_value(json!({"x": null})).unwrap())],
            },
            |_| json!({"reply": "ok", "a": {"x": null, "y": 2}, "b": null}),
        ),
        (
            "patch: a field of no status",
            Command::Patch {
                statuses: vec![(b.clone(), serde_json::from_value(json!({"z": 3})).unwrap())],
            },
            |_| json!({"reply": "ok", "a": {"x": 1, "y": 2}, "b": {"z": 3}}),
        ),
        (
            "patch: a null into no status",
            Command::Patch {
                statuses: vec![(b.clone(), serde_json::from_value(json!({"z": null})).unwrap())],
            },
            |_| json!({"reply": "ok", "a": {"x": 1, "y": 2}, "b": {"z": null}}),
        ),
        (
            "status: none takes the status out",
            Command::Status {
                statuses: vec![(a.clone(), None)],
            },
            |_| json!({"reply": "ok", "a": null, "b": null}),
        ),
        (
            "report: none from a node that runs nothing",
            Command::Report {
                node: "n1".into(),
                statuses: vec![(a.clone(), None)],
            },
            |_| json!({"reply": "ok", "a": {"x": 1, "y": 2, "ready": 0, "containers": []}, "b": null}),
        ),
        (
            "rollback: to a revision there is not",
            Command::Rollback {
                key: a.clone(),
                to: 999,
                at: 1,
            },
            |_| json!({"reply": "refused", "a": {"x": 1, "y": 2}, "b": null}),
        ),
        (
            "delete: a key there is not",
            Command::Delete {
                key: "ConfigMap/default/missing".into(),
            },
            |_| json!({"reply": "refused", "a": {"x": 1, "y": 2}, "b": null}),
        ),
        (
            "delete: a key there is",
            Command::Delete { key: b.clone() },
            |_| json!({"reply": "ok", "a": {"x": 1, "y": 2}, "b": null}),
        ),
        (
            "delete volume: a key that is no Volume is refused at every format",
            Command::DeleteVolume { key: a.clone() },
            |_| json!({"reply": "refused", "a": {"x": 1, "y": 2}, "b": null}),
        ),
        (
            "delete now: a key that is no Release is refused at every format",
            Command::DeleteNow { key: a.clone() },
            |_| json!({"reply": "refused", "a": {"x": 1, "y": 2}, "b": null}),
        ),
        (
            "install: for a Release there is not",
            Command::Install {
                resources: vec![config("b", "3")],
                at: 1,
                release: "Release/default/missing".into(),
                record: serde_json::Map::new(),
            },
            |_| json!({"reply": "refused", "a": {"x": 1, "y": 2}, "b": null}),
        ),
        (
            "signed: refused below format 3 and at 5 (no proposal time)",
            signed(
                "ann",
                1000,
                7,
                Command::Status {
                    statuses: vec![(a.clone(), Some(json!({"s": 1})))],
                },
            ),
            |n| match n {
                3 | 4 => json!({"reply": "ok", "a": {"s": 1}, "b": null}),
                _ => json!({"reply": "refused", "a": {"x": 1, "y": 2}, "b": null}),
            },
        ),
    ];
    for (format, marks) in states {
        mesh_patch_at(format, &marks);
        for (name, command, want) in &rows {
            let mut store = Store::default();
            store.put(config("a", "1"));
            store.put(config("b", "2"));
            run(
                &mut store,
                Command::Status {
                    statuses: vec![(a.clone(), Some(json!({"x": 1, "y": 2})))],
                },
            )
            .unwrap();
            for mark in &marks {
                run(&mut store, mark.clone()).unwrap();
            }
            let reply = run(&mut store, command.clone());
            let status = |key: &str| store.get(key).and_then(|r| r.status.clone());
            let got = json!({
                "reply": if reply.is_ok() { "ok" } else { "refused" },
                "a": status(&a),
                "b": status(&b),
            });
            let want = want(format);
            assert_eq!(
                got, want,
                "{name} in format {format}: a changed meaning needs a new format (a mark and came_in), not a new literal"
            );
            assert_eq!(crate::format_of(&store), format, "{name}: the store's format moved");
        }
    }
}

/// A store brought in over one that holds a NodeKey the new one lacks: the log, which has the
/// write of that key still, is dropped up to the Import as it is applied, with no restart.
/// (kithd brings a store in only where there is none; this holds for a caller that does not.)
#[test]
fn import_over_a_key_scrubs_the_log() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = Scratch::new();
        let net = Net::default();
        let replica = crate::open(&dir.0, 1, net.clone(), Arc::new(|_: Option<Vec<String>>| {}), any())
            .await
            .unwrap();
        net.0.lock().unwrap().insert(1, replica.raft.clone());
        let members = [(1, openraft::BasicNode::default())];
        replica
            .raft
            .initialize(members.into_iter().collect::<std::collections::BTreeMap<_, _>>())
            .await
            .unwrap();
        let resources = vec![node_key(WRAPPED), config("a", "1")];
        write(&net, Command::Apply { resources, at: 1 }).await;
        let mut store = Store::default();
        store.apply(config("b", "2")).unwrap();
        let imported = write(&net, Command::Import { store }).await;
        caught_up(&replica.raft, imported, imported).await;
        replica.raft.shutdown().await.unwrap();
        drop(replica);
        assert!(!holds(&dir.0, WRAPPED).await);
    });
}

/// A resource of the kind a kube object is kept as (`KubeObject`, the object under `spec.object`), whose
/// own JSON nests exactly `depth` levels: the resource, its spec, the object, and its fields around a leaf.
pub(crate) fn deep(depth: usize) -> kith_api::Resource {
    let mut inner = serde_json::json!("leaf");
    for _ in 0..depth - 3 {
        inner = serde_json::json!({ "f": inner });
    }
    let object = serde_json::json!({ "apiVersion": "v1", "kind": "ConfigMap", "f": inner });
    kith_api::Resource {
        api_version: kith_api::API_VERSION.into(),
        kind: "KubeObject".into(),
        metadata: kith_api::Metadata {
            name: "deep".into(),
            namespace: Some("default".into()),
            labels: Default::default(),
            annotations: Default::default(),
            revision: None,
        },
        spec: serde_json::json!({ "object": object }),
        status: None,
    }
}

#[test]
fn a_command_storing_an_object_past_the_bound_is_refused_where_it_is_proposed() {
    for levels in [64, 65] {
        let resource = deep(levels);
        assert_eq!(crate::depth(&serde_json::to_value(&resource).unwrap()), levels);
        let command = Command::Apply {
            resources: vec![resource],
            at: 1,
        };
        match (command.check_depth(), levels <= crate::MAX_OBJECT_DEPTH) {
            (Ok(()), true) => {}
            (Err(why), false) => assert!(
                why.contains("65 levels deep") && why.contains("at most 64"),
                "{levels} levels: {why}"
            ),
            (got, _) => panic!("{levels} levels: {got:?}"),
        }
    }
    let delete = Command::Delete {
        key: "KubeObject/default/deep".into(),
    };
    assert!(delete.check_depth().is_ok(), "a delete stores no object");
}

#[tokio::test]
async fn the_log_reads_back_what_it_puts_and_writes_nothing_it_cannot_read() {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftLogReader};
    let scratch = Scratch::new();
    let mut log = Log::open(&scratch.0.join("log.redb")).unwrap();
    // (Each entry is the command at its depth, wrapped in the log's own levels: read back at 128.)
    for (index, levels, stored) in [(1u64, 64usize, true), (2, 65, true), (3, 115, true), (4, 127, false)] {
        let entry = Entry {
            log_id: LogId::new(CommittedLeaderId::new(3, 7), index),
            payload: EntryPayload::Normal(Command::Apply {
                resources: vec![deep(levels)],
                at: 1,
            }),
        };
        let put = log.put(vec![entry]);
        assert_eq!(put.is_ok(), stored, "{levels} levels: put");
        let read = log.try_get_log_entries(index..=index).await;
        match stored {
            true => {
                let read = read.unwrap_or_else(|_| panic!("{levels} levels: a stored entry must read back"));
                let [entry] = read.as_slice() else {
                    panic!("{levels} levels: {} entries", read.len())
                };
                let EntryPayload::Normal(Command::Apply { resources, .. }) = &entry.payload else {
                    panic!("{levels} levels: not the command put")
                };
                assert_eq!(resources[0].key(), deep(levels).key(), "{levels} levels");
            }
            false => assert!(
                read.is_ok_and(|read| read.is_empty()),
                "{levels} levels: nothing refused at put may be in the log"
            ),
        }
    }
}

/// An object stored before the bound (65 levels: the log still reads it, at 128) stays readable, can be
/// deleted, and can be replaced by a shallower one: the bound is for what is proposed, not for what is kept.
#[tokio::test]
async fn an_object_stored_deeper_than_the_bound_reads_deletes_and_is_replaced() {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftLogReader};
    let scratch = Scratch::new();
    let mut log = Log::open(&scratch.0.join("log.redb")).unwrap();
    let key = "KubeObject/default/deep".to_string();
    let commands = [
        Command::Apply {
            resources: vec![deep(65)],
            at: 1,
        },
        Command::Delete { key: key.clone() },
        Command::Apply {
            resources: vec![deep(10)],
            at: 3,
        },
    ];
    let entries: Vec<Entry<TypeConfig>> = commands
        .iter()
        .cloned()
        .enumerate()
        .map(|(at, command)| Entry {
            log_id: LogId::new(CommittedLeaderId::new(3, 7), at as u64 + 1),
            payload: EntryPayload::Normal(command),
        })
        .collect();
    log.put(entries).unwrap();
    let read = log.try_get_log_entries(1..=3).await.unwrap();
    assert_eq!(read.len(), 3, "all three read back");
    let mut store = Store::default();
    for (step, entry) in read.into_iter().enumerate() {
        let EntryPayload::Normal(command) = entry.payload else {
            panic!("step {step}: not a command")
        };
        run(&mut store, command).unwrap();
        match step {
            0 => assert_eq!(
                crate::depth(&serde_json::to_value(store.get(&key).unwrap()).unwrap()),
                65,
                "stored deeper: read back as it was"
            ),
            1 => assert!(store.get(&key).is_none(), "deleted"),
            _ => assert_eq!(
                crate::depth(&serde_json::to_value(store.get(&key).unwrap()).unwrap()),
                10,
                "replaced by a shallower one"
            ),
        }
    }
}

/// What `changed` is told of each batch: the keys it changed, and nothing (`None`) once one
/// entry replaces the store, so a reader that follows the store reads everything again.
#[test]
fn a_batch_tells_what_it_changed() {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let told = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recording = {
        let told = told.clone();
        Arc::new(move |moved: Option<Vec<String>>| told.lock().unwrap().push(moved))
    };
    let dir = Scratch::new();
    let mut machine = Machine::open(&dir.0, recording, any()).unwrap();
    let entry = |index: u64, command: Command| Entry::<TypeConfig> {
        log_id: LogId::new(CommittedLeaderId::new(4, 9), index),
        payload: EntryPayload::Normal(command),
    };
    let apply = Command::Apply {
        resources: vec![config("a", "1"), config("b", "1")],
        at: 1000,
    };
    let delete = Command::Delete {
        key: "ConfigMap/default/a".into(),
    };
    block(async { machine.apply(vec![entry(1, apply), entry(2, delete)]).await.unwrap() });
    block(async { machine.apply(vec![entry(3, Command::Mark)]).await.unwrap() });
    let import = Command::Import {
        store: Store::default(),
    };
    block(async { machine.apply(vec![entry(4, import)]).await.unwrap() });
    let both = ["ConfigMap/default/a", "ConfigMap/default/b", "ConfigMap/default/a"];
    assert_eq!(
        *told.lock().unwrap(),
        vec![Some(both.map(String::from).to_vec()), Some(Vec::new()), None]
    );
}

#[test]
fn install_snapshot_keeps_required_local_authority_without_evidence_of_a_change() {
    use openraft::RaftSnapshotBuilder;
    use openraft::storage::RaftStateMachine;

    let scratch = Scratch::new();
    let open = || Machine::open(&scratch.0, Arc::new(|_| {}), any()).unwrap();
    let mut follower = open();
    let mut store = Store::default();
    let cluster = required_cluster();
    let key = cluster.key();
    run(&mut store, Command::MarkGuarded).unwrap();
    run(
        &mut store,
        Command::Apply {
            resources: vec![cluster],
            at: 1,
        },
    )
    .unwrap();
    follower.state.lock().unwrap().store = store.clone();
    block(async {
        let saved = follower.build_snapshot().await.unwrap();
        let before = std::fs::read(scratch.0.join("snapshot.json")).unwrap();
        let mut next: crate::State = serde_json::from_slice(saved.snapshot.get_ref()).unwrap();
        next.store.delete(&key).unwrap();
        let incoming = std::io::Cursor::new(serde_json::to_vec(&next).unwrap());
        let refused = follower.install_snapshot(&saved.meta, Box::new(incoming)).await;
        assert!(
            refused.is_err(),
            "an unsigned snapshot removed the locally required Cluster"
        );
        assert!(refused.unwrap_err().to_string().contains("Cluster"));
        assert_eq!(follower.state.lock().unwrap().store, store);
        assert_eq!(std::fs::read(scratch.0.join("snapshot.json")).unwrap(), before);
        assert_eq!(open().state.lock().unwrap().store, store);
    });
}

#[test]
fn membership_requires_an_admin_decision_before_the_voters_change() {
    use openraft::storage::RaftStateMachine;
    use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership};
    let members = std::collections::BTreeMap::from([(7, BasicNode::new("n1")), (8, BasicNode::new("n2"))]);
    let change = Entry {
        log_id: LogId::new(CommittedLeaderId::new(6, 7), 32),
        payload: EntryPayload::Membership(Membership::new(vec![[7, 8].into()], members)),
    };
    block(async {
        for witnessed in [false, true] {
            let dir = Scratch::new();
            let mut machine = Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
            let mut entries = fixture_7_entries();
            if !witnessed {
                entries[28].payload = EntryPayload::Blank;
            }
            for reply in machine.apply(entries).await.unwrap() {
                reply.unwrap();
            }
            let mut replies = machine.apply([change.clone()]).await.unwrap();
            let reply = replies.remove(0);
            let voters: Vec<_> = machine.applied_state().await.unwrap().1.voter_ids().collect();
            if witnessed {
                assert!(matches!(reply, Err(kith_api::store::Error::Invalid(why)) if why.contains("voters")));
                assert_eq!(voters, [7]);
            } else {
                reply.unwrap();
                assert_eq!(voters, [7, 8]);
            }
        }
    });
}

/// The older Cluster/home in the fixture has no voters. It must not hide the newer
/// decision just because its name sorts first. A subsequent omission clears the grant.
#[test]
fn voter_policy_follows_log_order_across_cluster_names() {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    for name in ["alpha", "work"] {
        let dir = Scratch::new();
        let mut machine = Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
        let mut other = required_cluster();
        other.metadata.name = name.to_owned();
        other.spec["voters"] = serde_json::json!(["n1"]);
        let apply = |i, resources| {
            let update = Command::Apply { resources, at: 1800 };
            Entry {
                log_id: LogId::new(CommittedLeaderId::new(6, 7), i),
                payload: EntryPayload::Normal(timed(signed("local socket", 1900, i as u8, update), 1800)),
            }
        };
        block(async {
            let mut entries = fixture_7_entries();
            entries.push(apply(32, vec![other.clone()]));
            for reply in machine.apply(entries).await.unwrap() {
                reply.unwrap();
            }
            let first = machine.state.lock().unwrap().clone();
            let decision = machine.state.lock().unwrap().voter_policy();
            assert_eq!(decision, Some([crate::node_id("n1")].into()), "{name}");
            let mut home = required_cluster();
            let mut later = home.clone();
            later.spec["voters"] = serde_json::json!(["n2"]);
            machine
                .apply([apply(33, vec![later])])
                .await
                .unwrap()
                .remove(0)
                .unwrap();
            let delete = Command::Delete {
                key: "Cluster/home".into(),
            };
            let before_delete = machine.state.lock().unwrap().clone();
            let mut entry = apply(34, vec![]);
            entry.payload = EntryPayload::Normal(timed(signed("local socket", 1900, 34, delete), 1800));
            machine.apply([entry]).await.unwrap().remove(0).unwrap();
            assert_eq!(
                machine.state.lock().unwrap().voter_policy(),
                Some(Default::default()),
                "deleting a decision must not revive an older one"
            );
            // Stop immediately before the delete, then resume from a snapshot
            // once the delete has aged out of the recent request queue.
            let role: kith_api::Resource = serde_json::from_value(serde_json::json!({
                "apiVersion":kith_api::API_VERSION, "kind":"Role",
                "metadata":{"name":"reader"}, "spec":{"rules":[]}
            }))
            .unwrap();
            for reply in machine
                .apply((35..=35 + kith_api::store::HISTORY_LIMIT as u64).map(|i| apply(i, vec![role.clone()])))
                .await
                .unwrap()
            {
                reply.unwrap();
            }
            let mut saved = machine.state.lock().unwrap().clone();
            crate::authority::check_snapshot(&before_delete, &mut saved, &any()).unwrap();
            assert_eq!(
                saved.voter_policy(),
                Some(Default::default()),
                "withdrawal survives compaction"
            );
            *machine.state.lock().unwrap() = first;
            machine
                .apply([apply(33, vec![home.clone()])])
                .await
                .unwrap()
                .remove(0)
                .unwrap();
            assert_eq!(machine.state.lock().unwrap().voter_policy(), Some(Default::default()));
            home.spec["voters"] = serde_json::json!(["n2"]);
            machine
                .apply([apply(34, vec![home, other])])
                .await
                .unwrap()
                .remove(0)
                .unwrap();
            assert_eq!(machine.state.lock().unwrap().voter_policy(), Some(Default::default()));
        });
    }
}

/// A signed decision in a later log entry cannot authorize an earlier voter set.
#[test]
fn install_snapshot_needs_voter_approval_before_the_membership_entry() {
    use openraft::storage::RaftStateMachine;
    use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership, StoredMembership};
    let dir = Scratch::new();
    let mut machine = Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
    let mut entries = fixture_7_entries();
    let local = block(async {
        for reply in machine.apply(entries.drain(..)).await.unwrap() {
            reply.unwrap();
        }
        machine.state.lock().unwrap().clone()
    });
    let id = |i| LogId::new(CommittedLeaderId::new(6, 7), i);
    let mut cluster = required_cluster();
    cluster.spec["voters"] = serde_json::json!(["n1"]);
    let apply = Command::Apply {
        resources: vec![cluster],
        at: 1800,
    };
    let signed = timed(signed("local socket", 1900, 7, apply), 1800);
    block(async {
        machine
            .apply([
                Entry {
                    log_id: id(32),
                    payload: EntryPayload::Blank,
                },
                Entry {
                    log_id: id(33),
                    payload: EntryPayload::Normal(signed),
                },
                Entry {
                    log_id: id(34),
                    payload: EntryPayload::Blank,
                },
            ])
            .await
            .unwrap()
            .remove(1)
            .unwrap();
    });
    let goal = crate::node_id("n1");
    let node = std::collections::BTreeMap::from([(goal, BasicNode::new("n1"))]);
    let voters = Membership::new(vec![[goal].into()], node);
    let mut next = machine.state.lock().unwrap().clone();
    for (position, approved) in [(32, false), (33, false), (34, true), (35, false)] {
        next.membership = StoredMembership::new(Some(id(position)), voters.clone());
        let check = crate::authority::check_snapshot(&local, &mut next, &any());
        assert_eq!(check.is_ok(), approved, "membership at {position}: {check:?}");
    }
}

#[test]
fn membership_needs_joint_consensus_in_the_log_even_with_an_admin_decision() {
    use openraft::storage::RaftStateMachine;
    use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership};
    let dir = Scratch::new();
    let mut machine = Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
    let id = |i| LogId::new(CommittedLeaderId::new(6, 7), i);
    let mut cluster = required_cluster();
    cluster.spec["voters"] = serde_json::json!(["n1"]);
    let apply = Command::Apply {
        resources: vec![cluster],
        at: 1800,
    };
    let request = timed(signed("local socket", 1900, 7, apply), 1800);
    let goal = crate::node_id("n1");
    let member = |index, configs| {
        let nodes = std::collections::BTreeMap::from([(7, BasicNode::new("n0")), (goal, BasicNode::new("n1"))]);
        Entry {
            log_id: id(index),
            payload: EntryPayload::Membership(Membership::new(configs, nodes)),
        }
    };
    block(async {
        let mut entries = fixture_7_entries();
        entries.push(Entry {
            log_id: id(32),
            payload: EntryPayload::Normal(request),
        });
        for reply in machine.apply(entries).await.unwrap() {
            reply.unwrap();
        }
        let joint = member(33, vec![[7].into(), [goal].into()]);
        let finish = member(34, vec![[goal].into()]);
        let both = [joint, finish];
        {
            let view = machine.state.lock().unwrap();
            assert!(view.check_append(std::slice::from_ref(&both[1]), &any()).is_err());
            assert!(
                view.check_append(&[member(33, vec![[goal].into(), [7].into()])], &any())
                    .is_err()
            );
            view.check_append(&both, &any()).unwrap();
        }
        for reply in machine.apply(both.clone()).await.unwrap() {
            reply.unwrap();
        }
        // After a leader change, the retained prefix can include both old configurations.
        machine.state.lock().unwrap().check_append(&both, &any()).unwrap();
    });
}

#[test]
fn membership_after_an_unapplied_decision_uses_the_local_log_prefix() {
    use openraft::storage::RaftStateMachine;
    use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership};
    let dir = Scratch::new();
    let log = Log::open(&dir.0.join("log.redb")).unwrap();
    let mut machine = Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
    let id = |i| LogId::new(CommittedLeaderId::new(6, 7), i);
    let mut cluster = required_cluster();
    cluster.spec["voters"] = serde_json::json!(["n1"]);
    let apply = Command::Apply {
        resources: vec![cluster],
        at: 1800,
    };
    let request = timed(signed("local socket", 1900, 7, apply), 1800);
    let goal = crate::node_id("n1");
    let nodes = std::collections::BTreeMap::from([(7, BasicNode::new("n0")), (goal, BasicNode::new("n1"))]);
    let next = Entry {
        log_id: id(33),
        payload: EntryPayload::Membership(Membership::new(vec![[7].into(), [goal].into()], nodes)),
    };
    block(async {
        for reply in machine.apply(fixture_7_entries()).await.unwrap() {
            reply.unwrap();
        }
        let view = machine.state.lock().unwrap().clone();
        let incoming = [next];
        let preview = |prev| view.preview(&log, Some(prev), &incoming, &any()).unwrap();
        assert!(!preview(id(32)), "Raft needs to back up first");
        log.put([Entry {
            log_id: id(32),
            payload: EntryPayload::Normal(request),
        }])
        .unwrap();
        assert!(
            !preview(LogId::new(CommittedLeaderId::new(5, 7), 32)),
            "a different term also conflicts"
        );
        assert!(preview(id(32)));
        assert_eq!(view.index(), 31, "the preview must not move apply");
        // Retransmissions may overlap our durable, unapplied suffix. The
        // preview must use the local payload or reject a different one.
        let overlap = [
            Entry {
                log_id: id(32),
                payload: EntryPayload::Blank,
            },
            incoming[0].clone(),
        ];
        assert!(matches!(
            view.preview(&log, Some(id(31)), &overlap, &any()),
            Err(PreviewError::Different(other)) if other == id(32)
        ));
        // The log may commit before apply catches up. A retransmission
        // must never discard the committed copy during this window.
        use openraft::storage::RaftLogStorage;
        log.clone().save_committed(Some(id(32))).await.unwrap();
        assert!(matches!(
            view.preview(&log, Some(id(31)), &overlap, &any()),
            Err(PreviewError::Rejected(_))
        ));
        assert!(preview(id(32)));
        assert!(view.preview(&log, None, &incoming, &any()).is_err());
        let zero = Entry {
            log_id: id(0),
            payload: EntryPayload::Blank,
        };
        assert!(view.preview(&log, None, &[zero], &any()).unwrap());
        let mut gap = incoming.clone();
        gap[0].log_id = id(34);
        assert!(view.preview(&log, Some(id(32)), &gap, &any()).is_err());
    });
}

/// Exercise the actual state machine and Raft entries, with reproducible delivery
/// cuts. Each leader change can repeat a committed prefix. A follower can restart
/// at any cut, then read the remaining entries or a compacted state from its peer.
#[test]
fn membership_converges_across_restarts_leader_changes_and_compaction() {
    use openraft::storage::RaftStateMachine;
    use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership};
    use std::collections::{BTreeMap, BTreeSet};
    let dirs = [Scratch::new(), Scratch::new(), Scratch::new()];
    let mut machines = dirs
        .each_ref()
        .map(|d| Machine::open(&d.0, Arc::new(|_| {}), any()).unwrap());
    let (b, c) = (node_id("second"), node_id("third"));
    let nodes = BTreeMap::from([
        (7, BasicNode::new("first")),
        (b, BasicNode::new("second")),
        (c, BasicNode::new("third")),
    ]);
    let membership = |sets| EntryPayload::Membership(Membership::new(sets, nodes.clone()));
    let decision = |n, names: &[&str]| {
        let mut cluster = required_cluster();
        if !names.is_empty() {
            cluster.spec["voters"] = serde_json::json!(names);
        }
        let apply = Command::Apply {
            resources: vec![cluster],
            at: 1800,
        };
        EntryPayload::Normal(timed(signed("local socket", 1900, n, apply), 1800))
    };
    let mut seed = 0x51_7a_9b_29_u64;
    let mut pick = |limit: usize| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((seed >> 32) as usize) % limit
    };
    block(async {
        for result in machines[0].apply(fixture_7_entries()).await.unwrap() {
            result.unwrap();
        }
        let first = machines[0].state.lock().unwrap().clone();
        let held = Log::open(&dirs[0].0.join("overlap.redb")).unwrap();
        let previous = LogId::new(CommittedLeaderId::new(6, 7), 31);
        let role: kith_api::Resource = serde_json::from_value(serde_json::json!({
            "apiVersion":kith_api::API_VERSION,"kind":"Role","metadata":{"name":"reader"},"spec":{"rules":[]}
        }))
        .unwrap();
        for round in 0..2048 {
            let goal: BTreeSet<_> = [b, c].into();
            let mut payloads = vec![decision(8, &["second", "third"])];
            let pending: &[&str] = if pick(2) == 0 { &["third"] } else { &[] };
            let cut = pick(4);
            if cut == 0 {
                payloads.push(decision(9, pending));
                payloads.push(decision(10, &["second", "third"]));
            }
            payloads.push(membership(vec![[7].into(), goal.clone()]));
            if cut == 1 {
                payloads.push(decision(9, pending));
            }
            payloads.push(membership(vec![goal.clone()]));
            if cut == 2 {
                payloads.push(decision(9, pending));
            }
            // Learner or address update after the decision, with the same voters.
            payloads.push(membership(vec![goal.clone()]));
            // A second change may be joint or complete at the snapshot cut.
            let final_set: BTreeSet<_> = [c].into();
            payloads.push(decision(11, &["third"]));
            payloads.push(membership(vec![goal.clone(), final_set.clone()]));
            let joint = round % 2 == 0;
            if !joint {
                payloads.push(membership(vec![final_set.clone()]));
            }
            let expected_sets = if joint {
                vec![goal, final_set]
            } else if round % 4 == 1 {
                // Round-trip through a different set. A replica may already
                // have the right voters but an older admission position.
                payloads.push(decision(12, &["second", "third"]));
                payloads.push(membership(vec![final_set, goal.clone()]));
                payloads.push(membership(vec![goal.clone()]));
                vec![goal]
            } else {
                vec![final_set]
            };
            let mut pruning = None;
            if round % 64 == 0 {
                let mut old = required_cluster();
                old.metadata.name = "archive".into();
                let change = |i, command| EntryPayload::Normal(timed(signed("local socket", 1900, i, command), 1800));
                payloads.push(change(
                    13,
                    Command::Apply {
                        resources: vec![old],
                        at: 1800,
                    },
                ));
                pruning = Some(payloads.len());
                payloads.push(change(
                    14,
                    Command::Delete {
                        key: "Cluster/archive".into(),
                    },
                ));
                for i in 0..=kith_api::store::HISTORY_LIMIT {
                    payloads.push(change(
                        15 + i as u8,
                        Command::Apply {
                            resources: vec![role.clone()],
                            at: 1800,
                        },
                    ));
                }
            }
            let mut term = 6;
            let mut leader = 7;
            let entries: Vec<_> = payloads
                .into_iter()
                .enumerate()
                .map(|(i, payload)| {
                    if i >= (if cut == 0 { 4 } else { 2 }) && pick(3) == 0 {
                        term += 1;
                        leader = if pick(2) == 0 { b } else { c };
                    }
                    Entry {
                        log_id: LogId::new(CommittedLeaderId::new(term, leader), 32 + i as u64),
                        payload,
                    }
                })
                .collect();
            if round % 64 == 0 {
                // A redundant batch is accepted exactly as persisted. A gap,
                // a missing predecessor or two different local representations
                // of a single log ID cannot be taken for the same history.
                held.put([entries[0].clone()]).unwrap();
                assert!(first.preview(&held, Some(previous), &entries[..1], &any()).unwrap());
                assert!(first.preview(&held, None, &entries[..1], &any()).is_err());
                assert!(first.preview(&held, Some(previous), &entries[1..2], &any()).is_err());
                let mut different = entries[0].clone();
                different.payload = EntryPayload::Blank;
                assert!(first.preview(&held, Some(previous), &[different], &any()).is_err());
            }
            let mut full: Option<crate::State> = None;
            for (i, machine) in machines.iter_mut().enumerate() {
                let mut at = 0;
                *machine.state.lock().unwrap() = first.clone();
                let end = if i == 2 {
                    pruning.unwrap_or_else(|| pick(entries.len()))
                } else {
                    entries.len()
                };
                while at < end {
                    let through = at + 1 + pick(end - at);
                    let from = pick(at + 1);
                    machine
                        .state
                        .lock()
                        .unwrap()
                        .check_append(&entries[from..through], &any())
                        .unwrap();
                    for result in machine.apply(entries[at..through].iter().cloned()).await.unwrap() {
                        result.unwrap();
                    }
                    at = through;
                    if pick(3) == 0 {
                        let mut state = machine.state.lock().unwrap();
                        *state = serde_json::from_slice(&serde_json::to_vec(&*state).unwrap()).unwrap();
                    }
                }
                let state = machine.state.lock().unwrap();
                let Some(expected) = &full else {
                    assert_eq!(state.membership.membership().get_joint_config(), &expected_sets);
                    full = Some(state.clone());
                    continue;
                };
                let mut next;
                let got = if i == 2 {
                    next = serde_json::from_slice(&serde_json::to_vec(expected).unwrap()).unwrap();
                    crate::authority::check_snapshot(&state, &mut next, &any())
                        .unwrap_or_else(|e| panic!("round {round}, cut {cut}, at {end}: {e}"));
                    &next
                } else {
                    &*state
                };
                assert_eq!(got.membership, expected.membership);
                let proof = |s: &crate::State| serde_json::to_value(&s.authority).unwrap()["admission"].clone();
                assert_eq!(proof(got), proof(expected), "round {round} at {end}");
                assert_eq!(got.voter_policy(), expected.voter_policy());
                assert_eq!(got.store, expected.store);
            }
        }
    });
}

#[test]
fn install_snapshot_compares_the_position_before_replacing_the_file() {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, LogId, RaftSnapshotBuilder};
    let dir = Scratch::new();
    let mut replica = Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
    block(async {
        for reply in replica.apply(fixture_7_entries()).await.unwrap() {
            reply.unwrap();
        }
        let mut saved = replica.build_snapshot().await.unwrap();
        let before = std::fs::read(dir.0.join("snapshot.json")).unwrap();
        let index = replica.state.lock().unwrap().index();
        saved.meta.last_log_id = Some(LogId::new(CommittedLeaderId::new(6, 7), index + 1));
        assert!(replica.state.lock().unwrap().check_snapshot(&saved, &any()).is_err());
        assert!(replica.install_snapshot(&saved.meta, saved.snapshot).await.is_err());
        assert_eq!(replica.state.lock().unwrap().index(), index);
        assert_eq!(std::fs::read(dir.0.join("snapshot.json")).unwrap(), before);
    });
}

#[test]
fn catchup_keeps_a_verified_withdrawal_when_creation_aged_out() {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let dir = Scratch::new();
    let mut machine = Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
    let mut temporary = required_cluster();
    temporary.metadata.name = "temporary".into();
    temporary.spec["voters"] = serde_json::json!(["n1"]);
    let entry = |i: u64, command: Command| Entry {
        log_id: LogId::new(CommittedLeaderId::new(6, 7), i),
        payload: EntryPayload::Normal(timed(signed("local socket", 1900, i as u8, command), 1800)),
    };
    let apply = |i, r| {
        entry(
            i,
            Command::Apply {
                resources: vec![r],
                at: 1800,
            },
        )
    };
    block(async {
        for reply in machine.apply(fixture_7_entries()).await.unwrap() {
            reply.unwrap();
        }
        let before = machine.state.lock().unwrap().clone();
        let delete = entry(33, Command::Delete { key: temporary.key() });
        for reply in machine.apply([apply(32, temporary), delete]).await.unwrap() {
            reply.unwrap();
        }
        let role: kith_api::Resource = serde_json::from_value(serde_json::json!({
            "apiVersion":kith_api::API_VERSION,"kind":"Role","metadata":{"name":"visitor"},"spec":{"rules":[]}
        }))
        .unwrap();
        for reply in machine
            .apply((34..=34 + kith_api::store::HISTORY_LIMIT as u64).map(|i| apply(i, role.clone())))
            .await
            .unwrap()
        {
            reply.unwrap();
        }
        let mut next = machine.state.lock().unwrap().clone();
        let policy = next.voter_policy();
        assert!(before.store.get("Cluster/temporary").is_none());
        crate::authority::check_snapshot(&before, &mut next, &any()).unwrap();
        assert!(next.store.get("Cluster/temporary").is_none());
        assert_eq!(next.voter_policy(), policy);
    });
}

#[test]
fn catchup_backpressure_is_distinct_from_a_missing_prefix() {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let dir = Scratch::new();
    let log = Log::open(&dir.0.join("log.redb")).unwrap();
    let end = LogId::new(CommittedLeaderId::new(6, 7), 65_537);
    assert!(!log.prefix(1, end, |_| Ok(())).unwrap());
    log.put([Entry {
        log_id: end,
        payload: EntryPayload::Blank,
    }])
    .unwrap();
    assert!(
        matches!(log.prefix(1, end, |_| Ok(())), Err(PreviewError::Backlog)),
        "the leader needs to retry the same prefix"
    );
}

#[test]
fn catchup_resends_precise_floats_without_a_spurious_difference() {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let dir = Scratch::new();
    let log = Log::open(&dir.0.join("log.redb")).unwrap();
    let values: Vec<_> = (1..=256).map(|step| f64::from_bits(1.0_f64.to_bits() + step)).collect();
    let status = serde_json::json!({"samples":values});
    let entry = Entry::<TypeConfig> {
        log_id: LogId::new(CommittedLeaderId::new(6, 7), 32),
        payload: EntryPayload::Normal(Command::Status {
            statuses: vec![("Node/reader".into(), Some(status))],
        }),
    };
    log.put([entry.clone()]).unwrap();
    log.check_overlap(&[entry]).unwrap();
}

/// The format in effect when this entry is applied decides the meaning
/// of the null. A mark never edits an earlier status.
fn mesh_patch_at(format: u32, marks: &[Command]) {
    use serde_json::json;
    let mut store = Store::default();
    let mut node =
        kith_api::Resource::from_source("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: tablet}\nspec: {}\n")
            .unwrap()
            .remove(0)
            .unwrap();
    node.status = None;
    store.put(node);
    let map = config("map", "v");
    let config_key = map.key();
    store.put(map);
    for mark in marks {
        run(&mut store, mark.clone()).unwrap();
    }
    let changes = |fields: serde_json::Value| Command::Patch {
        statuses: ["Node/tablet", &config_key]
            .into_iter()
            .map(|key| (key.to_string(), fields.as_object().unwrap().clone()))
            .collect(),
    };
    run(&mut store, changes(json!({"mesh":{"port":7080},"state":"ready"}))).unwrap();
    run(&mut store, changes(json!({"nested":{"mesh":null}}))).unwrap();
    let current = |store: &Store, key: &str| store.get(key).unwrap().status.clone().unwrap();
    assert_eq!(current(&store, "Node/tablet")["mesh"]["port"], 7080);
    let leave = changes(json!({"mesh":null,"other":null}));
    run(&mut store, leave.clone()).unwrap();
    let old = json!({"mesh":null,"state":"ready","nested":{"mesh":null},"other":null});
    assert_eq!(current(&store, &config_key), old);
    let expected = if format >= 9 {
        json!({"state":"ready","nested":{"mesh":null},"other":null})
    } else {
        old
    };
    for _ in 0..2 {
        assert_eq!(current(&store, "Node/tablet"), expected, "Patch at format {format}");
        run(&mut store, leave.clone()).unwrap();
    }
}

#[test]
fn the_mesh_patch_replays_across_the_mark_and_snapshots() {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftSnapshotBuilder};
    let node =
        kith_api::Resource::from_source("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: tablet}\nspec: {}\n")
            .unwrap()
            .remove(0)
            .unwrap();
    let leave = Command::Patch {
        statuses: vec![(
            "Node/tablet".into(),
            serde_json::from_value(serde_json::json!({"mesh":null,"other":null})).unwrap(),
        )],
    };
    let entries: Vec<Entry<TypeConfig>> = [
        Command::MarkHooks,
        Command::Apply {
            resources: vec![node],
            at: 1,
        },
        leave.clone(),
        Command::MarkRegistration,
        leave,
    ]
    .into_iter()
    .enumerate()
    .map(|(i, c)| Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), i as u64 + 1),
        payload: EntryPayload::Normal(c),
    })
    .collect();
    let expected = whole(entries.clone());
    let open = |d: &Scratch| Machine::open(&d.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    for cut in 2..=entries.len() {
        let dir = Scratch::new();
        let mut machine = open(&dir);
        block(async {
            machine.apply(entries[..cut].to_vec()).await.unwrap();
            machine.build_snapshot().await.unwrap();
        });
        drop(machine);
        let mut again = open(&dir);
        assert_eq!(again.state.lock().unwrap().store, whole(entries[..cut].to_vec()));
        if cut == 3 || cut == 4 {
            let state = again.state.lock().unwrap();
            let held = state.store.get("Node/tablet").unwrap().status.as_ref().unwrap();
            assert_eq!(held.get("mesh"), Some(&serde_json::Value::Null));
        }
        if cut < entries.len() {
            block(async {
                again.apply(entries[cut..].to_vec()).await.unwrap();
            });
        }
        let state = again.state.lock().unwrap();
        assert_eq!(state.store, expected);
        assert_eq!(
            state.store.get("Node/tablet").unwrap().status.as_ref().unwrap(),
            &serde_json::json!({"other":null})
        );
    }
}

#[test]
fn continuity_distinguishes_records_and_nodes_at_the_same_position() {
    use openraft::storage::RaftStateMachine;
    let dir = Scratch::new();
    let mut machine = Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
    let mut entries = fixture_7_entries();
    block(async {
        for reply in machine.apply(entries.drain(..)).await.unwrap() {
            reply.unwrap();
        }
    });
    let mut local = machine.state.lock().unwrap().clone();
    let node = serde_json::from_value(serde_json::json!({
        "apiVersion":"kith.dev/v1", "kind":"Node", "metadata":{"name":"orchard"},
        "spec":{"trust":"control"}
    }))
    .unwrap();
    local.store.apply(node).unwrap();
    let joined = |print: &str| serde_json::json!({"raftId":"7", "certificate":print});
    local.store.set_status("Node/orchard", Some(joined("first"))).unwrap();
    let answer = |state: &crate::State| state.continuity(state.index()).unwrap().encode(1 << 20).unwrap();
    let expected = answer(&local);
    let mut other = local.clone();
    other.authority = Default::default();
    assert!(
        answer(&other) != expected,
        "same position, missing retained access decision"
    );
    let mut other = local.clone();
    other.store.set_status("Node/orchard", Some(joined("second"))).unwrap();
    assert!(answer(&other) != expected, "same position, different Node key");
    other.store.delete("Node/orchard").unwrap();
    assert!(answer(&other) != expected, "same position, deleted Node");
    let mut worker = local.clone();
    let mut node = worker.store.get("Node/orchard").unwrap().clone();
    node.spec["trust"] = "worker".into();
    worker.store.apply(node).unwrap();
    let why = crate::Continuity::compare(&expected, &answer(&worker)).unwrap_err();
    assert!(why.contains("Node/orchard") && !why.contains("first"));
    assert!(crate::Continuity::compare(&expected, b"other").is_err());
    let mut status = joined("first");
    status["ready"] = true.into();
    local.store.set_status("Node/orchard", Some(status)).unwrap();
    assert!(answer(&local) == expected, "ordinary status is outside admission");
}

#[test]
fn continuity_requires_an_available_cut_and_survives_a_restart() {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftSnapshotBuilder};
    let dir = Scratch::new();
    let open = || Machine::open(&dir.0, Arc::new(|_| {}), any()).unwrap();
    let mut machine = open();
    let entry = |i, command| Entry {
        log_id: LogId::new(CommittedLeaderId::new(6, 7), i),
        payload: EntryPayload::Normal(command),
    };
    let node = serde_json::from_value(serde_json::json!({
        "apiVersion":"kith.dev/v1", "kind":"Node", "metadata":{"name":"orchard"},
        "spec":{"trust":"control"}
    }))
    .unwrap();
    let status = |ready, print| Command::Status {
        statuses: vec![(
            "Node/orchard".into(),
            Some(serde_json::json!({
                "raftId":"7","certificate":print,"ready":ready
            })),
        )],
    };
    let mut entries = fixture_7_entries();
    let cut = entries.last().unwrap().log_id.index + 2;
    entries.push(entry(
        cut - 1,
        Command::Apply {
            resources: vec![node],
            at: 1800,
        },
    ));
    entries.push(entry(cut, status(false, "first")));
    block(async {
        for reply in machine.apply(entries).await.unwrap() {
            reply.unwrap();
        }
        let at = machine.state.lock().unwrap().clone();
        assert!(at.continuity(cut + 1).is_err());
        let access = at.continuity(cut).unwrap();
        let bytes = access.encode(1 << 20).unwrap();
        assert!(access.encode(bytes.len() - 1).is_err());
        assert!(crate::Continuity::compare(&bytes, &access.encode(bytes.len()).unwrap()).is_ok());
        assert!(crate::Continuity::compare(&bytes, &bytes[..bytes.len() - 1]).is_err());
        assert!(crate::Continuity::compare(&bytes[..bytes.len() - 1], &bytes).is_err());
        let snapshot = machine.build_snapshot().await.unwrap();
        let reopened = open();
        let restarted = reopened.state.lock().unwrap().clone();
        assert!(restarted.continuity(cut - 1).is_err());
        let recovered = restarted.continuity(cut).unwrap().encode(1 << 20).unwrap();
        crate::Continuity::compare(&bytes, &recovered).unwrap();
        // Exercise the standard receiver, without another voter answering
        // comparison requests. The comparison follows installation.
        let other = Scratch::new();
        let mut receiver = Machine::open(&other.0, Arc::new(|_| {}), any()).unwrap();
        receiver
            .state
            .lock()
            .unwrap()
            .check_snapshot(&snapshot, &any())
            .unwrap();
        receiver
            .install_snapshot(&snapshot.meta, snapshot.snapshot)
            .await
            .unwrap();
        let installed = receiver
            .state
            .lock()
            .unwrap()
            .continuity(cut)
            .unwrap()
            .encode(1 << 20)
            .unwrap();
        crate::Continuity::compare(&bytes, &installed).unwrap();
        machine
            .apply([entry(cut + 1, status(true, "first"))])
            .await
            .unwrap()
            .pop()
            .unwrap()
            .unwrap();
        let ahead = machine.state.lock().unwrap().clone();
        let unchanged = ahead.continuity(cut).expect("readiness never changes a Node identity");
        crate::Continuity::compare(&bytes, &unchanged.encode(1 << 20).unwrap()).unwrap();
        machine
            .apply([entry(cut + 2, status(true, "second"))])
            .await
            .unwrap()
            .pop()
            .unwrap()
            .unwrap();
        let latest = machine.state.lock().unwrap().clone();
        assert!(latest.continuity(cut).is_err());
        let update = latest.continuity(cut + 2).unwrap().encode(1 << 20).unwrap();
        let difference = crate::Continuity::compare(&bytes, &update).unwrap_err();
        assert!(difference.contains("cut") && !difference.contains("second"));
    });
}

#[test]
fn voter_copy_replays_only_a_contiguous_committed_suffix() {
    use openraft::storage::{RaftLogStorage, RaftStateMachine};
    use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership};
    let apply = |name| {
        EntryPayload::Normal(Command::Apply {
            resources: vec![config(name, "kept")],
            at: 1,
        })
    };
    let members = std::collections::BTreeMap::from([(1, BasicNode::default())]);
    let entries: Vec<_> = [
        EntryPayload::Membership(Membership::new(vec![[1].into()], members)),
        apply("saved"),
        apply("after"),
        EntryPayload::Normal(Command::Mark),
        apply("uncommitted"),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, payload)| Entry::<TypeConfig> {
        log_id: LogId::new(CommittedLeaderId::new((i > 0).into(), (i > 0).into()), i as u64),
        payload,
    })
    .collect();
    block(async {
        let (scratch, mut log, mut machine) = Builder.build().await.unwrap();
        log.put(entries.clone()).unwrap();
        machine.apply(entries[..2].to_vec()).await.unwrap();
        let state = machine.state.lock().unwrap().clone();
        let backup = |log: &Log, voter, limit| {
            let mut bytes = Vec::new();
            let through = log.backup(state.clone(), voter, &mut bytes, limit)?;
            Ok::<_, crate::BackupError>((through, bytes))
        };
        assert!(backup(&log, 1, 8192).is_err());
        log.save_committed(Some(entries[3].log_id)).await.unwrap();
        assert!(backup(&log, 2, 8192).is_err());
        assert_eq!(backup(&log, 1, 16), Err(crate::BackupError::TooLarge));
        let (through, bytes) = backup(&log, 1, 8192).unwrap();
        assert_eq!(through, 3);
        assert!(!scratch.0.join("snapshot.json").exists());
        assert!(!String::from_utf8_lossy(&bytes).contains("uncommitted"));
        assert_eq!(backup(&log, 1, bytes.len() - 1), Err(crate::BackupError::TooLarge));
        assert_eq!(backup(&log, 1, bytes.len()).unwrap().1, bytes);
        let copy = Scratch::new();
        let check = crate::verify_copy(&bytes, 1, &copy.0, any()).await.unwrap();
        assert_eq!((check.format, check.index, check.resources, check.voters), (2, 3, 2, 1));
        assert!(crate::verify_copy(&bytes, 1, &copy.0, any()).await.is_err());
        assert!(crate::verify_copy(&bytes, 2, &Scratch::new().0, any()).await.is_err());
        assert!(
            crate::verify_copy(&bytes[..bytes.len() - 2], 1, &Scratch::new().0, any())
                .await
                .is_err()
        );
        let copy_state = Machine::open(&copy.0, Arc::new(|_| {}), any()).unwrap();
        machine.apply(entries[2..=3].to_vec()).await.unwrap();
        assert_eq!(
            machine.state.lock().unwrap().store,
            copy_state.state.lock().unwrap().store
        );
        let mut other = entries[3].log_id;
        other.leader_id = CommittedLeaderId::new(2, 1);
        log.save_committed(Some(other)).await.unwrap();
        assert!(backup(&log, 1, 8192).is_err());
        log.save_committed(Some(entries[3].log_id)).await.unwrap();
        log.purge(entries[2].log_id).await.unwrap();
        assert_eq!(backup(&log, 1, 8192), Err(crate::BackupError::Unavailable));
    });
}
