//! The record of the CA's copies (T-1844): kept from the log alone, never shortened by anything.
use super::{Command, Scratch, Store, block, run};
use crate::Machine;
use std::sync::Arc;

pub fn copy(n: usize) -> Command {
    Command::CaCopy {
        node: "birch".into(),
        recipient: format!("{n:016x}"),
        signer: "ab".repeat(32),
        digest: format!("{n:064x}"),
    }
}

fn marked() -> Store {
    let mut store = Store::default();
    run(&mut store, Command::MarkFields).unwrap();
    store
}

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-11-ca-copy");

fn entries() -> Vec<openraft::Entry<crate::TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let (key, signed): (String, Command) =
        serde_json::from_slice(&std::fs::read(format!("{FIXTURE}.json")).unwrap()).unwrap();
    let mut home = super::required_cluster();
    home.spec["adminKey"] = key.into();
    let mut entries = super::witnessed_entries(home);
    for payload in [
        EntryPayload::Normal(Command::MarkFields),
        EntryPayload::Normal(signed),
        EntryPayload::Blank,
    ] {
        let log_id = LogId::new(CommittedLeaderId::new(7, 7), entries.len() as u64 + 1);
        entries.push(Entry { log_id, payload });
    }
    entries
}

#[test]
#[ignore = "writes fixtures/format-11-ca-copy, once"]
fn format_11_ca_copy_fixture_is_written() {
    let entries = entries();
    let snapshot = entries.len() - 2;
    super::write_fixture(FIXTURE, entries, snapshot);
}

#[test]
fn a_ten_reader_refuses_the_log_of_a_copy_of_the_ca() {
    let snapshot = entries().len() - 2;
    let (store, dir) = super::read_whole(FIXTURE, entries(), snapshot);
    assert_eq!(super::formats(&dir.0), (11, 11));
    let [copy] = store.ca_copies() else {
        panic!("one copy: {:?}", store.ca_copies())
    };
    assert_eq!((copy.node.as_str(), copy.at), ("birch", 1_800_000_000));
    assert_eq!(copy.entry as usize, snapshot + 1);
}

#[test]
fn a_copy_of_the_ca_needs_the_eleventh_format_and_is_never_dropped() {
    let mut old = Store::default();
    run(&mut old, Command::MarkDrain).unwrap();
    let before = old.clone();
    assert!(run(&mut old, copy(1)).unwrap_err().to_string().contains("format 11"));
    assert!(old == before && old.ca_copies().is_empty());
    // (A store with none is written as it was: a build from before the record reads the same.)
    assert!(!serde_json::to_string(&marked()).unwrap().contains("ca_copies"));

    let mut store = marked();
    for n in 0..kith_api::store::CA_COPIES {
        run(&mut store, copy(n)).unwrap();
    }
    let full = store.clone();
    let refused = run(&mut store, copy(999)).unwrap_err().to_string();
    assert!(refused.contains("none is dropped"), "{refused}");
    assert_eq!(store.ca_copies(), full.ca_copies());
    assert_ne!(store, marked());
}

/// Whoever has the admin's key may import, roll back and delete every Cluster, and any node may write a
/// Cluster's status: the record is in none of those.
#[test]
fn nothing_the_admin_may_do_takes_a_copy_out_of_the_record() {
    let mut store = marked();
    let cluster = super::required_cluster();
    let key = cluster.key();
    let apply = |cluster: &kith_api::Resource| Command::Apply {
        resources: vec![cluster.clone()],
        at: 1,
    };
    run(&mut store, apply(&cluster)).unwrap();
    run(&mut store, copy(1)).unwrap();
    let held = store.ca_copies().to_vec();
    let mut other = cluster;
    other.spec["adminKey"] = "cd".repeat(32).into();
    let mut empty: serde_json::Value = serde_json::to_value(Store::default()).unwrap();
    empty["ca_copies"] = serde_json::json!([]);
    for command in [
        apply(&other),
        Command::Rollback {
            key: key.clone(),
            to: 1,
            at: 2,
        },
        Command::Status {
            statuses: vec![(key.clone(), Some(serde_json::json!({ "caCopies": [] })))],
        },
        Command::Import { store: marked() },
        Command::Import {
            store: serde_json::from_value(empty).unwrap(),
        },
    ] {
        run(&mut store, command.clone()).unwrap();
        assert_eq!(store.ca_copies(), held, "{command:?}");
    }
    run(&mut store, apply(&other)).unwrap();
    run(&mut store, Command::Delete { key }).unwrap();
    assert_eq!(store.ca_copies(), held);
    // Nor does an import bring one in.
    let mut fresh = marked();
    run(&mut fresh, Command::Import { store }).unwrap();
    assert!(fresh.ca_copies().is_empty());
}

/// Signing required or not, a node takes no snapshot that has less of the record than it holds, or another.
#[test]
fn a_snapshot_with_fewer_or_other_copies_is_refused() {
    use openraft::RaftSnapshotBuilder;
    use openraft::storage::RaftStateMachine;
    block(async {
        for signing in ["open", "required"] {
            let scratch = Scratch::new();
            let mut machine = Machine::open(&scratch.0, Arc::new(|_| {}), super::any()).unwrap();
            let mut store = marked();
            let mut cluster = super::required_cluster();
            cluster.spec["signing"] = signing.into();
            let resources = vec![cluster];
            run(&mut store, Command::Apply { resources, at: 1 }).unwrap();
            for n in 1..3 {
                run(&mut store, copy(n)).unwrap();
            }
            machine.state.lock().unwrap().store = store.clone();
            let saved = machine.build_snapshot().await.unwrap();
            let sent: serde_json::Value = serde_json::from_slice(saved.snapshot.get_ref()).unwrap();
            let changed = |change: &dyn Fn(&mut Vec<serde_json::Value>)| {
                let mut sent = sent.clone();
                change(sent["store"]["ca_copies"].as_array_mut().expect("the record"));
                std::io::Cursor::new(serde_json::to_vec(&sent).unwrap())
            };
            let bad: [&dyn Fn(&mut Vec<serde_json::Value>); 4] = [
                &|all| all.clear(),
                &|all| drop(all.pop()),
                &|all| all.reverse(),
                &|all| all[0]["recipient"] = "another".into(),
            ];
            for change in bad {
                let snapshot = openraft::Snapshot {
                    meta: saved.meta.clone(),
                    snapshot: Box::new(changed(change)),
                };
                let why = machine
                    .state
                    .lock()
                    .unwrap()
                    .check_snapshot(&snapshot, &super::any())
                    .unwrap_err();
                assert!(why.contains("copy of the CA's key"), "{signing}: {why}");
                assert!(machine.install_snapshot(&saved.meta, snapshot.snapshot).await.is_err());
                assert_eq!(machine.state.lock().unwrap().store, store);
            }
            let same = Box::new(changed(&|_| {}));
            machine.install_snapshot(&saved.meta, same).await.unwrap();
        }
    });
}
