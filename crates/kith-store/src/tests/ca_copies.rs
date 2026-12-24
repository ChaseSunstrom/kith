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

/// [`copy`] as the admin asks for it, the only way it is taken.
fn asked(n: usize) -> Command {
    by_admin(n, copy(n))
}

fn by_admin(n: usize, command: Command) -> Command {
    Command::Signed {
        proposed_at: Some(1_800_000_000),
        header: format!(
            "v1; who=local socket; target=*; expires=1800000000; nonce={:032x}; sig=AAAA",
            n + 1000
        ),
        method: "POST".into(),
        path: "/v1/ca/backup/birch".into(),
        body: String::new(),
        command: Box::new(command),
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
    let (key, [first, second]): (String, [Command; 2]) =
        serde_json::from_slice(&std::fs::read(format!("{FIXTURE}.json")).unwrap()).unwrap();
    let mut home = super::required_cluster();
    home.spec["adminKey"] = key.into();
    let mut entries = super::witnessed_entries(home);
    for payload in [
        EntryPayload::Normal(Command::MarkFields),
        EntryPayload::Normal(first),
        EntryPayload::Normal(second),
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
    // One in the snapshot and one in the log after it.
    let [first, second] = store.ca_copies() else {
        panic!("two copies: {:?}", store.ca_copies())
    };
    assert_eq!((first.node.as_str(), first.at), ("birch", 1_800_000_000));
    assert_eq!((first.entry as usize, second.entry as usize), (snapshot, snapshot + 1));
}

#[test]
fn a_copy_of_the_ca_needs_the_eleventh_format_and_is_never_dropped() {
    let mut old = Store::default();
    run(&mut old, Command::MarkDrain).unwrap();
    assert!(run(&mut old, asked(1)).unwrap_err().to_string().contains("format 11"));
    assert!(old.ca_copies().is_empty());
    // Not without its request, in any format.
    for mut store in [old, marked()] {
        assert!(run(&mut store, copy(1)).is_err() && store.ca_copies().is_empty());
    }
    // (A store with none is written as it was: a build from before the record reads the same.)
    assert!(!serde_json::to_string(&marked()).unwrap().contains("ca_copies"));

    let mut store = marked();
    for n in 0..kith_api::store::CA_COPIES {
        run(&mut store, asked(n)).unwrap();
    }
    let full = store.clone();
    let refused = run(&mut store, asked(999)).unwrap_err().to_string();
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
    run(&mut store, asked(1)).unwrap();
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

/// `store` as a machine's, with `asked` run through its log from `after` on: so the state has the requests too.
async fn led(scratch: &Scratch, store: Store, after: u64, asked: Vec<Command>) -> Machine {
    use openraft::storage::RaftStateMachine;
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let mut machine = Machine::open(&scratch.0, Arc::new(|_| {}), super::any()).unwrap();
    machine.state.lock().unwrap().store = store;
    let entries = asked.into_iter().zip(after + 1..).map(|(command, index)| Entry {
        log_id: LogId::new(CommittedLeaderId::new(7, 7), index),
        payload: EntryPayload::Normal(command),
    });
    for reply in machine.apply(entries.collect::<Vec<_>>()).await.unwrap() {
        reply.unwrap();
    }
    machine
}

fn cluster_store(signing: &str) -> Store {
    let mut store = marked();
    let mut cluster = super::required_cluster();
    cluster.spec["signing"] = signing.into();
    let resources = vec![cluster];
    run(&mut store, Command::Apply { resources, at: 1 }).unwrap();
    store
}

/// `sent`, a snapshot as its sender changed it, asked of `local`, and installed there too where it is refused:
/// what the check says.
async fn offered(
    local: &mut Machine,
    saved: &openraft::Snapshot<crate::TypeConfig>,
    change: impl Fn(&mut serde_json::Value),
) -> Result<(), String> {
    use openraft::storage::RaftStateMachine;
    let mut sent: serde_json::Value = serde_json::from_slice(saved.snapshot.get_ref()).unwrap();
    change(&mut sent);
    let snapshot = openraft::Snapshot {
        meta: saved.meta.clone(),
        snapshot: Box::new(std::io::Cursor::new(serde_json::to_vec(&sent).unwrap())),
    };
    let before = local.state.lock().unwrap().store.clone();
    let said = local.state.lock().unwrap().check_snapshot(&snapshot, &super::any());
    if said.is_err() {
        assert!(local.install_snapshot(&saved.meta, snapshot.snapshot).await.is_err());
        assert_eq!(local.state.lock().unwrap().store, before);
    }
    said
}

/// Signing required or not, a node takes no snapshot that has less of the record than it holds, or another.
#[test]
fn a_snapshot_with_fewer_or_other_copies_is_refused() {
    use openraft::RaftSnapshotBuilder;
    block(async {
        for signing in ["open", "required"] {
            let scratch = Scratch::new();
            let mut machine = led(&scratch, cluster_store(signing), 0, vec![asked(1), asked(2)]).await;
            let saved = machine.build_snapshot().await.unwrap();
            type Change = fn(&mut Vec<serde_json::Value>);
            let bad: [Change; 4] = [
                |all| all.clear(),
                |all| drop(all.pop()),
                |all| all.reverse(),
                |all| all[0]["recipient"] = "another".into(),
            ];
            for change in bad {
                let why = offered(&mut machine, &saved, |sent| {
                    change(sent["store"]["ca_copies"].as_array_mut().expect("the record"));
                });
                let why = why.await.unwrap_err();
                assert!(why.contains("copy of the CA's key"), "{signing}: {why}");
            }
            offered(&mut machine, &saved, |_| {}).await.unwrap();
        }
    });
}

/// Where signing is required, what a node missed is proved to it: each record beyond its own by the signed
/// request for it. Where it is open nothing in a snapshot is proved, and this is not either.
#[test]
fn a_snapshot_proves_each_copy_that_the_node_has_no_record_of() {
    use openraft::RaftSnapshotBuilder;
    block(async {
        for signing in ["open", "required"] {
            let (one, two) = (Scratch::new(), Scratch::new());
            let store = cluster_store(signing);
            let mut leader = led(&one, store.clone(), 0, vec![asked(1), asked(2), asked(3)]).await;
            let mut behind = led(&two, store, 0, vec![asked(1)]).await;
            let saved = leader.build_snapshot().await.unwrap();
            type Change = fn(&mut serde_json::Value);
            let bad: [(&str, Change); 6] = [
                ("one more", |sent| {
                    let copies = sent["store"]["ca_copies"].as_array_mut().unwrap();
                    let mut made_up = copies[2].clone();
                    made_up["entry"] = 9.into();
                    copies.push(made_up);
                }),
                ("another recipient", |sent| {
                    sent["store"]["ca_copies"][2]["recipient"] = "x".into()
                }),
                ("another time", |sent| sent["store"]["ca_copies"][2]["at"] = 7.into()),
                ("no request", |sent| {
                    sent["authority"]["copies"].as_object_mut().unwrap().remove("3");
                }),
                ("a record left out", |sent| {
                    drop(sent["store"]["ca_copies"].as_array_mut().unwrap().pop());
                }),
                ("a request past the end", |sent| {
                    let copies = sent["authority"]["copies"].as_object_mut().unwrap();
                    let moved = copies.remove("3").unwrap();
                    copies.insert("4".into(), moved);
                }),
            ];
            for (what, change) in bad {
                let said = offered(&mut behind, &saved, change).await;
                assert_eq!(said.is_err(), signing == "required", "{signing}: {what}: {said:?}");
            }
            offered(&mut behind, &saved, |_| {}).await.unwrap();
            // It has the requests from then on, to prove them to the next.
            use openraft::storage::RaftStateMachine;
            behind.install_snapshot(&saved.meta, saved.snapshot).await.unwrap();
            assert_eq!(behind.state.lock().unwrap().store.ca_copies().len(), 3);
            let kept = serde_json::to_value(&*behind.state.lock().unwrap()).unwrap();
            assert_eq!(kept["authority"]["copies"].as_object().unwrap().len(), 3);
        }
    });
}

/// A node that went away before a mark comes back in the older format, and what is replayed on its own store needs
/// the newer one: a copy of the CA's key, and a KindDefinition with a field of format 11, written or gone back to.
#[test]
fn a_node_that_missed_the_mark_takes_the_snapshot_that_needs_it() {
    use openraft::RaftSnapshotBuilder;
    let game = |more: serde_json::Value| {
        let mut spec = serde_json::json!({ "group": "g.example.com", "version": "v1", "kind": "Game", "schema": { "type": "object" } });
        spec.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let kind = serde_json::json!({ "apiVersion": "kith.dev/v1", "kind": "KindDefinition", "metadata": { "name": "game" }, "spec": spec });
        let resources = vec![serde_json::from_value(kind).unwrap()];
        Command::Apply { resources, at: 5 }
    };
    let new = || game(serde_json::json!({ "statusSchema": { "type": "object" } }));
    let back = Command::Rollback {
        key: "KindDefinition/game".into(),
        to: 1,
        at: 6,
    };
    let logs = [
        ("a copy", vec![asked(1)]),
        ("a field", vec![by_admin(1, new())]),
        (
            "a field gone back to",
            vec![
                by_admin(1, new()),
                by_admin(2, game(serde_json::json!({}))),
                by_admin(3, back),
            ],
        ),
    ];
    block(async {
        for from in crate::WITNESSED..crate::FORMAT {
            for (what, log) in &logs {
                let (one, two) = (Scratch::new(), Scratch::new());
                let mut store = Store::default();
                crate::advance(&mut store, from).unwrap();
                let resources = vec![super::required_cluster()];
                run(&mut store, Command::Apply { resources, at: 1 }).unwrap();
                assert_eq!(crate::format_of(&store), from);
                let entries = std::iter::once(Command::MarkFields).chain(log.iter().cloned());
                let mut leader = led(&one, store.clone(), 0, entries.collect()).await;
                let mut behind = led(&two, store, 0, vec![]).await;
                let saved = leader.build_snapshot().await.unwrap();
                offered(&mut behind, &saved, |_| {})
                    .await
                    .unwrap_or_else(|why| panic!("{what}, from format {from}: {why}"));
                // It is moved on only as far as the snapshot's own store says it is.
                let said = offered(&mut behind, &saved, |sent| {
                    assert_eq!(
                        sent["store"].as_object_mut().unwrap().remove("fields"),
                        Some(true.into())
                    );
                });
                assert!(said.await.is_err(), "{what}, from format {from}");
            }
        }
    });
}

/// A format after 11 needs its mark in [`crate::advance`].
#[test]
fn a_store_is_moved_on_to_each_format_by_its_mark() {
    for to in crate::WITNESSED..=crate::FORMAT {
        for from in [None, Some(crate::WITNESSED)] {
            let mut store = Store::default();
            if let Some(from) = from {
                crate::advance(&mut store, from).unwrap();
            }
            crate::advance(&mut store, to).unwrap();
            assert_eq!(crate::format_of(&store), to);
        }
    }
    let mut store = marked();
    crate::advance(&mut store, crate::WITNESSED).unwrap();
    assert_eq!(crate::format_of(&store), crate::FORMAT);
}

/// Where signing is open a snapshot is taken as it is, and one can come without the requests behind its records, or
/// with another in the place of one. What this node had it keeps: with signing required later on, the nodes that
/// were away take no snapshot of it without them.
#[test]
fn a_snapshot_takes_no_request_away_that_proves_a_copy() {
    use openraft::RaftSnapshotBuilder;
    use openraft::storage::RaftStateMachine;
    type Change = fn(&mut serde_json::Value);
    let changes: [Change; 2] = [
        |sent| drop(sent["authority"].as_object_mut().unwrap().remove("copies")),
        |sent| {
            let copies = sent["authority"]["copies"].as_object_mut().unwrap();
            let other = copies["2"].clone();
            copies.insert("1".into(), other);
        },
    ];
    block(async {
        for change in changes {
            let (one, two) = (Scratch::new(), Scratch::new());
            let store = cluster_store("open");
            let mut leader = led(&one, store.clone(), 0, vec![asked(1), asked(2)]).await;
            let mut behind = led(&two, store, 0, vec![asked(1)]).await;
            let copies = |machine: &Machine| {
                serde_json::to_value(&*machine.state.lock().unwrap()).unwrap()["authority"]["copies"].clone()
            };
            let had = copies(&behind)["1"].clone();
            assert!(had.is_array());
            let saved = leader.build_snapshot().await.unwrap();
            let mut sent: serde_json::Value = serde_json::from_slice(saved.snapshot.get_ref()).unwrap();
            change(&mut sent);
            let sent = Box::new(std::io::Cursor::new(serde_json::to_vec(&sent).unwrap()));
            behind.install_snapshot(&saved.meta, sent).await.unwrap();
            assert_eq!(behind.state.lock().unwrap().store.ca_copies().len(), 2);
            assert_eq!(copies(&behind)["1"], had);
        }
    });
}
