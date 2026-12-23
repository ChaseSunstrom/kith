//! A node that stops while it takes over a snapshot starts again: on either side of the moment the snapshot is on
//! disk, and where it was refused. openraft asks for the log to be dropped as soon as the install has begun.

use super::{Net, Scratch, any, config};
use crate::{Command, Log, Machine, Replica, TypeConfig};
use openraft::raft::AppendEntriesRequest;
use openraft::storage::{RaftLogStorage, Snapshot};
use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership, Vote};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The leader the test plays, of a cluster of itself: these replicas only learn.
const LEADER: u64 = 9;

fn vote() -> Vote<u64> {
    Vote::new_committed(1, LEADER)
}

fn at(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(1, LEADER), index)
}

async fn open(dir: &Scratch) -> Result<Replica, String> {
    crate::open(&dir.0, 1, Net::default(), Arc::new(|_: Option<Vec<String>>| {}), any()).await
}

/// The entries `from..=to`, committed: the first names the members, each other sets the ConfigMap `v` to its index.
async fn told(replica: &Replica, from: u64, to: u64) {
    let entry = |index: u64| Entry::<TypeConfig> {
        log_id: at(index),
        payload: match index {
            0 => EntryPayload::Membership(Membership::new(
                vec![BTreeSet::from([LEADER])],
                BTreeMap::from([(LEADER, BasicNode::new("a:1")), (1, BasicNode::new("b:1"))]),
            )),
            _ => EntryPayload::Normal(Command::Apply {
                resources: vec![config("v", &index.to_string())],
                at: index,
            }),
        },
    };
    let rpc = AppendEntriesRequest {
        vote: vote(),
        prev_log_id: from.checked_sub(1).map(at),
        entries: (from..=to).map(entry).collect(),
        leader_commit: Some(at(to)),
    };
    let answer = replica.raft.append_entries(rpc).await.unwrap();
    assert!(
        matches!(answer, openraft::raft::AppendEntriesResponse::Success),
        "{answer:?}"
    );
    soon("it is applied", || holds(replica) == to).await;
}

/// What the ConfigMap says, and that the store says the same of itself.
fn holds(replica: &Replica) -> u64 {
    let state = replica.state.lock().unwrap();
    let index = state.index();
    if index > 0 {
        let said = &state.store.get("ConfigMap/default/v").unwrap().spec["data"]["value"];
        assert_eq!(said, &serde_json::json!(index.to_string()));
    }
    index
}

async fn soon(what: &str, done: impl Fn() -> bool) {
    let since = Instant::now();
    while !done() {
        assert!(since.elapsed() < Duration::from_secs(20), "not within 20 s: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn snapshot(replica: &Replica, index: u64) -> Snapshot<TypeConfig> {
    replica.raft.trigger().snapshot().await.unwrap();
    let wait = replica.raft.wait(Some(Duration::from_secs(20)));
    wait.metrics(|m| m.snapshot == Some(at(index)), "a snapshot")
        .await
        .unwrap();
    replica.raft.get_snapshot().await.unwrap().unwrap()
}

/// What is on disk now, as a power cut leaves it.
fn cut(dir: &Scratch) -> Scratch {
    let copy = Scratch::new();
    for file in std::fs::read_dir(&dir.0).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), copy.0.join(file.file_name())).unwrap();
    }
    copy
}

fn purged(replica: &Replica) -> Option<u64> {
    replica.log.last_purged().unwrap().map(|id| id.index)
}

/// A replica whose snapshot ends at 5 and that applied up to 8; and its leader's snapshot, up to 12.
async fn behind() -> (Scratch, Replica, Snapshot<TypeConfig>) {
    let (dir, ahead) = (Scratch::new(), Scratch::new());
    let leader = open(&ahead).await.unwrap();
    told(&leader, 0, 12).await;
    let newer = snapshot(&leader, 12).await;
    leader.raft.shutdown().await.unwrap();
    let replica = open(&dir).await.unwrap();
    told(&replica, 0, 5).await;
    snapshot(&replica, 5).await;
    told(&replica, 6, 8).await;
    (dir, replica, newer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_stops_while_it_takes_over_a_snapshot_starts_again() {
    let (dir, replica, newer) = behind().await;
    // The state is held: the install stops before it saves, and openraft has asked for the log to be dropped.
    let raft = replica.raft.clone();
    // (Let go of when `release` is dropped, so by a check that fails too: openraft would else never end.)
    let held = replica.state.clone();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (holds_it, begun) = std::sync::mpsc::channel();
    let holding = std::thread::spawn(move || {
        let _held = held.lock().unwrap();
        holds_it.send(()).unwrap();
        let _ = wait.recv();
    });
    begun.recv().unwrap();
    let again = newer.clone();
    let install = tokio::spawn(async move { raft.install_full_snapshot(vote(), newer).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!install.is_finished());
    assert_eq!(purged(&replica), None, "nothing is dropped before it is saved");
    let before = cut(&dir);
    drop(release);
    holding.join().unwrap();
    install.await.unwrap().unwrap();

    // It is dropped in the end, and the log goes on.
    soon("the log is dropped", || purged(&replica) == Some(12)).await;
    assert_eq!(holds(&replica), 12);
    told(&replica, 13, 15).await;

    // On this side of the save: all that was committed here is there, and the snapshot is taken again.
    let half = cut(&before);
    let one = open(&before).await.expect("it starts");
    soon("what was committed is applied", || holds(&one) == 8).await;
    one.raft.install_full_snapshot(vote(), again).await.unwrap();
    soon("the log is dropped", || purged(&one) == Some(12)).await;
    told(&one, 13, 14).await;
    one.raft.shutdown().await.unwrap();

    // On the other side: the snapshot is saved, and the log still has what it covers.
    let saved = Scratch::new();
    std::fs::copy(half.0.join("log.redb"), saved.0.join("log.redb")).unwrap();
    std::fs::copy(half.0.join("id"), saved.0.join("id")).unwrap();
    std::fs::copy(dir.0.join("snapshot.json"), saved.0.join("snapshot.json")).unwrap();
    let other = open(&saved).await.expect("it starts");
    assert_eq!((holds(&other), purged(&other)), (12, Some(12)));
    told(&other, 13, 14).await;
    other.raft.shutdown().await.unwrap();

    // One that was left so by a kithd of before says what to do, and touches nothing.
    let mut log = Log::open(&half.0.join("log.redb")).unwrap();
    log.purge(at(12)).await.unwrap();
    drop(log);
    // (Raft itself does not start on it, now or later: what is committed is neither in the store nor in the log.)
    for _ in 0..2 {
        let log = Log::open(&half.0.join("log.redb")).unwrap();
        let machine = Machine::open(&half.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
        let config = Arc::new(crate::settings().validate().unwrap());
        let raft = crate::Raft::new(1, config, Net::default(), log, machine).await;
        let why = raft.err().expect("Raft does not start").to_string();
        assert!(why.contains("Failed to get log entries"), "{why}");
    }
    let why = open(&half).await.err().expect("it does not start");
    assert!(
        why.contains("ends at entry 5") && why.contains("after entry 12") && why.contains("cluster.md"),
        "{why}"
    );
    replica.raft.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_that_is_not_installed_drops_nothing() {
    let (dir, replica, mut newer) = behind().await;
    newer.snapshot.get_mut().truncate(20);
    let install = replica.raft.install_full_snapshot(vote(), newer);
    let refused = tokio::time::timeout(Duration::from_secs(20), install).await;
    assert!(refused.expect("it is answered").is_err());
    assert_eq!(purged(&replica), None);
    let after = cut(&dir);
    let again = open(&after).await.expect("it starts");
    soon("what was committed is applied", || holds(&again) == 8).await;
    told(&again, 9, 10).await;
    again.raft.shutdown().await.unwrap();
}
