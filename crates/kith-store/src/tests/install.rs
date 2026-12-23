//! A node that stops while it takes over a snapshot starts again: on either side of the moment the snapshot is on
//! disk, and where it was refused. openraft asks for the log to be dropped as soon as the install has begun.

use super::{Net, Scratch, any, config};
use crate::{Command, Log, Machine, Replica, TypeConfig};
use openraft::raft::AppendEntriesRequest;
use openraft::storage::{RaftLogReader, RaftLogStorage, Snapshot};
use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership, Vote};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

/// The leader the test plays. The replicas only learn, or (`voter`) vote with it: such a one calls an election when
/// it does not hear it.
const LEADER: u64 = 9;

fn vote() -> Vote<u64> {
    Vote::new_committed(1, LEADER)
}

fn at(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(1, LEADER), index)
}

fn blank(term: u64, index: u64) -> Entry<TypeConfig> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(term, LEADER), index),
        payload: EntryPayload::Blank,
    }
}

async fn open(dir: &Scratch) -> Result<Replica, String> {
    crate::open(&dir.0, 1, Net::default(), Arc::new(|_: Option<Vec<String>>| {}), any()).await
}

/// The entries `from..=to`, committed: the first names the members, each other sets the ConfigMap `v` to its index.
async fn told(replica: &Replica, from: u64, to: u64) {
    told_as(replica, false, from, to).await;
}

async fn told_as(replica: &Replica, voter: bool, from: u64, to: u64) {
    let entry = |index: u64| Entry::<TypeConfig> {
        log_id: at(index),
        payload: match index {
            0 => EntryPayload::Membership(Membership::new(
                vec![if voter {
                    BTreeSet::from([LEADER, 1])
                } else {
                    BTreeSet::from([LEADER])
                }],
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

/// Holds the state until what is returned is dropped (so by a check that fails too): an install waits before its save.
fn hold(replica: &Replica) -> std::sync::mpsc::Sender<()> {
    let held = replica.state.clone();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (holds_it, begun) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _held = held.lock().unwrap();
        holds_it.send(()).unwrap();
        let _ = wait.recv();
    });
    begun.recv().unwrap();
    release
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
async fn behind(voter: bool) -> (Scratch, Replica, Snapshot<TypeConfig>) {
    let (dir, ahead) = (Scratch::new(), Scratch::new());
    let leader = open(&ahead).await.unwrap();
    told_as(&leader, voter, 0, 12).await;
    let newer = snapshot(&leader, 12).await;
    leader.raft.shutdown().await.unwrap();
    let replica = open(&dir).await.unwrap();
    told_as(&replica, voter, 0, 5).await;
    snapshot(&replica, 5).await;
    told(&replica, 6, 8).await;
    (dir, replica, newer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_stops_while_it_takes_over_a_snapshot_starts_again() {
    let (dir, replica, newer) = behind(false).await;
    // The state is held: the install stops before it saves, and openraft has asked for the log to be dropped.
    let raft = replica.raft.clone();
    let release = hold(&replica);
    let again = newer.clone();
    let install = tokio::spawn(async move { raft.install_full_snapshot(vote(), newer).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!install.is_finished());
    assert_eq!(purged(&replica), None, "nothing is dropped before it is saved");
    let before = cut(&dir);
    drop(release);
    install.await.unwrap().unwrap();

    // The log goes on, and is dropped with that.
    assert_eq!(holds(&replica), 12);
    told(&replica, 13, 15).await;
    assert_eq!(purged(&replica), Some(12));

    // On this side of the save: all that was committed here is there, and the snapshot is taken again.
    let half = cut(&before);
    let one = open(&before).await.expect("it starts");
    soon("what was committed is applied", || holds(&one) == 8).await;
    one.raft.install_full_snapshot(vote(), again).await.unwrap();
    told(&one, 13, 14).await;
    assert_eq!(purged(&one), Some(12));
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

    // So too where the log ends with what another leader wrote and never committed, later than the snapshot's end.
    let stale = cut(&half);
    std::fs::copy(dir.0.join("snapshot.json"), stale.0.join("snapshot.json")).unwrap();
    let mut log = Log::open(&stale.0.join("log.redb")).unwrap();
    log.truncate(at(6)).await.unwrap();
    log.put((6..=8).map(|index| blank(5, index))).unwrap();
    drop(log);
    let last = open(&stale).await.expect("it starts");
    assert_eq!((holds(&last), purged(&last)), (12, Some(12)));
    assert!(last.log.clone().try_get_log_entries(..).await.unwrap().is_empty());
    last.raft.shutdown().await.unwrap();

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
    let (dir, replica, mut newer) = behind(false).await;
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

/// A save that takes long does not cost the leader its place: this voter hears it all the while.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_install_does_not_unseat_the_leader() {
    let (_dir, replica, newer) = behind(true).await;
    let done = Arc::new(AtomicBool::new(false));
    // As kithd's route takes a heartbeat: it asks for the commit point first, and the leader gives up on one after a
    // while. (No answer comes during an install. That it is heard is enough.)
    let beats = tokio::spawn({
        let (raft, done) = (replica.raft.clone(), done.clone());
        async move {
            while !done.load(SeqCst) {
                let beat = AppendEntriesRequest {
                    vote: vote(),
                    prev_log_id: Some(at(8)),
                    entries: vec![],
                    leader_commit: Some(at(8)),
                };
                let heard = async {
                    let _ = raft.with_raft_state(|state| state.committed).await;
                    let _ = raft.append_entries(beat).await;
                };
                let _ = tokio::time::timeout(Duration::from_millis(500), heard).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    });
    let release = hold(&replica);
    let raft = replica.raft.clone();
    let install = tokio::spawn(async move { raft.install_full_snapshot(vote(), newer).await });
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(!install.is_finished());
    drop(release);
    install.await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(replica.raft.metrics().borrow().vote, vote(), "it called no election");
    done.store(true, SeqCst);
    beats.await.unwrap();
    told_as(&replica, true, 13, 14).await;
    replica.raft.shutdown().await.unwrap();
}

/// Nor does a disk that does not answer hold up the stop of kithd.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_is_stopped_during_an_install_stops() {
    let (dir, replica, newer) = behind(false).await;
    let release = hold(&replica);
    let raft = replica.raft.clone();
    let install = tokio::spawn(async move { raft.install_full_snapshot(vote(), newer).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stopped = tokio::time::timeout(Duration::from_secs(5), replica.raft.shutdown()).await;
    let after = cut(&dir);
    drop(release);
    stopped.expect("it stops").unwrap();
    assert!(install.await.unwrap().is_err());
    let again = open(&after).await.expect("it starts");
    soon("what was committed is applied", || holds(&again) == 8).await;
    again.raft.shutdown().await.unwrap();
}

/// What a snapshot takes the place of is there no more for who compares with the log, though it is dropped later: it
/// may be another leader's, and an honest one names what is in the snapshot.
#[tokio::test]
async fn what_is_still_to_be_dropped_is_not_compared_with() {
    let dir = Scratch::new();
    let mut log = Log::open(&dir.0.join("log.redb")).unwrap();
    let machine = Machine::open(&dir.0, Arc::new(|_: Option<Vec<String>>| {}), any()).unwrap();
    log.until_saved(&machine);
    log.put((0..=8).map(|index| blank(1, index))).unwrap();
    let of = |term: u64, index: u64| blank(term, index).log_id;
    let end = of(3, 12);
    log.purge(end).await.unwrap();
    assert_eq!(log.last_purged().unwrap(), None, "nothing is saved");
    let told = |id| log.contradicts(end, [id]).unwrap().is_some();
    assert!(!told(of(3, 7)), "an honest leader's");
    assert!(told(of(4, 7)), "of a later leader than the snapshot's end");
    assert!(log.holds(&end) && !log.holds(&of(1, 7)));
    // Nothing is written after the gap.
    let why = log.clone().save_committed(Some(end)).await.unwrap_err().to_string();
    assert!(why.contains("is not saved"), "{why}");
    machine.reaches.store(13, SeqCst);
    log.save_committed(Some(end)).await.unwrap();
    assert_eq!(log.last_purged().unwrap(), Some(end));
    assert!(log.try_get_log_entries(..).await.unwrap().is_empty());
}
