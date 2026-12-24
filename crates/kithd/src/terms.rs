//! Which Raft terms this node takes from another (T-1825, docs/adr-taken-node.md: Raft's terms).
//!
//! openraft takes any higher term, durably, and campaigns at the one it holds plus one. A voter that was
//! taken, or is faulty, could so send the last term there is, once, and no election could follow it.
//!
//! The bound is on the term, and the same for every node: it is far above what elections reach, and rises
//! with the time faster than they do. What a taken voter pushes the others to is soon under it again, with
//! room for the next election. A bound against the node's own term would not do: one honest voter pushed up
//! step by step is then refused by the others, for good.

use kith_store::NodeId;
use kith_store::openraft::{LogId, Vote};

tokio::task_local! {
    /// The node whose certificate the Raft message this task serves came with (`cluster::members_only`).
    pub static SENDER: String;
}

/// The ceiling in 1970. An election a second takes over 500 billion years to get here.
const BASE: u64 = u64::MAX - (1 << 60);

/// How far the ceiling rises in a second: 2^24. Elections are a second apart.
const PACE: u32 = 24;

/// The last second the ceiling rises in (the year 3058): a clock set past it does not reach the last term.
const LAST: u64 = 1 << 35;

/// How far past its own term a node goes on taking terms above the ceiling, so that a cluster that got there
/// before there was one goes on as it did. So few that no sender climbs by them faster than the ceiling rises.
const NEAR: u64 = 128;
// (Not by a hundred thousand messages a second, each written to disk here.)
const _: () = assert!(NEAR * 100_000 < 1 << PACE);

/// The highest term a node takes at `now`, in seconds since 1970.
fn ceiling(now: u64) -> u64 {
    BASE + (now.min(LAST) << PACE)
}

/// Does a node at the term `own` take `term` at `now`?
fn takes(term: u64, own: u64, now: u64) -> bool {
    term <= ceiling(now) || (term < u64::MAX && term <= own.saturating_add(NEAR))
}

/// Why the term of `vote`, in a message or an answer, is not one this node, at the term `own`, takes.
pub fn refused(own: u64, vote: &Vote<NodeId>) -> Option<String> {
    let (term, now) = (vote.leader_id().term, kith_api::store::now());
    (!takes(term, own, now)).then(|| {
        format!(
            "its Raft term {term} is past {}, the highest taken now (at {now} s since 1970 by this node's clock): no \
             elections get there, so a voter is faulty or was taken, or the clock here is far behind",
            ceiling(now)
        )
    })
}

/// The first of the log positions `ids`, named in a message with `vote`, that is of a later term than its
/// sender's. No leader's log has one: a node's term is never behind its log's. Log ids are ordered by their
/// term first, so one of the last term, once it is taken for committed, is ahead of all that any later leader
/// writes, and nothing is committed again.
pub fn past(
    vote: &Vote<NodeId>,
    ids: impl IntoIterator<Item = Option<LogId<NodeId>>>,
) -> impl Iterator<Item = LogId<NodeId>> {
    let term = vote.leader_id().term;
    ids.into_iter().flatten().filter(move |id| id.leader_id.term > term)
}

/// What to say as this node starts with the stored term `own`, if the others do not take it.
pub fn stored(own: u64) -> Option<String> {
    (own > ceiling(kith_api::store::now())).then(|| {
        format!(
            "the stored Raft term {own} is higher than other nodes take: a voter that is faulty or was taken sent it, or \
             this node's clock is far behind. Set the clock right first. If this stays, look at the logs of the other \
             voters. If they do not say this too and go on without this node, delete its Node and join it again with an \
             empty state. If they do, a new node cannot join them: see `When the voters cannot go on together` in the \
             guide (docs/guide/cluster.md)"
        )
    })
}

/// Say in the log that a Raft message was refused, with the node whose certificate it came with: a line a minute
/// for each, however many come.
pub fn say(why: &str) {
    static SAID: std::sync::Mutex<std::collections::BTreeMap<String, u64>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    let who = SENDER.try_with(String::clone).unwrap_or_else(|_| "unknown".into());
    let minute = kith_api::store::now() / 60;
    let mut said = SAID.lock().expect("nothing panics holding what was said");
    said.retain(|_, at| *at == minute);
    if said.insert(who.clone(), minute).is_none() {
        eprintln!("kithd: a Raft message from node {who} is refused: {why}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::pinned_peer::{answering_as_saying, at, node, shared_with};
    use crate::cluster::{Cluster, Peer, listen, node_router};
    use crate::pki::Identity;
    use crate::{Shared, pki};
    use kith_store::openraft::RaftLogReader;
    use kith_store::openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
    use kith_store::openraft::raft::{AppendEntriesRequest, InstallSnapshotRequest, VoteRequest};
    use kith_store::openraft::storage::RaftLogStorage;
    use kith_store::openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, SnapshotMeta, StoredMembership};
    use kith_store::{Command, TypeConfig};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const YEAR: u64 = 365 * 24 * 3600;
    const NOW: u64 = 1_797_000_000;

    #[test]
    fn the_ceiling_is_over_every_election_and_never_at_the_last_term() {
        // Whatever this node held before (nothing: a new one, or a restored backup) and whatever its clock says.
        for clock in [0, NOW, NOW + 1000 * YEAR, u64::MAX] {
            for term in [1, 1 << 28, 1000 * YEAR, 1 << 62, i64::MAX as u64 + 1] {
                assert!(takes(term, 0, clock), "{term} at {clock}");
            }
            assert!(!takes(u64::MAX, u64::MAX, clock));
            assert!(ceiling(clock) < u64::MAX - (1 << 58));
        }
        // Whoever was pushed to it is past no one's ceiling a second later, and has a million elections' room.
        assert!(takes(ceiling(NOW), 0, NOW) && !takes(ceiling(NOW) + 1, 0, NOW));
        assert!(takes(ceiling(NOW) + 1_000_000, 0, NOW + 1));
        // A node whose clock is behind takes it once that much time has passed, or its clock is set.
        assert!(!takes(ceiling(NOW), 0, NOW - 600) && takes(ceiling(NOW), 0, NOW));
    }

    #[test]
    fn a_cluster_already_over_the_ceiling_goes_on_and_is_not_led_to_the_end() {
        let high = u64::MAX - (1 << 40);
        assert!(takes(high + 1, high, NOW) && !takes(high + 1, 0, NOW));
        assert!(!takes(high + NEAR + 1, high, NOW));
        assert!(stored(high).is_some() && stored(1 << 62).is_none());
    }

    /// Not held (docs/adr-taken-node.md): a voter whose clock was a year ahead when it was pushed to its ceiling.
    /// Its clock set right again changes nothing; the others take its term once theirs get there.
    #[test]
    fn a_voter_pushed_with_its_clock_ahead_is_out_of_reach_until_the_others_get_there() {
        let pushed = ceiling(NOW + YEAR);
        assert!(takes(pushed, 5, NOW + YEAR), "its own clock says so");
        assert!(!takes(pushed + 1, 5, NOW) && !takes(pushed + 1, 5, NOW + YEAR - 1));
        assert!(takes(pushed + 1, 5, NOW + YEAR + 1));
        assert!(
            takes(pushed + 1, pushed, NOW),
            "it goes on by itself, as its own cluster would"
        );
    }

    /// Voters over the real routes and certificates: `x` and `y`, a third, `m`, which is then taken: its kithd is
    /// gone, and the test sends what it likes with its certificate. And `z`, which has joined and has no store.
    struct Voters {
        nodes: Vec<(Arc<Shared>, String)>,
        z: (Arc<Shared>, String),
        m: Identity,
    }

    async fn voters(tag: &str) -> Voters {
        let ca = pki::Ca::create().unwrap();
        let mut made = Vec::new();
        for name in ["x", "y", "z", "m"] {
            let me = node(&ca, &format!("{tag}-{name}"));
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = tcp.local_addr().unwrap().to_string();
            made.push((me, tcp, address));
        }
        let all: Vec<_> = made
            .iter()
            .map(|(me, _, address)| at(&me.name, address, None))
            .collect();
        let member =
            |(me, _, address): &(Identity, _, String)| (kith_store::node_id(&me.name), BasicNode::new(address));
        let members: BTreeMap<_, _> = [&made[0], &made[1], &made[3]].into_iter().map(member).collect();
        let (mut nodes, mut serving, mut m) = (Vec::new(), Vec::new(), None);
        for (me, tcp, address) in made {
            let shared = shared_with(&me.name, me.clone(), &all).await;
            for node in &all {
                let status = json!({ "address": node.address, "state": "ready",
                    "raftId": kith_store::node_id(&node.name).to_string() });
                let store = &mut shared.store.lock().unwrap().store;
                store.set_status(&format!("Node/{}", node.name), Some(status)).unwrap();
            }
            let listener = listen(tcp, pki::server_config(&me).unwrap()).unwrap();
            let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
            serving.push(tokio::spawn(async move { drop(axum::serve(listener, app).await) }));
            nodes.push((shared, address));
            m = Some(me);
        }
        nodes[0].0.raft.initialize(members).await.unwrap();
        let (taken, _) = nodes.pop().unwrap();
        let z = nodes.pop().unwrap();
        let all = [nodes[0].clone(), nodes[1].clone(), (taken.clone(), String::new())];
        assert!(write(&all, "three").await, "three voters that are well take a write");
        serving.pop().unwrap().abort();
        taken.raft.shutdown().await.unwrap();
        let voters = Voters {
            nodes,
            z,
            m: m.unwrap(),
        };
        assert!(voters.go_on("two").await, "two of three go on");
        voters
    }

    /// Does one of `nodes` lead soon, and take a write named `name`?
    async fn write(nodes: &[(Arc<Shared>, String)], name: &str) -> bool {
        write_within(nodes, name, Duration::from_secs(60)).await
    }

    async fn write_within(nodes: &[(Arc<Shared>, String)], name: &str, long: Duration) -> bool {
        let since = Instant::now();
        while since.elapsed() < long {
            for (shared, _) in nodes {
                let metrics = shared.raft.metrics().borrow().clone();
                if metrics.current_leader != Some(metrics.id) {
                    continue;
                }
                let text = format!(
                    "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: {name}}}\nspec: {{data: {{}}}}\n"
                );
                let resource = kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap();
                let (resources, at) = (vec![resource], kith_api::store::now());
                let write = shared.raft.client_write(Command::Apply { resources, at });
                if matches!(tokio::time::timeout(Duration::from_secs(5), write).await, Ok(Ok(_))) {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    fn holds(shared: &Shared, name: &str) -> bool {
        let key = format!("ConfigMap/default/{name}");
        shared.store.lock().unwrap().store.get(&key).is_some()
    }

    /// Does `shared` get what was written as `name`, soon?
    async fn gets(shared: &Shared, name: &str) -> bool {
        let since = Instant::now();
        while !holds(shared, name) && since.elapsed() < Duration::from_secs(20) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        holds(shared, name)
    }

    impl Voters {
        async fn go_on(&self, name: &str) -> bool {
            let (since, done) = (Instant::now(), write(&self.nodes, name).await);
            eprintln!("{name}: a leader and a write: {done}, after {:?}", since.elapsed());
            done
        }

        fn term(&self, n: usize) -> u64 {
            self.nodes[n].0.raft.metrics().borrow().current_term
        }

        /// A term for `m` to lead in, some way on: neither `x` nor `y` gets there, or past it, while the test says
        /// what it has to, for they call no elections until they [`Voters::elect`] again. (They would after a
        /// second or two with no word of a leader, and one begun since a term was read is at the next. One under way
        /// may still end.)
        fn term_for_m(&self) -> u64 {
            for (shared, _) in &self.nodes {
                shared.raft.runtime_config().elect(false);
                shared.raft.runtime_config().heartbeat(false);
            }
            self.term(0).max(self.term(1)) + 100
        }

        /// `z` is sent the store by whichever leads: is it brought up to date, soon? (Asked of the next where one
        /// that led no longer does.)
        async fn add_z(&self) -> bool {
            let (z, address) = &self.z;
            let id = kith_store::node_id(z.members.me());
            let since = Instant::now();
            while since.elapsed() < Duration::from_secs(60) {
                for (shared, _) in &self.nodes {
                    let metrics = shared.raft.metrics().borrow().clone();
                    if metrics.current_leader != Some(metrics.id) {
                        continue;
                    }
                    let added = shared.raft.add_learner(id, BasicNode::new(address), true);
                    if matches!(tokio::time::timeout(Duration::from_secs(30), added).await, Ok(Ok(_))) {
                        return true;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        }

        fn elect(&self) {
            for (shared, _) in &self.nodes {
                shared.raft.runtime_config().elect(true);
                shared.raft.runtime_config().heartbeat(true);
            }
        }

        fn id(&self) -> NodeId {
            kith_store::node_id(&self.m.name)
        }

        /// `m` sends `rpc` to voter `n` as Raft's `what`: the status, and what is answered.
        async fn send(&self, n: usize, what: &str, rpc: serde_json::Value) -> (u16, String) {
            let (shared, address) = &self.nodes[n];
            let client = Cluster::new(self.m.clone(), None).unwrap();
            let client = client.to(&at(shared.members.me(), address, None)).unwrap();
            let call = client.post(format!("https://{address}/v1/raft/{what}"));
            let answer = call.json(&rpc).send().await.unwrap();
            (answer.status().as_u16(), answer.text().await.unwrap())
        }

        /// `m` says to voter `n` that it leads `term`.
        async fn leads(&self, n: usize, term: u64) -> (u16, String) {
            let said = json!(append(Vote::new_committed(term, self.id())));
            self.send(n, "append", said).await
        }
    }

    fn append(vote: Vote<NodeId>) -> AppendEntriesRequest<TypeConfig> {
        AppendEntriesRequest {
            vote,
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        }
    }

    fn snapshot(vote: Vote<NodeId>) -> InstallSnapshotRequest<TypeConfig> {
        InstallSnapshotRequest {
            vote,
            meta: SnapshotMeta {
                last_log_id: None,
                last_membership: Default::default(),
                snapshot_id: "s".into(),
            },
            offset: 0,
            data: vec![],
            done: false,
        }
    }

    /// The last term there is, in each of Raft's messages: no election could follow it.
    #[tokio::test]
    async fn the_last_term_is_refused_in_every_message() {
        let voters = voters("term-last").await;
        let (before, vote) = (voters.term(0), Vote::new_committed(u64::MAX, voters.id()));
        for n in [0, 1] {
            // (A vote is asked for by one whose log is as long as any.)
            let log = LogId::new(CommittedLeaderId::new(u64::MAX, voters.id()), 1 << 40);
            let ask = VoteRequest::new(Vote::new(u64::MAX, voters.id()), Some(log));
            for (what, rpc) in [
                ("append", json!(append(vote))),
                ("vote", json!(ask)),
                ("snapshot", json!(snapshot(vote))),
            ] {
                let (code, said) = voters.send(n, what, rpc).await;
                assert!(
                    code == 403 && said.contains("no elections get there"),
                    "{what}: {code} {said}"
                );
            }
        }
        assert!(voters.go_on("after").await);
        assert!(voters.term(0) < before + 1000, "{}", voters.term(0));
    }

    /// The highest term that is taken, at one voter alone or at both: a leader follows, and its writes.
    #[tokio::test]
    async fn at_the_ceiling_the_others_go_on() {
        let voters = voters("term-ceiling").await;
        for (name, at) in [("one", &[0][..]), ("both", &[0, 1])] {
            let term = ceiling(kith_api::store::now());
            for n in at {
                let (code, said) = voters.leads(*n, term).await;
                assert_eq!(code, 200, "{said}");
            }
            assert!(voters.go_on(name).await, "{name}");
            assert!(voters.term(0) > term && voters.term(1) > term);
        }
        // One that joined and has no store yet is sent it, at that term.
        assert!(voters.add_z().await, "a new node is brought up to date");
        // (Added is one that is not far behind: what it lacks is still on its way.)
        assert!(gets(&voters.z.0, "both").await);
    }

    /// One voter pushed far ahead of the other, each step no wider than an honest cluster might see: a bound
    /// against a node's own term would part the two for good. So too a voter that was cut off for years, and
    /// campaigned alone.
    #[tokio::test]
    async fn a_voter_far_ahead_of_the_other_is_followed() {
        let voters = voters("term-apart").await;
        for _ in 0..4 {
            let term = voters.term(0) + (1 << 28);
            let (code, said) = voters.leads(0, term).await;
            assert_eq!(code, 200, "{said}");
            // (It says so a moment after it answers, and the next step is from there.)
            let since = Instant::now();
            while voters.term(0) < term && since.elapsed() < Duration::from_secs(20) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        assert!(voters.go_on("after").await);
        assert!(voters.term(1) > 1 << 30);
    }

    /// An entry of the last term that a taken voter, at an ordinary term of its own, says is committed: every later
    /// leader's entries are behind it, and nothing would be committed again. So in each place that a message names
    /// a log position.
    #[tokio::test]
    async fn a_position_past_its_senders_term_is_refused() {
        let voters = voters("term-position").await;
        let (term, id) = (voters.term_for_m(), voters.id());
        let vote = Vote::new_committed(term, id);
        for n in [0, 1] {
            let prev = voters.nodes[n]
                .0
                .local_log
                .clone()
                .get_log_state()
                .await
                .unwrap()
                .last_log_id;
            let past = LogId::new(CommittedLeaderId::new(u64::MAX, id), prev.unwrap().index + 1);
            let entry = Entry::<TypeConfig> {
                log_id: past,
                payload: EntryPayload::Blank,
            };
            let mut messages = Vec::new();
            for (prev_log_id, entries, leader_commit) in [
                (prev, vec![entry], Some(past)),
                (Some(past), vec![], None),
                (prev, vec![], Some(past)),
            ] {
                let rpc = AppendEntriesRequest::<TypeConfig> {
                    vote,
                    prev_log_id,
                    entries,
                    leader_commit,
                };
                messages.push(("append", json!(rpc)));
            }
            let mut with = snapshot(vote);
            with.meta.last_log_id = Some(past);
            messages.push(("snapshot", json!(with)));
            let mut with = snapshot(vote);
            with.meta.last_membership = StoredMembership::new(Some(past), Default::default());
            messages.push(("snapshot", json!(with)));
            for (what, rpc) in messages {
                let (code, said) = voters.send(n, what, rpc).await;
                assert!(code == 403 && said.contains("of a later term"), "{what}: {code} {said}");
            }
        }
        voters.elect();
        assert!(voters.go_on("after").await);
    }

    /// Two that hold an entry of a much later term than its leader's, not committed, as they could take it before that
    /// was refused. (They call no elections until they are told to.)
    async fn holding(tag: &str) -> (Voters, LogId<NodeId>) {
        let voters = voters(tag).await;
        let prev = voters.agreed().await;
        let (term, id) = (voters.term_for_m(), voters.id());
        let past = LogId::new(CommittedLeaderId::new(1 << 62, id), prev.index + 1);
        for (shared, _) in &voters.nodes {
            let mut told = append(Vote::new_committed(term, id));
            told.prev_log_id = Some(prev);
            told.entries = vec![Entry {
                log_id: past,
                payload: EntryPayload::Blank,
            }];
            shared.raft.append_entries(told).await.unwrap();
        }
        (voters, past)
    }

    /// Has `shared` lead, however many elections that takes.
    async fn lead(shared: &Arc<Shared>) {
        let since = Instant::now();
        loop {
            let metrics = shared.raft.metrics().borrow().clone();
            if metrics.current_leader == Some(metrics.id) {
                return;
            }
            assert!(
                since.elapsed() < Duration::from_secs(60),
                "it does not lead: {metrics:?}"
            );
            shared.raft.trigger().elect().await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn committed(shared: &Arc<Shared>) -> LogId<NodeId> {
        shared
            .raft
            .with_raft_state(|raft| raft.committed)
            .await
            .unwrap()
            .unwrap()
    }

    /// It is let through as a position, but it never moves what is committed: a leader of a later term yet may say
    /// that it is, and openraft would go back to it.
    #[tokio::test]
    async fn such_an_entry_does_not_take_back_what_is_committed_after_it() {
        // (As above: a build with debug assertions stops at such an entry.)
        if cfg!(debug_assertions) {
            return;
        }
        let (voters, past) = holding("term-back").await;
        voters.elect();
        assert!(voters.go_on("after").await);
        let ends = voters.agreed().await;
        // (Neither calls one while `m` speaks.)
        voters.term_for_m();
        let (term, id) = ((1 << 62) + 1, voters.id());
        let at = |term: u64, index: u64| LogId::new(CommittedLeaderId::new(term, id), index);
        for (n, (shared, _)) in voters.nodes.iter().enumerate() {
            for (what, prev, commit, taken) in [
                ("it is committed", past, past, true),
                ("a later one is", past, at(term, ends.index + 5), true),
                ("one ahead of an earlier leader is", ends, at(1, ends.index + 5), false),
            ] {
                let mut beat = append(Vote::new_committed(term, id));
                (beat.prev_log_id, beat.leader_commit) = (Some(prev), Some(commit));
                let (code, said) = voters.send(n, "append", json!(beat)).await;
                assert_eq!(code, if taken { 200 } else { 409 }, "{what}: {said}");
                assert_eq!((committed(shared).await, applied(shared)), (ends, ends), "{what}");
                assert_eq!(end(shared).await, ends, "{what}");
            }
            // It is before the entries sent, and they are of an earlier term: what openraft accepted is the entry then.
            let mut log = shared.local_log.clone();
            let mut entries = log.try_get_log_entries(past.index + 1..=ends.index).await.unwrap();
            entries.extend((1..=4).map(|more| Entry {
                log_id: LogId::new(ends.leader_id, ends.index + more),
                payload: EntryPayload::Blank,
            }));
            let mut more = append(Vote::new_committed(term, id));
            (more.prev_log_id, more.leader_commit) = (Some(past), Some(at(term, ends.index + 2)));
            more.entries = entries;
            let (code, said) = voters.send(n, "append", json!(more)).await;
            assert!(code == 200 && said.contains("Success"), "{code} {said}");
            assert_eq!((committed(shared).await, applied(shared)), (ends, ends));
            assert_eq!(end(shared).await.index, ends.index + 4);
        }
        voters.elect();
        assert!(voters.go_on("later").await);
    }

    /// Nor does it commit more than the leader says: that it is committed, in a message that ends after it.
    #[tokio::test]
    async fn such_an_entry_does_not_commit_what_comes_after_it() {
        if cfg!(debug_assertions) {
            return;
        }
        let (voters, past) = holding("term-ahead").await;
        let (term, id) = (voters.term_for_m(), voters.id());
        for (n, (shared, _)) in voters.nodes.iter().enumerate() {
            let before = committed(shared).await;
            assert!(before.index < past.index);
            let at = |index: u64| LogId::new(CommittedLeaderId::new(term, id), index);
            let last = at(past.index + 3);
            let mut told = append(Vote::new_committed(term, id));
            told.prev_log_id = Some(past);
            let blank = |index: u64| Entry {
                log_id: at(index),
                payload: EntryPayload::Blank,
            };
            told.entries = (past.index + 1..=last.index).map(blank).collect();
            let (code, said) = voters.send(n, "append", json!(told)).await;
            assert!(code == 200 && said.contains("Success"), "{code} {said}");
            let mut beat = append(Vote::new_committed((1 << 62) + 1, id));
            (beat.prev_log_id, beat.leader_commit) = (Some(last), Some(past));
            let (code, said) = voters.send(n, "append", json!(beat)).await;
            assert!(code == 200 && said.contains("Success"), "{code} {said}");
            assert_eq!((committed(shared).await, end(shared).await), (before, last));
        }
        voters.elect();
        assert!(voters.go_on("after").await);
    }

    /// One voter was told that the entry is committed, and the other went on after it. The first may lead next: its
    /// own commit still stands at the entry then. Or the other does, whose commit is out of order for the first.
    #[tokio::test]
    async fn a_leader_whose_commit_stands_at_such_an_entry_gets_going() {
        if cfg!(debug_assertions) {
            return;
        }
        for leads in [0, 1] {
            let (voters, past) = holding(&format!("term-stands-{leads}")).await;
            let term = voters.term_for_m();
            let id = voters.id();
            let after = LogId::new(CommittedLeaderId::new(term, id), past.index + 1);
            for (n, commit) in [(0, past), (1, after)] {
                let shared = &voters.nodes[n].0;
                let mut told = append(Vote::new_committed(term, id));
                told.prev_log_id = Some(past);
                // (`y` is not told so before it has what comes after: openraft would commit past its log's end.)
                told.leader_commit = (commit == past).then_some(past);
                shared.raft.append_entries(told.clone()).await.unwrap();
                told.leader_commit = Some(commit);
                told.entries = vec![Entry {
                    log_id: after,
                    payload: EntryPayload::Blank,
                }];
                shared.raft.append_entries(told).await.unwrap();
                assert_eq!((committed(shared).await, end(shared).await), (commit, after));
            }
            for n in [0, 1] {
                let (code, said) = voters.leads(n, (1 << 62) + 5).await;
                assert_eq!(code, 200, "{said}");
            }
            voters.elect();
            let shared = &voters.nodes[leads].0;
            lead(shared).await;
            assert!(voters.go_on(&format!("led-{leads}")).await);
            assert!(voters.agreed().await > past);
        }
    }

    /// Both logs hold an entry of a later term than their leader's, not committed, from before this was asked: the
    /// one that leads names it, and is followed.
    #[tokio::test]
    async fn a_cluster_that_holds_such_an_entry_goes_on() {
        // (A build with debug assertions stops at such an entry inside openraft: a release has none.)
        if cfg!(debug_assertions) {
            return;
        }
        let (voters, _) = holding("term-held").await;
        let (term, id) = (voters.term_for_m(), voters.id());
        // Named again it is let through, but for as what is committed: nothing would be after it.
        for n in [0, 1] {
            let last = voters.nodes[n]
                .0
                .local_log
                .clone()
                .get_log_state()
                .await
                .unwrap()
                .last_log_id;
            let mut beat = append(Vote::new_committed(term, id));
            beat.prev_log_id = last;
            let (code, said) = voters.send(n, "append", json!(beat)).await;
            assert!(code == 200 && said.contains("Success"), "{code} {said}");
            beat.leader_commit = last;
            let (code, said) = voters.send(n, "append", json!(beat)).await;
            assert!(code == 403 && said.contains("of a later term"), "{code} {said}");
            // Nor as the end of a snapshot, which would be committed with it.
            let shared = &voters.nodes[n].0;
            let before = committed(shared).await;
            let mut ends = whole(shared, Vote::new_committed(term, id)).await;
            ends.meta.last_log_id = last;
            let (code, said) = voters.send(n, "snapshot", json!(ends)).await;
            assert!(code == 403 && said.contains("of a later term"), "{code} {said}");
            assert_eq!(committed(shared).await, before);
        }
        let past = end(&voters.nodes[0].0).await;
        assert_eq!(past.leader_id.term, 1 << 62);
        voters.elect();
        assert!(voters.go_on("after").await);
        // What was committed since is of an ordinary term again. The entry is still held, so it may be named: by the
        // next leader too, as it looks for where the other's log ends. And a snapshot that ends with it is held.
        let ends = voters.agreed().await;
        assert!(ends.index > past.index && ends < past, "{ends:?}");
        let vote = Vote::new_committed(voters.term_for_m(), id);
        for (n, (shared, _)) in voters.nodes.iter().enumerate() {
            let mut beat = append(vote);
            (beat.prev_log_id, beat.leader_commit) = (Some(past), Some(ends));
            let (code, said) = voters.send(n, "append", json!(beat)).await;
            assert!(code == 200 && said.contains("Success"), "{code} {said}");
            let mut old = whole(shared, vote).await;
            old.meta.last_log_id = Some(past);
            let (code, said) = voters.send(n, "snapshot", json!(old)).await;
            assert!(code == 200 && said.contains("Ok"), "{code} {said}");
            assert_eq!(
                (applied(shared), end(shared).await),
                (ends, ends),
                "it does not go back"
            );
        }
        voters.elect();
        for (n, (shared, _)) in voters.nodes.iter().enumerate() {
            lead(shared).await;
            assert!(voters.go_on(&format!("led-{n}")).await);
            voters.agreed().await;
        }
    }

    /// Not held (docs/adr-taken-node.md): over the ceiling, two that are further apart than [`NEAR`] do not come
    /// together. Under it, in `a_voter_far_ahead_of_the_other_is_followed`, they do.
    #[tokio::test]
    async fn over_the_ceiling_two_far_apart_stay_apart() {
        let voters = voters("term-far").await;
        let high = u64::MAX - (1 << 50);
        for (n, (shared, _)) in voters.nodes.iter().enumerate() {
            let told = append(Vote::new_committed(high + n as u64 * 100 * NEAR, voters.id()));
            shared.raft.append_entries(told).await.unwrap();
        }
        assert!(!write_within(&voters.nodes, "after", Duration::from_secs(12)).await);
    }

    /// A cluster that was over the ceiling before there was one goes on as it did.
    #[tokio::test]
    async fn a_cluster_over_the_ceiling_still_elects() {
        let voters = voters("term-high").await;
        let high = u64::MAX - (1 << 50);
        for (shared, _) in &voters.nodes {
            let told = append(Vote::new_committed(high, voters.id()));
            shared.raft.append_entries(told).await.unwrap();
        }
        assert!(voters.go_on("after").await);
        assert!(voters.term(0) > high && voters.term(1) > high);
    }

    /// The same terms in the answers to this node's own messages: the leader keeps its term.
    #[tokio::test]
    async fn an_answer_with_such_a_term_is_not_taken() {
        let ca = pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "term-a"), node(&ca, "term-b"));
        let id = kith_store::node_id("term-b");
        let own = Vote::new_committed(5, kith_store::node_id("term-a"));
        let (last, high) = (Vote::new(u64::MAX, id), Vote::new(i64::MAX as u64, id));
        let answers = [
            ("append", json!({ "Ok": { "HigherVote": last } }), false),
            (
                "vote",
                json!({ "Ok": { "vote": last, "vote_granted": false, "last_log_id": null } }),
                false,
            ),
            ("snapshot", json!({ "Ok": { "vote": last } }), false),
            ("append", json!({ "Ok": { "HigherVote": high } }), true),
            ("append", json!({ "Ok": "Success" }), true),
            (
                "vote",
                json!({ "Ok": { "vote": high, "vote_granted": false, "last_log_id": null } }),
                true,
            ),
            ("snapshot", json!({ "Ok": { "vote": high } }), true),
        ];
        for (n, (what, said, taken)) in answers.into_iter().enumerate() {
            let (address, _) = answering_as_saying(&b, said.clone()).await;
            let shared = shared_with(&format!("term-answer-{n}"), a.clone(), &[]).await;
            let mut network = crate::raft::Network::default();
            let _ = network.0.set(Arc::downgrade(&shared));
            let mut link = network.new_client(id, &BasicNode::new(&address)).await;
            let option = RPCOption::new(Duration::from_secs(10));
            let failed = match what {
                "append" => link
                    .append_entries(append(own), option)
                    .await
                    .err()
                    .map(|e| e.to_string()),
                "vote" => {
                    let ask = VoteRequest::new(Vote::new(6, kith_store::node_id("term-a")), None);
                    link.vote(ask, option).await.err().map(|e| e.to_string())
                }
                _ => {
                    let sent = link.install_snapshot(snapshot(own), option).await;
                    sent.err().map(|e| e.to_string())
                }
            };
            assert_eq!(failed.is_none(), taken, "{what} {said}: {failed:?}");
            let why = failed.unwrap_or_else(|| "its answer is not taken".into());
            assert!(why.contains("its answer is not taken"), "{what} {said}: {why}");
        }
    }

    async fn end(shared: &Arc<Shared>) -> LogId<NodeId> {
        shared
            .local_log
            .clone()
            .get_log_state()
            .await
            .unwrap()
            .last_log_id
            .unwrap()
    }

    fn applied(shared: &Arc<Shared>) -> LogId<NodeId> {
        shared.raft.metrics().borrow().last_applied.unwrap()
    }

    impl Voters {
        /// Where the log of `x` and of `y` ends, once it is the same and applied.
        async fn agreed(&self) -> LogId<NodeId> {
            let since = Instant::now();
            loop {
                let ends = [end(&self.nodes[0].0).await, end(&self.nodes[1].0).await];
                if ends[0] == ends[1] && self.nodes.iter().all(|(n, _)| applied(n) == ends[0]) {
                    return ends[0];
                }
                assert!(
                    since.elapsed() < Duration::from_secs(20),
                    "the two do not agree: {ends:?}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        /// `m`, as the leader of `term`, gives voter `n` `count` blank entries of its own after `prev`, and says that
        /// they are committed or not. Where they end.
        async fn gives(&self, n: usize, term: u64, prev: LogId<NodeId>, count: u64, committed: bool) -> LogId<NodeId> {
            let at = |index: u64| LogId::new(CommittedLeaderId::new(term, self.id()), index);
            let last = at(prev.index + count);
            let rpc = AppendEntriesRequest::<TypeConfig> {
                vote: Vote::new_committed(term, self.id()),
                prev_log_id: Some(prev),
                leader_commit: committed.then_some(last),
                entries: (prev.index + 1..=last.index)
                    .map(|index| Entry {
                        log_id: at(index),
                        payload: EntryPayload::Blank,
                    })
                    .collect(),
            };
            let (code, said) = self.send(n, "append", json!(rpc)).await;
            assert!(code == 200 && said.contains("Success"), "{code} {said}");
            last
        }
    }

    /// A taken leader brings `y` ahead, committed, and leaves `x` behind with one later entry of its own, which it
    /// says is committed or not. The two cannot go on together, and nothing here heals them. But `y` does not say
    /// that it holds what it does not, so `x` commits nothing on its word, and neither stops.
    async fn told_apart(tag: &str, committed: bool) {
        let voters = voters(tag).await;
        let prev = voters.agreed().await;
        let term = voters.term_for_m();
        let ys = voters.gives(1, term, prev, 3, true).await;
        let xs = voters.gives(0, term + 1, prev, 1, committed).await;
        voters.elect();
        let xs_applied = if committed { xs } else { prev };
        assert!(
            !write_within(&voters.nodes, "after", Duration::from_secs(15)).await,
            "they are told apart"
        );
        let (x, y) = (&voters.nodes[0].0, &voters.nodes[1].0);
        assert_eq!(applied(y), ys, "what was committed at y stays");
        assert_eq!(end(y).await, ys, "and nothing of the other's is behind it");
        assert_eq!(applied(x), xs_applied, "x commits nothing on y's word");
        for (shared, _) in &voters.nodes {
            assert!(shared.raft.metrics().borrow().running_state.is_ok(), "neither stopped");
        }
        // The leader of the two is told why, at a heartbeat as at an entry. (Of a term far on: `y` goes on
        // calling elections, and one begun since its term was read is at the next, and answers with that.)
        let mut beat = append(Vote::new_committed(voters.term(1) + 100, voters.id()));
        beat.prev_log_id = Some(LogId::new(CommittedLeaderId::new(term + 1, voters.id()), ys.index));
        let (code, said) = voters.send(1, "append", json!(beat)).await;
        assert!(code == 409 && said.contains("cannot go on together"), "{code} {said}");
        let mut beat = snapshot(Vote::new_committed(voters.term(1) + 100, voters.id()));
        beat.meta.last_log_id = Some(LogId::new(CommittedLeaderId::new(term + 1, voters.id()), ys.index));
        let (code, said) = voters.send(1, "snapshot", json!(beat)).await;
        assert!(code == 409 && said.contains("cannot go on together"), "{code} {said}");
    }

    #[tokio::test]
    async fn a_voter_left_behind_with_a_later_entry_gets_no_false_word() {
        told_apart("append-behind", false).await;
    }

    #[tokio::test]
    async fn two_told_apart_give_each_other_no_false_word() {
        told_apart("append-split", true).await;
    }

    /// The control: `x` is behind, and that is all. It is brought up, a snapshot's length behind too, where the
    /// entries it asks for are purged.
    #[tokio::test]
    async fn a_voter_that_is_only_behind_is_brought_up() {
        let voters = voters("append-lag").await;
        let prev = voters.agreed().await;
        let term = voters.term_for_m();
        voters.gives(1, term, prev, 3, true).await;
        voters.elect();
        assert!(voters.go_on("lag").await);
        let ahead = voters.agreed().await;
        // `z` has nothing: it gets the store as a snapshot, once the leader has purged what came before. (Both do:
        // the other may lead by then.)
        for (shared, _) in &voters.nodes {
            shared.raft.trigger().snapshot().await.unwrap();
            let long = Some(Duration::from_secs(20));
            let wait = shared.raft.wait(long);
            wait.metrics(|m| m.snapshot >= Some(ahead), "a snapshot").await.unwrap();
            shared.raft.trigger().purge_log(ahead.index).await.unwrap();
            wait.metrics(|m| m.purged >= Some(ahead), "purged").await.unwrap();
        }
        let z = &voters.z.0;
        assert!(voters.add_z().await, "a snapshot is taken");
        // And what comes after it is taken, where its log begins with the purged end.
        assert!(voters.go_on("later").await);
        assert!(gets(z, "later").await, "z follows");
        assert!(holds(z, "lag"));
        // (It came as one: the log begins behind it, where entries sent one by one would all be there.)
        let begins = z.local_log.clone().get_log_state().await.unwrap().last_purged_log_id;
        assert!(begins >= Some(ahead), "{begins:?} is before {ahead:?}");
    }

    /// A leader that was just replaced sends what it had begun: at its older vote, a place where another entry is
    /// committed by now, and one of the next leader's, whose term is later than its own. Nothing is wrong with it,
    /// and it is told of the higher vote, as before, so that it steps down.
    #[tokio::test]
    async fn a_replaced_leaders_late_message_is_told_of_the_higher_vote() {
        let voters = voters("append-late").await;
        let prev = voters.agreed().await;
        let old = voters.term_for_m();
        let new = voters.gives(1, old + 5, prev, 2, true).await;
        let unfinished = LogId::new(CommittedLeaderId::new(old, voters.id()), new.index);
        for (prev, commit) in [(unfinished, Some(prev)), (new, Some(new))] {
            let mut late = append(Vote::new_committed(old, voters.id()));
            (late.prev_log_id, late.leader_commit) = (Some(prev), commit);
            let (code, said) = voters.send(1, "append", json!(late)).await;
            assert!(code == 200 && said.contains("HigherVote"), "{code} {said}");
        }
        assert_eq!(end(&voters.nodes[1].0).await, new);
        voters.elect();
        assert!(voters.go_on("after").await);
    }

    /// `shared`'s store as a snapshot, as its leader would send it at `vote`, in one piece.
    async fn whole(shared: &Arc<Shared>, vote: Vote<NodeId>) -> InstallSnapshotRequest<TypeConfig> {
        let ends = applied(shared);
        shared.raft.trigger().snapshot().await.unwrap();
        let wait = shared.raft.wait(Some(Duration::from_secs(20)));
        wait.metrics(|m| m.snapshot >= Some(ends), "a snapshot").await.unwrap();
        let taken = shared.raft.get_snapshot().await.unwrap().unwrap();
        InstallSnapshotRequest {
            vote,
            meta: taken.meta,
            offset: 0,
            data: taken.snapshot.into_inner(),
            done: true,
        }
    }

    /// Entries are in one order, by place and by leader. So a position out of it is told where nothing is held at
    /// its place: ahead of what is committed, or purged. openraft would take such a snapshot for newer and go back
    /// to it. One that is only old it leaves alone, and that is no fault of its sender's.
    #[tokio::test]
    async fn a_position_out_of_order_with_what_is_committed_is_refused() {
        let voters = voters("append-order").await;
        let y = &voters.nodes[1].0;
        let start = voters.agreed().await;
        let term = voters.term_for_m();
        let first = voters.gives(1, term, start, 3, true).await;
        let old = whole(y, Vote::new_committed(term + 3, voters.id())).await;
        assert_eq!(old.meta.last_log_id, Some(first));
        let last = voters.gives(1, term + 2, first, 3, true).await;
        whole(y, old.vote).await;
        let purged = last.index - 1;
        y.raft.trigger().purge_log(purged).await.unwrap();
        let wait = y.raft.wait(Some(Duration::from_secs(20)));
        let done = wait.metrics(|m| m.purged.is_some_and(|id| id.index == purged), "purged");
        done.await.unwrap();
        let at = |term: u64, index: u64| Some(LogId::new(CommittedLeaderId::new(term, voters.id()), index));
        let refused = [
            ("ahead, of an earlier leader", at(term, last.index + 5)),
            ("the last, of another", at(term + 3, last.index)),
            ("the last purged, of another", at(term, purged)),
            ("purged, of a later leader", at(term + 3, first.index)),
        ];
        for (what, id) in refused {
            let mut beat = append(old.vote);
            beat.prev_log_id = id;
            let (code, said) = voters.send(1, "append", json!(beat)).await;
            assert!(
                code == 409 && said.contains("cannot go on together"),
                "{what}: {code} {said}"
            );
            let mut other = old.clone();
            other.meta.last_log_id = id;
            let (code, said) = voters.send(1, "snapshot", json!(other)).await;
            assert!(
                code == 409 && said.contains("cannot go on together"),
                "{what}: {code} {said}"
            );
            assert_eq!(applied(y), last, "{what}");
        }
        let fine = [
            ("the last", Some(last)),
            ("purged, in order", at(term, first.index - 1)),
            ("nothing", None),
        ];
        for (what, id) in fine {
            let mut beat = append(old.vote);
            (beat.prev_log_id, beat.leader_commit) = (id, id);
            let (code, said) = voters.send(1, "append", json!(beat)).await;
            assert!(code == 200 && said.contains("Success"), "{what}: {code} {said}");
        }
        let (code, said) = voters.send(1, "snapshot", json!(old)).await;
        assert!(code == 200 && said.contains("Ok"), "{code} {said}");
        assert_eq!(applied(y), last, "an old snapshot is not gone back to");
        assert_eq!(end(y).await, last);
        voters.elect();
        assert!(voters.go_on("after").await);
    }

    /// What is committed while a message waits for its turn counts for it too: a heartbeat, and a snapshot that is
    /// received already, of another story than the one `y` is told meanwhile.
    #[tokio::test]
    async fn what_is_committed_while_a_message_waits_counts() {
        for what in ["append", "snapshot"] {
            let voters = voters(&format!("append-turn-{what}")).await;
            let (x, y) = (&voters.nodes[0].0, &voters.nodes[1].0);
            let start = voters.agreed().await;
            let term = voters.term_for_m();
            let theirs = voters.gives(0, term + 1, start, 1, true).await;
            let vote = Vote::new_committed(term + 1, voters.id());
            let rpc = if what == "append" {
                let mut beat = append(vote);
                beat.prev_log_id = Some(theirs);
                json!(beat)
            } else {
                json!(whole(x, vote).await)
            };
            let held = (
                y.replication.clone().lock_owned().await,
                y.append_turn.clone().lock_owned().await,
            );
            let meanwhile = async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let at = |index: u64| LogId::new(CommittedLeaderId::new(term, voters.id()), index);
                let last = at(start.index + 3);
                let mut told = append(Vote::new_committed(term, voters.id()));
                (told.prev_log_id, told.leader_commit) = (Some(start), Some(last));
                let blank = |index: u64| Entry {
                    log_id: at(index),
                    payload: EntryPayload::Blank,
                };
                told.entries = (start.index + 1..=last.index).map(blank).collect();
                y.raft.append_entries(told).await.unwrap();
                let since = Instant::now();
                while applied(y) != last && since.elapsed() < Duration::from_secs(20) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                drop(held);
                last
            };
            let ((code, said), last) = tokio::join!(voters.send(1, what, rpc), meanwhile);
            assert!(
                code == 409 && said.contains("cannot go on together"),
                "{what}: {code} {said}"
            );
            assert_eq!(applied(y), last, "{what}: what was committed at y stays");
            assert_eq!(end(y).await, last);
            assert!(y.raft.metrics().borrow().running_state.is_ok(), "{what}: y goes on");
        }
    }
}
