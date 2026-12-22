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

    impl Voters {
        async fn go_on(&self, name: &str) -> bool {
            let (since, done) = (Instant::now(), write(&self.nodes, name).await);
            eprintln!("{name}: a leader and a write: {done}, after {:?}", since.elapsed());
            done
        }

        fn term(&self, n: usize) -> u64 {
            self.nodes[n].0.raft.metrics().borrow().current_term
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
        let leads = |n: &&(Arc<Shared>, String)| {
            let metrics = n.0.raft.metrics().borrow().clone();
            metrics.current_leader == Some(metrics.id)
        };
        let (z, address) = &voters.z;
        let id = kith_store::node_id(z.members.me());
        let leader = voters.nodes.iter().find(leads).expect("one that leads");
        let added = leader.0.raft.add_learner(id, BasicNode::new(address), true);
        let added = tokio::time::timeout(Duration::from_secs(30), added).await;
        assert!(matches!(added, Ok(Ok(_))), "a new node is brought up to date");
        assert!(z.store.lock().unwrap().store.get("ConfigMap/default/both").is_some());
    }

    /// One voter pushed far ahead of the other, each step no wider than an honest cluster might see: a bound
    /// against a node's own term would part the two for good. So too a voter that was cut off for years, and
    /// campaigned alone.
    #[tokio::test]
    async fn a_voter_far_ahead_of_the_other_is_followed() {
        let voters = voters("term-apart").await;
        for _ in 0..4 {
            let (code, said) = voters.leads(0, voters.term(0) + (1 << 28)).await;
            assert_eq!(code, 200, "{said}");
            tokio::time::sleep(Duration::from_millis(50)).await;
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
        let (term, id) = (voters.term(0).max(voters.term(1)) + 1, voters.id());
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
        assert!(voters.go_on("after").await);
    }

    /// Both logs hold an entry of a later term than their leader's, not committed, from before this was asked: the
    /// one that leads names it, and is followed.
    #[tokio::test]
    async fn a_cluster_that_holds_such_an_entry_goes_on() {
        // (A build with debug assertions stops at such an entry inside openraft: a release has none.)
        if cfg!(debug_assertions) {
            return;
        }
        let voters = voters("term-held").await;
        let (term, id) = (voters.term(0).max(voters.term(1)) + 1, voters.id());
        for (shared, _) in &voters.nodes {
            let prev = shared.local_log.clone().get_log_state().await.unwrap().last_log_id;
            let mut told = append(Vote::new_committed(term, id));
            told.prev_log_id = prev;
            told.entries = vec![Entry {
                log_id: LogId::new(CommittedLeaderId::new(1 << 62, id), prev.unwrap().index + 1),
                payload: EntryPayload::Blank,
            }];
            shared.raft.append_entries(told).await.unwrap();
        }
        assert!(voters.go_on("after").await);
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
}
