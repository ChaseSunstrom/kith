//! This node's replica of the store, and Raft between nodes (PLAN.md §4.3).
//!
//! ```text
//! POST /v1/raft/append | vote | snapshot    Raft's own messages
//! POST /v1/raft/write  Command -> [reply, log index] | null    for the leader; null: ask again
//! ```
//! Members only. Every change goes through [`Shared::submit`]: the leader puts it in
//! the log, and each node applies it to its own copy once a majority has it on disk.
//! Reads are answered from the node's own copy, which may be a moment behind.
//
// ponytail: Raft messages are JSON over the node API (a snapshot is an array of numbers).
// Fine for stores of a few MB; a binary body is the upgrade if snapshots get slow.

use crate::access::{self, Caller};
use crate::access_sign;
use crate::cluster::Peer;
use crate::{Shared, pki};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use kith_api::store::Error;
use kith_store::openraft::error::{
    ClientWriteError, InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError, Unreachable,
};
use kith_store::openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use kith_store::openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse, VoteRequest,
    VoteResponse,
};
use kith_store::openraft::{BasicNode, ChangeMembers, LogId, Vote};
use kith_store::{Command, Done, NodeId, Reply, TypeConfig};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet};
use std::pin::pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// How Raft reaches the other nodes: the node API, as this node, each link held to the voter it
/// is for. The store is opened with the network, so what a link looks the voter's Node up in is
/// set once the node's state is made: until then, and outside a cluster, a link reaches no one.
#[derive(Clone, Default)]
pub struct Network(pub Arc<OnceLock<Weak<Shared>>>);

pub struct Link {
    shared: Arc<OnceLock<Weak<Shared>>>,
    target: NodeId,
    address: String,
    /// The last refusal or failure put in the log, so a link that fails at every heartbeat says it once.
    said: Option<String>,
}

impl RaftNetworkFactory<TypeConfig> for Network {
    type Network = Link;

    async fn new_client(&mut self, target: NodeId, node: &BasicNode) -> Link {
        Link {
            shared: self.0.clone(),
            target,
            address: node.addr.clone(),
            said: None,
        }
    }
}

/// What the store says of the voter whose Raft id is `id`.
enum Found {
    /// No Node carries the id.
    No,
    /// The Node that does: its name, and the print of its key where it names one.
    One(String, Option<String>),
    /// Two or more Nodes carry it: none of them is known to be the voter.
    Many,
}

fn voter(shared: &Shared, id: NodeId) -> Found {
    let state = shared.store.lock().expect("nothing panics holding the store");
    let id = id.to_string();
    let named = |node: &&kith_api::Resource| {
        node.status
            .as_ref()
            .is_some_and(|status| status["raftId"].as_str() == Some(&id))
    };
    let mut nodes = state.store.list(Some("Node")).filter(named);
    let print = |node: &kith_api::Resource| node.status.as_ref()?["certificate"].as_str().map(str::to_string);
    match (nodes.next(), nodes.next()) {
        (None, _) => Found::No,
        (Some(node), None) => Found::One(node.metadata.name.clone(), print(node)),
        (Some(_), Some(_)) => Found::Many,
    }
}

/// The client for the voter `id`, held to it: to the name and key of the Node that has that id,
/// and, for a voter with no Node in the store (a join, an empty store, a Node deleted), to a name
/// that gives the id. With the name its Node has, for a log line; the error says who was called
/// and who answered, or why no one is.
pub(crate) fn to_voter(shared: &Shared, id: NodeId) -> Result<(reqwest::Client, Option<String>), String> {
    let cluster = shared.cluster.as_ref().ok_or("this node is not in a cluster")?;
    match voter(shared, id) {
        Found::One(name, print) => Ok((cluster.to_name(&name, print)?, Some(name))),
        Found::No => Ok((cluster.to_voter(id)?, None)),
        Found::Many => Err(format!(
            "two Nodes of the store have the raft id {id}, so none is known to be the voter: nothing is sent"
        )),
    }
}

/// Whether the candidate voter `id`, at `address`, is there: it answers for the CA, as itself.
async fn answers(shared: &Shared, id: NodeId, address: &str) -> bool {
    let Ok((client, _)) = to_voter(shared, id) else {
        return false;
    };
    let asked = client.get(format!("https://{address}/v1/ca"));
    asked.timeout(Duration::from_secs(2)).send().await.is_ok()
}

impl Link {
    /// Put in the log what a link cannot do, once for each text.
    fn say(&mut self, said: String) {
        if self.said.as_ref() != Some(&said) {
            eprintln!("kithd: {said}");
            self.said = Some(said);
        }
    }

    // The error type is openraft's.
    #[allow(clippy::result_large_err)]
    async fn call<Q, A, E>(
        &mut self,
        what: &str,
        rpc: &Q,
        option: RPCOption,
        refused: impl FnOnce(&A) -> Option<String>,
    ) -> Result<A, RPCError<NodeId, BasicNode, E>>
    where
        Q: Serialize,
        A: DeserializeOwned,
        E: std::error::Error + DeserializeOwned,
    {
        let unreachable = |why: &str| Unreachable::new(&std::io::Error::other(why.to_string()));
        let shared = self.shared.get().and_then(Weak::upgrade);
        let shared = shared.ok_or_else(|| unreachable("this node is not in a cluster"))?;
        let (client, name) = match to_voter(&shared, self.target) {
            Ok(held) => held,
            Err(why) => {
                self.say(format!("raft link at {}: {why}", self.address));
                return Err(unreachable(&why).into());
            }
        };
        // A marked store is sent whole only to a kithd that said it reads one: a kithd from
        // before would take the snapshot, drop when each resource was made, and order by what
        // is left. (It is heard before: a link sends entries, or a heartbeat, first.) So too
        // a store in format 3, to one that does not read that.
        let format = kith_store::format_of(&shared.store.lock().expect("nothing panics holding the store").store);
        let newer = |said: u32| format > 1 && said < format;
        let said = heard(self.target).map(|(format, _)| format);
        let to = name.map_or(String::new(), |name| format!(" to node {name}"));
        if what == "snapshot" && newer(said.unwrap_or(0)) {
            let why = format!(
                "no snapshot is sent: the store is in format {format}, and its kithd has not said it reads that"
            );
            self.say(format!(
                "raft link{to} at {}: {why} (update it, if it is older)",
                self.address
            ));
            return Err(unreachable(&why).into());
        }
        let call = client.post(format!("https://{}/v1/raft/{what}", self.address));
        // The live store may have advanced since the snapshot was built. Use
        // the same conservative ceiling we just required of the other end.
        let call = if what == "snapshot" {
            call.header(SNAPSHOT_FORMAT, format)
        } else {
            call
        };
        let reply = call.timeout(option.hard_ttl()).json(rpc).send().await;
        // (Whatever it answers, it is the voter that answers: what its kithd reads is heard.)
        if let Ok(reply) = &reply {
            let said = reply
                .headers()
                .get(READS)
                .and_then(|said| said.to_str().ok()?.parse().ok());
            let said = (said.unwrap_or(1), Instant::now());
            HEARD
                .lock()
                .expect("nothing panics holding what was heard")
                .insert(self.target, said);
        }
        let reply = reply.and_then(reqwest::Response::error_for_status);
        let reply = reply.map_err(|e| {
            // (An entry a kithd from before cannot read is refused by it as a bad request.)
            let older = heard(self.target).is_some_and(|(said, _)| newer(said));
            let update = match older {
                true => format!(" (the store is in format {format}, which its kithd does not read: update it)"),
                false => String::new(),
            };
            self.say(format!(
                "raft link{to} at {}: {}{update}",
                self.address,
                crate::cluster::why(&e)
            ));
            Unreachable::new(&e)
        })?;
        let reply: Result<A, E> = reply.json().await.map_err(|e| NetworkError::new(&e))?;
        // (openraft takes a higher term from an answer as from a message.)
        if let Some(why) = reply.as_ref().ok().and_then(refused) {
            let why = format!("its answer is not taken: {why}");
            self.say(format!("raft link{to} at {}: {why}", self.address));
            return Err(unreachable(&why).into());
        }
        self.said = None;
        reply.map_err(|e| RemoteError::new(self.target, e).into())
    }
}

type Rpc<A, E = kith_store::openraft::error::Infallible> = Result<A, RPCError<NodeId, BasicNode, RaftError<NodeId, E>>>;

impl RaftNetwork<TypeConfig> for Link {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Rpc<AppendEntriesResponse<NodeId>> {
        let own = rpc.vote.leader_id().term;
        let refused = |answer: &AppendEntriesResponse<NodeId>| match answer {
            AppendEntriesResponse::HigherVote(vote) => crate::terms::refused(own, vote),
            _ => None,
        };
        self.call("append", &rpc, option, refused).await
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        option: RPCOption,
    ) -> Rpc<InstallSnapshotResponse<NodeId>, InstallSnapshotError> {
        let own = rpc.vote.leader_id().term;
        let refused = |answer: &InstallSnapshotResponse<NodeId>| crate::terms::refused(own, &answer.vote);
        self.call("snapshot", &rpc, option, refused).await
    }

    async fn vote(&mut self, rpc: VoteRequest<NodeId>, option: RPCOption) -> Rpc<VoteResponse<NodeId>> {
        let own = rpc.vote.leader_id().term;
        let refused = |answer: &VoteResponse<NodeId>| crate::terms::refused(own, &answer.vote);
        self.call("vote", &rpc, option, refused).await
    }
}

/// What other nodes' Raft calls. A snapshot chunk is 3 MiB of bytes, each written as a number.
pub fn router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route("/v1/raft/append", post(append))
        .route("/v1/raft/vote", post(vote))
        .route("/v1/raft/snapshot", post(snapshot))
        .route("/v1/raft/write", post(write))
        .layer(DefaultBodyLimit::max(64 << 20))
        .with_state(shared)
}

type Answer<A, E = kith_store::openraft::error::Infallible> = Json<Result<A, RaftError<NodeId, E>>>;

/// Refuses a message whose term is not one to take, or that names a log position of a later term than its own
/// ([`crate::terms`]). But for one this log holds already: a cluster that took such an entry before this was
/// asked, and goes on, names it. (One that is behind and does not hold it, or has purged past it, is refused it.)
/// Not so the `commit`: such an entry, once committed, is the last that ever is.
///
/// A message with an older vote than this node's is openraft's to refuse. A leader that was just replaced sends
/// some, and its log may be the next leader's by then: nothing is wrong with it.
fn fits(
    shared: &Shared,
    vote: &Vote<NodeId>,
    commit: Option<LogId<NodeId>>,
    positions: impl IntoIterator<Item = Option<LogId<NodeId>>>,
) -> Result<(), (StatusCode, String)> {
    let held = shared.raft.metrics().borrow().vote;
    let why = crate::terms::refused(held.leader_id().term, vote).or_else(|| {
        if *vote < held {
            return None;
        }
        let past = crate::terms::past(vote, [commit]).next();
        let id = past.or_else(|| crate::terms::past(vote, positions).find(|id| !shared.local_log.holds(id)))?;
        let term = vote.leader_id().term;
        Some(format!(
            "it names the log position {id}, of a later term than its own, {term}. Once, that is a leader that was just \
             replaced; again and again, its sender is faulty or was taken"
        ))
    });
    let Some(why) = why else { return Ok(()) };
    crate::terms::say(&why);
    Err((StatusCode::FORBIDDEN, why))
}

/// Refuses a message that names an entry which is in no log with what this node has committed. openraft takes a
/// position at or below that for held without comparing, and a snapshot of a later leader for newer, wherever it
/// ends: the leader would count this node's word for what it does not hold, and this node go back behind what it
/// applied, and stop. (Of an older vote: as in [`fits`]. A replaced leader's log may end with what was never
/// committed.) Asked with the turn held, which no commit from a leader passes, until openraft has the message.
/// What is committed here, where it was compared.
async fn agrees(
    shared: &Shared,
    vote: &Vote<NodeId>,
    positions: impl IntoIterator<Item = Option<LogId<NodeId>>>,
) -> Result<Option<LogId<NodeId>>, (StatusCode, String)> {
    let failed = |e: String| (StatusCode::SERVICE_UNAVAILABLE, e);
    let held = shared
        .raft
        .with_raft_state(|raft| (*raft.vote_ref(), raft.committed))
        .await;
    let (held, committed) = held.map_err(|e| failed(e.to_string()))?;
    let Some(committed) = committed.filter(|_| *vote >= held) else {
        return Ok(None);
    };
    let positions = positions.into_iter().flatten();
    let told = shared.local_log.contradicts(committed, positions).map_err(failed)?;
    let Some(told) = told else { return Ok(Some(committed)) };
    let why = format!(
        "it names {}, and {} is committed here: a machine that led told the voters different things, or an old copy \
         of the store was put back beside a newer one. They cannot go on together, and a restart does not help: see \
         `When the voters cannot go on together` in the guide (docs/guide/cluster.md)",
        told.theirs, told.ours
    );
    crate::terms::say(&why);
    Err((StatusCode::CONFLICT, why))
}

/// How far a message that says `commit` is committed, and whose own entries go to `end`, may move what is committed
/// here, `ours`. By place, and only forward. openraft takes the lesser of `commit` and the greatest it accepted of
/// this leader, `end` among them, as [`LogId`]s are ordered, by leader first: with an entry of a later term than what
/// came after it (see [`fits`]) that may be behind `ours`, or ahead of `commit` or of `end`. What is given here is no
/// greater than `end`, so it is that lesser one itself. What is held back comes with a later message.
fn commits(
    ours: Option<LogId<NodeId>>,
    commit: Option<LogId<NodeId>>,
    end: Option<LogId<NodeId>>,
) -> Option<LogId<NodeId>> {
    let (commit, end) = (commit?, end?);
    let to = if end.index <= commit.index { end } else { commit };
    let on = ours.is_none_or(|ours| to.index > ours.index && to > ours);
    (on && to <= commit && to <= end).then_some(to)
}

/// Is a snapshot that ends with `end` of nothing this node lacks, where `committed` is? By place: openraft would
/// install one of a later leader wherever it ends.
fn covers(committed: Option<LogId<NodeId>>, end: Option<LogId<NodeId>>) -> bool {
    committed.is_some_and(|committed| end.is_none_or(|end| end.index <= committed.index))
}

async fn append(
    State(shared): State<Arc<Shared>>,
    Json(mut rpc): Json<AppendEntriesRequest<TypeConfig>>,
) -> Result<Answer<AppendEntriesResponse<NodeId>>, (StatusCode, String)> {
    use kith_store::PreviewError;
    // A prefix negotiation can clear the commit sent to Raft below.
    // The signing read still needs the leader's original position.
    let commit = rpc.leader_commit.map(|id| id.index);
    let payload = !rpc.entries.is_empty();
    let batch = if payload {
        Some(shared.replication.clone().lock_owned().await)
    } else {
        None
    };
    let turn = (batch, shared.append_turn.clone().lock_owned().await);
    let positions = || {
        let entries = rpc.entries.iter().map(|entry| Some(entry.log_id));
        [rpc.prev_log_id].into_iter().chain(entries)
    };
    fits(&shared, &rpc.vote, rpc.leader_commit, positions())?;
    let committed = agrees(&shared, &rpc.vote, positions().chain([rpc.leader_commit])).await?;
    rpc.leader_commit = commits(committed, rpc.leader_commit, positions().last().flatten());
    let mut missing = false;
    let mut repair = None;
    if payload {
        let preview = shared.store.lock().expect("nothing panics holding the store").preview(
            &shared.local_log,
            rpc.prev_log_id,
            &rpc.entries,
            &shared.entry_check,
        );
        match preview {
            Ok(true) => {}
            Ok(false) => {
                // Negotiate the prefix without admitting an unchecked configuration.
                missing = true;
                rpc.entries.clear();
                rpc.leader_commit = None;
            }
            Err(PreviewError::Backlog) => {
                return Err((StatusCode::SERVICE_UNAVAILABLE, PreviewError::Backlog.to_string()));
            }
            Err(PreviewError::Rejected(why)) => return Err((StatusCode::FORBIDDEN, why)),
            Err(PreviewError::Different(id)) => {
                // Preview already ruled out applied and durably committed entries.
                // Check the core too: its commit point may be ahead of storage.
                let committed = match shared.raft.with_raft_state(|s| s.committed).await {
                    Ok(point) => point,
                    Err(fatal) => return Ok(Json(Err(fatal.into()))),
                };
                if id.index == 0 || id.leader_id.term == 0 || committed.is_some_and(|c| c.index >= id.index) {
                    return Err((StatusCode::FORBIDDEN, PreviewError::Different(id).to_string()));
                }
                // OpenRaft compares IDs alone. Signal the mismatch locally with
                // the reserved initial term at this nonzero index. Its normal
                // prefix check validates the vote, rechecks the commit boundary,
                // and rolls back both log and effective membership together.
                // This call must neither append nor advance the commit point.
                repair = Some(id);
                rpc.prev_log_id = Some(kith_store::openraft::LogId::new(Default::default(), id.index));
                rpc.entries.clear();
                rpc.leader_commit = None;
            }
        }
    }
    let from = rpc.vote.leader_id().voted_for();
    let mut answer = if !payload {
        shared.raft.append_entries(rpc).await
    } else {
        // The peer can disconnect after dispatch. Keep the turn in the
        // operation until the log is stable enough for the next preview.
        let raft = shared.raft.clone();
        tokio::spawn(async move {
            let _turn = turn;
            raft.append_entries(rpc).await
        })
        .await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Raft append stopped".into()))?
    };
    if let Some(id) = repair {
        match answer {
            Ok(AppendEntriesResponse::Conflict) => eprintln!(
                "kithd: inconsistent Raft entry {} in term {}! Discarding the uncommitted suffix and requesting it again",
                id.index, id.leader_id.term
            ),
            // If it committed in the meantime the core left it alone.
            Ok(AppendEntriesResponse::Success | AppendEntriesResponse::PartialSuccess(_)) => {
                return Err((StatusCode::FORBIDDEN, PreviewError::Different(id).to_string()));
            }
            _ => {}
        }
    }
    if missing
        && matches!(
            answer,
            Ok(AppendEntriesResponse::Success | AppendEntriesResponse::PartialSuccess(_))
        )
    {
        answer = Ok(AppendEntriesResponse::Conflict);
    }
    let (leader, last) = {
        let m = shared.raft.metrics();
        let m = m.borrow();
        (m.current_leader, m.last_log_index.unwrap_or_default())
    };
    if accepts(&answer, from, leader) {
        shared.recovery.leader(leader, last);
        shared.recovery.contact(Instant::now(), commit, last);
    }
    Ok(Json(answer))
}

/// Is an append from `from` one this node takes from its leader now (`leader`)? Accepted (`Success`)
/// or refused for its log only (`Conflict`, still the leader talking); not an error, nor a higher
/// term's vote, and not one from a node that is not the leader this node follows.
pub(crate) fn accepts(
    answer: &Result<AppendEntriesResponse<NodeId>, RaftError<NodeId>>,
    from: Option<NodeId>,
    leader: Option<NodeId>,
) -> bool {
    matches!(
        answer,
        Ok(AppendEntriesResponse::Success | AppendEntriesResponse::Conflict)
    ) && from.is_some()
        && from == leader
}

/// How long a store may go without a sign from the cluster and still be taken as current: the
/// ADR's 5 s, and a margin (levels.rs looks again every second while the people's device is up).
pub const CURRENT: Duration = Duration::from_secs(10);

/// Is this node's store current? A single node is its own quorum. A leader is current while a
/// quorum acknowledged it within `CURRENT`. A follower is current while it took an append from its
/// leader within `CURRENT` and a majority of the voters (itself counted) was heard within it
/// (`majority`): a minority cut off with a stale leader is not. No leader known: not current.
pub(crate) fn current_by(
    solo: bool,
    me: NodeId,
    leader: Option<NodeId>,
    quorum_ack_ms: Option<u64>,
    leader_heard: Option<Instant>,
    majority: bool,
    now: Instant,
) -> bool {
    if solo {
        return true;
    }
    match leader {
        Some(leader) if leader == me => quorum_ack_ms.is_some_and(|ms| ms <= CURRENT.as_millis() as u64),
        Some(_) => majority && leader_heard.is_some_and(|at| now.saturating_duration_since(at) <= CURRENT),
        None => false,
    }
}

/// The name of the Node that is voter `id`, if exactly one Node carries it.
fn voter_name(shared: &Shared, id: NodeId) -> Option<String> {
    match voter(shared, id) {
        Found::One(name, _) => Some(name),
        Found::No | Found::Many => None,
    }
}

/// Is a majority of `voters` in `heard` (the voters heard within `CURRENT`, this node among them)?
pub(crate) fn majority_of(voters: usize, heard: usize) -> bool {
    heard > voters / 2
}

/// `current_by` for this node, from its raft metrics, the last append it took, and what the
/// members have heard within the window (`members.rs`: every node pings every node each 2 s, and
/// news relayed is as old as the first hearing).
pub fn current(shared: &Shared) -> bool {
    #[cfg(test)]
    if shared.lost_majority.load(std::sync::atomic::Ordering::SeqCst) {
        return false;
    }
    let metrics = shared.raft.metrics().borrow().clone();
    let voters: Vec<NodeId> = metrics.membership_config.membership().voter_ids().collect();
    let solo = voters == [metrics.id];
    let heard = shared.recovery.heard();
    let now = Instant::now();
    let reached = voters
        .iter()
        .filter(|&&voter| {
            voter == metrics.id
                || match voter_name(shared, voter) {
                    Some(name) => shared.members.lost_for(&name, now).is_some_and(|gone| gone <= CURRENT),
                    None => false,
                }
        })
        .count();
    current_by(
        solo,
        metrics.id,
        metrics.current_leader,
        metrics.millis_since_quorum_ack,
        heard,
        majority_of(voters.len(), reached),
        now,
    )
}

async fn vote(
    State(shared): State<Arc<Shared>>,
    Json(rpc): Json<VoteRequest<NodeId>>,
) -> Result<Answer<VoteResponse<NodeId>>, (StatusCode, String)> {
    // (What its log ends with is asked by nobody but this vote: nothing of it is kept.)
    fits(&shared, &rpc.vote, None, [])?;
    Ok(Json(shared.raft.vote(rpc).await))
}

/// [`fits`] and [`agrees`] for a snapshot that ends with `ends`: its last entry, and its membership's. Whether this
/// node has all of it. An entry of a later term than the sender's is let through where that is so, and else not, held
/// here or not: installed, it would be what is committed.
async fn installs(
    shared: &Shared,
    vote: &Vote<NodeId>,
    ends: [Option<LogId<NodeId>>; 2],
) -> Result<bool, (StatusCode, String)> {
    let covered = covers(agrees(shared, vote, [ends[0]]).await?, ends[0]);
    fits(shared, vote, ends[0].filter(|_| !covered), ends)?;
    Ok(covered)
}

async fn snapshot(
    State(shared): State<Arc<Shared>>,
    Json(rpc): Json<InstallSnapshotRequest<TypeConfig>>,
) -> Result<Answer<InstallSnapshotResponse<NodeId>, InstallSnapshotError>, (StatusCode, String)> {
    use kith_store::openraft::network::snapshot_transport::{Chunked, SnapshotTransport};
    let ends = [rpc.meta.last_log_id, *rpc.meta.last_membership.log_id()];
    // (Asked again once it is whole. This spares what is refused anyway from being received.)
    installs(&shared, &rpc.vote, ends).await?;
    let vote = match shared.raft.with_raft_state(|state| *state.vote_ref()).await {
        Ok(vote) => vote,
        Err(fatal) => return Ok(Json(Err(fatal.into()))),
    };
    if rpc.vote >= vote {
        let from = rpc.vote;
        // Use the usual OpenRaft streaming transport. Validate the completed file
        // before install_full_snapshot can publish its membership or retire the log.
        let received = {
            let mut streaming = shared.receiving.lock().await;
            Chunked::receive_snapshot(&mut *streaming, &shared.raft, rpc).await
        };
        match received {
            Err(e) => return Ok(Json(Err(e))),
            Ok(None) => {}
            Ok(Some(snapshot)) => {
                let turn = shared.replication.clone().lock_owned().await;
                shared
                    .store
                    .lock()
                    .expect("nothing panics holding the store")
                    .check_snapshot(&snapshot, &shared.entry_check)
                    .map_err(|why| (StatusCode::FORBIDDEN, why))?;
                // No append commits anything between this and the install.
                let appends = shared.append_turn.clone().lock_owned().await;
                // One that ends where this node is already is held. (openraft would go back to it, were its last
                // entry of a later term than what came after it here.)
                if installs(&shared, &from, ends).await? {
                    return Ok(Json(Ok(InstallSnapshotResponse { vote })));
                }
                let installed = tokio::spawn(async move {
                    let _turn = turn;
                    let mut install = pin!(shared.raft.install_full_snapshot(from, snapshot));
                    // The first poll hands it to openraft. What comes then is behind it, and heartbeats need not wait
                    // until it is installed.
                    let first = std::future::poll_fn(|cx| Poll::Ready(install.as_mut().poll(cx))).await;
                    drop(appends);
                    let result = match first {
                        Poll::Ready(result) => result,
                        Poll::Pending => install.await,
                    };
                    if result.is_ok() {
                        shared.recovery.installed();
                    }
                    result
                })
                .await
                .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Raft snapshot install stopped".into()))?;
                return Ok(Json(installed.map(Into::into).map_err(Into::into)));
            }
        }
    }
    Ok(Json(Ok(InstallSnapshotResponse { vote })))
}

/// The empty writes (the controller's barrier before it starts a unit) each worker last sent.
static BARRIERS: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());

/// Whether worker `name` may do a thing at `now` that it may do once `every`, `last` being
/// when each last did it.
fn due(last: &mut BTreeMap<String, Instant>, name: &str, now: Instant, every: Duration) -> bool {
    let soon = |at: &Instant| now.duration_since(*at) < every;
    if last.get(name).is_some_and(soon) {
        return false;
    }
    // (What is older holds nobody back: the map is as long as the workers of the last `every`.)
    last.retain(|_, at| soon(at));
    last.insert(name.to_string(), now);
    true
}

/// The most a worker's write may be. A report of 300 units, each with a long message and
/// notes, is 131 KiB (`worker_bound_is_several_times_an_honest_report`).
const WORKER_WRITE: usize = 1 << 20;
/// Writes a second a worker may send a control node, and how many at once after a rest. A
/// write counts one, and one more for each whole 64 KiB: so 640 KiB a second at the most.
const WORKER_RATE: f64 = 10.0;
const WORKER_BURST: f64 = 50.0;

/// How long a worker's write may take to send (its buffer is held meanwhile); a moment in
/// tests, which send one that never ends.
pub(crate) const BODY_PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 15 });

/// What a worker's write of `bytes` counts for against [`WORKER_RATE`].
fn cost(bytes: usize) -> f64 {
    1.0 + (bytes >> 16) as f64
}

/// `node`'s report of `statuses` as writes a worker may make: whole statuses, as many as fit
/// in half of [`WORKER_WRITE`] each. (One status larger than that is a write of its own, and
/// is refused for its size: the rest of the report still lands.)
pub(crate) fn in_parts(node: &str, statuses: Vec<(String, Option<serde_json::Value>)>) -> Vec<Command> {
    let mut parts: Vec<Vec<_>> = Vec::new();
    let mut size = 0;
    for status in statuses {
        let more = serde_json::to_vec(&status).map_or(0, |bytes| bytes.len());
        match parts.last_mut() {
            Some(part) if size + more <= WORKER_WRITE / 2 => part.push(status),
            _ => {
                parts.push(vec![status]);
                size = 0;
            }
        }
        size += more;
    }
    let report = |statuses| Command::Report {
        node: node.to_string(),
        statuses,
    };
    parts.into_iter().map(report).collect()
}

/// What each worker that wrote lately may still write: how much, and when that was counted;
/// and when the workers that may write their whole burst again were last let go.
#[derive(Default)]
struct Spent {
    buckets: BTreeMap<String, (f64, Instant)>,
    pruned: Option<Instant>,
}

static SPENT: Mutex<Spent> = Mutex::new(Spent {
    buckets: BTreeMap::new(),
    pruned: None,
});

/// Take `cost` from what worker `name` may write at `now`; or, taking nothing, how long until it may.
fn spend(spent: &mut Spent, name: &str, cost: f64, now: Instant) -> Result<(), Duration> {
    let has =
        |(left, at): &(f64, Instant)| (left + now.duration_since(*at).as_secs_f64() * WORKER_RATE).min(WORKER_BURST);
    let had = spent.buckets.get(name).map_or(WORKER_BURST, has);
    if had < cost {
        return Err(Duration::from_secs_f64((cost - had) / WORKER_RATE));
    }
    // (A worker that may write its whole burst again is as one that never wrote: the map is as
    // long as the workers of the last few seconds. Looked over every few seconds, not each write.)
    if spent
        .pruned
        .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(5))
    {
        spent.buckets.retain(|_, bucket| has(bucket) < WORKER_BURST);
        spent.pruned = Some(now);
    }
    spent.buckets.insert(name.to_string(), (had - cost, now));
    Ok(())
}

/// Take `cost` from what worker `name` may write; past its rate, the answer that says how long to wait.
fn over_rate(shared: &Shared, name: &str, cost: f64) -> Option<Response> {
    let mut spent = SPENT.lock().expect("nothing panics holding what workers spent");
    let wait = spend(&mut spent, name, cost, Instant::now()).err()?;
    drop(spent);
    let why = format!(
        "a worker writes at most {WORKER_RATE} times a second (a write counts once more for each 64 KiB), \
         and {name} wrote more: asked again in {} ms",
        wait.as_millis()
    );
    audit_throttled(shared, name, "rate", &why);
    Some(too_many(wait, why))
}

/// The refusals of a worker, of a kind, held to a line a minute in the audit log: when the
/// last was written, and how many have not been since.
type Said = BTreeMap<(String, &'static str), (Instant, u64)>;
static SAID: Mutex<Said> = Mutex::new(BTreeMap::new());

/// Does worker `name`'s refusal of `kind` at `now` open a minute in the audit log? If so, how
/// many of that kind were not written since the last that was.
fn throttled(said: &mut Said, name: &str, kind: &'static str, now: Instant) -> Option<u64> {
    let minute = Duration::from_secs(60);
    let key = (name.to_string(), kind);
    match said.get_mut(&key) {
        Some((at, unwritten)) if now.duration_since(*at) < minute => {
            *unwritten += 1;
            return None;
        }
        _ => {}
    }
    // (A minute with nothing unwritten has nothing left to say: the map is as long as the
    // workers refused in the last minute, and those with a count still to give.)
    said.retain(|_, (at, unwritten)| *unwritten > 0 || now.duration_since(*at) < minute);
    Some(said.insert(key, (now, 0)).map_or(0, |(_, unwritten)| unwritten))
}

/// Put the refused write of node `name` (a worker, or a control node) in the audit log.
fn audit(shared: &Shared, name: &str, why: String) {
    let who = crate::access::Caller::Node(name.to_string());
    shared
        .audit
        .record(&who, "POST", vec!["/v1/raft/write".into()], Err(why));
}

/// [`audit`] a refusal for the size or the rate of worker `name`'s write: a line a minute of
/// each kind, which says how many were not written since the last.
fn audit_throttled(shared: &Shared, name: &str, kind: &'static str, why: &str) {
    let unwritten = throttled(
        &mut SAID.lock().expect("nothing panics holding the refusals said"),
        name,
        kind,
        Instant::now(),
    );
    match unwritten {
        None => {}
        Some(0) => audit(shared, name, why.to_string()),
        // (First: the audit log cuts a long error short.)
        Some(n) => audit(shared, name, format!("{n} more not written since the last: {why}")),
    }
}

/// A worker's write past its rate: 429, and when to send it again (whole seconds, at least one).
fn too_many(wait: Duration, why: String) -> Response {
    let seconds = (wait.as_secs_f64().ceil() as u64).max(1);
    let wait = [(header::RETRY_AFTER, seconds.to_string())];
    (
        StatusCode::TOO_MANY_REQUESTS,
        wait,
        Json(serde_json::json!({ "error": why })),
    )
        .into_response()
}

/// How long a control node that answered 429 asks a write to wait (`Retry-After`): a second at least
/// (one that says none would be asked again at once, and again), a minute at most.
pub(crate) fn wait_of(reply: &reqwest::Response) -> Duration {
    let said = reply.headers().get(reqwest::header::RETRY_AFTER);
    let seconds = said.and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    Duration::from_secs(seconds.unwrap_or(1).clamp(1, 60))
}

/// What a worker's write becomes, held to what a worker may write (`crate::worker`):
/// `Ok(None)` for a barrier that comes too soon after its last (asked again in a moment).
/// The header by which a control node that passes a worker's write on says whose it is: the
/// leader holds it to that worker's list, not to the control node's (`held`).
pub(crate) const WORKER: &str = "x-kith-worker";

/// The header a node sends with its own signed entry: the index it had applied. The leader
/// admits the entry (`admitted`) on a store that has that index, so a write it would refuse is
/// refused before it is logged (T-1537).
pub(crate) const APPLIED: &str = "x-kith-applied";

/// Whether the leader admits the signed entry `command` before it is logged, as every node admits
/// it at its apply ([`access_sign::admit`], on this cluster's id). The store is first waited for,
/// bounded by [`PATIENCE`], to have the index the sender had applied ([`APPLIED`]). Then: the
/// certificate route's entry (`certificate`) is taken only on this check, so it is always made;
/// a node's own write is checked only where the store has that index. Any other is proposed as
/// before, and the apply decides, as a store that is behind would refuse a valid write.
async fn admit_before_logging(
    shared: &Shared,
    headers: &axum::http::HeaderMap,
    command: &mut Command,
    certificate: bool,
) -> Result<(), String> {
    let applied = headers
        .get(APPLIED)
        .and_then(|index| index.to_str().ok()?.parse::<u64>().ok());
    let caught_up = match applied {
        Some(index) => {
            let caught_up = shared.raft.wait(Some(PATIENCE));
            caught_up
                .applied_index_at_least(Some(index), "the sender's applied index")
                .await
                .is_ok()
        }
        None => false,
    };
    if !caught_up && !certificate {
        return Ok(());
    }
    let cluster = shared
        .cluster
        .as_ref()
        .ok_or("this kithd is not part of a cluster: nothing is signed for it")?;
    let id = pki::fingerprint(&cluster.me.ca)?;
    let leader = shared.raft.metrics().borrow().id;
    let state = shared.store.lock().expect("a handler panicked holding the store");
    // The sender cannot stamp a proposal. Check at the leader's time on the
    // caught-up store, then stamp again after waiting for the write turn.
    if let Command::Signed { proposed_at, .. } = command {
        *proposed_at = proposal_time(&state.store);
    }
    access_sign::admit(&state.store, &id, command, leader)
}

fn proposal_time(store: &kith_api::store::Store) -> Option<u64> {
    store.entry_time().map(|_| kith_api::store::now())
}

fn from_worker(shared: &Shared, name: &str, command: Command) -> Result<Option<Command>, String> {
    if matches!(&command, Command::Patch { statuses } if statuses.is_empty()) {
        let mut last = BARRIERS.lock().expect("nothing panics holding the barriers");
        return Ok(due(&mut last, name, Instant::now(), Duration::from_secs(1)).then_some(command));
    }
    let blobs = crate::blobs::dir(shared);
    let held = |blob: &str| blobs.join(blob).exists();
    let prefix = shared
        .cluster
        .as_ref()
        .map(|cluster| crate::mesh::prefix(&cluster.me.ca));
    let who = crate::worker::Worker {
        name,
        prefix,
        held: &held,
    };
    let state = shared.store.lock().expect("a handler panicked holding the store");
    crate::worker::checked(&state.store, &who, command).map(Some)
}

/// Is the node `name`, which sends a write, a worker? `None` where this node has no Node for it.
fn sender(store: &kith_api::store::Store, name: &str) -> Option<bool> {
    let node = store.get(&format!("Node/{name}"))?;
    Some(node.spec["trust"] == "worker")
}

/// The node a change came from.
fn sent_by(peer: &Peer) -> String {
    match &peer.subject {
        Some(pki::Subject::Node(node, ..)) => node.clone(),
        _ => "unknown".into(),
    }
}

/// Who signed a change a control node passed on (its signature for this node, as it came),
/// where that holds. Under `spec.signing: required` a node's word for whose write it is
/// (`who`) stands only with their signature; a change it sends as its own is its own.
fn signer(
    shared: &Shared,
    peer: &Peer,
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
    body: &[u8],
    who: Option<&Caller>,
) -> Result<Option<access_sign::Signed>, String> {
    let path = uri.path_and_query().map_or(uri.path(), |path| path.as_str());
    let asked = access_sign::Asked {
        method: "POST",
        path,
        body,
    };
    let header = headers
        .get(access_sign::SIGNED)
        .map(|header| header.to_str().unwrap_or_default());
    // (`who` is the Identity, as the node names it: not the node it came through. The local
    // socket is named too: unsigned, where `required`, it is refused, or any node could claim it.)
    let named = match who {
        Some(Caller::Admin) => Some(Caller::Admin),
        _ => who.and_then(Caller::identity).map(|name| Caller::Identity(name.into())),
    };
    access_sign::hop(shared, &sent_by(peer), header, &asked, named.as_ref(), true)
}

/// Held to the list of the control node `peer` that sent it, where no Identity or local socket
/// is named: its own write (`own_writes`), or a worker's that it passed on (`WORKER`), held to
/// the worker's list. `None`: asked again (a worker's rate). A refusal is audited by the node's
/// name and said on the console.
fn held(
    shared: &Shared,
    peer: &Peer,
    headers: &axum::http::HeaderMap,
    who: Option<&Caller>,
    command: Command,
) -> Result<Option<Command>, String> {
    let node = match &peer.subject {
        Some(pki::Subject::Node(node, ..)) if who.is_none() => node.clone(),
        _ => return Ok(Some(command)),
    };
    let checked = match headers.get(WORKER).map(|name| name.to_str().unwrap_or_default()) {
        Some(worker) => {
            let worker_now = {
                let state = shared.store.lock().expect("a handler panicked holding the store");
                sender(&state.store, worker) == Some(true)
            };
            match worker_now {
                true => from_worker(shared, worker, command),
                false => Err(format!("{WORKER} names {worker}, which is no worker here")),
            }
        }
        None => crate::own_writes::edge(shared, &node, command).map(Some),
    };
    checked.inspect_err(|why| {
        match headers.contains_key(WORKER) {
            true => eprintln!("kithd: refused a worker's write that {node} passed on: {why}"),
            false => eprintln!("kithd: refused a control node's own write: {node}: {why}"),
        }
        audit(shared, &node, why.clone());
    })
}

/// A change another node passes to the leader: the reply and where in the log it is. A
/// control node's is given to Raft as it comes; a worker's is held to its size, its rate
/// and its list first.
async fn write(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    body: Body,
) -> Response {
    let worker = match &peer.subject {
        Some(pki::Subject::Node(name, ..)) => {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            match sender(&state.store, name) {
                // No Node for it here (this node is behind, or was started to admit deleted
                // nodes): what it may write is not known, so it is asked again, not taken.
                None => return Json(None::<(Reply, u64)>).into_response(),
                Some(worker) => worker.then(|| name.clone()),
            }
        }
        _ => None,
    };
    let Some(name) = worker else {
        let Ok(bytes) = axum::body::to_bytes(body, 64 << 20).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let command: Command = match serde_json::from_slice(&bytes) {
            Ok(command) => command,
            Err(e) => return (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()).into_response(),
        };
        // The Identity a control node passes the write on for, if it says one: whose Roles
        // are asked again here, in the log's order (a node that says none is let write as itself).
        let who = match headers
            .get(access::FOR)
            .map(|name| name.to_str().ok().and_then(Caller::named))
        {
            None => None,
            Some(Some(Caller::Identity(name))) => Some(Caller::Via(sent_by(&peer), Box::new(Caller::Identity(name)))),
            // The local socket of the node it came through: an admin's write, not the node's own.
            Some(Some(Caller::Admin)) => Some(Caller::Admin),
            Some(_) => {
                let why = format!("{} names no Identity", access::FOR);
                return Json(Some((Err::<Done, _>(Error::Invalid(why)), 0u64))).into_response();
            }
        };
        // Decided only where the log is led: a node that no longer leads may be behind, and
        // sends it back to be passed to whichever does.
        let leads = {
            let metrics = shared.raft.metrics();
            let metrics = metrics.borrow();
            metrics.current_leader == Some(metrics.id)
        };
        if !leads {
            return Json(None::<(Reply, u64)>).into_response();
        }
        // The store's format is the leader's own to change (`tend_format`, where it leads): a
        // A format mark sent here is taken only as a no-op,
        // the barrier an older follower's relayed write waits for (T-0779): one whose format is below
        // the one its command came in at (`came_in`) is refused, whatever the mark. A signed entry is the leader's own
        // to write, from a signed request it checked (`Shared::write_as`): never taken from
        // another node, whoever the headers say it is for (T-0783).
        let why = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            let format = kith_store::format_of(&state.store);
            match command {
                // (Each mark and each format 6 command is held to the number it came in at: `came_in`
                // is the one place those numbers are, so a relayed mark cannot drift from them.)
                Command::Mark
                | Command::MarkSigned
                | Command::MarkChecked
                | Command::MarkTimed
                | Command::MarkGuarded
                | Command::MarkWitnessed
                | Command::MarkHooks
                | Command::MarkRegistration
                | Command::MarkDrain
                | Command::MarkFields
                    if format < kith_store::came_in(&command) =>
                {
                    Some("the store's format: only the leader changes it")
                }
                // (Nor these below format 8. An Install is the leader's own: `own_writes` refuses another's.)
                Command::Install { .. } | Command::DeleteNow { .. } if format < kith_store::came_in(&command) => {
                    Some("a Release's delete hooks need every member on format 8")
                }
                // (A volume delete is a format 6 entry: no member below 6 can read it.)
                Command::DeleteVolume { .. } if format < kith_store::came_in(&command) => {
                    Some("a volume delete needs every member on format 6")
                }
                // (A node's own write, signed by its key: every node checks it at apply.)
                Command::Signed { ref header, .. }
                    if who.is_none()
                        && kith_store::header(header)
                            .is_ok_and(|said| said.who.strip_prefix("node:") == Some(sent_by(&peer).as_str())) =>
                {
                    None
                }
                // (T-1438) The admin's certificate for a person's key, which a control node that does
                // not lead passed on: admitted below, before it is logged.
                Command::Signed { ref path, .. }
                    if who == Some(Caller::Admin) && access_sign::certificate_of(path).is_some() =>
                {
                    None
                }
                // (T-1844) The record of a copy of the CA, from the node that gives it, which holds the CA and
                // need not lead: admitted below too, before it is logged.
                Command::Signed { ref path, .. } if kith_api::ca_copy(path).is_some() => {
                    let from = sent_by(&peer);
                    let holds = state.store.get(&format!("Node/{from}")).and_then(|n| n.status.as_ref());
                    let holds = holds.is_some_and(|status| status["ca"] == true);
                    let its_own = who == Some(Caller::Admin) && kith_api::ca_copy(path) == Some(from.as_str());
                    (!(holds && its_own)).then_some(
                        "a copy of the CA's key: only the node that holds the CA gives one, on the admin's signature",
                    )
                }
                Command::Signed { .. } => {
                    Some("a signed entry: only the leader writes them, from the request it checked")
                }
                _ => None,
            }
        };
        if let Some(why) = why {
            let why = why.to_string();
            eprintln!("kithd: refused {}'s write: {why}", sent_by(&peer));
            audit(&shared, &sent_by(&peer), why.clone());
            return Json(Some((Err::<Done, _>(Error::Invalid(why)), 0u64))).into_response();
        }
        let mut command = match command {
            signed @ Command::Signed { .. } => signed,
            command => match held(&shared, &peer, &headers, who.as_ref(), command) {
                Ok(Some(command)) => command,
                Ok(None) => return Json(None::<(Reply, u64)>).into_response(),
                Err(why) => return Json(Some((Err::<Done, _>(Error::Invalid(why)), 0u64))).into_response(),
            },
        };
        // A signed entry is admitted here before it is logged, as every node admits it at its apply
        // (`admit_before_logging`). The certificate route's entry carries the admin's signature, which
        // that checks, so it is not checked again as a request here. So does that of a copy of the CA.
        let certificate = matches!(&command, Command::Signed { path, .. } if access_sign::made_where_asked(path));
        let admitted = match &mut command {
            entry @ Command::Signed { .. } => admit_before_logging(&shared, &headers, entry, certificate).await,
            _ => Ok(()),
        };
        if let Err(why) = admitted {
            let caller = who.clone().unwrap_or_else(|| Caller::Node(sent_by(&peer)));
            let why = format!("refused: a signed entry: {why}");
            shared
                .audit
                .record(&caller, "write", vec![uri.path().into()], Err(why.clone()));
            return Json(Some((Err::<Done, _>(Error::Invalid(why)), 0u64))).into_response();
        }
        let signed = match certificate {
            true => None,
            false => match signer(&shared, &peer, &headers, &uri, &bytes, who.as_ref()) {
                Ok(signed) => signed,
                Err(why) => {
                    let caller = who.clone().unwrap_or_else(|| Caller::Node(sent_by(&peer)));
                    shared
                        .audit
                        .record(&caller, "write", vec![uri.path().into()], Err(why.clone()));
                    return Json(Some((Err::<Done, _>(Error::Invalid(why)), 0u64))).into_response();
                }
            },
        };
        // On a task of its own: a sender that hangs up neither lets go of the turn while the
        // write is on its way nor stops it.
        let shared = shared.clone();
        let done = tokio::spawn(access_sign::within(signed, async move {
            let turn = shared.turn(&command, who.as_ref()).await?;
            let proposed = shared.proposal(command).map_err(Error::Invalid)?;
            if who.is_none() {
                shared.check_endpoint_report(&proposed).await?;
            }
            let (proposed, spilled) = crate::blobs::spill(&shared, proposed).await.map_err(Error::Invalid)?;
            let written = tokio::time::timeout(PATIENCE, shared.raft.client_write(proposed)).await;
            drop(turn);
            Ok(match written {
                Ok(Ok(written)) => Some((written.data.map(|done| spilled.told(done)), written.log_id.index)),
                _ => None,
            })
        }));
        return Json(match done.await {
            Ok(Ok(written)) => written,
            Ok(Err(refused)) => Some((Err::<Done, Error>(refused), 0u64)),
            Err(_) => None,
        })
        .into_response();
    };
    let refused = |why: String| Json(Some((Err::<Done, _>(Error::Invalid(why)), 0u64))).into_response();
    let too_large = |why: String| {
        audit_throttled(&shared, &name, "size", &why);
        refused(why)
    };
    let audited = |why: String| {
        audit(&shared, &name, why.clone());
        refused(why)
    };
    // Every write of a worker counts, refused or not, for the size it says it is (once, where
    // it says none), and past its rate it is not read.
    let most = WORKER_WRITE >> 10;
    let declared = headers.get(header::CONTENT_LENGTH);
    let declared = declared.and_then(|length| length.to_str().ok()?.parse::<u64>().ok());
    let charged = declared.map_or(1.0, |bytes| cost(bytes.min(WORKER_WRITE as u64) as usize));
    if let Some(wait) = over_rate(&shared, &name, charged) {
        return wait;
    }
    if let Some(bytes) = declared.filter(|bytes| *bytes > WORKER_WRITE as u64) {
        let said = bytes >> 10;
        return too_large(format!(
            "a worker's write is at most {most} KiB, and this one says it is {said} KiB"
        ));
    }
    // (Its buffer is held while it comes: a write that stalls is let go.)
    let read = tokio::time::timeout(BODY_PATIENCE, axum::body::to_bytes(body, WORKER_WRITE)).await;
    let bytes = match read {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            return too_large(format!(
                "a worker's write is at most {most} KiB, and this one was not read whole ({e})"
            ));
        }
        Err(_) => {
            let why = format!(
                "a worker's write was not sent in {} s, and is let go",
                BODY_PATIENCE.as_secs()
            );
            audit_throttled(&shared, &name, "slow", &why);
            return refused(why);
        }
    };
    // (What else it counts for, now that its size is known: one that did not say.)
    let more = cost(bytes.len()) - charged;
    if more > 0.0
        && let Some(wait) = over_rate(&shared, &name, more)
    {
        return wait;
    }
    let command: Command = match serde_json::from_slice(&bytes) {
        Ok(command) => command,
        Err(e) => return audited(format!("not a change: {e}")),
    };
    match from_worker(&shared, &name, command) {
        // (Through this node to whichever leads: a worker asks one control node.)
        Ok(Some(command)) => Json(passed(&shared, &name, command).await).into_response(),
        Ok(None) => Json(None::<(Reply, u64)>).into_response(),
        Err(why) => audited(why),
    }
}

/// A worker's change that was held to its list, made as this node's own: asked again
/// (`None`) while the store takes no change.
async fn passed(shared: &Shared, name: &str, command: Command) -> Option<(Reply, u64)> {
    // (Its name goes with it, so the leader holds it to this worker's list, not to ours.)
    let worker = Caller::Node(name.to_string());
    match shared.write_as(command, Some(&worker)).await.0 {
        Ok((done, index)) => Some((Ok(done), index)),
        Err(Error::Io(_)) => None,
        Err(refused) => Some((Err(refused), 0)),
    }
}

/// How long a change waits for a leader and a majority.
pub(crate) const PATIENCE: Duration = Duration::from_secs(10);

tokio::task_local! {
    /// Set while a node's own write is made (`Shared::submit_node`).
    static OWN: ();
    /// Set while a write is for this node's log only (`Shared::submit_node_here`): not passed on.
    static HERE: ();
}

/// What a write planned as the leader says when this node no longer leads (`submit_node_here`).
pub(crate) const NO_LONGER_LEADS: &str = "this node no longer leads";

/// Run `work` (a `submit_node_here`) as a write that is put in this node's log or not at all.
async fn here<F: std::future::Future>(work: F) -> F::Output {
    HERE.scope((), work).await
}

/// Run `work` (a `submit`, `write` or `write_at`) as this node's own write: signed by its key
/// under `spec.signing: required`, where callers sign (`own_writes`).
pub async fn as_node<F: std::future::Future>(work: F) -> F::Output {
    OWN.scope((), work).await
}

/// What an unavailable store says first (see [`unavailable`]).
const UNAVAILABLE: &str = "the store cannot take changes now";

/// An answer that the store cannot take a change now (no majority, or no leader to ask): the change may be
/// tried again.
pub(crate) fn unavailable(why: impl std::fmt::Display) -> Error {
    Error::Io(format!("{UNAVAILABLE}: {why}"))
}

/// Is `error` an [`unavailable`] answer.
pub(crate) fn is_unavailable(error: &Error) -> bool {
    matches!(error, Error::Io(why) if why.starts_with(UNAVAILABLE))
}

/// How often a write a module judged is judged again because another came first ([`Shared::judged`]):
/// more than there are likely to be at once on one resource.
const JUDGED_AGAIN: usize = 16;

impl Shared {
    /// Make a change to the store, on every node. Returns once this node has applied it.
    //
    // ponytail: a change whose answer is lost (the leader died after writing it, or was
    // too slow) is reported as failed although it may have happened, and a change that is
    // tried again here after such a loss can find its own first try: a delete then says
    // "not found", an apply that names a revision "conflict". Request ids kept in the
    // state machine are the fix when that matters.
    pub async fn submit(&self, command: Command) -> Result<Done, Error> {
        self.submit_as(command, None).await
    }

    /// [`Shared::submit`] for this node's own write of what only it makes (a Volume it
    /// provisions, a cron Job, an ACME secret, its own Node): signed by its key, where callers sign.
    pub async fn submit_node(&self, command: Command) -> Result<Done, Error> {
        self.submit_node_logged(command).await.0
    }

    /// [`Shared::submit_node`], and whether the change reached the log (`write_as`).
    pub async fn submit_node_logged(&self, command: Command) -> (Result<Done, Error>, bool) {
        as_node(self.submit_as_logged(command, None)).await
    }

    /// [`Shared::submit`] for `who`: an Identity's write is decided again where it is put in
    /// the log ([`Shared::turn`]).
    pub async fn submit_as(&self, command: Command, who: Option<&Caller>) -> Result<Done, Error> {
        self.submit_as_logged(command, who).await.0
    }

    /// [`Shared::submit_as`], and whether the change reached the log (`write_as`).
    pub async fn submit_as_logged(&self, command: Command, who: Option<&Caller>) -> (Result<Done, Error>, bool) {
        // What every writer is asked, a Release's, a Source's and a controller's too: these
        // are not rules of the API alone. (Asked of this node's store: of two writes at once
        // both can pass, and then each node's own rule decides, `pods::chosen`.)
        // A Rollback is asked of the revision it goes back to: what applying that revision takes, as a
        // plain rollback of a native kind did not ask before.
        let asked = match &command {
            Command::Apply { resources, .. } | Command::Install { resources, .. } => {
                let state = self.store.lock().expect("a handler panicked holding the store");
                self.asked_of(&state.store, resources)
            }
            Command::Rollback { key, to, .. } => {
                let state = self.store.lock().expect("a handler panicked holding the store");
                let was = state.store.history(key).ok().and_then(|history| {
                    history
                        .iter()
                        .find(|was| was.resource.metadata.revision == Some(*to))
                        .map(|was| was.resource.clone())
                });
                // (A rollback goes back to what applying that revision takes, which `api` asks of people:
                // the claims and hijacks are asked here of the revision, as they are of an Apply by hand.)
                was.map_or(Ok(()), |was| {
                    let resources = std::slice::from_ref(&was);
                    self.asked_of(&state.store, resources)
                        .and_then(|()| crate::releases::claims(&state.store, resources))
                        .and_then(|()| crate::kube::hijacks(&state.store, resources))
                })
            }
            Command::Delete { key } => {
                let state = self.store.lock().expect("a handler panicked holding the store");
                crate::blobs::deletable(&state.store, key)
            }
            _ => Ok(()),
        };
        if let Err(why) = asked {
            return (Err(Error::Invalid(why)), false);
        }
        let (done, logged) = self.write_as(command, who).await;
        (done.map(|(done, _)| done), logged)
    }

    /// What a write that puts `resources` in place is asked of the store, before it is put in the log
    /// (`submit_as_logged`), for every Apply: kithd's own writes too, so nothing here may refuse what
    /// the fetcher writes (`releases::claims` refuses a repository's Package by design: people's
    /// applies are asked that in `api::applied`).
    pub(crate) fn asked_of(
        &self,
        store: &kith_api::store::Store,
        resources: &[kith_api::Resource],
    ) -> Result<(), String> {
        crate::blobs::put_first(store, resources)
            .and_then(|()| crate::api::admissible(store, resources, crate::api::cluster_prefix(self)))
    }

    /// Stamp only the copy going to local Raft, after waiting our turn. A forwarded
    /// node write never gets to choose this time, even if the sender supplied one.
    /// What a command is proposed as: refused if it would store an object deeper than the log reads back
    /// ([`Command::check_depth`]), which is asked of every proposal, whichever way it came in.
    fn proposal(&self, mut command: Command) -> Result<Command, String> {
        command.check_depth()?;
        // (Asked again of what another node passed on: one that is not updated yet knows of no format.)
        let applied = command.applied();
        if !applied.is_empty() {
            let state = self.store.lock().expect("a handler panicked holding the store");
            kith_store::fields::known(&state.store, applied)?;
            drop(state);
            kith_store::fields::by_name(applied)?;
            applied.iter().try_for_each(kith_api::Resource::read_one_way)?;
        }
        if matches!(command, Command::Register { .. }) {
            return Err("a roaming registration needs the CA node's signature".into());
        }
        if matches!(command, Command::CaCopy { .. }) {
            return Err(access_sign::CA_COPY_UNSIGNED.into());
        }
        if let Command::Signed {
            proposed_at,
            header,
            path,
            body,
            command,
            ..
        } = &mut command
        {
            let state = self.store.lock().expect("a handler panicked holding the store");
            if kith_store::came_in(command) >= kith_store::REGISTRATION && !state.store.registering() {
                return Err("a roaming registration needs every member on format 9".into());
            }
            if matches!(**command, Command::CaCopy { .. })
                && kith_store::format_of(&state.store) < kith_store::came_in(command)
            {
                return Err("a copy of the CA's key needs every member on format 11".into());
            }
            access_sign::verifiable(&state.store, header, path, body, command)?;
            if let Some(cluster) = &self.cluster {
                crate::own_writes::check_issuance(&state.store, path, command, &cluster.me.ca)?;
            }
            *proposed_at = proposal_time(&state.store);
        }
        Ok(command)
    }

    /// Put `command` in the log here and nowhere else: whether it was (`false`: this node leads no
    /// more, and the next round says it as the leader then, or not). For what a node planned from
    /// its own view as the leader (the Services' IPv4 addresses): sent on to a new leader it would
    /// overwrite what that one, with a view of its own, gave.
    pub async fn write_here(&self, command: Command) -> Result<bool, String> {
        let command = self.proposal(command)?;
        match tokio::time::timeout(PATIENCE, self.raft.client_write(command)).await {
            Ok(Ok(written)) => written.data.map(|_| true).map_err(|e| e.to_string()),
            Ok(Err(RaftError::APIError(ClientWriteError::ForwardToLeader(_)))) => Ok(false),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("no majority in time".into()),
        }
    }

    /// [`Shared::submit_node`] for what this node planned as the leader: put in the log here and
    /// nowhere else. `Ok(false)`: this node leads no more, and nothing was written (a new leader
    /// must not take a plan made from this node's view of the store).
    pub async fn submit_node_here(&self, command: Command) -> Result<bool, Error> {
        self.submit_node_here_logged(command).await.0
    }

    /// [`Shared::submit_node_here`], and whether the change reached the log (`write_as`).
    pub async fn submit_node_here_logged(&self, command: Command) -> (Result<bool, Error>, bool) {
        let (done, logged) = as_node(here(self.submit_as_logged(command, None))).await;
        let done = match done {
            Ok(_) => Ok(true),
            Err(Error::Io(why)) if why == NO_LONGER_LEADS => Ok(false),
            Err(e) => Err(e),
        };
        (done, logged)
    }

    /// [`Shared::submit`] for the blob store's own Blobs: the bytes were just put.
    pub async fn write(&self, command: Command) -> Result<Done, Error> {
        self.write_at(command).await.map(|(done, _)| done)
    }

    /// [`Shared::write`] for `who`, as [`Shared::submit_as`] is: a Blob whose bytes someone just put.
    pub async fn write_for(&self, command: Command, who: &Caller) -> Result<Done, Error> {
        self.write_as(command, Some(who)).await.0.map(|(done, _)| done)
    }

    /// [`Shared::write`], and the index of the log the change is at: this node has applied it.
    pub async fn write_at(&self, command: Command) -> Result<(Done, u64), Error> {
        self.write_as(command, None).await.0
    }

    /// Leave to put `command` in the log here, to be held until it is in: decided again for
    /// an Identity, in the log's order with what changes access.
    ///
    /// A change to who may do what (a Role, a RoleBinding, an Identity, a KindDefinition, or a
    /// whole store) is put in the log by itself, nothing of an Identity's on its way beside it, and is applied
    /// here before its leave is given back. An Identity's write waits for what is in this
    /// node's log to be applied, and is asked about again on the store that makes: a Role taken
    /// away before it is in the log is a Role it no longer has. Everything else goes as it comes.
    /// Each wait is held to [`PATIENCE`]: past it the write is refused, to be tried again.
    /// An Identity's own access change is held to both: alone, and asked about again.
    //
    // ponytail: the leave is held until the change is applied, not only until it is in the log
    // (openraft 0.9 says nothing between): an Identity's write waits for it to be applied anyway.
    pub(crate) async fn turn(
        &self,
        command: &Command,
        who: Option<&Caller>,
    ) -> Result<Option<Box<dyn Send + '_>>, Error> {
        // Two nodes may both have seen the same idle Service. Only one can
        // record its start before the other checks the committed status.
        let order = crate::ingress::starting_order(command);
        // A lease or explicit advertisement changes the endpoint that
        // to_mesh copies between address and lan. Include forwarded node
        // writes, whose outer command is signed.
        let fields = match command {
            Command::Signed { command, .. } => command.as_ref(),
            plain => plain,
        };
        let endpoint = matches!(fields,Command::Patch {statuses} if statuses.iter().any(|(key,patch)|
            key.starts_with("Node/") && (patch.contains_key("address") || patch.contains_key("lan"))));
        let report = match fields {
            Command::Patch { statuses } if endpoint && statuses.len() == 1 && statuses[0].1.len() == 1 => {
                let (node, patch) = &statuses[0];
                Some((node, patch))
            }
            _ => None,
        };
        let alone = order.is_some() || changes_access(command) || endpoint;
        let caller = who.filter(|who| who.identity().is_some());
        if caller.is_none() && !alone {
            return Ok(None);
        }
        let asked = async {
            let held: Box<dyn Send + '_> = match alone {
                true => Box::new(self.order.write().await),
                false => Box::new(self.order.read().await),
            };
            if caller.is_some() || order.is_some() || report.is_some() {
                let last = self.raft.metrics().borrow().last_log_index;
                let wait = self.raft.wait(None);
                wait.applied_index_at_least(last, "check the previous write")
                    .await
                    .map_err(unavailable)?;
            }
            Ok(held)
        };
        let late = unavailable("an access change before this write is not applied yet; try again");
        let held = tokio::time::timeout(PATIENCE, asked).await.map_err(|_| late)??;
        if let Some((node, patch)) = report {
            let state = self.store.lock().expect("nothing panics holding the store");
            if let Some((field, _)) = state
                .store
                .get(node)
                .and_then(|resource| resource.status.as_ref())
                .and_then(crate::cluster::endpoint)
                && !patch.contains_key(field)
            {
                return Err(Error::Conflict(OTHER_ENDPOINT.into()));
            }
        }
        if let Some(service) = order {
            let leader = self.raft.metrics().borrow().current_leader;
            if let Some(leader) = leader {
                let state = self.store.lock().expect("a handler panicked holding the store");
                if crate::ingress::order_busy(&state.store, service, leader, kith_api::store::now()) {
                    return Err(Error::Conflict(format!("{service}: a certificate was just requested")));
                }
            }
        }
        let refused = caller.and_then(|caller| {
            let state = self.store.lock().expect("a handler panicked holding the store");
            crate::api::refused(&state.store, caller, command)
        });
        // The admin's key and whether callers sign, by the store as it is in this turn.
        let refused = refused.or_else(|| {
            let state = self.store.lock().expect("a handler panicked holding the store");
            access_sign::guard(&state.store, command, access_sign::by_admin()).err()
        });
        match refused {
            Some(why) => Err(Error::Invalid(why)),
            None => Ok(Some(held)),
        }
    }

    /// [`Shared::submit_as`] after the blobs: [`Shared::write_at`] for `who`, and whether the change
    /// reached the log. It did when the leader put it there, refused or not (the store's refusal is
    /// its answer, and the entry is in the log); it did not when it was turned away before that.
    async fn write_as(&self, command: Command, who: Option<&Caller>) -> (Result<(Done, u64), Error>, bool) {
        let mut logged = false;
        // What a module judges is written only over what it judged it against (`Shared::judged`): if
        // another write came between, it is judged again. (Not where the writer named a revision: a
        // conflict with that is their answer.)
        let custom = |resource: &kith_api::Resource| kith_api::kind(&resource.kind).is_none();
        let again = match &command {
            Command::Apply { resources, .. } | Command::Install { resources, .. } => {
                resources.iter().any(custom) && resources.iter().all(|resource| resource.metadata.revision.is_none())
            }
            Command::Rollback { key, .. } => kith_api::kind(key.split('/').next().unwrap_or_default()).is_none(),
            _ => false,
        };
        for _ in 0..if again { JUDGED_AGAIN } else { 0 } {
            let mut judged = false;
            let done = self.write_logged(command.clone(), who, &mut logged, &mut judged).await;
            if !(judged && matches!(done, Err(Error::Conflict(_)))) {
                return (done, logged);
            }
        }
        let done = self.write_logged(command, who, &mut logged, &mut false).await;
        (done, logged)
    }

    async fn write_logged(
        &self,
        command: Command,
        who: Option<&Caller>,
        logged: &mut bool,
        judged: &mut bool,
    ) -> Result<(Done, u64), Error> {
        // (Not what somebody signed: it is written as they signed it, which names no revision.)
        let relay = access_sign::current().and_then(|signed| Some((signed.header, signed.relay?)));
        let held = !relay.as_ref().is_some_and(|(_, relay)| relay.signs(&command));
        // Whoever applies, here is where a kind's admission module is asked.
        let command = match command {
            Command::Apply { resources, at } => {
                let resources = self.judged(resources, held).await?;
                *judged = resources.iter().any(|resource| resource.metadata.revision.is_some());
                Command::Apply { resources, at }
            }
            Command::Install {
                resources,
                at,
                release,
                record,
            } => {
                let resources = self.judged(resources, held).await?;
                *judged = resources.iter().any(|resource| resource.metadata.revision.is_some());
                Command::Install {
                    resources,
                    at,
                    release,
                    record,
                }
            }
            // (An entry that goes back names no revision it is judged over: what a module was asked about
            // goes in as the apply of that revision, which does.)
            Command::Rollback { key, to, at } => match self.restorable(&key, to, held).await? {
                Some(was) => {
                    *judged = true;
                    let resources = vec![was];
                    Command::Apply { resources, at }
                }
                None => Command::Rollback { key, to, at },
            },
            other => other,
        };
        // A worker that runs from a view has no Raft: the control node it follows is asked.
        let viewing = self.view.borrow().is_some();
        if viewing {
            return crate::view::write(self, &command).await;
        }
        // A signed request's change goes in the log as signed once every member checks that
        // (format 4; a format 3 kithd refuses every signed entry, and its store would part from
        // the others'): its header, method, path and body with it, which every node checks
        // before it applies the change (`access_sign::admit`). (Sent on to a leader, it is sent
        // bare.)
        let (checking, required) = {
            let state = self.store.lock().expect("a handler panicked holding the store");
            (state.store.checking(), access_sign::required(&state.store))
        };
        // A node's own write (`submit_node`) is signed by its key where callers sign, and goes
        // to the leader so (`own_writes`): signed afresh at each try below (a nonce is taken once,
        // and a try whose answer was lost may have taken it), and refused where it cannot be
        // signed (a bare Volume, Job or Secret is refused at apply).
        // Register always binds the first pin to the CA node's signature.
        let own = OWN.try_with(|_| ()).is_ok() && checking && (required || matches!(command, Command::Register { .. }));
        let own = self.cluster.as_ref().filter(|_| own);
        let plain = match relay {
            Some((header, relay)) if checking && relay.signs(&command) => Command::Signed {
                proposed_at: None,
                header,
                method: relay.method,
                path: relay.path,
                body: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &relay.body),
                command: Box::new(command.clone()),
            },
            _ => command.clone(),
        };
        let deadline = Instant::now() + PATIENCE;
        let mut refused = None;
        loop {
            let signed = own.map(|cluster| {
                let id = pki::fingerprint(&cluster.me.ca).ok();
                id.and_then(|id| crate::own_writes::sign(&cluster.me, &id, &command))
            });
            let own_signed = signed.is_some();
            let entry = match signed {
                Some(entry) => entry.ok_or_else(|| unavailable("this node cannot sign its own write"))?,
                None => plain.clone(),
            };
            let turn = self.turn(&command, who).await?;
            let proposed = self.proposal(entry.clone()).map_err(Error::Invalid)?;
            if HERE.try_with(|_| ()).is_ok() && OWN.try_with(|_| ()).is_ok() {
                self.check_endpoint_report(&proposed).await?;
            }
            // (A Package's big files are blobs in the entry the leader makes; `command` is what is sent on.)
            let (proposed, spilled) = crate::blobs::spill(self, proposed).await.map_err(Error::Invalid)?;
            let written = tokio::time::timeout(PATIENCE, self.raft.client_write(proposed)).await;
            // (Let go before the leader is asked: it holds its own.)
            drop(turn);
            let leader = match written {
                Ok(Ok(written)) => {
                    *logged = true;
                    return written.data.map(|done| (spilled.told(done), written.log_id.index));
                }
                Ok(Err(RaftError::APIError(ClientWriteError::ForwardToLeader(to)))) => {
                    // (Planned from this node's view as the leader: not sent on, nor waited for.)
                    if HERE.try_with(|_| ()).is_ok() {
                        return Err(Error::Io(NO_LONGER_LEADS.into()));
                    }
                    to.leader_id.zip(to.leader_node)
                }
                Ok(Err(e)) => return Err(unavailable(e)),
                Err(_) => return Err(no_majority(refused)),
            };
            if let Some((id, leader)) = leader {
                // (The certificate route's entry is passed on as signed, as a node's own write is: the
                // leader checks its signature. Any other route's is passed on as it came, below.)
                let as_signed =
                    own_signed || matches!(&entry, Command::Signed { path, .. } if access_sign::made_where_asked(path));
                match self
                    .forward(id, &leader, if as_signed { &entry } else { &command }, who)
                    .await
                {
                    Forward::Done(reply, index) => {
                        *logged = true;
                        return reply.map(|done| (done, index));
                    }
                    Forward::Failed(e) => return Err(e),
                    Forward::Again(why) => refused = why.or(refused),
                    Forward::Wait(wait, why) if Instant::now() + wait > deadline => return Err(rate_wait(&why)),
                    // (Waited already: asked again at once, and the deadline still ahead.)
                    Forward::Wait(wait, _) => {
                        tokio::time::sleep(wait).await;
                        continue;
                    }
                }
            }
            if Instant::now() > deadline {
                return Err(no_majority(refused));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// A returning node cannot wait for a local barrier: the leader
    /// may still be sending AppendEntries to the dead endpoint. Try the
    /// last known leader first, then the other pinned control nodes.
    /// The ordinary write route answers null on a non-leader.
    pub(crate) async fn report_endpoint(
        &self,
        field: &str,
        at: std::net::SocketAddr,
        round: usize,
    ) -> Result<(), Error> {
        let cluster = self.cluster.as_ref().ok_or_else(|| unavailable("no cluster"))?;
        let metrics = self.raft.metrics().borrow().clone();
        let leader = metrics.current_leader;
        let mut peers = {
            let state = self.store.lock().expect("nothing panics holding the store");
            let controls = state.store.list(Some("Node")).filter_map(|node| {
                let status = node.status.as_ref()?;
                let id = status["raftId"].as_str()?.parse::<NodeId>().ok()?;
                if id == metrics.id || node.spec["trust"] == "worker" || !status["certificate"].is_string() {
                    return None;
                }
                Some((id, BasicNode::new(status["address"].as_str()?)))
            });
            controls.collect::<Vec<_>>()
        };
        kith_sort::by_key(&mut peers, |(id, _)| (Some(*id) != leader, *id));
        if !peers.is_empty() {
            let offset = round % peers.len();
            peers.rotate_left(offset);
        }
        let local = leader == Some(metrics.id);
        let targets = local.then_some(None).into_iter().chain(peers.into_iter().map(Some));
        let mut reason = unavailable("no control node reported itself as leader");
        for target in targets {
            // The leader decides the field under the same turn as to_mesh.
            // Re-sign if its view differs. Never edit a signed command.
            for key in [field, if field == "lan" { "address" } else { "lan" }] {
                let patch = serde_json::Map::from_iter([(key.into(), at.to_string().into())]);
                let command = Command::Patch {
                    statuses: vec![(format!("Node/{}", cluster.me.name), patch)],
                };
                let result = if let Some((id, peer)) = &target {
                    match self.send_endpoint(cluster, *id, peer, &command).await {
                        Forward::Done(reply, _) => reply.map(drop),
                        Forward::Failed(e) => {
                            reason = e;
                            break;
                        }
                        Forward::Again(_) | Forward::Wait(..) => break,
                    }
                } else {
                    match self.submit_node_here(command).await {
                        Ok(false) => break,
                        result => result.map(drop),
                    }
                };
                match result {
                    Err(Error::Conflict(why)) if why == OTHER_ENDPOINT => reason = Error::Conflict(why),
                    Err(Error::Conflict(why)) if why == CURRENT_ENDPOINT => return Ok(()),
                    other => return other,
                }
            }
        }
        Err(reason)
    }

    /// Called under the endpoint turn, after proposal checks. A stale
    /// replica may agree with the report even though the leader does not.
    /// Only a quorum-confirmed read can answer in place of a write.
    async fn check_endpoint_report(&self, proposal: &Command) -> Result<(), Error> {
        let command = match proposal {
            Command::Signed { command, .. } => command.as_ref(),
            plain => plain,
        };
        let Command::Patch { statuses } = command else {
            return Ok(());
        };
        let [(node, patch)] = statuses.as_slice() else {
            return Ok(());
        };
        if patch.len() != 1
            || !node.starts_with("Node/")
            || !(patch.contains_key("address") || patch.contains_key("lan"))
        {
            return Ok(());
        }
        let matches = |store: &kith_api::store::Store| {
            let Some(status) = store.get(node).and_then(|resource| resource.status.as_ref()) else {
                return false;
            };
            crate::cluster::endpoint(status).is_some_and(|(field, _)| patch.get(field) == status.get(field))
        };
        if !matches(&self.store.lock().expect("nothing panics holding the store").store) {
            return Ok(());
        }
        if !matches!(
            tokio::time::timeout(PATIENCE, self.raft.ensure_linearizable()).await,
            Ok(Ok(_))
        ) {
            // Fall through to the normal write, including leader redirection.
            return Ok(());
        }
        let Some(cluster) = &self.cluster else { return Ok(()) };
        let id = pki::fingerprint(&cluster.me.ca).map_err(Error::Invalid)?;
        let leader = self.raft.metrics().borrow().id;
        let state = self.store.lock().expect("nothing panics holding the store");
        if matches(&state.store) {
            // Forwarded entries can defer admission until apply. Check
            // even those here. A conflict consumes no signature and makes
            // no claim that a new entry committed or a nonce was taken.
            access_sign::admit(&state.store, &id, proposal, leader).map_err(Error::Invalid)?;
            return Err(Error::Conflict(CURRENT_ENDPOINT.into()));
        }
        Ok(())
    }

    async fn send_endpoint(
        &self,
        cluster: &crate::cluster::Cluster,
        id: NodeId,
        peer: &BasicNode,
        command: &Command,
    ) -> Forward {
        let checking = self
            .store
            .lock()
            .expect("nothing panics holding the store")
            .store
            .checking();
        if checking {
            let Some(entry) = pki::fingerprint(&cluster.me.ca)
                .ok()
                .and_then(|ca| crate::own_writes::sign(&cluster.me, &ca, command))
            else {
                return Forward::Failed(unavailable("this node cannot sign its endpoint"));
            };
            let answer = self.forward_to(id, peer, &entry, None, false).await;
            if !matches!(&answer, Forward::Done(Err(e),_) if crate::cluster::endpoint_clock(e))
                || kith_store::required(&self.store.lock().expect("nothing panics holding the store").store)
            {
                return answer;
            }
        }
        // Only an open-signing clock refusal permits a retry without
        // the entry signature. The leader still checks the TLS member.
        self.forward_to(id, peer, command, None, false).await
    }

    /// The change, sent to the leader the store says is node `id`.
    //
    // The change may hold a Secret: it goes to the node the leader is by its Node, and to no
    // other at that address. A leader no Node names is not sent it; asking again waits for
    // the store to say.
    async fn forward(&self, id: NodeId, leader: &BasicNode, command: &Command, who: Option<&Caller>) -> Forward {
        self.forward_to(id, leader, command, who, true).await
    }

    async fn forward_to(
        &self,
        id: NodeId,
        leader: &BasicNode,
        command: &Command,
        who: Option<&Caller>,
        wait_for_apply: bool,
    ) -> Forward {
        let named = {
            let state = self.store.lock().expect("a handler panicked holding the store");
            let node = state.store.list(Some("Node")).find(|node| {
                let status = node.status.as_ref();
                status.is_some_and(|status| status["raftId"].as_str() == Some(&id.to_string()))
            });
            node.and_then(crate::view::Upstream::of)
        };
        let at = &leader.addr;
        let (Some(there), Some(cluster)) = (named, &self.cluster) else {
            return Forward::Again(Some(format!("no Node names the leader (raft id {id}) at {at}")));
        };
        let client = match cluster.to(&there) {
            Ok(client) if !at.is_empty() => client,
            Ok(_) => return Forward::Again(None),
            Err(e) => return Forward::Again(Some(e)),
        };
        // A signed apply, delete or rollback goes to the leader as it came (its method, path, body and
        // header), and the leader runs it as its own route would (its audit names that route): a
        // Command re-serialized would not be what was signed. `carries` checks the route matches.
        if let Some(relay) = access_sign::current().and_then(|signed| signed.relay)
            && relay.carries(command)
        {
            let url = format!("https://{at}{}", relay.path);
            let call = match command {
                Command::Delete { .. } | Command::DeleteVolume { .. } | Command::DeleteNow { .. } => client.delete(url),
                _ => client.post(url),
            }
            .header(access::FOR, relay.who.to_string())
            .header("content-type", "application/json")
            .body(relay.body.clone());
            return self.relayed(access_sign::pass_on(call), at, &relay).await;
        }
        // A signed request's change that is not carried is not sent on as this node's own write: the
        // leader would take it as none, with no signature checked there. (The barrier, an empty
        // Patch, is this node's own: `relayed`.)
        let barrier = matches!(command, Command::Patch { statuses } if statuses.is_empty());
        // (The certificate route's entry is the admin's signed entry, which the leader admits itself
        // (`admit_before_logging`): it is sent to the leader as an entry, not as the request.
        // So is that of a copy of the CA.)
        let certificate = matches!(command, Command::Signed { path, .. } if access_sign::made_where_asked(path));
        if access_sign::current().is_some() && !barrier && !certificate {
            let why = "refused: a signed request's change that is not passed on as it came (the route is \
                       not one the leader checks the signature of); send it to the leader directly";
            return Forward::Failed(Error::Invalid(why.into()));
        }
        let mut call = access_sign::pass_on(client.post(format!("https://{at}/v1/raft/write")));
        // The index this node had applied, with its own or the certificate's signed entry: the leader
        // admits it on a store that has that index (`admit_before_logging`, T-1537).
        if matches!(command, Command::Signed { .. }) {
            let applied = self.raft.metrics().borrow().last_applied.map(|id| id.index);
            if let Some(index) = applied {
                call = call.header(APPLIED, index.to_string());
            }
        }
        // Whose write it is, for the leader to decide again in the log's order (`write`): an
        // Identity's, the local socket's (an admin's), or a worker's that this node passed on.
        match who {
            Some(Caller::Admin) => call = call.header(access::FOR, "local socket"),
            Some(Caller::Node(worker)) => call = call.header(WORKER, worker.as_str()),
            _ => {
                if let Some(name) = who.and_then(Caller::identity) {
                    call = call.header(access::FOR, name);
                }
            }
        }
        match call.timeout(PATIENCE).json(command).send().await {
            // Only a worker is held to a rate (this one keeps the log, as a learner): it sends
            // the change again once the leader says it may, if that is before its deadline.
            Ok(reply) if reply.status() == reqwest::StatusCode::TOO_MANY_REQUESTS => {
                let wait = wait_of(&reply);
                Forward::Wait(wait, format!("the leader at {at} asked to wait {} s", wait.as_secs()))
            }
            Ok(reply) => {
                let status = reply.status();
                let said = reply.text().await.unwrap_or_default();
                let answer = answered(status, &said, at);
                if wait_for_apply && let Forward::Done(_, index) = &answer {
                    // What a client writes through this node, it can read from this node.
                    let caught_up = self.raft.wait(Some(PATIENCE));
                    let _ = caught_up.applied_index_at_least(Some(*index), "own write").await;
                }
                answer
            }
            // Never reached it (or refused it, which is the same to the change): nothing
            // happened, and asking again is safe.
            Err(e) if e.is_connect() => Forward::Again(Some(format!(
                "the leader at {at} was not reached: {}",
                crate::cluster::why(&e)
            ))),
            Err(e) => {
                let why = format!(
                    "the leader at {at} did not answer ({}); look before trying again",
                    crate::cluster::why(&e)
                );
                Forward::Failed(unavailable(why))
            }
        }
    }

    /// What the leader did with a signed write passed on as it came (`call`), as this node's
    /// reply, read as the route `relay` came by answers (`api.rs`: a delete a Resource, a rollback
    /// a Change, an apply its Changes). The leader's write is in the log before it answers: a
    /// `Mark` after it has the index this node waits for.
    async fn relayed(&self, call: reqwest::RequestBuilder, at: &str, relay: &access_sign::Relay) -> Forward {
        let route = relay.path.split('?').next().unwrap_or("");
        match call.timeout(PATIENCE).send().await {
            Ok(reply) if reply.status().is_success() => {
                let done = if relay.method == "DELETE" {
                    reply
                        .json::<kith_api::Resource>()
                        .await
                        .map(|r| Done::Deleted(Box::new(r)))
                } else if route.starts_with("/v1/rollback/") {
                    reply
                        .json::<kith_api::store::Change>()
                        .await
                        .map(|c| Done::Changes(vec![c]))
                } else {
                    reply.json::<Vec<kith_api::store::Change>>().await.map(Done::Changes)
                };
                let Ok(done) = done else {
                    let why = format!("the leader at {at} did not answer with the changes it made");
                    return Forward::Failed(unavailable(why));
                };
                // (An empty Patch: a write that changes nothing, which any node may send on.)
                let barrier = Command::Patch { statuses: vec![] };
                let index = match Box::pin(self.write_as(barrier, None)).await.0 {
                    Ok((_, index)) => index,
                    Err(e) => return Forward::Failed(e),
                };
                let caught_up = self.raft.wait(Some(PATIENCE));
                let _ = caught_up.applied_index_at_least(Some(index), "own write").await;
                Forward::Done(Ok(done), index)
            }
            // (The leader refused it: the error its status says, as its own route would answer.)
            Ok(reply) => {
                let status = reply.status();
                let said = reply.text().await.unwrap_or_default();
                Forward::Failed(refusal_of(status, &said))
            }
            // Never reached it: nothing happened, and asking again is safe.
            Err(e) if e.is_connect() => Forward::Again(Some(format!(
                "the leader at {at} was not reached: {}",
                crate::cluster::why(&e)
            ))),
            Err(e) => {
                let why = format!(
                    "the leader at {at} did not answer ({}); look before trying again",
                    crate::cluster::why(&e)
                );
                Forward::Failed(unavailable(why))
            }
        }
    }
}

/// Whether `command` can change who may do what: it is put in the log alone ([`Shared::turn`]).
/// An Apply, Delete or Rollback of an access kind, any Import, and a Signed entry's command.
/// A `Patch`, `Status` or `Report` only sets a status, never a spec, and what access reads is
/// spec; the few status fields it reads of a Node (address, ca, view) are the node's own, held
/// by layer 2 (`own_writes`). So those are not access writes.
pub(crate) fn changes_access(command: &Command) -> bool {
    let access = |kind: &str| {
        // (A KindDefinition says whether a kind is namespaced: which rule matches it. A
        // Cluster holds the admin's key, asked of in the same turn: `access_sign::guard`.)
        crate::own_writes::ACCESS_KINDS
            .iter()
            .any(|of| of.eq_ignore_ascii_case(kind))
    };
    let keyed = |key: &str| access(key.split('/').next().unwrap_or_default());
    match command {
        Command::Apply { resources, .. } | Command::Install { resources, .. } => {
            resources.iter().any(|resource| access(&resource.kind))
        }
        Command::Delete { key }
        | Command::DeleteVolume { key }
        | Command::DeleteNow { key }
        | Command::Rollback { key, .. } => keyed(key),
        Command::Import { .. } => true,
        Command::Signed { command, .. } => changes_access(command),
        Command::Status { .. }
        | Command::Patch { .. }
        | Command::Report { .. }
        | Command::Mark
        | Command::MarkSigned
        | Command::MarkChecked
        | Command::MarkTimed
        | Command::MarkGuarded
        | Command::MarkWitnessed
        | Command::MarkHooks
        | Command::MarkRegistration
        | Command::MarkDrain
        | Command::MarkFields
        | Command::CaCopy { .. }
        | Command::Register { .. } => false,
    }
}

const CURRENT_ENDPOINT: &str = "the leader already holds this LAN endpoint";
const OTHER_ENDPOINT: &str = "the leader needs the other LAN endpoint field";

/// What came of sending a change to the leader.
enum Forward {
    Done(Reply, u64),
    Failed(Error),
    /// Not sent, or not reached: ask again, and say why if it is still so at the deadline.
    Again(Option<String>),
    /// Refused for now (a worker that wrote too much): ask again after this long.
    Wait(Duration, String),
}

/// What a leader's answer (not a 429) to a forwarded write is: its reply and index; a refusal
/// of this node itself (401, 403: asking again gets the same, and the leader's words say why) at
/// once, and so a 413 (too large) or a 422 (not a Command), which the leader refuses for good; a
/// `null` (not the leader any more) asked again; and any other status (a 5xx) asked again, with the
/// leader, the status and its words as the reason, which the failure keeps.
fn answered(status: reqwest::StatusCode, said: &str, at: &str) -> Forward {
    if matches!(status.as_u16(), 401 | 403) {
        let words: String = words_of(said).chars().take(300).collect();
        return Forward::Failed(Error::Invalid(format!(
            "the leader at {at} refused ({status}): {words}"
        )));
    }
    // (Too large, or not a Command: the leader refuses these for good, so they are not asked again.)
    if matches!(status.as_u16(), 413 | 422) {
        return Forward::Failed(refusal_of(status, said));
    }
    if !status.is_success() {
        let words: String = words_of(said).chars().take(300).collect();
        return Forward::Again(Some(format!("the leader at {at} answered {status}: {words}")));
    }
    match serde_json::from_str::<Option<(Reply, u64)>>(said) {
        Ok(Some((reply, index))) => Forward::Done(reply, index),
        _ => Forward::Again(None),
    }
}

/// What a leader's answer says in words: the `error` of its `{"error": ...}` body (api.rs), or
/// the body as it is.
fn words_of(said: &str) -> String {
    serde_json::from_str::<serde_json::Value>(said)
        .ok()
        .and_then(|body| body["error"].as_str().map(str::to_owned))
        .unwrap_or_else(|| said.to_owned())
}

/// The error a leader's refusal of a passed-on write is, as its own route answers it (`api.rs`):
/// a 404 a NotFound, a 409 a Conflict, a 422 an Invalid, with the plain words. A 5xx is an Io,
/// which is not asked again: the leader may have made the change. 401 and 403 have no variant
/// of their own, so they are an Invalid with the words too.
fn refusal_of(status: reqwest::StatusCode, said: &str) -> Error {
    let words = words_of(said);
    // (A leader that says no words still says its status: an empty reason is no reason to a client.)
    let named = || format!("the leader answered {status}");
    match status.as_u16() {
        // (NotFound displays as "{what} not found", so the leader's words lose that ending. A
        // 404 without it is a leader that does not know the route (an older kithd in an update,
        // which answers with no words): not a missing resource, and not a final refusal: an Io,
        // which the client may ask again, and kithd does not.)
        404 => match words.strip_suffix(" not found") {
            Some(what) => Error::NotFound(what.to_owned()),
            None if words.is_empty() => Error::Io(named()),
            None => Error::Io(format!("{}: {words}", named())),
        },
        409 => Error::Conflict(if words.is_empty() { named() } else { words }),
        // (A 5xx may have made the change: the client looks before it tries again.)
        500..=599 if words.is_empty() => Error::Io(format!("{}; look before trying again", named())),
        500..=599 => Error::Io(words),
        _ => Error::Invalid(if words.is_empty() { named() } else { words }),
    }
}

/// The change was not taken in time; `refused` is why the last leader called was not reached.
fn no_majority(refused: Option<String>) -> Error {
    match refused {
        Some(why) => unavailable(format!("{NO_MAJORITY} (the last try: {why})")),
        None => unavailable(NO_MAJORITY),
    }
}

/// The change was not taken in time because this worker writes past its rate, not for want
/// of a leader: `why` is what the control node said.
fn rate_wait(why: &str) -> Error {
    unavailable(format!(
        "the control node asked this worker to wait: it wrote more than {WORKER_RATE} writes a second \
         (or more than its burst of {WORKER_BURST}) ({why})"
    ))
}

const NO_MAJORITY: &str = "no leader, or it did not hear from more than half of the voting nodes in time \
    (they have to be running); the change may still happen, so look before trying again";

/// Voters once the cluster has this many nodes; a single voter below that, since two
/// voters stop when either one does.
const VOTERS: usize = 3;
/// A voter out of contact this long gives its vote to a node that is there, if one is.
const LOST: Duration = Duration::from_secs(60);

/// On the leader, keep Raft's members the same as the `Node` resources: a new Node
/// starts receiving the store, a deleted one stops, and there are [`VOTERS`] voters when
/// there are that many nodes.
/// It also writes down which nodes are there (`state` in the Node's status).
pub async fn tend_members(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    let mut generation = shared.generation.subscribe();
    loop {
        tokio::select! {
            _ = generation.changed() => {}
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
            _ = stopping.changed() => return,
        }
        if let Err(e) = tend_once(&shared).await {
            eprintln!("kithd: changing the cluster's members: {e}");
        }
    }
}

/// The Raft id and address of every Node in `store` that has reported them and is sent the
/// store: not a worker that runs from a view (`status.view`, which a control node writes as
/// it sends the first, `view::serve`).
fn nodes_of(store: &kith_api::store::Store) -> BTreeMap<NodeId, BasicNode> {
    let member = |node: &kith_api::Resource| {
        let status = node.status.as_ref()?;
        if node.spec["trust"] == "worker" && status["view"] == true {
            return None;
        }
        let id = status["raftId"].as_str()?.parse().ok()?;
        Some((id, BasicNode::new(status["address"].as_str()?)))
    };
    crate::resource_index(store.list(Some("Node")).filter_map(member))
}

/// The sender's store format on every snapshot chunk. Until this header was
/// added, only the sender checked compatibility, so a missing header is valid.
const SNAPSHOT_FORMAT: &str = "x-kith-snapshot-format";

pub(crate) fn check_snapshot_format(
    headers: &axum::http::HeaderMap,
    reads: u32,
) -> Result<(), (StatusCode, &'static str)> {
    let mut numbers = headers.get_all(SNAPSHOT_FORMAT).iter();
    let Some(number) = numbers.next() else {
        return Ok(());
    };
    let invalid = (StatusCode::BAD_REQUEST, "invalid snapshot format number");
    if numbers.next().is_some() || !number.as_bytes().iter().all(u8::is_ascii_digit) {
        return Err(invalid);
    }
    let format = number
        .to_str()
        .ok()
        .and_then(|n| n.parse::<u32>().ok())
        .ok_or(invalid)?;
    if format == 0 {
        return Err(invalid);
    }
    if format > reads {
        return Err((
            StatusCode::CONFLICT,
            "snapshot needs a newer store format than this node accepts",
        ));
    }
    Ok(())
}

/// The header a node answers Raft's calls with: the newest store format its kithd reads.
pub(crate) const READS: &str = "x-kith-store";
/// What a node says it reads: this build's format, but on trial (its slot not yet good, so it may
/// fall back to a kithd that reads less) only the store's `current` one (T-0222). `current` is
/// asked for only on trial: off it no store lock is taken.
pub(crate) fn reads(current: impl FnOnce() -> u32, on_trial: bool) -> u32 {
    if on_trial { current() } else { kith_store::FORMAT }
}
/// What each member last answered with ([`READS`]; 1 where it said nothing, as a kithd from
/// before does), and when: heard by the links, so only the member itself can say it.
static HEARD: Mutex<BTreeMap<NodeId, (u32, Instant)>> = Mutex::new(BTreeMap::new());
fn heard(member: NodeId) -> Option<(u32, Instant)> {
    let heard = HEARD.lock().expect("nothing panics holding what was heard");
    heard.get(&member).copied()
}

/// A member not heard for this long is not known to read anything: it may have been put
/// back on an older kithd since.
const FRESH: Duration = Duration::from_secs(30);

/// Which of `members` (but `me`) are not known to read format `wanted`: not heard lately,
/// or heard saying less. While there is one the leader does not move the store to it
/// ([`Command::Mark`], [`Command::MarkSigned`], [`Command::MarkChecked`], [`Command::MarkTimed`]), which such a kithd
/// could not read.
fn not_reading(
    heard: &BTreeMap<NodeId, (u32, Instant)>,
    members: &BTreeSet<NodeId>,
    me: NodeId,
    now: Instant,
    wanted: u32,
) -> BTreeSet<NodeId> {
    let reads = |member: &NodeId| {
        let said = heard.get(member);
        said.is_some_and(|(format, at)| *format >= wanted && now.duration_since(*at) < FRESH)
    };
    let others = members.iter().filter(|member| **member != me);
    others.filter(|member| !reads(member)).copied().collect()
}

/// The mark that brings the store to format `wanted`: the one the store's own mapping says
/// (`came_in`), so the test that holds that mapping to FORMAT holds this too.
fn mark_for(wanted: u32) -> Option<Command> {
    [
        Command::Mark,
        Command::MarkSigned,
        Command::MarkChecked,
        Command::MarkTimed,
        Command::MarkGuarded,
        Command::MarkWitnessed,
        Command::MarkHooks,
        Command::MarkRegistration,
        Command::MarkDrain,
        Command::MarkFields,
    ]
    .into_iter()
    .find(|mark| kith_store::came_in(mark) == wanted)
}

/// On the leader, until the store is in this build's format: move it a format on once every
/// member's kithd reads that (marked, then keeping signers' nonces). On every node that
/// keeps the store, in a cluster or not: any may come to lead.
pub async fn tend_format(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    // (A worker that runs from a view keeps no store, and marks none.)
    if shared.view.borrow().is_some() {
        return;
    }
    let mut said = Vec::new();
    loop {
        let format = kith_store::format_of(&shared.store.lock().expect("nothing panics holding the store").store);
        if format >= kith_store::FORMAT {
            return;
        }
        match mark(&shared, &mut said, crate::os::on_trial()).await {
            // Each successful proposal has applied and released its turn.
            // Recheck membership, slot and support for the next format
            // immediately. Only a stalled upgrade needs the retry timer.
            Ok(true) => {
                if stopping.has_changed().unwrap_or(true) {
                    return;
                }
                tokio::task::yield_now().await;
                continue;
            }
            Ok(false) => {}
            Err(e) => eprintln!("kithd: {e}"),
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
            _ = stopping.changed() => return,
        }
    }
}

/// One look: where this node leads, move the store a format on, or say (in `said`, and in
/// the log when it changes) who is waited for. Not while this node's own slot is `on_trial`:
/// it may fall back to a kithd that cannot read the new format (T-0222).
async fn mark(shared: &Shared, said: &mut Vec<String>, on_trial: bool) -> Result<bool, String> {
    // Membership must be decided entirely before or entirely after the mark.
    // Re-read the leadership, members and format only once we have the turn.
    let _turn = tokio::time::timeout(PATIENCE, shared.order.write())
        .await
        .map_err(|_| "a membership or access change is still being ordered")?;
    let metrics = shared.raft.metrics().borrow().clone();
    if metrics.current_leader != Some(metrics.id) {
        return Ok(false);
    }
    if on_trial {
        let waiting = vec!["this node's own slot".to_string()];
        if *said != waiting {
            eprintln!(
                "kithd: the store stays in its format until this node's slot is marked good: a slot that fails before then falls back to a kithd that may not read the next one"
            );
            *said = waiting;
        }
        return Ok(false);
    }
    // The members, and the Nodes about to be: one that joined on an older kithd is waited for.
    let members = metrics.membership_config.membership().nodes().map(|(id, _)| *id);
    let members: BTreeSet<NodeId> = members.chain(nodes_of_store(shared).into_keys()).collect();
    let format = kith_store::format_of(&shared.store.lock().expect("nothing panics holding the store").store);
    // A mark may have been applied after tend_format read the previous format.
    if format >= kith_store::FORMAT {
        said.clear();
        return Ok(false);
    }
    let wanted = format + 1;
    let waiting = {
        let heard = HEARD.lock().expect("nothing panics holding what was heard");
        not_reading(&heard, &members, metrics.id, Instant::now(), wanted)
    };
    if waiting.is_empty() {
        // The mark that brings `wanted` is the one the store's own mapping says (`came_in`), so
        // the test that holds that mapping to FORMAT holds this too.
        // (A format with no mark is an error, not another format's mark: the store would stay
        // where it is while the leader waits for it to move.)
        let command = mark_for(wanted).ok_or_else(|| format!("no mark brings the store to format {wanted}"))?;
        let what = match wanted {
            2 => "when each resource was first made",
            3 => "the nonces of signed entries",
            4 => "signed requests as signed entries, every node checking them",
            5 => "leader proposal times on signed entries",
            6 => "the rules that guard a store's volumes and a node's own signed writes",
            7 => "signed access history and, under required signing, only the admin's signed voter changes",
            8 => "a Release's delete hooks, run before what it holds goes",
            9 => "a roaming Node and its initial status together",
            _ => "the rules for this store version",
        };
        // Stay on this leader. Forwarding to a new one would lose its turn.
        if !shared
            .write_here(command)
            .await
            .map_err(|e| format!("moving the store to format {wanted}: {e}"))?
        {
            return Ok(false);
        }
        eprintln!("kithd: the store keeps from now on {what} (format {wanted}: an older kithd does not read it)");
        return Ok(true);
    }
    let named = |id: &NodeId| match voter(shared, *id) {
        Found::One(name, _) => name,
        _ => format!("member {id}"),
    };
    let waiting: Vec<String> = waiting.iter().map(named).collect();
    if *said != waiting {
        let names = waiting.join(", ");
        eprintln!(
            "kithd: the store stays in format {format} until every member's kithd reads format {wanted}: {names} did not say so (down, or on an older kithd)"
        );
        *said = waiting;
    }
    Ok(false)
}

fn nodes_of_store(shared: &Shared) -> BTreeMap<NodeId, BasicNode> {
    nodes_of(&shared.store.lock().expect("nothing panics holding the store").store)
}

/// Every Node's name, key, the state its status gives, and its Raft id.
fn states_of(shared: &Shared) -> Vec<(String, String, Option<String>, Option<NodeId>)> {
    let store = shared.store.lock().expect("nothing panics holding the store");
    let state = |node: &kith_api::Resource| {
        let status = node.status.as_ref();
        let text = |field: &str| status.and_then(|status| status[field].as_str());
        let id = text("raftId").and_then(|id| id.parse().ok());
        (
            node.metadata.name.clone(),
            node.key(),
            text("state").map(str::to_string),
            id,
        )
    };
    store.store.list(Some("Node")).map(state).collect()
}

/// The next change to make, if any: one at a time, each seen in the metrics before the next.
/// `current` are the nodes that have (nearly) all of the log: only those may start to vote.
#[allow(clippy::too_many_arguments)]
fn next_change(
    me: NodeId,
    wanted: &BTreeMap<NodeId, BasicNode>,
    known: &BTreeMap<NodeId, BasicNode>,
    voters: &BTreeSet<NodeId>,
    current: &BTreeSet<NodeId>,
    lost: &BTreeSet<NodeId>,
    roaming: &BTreeSet<NodeId>,
    workers: &BTreeSet<NodeId>,
) -> Option<ChangeMembers<NodeId, BasicNode>> {
    let differ = |(id, node): &(&NodeId, &BasicNode)| known.get(id) != Some(node);
    let (changed, new): (BTreeMap<_, _>, BTreeMap<_, _>) = wanted
        .iter()
        .filter(differ)
        .map(|(id, node)| (*id, node.clone()))
        .partition(|(id, _)| known.contains_key(id));
    if !new.is_empty() {
        return Some(ChangeMembers::AddNodes(new));
    }
    if !changed.is_empty() {
        return Some(ChangeMembers::SetNodes(changed));
    }
    // The leader stays a voter, then those that already are, then by id; a voter that is
    // lost comes last, so it votes on only while nobody is there to take its place. A node that
    // is not receiving the store (down, or it gave an address nobody can reach) must not
    // become a voter: with two such voters of three, nothing could be agreed again.
    // A node that roams (a laptop) is as good as lost for this: it votes only if it leads
    // or nobody else can, and the cluster is as large as the nodes that stay.
    // A worker (`spec.trust`) never votes, whoever else there is: it is not counted, and one
    // that votes (it was a control node until now, the leader even) stops.
    let may = |id: &&NodeId| !workers.contains(id);
    let staying = wanted.keys().filter(may).filter(|id| !roaming.contains(id)).count();
    // (Never fewer voters because a node was said to roam: those that vote go on, last in line.)
    let enough = staying >= VOTERS || voters.iter().filter(may).count() >= VOTERS;
    let target = if wanted.keys().filter(may).count() >= VOTERS && enough {
        VOTERS
    } else {
        1
    };
    let there = |id: &&NodeId| !lost.contains(id) && !roaming.contains(id);
    let by_preference = [me]
        .into_iter()
        .chain(voters.iter().filter(there).copied())
        .chain(current.iter().filter(there).copied())
        .chain(voters.iter().copied());
    let mut next = BTreeSet::new();
    for id in by_preference.filter(|id| (*id == me || wanted.contains_key(id)) && may(&id)) {
        if next.len() < target {
            next.insert(id);
        }
    }
    // Not from one voter to two while the third is not ready: two stop when either does.
    // (And never to no voter: a cluster of workers alone goes on as it is. The API refuses to
    // make the last control node one.)
    let waiting = voters.len() == 1 && next.len() == 2 || next.is_empty();
    if next != *voters && !waiting {
        return Some(ChangeMembers::ReplaceAllVoters(next));
    }
    let gone: BTreeSet<NodeId> = known
        .keys()
        .filter(|id| **id != me && !wanted.contains_key(id))
        .copied()
        .collect();
    (!gone.is_empty()).then_some(ChangeMembers::RemoveNodes(gone))
}

/// Seconds since a WireGuard handshake that count as fresh: a node is moved to the mesh only on
/// one this young (WireGuard makes a new one every two minutes while traffic flows, and a session
/// dies at three). A moved node is taken back to its LAN address when its handshake is older
/// than twice this, or there is none once `to_mesh` has had that long to see one.
const SHOOK: u64 = 180;

/// The status patches that move a node's `address` to its mesh address (the one its name gives
/// in the cluster's `prefix`, not the one its status says), so Raft and the node API ride the
/// mesh, and that take it back to its `lan` address when it can no longer be called there.
///
/// A node that joined over the LAN stays there until it says it serves the API on the mesh
/// (`status.mesh.api`) and `me` has a fresh handshake with it (`shook`: seconds since the last
/// one, by node name; `me`'s own is its freshest with any other). A moved node goes back when
/// it stops saying it (it restarted without `--mesh`, or with a `--listen` of its own) or the
/// handshake is stale; with `settled` false (this leader has only just begun to look) a missing
/// handshake is not yet taken for a stale one. Workers and nodes with no mesh key are left where
/// they are and do not hold the others back; but `me` stays on the LAN while one of the nodes
/// that take part in Raft has no key, for that one could not call it on the mesh. Said again each
/// look, never a heartbeat: what is where it should be is not listed.
fn to_mesh(
    store: &kith_api::store::Store,
    prefix: std::net::Ipv6Addr,
    me: &str,
    shook: &BTreeMap<&str, u64>,
    settled: bool,
) -> Vec<(String, serde_json::Map<String, serde_json::Value>)> {
    let keyed = |node: &kith_api::Resource| {
        node.status
            .as_ref()
            .is_some_and(|status| status["mesh"]["key"].is_string())
    };
    let in_raft = |node: &&kith_api::Resource| node.spec["trust"] != "worker";
    let all_keyed = store.list(Some("Node")).filter(in_raft).all(keyed);
    let freshest = shook.values().copied().min();
    let patch = |fields: [(&str, serde_json::Value); 2]| {
        serde_json::Map::from_iter(fields.map(|(field, value)| (field.to_string(), value)))
    };
    let moved = |node: &kith_api::Resource| {
        let name = node.metadata.name.as_str();
        let status = node.status.as_ref()?;
        if !in_raft(&node) || !keyed(node) {
            return None;
        }
        let old: std::net::SocketAddr = status["address"].as_str()?.parse().ok()?;
        let ago = if name == me { freshest } else { shook.get(name).copied() };
        let api = status["mesh"]["api"] == true;
        let at = kith_mesh::node_address(prefix, name);
        let new = std::net::SocketAddr::new(at.into(), old.port());
        if old == new {
            // Back where it was seen from, when the mesh is no way to it now.
            let lan: std::net::SocketAddr = status["lan"].as_str()?.parse().ok()?;
            let stale = ago.map_or(settled, |ago| ago > 2 * SHOOK);
            let back = [("address", lan.to_string().into()), ("lan", serde_json::Value::Null)];
            return (!api || stale).then(|| (node.key(), patch(back)));
        }
        let ready = api && ago.is_some_and(|ago| ago <= SHOOK) && (name != me || all_keyed);
        // (`lan`: where it was seen from: WireGuard's endpoint and the ingress DNS answers go on using it.)
        let there = [("address", new.to_string().into()), ("lan", old.to_string().into())];
        ready.then(|| (node.key(), patch(there)))
    };
    store.list(Some("Node")).filter_map(moved).collect()
}

async fn tend_once(shared: &Shared) -> Result<(), String> {
    let metrics = shared.raft.metrics().borrow().clone();
    if metrics.current_leader != Some(metrics.id) {
        return Ok(());
    }
    // Which nodes are there: written down when it changes, never as a heartbeat.
    let now = Instant::now();
    let (wanted, mut statuses, mut lost) = (nodes_of_store(shared), Vec::new(), BTreeSet::new());
    for (name, key, state, id) in states_of(shared) {
        // Too early to say: what is written stays.
        let Some(gone) = shared.members.lost_for(&name, now) else {
            continue;
        };
        let is = if gone >= crate::members::GRACE {
            "unreachable"
        } else {
            "ready"
        };
        if state.as_deref() != Some(is) {
            statuses.push((key, serde_json::Map::from_iter([("state".to_string(), is.into())])));
        }
        if let Some(id) = id.filter(|_| gone >= LOST) {
            lost.insert(id);
        }
    }
    // An address update in flight can make a mesh switch stale before
    // it reaches Raft. If busy, check the routes on the next tick. Hold
    // the turn through apply only when a route actually has to change.
    let mut switching = None;
    if let Some(cluster) = &shared.cluster {
        let prefix = crate::mesh::prefix(&cluster.me.ca);
        // (Handshakes with the nodes this one calls: it is for it to say it can reach a node there.)
        let paths = shared.mesh.lock().expect("nothing panics holding the mesh").clone();
        let shook = paths.as_array().into_iter().flatten();
        let shook = shook.filter_map(|path| Some((path["node"].as_str()?, path["handshake"].as_u64()?)));
        let shook = crate::resource_index(shook);
        // (The mesh's own look comes a few seconds after the start: no handshake is not yet a stale one.)
        static LOOKING_SINCE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let settled = LOOKING_SINCE.get_or_init(Instant::now).elapsed().as_secs() >= 2 * SHOOK;
        if let Ok(turn) = shared.order.try_write() {
            let store = shared.store.lock().expect("nothing panics holding the store");
            let moves = to_mesh(&store.store, prefix, &cluster.me.name, &shook, settled);
            if !moves.is_empty() {
                switching = Some(turn);
                statuses.extend(moves);
            }
        }
    }
    if !statuses.is_empty() {
        // Put here, never forwarded: a forward that finds a new leader reaches it as this node's own
        // write, which it refuses for another node's Node (own_writes.rs). Not if leadership has
        // moved: the next tick says it, as the leader then.
        let patch = Command::Patch { statuses };
        patch
            .check_depth()
            .map_err(|why| format!("writing down which nodes are there: {why}"))?;
        let written = tokio::time::timeout(PATIENCE, shared.raft.client_write(patch)).await;
        match written {
            Ok(Ok(written)) => written
                .data
                .map(drop)
                .map_err(|e| format!("writing down which nodes are there: {e}"))?,
            Ok(Err(RaftError::APIError(ClientWriteError::ForwardToLeader(_)))) => {}
            Ok(Err(e)) => return Err(format!("writing down which nodes are there: {e}")),
            Err(_) => return Err("writing down which nodes are there: no majority in time".into()),
        }
    }
    drop(switching);
    let membership = metrics.membership_config.membership();
    let known: BTreeMap<NodeId, BasicNode> =
        crate::resource_index(membership.nodes().map(|(id, node)| (*id, node.clone())));
    let voters: BTreeSet<NodeId> = membership.voter_ids().collect();
    // Within a hundred changes of the leader's log counts as having it.
    let last = metrics.last_log_index.unwrap_or(0);
    let has_it =
        |matched: &Option<kith_store::openraft::LogId<NodeId>>| matched.is_some_and(|log| log.index + 100 >= last);
    let replication = metrics.replication.iter().flatten();
    let current: BTreeSet<NodeId> = replication
        .filter(|(_, matched)| has_it(matched))
        .map(|(id, _)| *id)
        .collect();
    let roaming: BTreeSet<NodeId> = {
        let store = shared.store.lock().expect("nothing panics holding the store");
        let roams = |node: &&kith_api::Resource| node.spec["roaming"] == true;
        let id = |node: &kith_api::Resource| node.status.as_ref()?["raftId"].as_str()?.parse().ok();
        store.store.list(Some("Node")).filter(roams).filter_map(id).collect()
    };
    let workers: BTreeSet<NodeId> = {
        let store = shared.store.lock().expect("nothing panics holding the store");
        let id = |node: &kith_api::Resource| node.status.as_ref()?["raftId"].as_str()?.parse().ok();
        let nodes = store.store.list(Some("Node"));
        nodes
            .filter(|node| node.spec["trust"] == "worker")
            .filter_map(id)
            .collect()
    };
    let decide = |there: &BTreeSet<NodeId>| {
        let proposed = next_change(metrics.id, &wanted, &known, &voters, there, &lost, &roaming, &workers);
        let approved = shared
            .store
            .lock()
            .expect("nothing panics holding the store")
            .voter_policy();
        membership_change(
            proposed,
            approved,
            membership.get_joint_config(),
            &wanted,
            there,
            &workers,
            metrics.id,
        )
    };
    let Some(mut change) = decide(&current) else {
        return Ok(());
    };
    // Having the log says a node was there, not that it is: ask the ones about to vote.
    if let ChangeMembers::ReplaceAllVoters(next) = &change {
        let mut there = current.clone();
        for id in next.difference(&voters) {
            // (The candidate and no other: the Node it is in the store, or its name alone.)
            let address = wanted.get(id).map_or("", |node| node.addr.as_str());
            if !answers(shared, *id, address).await {
                there.remove(id);
            }
        }
        match decide(&there) {
            Some(with_those_there) => change = with_those_there,
            None => return Ok(()),
        }
    }
    // An admin apply can arrive while candidates answer. Decide the actual
    // step again in proposal order and keep that turn across the joint change.
    let _turn = if let ChangeMembers::ReplaceAllVoters(goal) = &change {
        let held = tokio::time::timeout(PATIENCE, shared.order.write())
            .await
            .map_err(|_| "an access change is still being ordered")?;
        let last = shared.raft.metrics().borrow().last_log_index;
        shared
            .raft
            .wait(Some(PATIENCE))
            .applied_index_at_least(last, "membership decision")
            .await
            .map_err(|e| e.to_string())?;
        {
            let current = shared.raft.metrics().borrow().clone();
            if current.current_leader != Some(metrics.id) || current.membership_config != metrics.membership_config {
                return Ok(());
            }
            let state = shared.store.lock().expect("nothing panics holding the store");
            let configs = membership.get_joint_config();
            if configs.contains(goal) {
                state.allow_voters(std::slice::from_ref(goal))?;
            } else if let Some(from) = configs.last() {
                state.allow_voters(&[from.clone(), goal.clone()])?;
            } else {
                return Err("no voters in the current membership".into());
            }
        }
        Some(held)
    } else {
        None
    };
    eprintln!("kithd: cluster members: {change:?}");
    // Voters that stop being voters keep receiving the store until their Node is deleted.
    let changing = shared.raft.change_membership(change, true);
    match tokio::time::timeout(PATIENCE, changing).await {
        Ok(changed) => changed.map(drop).map_err(|e| e.to_string()),
        Err(_) => Err("not agreed on in time: too few of the voting nodes answer".into()),
    }
}

/// Leave learner and address maintenance automatic. Under required signing a
/// proposed change of voters must be the entire signed set, even after probing.
fn membership_change(
    proposed: Option<ChangeMembers<NodeId, BasicNode>>,
    approved: Option<BTreeSet<NodeId>>,
    configs: &[BTreeSet<NodeId>],
    wanted: &BTreeMap<NodeId, BasicNode>,
    current: &BTreeSet<NodeId>,
    workers: &BTreeSet<NodeId>,
    me: NodeId,
) -> Option<ChangeMembers<NodeId, BasicNode>> {
    let Some(approved) = approved else {
        return proposed;
    };
    if matches!(proposed, Some(ChangeMembers::AddNodes(_) | ChangeMembers::SetNodes(_))) {
        return proposed;
    }
    // Complete an admitted joint configuration even if the latest signed
    // decision is empty, different, or equal to the union of the two sets.
    if let [_, next] = configs {
        return Some(ChangeMembers::ReplaceAllVoters(next.clone()));
    }
    let [voters] = configs else { return None };
    if !approved.is_empty()
        && approved != *voters
        && approved.is_disjoint(workers)
        && approved
            .iter()
            .all(|id| wanted.contains_key(id) && (*id == me || current.contains(id)))
    {
        return Some(ChangeMembers::ReplaceAllVoters(approved));
    }
    match proposed {
        Some(ChangeMembers::RemoveNodes(mut ids)) => {
            ids.retain(|id| !voters.contains(id));
            (!ids.is_empty()).then_some(ChangeMembers::RemoveNodes(ids))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_commits_as_far_as_it_reaches_and_never_back() {
        let at = |term: u64, index: u64| Some(LogId::new(kith_store::openraft::CommittedLeaderId::new(term, 1), index));
        // (An entry at 6 of a much later term than those after it.)
        let past = at(1 << 62, 6);
        for (what, ours, commit, end, to) in [
            ("all of it", at(3, 5), at(3, 8), at(3, 8), at(3, 8)),
            ("up to where it reaches", at(3, 5), at(3, 12), at(3, 8), at(3, 8)),
            ("up to where the leader is", at(3, 5), at(3, 7), at(3, 9), at(3, 7)),
            ("the first", None, at(3, 7), at(3, 9), at(3, 7)),
            ("nothing new", at(3, 8), at(3, 8), at(3, 8), None),
            ("a new leader that is behind", at(3, 8), at(3, 6), at(4, 9), None),
            ("it says nothing", at(3, 5), None, at(3, 8), None),
            ("it reaches nothing", at(3, 5), at(3, 8), None, None),
            ("back to the entry", at(3, 8), past, past, None),
            (
                "back to it, by where it reaches",
                at(3, 8),
                at((1 << 62) + 1, 12),
                past,
                None,
            ),
            (
                "past the end of a log that ends with it",
                at(3, 5),
                at(3, 12),
                past,
                None,
            ),
            (
                "the entry, by a message that goes on after it",
                at(3, 5),
                past,
                at(3, 9),
                None,
            ),
            ("on from it, of an earlier term", past, at(3, 9), at(3, 9), None),
            (
                "on from it, of a later",
                past,
                at((1 << 62) + 1, 9),
                at((1 << 62) + 1, 9),
                at((1 << 62) + 1, 9),
            ),
        ] {
            assert_eq!(commits(ours, commit, end), to, "{what}");
        }
    }

    /// Every small order, with an entry of a much later term among them (2^62): what openraft 0.9.26 makes of what
    /// [`commits`] gives it. It keeps the greatest it `accepted` of this leader, and commits the lesser of that and
    /// what it is given, where that is greater than what it has.
    #[test]
    fn in_every_small_order_a_message_commits_no_further_than_it_says_and_never_back() {
        type Id = Option<LogId<NodeId>>;
        let at = |term: u64, index: u64| Some(LogId::new(kith_store::openraft::CommittedLeaderId::new(term, 1), index));
        let ids: Vec<Id> = [1, 3, 1 << 62]
            .into_iter()
            .flat_map(|term| (1..=4).map(move |index| at(term, index)))
            .chain([None])
            .collect();
        let place = |id: Id| id.map_or(0, |id| id.index);
        let openraft = |ours: Id, accepted: Id, given: Id| ours.max(accepted.min(given));
        let next = at((1 << 62) + 1, 5);
        for &ours in &ids {
            for &commit in &ids {
                for &prev in &ids {
                    for &last in ids.iter().filter(|last| last.is_none() || place(**last) > place(prev)) {
                        let end = last.or(prev);
                        let given = commits(ours, commit, end);
                        for &before in &ids {
                            let now = openraft(ours, before.max(prev.max(last)), given);
                            let what =
                                format!("{ours:?}, says {commit:?}, {prev:?} to {last:?}, had {before:?}: {now:?}");
                            assert!(place(now) >= place(ours), "back: {what}");
                            let on = now != ours;
                            assert!(!on || place(now) <= place(commit), "past what it says: {what}");
                            assert!(!on || place(now) <= place(end), "past where it reaches: {what}");
                            // With no such entry it is as ever: the nearer of the two.
                            let near = if place(end) < place(commit) { end } else { commit };
                            let mut sound = [ours, commit, prev, end];
                            sound.sort_by_key(|id| place(*id));
                            let sound = sound
                                .windows(2)
                                .all(|two| two[0] <= two[1] && (two[0] == two[1] || place(two[0]) < place(two[1])));
                            if sound {
                                assert_eq!(now, ours.max(near), "held up: {what}");
                            }
                            // And whatever it was, the next leader's own first entry moves it on.
                            assert_eq!(
                                openraft(now, end.max(next), commits(now, next, next)),
                                next,
                                "stuck: {what}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// The same for a snapshot, over every short log with such an entry in it: one that is not refused never takes this
    /// node back, and is called held only where it is.
    #[test]
    fn over_every_short_log_a_snapshot_never_takes_a_node_back() {
        let at = |term: u64, index: u64| LogId::new(kith_store::openraft::CommittedLeaderId::new(term, 1), index);
        let terms = [1, 3, 1 << 62, (1 << 62) + 1];
        let mut seen = [0; 4];
        for (n, len) in (1..=4u32).flat_map(|len| (0..3usize.pow(len)).map(move |n| (n, len))) {
            let log: Vec<_> = (0..len)
                .map(|i| at(terms[n / 3usize.pow(i) % 3], u64::from(i) + 1))
                .collect();
            let sound = log.windows(2).all(|two| two[0] <= two[1]);
            for committed in 1..=log.len() {
                let ours = log[committed - 1];
                for gone in 0..=committed {
                    let purged = gone.checked_sub(1).map(|last| log[last]);
                    for end in terms.iter().flat_map(|term| (1..=6).map(move |index| at(*term, index))) {
                        let held = log[gone..].iter().find(|held| held.index == end.index).copied();
                        let what = format!("{log:?}, {gone} purged, {ours} committed, up to {end}");
                        let known = log.get(end.index as usize - 1) == Some(&end);
                        if kith_store::Log::against(end, ours, held, purged).is_some() {
                            let gone = end.index <= gone as u64;
                            assert!(!known || gone && !sound, "one of this very log is refused: {what}");
                            let ahead = end.index > ours.index && end >= ours;
                            assert!(!ahead, "one that is only ahead is refused: {what}");
                            seen[0] += 1;
                        } else if covers(Some(ours), Some(end)) {
                            assert!(known || end.index < gone as u64, "another is called held: {what}");
                            seen[1] += 1;
                        } else if end > ours {
                            assert!(end.index > ours.index, "back: {what}");
                            seen[2] += 1;
                        } else {
                            // (openraft does nothing, and answers that it is held.)
                            assert!(known, "another is called held: {what}");
                            seen[3] += 1;
                        }
                    }
                }
            }
        }
        assert!(seen.iter().all(|times| *times > 0), "{seen:?}");
    }

    /// A refusal that says no words still says its status, and a 5xx says to look before it is tried
    /// again (the leader may have made the change).
    #[test]
    fn a_refusal_with_no_words_says_its_status() {
        use reqwest::StatusCode as S;
        match refusal_of(S::BAD_GATEWAY, "") {
            Error::Io(why) => assert!(why.contains("502") && why.contains("look before"), "{why}"),
            other => panic!("{other}"),
        }
        match refusal_of(S::CONFLICT, "") {
            Error::Conflict(why) => assert!(why.contains("409"), "{why}"),
            other => panic!("{other}"),
        }
    }

    /// A leader's refusal of this node (401, 403) ends a forwarded write at once with the leader's
    /// words; a 5xx or a `null` is asked again; a reply and an index are the answer. Too large (413)
    /// and not a Command (422) are refused at once too.
    #[test]
    fn a_leaders_refusal_is_not_asked_again() {
        use reqwest::StatusCode as S;
        for status in [S::UNAUTHORIZED, S::FORBIDDEN] {
            match answered(status, "evicted: join again", "10.0.0.1:1") {
                Forward::Failed(Error::Invalid(why)) => {
                    assert!(
                        why.contains("evicted: join again") && why.contains(status.as_str()),
                        "{why}"
                    )
                }
                _ => panic!("{status} is not refused at once"),
            }
        }
        // A 5xx is asked again, and the reason names the leader, the status and its words, so
        // that the write's failure (`no_majority`) says why the last try was not taken.
        for (status, said) in [(S::SERVICE_UNAVAILABLE, "overloaded"), (S::BAD_GATEWAY, "")] {
            match answered(status, said, "10.0.0.2:1") {
                Forward::Again(Some(why)) => {
                    assert!(
                        why.contains("10.0.0.2:1") && why.contains(status.as_str()) && why.contains(said),
                        "{why}"
                    );
                    let failed = no_majority(Some(why)).to_string();
                    assert!(failed.contains(status.as_str()), "{failed}");
                }
                _ => panic!("{status} {said} is not asked again with its reason"),
            }
        }
        // Too large, or not a Command: the leader refuses these for good, so they are refused at once.
        for (status, said) in [(S::PAYLOAD_TOO_LARGE, ""), (S::UNPROCESSABLE_ENTITY, "not a Command")] {
            match answered(status, said, "10.0.0.3:1") {
                Forward::Failed(Error::Invalid(why)) => {
                    // (With no words, the reason is the status: that is what must be named.)
                    let named = if said.is_empty() {
                        status.as_u16().to_string()
                    } else {
                        said.to_string()
                    };
                    assert!(why.contains(&named), "{why}");
                }
                _ => panic!("{status} is asked again"),
            }
        }
        // A 200 with `null`: not the leader any more, asked again with no reason.
        assert!(matches!(answered(S::OK, "null", "a"), Forward::Again(None)));
        let said = serde_json::to_string(&Some((Reply::Err(Error::NotFound("x".into())), 7u64))).unwrap();
        assert!(matches!(
            answered(S::OK, &said, "a"),
            Forward::Done(Err(Error::NotFound(_)), 7)
        ));
    }

    /// A loopback server that answers its one request with `status` and `said`, as a leader does.
    async fn leader_answering(status: u16, said: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let reply = format!(
            "HTTP/1.1 {status} refused\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{said}",
            said.len()
        );
        tokio::spawn(async move {
            let (mut conn, _) = tcp.accept().await.unwrap();
            let _ = conn.read(&mut [0u8; 4096]).await;
            conn.write_all(reply.as_bytes()).await.unwrap();
            let _ = conn.shutdown().await;
        });
        address
    }

    /// A signed write a follower passes on, refused by the leader, is the error its status and
    /// its words say, as the leader's own answer would be (`api.rs`): 404 a NotFound, 409 a
    /// Conflict, 422 an Invalid, all with the plain words, not the JSON body. A 5xx is an Io,
    /// which is not asked again: the leader may have made the change.
    #[tokio::test]
    async fn a_relayed_refusal_keeps_its_status_and_plain_words() {
        use crate::cluster::pinned_peer::{node, shared_with};
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca = crate::pki::Ca::create().unwrap();
        let shared = shared_with("relayed-refusal", node(&ca, "a"), &[]).await;
        let path = "/v1/resources/ConfigMap/default/x";
        let mut kinds = Vec::new();
        for (status, said) in [
            (404, r#"{"error":"ConfigMap default/x not found"}"#),
            (409, r#"{"error":"the resource changed since its revision"}"#),
            (422, r#"{"error":"no value for spec.data"}"#),
            (403, r#"{"error":"not yours"}"#),
            (500, r#"{"error":"no majority, the change may still happen"}"#),
            // (An older leader without the route answers 404 with no words.)
            (404, ""),
        ] {
            let at = leader_answering(status, said).await;
            let relay = access_sign::Relay {
                method: "DELETE".into(),
                path: path.into(),
                body: axum::body::Bytes::new(),
                who: Caller::Admin,
                room: Arc::new(access_sign::test_room()),
            };
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let call = client.delete(format!("http://{at}{path}"));
            let kind = match shared.relayed(call, &at, &relay).await {
                Forward::Failed(Error::NotFound(what)) => format!("not found: {what}"),
                Forward::Failed(Error::Conflict(words)) => format!("conflict: {words}"),
                Forward::Failed(Error::Invalid(words)) => format!("invalid: {words}"),
                Forward::Failed(Error::Io(words)) => format!("io: {words}"),
                _ => panic!("{status} was not a refusal of the leader's: {said}"),
            };
            kinds.push(kind);
        }
        assert_eq!(
            kinds,
            [
                "not found: ConfigMap default/x",
                "conflict: the resource changed since its revision",
                "invalid: no value for spec.data",
                "invalid: not yours",
                "io: no majority, the change may still happen",
                "io: the leader answered 404 Not Found",
            ]
        );
    }

    /// Each format from 2 to the newest has the mark that brings it in, and a format with none
    /// has no mark at all: a silent fallback to another mark would move the store to a format
    /// it does not name (T-1641).
    #[test]
    fn every_format_has_the_mark_that_brings_it_in() {
        for wanted in 2..=kith_store::FORMAT {
            let mark = mark_for(wanted).unwrap_or_else(|| panic!("format {wanted} has no mark"));
            assert_eq!(kith_store::came_in(&mark), wanted, "{mark:?}");
        }
        assert!(
            mark_for(kith_store::FORMAT + 1).is_none(),
            "a format with no mark gets one"
        );
    }

    /// A worker is held to one barrier a second, and the map keeps no name whose second is over
    /// (a deleted worker's, or one of many names that came and went).
    #[test]
    fn barrier_map_is_bounded() {
        let (mut last, begun) = (BTreeMap::new(), Instant::now());
        let second = Duration::from_secs(1);
        for worker in 0..100 {
            assert!(due(&mut last, &format!("w{worker}"), begun, second));
        }
        assert!(
            !due(&mut last, "w0", begun + Duration::from_millis(999), second),
            "one a second"
        );
        assert!(due(&mut last, "w0", begun + second, second));
        assert_eq!(last.len(), 1, "the others' second is over");
    }

    /// The report a worker running 300 units sends (100 Workloads of 3, each unit with a long
    /// message and an address, each Workload with notes; `controller.rs` "4. Report") is far
    /// below what a worker may write at once, and counts for little of its burst.
    //
    // How often: one report is in flight at a time (the next waits for it), a Node's own status
    // is patched when its serving or mesh changes, devices every 30 s, and barriers one a second
    // at most (each counted one). A worker held to the rate only sends fewer, larger reports.
    #[test]
    fn worker_bound_is_several_times_an_honest_report() {
        let report = Command::Report {
            node: "a-worker-with-a-long-name".into(),
            statuses: honest(100),
        };
        let bytes = serde_json::to_vec(&report).unwrap().len();
        eprintln!("an honest report of 300 units: {bytes} bytes, counted {}", cost(bytes));
        assert!(
            bytes * 4 <= WORKER_WRITE,
            "{bytes} bytes: the bound is not several times it"
        );
        assert!(cost(bytes) * 5.0 <= WORKER_BURST, "it alone takes most of the burst");
    }

    /// A report too large for one write goes in parts, each a write a worker may make, every
    /// status whole and in its order; a small one is one write.
    #[test]
    fn worker_report_goes_in_parts_under_the_bound() {
        let statuses = honest(1000);
        let keys: Vec<_> = statuses.iter().map(|(key, _)| key.clone()).collect();
        let parts = in_parts("w", statuses);
        assert!(parts.len() > 1, "{} parts", parts.len());
        let mut kept = Vec::new();
        for part in &parts {
            let bytes = serde_json::to_vec(part).unwrap().len();
            assert!(bytes <= WORKER_WRITE, "a part of {bytes} bytes");
            let Command::Report { node, statuses } = part else {
                panic!("{part:?}")
            };
            assert_eq!(node, "w");
            kept.extend(statuses.iter().map(|(key, _)| key.clone()));
        }
        assert_eq!(kept, keys);
        assert_eq!(in_parts("w", honest(100)).len(), 1);
        assert!(in_parts("w", Vec::new()).is_empty(), "nothing to report is no write");
    }

    /// The statuses of `workloads` Workloads of 3 units, each with a long message and notes.
    fn honest(workloads: usize) -> Vec<(String, Option<serde_json::Value>)> {
        let message = "stopping: the unit did not stop in its grace period and was killed; its devices and \
                       its name are held until it is gone, and it is started again once they are free (try 4)";
        (0..workloads)
            .map(|n| {
                let units: Vec<_> = (0..3)
                    .map(|replica| {
                        serde_json::json!({
                            "name": format!("workload-number-{n:03}-{replica}"), "replica": replica,
                            "state": "restarting", "ready": false, "restarts": 12345, "revision": 1_000_000 + n,
                            "exitCode": 137, "message": message, "address": "fd6b:6974:6800:1234:5678:9abc:def0:1234",
                        })
                    })
                    .collect();
                let notes = ["the image could not be pulled: the registry answered 503 Service Unavailable"; 2];
                let status = serde_json::json!({ "replicas": 3, "containers": units, "notes": notes });
                (format!("Workload/default/workload-number-{n:03}"), Some(status))
            })
            .collect()
    }

    /// A worker that wrote its burst waits, and how long is what refills what it asks; a write
    /// it may not make is not counted, a worker's rest gives it no more than its burst, and the
    /// map keeps no worker that may write its whole burst again.
    #[test]
    fn worker_bound_spends_a_bucket_per_worker() {
        let (mut spent, begun) = (Spent::default(), Instant::now());
        for _ in 0..WORKER_BURST as usize {
            assert!(spend(&mut spent, "w", 1.0, begun).is_ok());
        }
        let wait = spend(&mut spent, "w", 2.0, begun).unwrap_err();
        assert_eq!(wait, Duration::from_millis(200));
        assert!(
            spend(&mut spent, "v", 1.0, begun).is_ok(),
            "another worker is held by w"
        );
        let later = begun + Duration::from_millis(200);
        assert!(
            spend(&mut spent, "w", 2.0, later).is_ok(),
            "the refused write was counted"
        );
        // A long rest: the burst, no more.
        let rested = begun + Duration::from_secs(3600);
        for _ in 0..WORKER_BURST as usize {
            assert!(spend(&mut spent, "w", 1.0, rested).is_ok());
        }
        assert!(spend(&mut spent, "w", 1.0, rested).is_err());
        assert_eq!(spent.buckets.keys().collect::<Vec<_>>(), ["w"], "v has its burst again");
        assert_eq!(
            (cost(0), cost(65535), cost(65536), cost(WORKER_WRITE)),
            (1.0, 1.0, 2.0, 17.0)
        );
    }

    /// A worker's refusals of a kind open a minute in the audit log, and the next minute's first
    /// says how many were not written; another kind, or another worker, has its own minute.
    #[test]
    fn worker_refusals_are_a_line_a_minute_of_each_kind() {
        let (mut said, begun) = (Said::new(), Instant::now());
        assert_eq!(throttled(&mut said, "w", "size", begun), Some(0));
        for _ in 0..5 {
            assert_eq!(throttled(&mut said, "w", "size", begun + Duration::from_secs(30)), None);
        }
        assert_eq!(
            throttled(&mut said, "w", "rate", begun),
            Some(0),
            "rate has its own minute"
        );
        assert_eq!(
            throttled(&mut said, "v", "size", begun),
            Some(0),
            "v has its own minute"
        );
        let later = begun + Duration::from_secs(61);
        assert_eq!(throttled(&mut said, "w", "size", later), Some(5));
        assert_eq!(throttled(&mut said, "w", "size", later), None);
        assert_eq!(
            said.len(),
            1,
            "the minutes over with nothing unwritten are let go: {said:?}"
        );
    }

    /// A control node that says to wait no time, or an hour, is waited a second, or a minute.
    #[test]
    fn wait_of_is_a_second_to_a_minute() {
        let reply = |after: &str| {
            let said = axum::http::Response::builder()
                .header("retry-after", after)
                .body("")
                .unwrap();
            reqwest::Response::from(said)
        };
        let seconds = |after| wait_of(&reply(after)).as_secs();
        assert_eq!(
            (seconds("0"), seconds("5"), seconds("3600"), seconds("soon")),
            (1, 5, 60, 1)
        );
    }

    /// A worker's write over the size is refused unread, one off its list refused, and one past
    /// its rate answered 429 with the wait; none reaches the log, and each kind is in the audit
    /// log (the rate's once that minute). Another worker and a control node are not held by it,
    /// and a worker's own write, refused for its rate, is sent again once it may, whether it
    /// runs from a view or keeps the log.
    #[tokio::test]
    async fn worker_bound_holds_a_worker_to_its_size_and_rate_and_no_one_else() {
        // (Its many connections need kithd's raised limit of open files, not a pod's 1024.)
        crate::raise_nofile();
        use crate::cluster::pinned_peer::{at, node, shared_with};
        use crate::cluster::{Cluster, listen, node_router};
        let ca = pki::Ca::create().unwrap();
        let (c, w, v, k) = (
            node(&ca, "bound-c"),
            node(&ca, "bound-w"),
            node(&ca, "bound-v"),
            node(&ca, "bound-k"),
        );
        let shared = shared_with("bound", c.clone(), &[]).await;
        for (name, spec) in [
            ("bound-w", "{trust: worker}"),
            ("bound-v", "{trust: worker}"),
            ("bound-k", "{}"),
        ] {
            let text = format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{name: {name}}}\nspec: {spec}\n");
            let node = kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap();
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(node).unwrap();
            // Joined: a Node made by hand is not let in.
            let joined = serde_json::json!({ "raftId": kith_store::node_id(name).to_string() });
            store.set_status(&format!("Node/{name}"), Some(joined)).unwrap();
        }
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .initialize(BTreeMap::from([(id, BasicNode::new(""))]))
            .await
            .unwrap();
        let leads = shared.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&c).unwrap()).unwrap();
        let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let client = |who: &pki::Identity| {
            let cluster = Cluster::new(who.clone(), None).unwrap();
            cluster.to(&at("bound-c", &address, None)).unwrap()
        };
        let (to_w, to_v, to_k) = (client(&w), client(&v), client(&k));
        let url = format!("https://{address}/v1/raft/write");
        let os = |name: &str, bytes: usize| {
            let fields = serde_json::json!({ "os": "x".repeat(bytes) });
            let fields = fields.as_object().unwrap().clone();
            Command::Patch {
                statuses: vec![(format!("Node/{name}"), fields)],
            }
        };
        let logged = || shared.raft.metrics().borrow().last_log_index.unwrap_or(0);

        // Over the size: refused by what it says it is, before a byte of it is read (none is
        // ever sent here), and never in the log.
        let before = logged();
        let never = futures_util::stream::pending::<Result<Vec<u8>, std::io::Error>>();
        let big = to_w
            .post(&url)
            .header(reqwest::header::CONTENT_LENGTH, WORKER_WRITE + 1)
            .body(reqwest::Body::wrap_stream(never))
            .send();
        let big = tokio::time::timeout(Duration::from_secs(30), big).await;
        let said = big.expect("answered before the body").unwrap().text().await.unwrap();
        assert!(said.contains("at most 1024 KiB"), "{said}");
        // Not on its list: refused, and written in the audit log each time.
        let theirs = Command::Rollback {
            key: "Node/bound-c".into(),
            to: 1,
            at: 0,
        };
        let said = to_w
            .post(&url)
            .json(&theirs)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(said.contains("Err"), "{said}");
        // Past the rate: all at once, so the bucket is not refilled between them.
        let mut sent = tokio::task::JoinSet::new();
        let begun = Instant::now();
        for _ in 0..(WORKER_BURST as usize * 2) {
            let call = to_w.post(&url).json(&os("bound-w", 10));
            sent.spawn(async move {
                let reply = call.send().await.unwrap();
                let wait = reply.headers().get(reqwest::header::RETRY_AFTER).cloned();
                (reply.status().as_u16(), wait, reply.text().await.unwrap())
            });
        }
        let (mut taken, mut waited) = (0, 0);
        while let Some(done) = sent.join_next().await {
            let (status, wait, said) = done.unwrap();
            match status {
                200 => {
                    assert!(said.contains("Ok"), "{said}");
                    taken += 1;
                }
                429 => {
                    let wait: u64 = wait.expect("the wait is said").to_str().unwrap().parse().unwrap();
                    assert!(wait >= 1 && said.contains("asked again in"), "{wait} {said}");
                    waited += 1;
                }
                _ => panic!("{status} {said}"),
            }
        }
        let refilled = (begun.elapsed().as_secs_f64() * WORKER_RATE).ceil() as usize;
        assert!(waited > 0, "a burst twice the bound was all taken");
        assert!(taken <= WORKER_BURST as usize + refilled, "{taken} taken");
        // (The count moves a moment after a write is answered. One that should not be there has time to come.)
        let all = Some(before + taken as u64);
        let wait = shared.raft.wait(Some(Duration::from_secs(20)));
        wait.applied_index_at_least(all, "what was taken").await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(logged(), before + taken as u64, "a refused write is in the log");
        let refusals = shared.audit.tail(200).unwrap();
        let of_w: Vec<_> = refusals.iter().filter(|e| e["who"] == "node bound-w").collect();
        // Its size, its list and its rate: a line each, the rate's once that minute.
        assert_eq!(of_w.len(), 3, "{of_w:?}");
        assert!(of_w.iter().all(|e| e["ok"] == false), "{of_w:?}");

        // Another worker, and a control node (its writes as fast and as large as it likes).
        let reply = to_v.post(&url).json(&os("bound-v", 10)).send().await.unwrap();
        assert!(reply.text().await.unwrap().contains("Ok"), "v was held by w");
        let mut sent = tokio::task::JoinSet::new();
        for _ in 0..(WORKER_BURST as usize * 2) {
            let call = to_k.post(&url).json(&os("bound-k", 10));
            sent.spawn(async move { call.send().await.unwrap().status().as_u16() });
        }
        while let Some(status) = sent.join_next().await {
            assert_eq!(status.unwrap(), 200, "a control node was held");
        }
        let large = to_k
            .post(&url)
            .json(&os("bound-k", WORKER_WRITE * 2))
            .send()
            .await
            .unwrap();
        assert!(
            large.text().await.unwrap().contains("Ok"),
            "a control node's large write was refused"
        );
        assert!(
            shared
                .audit
                .tail(200)
                .unwrap()
                .iter()
                .all(|e| e["who"] != "node bound-k")
        );

        // What a worker may still write, set here.
        let left = |writes: f64| {
            let bucket = (writes, Instant::now());
            SPENT.lock().unwrap().buckets.insert("bound-w".into(), bucket);
        };
        // A body that never ends: none of these is sent a byte of it.
        let unsent = |length: Option<usize>| {
            let never = futures_util::stream::pending::<Result<Vec<u8>, std::io::Error>>();
            let call = to_w.post(&url).body(reqwest::Body::wrap_stream(never));
            let call = match length {
                Some(length) => call.header(reqwest::header::CONTENT_LENGTH, length),
                None => call,
            };
            tokio::time::timeout(Duration::from_secs(30), call.send())
        };
        // One that says it is 1 MiB, with less left than the 17 it counts for: it is answered 429 at once, unread.
        // (Far less: it gets ten back each second, and a busy machine may take some to ask.)
        left(-10.0 * WORKER_BURST);
        let reply = unsent(Some(WORKER_WRITE)).await.expect("answered unread").unwrap();
        assert_eq!(reply.status().as_u16(), 429, "{:?}", reply.text().await);
        // One that does not say, and stalls: refused once its time is up, and in the audit log.
        left(WORKER_BURST);
        let begun = Instant::now();
        let reply = unsent(None).await.expect("answered when its time was up").unwrap();
        let said = reply.text().await.unwrap();
        assert!(said.contains("was not sent in"), "{said}");
        assert!(begun.elapsed() >= BODY_PATIENCE, "{:?}", begun.elapsed());
        let audited = shared.audit.tail(200).unwrap();
        assert!(
            audited
                .iter()
                .any(|e| e["who"] == "node bound-w" && e.to_string().contains("was not sent in")),
            "{audited:?}"
        );

        // The worker's own kithd (from a view, through c) sends a write c asks it to wait for
        // again once it may: here, after 3 s (its bucket 20 writes short).
        let worker = shared_with("bound-worker", w.clone(), &[]).await;
        worker.view.send_replace(Some(u64::MAX));
        *worker.upstream.lock().unwrap() = Some((address.clone(), to_w.clone()));
        let short = |by: f64| left(-by);
        short(20.0);
        let begun = Instant::now();
        let done = worker.write(os("bound-w", 10)).await;
        assert!(done.is_ok(), "{done:?}");
        assert!(begun.elapsed() >= Duration::from_secs(2), "it was not asked to wait");

        // A worker's kithd that keeps the log (a learner) sends it to the leader, and is told
        // to wait as well.
        let learner = shared_with("bound-learner", w.clone(), &[at("bound-c", &address, None)]).await;
        short(20.0);
        match learner
            .forward(1, &BasicNode::new(&address), &os("bound-w", 10), None)
            .await
        {
            Forward::Wait(wait, why) => {
                assert!(wait >= Duration::from_secs(1), "{why}");
                // Past its deadline, its log says why: not that there is no leader.
                let said = rate_wait(&why).to_string();
                assert!(
                    said.contains("asked this worker to wait") && !said.contains("no leader"),
                    "{said}"
                );
            }
            _ => panic!("not asked to wait"),
        }
    }

    /// [`super::next_change`] of a cluster with no worker.
    fn next_change(
        me: NodeId,
        wanted: &BTreeMap<NodeId, BasicNode>,
        known: &BTreeMap<NodeId, BasicNode>,
        voters: &BTreeSet<NodeId>,
        current: &BTreeSet<NodeId>,
        lost: &BTreeSet<NodeId>,
        roaming: &BTreeSet<NodeId>,
    ) -> Option<ChangeMembers<NodeId, BasicNode>> {
        super::next_change(me, wanted, known, voters, current, lost, roaming, &BTreeSet::new())
    }

    #[tokio::test]
    async fn raft_link_goes_to_the_voter_it_is_for_and_to_no_other() {
        use crate::cluster::pinned_peer::{answering_as, at, node, shared_with};
        use kith_store::openraft::Vote;
        use std::sync::atomic::Ordering;
        let ca = pki::Ca::create().unwrap();
        let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
        let (taken, to_x) = answering_as(&x).await;
        let (home, to_b) = answering_as(&b).await;
        let (print_b, print_x) = (pki::print_of(&b.cert).unwrap(), pki::print_of(&x.cert).unwrap());
        let id = kith_store::node_id("b");
        // A vote to voter b at `address`: the link it was sent on, and how it came out.
        let vote_at = |shared: Arc<Shared>, address: String| async move {
            let mut network = Network::default();
            let _ = network.0.set(Arc::downgrade(&shared));
            let mut link = network.new_client(id, &BasicNode::new(address)).await;
            let vote = VoteRequest::new(Vote::new(1, kith_store::node_id("a")), None);
            let done = link.vote(vote, RPCOption::new(Duration::from_secs(5))).await;
            (done.is_ok(), link.said)
        };
        let said = |said: Option<String>| said.expect("the refusal is in the log");

        // A store with no Node yet (a join, an empty one): by the name alone. Another node of the
        // CA at b's address is refused in the handshake, with who was called and who answered.
        let empty = shared_with("link-empty", a.clone(), &[]).await;
        let (done, why) = vote_at(empty.clone(), taken.clone()).await;
        assert!(!done && said(why).contains("the voter with raft id"), "answered");
        assert_eq!(to_x.load(Ordering::SeqCst), 0, "x was sent the vote");
        let (_, why) = vote_at(empty.clone(), taken.clone()).await;
        assert!(said(why).contains("was called, and node x answered"));
        // b itself is sent it (whatever it answers: the call was made, and its refusal is not a pin's).
        let (_, why) = vote_at(empty.clone(), home.clone()).await;
        assert_eq!(to_b.load(Ordering::SeqCst), 1);
        assert!(
            why.is_none_or(|w| !w.contains("was called")),
            "b was refused as another node"
        );

        // With the Node (raft id b's) the key is held to as well: the right name and another key.
        let known = |tag: &'static str, print: String| {
            let (a, home) = (a.clone(), home.clone());
            async move {
                let shared = shared_with(tag, a, &[at("b", &home, Some(print.clone()))]).await;
                let status = serde_json::json!({
                    "address": home, "certificate": print, "state": "ready", "raftId": id.to_string(),
                });
                shared
                    .store
                    .lock()
                    .unwrap()
                    .store
                    .set_status("Node/b", Some(status))
                    .unwrap();
                shared
            }
        };
        let wrong = known("link-wrong", print_x).await;
        let (done, why) = vote_at(wrong, home.clone()).await;
        assert!(!done && said(why).contains("node b at"), "refused, and said by whom");
        assert_eq!(
            to_b.load(Ordering::SeqCst),
            1,
            "b was sent a vote on another key than its Node's"
        );
        let right = known("link-right", print_b).await;
        let (_, why) = vote_at(right.clone(), home.clone()).await;
        assert_eq!(to_b.load(Ordering::SeqCst), 2, "b, on its own key, is sent the vote");
        assert!(
            why.is_none_or(|w| !w.contains("another key")),
            "b was refused on its own key"
        );
        // And another node at b's address is refused here too.
        let (done, why) = vote_at(right, taken).await;
        assert!(!done && said(why).contains("was called, and node x answered"));
        assert_eq!(to_x.load(Ordering::SeqCst), 0);
    }

    /// Two Nodes with one Raft id: neither is known to be the voter, so the vote is sent to neither.
    #[tokio::test]
    async fn raft_link_two_nodes_one_id_is_sent_nothing() {
        use crate::cluster::pinned_peer::{answering_as, at, node, shared_with};
        use kith_store::openraft::Vote;
        use std::sync::atomic::Ordering;
        let ca = pki::Ca::create().unwrap();
        let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
        let (home, to_b) = answering_as(&b).await;
        let (there, to_x) = answering_as(&x).await;
        let id = kith_store::node_id("b");
        let nodes = [at("b", &home, None), at("x", &there, None)];
        let shared = shared_with("link-two", a, &nodes).await;
        for name in ["b", "x"] {
            let status = serde_json::json!({ "address": home, "state": "ready", "raftId": id.to_string() });
            let set = shared
                .store
                .lock()
                .unwrap()
                .store
                .set_status(&format!("Node/{name}"), Some(status));
            set.unwrap();
        }
        let mut network = Network::default();
        let _ = network.0.set(Arc::downgrade(&shared));
        let mut link = network.new_client(id, &BasicNode::new(&home)).await;
        let vote = VoteRequest::new(Vote::new(1, kith_store::node_id("a")), None);
        assert!(link.vote(vote, RPCOption::new(Duration::from_secs(5))).await.is_err());
        let said = link.said.expect("the refusal is in the log");
        assert!(said.contains("two Nodes") && said.contains("nothing is sent"), "{said}");
        assert_eq!((to_b.load(Ordering::SeqCst), to_x.load(Ordering::SeqCst)), (0, 0));
        // And the probe of that candidate finds no one there either.
        assert!(!answers(&shared, id, &home).await);
        assert_eq!(to_b.load(Ordering::SeqCst), 0);
    }

    /// The candidate voter is asked as itself: another node of the CA at its address is not taken for it.
    #[tokio::test]
    async fn raft_probe_of_a_candidate_is_not_answered_by_another_node() {
        use crate::cluster::pinned_peer::{answering_as, at, node, shared_with};
        use std::sync::atomic::Ordering;
        let ca = pki::Ca::create().unwrap();
        let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
        let (taken, to_x) = answering_as(&x).await;
        let (home, to_b) = answering_as(&b).await;
        let id = kith_store::node_id("b");
        // Not yet a Node: held to a name that gives b's id.
        let empty = shared_with("probe-empty", a.clone(), &[]).await;
        assert!(!answers(&empty, id, &taken).await, "x was taken for b");
        assert!(answers(&empty, id, &home).await, "b was not taken for b");
        // With its Node: held to the name and key it has.
        let shared = shared_with("probe-known", a, &[at("b", &home, None)]).await;
        let status = serde_json::json!({ "address": home, "state": "ready", "raftId": id.to_string() });
        shared
            .store
            .lock()
            .unwrap()
            .store
            .set_status("Node/b", Some(status))
            .unwrap();
        assert!(!answers(&shared, id, &taken).await, "x was taken for b");
        assert!(answers(&shared, id, &home).await, "b was not taken for b");
        // (/v1/ca is asked of each, and the handshake is what refuses: x is sent nothing.)
        assert_eq!(to_x.load(Ordering::SeqCst), 0);
        assert!(to_b.load(Ordering::SeqCst) >= 1, "b was not reached");
    }

    #[tokio::test]
    async fn pinned_peer_is_sent_no_write_and_the_refusal_is_what_a_person_is_told() {
        use crate::cluster::pinned_peer::{answering_as, at, node, shared_with};
        use std::sync::atomic::Ordering;
        let ca = pki::Ca::create().unwrap();
        let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
        // Node/b, raft id 1, is where another node of the cluster answers now.
        let (taken, to_x) = answering_as(&x).await;
        let there = at("b", &taken, Some(pki::print_of(&b.cert).unwrap()));
        let shared = shared_with("write", a, &[there]).await;
        let command = Command::Delete {
            key: "Secret/default/s".into(),
        };
        let leader = BasicNode::new(&taken);
        let Forward::Again(why) = shared.forward(1, &leader, &command, None).await else {
            panic!("a write was taken by another node than the leader");
        };
        let why = why.expect("the refusal is kept");
        assert!(why.contains("node b was called, and node x answered"), "{why}");
        assert_eq!(to_x.load(Ordering::SeqCst), 0, "x was sent the write");
        // A leader that no Node names is sent nothing either, and that is what is said.
        let Forward::Again(why) = shared.forward(7, &leader, &command, None).await else {
            panic!("a write was sent to a leader no Node names");
        };
        assert!(why.is_some_and(|why| why.contains("no Node names")));
        assert_eq!(to_x.load(Ordering::SeqCst), 0);
        // What a person is told when no leader takes it, and why.
        let said = no_majority(Some("the leader at 127.0.0.1:1 was refused".into())).to_string();
        assert!(said.contains("no leader") && said.contains("was refused"), "{said}");
        assert_eq!(no_majority(None).to_string(), unavailable(NO_MAJORITY).to_string());
    }

    #[test]
    fn a_write_is_held_to_what_its_senders_node_says_and_one_with_no_node_is_not_taken() {
        let mut store = kith_api::store::Store::default();
        let nodes = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: a }\nspec: {}\n---\n\
                     apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: w }\nspec: { trust: worker }\n";
        for node in kith_api::Resource::from_source(nodes).unwrap() {
            store.apply(node.unwrap()).unwrap();
        }
        assert_eq!(sender(&store, "a"), Some(false));
        assert_eq!(sender(&store, "w"), Some(true));
        // (Deleted and let in by `--admit-deleted-nodes`, or not heard of yet: asked again.)
        assert_eq!(sender(&store, "gone"), None);
    }

    #[test]
    fn a_worker_never_votes_and_one_that_votes_or_leads_stops() {
        let nodes = |ids: &[u64]| {
            let node = |n: &u64| (*n, BasicNode::new(format!("10.0.0.{n}:7443")));
            ids.iter().map(node).collect::<BTreeMap<_, _>>()
        };
        let set = |ids: &[u64]| ids.iter().copied().collect::<BTreeSet<_>>();
        let next = |me: u64, all: &[u64], voters: &[u64], workers: &[u64]| {
            let (all, none) = (nodes(all), set(&[]));
            let current = all.keys().copied().collect();
            super::next_change(me, &all, &all, &set(voters), &current, &none, &none, &set(workers))
        };
        let voters = |ids: &[u64]| Some(ChangeMembers::ReplaceAllVoters(set(ids)));
        // Three control nodes of five vote; the workers only receive, though they have the log.
        assert_eq!(next(1, &[1, 2, 3, 4, 5], &[1], &[2, 3]), voters(&[1, 4, 5]));
        // One control node and two workers: one voter, as with fewer than three nodes.
        assert_eq!(next(1, &[1, 2, 3], &[1], &[2, 3]), None);
        // A voter made a worker stops, and another control node takes its place.
        assert_eq!(next(1, &[1, 2, 3, 4], &[1, 2, 3], &[2]), voters(&[1, 3, 4]));
        // With no one to take its place the cluster is back to one voter, not two.
        assert_eq!(next(1, &[1, 2, 3], &[1, 2, 3], &[2]), voters(&[1]));
        // The leader made a worker hands the vote to those that are not, itself left out.
        assert_eq!(next(1, &[1, 2, 3, 4], &[1, 2, 3], &[1]), voters(&[2, 3, 4]));
        // The only voter made a worker hands over too (the others take its messages till then).
        assert_eq!(next(1, &[1, 2], &[1], &[1]), voters(&[2]));
        // Every node a worker (the API refuses it): nothing is changed, the voters go on.
        assert_eq!(next(1, &[1, 2, 3], &[1, 2, 3], &[1, 2, 3]), None);
    }

    /// A marked store is sent whole to no kithd that has not said it reads one (a kithd from
    /// before would take it and drop when each resource was made); entries still go.
    #[tokio::test]
    async fn marked_store_is_sent_as_a_snapshot_only_to_a_kithd_that_reads_it_with_snapshot_format() {
        use crate::cluster::pinned_peer::{at, node, shared_with};
        use kith_store::openraft::error::Infallible;
        let ca = pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "a"), node(&ca, "b"));
        // Record the format on each request, but say nothing of formats in the
        // answer, as a kithd from before does.
        let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let home = tcp.local_addr().unwrap().to_string();
        let listener = crate::cluster::listen(tcp, pki::server_config(&b).unwrap()).unwrap();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let record = sent.clone();
        let app = Router::new().fallback(move |headers: axum::http::HeaderMap| {
            record
                .lock()
                .unwrap()
                .push(headers.get("x-kith-snapshot-format").cloned());
            std::future::ready(Json(serde_json::json!({})))
        });
        tokio::spawn(async move { drop(axum::serve(listener, app.into_make_service()).await) });
        let shared = shared_with("mark-snapshot", a, &[at("b", &home, None)]).await;
        // (An id no other test's link has: what is heard is kept by id.)
        let id = 7_233_001;
        let status = serde_json::json!({ "address": home, "state": "ready", "raftId": id.to_string() });
        let marked = {
            let mut state = shared.store.lock().unwrap();
            state.store.set_status("Node/b", Some(status)).unwrap();
            kith_store::run(&mut state.store, Command::Mark)
        };
        marked.unwrap();
        let cell = Arc::new(OnceLock::new());
        cell.set(Arc::downgrade(&shared)).ok().unwrap();
        let mut link = Link {
            shared: cell,
            target: id,
            address: home.clone(),
            said: None,
        };
        let option = || RPCOption::new(Duration::from_secs(5));
        let nothing = serde_json::json!({});
        let mut send = async |what: &str| {
            let sent = link
                .call::<_, serde_json::Value, Infallible>(what, &nothing, option(), |_| None)
                .await;
            sent.map_err(|e| e.to_string())
        };
        let reached = || sent.lock().unwrap().len();
        // Never heard: no snapshot. Entries go, and with their answer it is heard to read format 1.
        assert!(send("snapshot").await.unwrap_err().contains("no snapshot is sent"));
        assert_eq!(reached(), 0);
        let _ = send("append").await;
        assert_eq!((reached(), heard(id).map(|(said, _)| said)), (1, Some(1)));
        assert!(send("snapshot").await.unwrap_err().contains("no snapshot is sent"));
        assert_eq!(reached(), 1);
        // Updated, it says so, and is sent one.
        HEARD.lock().unwrap().insert(id, (kith_store::FORMAT, Instant::now()));
        let _ = send("snapshot").await;
        assert_eq!(*sent.lock().unwrap(), [None, Some(2.into())]);
    }

    /// What an apply is asked, every writer is asked: a Workload a Release, a Source or a
    /// controller writes goes into the log through `Shared::submit`, and is refused there for
    /// a port another namespace publishes or an Exit that does not list its namespace.
    #[tokio::test]
    async fn every_writer_is_asked_what_an_apply_is() {
        let dir = crate::scratch::Scratch::new("kithd-every-writer");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let workload = |namespace: &str, name: &str, template: serde_json::Value| -> kith_api::Resource {
            let mut template = template;
            template["pod"] = true.into();
            template["containers"][0]["name"] = "c".into();
            template["containers"][0]["image"] = "x".into();
            serde_json::from_value(serde_json::json!({
                "apiVersion": "kith.dev/v1", "kind": "Workload", "metadata": {"name": name, "namespace": namespace},
                "spec": {"template": template},
            }))
            .unwrap()
        };
        let web = || serde_json::json!({ "containers": [{ "ports": [{ "port": 8080, "publish": true }] }] });
        let write = async |resources: Vec<kith_api::Resource>| {
            let written = shared.submit(Command::Apply { resources, at: 1 }).await;
            written.map(drop).map_err(|e| e.to_string())
        };
        write(vec![workload("media", "web", web())]).await.unwrap();
        let refused = write(vec![workload("other", "web", web())]).await.unwrap_err();
        assert!(refused.ends_with("TCP port 8080 is not available"), "{refused}");
        write(vec![workload("media", "second", web())]).await.unwrap();
        let through = serde_json::json!({ "exit": "vpn", "containers": [{}] });
        let refused = write(vec![workload("other", "dl", through)]).await.unwrap_err();
        assert!(refused.ends_with("there is no Exit vpn"), "{refused}");
    }

    /// The store is marked (format 2, which a kithd from before does not read) only once
    /// every other member was heard saying, lately, that its kithd reads it.
    #[test]
    fn store_format_waits_for_every_member_to_say_it_reads_it() {
        let now = Instant::now() + Duration::from_secs(3600);
        let ago = |seconds: u64| now - Duration::from_secs(seconds);
        let set = |ids: &[u64]| ids.iter().copied().collect::<BTreeSet<_>>();
        // 2 reads it, 3 said nothing (a kithd from before), 4 read it a while ago (put
        // back since, or down), 5 was never heard, 6 reads a later format.
        let heard = BTreeMap::from([(2, (2, ago(1))), (3, (1, ago(1))), (4, (2, ago(31))), (6, (3, ago(29)))]);
        let waits = |members: &[u64]| not_reading(&heard, &set(members), 1, now, 2);
        // (The leader is not asked: it runs this.)
        assert_eq!(waits(&[1]), set(&[]));
        assert_eq!(waits(&[1, 2, 6]), set(&[]));
        assert_eq!(waits(&[1, 2, 3, 4, 5, 6]), set(&[3, 4, 5]));
    }

    /// Format 3 (signers' nonces kept: [`Command::MarkSigned`]) waits the same way, for every
    /// member to say it reads 3: one that reads 2 holds back 3, not 2.
    #[test]
    fn store_format_3_waits_for_every_member_to_say_it_reads_it() {
        assert_eq!(kith_store::WITNESSED, 7);
        let now = Instant::now() + Duration::from_secs(3600);
        let ago = |seconds: u64| now - Duration::from_secs(seconds);
        let set = |ids: &[u64]| ids.iter().copied().collect::<BTreeSet<_>>();
        // 2 reads 3, 3 reads 2, 4 read 3 a while ago, 5 was never heard.
        let heard = BTreeMap::from([(2, (3, ago(1))), (3, (2, ago(1))), (4, (3, ago(31)))]);
        let waits = |members: &[u64], wanted| not_reading(&heard, &set(members), 1, now, wanted);
        assert_eq!(waits(&[1, 2], 3), set(&[]));
        assert_eq!(waits(&[1, 2, 3], 2), set(&[]));
        assert_eq!(waits(&[1, 2, 3], 3), set(&[3]));
        assert_eq!(waits(&[1, 2, 3, 4, 5], 3), set(&[3, 4, 5]));
        // What a store in each format waits for: the next, and nothing once it is in this build's.
        let mut store = kith_api::store::Store::default();
        for wanted in 2..=kith_store::FORMAT {
            assert_eq!(kith_store::format_of(&store) + 1, wanted);
            kith_store::run(&mut store, super::mark_for(wanted).unwrap()).unwrap();
        }
        assert_eq!(kith_store::format_of(&store), kith_store::FORMAT);
    }

    #[tokio::test]
    async fn an_empty_heartbeat_can_finish_during_snapshot_install() {
        let (shared, _) = leading("heartbeat-during-snapshot", &[]).await;
        let _snapshot = shared.replication.lock().await;
        let heartbeat = AppendEntriesRequest {
            vote: Default::default(),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        };
        // A batch already queued for the snapshot must not hold the
        // append lock. Poll it once before sending the heartbeat.
        let batch = append(
            State(shared.clone()),
            Json(AppendEntriesRequest {
                vote: Default::default(),
                prev_log_id: None,
                entries: vec![kith_store::openraft::Entry {
                    log_id: Default::default(),
                    payload: kith_store::openraft::EntryPayload::Blank,
                }],
                leader_commit: None,
            }),
        );
        tokio::pin!(batch);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut batch)
                .await
                .is_err()
        );
        let result = tokio::time::timeout(Duration::from_secs(2), append(State(shared.clone()), Json(heartbeat))).await;
        assert!(matches!(result, Ok(Ok(_))), "an idle heartbeat waited for the snapshot");
    }

    #[tokio::test]
    async fn a_new_leader_can_repair_a_different_uncommitted_record_only() {
        use crate::cluster::pinned_peer::{node, shared_with};
        use kith_store::openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftLogReader, Vote};
        let ca = pki::Ca::create().unwrap();
        let x = shared_with("local-log-x", node(&ca, "first"), &[]).await;
        let y = shared_with("local-log-y", node(&ca, "second"), &[]).await;
        let base = LogId::default();
        let id = LogId::new(CommittedLeaderId::new(1, 7), 1);
        let record = |name: &str| Entry::<TypeConfig> {
            log_id: id,
            payload: EntryPayload::Normal(Command::Apply {
                resources: vec![map(name)],
                at: 1,
            }),
        };
        // Construct two local stores with one common prefix. Neither
        // replica has committed the last record.
        for (state, name) in [(&x, "x"), (&y, "y")] {
            let rpc = AppendEntriesRequest {
                vote: Vote::new_committed(1, 7),
                prev_log_id: None,
                entries: vec![
                    Entry {
                        log_id: base,
                        payload: EntryPayload::Blank,
                    },
                    record(name),
                ],
                leader_commit: Some(base),
            };
            let answer = state.raft.append_entries(rpc).await.unwrap();
            assert!(matches!(answer, AppendEntriesResponse::Success));
        }
        let vote = Vote::new_committed(2, x.raft.metrics().borrow().id);
        let send = |state: &Arc<Shared>, name: &str| {
            append(
                State(state.clone()),
                Json(AppendEntriesRequest {
                    vote,
                    prev_log_id: Some(base),
                    entries: vec![record(name)],
                    leader_commit: Some(id),
                }),
            )
        };
        assert!(matches!(
            send(&x, "x").await,
            Ok(Json(Ok(AppendEntriesResponse::Success)))
        ));
        let answer = send(&y, "x").await;
        assert!(
            matches!(answer, Ok(Json(Ok(AppendEntriesResponse::Conflict)))),
            "Raft must discard only the uncommitted suffix"
        );
        assert!(y.local_log.clone().try_get_log_entries(1..).await.unwrap().is_empty());
        assert!(matches!(
            send(&y, "x").await,
            Ok(Json(Ok(AppendEntriesResponse::Success)))
        ));
        for state in [&x, &y] {
            state
                .raft
                .wait(Some(Duration::from_secs(5)))
                .applied_index_at_least(Some(1), "first record committed")
                .await
                .unwrap();
            assert!(holds(state, "ConfigMap/default/x"));
            assert!(!holds(state, "ConfigMap/default/y"));
        }
        assert!(send(&y, "y").await.is_err(), "an applied record must remain unchanged");
        assert_eq!(y.local_log.clone().try_get_log_entries(1..).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn concurrent_appends_wait_for_the_same_replication_turn() {
        let (shared, _ca) = leading("append-turn", &[]).await;
        let held = shared.append_turn.lock().await;
        let request = || AppendEntriesRequest {
            vote: Default::default(),
            prev_log_id: None,
            entries: Vec::new(),
            leader_commit: None,
        };
        let both = async {
            tokio::join!(
                append(State(shared.clone()), Json(request())),
                append(State(shared.clone()), Json(request()))
            )
        };
        tokio::pin!(both);
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut both)
                .await
                .is_err()
        );
        drop(held);
        let (one, two) = tokio::time::timeout(Duration::from_secs(5), both).await.unwrap();
        assert!(one.is_ok() && two.is_ok());
    }

    /// A store in format 3 whose members do not all say they read 4 is not moved to 4 (and in 3
    /// the leader writes a signed request's change bare: `signed_wrap_at_format_4_and_bare_below`):
    /// a T-0779 kithd, which reads 3, refuses every signed entry at apply, and its store would part
    /// from the others' (T-0783).
    #[tokio::test]
    async fn store_format_3_with_a_member_reading_3_gets_no_signed_entry() {
        let (shared, _ca) = leading("format-3-held", &[]).await;
        shared.write(Command::MarkSigned).await.unwrap();
        // A Node about to be a member, whose kithd says it reads 3, lately.
        let id = 7_233_003;
        let text = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: format-3-old}\nspec: {}\n";
        let node = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        let status = serde_json::json!({ "address": "10.0.0.3:7443", "raftId": id.to_string() });
        {
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(node).unwrap();
            store.set_status("Node/format-3-old", Some(status)).unwrap();
        }
        HEARD.lock().unwrap().insert(id, (3, Instant::now()));
        let format = |shared: &Shared| kith_store::format_of(&shared.store.lock().unwrap().store);
        let mut said = Vec::new();
        mark(&shared, &mut said, false).await.unwrap();
        assert_eq!((format(&shared), said.len()), (3, 1), "{said:?}");
        // Once it says 4, the store moves.
        HEARD.lock().unwrap().insert(id, (4, Instant::now()));
        mark(&shared, &mut said, false).await.unwrap();
        assert_eq!(format(&shared), 4);
        // The same member must announce format 5 before any time is required.
        mark(&shared, &mut said, false).await.unwrap();
        assert_eq!(format(&shared), 4);
        HEARD.lock().unwrap().insert(id, (5, Instant::now()));
        mark(&shared, &mut said, true).await.unwrap();
        assert_eq!(format(&shared), 4);
        mark(&shared, &mut said, false).await.unwrap();
        assert_eq!(format(&shared), 5);
        // Every later mark waits for the same member. In particular a format 6
        // member keeps the format 7 rules dormant throughout the rolling update.
        for wanted in 6..=kith_store::FORMAT {
            HEARD.lock().unwrap().insert(id, (wanted - 1, Instant::now()));
            mark(&shared, &mut said, false).await.unwrap();
            assert_eq!(format(&shared), wanted - 1);
            HEARD.lock().unwrap().insert(id, (wanted, Instant::now()));
            if wanted == 7 {
                let held = shared.order.write().await;
                let waiting = mark(&shared, &mut said, false);
                tokio::pin!(waiting);
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), &mut waiting)
                        .await
                        .is_err(),
                    "the mark must wait for membership"
                );
                assert_eq!(format(&shared), wanted - 1);
                drop(held);
                waiting.await.unwrap();
            } else {
                mark(&shared, &mut said, false).await.unwrap();
            }
            assert_eq!(format(&shared), wanted);
        }
        // A second look after the last mark must not wait for a nonexistent format.
        mark(&shared, &mut said, false).await.unwrap();
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(format(&shared), kith_store::FORMAT);
    }

    #[tokio::test]
    async fn a_ready_leader_does_not_wait_for_another_timer_between_formats() {
        let (shared, _ca) = leading("format-immediate", &[]).await;
        let slot = crate::os::test_slot::hold();
        slot.set(true, true);
        let (_stop, stopping) = watch::channel(false);
        tokio::time::timeout(Duration::from_secs(4), tend_format(shared.clone(), stopping))
            .await
            .expect("a ready store still waited between marks");
        assert_eq!(
            kith_store::format_of(&shared.store.lock().unwrap().store),
            kith_store::FORMAT
        );
    }

    /// A leader whose own slot is still on trial does not move the store's format: if the slot
    /// fails before it is marked good the node falls back to a slot that may not read it (T-0222).
    /// Once the slot is good, it does. Through tend_format, which reads os::ON_SLOT and GOOD.
    #[tokio::test]
    async fn format_waits_for_a_good_slot() {
        let (shared, _ca) = leading("format-good-slot", &[]).await;
        let format = |shared: &Shared| kith_store::format_of(&shared.store.lock().unwrap().store);
        let before = format(&shared);
        let slot = crate::os::test_slot::hold();
        slot.set(true, false);
        tend_format_once(&shared).await;
        assert_eq!(format(&shared), before, "a slot on trial holds the format");
        slot.set(true, true);
        tend_format_once(&shared).await;
        assert_eq!(format(&shared), before + 1);
        // Another leader's mark can arrive after tend_format reads the format.
        shared.write(mark_for(kith_store::FORMAT - 1).unwrap()).await.unwrap();
        mark(&shared, &mut Vec::new(), false).await.unwrap();
        assert_eq!(format(&shared), kith_store::FORMAT);
    }

    /// One pass of tend_format's loop: its stop is already sent, so it returns after one look.
    async fn tend_format_once(shared: &Arc<Shared>) {
        let (stop, stopping) = watch::channel(false);
        stop.send(true).unwrap();
        tend_format(shared.clone(), stopping).await;
    }

    /// A node on trial answers Raft's calls that it reads only the store's current format, so no
    /// leader counts it as reading the next; a good one says what this build reads. Off trial the
    /// store is not asked at all (the closure would panic).
    #[test]
    fn reads_header_takes_no_store_off_trial() {
        assert_eq!(reads(|| 2, true), 2);
        assert_eq!(
            reads(|| panic!("the store is read off trial"), false),
            kith_store::FORMAT
        );
        let now = Instant::now();
        let heard = BTreeMap::from([(2, (reads(|| 2, true), now))]);
        let members = BTreeSet::from([1, 2]);
        assert_eq!(not_reading(&heard, &members, 1, now, 3), BTreeSet::from([2]));
    }

    /// Under `required` a node's own write that cannot be signed fails at once: written bare, a
    /// Volume, Job or Secret is refused at apply, and the caller would be told nothing of it.
    #[tokio::test]
    async fn a_node_that_cannot_sign_its_own_write_fails_it_under_required() {
        use crate::cluster::pinned_peer::{node, shared_of};
        let ca = pki::Ca::create().unwrap();
        // (A cluster whose node key was read, then lost: `Cluster::new` reads it, so it is spoilt after.)
        let mut cluster = crate::cluster::Cluster::new(node(&ca, "cannot-sign-c"), None).unwrap();
        cluster.me.key = "not a key".into();
        let shared = shared_of("cannot-sign", cluster, &[]).await;
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{name: home}}\nspec: {{adminKey: '{}', signing: required}}\n\
             ---\napiVersion: kith.dev/v1\nkind: Secret\nmetadata: {{name: acme-account, namespace: kith-system}}\nspec: {{data: {{}}}}\n",
            "a".repeat(64)
        );
        let mut resources = kith_api::Resource::from_source(&text)
            .unwrap()
            .into_iter()
            .map(Result::unwrap);
        {
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(resources.next().unwrap()).unwrap();
            kith_store::run(store, Command::MarkChecked).unwrap();
        }
        let command = Command::Apply {
            resources: resources.collect(),
            at: 0,
        };
        let said = shared.submit_node(command).await.unwrap_err().to_string();
        assert!(said.contains("cannot sign its own write"), "{said}");
    }

    #[test]
    fn membership_proposal_requires_the_exact_admin_set_and_live_control_nodes() {
        let current = BTreeSet::from([1, 2, 3]);
        let goal = BTreeSet::from([1, 2, 4]);
        let known = BTreeMap::from([1, 2, 3, 4].map(|id| (id, BasicNode::new(format!("n{id}")))));
        let larger = BTreeSet::from([1, 2, 3, 4]);
        for signed in [larger.clone(), BTreeSet::new(), goal.clone()] {
            let finish = membership_change(
                None,
                Some(signed),
                &[current.clone(), larger.clone()],
                &known,
                &current,
                &BTreeSet::new(),
                1,
            );
            assert_eq!(finish, Some(ChangeMembers::ReplaceAllVoters(larger.clone())));
        }
        let automatic = || Some(ChangeMembers::ReplaceAllVoters(goal.clone()));
        let decide = |proposed, approved, present, workers| {
            membership_change(
                proposed,
                approved,
                std::slice::from_ref(&current),
                &known,
                &present,
                &workers,
                1,
            )
        };
        let none = BTreeSet::new;
        assert_eq!(decide(automatic(), None, goal.clone(), none()), automatic());
        assert_eq!(decide(automatic(), Some(none()), goal.clone(), none()), None);
        assert_eq!(decide(None, Some(goal.clone()), goal.clone(), none()), automatic());
        assert_eq!(decide(automatic(), Some(goal.clone()), current.clone(), none()), None);
        assert_eq!(decide(automatic(), Some(goal.clone()), goal.clone(), [4].into()), None);
        assert_eq!(
            decide(
                Some(ChangeMembers::RemoveNodes([3, 4].into())),
                Some(none()),
                goal,
                none()
            ),
            Some(ChangeMembers::RemoveNodes([4].into()))
        );
    }

    #[test]
    fn members_follow_the_nodes_and_a_roaming_one_never_starts_to_vote() {
        let node = |n: u64| (n, BasicNode::new(format!("10.0.0.{n}:7443")));
        let nodes = |ids: &[u64]| ids.iter().map(|n| node(*n)).collect::<BTreeMap<_, _>>();
        let set = |ids: &[u64]| ids.iter().copied().collect::<BTreeSet<_>>();
        // Every known node has the store, unless said otherwise.
        let next = |wanted: &[u64], known: &[u64], voters: &[u64]| {
            next_change(
                1,
                &nodes(wanted),
                &nodes(known),
                &set(voters),
                &set(known),
                &set(&[]),
                &set(&[]),
            )
        };
        let voters = |ids: &[u64]| Some(ChangeMembers::ReplaceAllVoters(set(ids)));

        assert_eq!(next(&[1], &[1], &[1]), None);
        // A second node only receives; with a third, all three vote.
        assert_eq!(next(&[1, 2], &[1], &[1]), Some(ChangeMembers::AddNodes(nodes(&[2]))));
        assert_eq!(next(&[1, 2], &[1, 2], &[1]), None);
        assert_eq!(
            next(&[1, 2, 3], &[1, 2], &[1]),
            Some(ChangeMembers::AddNodes(nodes(&[3])))
        );
        assert_eq!(next(&[1, 2, 3], &[1, 2, 3], &[1]), voters(&[1, 2, 3]));
        // A fourth does not vote, and takes the place of a voter whose Node is deleted.
        assert_eq!(next(&[1, 2, 3, 4], &[1, 2, 3, 4], &[1, 2, 3]), None);
        assert_eq!(next(&[1, 3, 4], &[1, 2, 3, 4], &[1, 2, 3]), voters(&[1, 3, 4]));
        let gone = Some(ChangeMembers::RemoveNodes(set(&[2])));
        assert_eq!(next(&[1, 3, 4], &[1, 2, 3, 4], &[1, 3, 4]), gone);
        // Back under three nodes: one voter, the leader, even if its own Node is gone.
        assert_eq!(next(&[2, 3], &[1, 2, 3], &[1, 2, 3]), voters(&[1]));
        assert_eq!(next(&[2, 3], &[1, 2, 3], &[1]), None);
        // A node that moved is told to the others.
        let mut moved = nodes(&[1, 2]);
        moved.insert(2, BasicNode::new("10.0.0.9:7443"));
        let told = next_change(1, &moved, &nodes(&[1, 2]), &set(&[1]), &set(&[2]), &set(&[]), &set(&[]));
        let there = BTreeMap::from([(2, BasicNode::new("10.0.0.9:7443"))]);
        assert_eq!(told, Some(ChangeMembers::SetNodes(there)));

        // A node that does not have the store does not get to vote: not the dead one of
        // three, and not one of two while the third is still catching up.
        let all = nodes(&[1, 2, 3]);
        assert_eq!(
            next_change(1, &all, &all, &set(&[1]), &set(&[]), &set(&[]), &set(&[])),
            None
        );
        assert_eq!(
            next_change(1, &all, &all, &set(&[1]), &set(&[3]), &set(&[]), &set(&[])),
            None
        );
        assert_eq!(
            next_change(1, &all, &all, &set(&[1]), &set(&[2, 3]), &set(&[]), &set(&[])),
            voters(&[1, 2, 3])
        );
        // With four, the three that have it; a voter that falls behind stays one.
        let four = nodes(&[1, 2, 3, 4]);
        assert_eq!(
            next_change(1, &four, &four, &set(&[1]), &set(&[3, 4]), &set(&[]), &set(&[])),
            voters(&[1, 3, 4])
        );
        assert_eq!(
            next_change(1, &four, &four, &set(&[1, 2, 3]), &set(&[4]), &set(&[]), &set(&[])),
            None
        );
        // A voter that is lost gives way to a node that is there, and stays when there is none.
        // A node that roams does not start to vote, and does not count towards three:
        // of three nodes with one roaming, one votes; of four, the three that stay.
        let roams = |all: &BTreeMap<u64, BasicNode>, voters: &[u64], current: &[u64]| {
            next_change(1, all, all, &set(voters), &set(current), &set(&[]), &set(&[3]))
        };
        assert_eq!(roams(&all, &[1], &[2, 3]), None);
        assert_eq!(roams(&four, &[1], &[2, 3, 4]), voters(&[1, 2, 4]));
        assert_eq!(roams(&four, &[1, 2, 3], &[2, 3, 4]), voters(&[1, 2, 4]));
        // Saying that voters roam never leaves fewer of them: the leader (1) and 4, with
        // only 2 and 3 staying, go on voting as three.
        let leader = next_change(
            1,
            &four,
            &four,
            &set(&[1, 2, 3]),
            &set(&[2, 3, 4]),
            &set(&[]),
            &set(&[1, 4]),
        );
        assert_eq!(leader, None);
        let most = next_change(
            1,
            &all,
            &all,
            &set(&[1, 2, 3]),
            &set(&[2, 3]),
            &set(&[]),
            &set(&[1, 2, 3]),
        );
        assert_eq!(most, None);
        let lost =
            |current: &[u64]| next_change(1, &four, &four, &set(&[1, 2, 3]), &set(current), &set(&[2]), &set(&[]));
        assert_eq!(lost(&[2, 3, 4]), voters(&[1, 3, 4]));
        assert_eq!(lost(&[2, 3]), None);
        assert_eq!(
            next_change(1, &all, &all, &set(&[1, 2, 3]), &set(&[2, 3]), &set(&[2]), &set(&[])),
            None
        );
        // When a voter's Node is deleted and nobody is ready to take its place, two go on.
        let left = nodes(&[1, 3, 4]);
        assert_eq!(
            next_change(1, &left, &four, &set(&[1, 2, 3]), &set(&[]), &set(&[]), &set(&[])),
            voters(&[1, 3])
        );
    }

    /// A node `{tag}-c` that leads a cluster of its own, whose store lets the Identity alice
    /// apply ConfigMaps (by `RoleBinding/alice-writes`), with a control Node for each of `controls`.
    async fn leading(tag: &str, controls: &[&str]) -> (Arc<Shared>, pki::Ca) {
        use crate::cluster::pinned_peer::{node, shared_with};
        let ca = pki::Ca::create().unwrap();
        let shared = shared_with(tag, node(&ca, &format!("{tag}-c")), &[]).await;
        for name in controls {
            let text = format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{name: {name}}}\nspec: {{}}\n");
            let node = kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap();
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(node).unwrap();
            // Joined: a Node made by hand is not let in.
            let joined = serde_json::json!({ "raftId": kith_store::node_id(name).to_string() });
            store.set_status(&format!("Node/{name}"), Some(joined)).unwrap();
        }
        let id = shared.raft.metrics().borrow().id;
        let one = BTreeMap::from([(id, BasicNode::new(""))]);
        shared.raft.initialize(one).await.unwrap();
        let leads = shared.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let access = "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: alice}\nspec: {}\n---\n\
                      apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: maps}\n\
                      spec: {rules: [{kinds: [ConfigMap], verbs: [apply]}]}\n---\n\
                      apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: alice-writes}\n\
                      spec: {role: maps, subjects: [alice]}\n";
        let resources = kith_api::Resource::from_source(access).unwrap();
        let resources = resources.into_iter().map(Result::unwrap).collect();
        let at = kith_api::store::now();
        shared.write(Command::Apply { resources, at }).await.unwrap();
        (shared, ca)
    }

    /// A write kept here is put in the log by the node that leads, and by one that does not lead
    /// it is not (nor passed on to a leader): `false`, to be planned again from that node's view.
    #[tokio::test]
    async fn write_here_is_put_by_the_leader_and_never_passed_on() {
        let (leader, ca) = leading("write-here", &[]).await;
        let kept = map("kept");
        let apply = |resource| Command::Apply {
            resources: vec![resource],
            at: kith_api::store::now(),
        };
        assert_eq!(leader.write_here(apply(kept)).await, Ok(true));
        assert!(holds(&leader, "ConfigMap/default/kept"));
        // A node whose raft was never started leads nothing.
        let other = crate::cluster::pinned_peer::shared_with(
            "write-here-other",
            crate::cluster::pinned_peer::node(&ca, "write-here-other"),
            &[],
        )
        .await;
        assert_eq!(other.write_here(apply(map("not-kept"))).await, Ok(false));
        assert!(!holds(&other, "ConfigMap/default/not-kept"));
    }

    #[tokio::test]
    async fn submit_node_here_is_put_by_the_leader_and_left_at_once_by_one_that_leads_no_more() {
        let (leader, ca) = leading("node-here", &[]).await;
        let apply = |resource| Command::Apply {
            resources: vec![resource],
            at: kith_api::store::now(),
        };
        assert_eq!(leader.submit_node_here(apply(map("kept-here"))).await.ok(), Some(true));
        assert!(holds(&leader, "ConfigMap/default/kept-here"));
        // A node whose raft was never started leads nothing: its planned write is left, not sent on
        // (a new leader would overwrite what it planned from its own view), and not waited for.
        let other = crate::cluster::pinned_peer::shared_with(
            "node-here-other",
            crate::cluster::pinned_peer::node(&ca, "node-here-other"),
            &[],
        )
        .await;
        let started = std::time::Instant::now();
        assert_eq!(
            other.submit_node_here(apply(map("not-kept-here"))).await.ok(),
            Some(false)
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "left after {:?}",
            started.elapsed()
        );
        assert!(!holds(&other, "ConfigMap/default/not-kept-here"));
    }

    /// What kithd's own fetcher writes is accepted: a Package of a Repository carries the annotation
    /// that says so, and only people's applies are asked that it is not applied by hand.
    #[tokio::test]
    async fn a_package_kithd_fetched_from_a_repository_is_accepted_when_kithd_writes_it() {
        let (leader, _ca) = leading("package-repo", &[]).await;
        let text = "apiVersion: kith.dev/v1\nkind: Package\n\
                    metadata: {name: maps-1.0.0, annotations: {'kith.dev/repository': 'https://registry.example.com'}}\n\
                    spec: {version: 1.0.0, files: {}}\n";
        let package = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        let key = package.key();
        let written = leader
            .submit_node(Command::Apply {
                resources: vec![package],
                at: kith_api::store::now(),
            })
            .await;
        assert!(written.is_ok(), "the fetcher's own Package was refused");
        assert!(holds(&leader, &key), "{key} is not stored");
        // A resource kithd writes again, whose owner (a Release) is gone, is not refused either (what
        // `claims` says of a people's apply: a Secret kithd keeps, a Node's cordon).
        let owned = format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: owned, annotations: {{'{}': 'Release/gone'}}}}\n\
             spec: {{data: {{a: b}}}}\n",
            crate::releases::OWNER
        );
        let owned = kith_api::Resource::from_source(&owned).unwrap().remove(0).unwrap();
        let owned_key = owned.key();
        let written = leader
            .submit_node(Command::Apply {
                resources: vec![owned],
                at: kith_api::store::now(),
            })
            .await;
        assert!(written.is_ok(), "a resource whose owner is gone was refused");
        assert!(holds(&leader, &owned_key), "{owned_key} is not stored");
    }

    /// A rollback of a native kind is asked what applying the revision it goes back to is asked: a
    /// Service that claimed a LAN name at revision 1 is not put back once another Service holds it.
    #[tokio::test]
    async fn a_rollback_is_refused_where_applying_its_revision_would_be() {
        let (leader, _ca) = leading("rollback-lan", &[]).await;
        let service = |namespace: &str, name: &str, lan: &str| {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{name: {name}, namespace: {namespace}}}\n\
                 spec: {{selector: {{app: x}}, ports: [{{port: 80}}]{lan}}}\n"
            );
            kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap()
        };
        let apply = |resource| Command::Apply {
            resources: vec![resource],
            at: kith_api::store::now(),
        };
        let lan = ", lan: {name: shared}";
        assert!(leader.submit(apply(service("a", "x", lan))).await.is_ok());
        assert!(leader.submit(apply(service("a", "x", ""))).await.is_ok());
        assert!(leader.submit(apply(service("b", "y", lan))).await.is_ok());
        let key = service("a", "x", "").key();
        let back = leader
            .submit(Command::Rollback {
                key,
                to: 1,
                at: kith_api::store::now(),
            })
            .await;
        assert!(back.is_err(), "rolled back to a LAN name another Service holds");
    }

    /// The release controller treats a logged delete of a missing object as complete.
    /// It must be able to distinguish that result from a failure to submit the delete.
    #[tokio::test]
    async fn the_leader_reports_a_missing_delete_as_logged() {
        let (shared, _) = leading("logged-delete", &[]).await;
        let key = "ConfigMap/default/missing";
        let (reply, logged) = shared.submit_node_logged(Command::Delete { key: key.into() }).await;
        assert!(matches!(reply, Err(Error::NotFound(ref gone)) if gone == key));
        assert!(logged, "the state machine answered the delete");
    }

    fn map(name: &str) -> kith_api::Resource {
        let text =
            format!("apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: {name}}}\nspec: {{data: {{a: b}}}}\n");
        kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap()
    }

    fn unbind() -> Command {
        Command::Delete {
            key: "RoleBinding/alice-writes".into(),
        }
    }

    fn alice() -> Caller {
        Caller::Identity("alice".into())
    }

    fn holds(shared: &Shared, key: &str) -> bool {
        shared.store.lock().unwrap().store.get(key).is_some()
    }

    /// Alice's write is let through by her Role as it comes, and her RoleBinding is deleted
    /// before the write is in the log: asked again in the log's order, it is refused.
    #[tokio::test]
    async fn rechecked_refuses_a_write_ordered_after_its_role_went() {
        let (shared, _ca) = leading("recheck-order", &[]).await;
        let first = crate::api::applied(&shared, &alice(), vec![map("first")]).await;
        assert!(
            first.is_ok() && holds(&shared, "ConfigMap/default/first"),
            "alice's Role did not let her write"
        );

        // An access change holds the log: alice's write is asked about and let through, then
        // waits its turn while her RoleBinding goes (by Raft itself, past the turn held here).
        let alone = shared.order.write().await;
        let waiting = shared.clone();
        let late = tokio::spawn(async move { crate::api::applied(&waiting, &alice(), vec![map("late")]).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!late.is_finished(), "the write did not wait for the access change");
        shared.raft.client_write(unbind()).await.unwrap();
        drop(alone);
        match late.await.unwrap() {
            Err(crate::api::ApiError::Store(Error::Invalid(why))) => {
                assert!(why.contains("decided again") && why.contains("ConfigMap"), "{why}")
            }
            Err(_) => panic!("refused for another reason"),
            Ok(_) => panic!("a write ordered after its RoleBinding went was applied"),
        }
        assert!(
            !holds(&shared, "ConfigMap/default/late"),
            "the refused write is in the store"
        );
        // And her next write is refused where it comes in, as before.
        let next = crate::api::applied(&shared, &alice(), vec![map("next")]).await;
        assert!(matches!(next, Err(crate::api::ApiError::Refused(_))));
    }

    /// An Identity's own change to who may do what is decided again too: once its right to make
    /// it went, no apply, delete or rollback of a Role, RoleBinding or Identity of its is applied.
    #[tokio::test]
    async fn rechecked_refuses_an_access_change_by_one_whose_right_went() {
        let (shared, _ca) = leading("recheck-keys", &[]).await;
        let apply = |text: &str| Command::Apply {
            resources: kith_api::Resource::from_source(text)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect(),
            at: kith_api::store::now(),
        };
        let keys = "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: keys}\n\
                    spec: {rules: [{kinds: [Role, RoleBinding, Identity], verbs: [apply, delete]}]}\n---\n\
                    apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: alice-keys}\n\
                    spec: {role: keys, subjects: [alice]}\n";
        shared.write(apply(keys)).await.unwrap();
        // While it is bound, the change is hers to make.
        let spare = "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: spare}\n\
                     spec: {rules: [{kinds: [ConfigMap], verbs: [get]}]}\n";
        let made = shared.submit_as(apply(spare), Some(&alice())).await;
        assert!(made.is_ok() && holds(&shared, "Role/spare"), "{made:?}");
        let revoke = Command::Delete {
            key: "RoleBinding/alice-keys".into(),
        };
        shared.write(revoke).await.unwrap();

        let kept = ["Role/maps", "Role/spare", "RoleBinding/alice-writes", "Identity/alice"];
        let now = |shared: &Shared| {
            let state = shared.store.lock().unwrap();
            kept.map(|key| state.store.get(key).cloned())
        };
        let before = now(&shared);
        let mut tried = vec![
            apply(
                "apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: alice-all}\n\
                 spec: {role: keys, subjects: [alice]}\n",
            ),
            apply(
                "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: maps}\n\
                 spec: {rules: [{kinds: [ConfigMap, Secret, Role, RoleBinding], verbs: [apply, delete]}]}\n",
            ),
            apply("apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: bob}\nspec: {}\n"),
        ];
        for key in kept {
            let at = kith_api::store::now();
            tried.push(Command::Delete { key: key.into() });
            tried.push(Command::Rollback {
                key: key.into(),
                to: 1,
                at,
            });
        }
        for (n, command) in tried.into_iter().enumerate() {
            let said = format!("{command:?}");
            // Hers, and hers as passed on by another node.
            let who = match n % 2 {
                0 => alice(),
                _ => Caller::Via("recheck-keys-f".into(), Box::new(alice())),
            };
            match shared.submit_as(command, Some(&who)).await {
                Err(Error::Invalid(why)) => assert!(why.contains("decided again"), "{said}: {why}"),
                done => panic!("{said} by {who}: {done:?}"),
            }
        }
        assert!(now(&shared) == before, "a refused access change is in the store");
        assert!(!holds(&shared, "RoleBinding/alice-all") && !holds(&shared, "Identity/bob"));
    }

    /// A write passed on by another control node says whose it is, and the leader decides
    /// it again; one that says no one is the node's own, and a name that is no Identity's is refused.
    #[tokio::test]
    async fn rechecked_through_a_follower() {
        use crate::cluster::pinned_peer::{at, node, shared_with};
        use crate::cluster::{Cluster, listen, node_router};
        let (shared, ca) = leading("recheck-via", &["recheck-via-f"]).await;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let c = node(&ca, "recheck-via-c");
        let listener = listen(tcp, pki::server_config(&c).unwrap()).unwrap();
        let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let f = node(&ca, "recheck-via-f");
        let client = Cluster::new(f.clone(), None).unwrap();
        let client = client.to(&at("recheck-via-c", &address, None)).unwrap();
        let url = format!("https://{address}/v1/raft/write");
        // A worker that names an Identity too: what it may write is a worker's, whoever it names.
        let worker = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: recheck-via-w}\nspec: {trust: worker}\n";
        let worker = kith_api::Resource::from_source(worker).unwrap().remove(0).unwrap();
        {
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(worker).unwrap();
            let joined = serde_json::json!({ "raftId": kith_store::node_id("recheck-via-w").to_string() });
            store.set_status("Node/recheck-via-w", Some(joined)).unwrap();
        }
        let worker = Cluster::new(node(&ca, "recheck-via-w"), None).unwrap();
        let worker = worker.to(&at("recheck-via-c", &address, None)).unwrap();
        let send_as = |client: &reqwest::Client, command: Command, who: Option<&[u8]>| {
            let call = client.post(&url).json(&command);
            let call = match who {
                Some(name) => call.header(access::FOR, reqwest::header::HeaderValue::from_bytes(name).unwrap()),
                None => call,
            };
            async move {
                let said = call.send().await.unwrap().text().await.unwrap();
                serde_json::from_str::<Option<(Reply, u64)>>(&said).unwrap_or_else(|e| panic!("{e}: {said}"))
            }
        };
        let send = |command, who: Option<&str>| send_as(&client, command, who.map(str::as_bytes));
        let apply = |name: &str| Command::Apply {
            resources: vec![map(name)],
            at: kith_api::store::now(),
        };
        let written = |text: &str| Command::Apply {
            resources: kith_api::Resource::from_source(text)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect(),
            at: kith_api::store::now(),
        };
        let bind = |name: &str| {
            written(&format!(
                "apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {{name: {name}}}\nspec: {{role: keys, subjects: [alice]}}\n"
            ))
        };
        let keys = "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: keys}\n\
                    spec: {rules: [{kinds: [Role, RoleBinding, Identity], verbs: [apply, delete]}]}\n---\n\
                    apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: alice-keys}\n\
                    spec: {role: keys, subjects: [alice]}\n";
        shared.write(written(keys)).await.unwrap();

        // While her RoleBindings are there, alice's writes passed on are taken, a RoleBinding too.
        let said = send(apply("via-1"), Some("alice")).await;
        assert!(matches!(said, Some((Ok(_), index)) if index > 0), "{said:?}");
        let said = send(bind("via-bound"), Some("alice")).await;
        assert!(matches!(said, Some((Ok(_), _))), "{said:?}");
        assert!(holds(&shared, "RoleBinding/via-bound"));
        let revoke = |key: &str| Command::Delete { key: key.into() };
        shared.write(revoke("RoleBinding/via-bound")).await.unwrap();
        // A name that is no Identity's is not taken as one, nor one that is not text.
        let said = send_as(&client, apply("via-2"), Some(b"\xff")).await;
        assert!(
            matches!(&said, Some((Err(Error::Invalid(why)), 0)) if why.contains("names no Identity")),
            "{said:?}"
        );
        assert!(!holds(&shared, "ConfigMap/default/via-2"));
        // The admin's own write, forwarded by a follower, says `local socket`: taken as the admin's.
        let said = send_as(&client, apply("via-admin"), Some(b"local socket")).await;
        assert!(matches!(said, Some((Ok(_), index)) if index > 0), "{said:?}");
        assert!(holds(&shared, "ConfigMap/default/via-admin"));
        shared.write(unbind()).await.unwrap();
        shared.write(revoke("RoleBinding/alice-keys")).await.unwrap();

        // Her right to change access went on the leader: passed on, she cannot bind herself
        // again, nor make an Identity.
        let identity = written("apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: bob}\nspec: {}\n");
        for command in [bind("via-rebound"), identity] {
            let said = send(command, Some("alice")).await;
            assert!(
                matches!(&said, Some((Err(Error::Invalid(why)), 0)) if why.contains("decided again")),
                "{said:?}"
            );
        }
        assert!(!holds(&shared, "RoleBinding/via-rebound") && !holds(&shared, "Identity/bob"));

        // A worker's write is held to what a worker may write, whatever Identity it names.
        let mut worker_said = vec![];
        for (n, name) in [None, Some(&b"alice"[..]), Some(b"local socket"), Some(b"\xff")]
            .into_iter()
            .enumerate()
        {
            let mut os = serde_json::Map::new();
            os.insert("os".into(), format!("v{n}").into());
            let mine = Command::Patch {
                statuses: vec![("Node/recheck-via-w".into(), os)],
            };
            let said = send_as(&worker, mine, name).await;
            let theirs = Command::Apply {
                resources: vec![map(&format!("worker-{n}"))],
                at: kith_api::store::now(),
            };
            let refused = send_as(&worker, theirs, name).await;
            worker_said.push((matches!(said, Some((Ok(_), _))), refused));
        }
        for (n, (taken, refused)) in worker_said.into_iter().enumerate() {
            assert!(taken, "the worker's own status was not taken (header {n})");
            assert!(
                matches!(&refused, Some((Err(Error::Invalid(why)), 0)) if !why.contains("decided again") && !why.contains("names no Identity")),
                "{refused:?}"
            );
            assert!(!holds(&shared, &format!("ConfigMap/default/worker-{n}")));
        }

        // After it went: the follower's own forward says alice's, and the leader refuses it.
        let follower = shared_with("recheck-via-f", f, &[at("recheck-via-c", &address, None)]).await;
        let id = follower.raft.metrics().borrow().id;
        follower
            .raft
            .initialize(BTreeMap::from([(id, BasicNode::new(""))]))
            .await
            .unwrap();
        let applied = follower.raft.wait(Some(Duration::from_secs(30)));
        applied.applied_index_at_least(Some(0), "applies").await.unwrap();
        let leader = BasicNode::new(&address);
        match follower.forward(1, &leader, &apply("via-3"), Some(&alice())).await {
            Forward::Done(Err(Error::Invalid(why)), _) => assert!(why.contains("decided again"), "{why}"),
            Forward::Done(reply, _) => panic!("the leader did not decide again: {reply:?}"),
            _ => panic!("the leader was not reached"),
        }
        assert!(!holds(&shared, "ConfigMap/default/via-3"));
        // The same write sent as the node's own (no one named) is held to the node's list, where a
        // ConfigMap is an admin's kind: refused, and not written.
        let said = send(apply("via-4"), None).await;
        assert!(
            matches!(&said, Some((Err(Error::Invalid(why)), 0)) if why.contains("does not write this kind as itself")),
            "{said:?}"
        );
        assert!(!holds(&shared, "ConfigMap/default/via-4") && holds(&shared, "ConfigMap/default/via-1"));
    }

    /// A field that came with a format is refused until its mark whichever way it comes in, with a value
    /// or with null: over the API and in a dry run, from a controller, a Source or a Release, as a node's
    /// own write, and passed on by another node, which may be one that is not updated yet. So is a mapping
    /// written as a list, which has no names, before the mark and after it.
    #[tokio::test]
    async fn every_way_in_refuses_a_field_before_its_format() {
        use crate::cluster::pinned_peer::{at, node};
        use crate::cluster::{Cluster, listen, node_router};
        let (shared, ca) = leading("new-field", &["new-field-f"]).await;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&node(&ca, "new-field-c")).unwrap()).unwrap();
        let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let client = Cluster::new(node(&ca, "new-field-f"), None).unwrap();
        let client = client.to(&at("new-field-c", &address, None)).unwrap();
        let passed = async |command: Command| {
            let call = client.post(format!("https://{address}/v1/raft/write")).json(&command);
            let said = call.header(access::FOR, "local socket").send().await.unwrap();
            let said = said.text().await.unwrap();
            match serde_json::from_str::<Option<(Reply, u64)>>(&said).unwrap().unwrap() {
                (Ok(_), _) => "taken".to_string(),
                (Err(why), _) => why.to_string(),
            }
        };
        shared.write_at(Command::MarkDrain).await.unwrap();
        let api = |said: Result<Vec<kith_api::store::Change>, crate::api::ApiError>| match said {
            Ok(_) => "taken".to_string(),
            Err(crate::api::ApiError::Store(why)) => why.to_string(),
            Err(_) => "refused for something else".to_string(),
        };
        let log = |said: Result<Done, Error>| said.map_or_else(|why| why.to_string(), |_| "taken".to_string());
        let ways = async |resource: serde_json::Value| {
            let resources: Vec<kith_api::Resource> = vec![serde_json::from_value(resource).unwrap()];
            let apply = || Command::Apply {
                resources: resources.clone(),
                at: 1,
            };
            let here = shared.submit_node_here(apply()).await;
            let alone = shared.write_here(apply()).await;
            [
                (
                    "API",
                    api(crate::api::applied(&shared, &Caller::Admin, resources.clone()).await),
                ),
                (
                    "dry run",
                    api(crate::api::plan(&shared, &Caller::Admin, resources.clone()).await),
                ),
                ("controller", log(shared.submit(apply()).await)),
                ("node", log(shared.submit_node(apply()).await)),
                ("Source", here.map_or_else(|why| why.to_string(), |_| "taken".into())),
                ("leader", alone.map_or_else(|why| why, |_| "taken".into())),
                ("log", log(shared.write(apply()).await)),
                ("another node", passed(apply()).await),
            ]
        };
        let by_position = serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "Source", "metadata": { "name": "n" },
            "spec": { "git": ["https://git.example/r", null, null, ["k"]] },
        });
        let mut asked = 0;
        for field in kith_store::fields::NEW {
            for kind in field.kinds {
                for value in [serde_json::json!(null), serde_json::json!([])] {
                    let resource = serde_json::json!({
                        "apiVersion": "kith.dev/v1", "kind": kind, "metadata": { "name": "n" },
                        "spec": field.around(value),
                    });
                    for (way, said) in ways(resource).await {
                        let sentence = format!("spec.{} can be used only after every node is updated", field.at);
                        assert!(said.contains(&sentence), "{kind}, {way}: {said}");
                        asked += 1;
                    }
                }
            }
        }
        assert_eq!(asked % 16, 0);
        assert!(asked >= 64);
        for mark in [Command::MarkDrain, Command::MarkFields] {
            shared.write_at(mark).await.unwrap();
            for (way, said) in ways(by_position.clone()).await {
                assert!(
                    said.contains("spec.git is a mapping: write its fields by name"),
                    "{way}: {said}"
                );
            }
        }
        assert!(!holds(&shared, "Source/default/n") && !holds(&shared, "KindDefinition/n"));
        let source = "apiVersion: kith.dev/v1\nkind: Source\nmetadata: { name: n }\n\
                      spec: { git: { url: 'https://git.example/r', signers: [k] } }\n";
        let resources = vec![kith_api::Resource::from_source(source).unwrap().remove(0).unwrap()];
        assert_eq!(passed(Command::Apply { resources, at: 1 }).await, "taken");
    }

    /// The store's format is changed only by the leader's own `tend_format`, and a signed entry is
    /// written only by the leader that checked the request: a mark another node sends is taken
    /// only once the store is in its format (a no-op then), and a Signed entry is refused
    /// whoever it says it is for, in every format (T-0783).
    #[tokio::test]
    async fn raft_write_refuses_the_format_and_signed_entries_from_outside() {
        use crate::cluster::pinned_peer::{at, node};
        use crate::cluster::{Cluster, listen, node_router};
        let (shared, ca) = leading("format-out", &["format-out-f"]).await;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&node(&ca, "format-out-c")).unwrap()).unwrap();
        let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let client = Cluster::new(node(&ca, "format-out-f"), None).unwrap();
        let client = client.to(&at("format-out-c", &address, None)).unwrap();
        let url = format!("https://{address}/v1/raft/write");
        let send = |command: Command, headers: &[(&str, &str)]| {
            let mut call = client.post(&url).json(&command);
            for (name, value) in headers {
                call = call.header(*name, *value);
            }
            async move {
                let said = call.send().await.unwrap().text().await.unwrap();
                serde_json::from_str::<Option<(Reply, u64)>>(&said).unwrap_or_else(|e| panic!("{e}: {said}"))
            }
        };
        let format = |shared: &Shared| kith_store::format_of(&shared.store.lock().unwrap().store);
        let headers: [&[(&str, &str)]; 5] = [
            &[],
            &[(access::FOR, "local socket")],
            &[(access::FOR, "alice")],
            &[(WORKER, "format-out-f")],
            &[(access::FOR, "local socket"), (WORKER, "format-out-f")],
        ];
        let refused = |said: &Option<(Reply, u64)>, why: &str| matches!(said, Some((Err(Error::Invalid(said)), 0)) if said.contains(why));
        let signed = || Command::Signed {
            proposed_at: None,
            header: String::new(),
            method: "POST".into(),
            path: "/v1/apply".into(),
            body: String::new(),
            command: Box::new(Command::Patch { statuses: vec![] }),
        };
        // In each format: a mark of it or below is an older follower's barrier, a no-op, and
        // taken (said to be alice's or a worker's, it is held to what they may write, and
        // refused); a mark above is refused; a signed entry always is.
        for (now, mark) in [
            (1, None),
            (2, Some(Command::Mark)),
            (3, Some(Command::MarkSigned)),
            (4, Some(Command::MarkChecked)),
            (5, Some(Command::MarkTimed)),
            (6, Some(Command::MarkGuarded)),
            (7, Some(Command::MarkWitnessed)),
            (8, Some(Command::MarkHooks)),
            (9, Some(Command::MarkRegistration)),
            (10, Some(Command::MarkDrain)),
            (11, Some(Command::MarkFields)),
        ] {
            if let Some(mark) = mark {
                shared.write(mark).await.unwrap();
            }
            assert_eq!(format(&shared), now);
            // A remote node's proposal time is never used, even if present.
            let mut incoming = signed();
            if let Command::Signed { proposed_at, .. } = &mut incoming {
                *proposed_at = Some(u64::MAX);
            }
            let before = kith_api::store::now();
            let Command::Signed { proposed_at, .. } = shared.proposal(incoming).unwrap() else {
                unreachable!()
            };
            if now < 5 {
                assert_eq!(proposed_at, None);
            } else {
                assert!((before..=kith_api::store::now()).contains(&proposed_at.unwrap()));
            }
            for (n, headers) in headers.into_iter().enumerate() {
                for (made, mark) in [
                    (2, Command::Mark),
                    (3, Command::MarkSigned),
                    (4, Command::MarkChecked),
                    (5, Command::MarkTimed),
                    (6, Command::MarkGuarded),
                    (7, Command::MarkWitnessed),
                    (8, Command::MarkHooks),
                    (9, Command::MarkRegistration),
                    (10, Command::MarkDrain),
                    (11, Command::MarkFields),
                ] {
                    let said = send(mark, headers).await;
                    match (made <= now, n) {
                        (true, 2 | 3) => assert!(matches!(said, Some((Err(_), 0))), "{headers:?}: {said:?}"),
                        (true, _) => assert!(
                            matches!(said, Some((Ok(_), index)) if index > 0),
                            "{headers:?}: {said:?}"
                        ),
                        (false, _) => assert!(refused(&said, "only the leader changes it"), "{headers:?}: {said:?}"),
                    }
                }
                let said = send(signed(), headers).await;
                assert!(refused(&said, "only the leader writes"), "{headers:?}: {said:?}");
            }
            assert_eq!(format(&shared), now, "the format moved only by the leader");
        }
    }

    /// The store at format 4, with the admin's Cluster (the key of the seed 7 Ed25519 pair the
    /// tests sign with).
    async fn admin_cluster(shared: &Shared) {
        for mark in [Command::Mark, Command::MarkSigned, Command::MarkChecked] {
            shared.write(mark).await.unwrap();
        }
        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{name: home}}\nspec: {{adminKey: {}}}\n",
            pki::hex(ring::signature::KeyPair::public_key(&key).as_ref())
        );
        let resources = kith_api::Resource::from_source(&text)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        shared
            .write(Command::Apply {
                resources,
                at: kith_api::store::now(),
            })
            .await
            .unwrap();
    }

    /// The log's last index, as the leader has it.
    fn last_log(shared: &Shared) -> Option<u64> {
        shared.raft.metrics().borrow().last_log_index
    }

    /// (T-1438) A certificate the admin signed for a person's key, that a control node which does
    /// not lead passes on, is taken by the leader: the Identity has the key. A signature over other
    /// bytes, and a nonce used before, are refused before anything is logged.
    #[tokio::test]
    async fn a_certificate_the_admin_signed_is_taken_when_a_control_node_passes_it_on() {
        use crate::cluster::pinned_peer::{at, node};
        use crate::cluster::{Cluster, listen, node_router};
        let (shared, ca) = leading("cert-relay", &["cert-relay-f"]).await;
        admin_cluster(&shared).await;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&node(&ca, "cert-relay-c")).unwrap()).unwrap();
        let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let client = Cluster::new(node(&ca, "cert-relay-f"), None).unwrap();
        let client = client.to(&at("cert-relay-c", &address, None)).unwrap();
        let url = format!("https://{address}/v1/raft/write");
        let send = |command: Command, headers: &[(&str, &str)]| {
            let mut call = client.post(&url).json(&command);
            for (name, value) in headers {
                call = call.header(*name, *value);
            }
            async move {
                let said = call.send().await.unwrap().text().await.unwrap();
                serde_json::from_str::<Option<(Reply, u64)>>(&said).unwrap_or_else(|e| panic!("{e}: {said}"))
            }
        };
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .public_key_pem();
        let path = "/v1/identities/alice/certificate";
        let body = serde_json::json!({ "publicKey": key }).to_string();
        let cluster = pki::fingerprint(&shared.cluster.as_ref().unwrap().me.ca).unwrap();
        let admin = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let entry = |nonce: &str, signed_body: &str| {
            let asked = access_sign::Asked {
                method: "POST",
                path,
                body: signed_body.as_bytes(),
            };
            let message = access_sign::bytes(&cluster, "*", &asked, "local socket", 4_000_000_000, nonce);
            let sig = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                admin.sign(message.as_bytes()).as_ref(),
            );
            let header = format!("v1; who=local socket; target=*; expires=4000000000; nonce={nonce}; sig={sig}");
            let mut alice = shared
                .store
                .lock()
                .unwrap()
                .store
                .get("Identity/alice")
                .unwrap()
                .clone();
            alice.spec["publicKey"] = key.clone().into();
            Command::Signed {
                proposed_at: None,
                header,
                method: "POST".into(),
                path: path.into(),
                body: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, body.as_bytes()),
                command: Box::new(Command::Apply {
                    resources: vec![alice],
                    at: 0,
                }),
            }
        };
        let from_admin = [(access::FOR, "local socket")];
        // Below KEY_SENT_FORMAT the leader refuses to propose a certificate with a key: nothing is
        // logged, and the Identity is not written. (Taken at KEY_SENT_FORMAT is tested on `certified_at`.)
        let before = last_log(&shared);
        let said = send(entry("00112233445566778899aabbccddee01", &body), &from_admin).await;
        assert!(
            matches!(&said, Some((Err(Error::Invalid(why)), 0)) if why.contains("store format")),
            "{said:?}"
        );
        assert_eq!(last_log(&shared), before, "a refused certificate is not logged");
        assert!(shared.store.lock().unwrap().store.get("Identity/alice").unwrap().spec["publicKey"] != key.as_str());

        // After MarkTimed the follower still forwards an unstamped request. The
        // leader must check it at its own time and reach the certificate format
        // rule, just as it did before the mark.
        shared.write(Command::MarkTimed).await.unwrap();
        let before = last_log(&shared);
        let said = send(entry("00112233445566778899aabbccddee04", &body), &from_admin).await;
        assert!(
            matches!(&said, Some((Err(Error::Invalid(why)), 0)) if why.contains("store format is 5")),
            "{said:?}"
        );
        assert_eq!(
            last_log(&shared),
            before,
            "format 5 also refuses the new certificate before logging it"
        );

        let forged = entry("00112233445566778899aabbccddee02", r#"{"publicKey":"someone else"}"#);
        let said = send(forged, &from_admin).await;
        assert!(
            matches!(said, Some((Err(_), 0))),
            "a forged certificate is refused: {said:?}"
        );
        assert_eq!(last_log(&shared), before, "and nothing of it is logged");
        let replayed = entry("00112233445566778899aabbccddee01", &body);
        let said = send(replayed, &from_admin).await;
        assert!(
            matches!(said, Some((Err(_), 0))),
            "a nonce used before is refused: {said:?}"
        );
        assert_eq!(last_log(&shared), before, "and nothing of it is logged");
    }

    /// (T-1537) A control node's own signed write that the leader would refuse is refused before
    /// it is logged, when the node says how far it has applied (`x-kith-applied`): the log does not
    /// grow for it.
    #[tokio::test]
    async fn a_nodes_own_signed_write_is_checked_before_it_is_logged() {
        use crate::cluster::pinned_peer::{at, node};
        use crate::cluster::{Cluster, listen, node_router};
        let (shared, ca) = leading("own-check", &["own-check-f"]).await;
        admin_cluster(&shared).await;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&node(&ca, "own-check-c")).unwrap()).unwrap();
        let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let client = Cluster::new(node(&ca, "own-check-f"), None).unwrap();
        let client = client.to(&at("own-check-c", &address, None)).unwrap();
        let url = format!("https://{address}/v1/raft/write");
        let applied = shared.raft.metrics().borrow().last_applied.map_or(0, |id| id.index);
        let bad = Command::Signed {
            proposed_at: None,
            header: "v1; who=node:own-check-f; target=*; expires=4000000000; nonce=00112233445566778899aabbccddee03; sig=AAAA"
                .into(),
            method: "POST".into(),
            path: "/v1/apply".into(),
            body: String::new(),
            command: Box::new(Command::Patch { statuses: vec![] }),
        };
        let before = last_log(&shared);
        let said: Option<(Reply, u64)> = client
            .post(&url)
            .json(&bad)
            .header("x-kith-applied", applied.to_string())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(matches!(said, Some((Err(_), 0))), "{said:?}");
        assert_eq!(
            last_log(&shared),
            before,
            "a write the leader would refuse is not logged"
        );
        // Without the header the leader cannot check it on a store the node has applied, so it is
        // proposed as before, and the apply refuses it (the log grows): nothing is refused that was not.
        let said: Option<(Reply, u64)> = client.post(&url).json(&bad).send().await.unwrap().json().await.unwrap();
        assert!(matches!(said, Some((Err(_), index)) if index > 0), "{said:?}");
    }

    /// A write passed on to a node that does not lead (any more) is not decided there, on a
    /// store that may be behind: it is sent back, to be passed to whichever leads.
    #[tokio::test]
    async fn rechecked_only_where_the_log_is_led() {
        use crate::cluster::pinned_peer::{at, node, shared_with};
        use crate::cluster::{Cluster, listen, node_router};
        let ca = pki::Ca::create().unwrap();
        let behind = shared_with("recheck-led-c", node(&ca, "recheck-led-c"), &[]).await;
        {
            let text = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: recheck-led-f}\nspec: {}\n";
            let node = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
            let store = &mut behind.store.lock().unwrap().store;
            store.apply(node).unwrap();
            let joined = serde_json::json!({ "raftId": kith_store::node_id("recheck-led-f").to_string() });
            store.set_status("Node/recheck-led-f", Some(joined)).unwrap();
        }
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&node(&ca, "recheck-led-c")).unwrap()).unwrap();
        let app = node_router(behind.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let client = Cluster::new(node(&ca, "recheck-led-f"), None).unwrap();
        let client = client.to(&at("recheck-led-c", &address, None)).unwrap();
        let command = Command::Apply {
            resources: vec![map("led")],
            at: kith_api::store::now(),
        };
        let call = client.post(format!("https://{address}/v1/raft/write"));
        let said = call.header(access::FOR, "alice").json(&command).send().await.unwrap();
        let said = said.text().await.unwrap();
        // Its store knows no alice: decided here, it would be refused for good.
        let said = serde_json::from_str::<Option<(Reply, u64)>>(&said).unwrap_or_else(|e| panic!("{e}: {said}"));
        assert!(said.is_none(), "{said:?}");
    }

    /// While an access change holds the log, what is no one's (the node's own, a join, the
    /// admin's) goes as it comes.
    #[tokio::test]
    async fn rechecked_leaves_a_nodes_own_writes_alone() {
        let (shared, _ca) = leading("recheck-own", &[]).await;
        let _alone = shared.order.write().await;
        let soon = Duration::from_secs(3);
        let node = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: joins}\nspec: {}\n";
        let node = kith_api::Resource::from_source(node).unwrap().remove(0).unwrap();
        let at = kith_api::store::now();
        let fields = serde_json::json!({ "os": "x" }).as_object().unwrap().clone();
        let writes = [
            (
                Command::Apply {
                    resources: vec![map("own")],
                    at,
                },
                None,
            ),
            (
                Command::Apply {
                    resources: vec![node],
                    at,
                },
                None,
            ),
            (
                Command::Patch {
                    statuses: vec![("Node/joins".into(), fields)],
                },
                None,
            ),
            (
                Command::Apply {
                    resources: vec![map("admin")],
                    at,
                },
                Some(Caller::Admin),
            ),
        ];
        for (command, who) in writes {
            let done = tokio::time::timeout(soon, shared.submit_as(command, who.as_ref())).await;
            assert!(matches!(done, Ok(Ok(_))), "{done:?}");
        }
        assert!(holds(&shared, "ConfigMap/default/own") && holds(&shared, "Node/joins"));
        // What holds the log alone: a change to who may do what, and only that.
        assert!(changes_access(&unbind()));
        assert!(changes_access(&Command::Rollback {
            key: "role/x".into(),
            to: 1,
            at
        }));
        assert!(changes_access(&Command::Import {
            store: Default::default()
        }));
        // (A KindDefinition says whether a kind is namespaced, so which rule matches it.)
        assert!(changes_access(&Command::Delete {
            key: "KindDefinition/widgets".into()
        }));
        assert!(!changes_access(&Command::Delete {
            key: "ConfigMap/default/own".into()
        }));
        assert!(!changes_access(&Command::Status { statuses: vec![] }));
        // A Patch sets fields of a status, never a spec: it cannot reach what access reads of a
        // Role, RoleBinding, Identity, KindDefinition or Cluster, even when it names one.
        let fields = serde_json::Map::from_iter([("signing".to_string(), serde_json::json!("open"))]);
        let mut cluster = map("x");
        cluster.kind = "Cluster".into();
        cluster.metadata.namespace = None;
        cluster.spec = serde_json::json!({"adminKey": "11".repeat(32), "signing": "required"});
        let key = cluster.key();
        let patch = Command::Patch {
            statuses: vec![(key.clone(), fields.clone()), ("Role/x".into(), fields)],
        };
        assert!(!changes_access(&patch));
        let mut store = kith_api::store::Store::default();
        store.apply(cluster).unwrap();
        kith_store::run(&mut store, patch).unwrap();
        assert_eq!(store.get(&key).unwrap().spec["signing"], "required");
    }

    /// What the leader asks again of a rollback, a delete and anything else: the kind's own
    /// right, what the kind reaches into besides, and nothing past an apply, delete or rollback.
    #[test]
    fn rechecked_rollback_delete_and_the_rest() {
        let mut store = kith_api::store::Store::default();
        let access = "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: carol}\nspec: {}\n---\n\
                      apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: dave}\nspec: {}\n---\n\
                      apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: kinds}\n\
                      spec: {rules: [{kinds: [Share, Backup, Release, ConfigMap], verbs: [apply]}]}\n---\n\
                      apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: files}\n\
                      spec: {rules: [{kinds: [Volume, Secret], verbs: [get, apply]}]}\n---\n\
                      apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: carol-kinds}\n\
                      spec: {role: kinds, subjects: [carol, dave]}\n---\n\
                      apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: dave-files}\n\
                      spec: {role: files, subjects: [dave]}\n";
        for resource in kith_api::Resource::from_source(access).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let (carol, dave) = (Caller::Identity("carol".into()), Caller::Identity("dave".into()));
        let back = |key: &str| Command::Rollback {
            key: key.into(),
            to: 1,
            at: kith_api::store::now(),
        };
        let refused = crate::api::refused;
        // Apply on a Share or a Backup is not enough: what it reaches into is asked too.
        let why = refused(&store, &carol, &back("Share/default/s")).expect("a Share without Volume");
        assert!(why.contains("apply Volume") && why.contains("decided again"), "{why}");
        let why = refused(&store, &carol, &back("Backup/default/b")).expect("a Backup without Volume");
        assert!(why.contains("get Volume"), "{why}");
        // With it, both go back.
        assert_eq!(refused(&store, &dave, &back("Share/default/s")), None);
        assert_eq!(refused(&store, &dave, &back("Backup/default/b")), None);
        // A Release goes back while its binding stands, and not once it is gone.
        assert_eq!(refused(&store, &carol, &back("Release/default/r")), None);
        // A delete asks Delete, which Apply is not.
        let delete = Command::Delete {
            key: "ConfigMap/default/m".into(),
        };
        let why = refused(&store, &carol, &delete).expect("a delete without Delete");
        assert!(why.contains("delete ConfigMap"), "{why}");
        // Nothing but an apply, a delete or a rollback is an Identity's to write.
        let why = refused(&store, &dave, &Command::Status { statuses: vec![] }).expect("a Status");
        assert!(why.contains("not an apply, a delete or a rollback"), "{why}");
        store.delete("RoleBinding/carol-kinds").unwrap();
        let why = refused(&store, &carol, &back("Release/default/r")).expect("a Release, unbound");
        assert!(why.contains("apply Release"), "{why}");
    }

    /// Neither wait is past [`PATIENCE`]: an Identity's write behind an access change that
    /// never finishes, and an access change behind an Identity's write that never finishes, are
    /// each refused, to be tried again.
    #[tokio::test]
    async fn rechecked_wait_is_bounded() {
        let ((one, _), (two, _)) = tokio::join!(leading("recheck-wait-1", &[]), leading("recheck-wait-2", &[]));
        let _alone = one.order.write().await;
        let _beside = two.order.read().await;
        let begun = Instant::now();
        let at = kith_api::store::now();
        let theirs = Command::Apply {
            resources: vec![map("waits")],
            at,
        };
        let alice = alice();
        let (written, changed) = tokio::join!(one.submit_as(theirs, Some(&alice)), two.write(unbind()));
        let took = begun.elapsed();
        for done in [written.map(drop), changed.map(drop)] {
            assert!(
                matches!(&done, Err(Error::Io(why)) if why.contains("try again")),
                "{done:?}"
            );
        }
        assert!(took >= PATIENCE && took < PATIENCE + Duration::from_secs(5), "{took:?}");
        assert!(!holds(&one, "ConfigMap/default/waits") && holds(&two, "RoleBinding/alice-writes"));
    }

    /// A node that joined over the LAN and says it has the mesh and serves the API on it is moved
    /// to the address its name gives there, once the leader has shaken hands with it and every node
    /// is on the mesh; its LAN address is kept beside; what it says of the address is not believed.
    #[tokio::test]
    async fn an_address_patch_waits_while_the_leader_switches_the_mesh_endpoint() {
        let (shared, _ca) = leading("lease-switch", &[]).await;
        for field in ["lan", "address"] {
            let command = Command::Patch {
                statuses: vec![(
                    "Node/lease-switch".into(),
                    serde_json::Map::from_iter([(field.into(), "endpoint".into())]),
                )],
            };
            let held = shared.order.write().await;
            let waiting = shared.turn(&command, None);
            tokio::pin!(waiting);
            assert!(
                tokio::time::timeout(Duration::from_millis(50), &mut waiting)
                    .await
                    .is_err()
            );
            drop(held);
            let turn = waiting.await.unwrap();
            assert!(turn.is_some());
            assert!(shared.order.try_write().is_err());
        }
    }

    #[test]
    fn a_lan_node_is_moved_to_its_mesh_address() {
        use serde_json::json;
        let prefix: std::net::Ipv6Addr = "fd00:1:2::".parse().unwrap();
        let on = |name: &str| kith_mesh::node_address(prefix, name).to_string();
        let mut store = kith_api::store::Store::default();
        let nodes = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: a }\n---\n\
                     apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: b }\n";
        for node in kith_api::Resource::from_source(nodes).unwrap() {
            store.apply(node.unwrap()).unwrap();
        }
        let says =
            |api: bool, address: &str| json!({ "key": "07".repeat(32), "port": 51820, "address": address, "api": api });
        let status = |store: &mut kith_api::store::Store, node: &str, at: &str, mesh: Option<serde_json::Value>| {
            let mut status = json!({ "address": at });
            if let Some(mesh) = mesh {
                status["mesh"] = mesh;
            }
            store.set_status(node, Some(status)).unwrap();
        };
        let shook = BTreeMap::from([("b", 5)]);
        let moves =
            |store: &kith_api::store::Store, shook: &BTreeMap<&str, u64>| to_mesh(store, prefix, "a", shook, true);
        // a has no mesh yet, and no handshake with b: nothing moves.
        status(&mut store, "Node/a", "10.9.0.1:7443", None);
        status(&mut store, "Node/b", "10.9.0.2:7443", Some(says(true, &on("b"))));
        assert!(moves(&store, &BTreeMap::new()).is_empty());
        // A handshake that is old does not count; a fresh one does, though a has no key
        // (it holds only its own move back, which says nothing of b's).
        assert!(moves(&store, &BTreeMap::from([("b", SHOOK + 1)])).is_empty());
        assert_eq!(moves(&store, &shook).len(), 1, "a keyless node does not hold b back");
        // Both are on the mesh, but a does not serve the API there (a --listen of its own): it stays.
        status(&mut store, "Node/a", "10.9.0.1:7443", Some(says(false, &on("a"))));
        // b is not shaken hands with yet: it stays on the LAN.
        assert!(moves(&store, &BTreeMap::new()).is_empty());
        // b is moved, with what it said of the address (a trap) not believed, and a stays.
        status(&mut store, "Node/b", "10.9.0.2:7443", Some(says(true, "::1")));
        let moved = moves(&store, &shook);
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].0, "Node/b");
        assert_eq!(moved[0].1["address"], format!("[{}]:7443", on("b")));
        assert_eq!(moved[0].1["lan"], "10.9.0.2:7443");
        // Once moved it is not listed again; a, which leads, is moved when it serves there.
        status(
            &mut store,
            "Node/b",
            &format!("[{}]:7443", on("b")),
            Some(says(true, &on("b"))),
        );
        assert!(moves(&store, &shook).is_empty());
        status(&mut store, "Node/a", "10.9.0.1:7443", Some(says(true, &on("a"))));
        let moved = moves(&store, &shook);
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].0, "Node/a");
        // a, with no fresh handshake with any other node, is not moved.
        assert!(moves(&store, &BTreeMap::new()).is_empty());
        assert!(moves(&store, &BTreeMap::from([("b", SHOOK + 1)])).is_empty());
    }

    /// A node moved to the mesh is taken back to its LAN address when it stops saying it serves
    /// the API there, or its handshake is stale (a missing one only once the leader has looked a while).
    /// Workers and keyless nodes are neither moved nor in the way; a keyless node holds back only the leader's own move.
    #[test]
    fn a_moved_node_goes_back_to_its_lan_address_when_the_mesh_fails_it() {
        use serde_json::json;
        let prefix: std::net::Ipv6Addr = "fd00:1:2::".parse().unwrap();
        let on = |name: &str| kith_mesh::node_address(prefix, name).to_string();
        let mut store = kith_api::store::Store::default();
        let nodes = ["a", "b", "c", "w"].map(|name| {
            let trust = if name == "w" { "worker" } else { "control" };
            format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{ trust: {trust} }}\n")
        });
        for node in kith_api::Resource::from_source(&nodes.join("---\n")).unwrap() {
            store.apply(node.unwrap()).unwrap();
        }
        let mesh = |name: &str, api: bool| json!({ "key": "07".repeat(32), "address": on(name), "api": api });
        let set = |store: &mut kith_api::store::Store, node: &str, address: String, lan: Option<&str>, api: bool| {
            let mut status = json!({ "address": address, "mesh": mesh(node, api) });
            if let Some(lan) = lan {
                status["lan"] = lan.into();
            }
            store.set_status(&format!("Node/{node}"), Some(status)).unwrap();
        };
        let to = |name: &str| format!("[{}]:7443", on(name));
        let look = |store: &kith_api::store::Store, shook: &[(&str, u64)], settled: bool| {
            let moved = to_mesh(store, prefix, "a", &BTreeMap::from_iter(shook.iter().copied()), settled);
            moved.into_iter().collect::<BTreeMap<_, _>>()
        };
        set(&mut store, "a", "10.9.0.1:7443".into(), None, true);
        set(&mut store, "b", to("b"), Some("10.9.0.2:7443"), true);
        // c has no mesh key at all, and w is a worker: neither is moved nor holds b back.
        store
            .set_status("Node/c", Some(json!({ "address": "10.9.0.3:7443" })))
            .unwrap();
        set(&mut store, "w", "10.9.0.4:7443".into(), None, true);
        let fresh = [("b", 5), ("c", 5), ("w", 5)];
        let moved = look(&store, &fresh, true);
        assert!(
            moved.is_empty(),
            "b is where it should be, a waits for c's key, c and w stay: {moved:?}"
        );
        // b, said to be on the mesh and shaken hands with a while ago (not yet twice SHOOK): it stays.
        assert!(look(&store, &[("b", 2 * SHOOK)], true).is_empty());
        // Past that, b goes back to the address it was seen from, and the LAN one is taken off.
        let back = look(&store, &[("b", 2 * SHOOK + 1)], true);
        assert_eq!(back.len(), 1);
        assert_eq!(back["Node/b"]["address"], "10.9.0.2:7443");
        assert!(back["Node/b"]["lan"].is_null());
        // No handshake at all: back, but not before the leader has looked a while.
        assert!(look(&store, &[], false).is_empty());
        assert_eq!(look(&store, &[], true).len(), 1);
        // It stops saying it serves the API (restarted without --mesh): back at once.
        set(&mut store, "b", to("b"), Some("10.9.0.2:7443"), false);
        assert_eq!(look(&store, &[("b", 1)], false)["Node/b"]["address"], "10.9.0.2:7443");
        // A moved node with no `lan` to go back to is left alone.
        set(&mut store, "b", to("b"), None, false);
        assert!(look(&store, &[("b", 1)], true).is_empty());
    }
}
