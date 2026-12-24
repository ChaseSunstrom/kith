//! Independent access checks when a control node returns.

mod guard;
pub(crate) mod readback;
use crate::{Shared, cluster::Peer, pki};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

pub(crate) const PATH: &str = "/v1/raft/access";
const VERSION: &str = "x-kith-access";
const LIMIT: usize = 16 << 20;

#[derive(serde::Deserialize)]
pub(crate) struct At {
    cut: u64,
}

fn control(store: &kith_api::store::Store, peer: &Peer) -> bool {
    let Some(pki::Subject::Node(name, key, _)) = &peer.subject else {
        return false;
    };
    let print = pki::key_print(key);
    store.get(&format!("Node/{name}")).is_some_and(|n| {
        n.spec["trust"] != "worker"
            && n.status
                .as_ref()
                .is_some_and(|s| s["raftId"].is_string() && s["certificate"].as_str() == Some(&print))
    })
}

// The transport may hold a frame or a slice after dropping the HTTP body.
// Give the reservation to the bytes so only the last slice releases it.
struct ReplyBytes {
    active: Arc<Mutex<Vec<NodeId>>>,
    deadline: Option<Arc<crate::cluster::ComparisonDeadline>>,
    who: NodeId,
    data: Vec<u8>,
}

impl ReplyBytes {
    fn reserve(active: &Arc<Mutex<Vec<NodeId>>>, who: NodeId, peer: &Peer) -> Option<Self> {
        let mut peers = active.lock().expect("comparison reservations");
        if peers.len() >= 2 || peers.contains(&who) {
            return None;
        }
        peers.push(who);
        // A single HTTP/1 reply owns this connection's deadline. Neither
        // progress nor a second, refused request can extend it.
        let deadline = peer.comparison.clone();
        if let Some(timer) = &deadline {
            timer.set(Some(Duration::from_secs(10)));
        }
        Some(Self {
            active: active.clone(),
            deadline,
            who,
            data: Vec::new(),
        })
    }
}
impl AsRef<[u8]> for ReplyBytes {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}
impl Drop for ReplyBytes {
    fn drop(&mut self) {
        if let Some(timer) = &self.deadline {
            timer.set(None);
        }
        self.active
            .lock()
            .expect("comparison reservations")
            .retain(|id| *id != self.who);
    }
}

/// A request for corroboration never waits for the replica to become current.
/// Two returning voters may each need the other one's independent answer.
pub(crate) async fn serve(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Query(At { cut }): Query<At>,
) -> Response {
    let Some(pki::Subject::Node(name, ..)) = &peer.subject else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let (applied, data, mut reply) = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        if !control(&state.store, &peer) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let Some(reply) = ReplyBytes::reserve(&shared.recovery.replies, kith_store::node_id(name), &peer) else {
            return (StatusCode::SERVICE_UNAVAILABLE, [(VERSION, "1")]).into_response();
        };
        (state.index(), state.continuity(cut), reply)
    };
    let mut response = match data.and_then(|access| access.encode(LIMIT)) {
        Ok(bytes) => {
            reply.data = bytes;
            axum::body::Bytes::from_owner(reply).into_response()
        }
        Err(_) => StatusCode::CONFLICT.into_response(),
    };
    let headers = response.headers_mut();
    headers.insert(VERSION, "1".parse().unwrap());
    headers.insert(crate::raft::APPLIED, applied.into());
    headers.insert(axum::http::header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

use kith_store::{Continuity, NodeId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Keep only connection information that was trusted locally before returning.
/// This file is local to the replica and never comes from a peer or snapshot.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Pins {
    me: NodeId,
    others: BTreeMap<NodeId, Pin>,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Pin {
    name: String,
    certificate: String,
    address: String,
}

impl Pins {
    fn read(state: &kith_store::State, me: NodeId) -> Result<Option<Self>, String> {
        let mut voters = state.voters();
        // A verified removal applies before the membership controller
        // finishes the joint change. An absent policy means keep them.
        if let Some(approved) = state.voter_policy().filter(|v| !v.is_empty()) {
            voters.retain(|id| approved.contains(id));
        }
        if !voters.remove(&me) || voters.is_empty() || !kith_store::required(&state.store) {
            return Ok(None);
        }
        let mut others = BTreeMap::new();
        for node in state.store.list(Some("Node")) {
            let Some(status) = &node.status else { continue };
            let Some(id) = status["raftId"].as_str().and_then(|text| text.parse::<u64>().ok()) else {
                continue;
            };
            if !voters.contains(&id) {
                continue;
            }
            let name = &node.metadata.name;
            if kith_store::node_id(name) != id || others.contains_key(&id) || node.spec["trust"] == "worker" {
                return Err(format!("voter {id} has no unique control Node"));
            }
            let field = |key: &str| {
                status[key]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{name} has no {key}"))
            };
            others.insert(
                id,
                Pin {
                    name: name.clone(),
                    certificate: field("certificate")?,
                    address: field("address")?,
                },
            );
        }
        if let Some(id) = voters.iter().find(|id| !others.contains_key(id)) {
            return Err(format!("no trusted Node for voter {id}"));
        }
        Ok(Some(Self { me, others }))
    }

    /// Ask every other voter, even if one has already reported a difference.
    /// Each answer is bounded independently, as is the number in memory.
    async fn compare(&self, shared: &Shared, cut: u64, bytes: &[u8]) -> Vec<String> {
        let mut gaps = Vec::new();
        let mut voters = self.others.values();
        while let Some(first) = voters.next() {
            let next = voters.next();
            let (left, right) = tokio::join!(first.ask(shared, cut, bytes), async {
                match next {
                    Some(p) => Some(p.ask(shared, cut, bytes).await),
                    None => None,
                }
            });
            if let Err(why) = left {
                gaps.push(format!("{}: {why}", first.name));
            }
            if let (Some(peer), Some(Err(why))) = (next, right) {
                gaps.push(format!("{}: {why}", peer.name));
            }
        }
        gaps
    }
}

impl Pin {
    async fn ask(&self, shared: &Shared, cut: u64, bytes: &[u8]) -> Result<(), String> {
        let read = async {
            let cluster = shared.cluster.as_ref().ok_or("no cluster")?;
            let client = cluster
                .for_comparison(&self.name, self.certificate.clone())
                .map_err(|_| "could not pin connection")?;
            // Retry the current address under the original certificate.
            let current = {
                let state = shared.store.lock().expect("nothing panics holding the store");
                state
                    .store
                    .get(&format!("Node/{}", self.name))
                    .and_then(|n| n.status.as_ref())
                    .and_then(|s| s["address"].as_str())
                    .filter(|a| *a != self.address)
                    .map(str::to_owned)
            };
            // Bound the wait for headers to leave time for a changed
            // address. A slow body can use the rest of the three seconds.
            let send = |address: &str| {
                let request = client.get(format!("https://{address}{PATH}?cut={cut}"));
                async move {
                    tokio::time::timeout(Duration::from_millis(950), request.send())
                        .await
                        .ok()?
                        .ok()
                }
            };
            let mut reply = match send(&self.address).await {
                Some(reply) => reply,
                None => {
                    let address = current.ok_or("no pinned answer")?;
                    send(&address).await.ok_or("no pinned answer")?
                }
            };
            if !reply.headers().get(VERSION).is_some_and(|h| h == "1") {
                return Err("no access comparison route, update this voter".into());
            }
            if reply.status() == StatusCode::SERVICE_UNAVAILABLE {
                return Err("access comparison busy".into());
            }
            let applied = reply
                .headers()
                .get(crate::raft::APPLIED)
                .and_then(|s| s.to_str().ok()?.parse::<u64>().ok())
                .ok_or("missing applied position")?;
            if applied < cut {
                return Err(format!("applied through {applied}, waiting for {cut}"));
            }
            if reply.status() != StatusCode::OK {
                return Err(format!("no records at {cut}"));
            }
            if reply.content_length().is_some_and(|n| n > LIMIT as u64) {
                return Err("answer too large".into());
            }
            let mut body = Vec::new();
            while let Some(part) = reply.chunk().await.map_err(|_| "incomplete answer")? {
                if part.len() > LIMIT - body.len() {
                    return Err("answer too large".into());
                }
                body.extend_from_slice(&part);
            }
            Continuity::compare(bytes, &body)
        };
        tokio::time::timeout(Duration::from_secs(3), read)
            .await
            .unwrap_or_else(|_| Err("answer timed out".into()))
    }
}

/// Advisory only. Raft, the controllers and request handlers do not wait
/// for another voter to answer a comparison.
pub struct Recovery {
    me: NodeId,
    path: PathBuf,
    replies: Arc<Mutex<Vec<NodeId>>>,
    // Keep the base Raft freshness signal separate. Advisory comparisons,
    // wall-clock corrections and quorum sampling cannot change this Instant.
    last_append: Mutex<Option<Instant>>,
    inner: Mutex<Session>,
}

/// Keep polling inexpensive membership data while a voter is away. Do
/// not rebuild the signed history just to discover the same missing peer.
#[derive(Default)]
struct Retry {
    last: Option<Round>,
    delay: Duration,
    due: Option<Instant>,
}

#[derive(PartialEq, Eq)]
struct Round {
    generation: u64,
    pins: Option<Pins>,
    nearby: Vec<NodeId>,
    replacements: Vec<String>,
}

impl Retry {
    fn ready(&mut self, round: Round, now: Instant) -> bool {
        if self.last.as_ref() != Some(&round) {
            self.last = Some(round);
            self.delay = Duration::ZERO;
            self.due = None;
        }
        self.due.is_none_or(|due| now >= due)
    }

    fn failed(&mut self, changed: bool, now: Instant) {
        self.delay = if changed || self.delay.is_zero() {
            Duration::from_secs(2)
        } else {
            (self.delay * 2).min(Duration::from_secs(60))
        };
        self.due = Some(now + self.delay);
    }
}

/// Ignore moving positions in the warning key. Preserve voter names,
/// including numeric names, and the name of any differing resource.
fn same_warning(a: &str, b: &str) -> bool {
    fn words(s: &str) -> impl Iterator<Item = &str> {
        let mut position = false;
        s.split_ascii_whitespace().map(move |word| {
            let index = position && word.trim_end_matches(',').parse::<u64>().is_ok();
            position = matches!(word, "through" | "for" | "entry" | "at" | "request");
            if index { "#" } else { word }
        })
    }
    words(a).eq(words(b))
}

struct Session {
    // A damaged file can exist and still need a rewrite even if the fallback
    // from the local store matches the independently confirmed peers.
    repair: bool,
    // Keep these unchanged for the whole return, including across an install.
    pins: Option<Pins>,
    generation: u64,
    returning: bool,
    sample: guard::Sample,
    heard_boot: Duration,
    leader: Option<NodeId>,
    // Last accepted append or local quorum acknowledgement. Only an
    // append from the current leader can make a follower current.
    heard: Option<Instant>,
    from: Option<NodeId>,
    // Full leader position for the signing hint, even when this
    // follower is still fetching the prefix. Separate from the
    // local comparison cut, which cannot exceed the available log.
    leader_commit: Option<u64>,
    through: u64,
    warning: Option<String>,
}

impl Recovery {
    pub(crate) fn open(dir: &Path, me: NodeId, state: &kith_store::State) -> Self {
        let path = dir.join("continuity.json");
        let load = || -> Result<Option<Pins>, String> {
            let data = match std::fs::read(&path) {
                Ok(data) => data,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Pins::read(state, me),
                Err(e) => return Err(format!("reading local voter pins: {e}")),
            };
            let pins: Pins = serde_json::from_slice(&data).map_err(|_| "could not read local voter pins")?;
            if pins.me != me
                || pins.others.contains_key(&me)
                || pins.others.iter().any(|(id, p)| {
                    kith_store::node_id(&p.name) != *id || p.certificate.is_empty() || p.address.is_empty()
                })
            {
                return Err("local voter pins do not belong to this replica".into());
            }
            Ok((!pins.others.is_empty()).then_some(pins))
        };
        let (pins, warning) = match load() {
            Ok(pins) => (pins, None),
            Err(why) => {
                eprintln!("kithd: access comparison: {why}");
                (Pins::read(state, me).unwrap_or_default(), Some(why))
            }
        };
        Self {
            me,
            path,
            replies: Arc::default(),
            last_append: Mutex::new(None),
            inner: Mutex::new(Session {
                sample: guard::Sample::now(),
                heard_boot: Duration::ZERO,
                leader: None,
                repair: warning.is_some(),
                returning: pins.is_some() || warning.is_some(),
                pins,
                generation: 0,
                heard: None,
                from: None,
                leader_commit: None,
                through: 0,
                warning,
            }),
        }
    }

    fn session(&self) -> std::sync::MutexGuard<'_, Session> {
        self.inner.lock().expect("nothing panics holding the return state")
    }

    pub(crate) fn heard(&self) -> Option<Instant> {
        *self.last_append.lock().expect("reading leader contact")
    }

    pub(crate) fn contact(&self, now: Instant, commit: Option<u64>, last: u64) {
        *self.last_append.lock().expect("recording leader contact") = Some(now);
        let mut s = self.session();
        self.heard_now(&mut s);
        if s.heard
            .is_none_or(|last| now.saturating_duration_since(last) > crate::raft::CURRENT)
            && s.pins.is_some()
        {
            self.pause(&mut s);
        }
        s.heard = Some(now);
        s.from = s.leader;
        s.leader_commit = s.leader_commit.max(commit);
        if s.returning
            && let Some(committed) = commit
        {
            s.through = s.through.max(committed.min(last));
        }
    }

    pub(crate) fn policy_current(&self, leader: Option<NodeId>, applied: u64) -> bool {
        let mut s = self.session();
        self.expire(&mut s);
        !s.returning
            && leader.is_some()
            && s.leader == leader
            && (leader == Some(self.me) || (s.from == leader && s.leader_commit.is_some_and(|index| applied >= index)))
    }

    /// A completed install can replace access records even when the
    /// voter pins are unchanged. Compare the state once Raft publishes it.
    pub(crate) fn installed(&self) {
        let mut s = self.session();
        if s.pins.is_some() {
            self.pause(&mut s);
        }
    }

    pub(crate) fn warning(&self) -> Option<String> {
        let mut s = self.session();
        self.expire(&mut s);
        s.warning
            .clone()
            .or_else(|| s.returning.then(|| "checking access with the other voters".into()))
    }

    fn warn(&self, why: &str) -> bool {
        let mut s = self.session();
        s.returning = true;
        let changed = s.warning.as_deref().is_none_or(|last| !same_warning(last, why));
        if changed {
            eprintln!("kithd: access comparison: {why}");
        }
        s.warning = Some(why.to_owned());
        changed
    }

    fn save(&self, pins: Option<&Pins>) -> Result<(), String> {
        let empty = Pins {
            me: self.me,
            others: BTreeMap::new(),
        };
        let bytes = serde_json::to_vec(pins.unwrap_or(&empty)).map_err(|e| e.to_string())?;
        pki::write_whole(&self.path, &bytes).map_err(|e| format!("saving local voter pins: {e}"))
    }

    /// Trust a withdrawal only after the signed list has applied here.
    /// Retain the saved address as a fallback. A replacement certificate
    /// needs a later admin admission and at least one independent old pin.
    fn retained(
        &self,
        state: &kith_store::State,
        observed: &Option<Pins>,
        before: &Option<Pins>,
    ) -> (Option<Pins>, Vec<String>) {
        let mut gaps = Vec::new();
        let Some(mut prior) = before.clone() else {
            return (observed.clone(), gaps);
        };
        if let Some(policy) = state.voter_policy().filter(|set| !set.is_empty()) {
            prior.others.retain(|id, _| policy.contains(id));
        }
        if let Some(next) = observed {
            let mut replacing = Vec::new();
            for (id, pin) in &next.others {
                if let Some(old) = prior.others.get(id)
                    && pin.certificate != old.certificate
                {
                    if !state.readmitted(&pin.name) {
                        gaps.push(format!(
                            "{} rejoined with a different key, sign the complete voter list again",
                            pin.name
                        ));
                    }
                    replacing.push(*id)
                }
            }
            for id in &replacing {
                prior.others.remove(id);
            }
            if !replacing.is_empty() && prior.others.is_empty() {
                gaps.push(
                    "all prior voter keys changed. Verify the cluster independently and rejoin from a trusted copy"
                        .into(),
                );
            }
        }
        ((!prior.others.is_empty()).then_some(prior), gaps)
    }

    async fn poll(&self, shared: &Shared, retry: &mut Retry) -> Result<(), String> {
        {
            let metrics = shared.raft.metrics();
            let m = metrics.borrow();
            self.leader(m.current_leader, m.last_log_index.unwrap_or_default());
            if m.current_leader == Some(m.id)
                && let Some(age) = m.millis_since_quorum_ack
            {
                self.quorum(Duration::from_millis(age));
            }
        }
        if !crate::raft::current(shared) {
            *retry = Retry::default();
            let mut s = self.session();
            self.expire(&mut s);
            return Ok(());
        }
        let (pending, generation, before, through, repair) = {
            let mut s = self.session();
            self.expire(&mut s);
            (s.returning, s.generation, s.pins.clone(), s.through, s.repair)
        };
        let (at, observed, retained, access, mut gaps) = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let at = state.index();
            if at < through {
                return Err(format!("applied through {at}, waiting for local entry {through}"));
            }
            let observed = Pins::read(&state, self.me)?;
            if !pending && observed == before {
                return Ok(());
            }
            let (retained, gaps) = self.retained(&state, &observed, &before);
            let now = Instant::now();
            let nearby = observed
                .iter()
                .chain(retained.iter())
                .flat_map(|pins| &pins.others)
                .filter(|(_, pin)| {
                    shared
                        .members
                        .lost_for(&pin.name, now)
                        .is_some_and(|age| age <= crate::raft::CURRENT)
                })
                .map(|(id, _)| *id)
                .collect();
            let round = Round {
                generation,
                pins: observed.clone(),
                nearby,
                replacements: gaps.clone(),
            };
            if !retry.ready(round, now) {
                return Ok(());
            }
            let access = if retained.is_some() || observed.is_some() {
                Some(state.continuity(at)?)
            } else {
                None
            };
            (at, observed, retained, access, gaps)
        };
        if let Some(access) = access {
            let bytes = access.encode(LIMIT)?;
            if let Some(prior) = &retained {
                gaps.extend(prior.compare(shared, access.cut, &bytes).await);
            }
            if let Some(next) = &observed
                && Some(next) != retained.as_ref()
            {
                gaps.extend(next.compare(shared, access.cut, &bytes).await);
            }
            if !gaps.is_empty() {
                gaps.dedup();
                return Err(gaps.join(", "));
            }
        }
        if !crate::raft::current(shared) {
            return Ok(());
        }
        let changed = |state: &kith_store::State| {
            state.access_since() > at || Pins::read(state, self.me).as_ref() != Ok(&observed)
        };
        {
            let state = shared.store.lock().expect("nothing panics holding the store");
            if changed(&state) {
                return Ok(());
            }
            let s = self.session();
            if s.generation != generation || s.through > state.index() {
                return Ok(());
            }
        }
        if observed != before || (observed.is_some() && (repair || !self.path.is_file())) {
            self.save(observed.as_ref())?;
        }
        let state = shared.store.lock().expect("nothing panics holding the store");
        if changed(&state) {
            return Ok(());
        }
        let mut s = self.session();
        if s.generation == generation && s.through <= state.index() {
            *retry = Retry::default();
            s.repair = false;
            s.pins = observed;
            s.returning = false;
            s.through = 0;
            if s.warning.take().is_some() {
                eprintln!("kithd: access comparison complete");
            }
        }
        Ok(())
    }
}

/// A Node can describe only its own comparison. Keep the details local.
/// Nobody uses this report to grant access or decide who is current.
async fn report(shared: &Shared) {
    let pending = shared.recovery.session().returning;
    let key = format!("Node/{}", crate::access_sign::me(shared));
    {
        let state = shared.store.lock().expect("nothing panics holding the store");
        let Some(status) = state.store.get(&key).and_then(|n| n.status.as_ref()) else {
            return;
        };
        if (status["accessUnconfirmed"] == true) == pending {
            return;
        }
    }
    if crate::raft::current(shared) {
        let patch = kith_store::Command::Patch {
            statuses: vec![(
                key,
                serde_json::Map::from_iter([("accessUnconfirmed".into(), pending.into())]),
            )],
        };
        // A missed transition is picked up against the applied state next pass.
        let _ = tokio::time::timeout(Duration::from_secs(2), shared.submit(patch)).await;
    }
}

pub(crate) async fn tend(shared: Arc<Shared>, mut stop: tokio::sync::watch::Receiver<bool>) {
    if shared.cluster.is_none() || shared.view.borrow().is_some() {
        return;
    }
    let mut retry = Retry::default();
    loop {
        let recovery = &shared.recovery;
        if let Err(why) = recovery.poll(&shared, &mut retry).await {
            retry.failed(recovery.warn(&why), Instant::now());
        }
        report(&shared).await;
        let delay = Duration::from_secs(2);
        tokio::select! {
            _=stop.changed()=>return,
            _=tokio::time::sleep(delay)=>{}
        }
    }
}
#[cfg(test)]
mod tests {
    use crate::{
        cluster::{
            self, Cluster, Peer,
            pinned_peer::{at, node, shared_with},
        },
        pki,
    };

    #[tokio::test]
    async fn read_access_at_a_cut_over_pinned_tls_from_control_nodes_only() {
        let ca = pki::Ca::create().unwrap();
        let (a, b, c) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "c"));
        let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = cluster::listen(tcp, pki::server_config(&a).unwrap()).unwrap();
        let server = at("a", &address, Some(pki::print_of(&a.cert).unwrap()));
        let member = at("b", "", Some(pki::print_of(&b.cert).unwrap()));
        let worker = at("c", "", Some(pki::print_of(&c.cert).unwrap()));
        let shared = shared_with("continuity", a, &[member, worker]).await;
        let (cut, expected) = {
            let mut state = shared.store.lock().unwrap();
            let mut c = state.store.get("Node/c").unwrap().clone();
            c.spec["trust"] = "worker".into();
            state.store.apply(c).unwrap();
            let cut = state.index();
            (cut, state.continuity(cut).unwrap().encode(1 << 20).unwrap())
        };
        let app = cluster::node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        let serving = tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let url = format!("https://{address}/v1/raft/access?cut={cut}");
        let control = Cluster::new(b, None).unwrap().to(&server).unwrap();
        let response = control.get(&url).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-kith-access"], "1");
        assert_eq!(response.headers()["x-kith-applied"], cut.to_string());
        assert!(response.bytes().await.unwrap().as_ref() == expected);
        let worker = Cluster::new(c, None).unwrap().to(&server).unwrap();
        assert_eq!(worker.get(&url).send().await.unwrap().status(), 403);
        serving.abort();
        shared.raft.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn comparison_accepts_a_slow_body_inside_the_round_deadline() {
        use axum::{Router, body::Body, routing::get};
        use futures_util::stream::{self, StreamExt};

        let ca = pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "a"), node(&ca, "b"));
        let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = cluster::listen(tcp, pki::server_config(&a).unwrap()).unwrap();
        let pin = super::Pin {
            name: "a".into(),
            certificate: pki::print_of(&a.cert).unwrap(),
            address,
        };
        let app = Router::new().route(
            super::PATH,
            get(|| async {
                let start = stream::once(async { Ok::<_, std::io::Error>("one") });
                let tail = stream::once(async {
                    tokio::time::sleep(std::time::Duration::from_millis(1250)).await;
                    Ok::<_, std::io::Error>("two")
                });
                (
                    [(super::VERSION, "1"), (crate::raft::APPLIED, "7")],
                    Body::from_stream(start.chain(tail)),
                )
            }),
        );
        let serving = tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let shared = shared_with("slow-body", b, &[]).await;
        // (Its headers have less than a second, the handshake with them: a machine too busy for that once is asked
        // again. A body that is given no longer than they are fails each time.)
        let mut result = pin.ask(&shared, 7, b"onetwo").await;
        for _ in 0..4 {
            if result.is_ok() {
                break;
            }
            result = pin.ask(&shared, 7, b"onetwo").await;
        }
        serving.abort();
        shared.raft.shutdown().await.unwrap();
        assert_eq!(result, Ok(()));
    }

    #[tokio::test]
    async fn comparison_capacity_on_the_tls_listener_expires_after_a_stalled_write() {
        stalled("reply-tls", false).await;
    }

    /// (T-0731) A voter whose certificate is out of its time compares as well, and is given no longer.
    #[tokio::test]
    async fn late_a_voters_comparison_expires_after_a_stalled_write_too() {
        stalled("reply-late", true).await;
    }

    /// The voter `b` reads nothing of the comparison it asked for; its certificate is three weeks old if `late`.
    async fn stalled(tag: &str, late: bool) {
        use axum::http::StatusCode;
        use std::time::Duration;

        let ca = pki::Ca::create().unwrap();
        let (a, mut b) = (node(&ca, "a"), node(&ca, "b"));
        if late {
            let der = <rustls::pki_types::CertificateDer as rustls::pki_types::pem::PemObject>::from_pem_slice(
                b.cert.as_bytes(),
            );
            let Some(pki::Subject::Node(name, key, born)) = pki::subject_of(&der.unwrap()) else {
                panic!("a node's certificate");
            };
            let made = kith_api::store::now() - 21 * 24 * 3600;
            b.cert = ca.renew_node(&name, born, &key, made, pki::FIRST_LIFE).unwrap();
        }
        let tcp = tokio::net::TcpSocket::new_v4().unwrap();
        tcp.set_send_buffer_size(32 << 10).unwrap();
        tcp.bind((std::net::Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = cluster::listen(tcp.listen(8).unwrap(), pki::server_config(&a).unwrap()).unwrap();
        let server = at("a", &address, Some(pki::print_of(&a.cert).unwrap()));
        let member = at("b", "", Some(pki::print_of(&b.cert).unwrap()));
        let shared = shared_with(tag, a, &[member]).await;
        // A real comparison larger than the listener and client buffers.
        let cut = {
            let mut state = shared.store.lock().unwrap();
            let mut role = kith_api::Resource::from_source(
                "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: sample}\nspec: {rules: [{kinds: [Seat], verbs: [get]}]}\n",
            ).unwrap().remove(0).unwrap();
            role.metadata
                .annotations
                .insert("description".into(), "x".repeat(2 << 20));
            state.store.apply(role).unwrap();
            state.index()
        };
        let app = cluster::node_router(shared.clone())
            .route("/download", axum::routing::get(|| async { vec![7u8; 4 << 20] }))
            .into_make_service_with_connect_info::<Peer>();
        let serving = tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let client = Cluster::new(b, None).unwrap().to(&server).unwrap();
        let get = || client.get(format!("https://{address}{}?cut={cut}", super::PATH)).send();
        // Pause an unrelated node download for longer than the comparison
        // deadline on a second connection to the same listener.
        let download = client.get(format!("https://{address}/download")).send().await.unwrap();
        assert_eq!(download.content_length(), Some(4 << 20));
        let resume = tokio::time::Instant::now() + Duration::from_secs(11);
        let held = get().await.unwrap();
        assert_eq!(held.status(), StatusCode::OK);
        assert!(held.content_length().unwrap() > 2 << 20);
        let busy = get().await.unwrap();
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(busy.headers()[super::VERSION], "1");

        // Keep the first reader alive while the server frees its place.
        tokio::time::timeout(Duration::from_secs(15), async {
            while !shared.recovery.replies.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("stalled response retained its comparison");
        let next = get().await.unwrap();
        assert_eq!(next.status(), StatusCode::OK);
        assert_eq!(next.bytes().await.unwrap().len() as u64, held.content_length().unwrap());
        drop(held);

        tokio::time::sleep_until(resume).await;
        let data = download.bytes().await.expect("ordinary download was cut short");
        assert_eq!(data.len(), 4 << 20);
        assert!(data.iter().all(|b| *b == 7));
        serving.abort();
        shared.raft.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn comparison_capacity_follows_the_last_bytes_and_is_shared_fairly() {
        use axum::{
            body::HttpBody,
            extract::{ConnectInfo, Query, State},
            http::StatusCode,
        };
        use rustls::pki_types::{CertificateDer, pem::PemObject};

        let ca = pki::Ca::create().unwrap();
        let mut members = Vec::new();
        let [b, c, d] = ["b", "c", "d"].map(|name| {
            let id = node(&ca, name);
            members.push(at(name, "", Some(pki::print_of(&id.cert).unwrap())));
            let cert = CertificateDer::from_pem_slice(id.cert.as_bytes()).unwrap();
            Peer {
                comparison: None,
                addr: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
                subject: pki::subject_of(&cert),
            }
        });
        let shared = shared_with("reply-slots", node(&ca, "a"), &members).await;
        let cut = shared.store.lock().unwrap().index();
        let ask = |peer: &Peer| {
            super::serve(
                State(shared.clone()),
                ConnectInfo(peer.clone()),
                Query(super::At { cut }),
            )
        };
        let first = ask(&b).await;
        assert_eq!(first.status(), StatusCode::OK);
        let mut body = first.into_body();
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx))
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert!(!frame.is_empty());
        let last = frame.clone();
        drop(body);
        drop(frame);
        let busy = ask(&b).await;
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(busy.headers()[super::VERSION], "1");
        let second = ask(&c).await;
        assert_eq!(second.status(), StatusCode::OK);
        assert_eq!(ask(&d).await.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(last);
        let third = ask(&d).await;
        assert_eq!(third.status(), StatusCode::OK);
        drop(second);
        assert_eq!(ask(&b).await.status(), StatusCode::OK);
        drop(third);
        // A failed comparison does not hold a reservation.
        let failed = super::serve(
            State(shared.clone()),
            ConnectInfo(b.clone()),
            Query(super::At { cut: cut + 1 }),
        )
        .await;
        assert_eq!(failed.status(), StatusCode::CONFLICT);
        assert_eq!(ask(&b).await.status(), StatusCode::OK);
        shared.raft.shutdown().await.unwrap();
    }

    fn pins() -> super::Pins {
        let others = ["cedar", "elm"]
            .into_iter()
            .map(|name| {
                (
                    kith_store::node_id(name),
                    super::Pin {
                        name: name.into(),
                        certificate: format!("test-{name}"),
                        address: "unused".into(),
                    },
                )
            })
            .collect();
        super::Pins {
            me: kith_store::node_id("birch"),
            others,
        }
    }

    #[test]
    fn a_follower_losing_contact_must_compare_again_before_reporting_current() {
        let dir = crate::scratch::Scratch::new("continuity-offline");
        let peers = pins();
        let check = super::Recovery::open(&dir, peers.me, &kith_store::State::default());
        assert!(check.warning().is_none(), "the first copy has no earlier voter pins");
        check.session().pins = Some(peers.clone());
        let now = std::time::Instant::now();
        check.session().heard = Some(now);
        check.contact(now + std::time::Duration::from_secs(1), Some(63), 63);
        assert!(check.warning().is_none());
        check.contact(
            now + crate::raft::CURRENT + std::time::Duration::from_secs(2),
            Some(80),
            80,
        );
        assert!(check.warning().is_some());
        assert_eq!(check.session().through, 80);
        check.contact(
            now + crate::raft::CURRENT + std::time::Duration::from_secs(3),
            Some(72),
            72,
        );
        assert_eq!(check.session().through, 80);
    }

    #[test]
    fn signing_waits_for_the_leaders_commit_even_while_hearing_it() {
        let dir = crate::scratch::Scratch::new("continuity-signing");
        let check = super::Recovery::open(&dir, 1, &kith_store::State::default());
        let leader = Some(2);
        check.leader(leader, 7);
        check.contact(std::time::Instant::now(), Some(11), 7);
        assert!(check.warning().is_none());
        assert!(!check.policy_current(leader, 7));
        check.leader(leader, 8);
        check.contact(std::time::Instant::now(), Some(8), 8);
        assert!(!check.policy_current(leader, 8));
        assert!(check.policy_current(leader, 11));
        check.leader(Some(3), 11);
        assert!(!check.policy_current(Some(3), 11));
        check.contact(std::time::Instant::now(), Some(11), 11);
        assert!(check.policy_current(Some(3), 11));
    }

    #[test]
    fn a_brief_election_or_a_local_clock_step_does_not_age_the_last_contact() {
        use std::time::Duration;
        let dir = crate::scratch::Scratch::new("continuity-lead");
        let peers = pins();
        let check = super::Recovery::open(&dir, peers.me, &kith_store::State::default());
        check.session().pins = Some(peers.clone());
        check.leader(Some(peers.me), 12);
        check.quorum(Duration::ZERO);
        let heard = check.session().heard;
        assert!(heard.is_some());
        check.quorum(Duration::from_secs(5));
        assert_eq!(check.session().heard, heard);
        check.leader(None, 12);
        assert!(check.warning().is_none());
        check.step_clock(|| Ok(())).unwrap();
        assert!(check.warning().is_none());
        check.leader(Some(kith_store::node_id("elm")), 12);
        assert!(check.heard().is_none(), "the next leader must send its own append");
        assert_eq!(check.session().heard, heard);
        assert!(check.warning().is_none());
        let mut session = check.session();
        let stale = session.heard_boot + crate::raft::CURRENT + Duration::from_secs(1);
        check.expire_at(&mut session, stale);
        assert!(session.returning);
    }

    #[test]
    fn a_snapshot_starts_a_new_comparison_but_does_not_wait_for_other_voters() {
        let dir = crate::scratch::Scratch::new("continuity-install");
        let check = super::Recovery::open(&dir, 1, &kith_store::State::default());
        check.installed();
        assert!(check.warning().is_none(), "no comparison on an open first copy");
        check.session().pins = Some(pins());
        let generation = check.session().generation;
        check.installed();
        assert!(check.warning().is_some());
        assert_ne!(check.session().generation, generation);
        let pending = check.session().generation;
        check.installed();
        assert_ne!(
            check.session().generation,
            pending,
            "an earlier comparison cannot confirm a newer snapshot"
        );
    }

    #[test]
    fn invalid_local_pins_warn_without_preventing_startup() {
        let dir = crate::scratch::Scratch::new("continuity-invalid");
        std::fs::write(dir.join("continuity.json"), b"broken").unwrap();
        let check = super::Recovery::open(&dir, 1, &kith_store::State::default());
        assert!(check.warning().unwrap().contains("could not read"));
    }

    #[test]
    fn a_rejoined_voter_names_the_missing_signed_step() {
        let dir = crate::scratch::Scratch::new("return-change");
        let state = kith_store::State::default();
        let before = pins();
        let mut now = before.clone();
        now.others.get_mut(&kith_store::node_id("cedar")).unwrap().certificate = "new".to_owned();
        let check = super::Recovery::open(&dir, before.me, &state);
        let (remaining, why) = check.retained(&state, &Some(now.clone()), &Some(before.clone()));
        let why = why.join(", ");
        assert!(
            why.contains("cedar") && why.contains("sign the complete voter list again"),
            "{why}"
        );
        let remaining = remaining.unwrap();
        assert_eq!(remaining.others.len(), 1);
        assert!(remaining.others.contains_key(&kith_store::node_id("elm")));
        now.others.get_mut(&kith_store::node_id("elm")).unwrap().certificate = "also-new".to_owned();
        let (remaining, why) = check.retained(&state, &Some(now), &Some(before));
        assert!(remaining.is_none());
        assert!(why.join(", ").contains("rejoin from a trusted copy"));
    }
    #[test]
    fn an_unchanged_missing_voter_needs_at_most_one_round_per_minute_after_backoff() {
        use super::{Duration, Instant, Retry, Round};
        let round = || Round {
            generation: 4,
            pins: Some(pins()),
            nearby: vec![2],
            replacements: vec![],
        };
        let mut retry = Retry::default();
        let start = Instant::now();
        let mut attempts = Vec::new();
        for sec in (0..=184).step_by(2) {
            let now = start + Duration::from_secs(sec);
            if retry.ready(round(), now) {
                attempts.push(sec);
                retry.failed(false, now);
            }
        }
        assert_eq!(attempts, [0, 2, 6, 14, 30, 62, 122, 182]);
        let now = start + Duration::from_secs(185);
        assert!(!retry.ready(round(), now));
        let mut changed = round();
        changed.nearby.push(3);
        assert!(retry.ready(changed, now), "new contact");
        retry.failed(false, now);
        let mut changed = round();
        changed.nearby.push(3);
        changed
            .pins
            .as_mut()
            .unwrap()
            .others
            .values_mut()
            .next()
            .unwrap()
            .address = "moved".into();
        assert!(retry.ready(changed, now), "changed address");
        retry.failed(false, now);
        let mut newer = round();
        newer.generation += 1;
        assert!(retry.ready(round(), now));
        retry.failed(false, now);
        assert!(!retry.ready(round(), now));
        assert!(retry.ready(newer, now), "another interruption or snapshot");
        retry.failed(false, now);
        retry.failed(true, now);
        assert_eq!(retry.delay, Duration::from_secs(2));
    }

    #[test]
    fn moving_positions_update_status_without_logging_the_same_reason_again() {
        let dir = crate::scratch::Scratch::new("return-warning");
        let check = super::Recovery::open(&dir, 1, &kith_store::State::default());
        assert!(check.warn("n1: applied through 11, waiting for 50, n3: no records at 50"));
        let changed = "n1: applied through 14, waiting for 51, n3: no records at 51";
        assert!(!check.warn(changed));
        assert_eq!(check.warning().as_deref(), Some(changed));
        assert!(check.warn("n1: applied through 14, waiting for 51, n2: no records at 51"));
        assert!(check.warn("n1: no pinned answer"));
        assert!(!super::same_warning("4: no records at 7", "5: no records at 7"));
        assert!(!super::same_warning(
            "n1: missing or different Node/11",
            "n1: missing or different Node/12"
        ));
    }
}
