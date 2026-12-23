//! A worker's view of the store (`docs/adr-workers.md`): a worker (`spec.trust: worker`)
//! keeps no replica of the store. A control node sends it what it needs to run what is placed
//! on it, and the Secrets and ConfigMaps of that alone; it keeps that in `view.json` in its
//! state directory, reads it as every node reads its store, and writes through the control
//! node it follows, which holds each write to a list (`crate::worker`).
//!
//! The sender decides what is in a view, never the worker: from its own store and the name
//! in the worker's certificate.

use crate::Shared;
use crate::cluster::Peer;
use crate::pki;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use kith_api::Resource;
use kith_api::store::{Error, Store};
use kith_store::{Command, Done, Reply};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// The kinds a worker is sent whole: what it runs, and what the proxy, the claims, the seats,
/// the mesh and the resolver read of every node's. A kind that is not here is sent by what
/// names it ([`Last`]) or not at all: a kind someone defines, an Identity, a Role.
const WHOLE: [&str; 21] = [
    "Cluster",
    "Node",
    "Namespace",
    "Workload",
    "NodeWorkload",
    "Job",
    "Service",
    "NetworkPolicy",
    "Volume",
    "VolumeClaim",
    "Share",
    "Blob",
    "Image",
    "Device",
    "Seat",
    "DeviceClaim",
    "DNSZone",
    "DNSRecord",
    "DNSBlockList",
    "OSRelease",
    "UpdatePlan",
];

fn kind(key: &str) -> &str {
    key.split('/').next().unwrap_or_default()
}

fn namespace(resource: &Resource) -> &str {
    resource.metadata.namespace.as_deref().unwrap_or("default")
}

const TEMPLATES: [&str; 3] = ["Workload", "NodeWorkload", "Job"];

/// Only the keys, never the values. A report touches the entire template, even
/// when no placement or spec changed. Refresh just that entry on this worker.
fn references(resource: &Resource) -> Vec<String> {
    let Ok((template, _)) = crate::controller::template_of(resource) else {
        return Vec::new();
    };
    let at = namespace(resource);
    template
        .secrets()
        .map(|name| format!("Secret/{at}/{name}"))
        .chain(template.config_maps().map(|name| format!("ConfigMap/{at}/{name}")))
        .collect()
}

/// Names independent of the placements of Workloads, NodeWorkloads and Jobs.
fn other_names(store: &Store, node: &str) -> BTreeSet<String> {
    let mut named = BTreeSet::from([format!("NodeKey/{node}")]);
    let backups = store.list(Some("Backup"));
    for backup in backups.filter(|backup| crate::worker::of_its_volume(store, backup, node)) {
        named.insert(backup.key());
        // (The keys of its bucket, and the passphrase of its archives.)
        let secrets = [&backup.spec["s3"]["secret"], &backup.spec["encryptedWith"]];
        let secrets = secrets.into_iter().filter_map(serde_json::Value::as_str);
        named.extend(secrets.map(|secret| format!("Secret/{}/{secret}", namespace(backup))));
    }
    // The node an Exit names holds its tunnel: it alone is sent the Exit and the Secret of its key.
    for exit in store.list(Some("Exit")).filter(|exit| exit.spec["node"] == node) {
        named.insert(exit.key());
        let secret = exit.spec["secret"].as_str();
        named.extend(secret.map(|secret| format!("Secret/kith-system/{secret}")));
    }
    for list in store.list(Some("DNSBlockList")) {
        let map = list.spec["configMap"]["name"].as_str();
        named.extend(map.map(|map| format!("ConfigMap/kith-system/{map}")));
    }
    // A worker that serves ingress (the node that admitted it said so, from its token): the
    // certificate of each host exposed, and the thumbprint it answers challenges with.
    if serves_ingress(store, node) {
        let hosts = crate::ingress::exposed(store, std::net::Ipv6Addr::UNSPECIFIED).0;
        named.extend(hosts.iter().map(|(host, of)| crate::ingress::tls_secret(host, of)));
        if hosts.keys().any(|host| host.ends_with(kith_api::kinds::LAN_SUFFIX)) {
            named.insert(crate::ingress::LAN_CA.to_string());
        }
        named.insert(format!("ConfigMap/{}", crate::ingress::THUMBPRINT));
    }
    named
}

/// Does the Node `node` say it is a worker that serves ingress (`spec.ingress`)?
pub fn serves_ingress(store: &Store, node: &str) -> bool {
    store
        .get(&format!("Node/{node}"))
        .is_some_and(|node| node.spec["ingress"] == true)
}

/// The kinds `other_names` reads besides the worker's Node and the services it exposes.
const OTHERS: [&str; 4] = ["Exit", "Backup", "Volume", "DNSBlockList"];

/// What says which hosts are exposed.
const EXPOSES: [&str; 2] = ["Service", "Namespace"];

fn sent(key: &str, named: &BTreeSet<String>) -> bool {
    WHOLE.contains(&kind(key)) || named.contains(key)
}

/// What a control node sends a worker, one to a line: everything of its view, then what
/// changed in it, each with the index of the store it is true at.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Sent {
    /// What is not in `resources` is not in the view.
    Whole { at: u64, resources: Vec<Resource> },
    Changed {
        at: u64,
        put: Vec<Resource>,
        gone: Vec<String>,
    },
}

/// One sender's view. Only templates placed here need entries. Losing the change
/// history (including installing a snapshot) discards the entire cache.
pub struct Last {
    at: u64,
    named: BTreeSet<String>,
    templates: BTreeMap<String, Vec<String>>,
    other: BTreeSet<String>,
}

impl Last {
    fn new(store: &Store, node: &str, at: u64) -> Self {
        let templates = store
            .list(None)
            .filter(|r| TEMPLATES.contains(&r.kind.as_str()) && crate::worker::on(r, node))
            .map(|r| (r.key(), references(r)))
            .collect();
        let mut last = Self {
            at,
            named: BTreeSet::new(),
            templates,
            other: other_names(store, node),
        };
        last.named = last.allowed(store);
        last
    }

    // Check trust against the current store even for unchanged templates. The
    // account key orders certificates and belongs only on control nodes.
    fn allowed(&self, store: &Store) -> BTreeSet<String> {
        self.other
            .iter()
            .chain(self.templates.values().flatten())
            .filter(|key| {
                !key.starts_with("Secret/")
                    || (key.as_str() != crate::ingress::ACCOUNT
                        && !store.get(key).is_some_and(|secret| secret.spec["trust"] == "control"))
            })
            .cloned()
            .collect()
    }

    /// Return the previous keys only when the worker's references may have changed.
    fn refresh(&mut self, store: &Store, node: &str, touched: &BTreeSet<&str>) -> Option<BTreeSet<String>> {
        let (mut changed, mut other) = (false, false);
        for &key in touched {
            let kind = kind(key);
            if TEMPLATES.contains(&kind) {
                // The same key and revision may have been deleted and recreated.
                if let Some(resource) = store.get(key).filter(|r| crate::worker::on(r, node)) {
                    self.templates.insert(key.to_string(), references(resource));
                    changed = true;
                } else {
                    changed |= self.templates.remove(key).is_some();
                }
            } else if kind == "Secret" {
                changed = true;
            } else if OTHERS.contains(&kind)
                || key.strip_prefix("Node/") == Some(node)
                || (EXPOSES.contains(&kind) && serves_ingress(store, node))
            {
                other = true;
            }
        }
        if other {
            self.other = other_names(store, node);
        }
        (changed || other).then(|| {
            let next = self.allowed(store);
            std::mem::replace(&mut self.named, next)
        })
    }
}

#[cfg(test)]
fn named(store: &Store, node: &str) -> BTreeSet<String> {
    Last::new(store, node, 0).named
}

/// What the worker `node`, which was sent `last`, is sent next: `None` while the store is
/// where it was. A worker that is further behind than the changed keys are kept for (or was
/// sent nothing yet) is sent everything.
pub fn round(state: &kith_store::State, node: &str, last: &mut Option<Last>) -> Option<Sent> {
    round_of(&state.store, state.index(), |after| state.touched(after), node, last)
}

/// [`round`], of a store at the index `at` that says with `touched` which keys changed after
/// an index (`None`: it does not know that far back).
fn round_of<'a>(
    store: &'a Store,
    at: u64,
    touched: impl FnOnce(u64) -> Option<BTreeSet<&'a str>>,
    node: &str,
    last: &mut Option<Last>,
) -> Option<Sent> {
    if last.as_ref().is_some_and(|last| last.at == at) {
        return None;
    }
    let Some((prior, touched)) = last.as_mut().and_then(|last| touched(last.at).map(|keys| (last, keys))) else {
        let fresh = Last::new(store, node, at);
        let resources = store
            .list(None)
            .filter(|resource| sent(&resource.key(), &fresh.named))
            .cloned()
            .collect();
        *last = Some(fresh);
        return Some(Sent::Whole { at, resources });
    };
    let old = prior.refresh(store, node, &touched);
    let mut keys = touched;
    if let Some(old) = &old {
        keys.extend(prior.named.symmetric_difference(old).map(String::as_str));
    }
    let before = old.as_ref().unwrap_or(&prior.named);
    let (mut put, mut gone) = (Vec::new(), Vec::new());
    for key in keys {
        match store.get(key).filter(|_| sent(key, &prior.named)) {
            Some(resource) => put.push(resource.clone()),
            None if sent(key, before) => gone.push(key.to_string()),
            None => {}
        }
    }
    prior.at = at;
    Some(Sent::Changed { at, put, gone })
}

/// No more rounds a second than this for one worker, and a line this often when nothing
/// changes: a worker that hears nothing for [`SILENT`] calls another control node.
const PACE: Duration = Duration::from_millis(100);
const BEAT: Duration = Duration::from_secs(5);
const SILENT: Duration = Duration::from_secs(20);

/// Whether this worker's view is of now: a control node, current itself, sent a line of it lately.
pub fn fresh(shared: &Shared) -> bool {
    let heard = *shared.view_heard.lock().expect("nothing panics holding a time");
    heard.is_some_and(|at| at.elapsed() < SILENT)
}

struct Sender {
    shared: Arc<Shared>,
    node: String,
    key: Vec<u8>,
    generation: watch::Receiver<u64>,
    last: Option<Last>,
    wrote: Instant,
    /// When this control node was first seen cut off from the store's majority, while it is (on
    /// tokio's clock, so that a test can run it on a paused one).
    cut_off: Option<tokio::time::Instant>,
}

/// Whether a control node has been cut off from the store's majority (`current` is false) for
/// [`SILENT`]: then its view ends, and the worker calls another control node. `since` is kept
/// from the first time it is seen so, and cleared once it is current again.
fn cut_off_for(since: &mut Option<tokio::time::Instant>, current: bool, now: tokio::time::Instant) -> bool {
    if current {
        *since = None;
        return false;
    }
    let started = *since.get_or_insert(now);
    now.saturating_duration_since(started) >= SILENT
}

impl Sender {
    /// The next line, once there is one; `None` when this worker is sent no more: its Node
    /// is gone or no worker's any more, or kithd stops.
    async fn next(&mut self) -> Option<Bytes> {
        let mut stop = self.shared.stop.subscribe();
        loop {
            // (Seen before the store is read: a change after the reading wakes this again.)
            drop(self.generation.borrow_and_update());
            let follows = crate::cluster::admitted(&self.shared, &self.node, &self.key)
                && crate::access::worker(&self.shared, &self.node);
            if !follows || *stop.borrow() {
                return None;
            }
            // (A control node with no majority has no store it can say is the store, and its
            // writes are not taken: a worker that hears nothing else from it calls another.)
            let current = crate::raft::current(&self.shared);
            if cut_off_for(&mut self.cut_off, current, tokio::time::Instant::now()) {
                return None;
            }
            let message = {
                let state = self.shared.store.lock().expect("a handler panicked holding the store");
                round(&state, &self.node, &mut self.last)
            };
            let beat = || {
                let at = self.last.as_ref().map_or(0, |last| last.at);
                let nothing = (Vec::new(), Vec::new());
                Sent::Changed {
                    at,
                    put: nothing.0,
                    gone: nothing.1,
                }
            };
            let message = message.or_else(|| (self.wrote.elapsed() >= BEAT).then(beat));
            if let Some(message) = message {
                self.wrote = Instant::now();
                let mut line = serde_json::to_vec(&message).expect("resources are JSON");
                line.push(b'\n');
                return Some(line.into());
            }
            tokio::select! {
                changed = self.generation.changed() => if changed.is_err() { return None },
                () = tokio::time::sleep(BEAT.saturating_sub(self.wrote.elapsed())) => {}
                _ = stop.wait_for(|stop| *stop) => return None,
            }
            tokio::time::sleep(PACE.saturating_sub(self.wrote.elapsed())).await;
        }
    }
}

/// `GET /v1/view`: a worker's view of this control node's store, for as long as the worker
/// stays connected. Only a worker that does not vote asks, and only a control node answers.
pub async fn serve(State(shared): State<Arc<Shared>>, ConnectInfo(peer): ConnectInfo<Peer>) -> Response {
    let refuse = |status, why: String| crate::cluster::refuse(status, why).into_response();
    let (Some(pki::Subject::Node(node, key, _)), Some(cluster)) = (&peer.subject, &shared.cluster) else {
        return refuse(StatusCode::FORBIDDEN, "a view is a worker node's".into());
    };
    let me = &cluster.me.name;
    let marked = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let store = &state.store;
        if shared.view.borrow().is_some() || crate::access::is_worker(store, me) {
            let why = format!("node {me} is a worker: ask a control node for a view");
            return refuse(StatusCode::FORBIDDEN, why);
        }
        if !crate::access::is_worker(store, node) {
            let why = format!("node {node} is a control node: it keeps the store, not a view of it");
            return refuse(StatusCode::FORBIDDEN, why);
        }
        let status = store.get(&format!("Node/{node}")).and_then(|node| node.status.as_ref());
        status.is_some_and(|status| status["view"] == true)
    };
    // (A control node with no majority says so with 503, so that the worker calls another.)
    if !crate::raft::current(&shared) {
        let why = format!("node {me} is cut off from the store's majority: ask another control node for a view");
        return refuse(StatusCode::SERVICE_UNAVAILABLE, why);
    }
    // (A worker hands its vote over first: one that votes is still sent the store.)
    if crate::cluster::votes(&shared, node) {
        let why = format!("node {node} still votes on the store: it is sent a view once it does not");
        return refuse(StatusCode::CONFLICT, why);
    }
    // Written down before the first line: the node that leads stops sending it the store.
    if !marked {
        let fields = serde_json::Map::from_iter([("view".to_string(), true.into())]);
        let statuses = vec![(format!("Node/{node}"), fields)];
        if let Err(e) = shared.write(Command::Patch { statuses }).await {
            return refuse(StatusCode::SERVICE_UNAVAILABLE, e.to_string());
        }
    }
    let sender = Sender {
        generation: shared.generation.subscribe(),
        shared,
        node: node.clone(),
        key: key.clone(),
        last: None,
        wrote: Instant::now(),
        cut_off: None,
    };
    let lines = futures_util::stream::unfold(sender, |mut sender| async move {
        let line = sender.next().await?;
        Some((Ok::<_, std::io::Error>(line), sender))
    });
    Body::from_stream(lines).into_response()
}

/// The leader keeps the old socket beside a node moved onto the mesh.
/// A roaming node has no LAN contact. Never accept a second port or
/// arbitrary URL components as a fallback address.
pub(crate) fn lan_fallback(node: &Resource) -> Option<&str> {
    use std::net::SocketAddr;
    let status = node.status.as_ref()?;
    let lan = status["lan"].as_str()?;
    let first = status["address"].as_str()?.parse::<SocketAddr>().ok()?;
    let other = lan.parse::<SocketAddr>().ok()?;
    (node.spec["roaming"] != true
        && first.is_ipv6()
        && first.port() != 0
        && first.port() == other.port()
        && first.ip().to_canonical() != other.ip().to_canonical()
        && !other.ip().is_unspecified()
        && !other.ip().is_multicast())
    .then_some(lan)
}

/// The control node a worker follows: its name, where it is called, and the print of its key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Upstream {
    pub name: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
}

impl Upstream {
    /// The node a Node resource is, as it says it is called: none until it has an address.
    pub fn of(node: &Resource) -> Option<Upstream> {
        let status = node.status.as_ref()?;
        Some(Upstream {
            name: node.metadata.name.clone(),
            address: status["address"].as_str()?.to_string(),
            certificate: status["certificate"].as_str().map(str::to_string),
        })
    }
}

/// `view.json`: the view a worker runs from when no control node is in reach.
#[derive(Serialize, Deserialize)]
struct Saved {
    format: u32,
    /// The index of the store the view was true at.
    at: u64,
    /// The control node this worker joined through: called while its view names no other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first: Option<Upstream>,
    resources: Vec<Resource>,
}

pub fn path(state: &Path) -> PathBuf {
    state.join("view.json")
}

/// Write `view.json` whole, for kithd alone to read: a Secret placed here is in it.
fn save(state: &Path, at: u64, first: Option<&Upstream>, store: &Store) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let saved = Saved {
        format: 1,
        at,
        first: first.cloned(),
        resources: store.list(None).cloned().collect(),
    };
    let (path, new) = (path(state), state.join("view.json.new"));
    let written = || {
        let mut options = std::fs::OpenOptions::new();
        let mut file = options.write(true).create(true).truncate(true).mode(0o600).open(&new)?;
        file.write_all(&serde_json::to_vec(&saved).expect("resources are JSON"))?;
        file.sync_all()?;
        std::fs::rename(&new, &path)?;
        std::fs::File::open(state)?.sync_all()
    };
    written().map_err(|e| format!("writing {}: {e}", path.display()))
}

/// The view a node that joined as a worker starts from: nothing yet, and whom to ask.
pub fn begin(state: &Path, first: &Upstream) -> Result<(), String> {
    save(state, 0, Some(first), &Store::default())
}

/// The view this node keeps, if it runs from one: the store, its index, whom it joined through.
pub fn load(state: &Path) -> Result<Option<(Store, u64, Option<Upstream>)>, String> {
    let path = path(state);
    let text = match std::fs::read(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("reading {}: {e}", path.display())),
    };
    let saved: Saved = serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if saved.format != 1 {
        return Err(format!(
            "{} is of a newer kithd (format {}): update this node",
            path.display(),
            saved.format
        ));
    }
    let mut store = Store::default();
    saved.resources.into_iter().for_each(|resource| store.put(resource));
    Ok(Some((store, saved.at, saved.first)))
}

/// What follows a view on a worker: where `view.json` is, and what of it waits to be written.
struct Follower<'a> {
    shared: &'a Arc<Shared>,
    state: &'a Path,
    first: &'a Option<Upstream>,
    /// Statuses alone changed since `view.json` was written, and when it was.
    stale: bool,
    saved: Instant,
    /// The copy of the store this node kept until its first view is still to erase.
    kept: bool,
    /// What each control node last failed to send, by its name, as it was said (`follow`): said
    /// again once a line of its view is taken, and once more when its reason changes.
    said: BTreeMap<String, String>,
}

/// A view that only statuses changed in is written this often: a unit that reports does not
/// have the whole view written again each time.
const SAVE_EVERY: Duration = Duration::from_secs(30);

impl Follower<'_> {
    fn save(&mut self) -> Result<(), String> {
        // (Written with the store let go of: a slow disk does not hold up who reads it.)
        let (store, at) = {
            let state = self.shared.store.lock().expect("a handler panicked holding the store");
            (state.store.clone(), self.shared.view.borrow().unwrap_or(0))
        };
        save(self.state, at, self.first.as_ref(), &store)?;
        (self.stale, self.saved) = (false, Instant::now());
        Ok(())
    }

    /// Take one line of the view.
    async fn take(&mut self, sent: Sent) -> Result<(), String> {
        let shared = self.shared;
        // (The generation moves while the store is locked: who reads under the lock reads both.)
        let poke = |keys: Option<Vec<String>>| {
            shared
                .moves
                .lock()
                .expect("a handler panicked holding the change log")
                .bump(&shared.generation, keys);
            shared.changed.notify_one();
        };
        match sent {
            Sent::Whole { at, resources } => {
                let mut store = Store::default();
                resources.into_iter().for_each(|resource| store.put(resource));
                // On this node's disk before anything of the store it had is let go.
                save(self.state, at, self.first.as_ref(), &store)?;
                if shared.view.borrow().is_none() {
                    // Until now this node was sent the whole store: Raft ends here (before the
                    // view is this node's store: nothing of Raft's is written into a view).
                    let _ = shared.raft.shutdown().await;
                    self.kept = true;
                }
                {
                    let mut state = shared.store.lock().expect("a handler panicked holding the store");
                    // The counts go on from the store replaced, so a reader that saw it sees each kind move.
                    store.continue_changes(&state.store);
                    state.store = store;
                    shared.view.send_replace(Some(at));
                    shared.view_confirmed.store(true, std::sync::atomic::Ordering::Relaxed);
                    *shared.view_heard.lock().expect("nothing panics holding a time") = Some(Instant::now());
                    // (A whole view says nothing of which keys changed: a delta is not given across it.)
                    poke(None);
                }
                (self.stale, self.saved) = (false, Instant::now());
                // And what it kept (the log, a snapshot: every Secret) is erased; one that
                // cannot be is tried again with the next whole view, and when kithd starts.
                if self.kept {
                    let raft = self.state.join("raft");
                    match std::fs::remove_dir_all(&raft) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            return Err(format!("erasing {}: {e}", raft.display()));
                        }
                        _ => eprintln!("kithd: this node runs from a view now: its copy of the store is erased"),
                    }
                    self.kept = false;
                }
            }
            Sent::Changed { at, put, gone } => {
                let nothing = put.is_empty() && gone.is_empty();
                let moved: Vec<String> = put.iter().map(Resource::key).chain(gone.iter().cloned()).collect();
                let statuses = {
                    let mut state = shared.store.lock().expect("a handler panicked holding the store");
                    let same = |new: &Resource| {
                        let old = state.store.get(&new.key());
                        old.is_some_and(|old| old.metadata == new.metadata && old.spec == new.spec)
                    };
                    let statuses = gone.is_empty() && put.iter().all(same);
                    put.into_iter().for_each(|resource| state.store.put(resource));
                    for key in &gone {
                        state.store.remove(key);
                    }
                    shared.view.send_replace(Some(at));
                    shared.view_confirmed.store(true, std::sync::atomic::Ordering::Relaxed);
                    *shared.view_heard.lock().expect("nothing panics holding a time") = Some(Instant::now());
                    if !nothing {
                        poke(Some(moved));
                    }
                    statuses
                };
                self.stale |= !nothing;
                // What is gone (a Secret of what left this node) is off the disk at once.
                if self.stale && (!statuses || self.saved.elapsed() >= SAVE_EVERY) {
                    self.save()?;
                }
            }
        }
        Ok(())
    }
}

/// Is this node a worker that is sent the whole store and need not be: its Node says worker,
/// it does not vote, and if it serves ingress its Node says so (its view then holds the
/// certificates)?
fn due(shared: &Shared, me: &str, ingress: bool) -> bool {
    let said = || {
        serves_ingress(
            &shared.store.lock().expect("a handler panicked holding the store").store,
            me,
        )
    };
    crate::access::worker(shared, me) && !crate::cluster::votes(shared, me) && (!ingress || said())
}

/// The workers that are still sent the whole store to serve ingress: they joined with a token
/// from before ingress workers ran from a view, and their Node does not say `ingress`.
fn whole_for_ingress(store: &Store) -> Vec<String> {
    let whole = |node: &&Resource| {
        let status = node.status.as_ref();
        node.spec["trust"] == "worker"
            && node.spec["ingress"] != true
            && status.is_some_and(|status| status["view"] != true && status["serves"]["ingress"] == true)
    };
    let nodes = store.list(Some("Node")).filter(whole);
    nodes.map(|node| node.metadata.name.clone()).collect()
}

/// What to do about such a worker `node`.
fn rejoin(node: &str) -> String {
    format!(
        "worker {node} serves ingress from a copy of the whole store (every Secret): delete node {node} and join it \
         again with a token from `kith node token --worker --ingress` (its view then holds only the certificates), \
         or set `ingress: true` in its Node's spec"
    )
}

/// The control nodes this node knows of, by name.
fn control_nodes(shared: &Shared, me: &str) -> Vec<Upstream> {
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let upstream = |node: &Resource| {
        let control = node.spec["trust"] != "worker" && node.metadata.name != me;
        control.then(|| Upstream::of(node)).flatten()
    };
    state.store.list(Some("Node")).filter_map(upstream).collect()
}

const OLDER: &str = "this control node is older than workers: update it";

/// Whether a control node's refusal `why` is to be said now: it is, unless that node's last said
/// refusal (`said`, by node name) is the same. A node that alternates with another is then said
/// once per reason, not on each turn; a new reason is said, and recorded.
fn said_now(said: &mut BTreeMap<String, String>, node: &str, why: &str) -> bool {
    if said.get(node).map(String::as_str) == Some(why) {
        return false;
    }
    said.insert(node.to_string(), why.to_string());
    true
}

/// The line said when a view that failed (and was said so, `said`, by node name) is taken again:
/// once, and that node's entry is cleared, so a failure that comes back is said again.
fn back(said: &mut BTreeMap<String, String>, node: &str, address: &str) -> Option<String> {
    said.remove(node)
        .map(|_| format!("kithd: node {node} ({address}) sends its view again"))
}

/// Follow the view `upstream` sends until it ends. `Ok`: something of it was taken.
async fn stream(
    follower: &mut Follower<'_>,
    upstream: &Upstream,
    stopping: &mut watch::Receiver<bool>,
) -> Result<bool, String> {
    let shared = follower.shared;
    let cluster = shared.cluster.as_ref().expect("a worker is in a cluster");
    let failed = |e: reqwest::Error| crate::cluster::why(&e);
    // No other node's certificate is taken at that address: a worker cannot stand in for it.
    let client = cluster.to(upstream)?;
    let asked = client.get(format!("https://{}/v1/view", upstream.address));
    // (Its headers within SILENT, or another control node is called: a view that never starts
    // holds nothing up. The body is not timed here: it is followed for as long as it comes.)
    let sent = tokio::time::timeout(SILENT, asked.send())
        .await
        .map_err(|_| "it sent no reply".to_string())?;
    let mut reply = sent.map_err(failed)?;
    if reply.status() == StatusCode::NOT_FOUND {
        return Err(OLDER.into());
    }
    if !reply.status().is_success() {
        let refusal: serde_json::Value = reply.json().await.unwrap_or_default();
        return Err(refusal["error"]
            .as_str()
            .unwrap_or("it refused without saying why")
            .to_string());
    }
    *shared.upstream.lock().expect("nothing panics holding the upstream") = Some((upstream.address.clone(), client));
    let (mut buffer, mut scanned, mut heard) = (Vec::new(), 0, false);
    loop {
        let chunk = tokio::select! {
            chunk = tokio::time::timeout(SILENT, reply.chunk()) => chunk,
            _ = stopping.changed() => return Ok(heard),
        };
        let ended = |why: String| if heard { Ok(true) } else { Err(why) };
        match chunk {
            Ok(Ok(Some(bytes))) => buffer.extend_from_slice(&bytes),
            Ok(Ok(None)) => return ended("it ended the view".into()),
            Ok(Err(e)) => return ended(e.to_string()),
            Err(_) => return ended("it went silent".into()),
        }
        for line in take_lines(&mut buffer, &mut scanned) {
            let sent = serde_json::from_slice(&line).map_err(|e| format!("a line of the view: {e}"))?;
            follower.take(sent).await?;
            if !heard {
                // (A view that was said to fail is said to come back once a line of it is taken.)
                if let Some(line) = back(&mut follower.said, &upstream.name, &upstream.address) {
                    eprintln!("{line}");
                }
            }
            heard = true;
        }
    }
}

/// The whole lines at the front of `buffer`, each with its newline, taken off it. `scanned` is how
/// much of the buffer was searched already and held no newline: a line that comes in pieces is
/// searched once, from where the last piece left off, not from its start after each piece.
fn take_lines(buffer: &mut Vec<u8>, scanned: &mut usize) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    while let Some(at) = buffer[*scanned..].iter().position(|byte| *byte == b'\n') {
        let end = *scanned + at;
        lines.push(buffer.drain(..=end).collect());
        *scanned = 0;
    }
    *scanned = buffer.len();
    lines
}

/// On a node that is no control node: once its Node says worker, follow a control node's
/// view, for as long as kithd runs. A node that was sent the whole store until then lets go
/// of it when the first whole view is on its disk (`Follower::take`).
///
/// A worker still sent the whole store to serve ingress is not let go of it silently: it says
/// so as it starts, and each control node says so of it (once, while it is so).
pub async fn follow(shared: Arc<Shared>, state: PathBuf, ingress: bool, mut stopping: watch::Receiver<bool>) {
    let Some(cluster) = shared.cluster.as_ref() else {
        return;
    };
    let me = cluster.me.name.clone();
    let mut told = Vec::new();
    let first = load(&state).ok().flatten().and_then(|(.., first)| first);
    let mut follower = Follower {
        shared: &shared,
        state: &state,
        first: &first,
        stale: false,
        saved: Instant::now(),
        kept: false,
        said: BTreeMap::new(),
    };
    let mut turn = 0usize;
    while !*stopping.borrow() {
        let mut nodes = control_nodes(&shared, &me);
        if nodes.is_empty() {
            nodes.extend(first.clone());
        }
        let viewing = shared.view.borrow().is_some();
        let mut pause = Duration::from_secs(5);
        let whole = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            match crate::access::is_worker(&state.store, &me) {
                // (Who it is sent to: a worker, of itself.)
                true if ingress && !viewing && !serves_ingress(&state.store, &me) => vec![me.clone()],
                true => Vec::new(),
                false => whole_for_ingress(&state.store),
            }
        };
        for node in whole.iter().filter(|node| !told.contains(*node)) {
            eprintln!("kithd: {}", rejoin(node));
        }
        told = whole;
        // (The node that holds the cluster's key is a control node: it follows nobody.)
        if cluster.ca.is_none() && (viewing || due(&shared, &me, ingress)) && !nodes.is_empty() {
            let upstream = &nodes[turn % nodes.len()];
            match stream(&mut follower, upstream, &mut stopping).await {
                // (It was there: called again first, at once.)
                Ok(_) => pause = Duration::from_secs(1),
                Err(why) => {
                    turn += 1;
                    let why = format!("node {} ({}) sends no view: {why}", upstream.name, upstream.address);
                    if said_now(&mut follower.said, &upstream.name, &why) {
                        eprintln!("kithd: {why}");
                    }
                }
            }
            if follower.stale
                && let Err(e) = follower.save()
            {
                eprintln!("kithd: {e}");
            }
        }
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            _ = stopping.changed() => {}
        }
    }
}

/// How long a worker's write waits for a control node and for its own view to show it.
const PATIENCE: Duration = Duration::from_secs(10);

fn unavailable(why: impl std::fmt::Display) -> Error {
    Error::Io(format!(
        "this node is a worker, and its control node cannot take changes now: {why}"
    ))
}

/// A change this worker makes, through the control node it follows: the reply, and the index
/// of the store it is at, once this node's view has reached it.
pub async fn write(shared: &Shared, command: &Command) -> Result<(Done, u64), Error> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let upstream = shared
            .upstream
            .lock()
            .expect("nothing panics holding the upstream")
            .clone();
        if let Some((address, client)) = upstream {
            let call = client.post(format!("https://{address}/v1/raft/write"));
            match call.timeout(PATIENCE).json(command).send().await {
                Ok(reply) if reply.status().is_success() => {
                    if let Ok(Some((reply, index))) = reply.json::<Option<(Reply, u64)>>().await {
                        // What this node writes, it reads: as a node waits on its own log.
                        let mut view = shared.view.subscribe();
                        let reached = view.wait_for(|at| at.is_some_and(|at| at >= index));
                        if tokio::time::timeout(PATIENCE, reached).await.is_err() {
                            let why = "the change was taken, and this node's view does not show it yet; look before trying again";
                            return Err(unavailable(why));
                        }
                        return reply.map(|done| (done, index));
                    }
                }
                // This worker wrote more than a worker may for now: sent again once it may.
                Ok(reply) if reply.status() == StatusCode::TOO_MANY_REQUESTS => {
                    let wait = crate::raft::wait_of(&reply);
                    if Instant::now() + wait > deadline {
                        let refusal: serde_json::Value = reply.json().await.unwrap_or_default();
                        return Err(unavailable(refusal["error"].as_str().unwrap_or("it asked to wait")));
                    }
                    tokio::time::sleep(wait).await;
                    continue;
                }
                Ok(reply) => {
                    let status = reply.status();
                    let refusal: serde_json::Value = reply.json().await.unwrap_or_default();
                    let words = refusal["error"].as_str().unwrap_or("it refused");
                    // A refusal of this change (as `answered` in raft.rs says it): the caller may say so
                    // and go on with its other changes. Any other status is the control node's trouble.
                    if matches!(status.as_u16(), 401 | 403) {
                        return Err(Error::Invalid(format!("the control node refused ({status}): {words}")));
                    }
                    return Err(unavailable(words));
                }
                // Never reached it: nothing happened, and asking again is safe.
                Err(e) if e.is_connect() => {}
                Err(e) => {
                    return Err(unavailable(format!(
                        "{address} did not answer ({e}); look before trying again"
                    )));
                }
            }
        }
        if Instant::now() > deadline {
            return Err(unavailable("none is in reach"));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A control node `a` and a worker `w`. `web` (replica 0 on `w`) names the Secret `mine` in
    /// `env`, the Secret `guarded` (for control nodes) in `envFrom` and the ConfigMap `conf` as
    /// files; `api` (on `a`) names the Secret `other`. A Volume on `w` with a Backup that names
    /// the Secret `bucket`, and a block list that names a ConfigMap.
    const CLUSTER: &str = "\
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: w }
spec: { trust: worker }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: mine }
spec: { data: { password: one } }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: other }
spec: { data: { password: two } }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: guarded }
spec: { trust: control, data: { password: three } }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: bucket }
spec: { data: { accessKey: k, secretKey: s } }
---
apiVersion: kith.dev/v1
kind: ConfigMap
metadata: { name: conf }
spec: { data: { file: text } }
---
apiVersion: kith.dev/v1
kind: ConfigMap
metadata: { name: unnamed }
spec: { data: { file: text } }
---
apiVersion: kith.dev/v1
kind: ConfigMap
metadata: { name: blocked, namespace: kith-system }
spec: { data: { hosts: ads.example } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: web }
spec:
  template:
    containers:
      - name: run
        image: img
        env: [{ name: PASSWORD, secret: { name: mine, key: password } }]
        envFrom: [{ secret: guarded }]
        volumeMounts: [{ path: /etc/conf, configMap: conf }]
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: api }
spec:
  template:
    containers:
      - name: run
        image: img
        env: [{ name: PASSWORD, secret: { name: other, key: password } }]
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: here }
spec: { node: w, path: here }
---
apiVersion: kith.dev/v1
kind: Backup
metadata: { name: nightly }
spec: { volume: here, every: 1d, s3: { endpoint: 'https://s3.example', bucket: b, secret: bucket } }
---
apiVersion: kith.dev/v1
kind: DNSBlockList
metadata: { name: ads }
spec: { configMap: { name: blocked, key: hosts } }
---
apiVersion: kith.dev/v1
kind: Identity
metadata: { name: alice }
spec: {}
";

    fn store() -> Store {
        let mut store = Store::default();
        for resource in Resource::from_source(CLUSTER).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let key = json!({
            "apiVersion": "kith.dev/v1", "kind": "NodeKey", "metadata": { "name": "PLACE" }, "spec": {},
        });
        for node in ["a", "w"] {
            let key = key.to_string().replace("PLACE", node);
            store.put(serde_json::from_str(&key).unwrap());
        }
        place(&mut store, "web", "w");
        place(&mut store, "api", "a");
        store
    }

    fn place(store: &mut Store, workload: &str, node: &str) {
        let status = json!({ "nodes": { "0": node } });
        let key = format!("Workload/default/{workload}");
        store.set_status(&key, Some(status)).unwrap();
    }

    #[test]
    #[ignore = "measure the cost of a report across 500 workers"]
    fn named_cost_at_scale() {
        let workers = (0..500).map(|i| format!("w{i}")).collect::<Vec<_>>();
        let mut store = Store::default();
        for i in 0..4000 {
            let name = format!("web{i}");
            let template = json!({
                "containers": [{
                    "name": "web", "image": "img",
                    "envFrom": [{ "secret": name }],
                    "volumeMounts": [{ "path": "/etc/conf", "configMap": name }]
                }]
            });
            let mut resource: Resource = serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Workload",
                "metadata": { "name": name, "namespace": "default" },
                "spec": { "template": template }
            }))
            .unwrap();
            resource.status = Some(json!({ "nodes": { "0": workers[i % workers.len()] } }));
            store.put(resource);
        }
        let start = Instant::now();
        let mut views: Vec<_> = workers.iter().map(|node| Some(Last::new(&store, node, 1))).collect();
        let cold = start.elapsed();
        // A unit reports on one worker. Every worker gets the updated Workload.
        place(&mut store, "web0", "w0");
        let start = Instant::now();
        for (worker, view) in workers.iter().zip(&mut views) {
            let touched = |_| Some(BTreeSet::from(["Workload/default/web0"]));
            let Some(Sent::Changed { put, gone, .. }) = round_of(&store, 2, touched, worker, view) else {
                panic!("expected an incremental view");
            };
            assert_eq!(put.len(), 1);
            assert!(gone.is_empty());
            assert_eq!(view.as_ref().unwrap().named.len(), 17);
        }
        let total = start.elapsed();
        eprintln!(
            "4000 templates, 500 workers: cold names {cold:?}, {:?} per call, {total:?} per report",
            total / workers.len() as u32
        );
    }

    #[test]
    fn named_with_a_cache_is_the_same_as_without() {
        let mut store = store();
        let mut last = None;
        let mut index = 0;
        let mut check = |store: &Store, touched: &[&str]| {
            index += 1;
            let before = last.as_ref().map(|last: &Last| last.named.clone());
            let expected = named(store, "w");
            let message = round_of(
                store,
                index,
                |_| Some(touched.iter().copied().collect()),
                "w",
                &mut last,
            );
            let current = last.as_ref().unwrap();
            assert_eq!(current.named, expected, "round {index}");
            if let Some(before) = before {
                let Some(Sent::Changed { put, gone, .. }) = message else {
                    panic!("expected change")
                };
                for key in expected.difference(&before).filter(|key| store.get(key).is_some()) {
                    assert!(keys(&put).contains(key), "missing {key} at {index}");
                }
                for key in before.difference(&expected) {
                    assert!(gone.contains(key), "retained {key} at {index}");
                }
            }
        };
        check(&store, &[]);
        // A report from another node must not disturb this worker's references.
        place(&mut store, "api", "other");
        check(&store, &["Workload/default/api"]);
        // A template can be deleted and recreated with the same revision between reports.
        let web = "Workload/default/web";
        let prior = store.get(web).unwrap().clone();
        let mut changed = prior.clone();
        changed.spec["template"]["containers"][0]["env"][0]["secret"]["name"] = "other".into();
        store.remove(web);
        store.put(changed);
        check(&store, &[web]);
        let mut secret = store.get("Secret/default/other").unwrap().clone();
        secret.spec["trust"] = "control".into();
        store.put(secret.clone());
        check(&store, &["Secret/default/other"]);
        secret.spec.as_object_mut().unwrap().remove("trust");
        store.put(secret);
        check(&store, &["Secret/default/other"]);
        // Shared references last until the final placement goes away.
        place(&mut store, "api", "w");
        check(&store, &["Workload/default/api"]);
        store.remove(web);
        check(&store, &[web]);
        place(&mut store, "api", "a");
        check(&store, &["Workload/default/api"]);
        store.put(prior);
        check(&store, &[web]);
    }

    fn keys(resources: &[Resource]) -> Vec<String> {
        resources.iter().map(Resource::key).collect()
    }

    #[test]
    fn node_reads_a_secret_only_if_something_placed_on_it_names_it() {
        let mut store = store();
        let mut last = None;
        let none = |_: u64| -> Option<BTreeSet<&str>> { unreachable!("nothing was sent yet") };
        let Some(Sent::Whole { at: 7, resources }) = round_of(&store, 7, none, "w", &mut last) else {
            panic!("the first round sends everything");
        };
        let sent = keys(&resources);
        let has = |key: &str| sent.iter().any(|sent| sent == key);
        for key in [
            "Secret/default/mine",
            "Secret/default/bucket",
            "ConfigMap/default/conf",
            "ConfigMap/kith-system/blocked",
            "Backup/default/nightly",
            "NodeKey/w",
            "Node/a",
            "Workload/default/api",
        ] {
            assert!(has(key), "{key} is in the view: {sent:?}");
        }
        // Not what is placed elsewhere, nor a Secret for control nodes whatever names it, nor
        // another node's key, nor who may do what.
        for key in [
            "Secret/default/other",
            "Secret/default/guarded",
            "ConfigMap/default/unnamed",
            "NodeKey/a",
            "Identity/alice",
        ] {
            assert!(!has(key), "{key} is not in the view: {sent:?}");
        }
        // A control node is sent no view by this rule, and a node nothing is placed on gets no Secret.
        let secrets = |node: &str| {
            named(&store, node)
                .into_iter()
                .filter(|key| key.starts_with("Secret/"))
                .count()
        };
        assert_eq!((secrets("w"), secrets("nobody")), (2, 0));
        // The passphrase its Backups are encrypted with is named here too.
        let mut sealed = store.get("Backup/default/nightly").unwrap().clone();
        sealed.spec["encryptedWith"] = "other".into();
        let mut with = self::store();
        with.put(sealed);
        assert!(named(&with, "w").contains("Secret/default/other"));

        // The store is where it was: nothing is sent.
        assert_eq!(round_of(&store, 7, |_| Some(BTreeSet::new()), "w", &mut last), None);

        // `web` leaves the worker and `api` comes: one's Secret is taken back, the other's sent.
        // A Secret that changed and that nothing here names is not told of at all.
        place(&mut store, "web", "a");
        place(&mut store, "api", "w");
        let touched = BTreeSet::from(["Workload/default/web", "Workload/default/api", "Secret/default/guarded"]);
        let Some(Sent::Changed { at: 9, put, gone }) = round_of(&store, 9, |_| Some(touched), "w", &mut last) else {
            panic!("a round after the first sends what changed");
        };
        assert_eq!(
            keys(&put),
            ["Secret/default/other", "Workload/default/api", "Workload/default/web"]
        );
        assert_eq!(gone, ["ConfigMap/default/conf", "Secret/default/mine"]);

        // A Secret it is sent is made one for control nodes: it is taken back.
        let mut guarded = store.get("Secret/default/other").unwrap().clone();
        guarded.spec["trust"] = "control".into();
        store.put(guarded);
        let touched = BTreeSet::from(["Secret/default/other"]);
        let Some(Sent::Changed { put, gone, .. }) = round_of(&store, 10, |_| Some(touched), "w", &mut last) else {
            panic!("a round after the first sends what changed");
        };
        assert_eq!(
            (keys(&put), gone),
            (Vec::<String>::new(), vec!["Secret/default/other".to_string()])
        );

        // A kind it is sent whole that is deleted, and one it is not sent that is.
        store.remove("Volume/default/here");
        store.remove("Identity/alice");
        let touched = BTreeSet::from(["Volume/default/here", "Identity/alice"]);
        let Some(Sent::Changed { put, gone, .. }) = round_of(&store, 11, |_| Some(touched), "w", &mut last) else {
            panic!("a round after the first sends what changed");
        };
        // (The Volume's Backup and its Secret go with it: nothing on this node names them now.)
        assert_eq!(keys(&put), Vec::<String>::new());
        assert_eq!(
            gone,
            ["Backup/default/nightly", "Secret/default/bucket", "Volume/default/here"]
        );

        // Further behind than the store remembers: everything again.
        let whole = round_of(&store, 12, |_| None, "w", &mut last);
        assert!(matches!(whole, Some(Sent::Whole { at: 12, .. })));
    }

    #[test]
    fn mdns_root_is_sent_only_with_ingress_services() {
        let mut store = store();
        let root = "ConfigMap/kith-system/mdns-ca";
        let source = "apiVersion: kith.dev/v1
kind: Node
metadata: { name: i }
spec: { trust: worker, ingress: true }
---
apiVersion: kith.dev/v1
kind: Service
metadata: { name: web }
spec: { selector: { app: web }, ports: [{ port: 80 }], lan: {} }
";
        let mut resources = Resource::from_source(source).unwrap().into_iter();
        store.apply(resources.next().unwrap().unwrap()).unwrap();
        assert!(!named(&store, "i").contains(root));
        store.apply(resources.next().unwrap().unwrap()).unwrap();
        assert!(named(&store, "i").contains(root));
        assert!(!named(&store, "w").contains(root));
        assert!(!named(&store, "i").contains("Secret/kith-system/lan-ca"));
    }

    /// An ingress worker `i` (its Node says `ingress`, as its join wrote it): the Secret of each
    /// host the cluster exposes, and the thumbprint challenges are answered with. Never the ACME
    /// account key, a host no Service exposes, or a Secret for control nodes.
    #[test]
    fn an_ingress_workers_view_holds_the_certificates_of_exposed_hosts_and_no_account_key() {
        let mut store = store();
        let source = "\
apiVersion: kith.dev/v1
kind: Node
metadata: { name: i }
spec: { trust: worker, ingress: true }
---
apiVersion: kith.dev/v1
kind: Service
metadata: { name: shop, namespace: shop }
spec: { selector: { app: shop }, ports: [{ port: 80 }], expose: { host: shop.example.test, via: edge } }
---
apiVersion: kith.dev/v1
kind: Service
metadata: { name: inner }
spec: { selector: { app: inner }, ports: [{ port: 80 }] }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: tls-shop.example.test, namespace: shop }
spec: { data: { tls.crt: c, tls.key: k } }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: tls-gone.example.test, namespace: shop }
spec: { data: { tls.crt: c, tls.key: k } }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: tls-blog.example.test }
spec: { trust: control, data: { tls.crt: c, tls.key: k } }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: tls-api.example.test }
spec: { data: { tls.crt: c, tls.key: k } }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: acme-account, namespace: kith-system }
spec: { data: { key: k } }
---
apiVersion: kith.dev/v1
kind: ConfigMap
metadata: { name: acme, namespace: kith-system }
spec: { data: { thumbprint: t } }
---
apiVersion: kith.dev/v1
kind: Service
metadata: { name: blog }
spec: { selector: { app: blog }, ports: [{ port: 80 }], expose: { host: blog.example.test, via: edge } }
";
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let secrets = |node: &str| -> Vec<String> {
            let named = named(&store, node).into_iter();
            named.filter(|key| key.starts_with("Secret/")).collect()
        };
        assert_eq!(secrets("i"), ["Secret/shop/tls-shop.example.test"]);
        assert!(named(&store, "i").contains("ConfigMap/kith-system/acme"));
        // A worker that does not serve ingress, and a control node, are sent none of it.
        for node in ["w", "a"] {
            let named = named(&store, node);
            assert!(
                !named.iter().any(|key| key.contains("tls-") || key.contains("acme")),
                "{node}: {named:?}"
            );
        }

        // A Service that comes exposing a host: that host's Secret is sent with it, and the
        // account key never is, whatever changed.
        let mut last = None;
        let none = |_: u64| -> Option<BTreeSet<&str>> { unreachable!("nothing was sent yet") };
        let Some(Sent::Whole { resources, .. }) = round_of(&store, 20, none, "i", &mut last) else {
            panic!("the first round sends everything");
        };
        assert!(!keys(&resources).iter().any(|key| key.ends_with("acme-account")));
        let api = "\
apiVersion: kith.dev/v1
kind: Service
metadata: { name: api }
spec: { selector: { app: api }, ports: [{ port: 80 }], expose: { host: api.example.test, via: edge } }
";
        store
            .apply(Resource::from_source(api).unwrap().remove(0).unwrap())
            .unwrap();
        let touched = BTreeSet::from(["Service/default/api", "Secret/kith-system/acme-account"]);
        let Some(Sent::Changed { put, gone, .. }) = round_of(&store, 21, |_| Some(touched), "i", &mut last) else {
            panic!("a round after the first sends what changed");
        };
        assert_eq!(
            keys(&put),
            ["Secret/default/tls-api.example.test", "Service/default/api"]
        );
        assert!(gone.is_empty(), "{gone:?}");
        // Its Node no longer says ingress: every certificate is taken back.
        let mut node = store.get("Node/i").unwrap().clone();
        node.spec["ingress"] = serde_json::Value::Null;
        store.put(node);
        let touched = BTreeSet::from(["Node/i"]);
        let Some(Sent::Changed { gone, .. }) = round_of(&store, 22, |_| Some(touched), "i", &mut last) else {
            panic!("a round after the first sends what changed");
        };
        assert_eq!(
            gone,
            [
                "ConfigMap/kith-system/acme",
                "Secret/default/tls-api.example.test",
                "Secret/shop/tls-shop.example.test"
            ]
        );

        // It serves ingress again; then what made a host's Secret sent goes, while it still does.
        let mut node = store.get("Node/i").unwrap().clone();
        node.spec["ingress"] = true.into();
        store.put(node);
        let touched = BTreeSet::from(["Node/i"]);
        let Some(Sent::Changed { put, .. }) = round_of(&store, 23, |_| Some(touched), "i", &mut last) else {
            panic!("a round after the first sends what changed");
        };
        assert!(keys(&put).contains(&"Secret/default/tls-api.example.test".to_string()));
        // The Service that exposed the host is deleted: the host's Secret goes with it.
        store.delete("Service/default/api").unwrap();
        let touched = BTreeSet::from(["Service/default/api"]);
        let Some(Sent::Changed { gone, .. }) = round_of(&store, 24, |_| Some(touched), "i", &mut last) else {
            panic!("a round after the first sends what changed");
        };
        assert!(
            gone.contains(&"Secret/default/tls-api.example.test".to_string()),
            "{gone:?}"
        );
        // A host's Secret is made one for control nodes: it goes, though its host is exposed.
        let mut secret = store.get("Secret/shop/tls-shop.example.test").unwrap().clone();
        secret.spec["trust"] = "control".into();
        store.put(secret);
        let touched = BTreeSet::from(["Secret/shop/tls-shop.example.test"]);
        let Some(Sent::Changed { put, gone, .. }) = round_of(&store, 25, |_| Some(touched), "i", &mut last) else {
            panic!("a round after the first sends what changed");
        };
        assert_eq!(gone, ["Secret/shop/tls-shop.example.test"]);
        assert!(put.is_empty(), "{:?}", keys(&put));
    }

    /// Serve `app` on a loopback port with the node certificate of `me`; the port.
    async fn serve_as(me: &pki::Identity, app: axum::Router) -> u16 {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let listener = crate::cluster::listen(tcp, pki::server_config(me).unwrap()).unwrap();
        tokio::spawn(async move { drop(axum::serve(listener, app.into_make_service()).await) });
        port
    }

    #[tokio::test]
    async fn a_worker_follows_the_control_node_it_names_and_no_other() {
        use axum::routing::get;
        let dir = crate::scratch::Scratch::new("kith-follow");
        let ca = pki::Ca::create().unwrap();
        let node = |name: &str| {
            let (cert, key) = ca.issue(name).unwrap();
            pki::Identity {
                name: name.into(),
                ca: ca.cert.clone(),
                cert,
                key,
            }
        };
        let (a, w, taken) = (node("a"), node("w"), node("x"));
        let cluster = crate::cluster::Cluster::new(w, None).unwrap();
        let shared = crate::replica(Some(cluster), &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        // Until its first view it keeps what Raft keeps.
        assert!(dir.join("raft").exists() && shared.view.borrow().is_none());
        let whole = Sent::Whole {
            at: 5,
            resources: vec![store().get("Node/a").unwrap().clone()],
        };
        let line = format!("{}\n", serde_json::to_string(&whole).unwrap());
        let view = axum::Router::new().route("/v1/view", get(move || std::future::ready(line.clone())));
        let first = None;
        let mut follower = Follower {
            shared: &shared,
            state: &dir,
            first: &first,
            stale: false,
            saved: Instant::now(),
            kept: false,
            said: BTreeMap::new(),
        };
        let mut stopping = shared.stop.subscribe();
        let print = pki::print_of(&a.cert).unwrap();
        let at = |port: u16, certificate: &str| Upstream {
            name: "a".into(),
            address: format!("127.0.0.1:{port}"),
            certificate: Some(certificate.into()),
        };

        // Another node of the cluster answers where the control node is called: a worker that
        // is taken, with a certificate of the same CA. Nothing it sends is read.
        let port = serve_as(&taken, view.clone()).await;
        let said = stream(&mut follower, &at(port, &print), &mut stopping).await;
        assert!(said.is_err() && shared.view.borrow().is_none(), "{said:?}");
        // Nor the node of that name with another key than its Node names.
        let port = serve_as(&a, view.clone()).await;
        let other = pki::print_of(&taken.cert).unwrap();
        let said = stream(&mut follower, &at(port, &other), &mut stopping).await;
        assert!(said.is_err() && shared.view.borrow().is_none(), "{said:?}");
        // A control node from before views has no such route: said, and nothing is let go of.
        let older = serve_as(&a, axum::Router::new()).await;
        let said = stream(&mut follower, &at(older, &print), &mut stopping).await;
        assert_eq!(said, Err(OLDER.to_string()));
        assert!(dir.join("raft").exists() && !path(&dir).exists());

        // The control node itself: its view is taken, written down, and the store this node
        // was sent until now is erased.
        let said = stream(&mut follower, &at(port, &print), &mut stopping).await;
        assert_eq!(said, Ok(true));
        assert_eq!(*shared.view.borrow(), Some(5));
        assert!(shared.store.lock().unwrap().store.get("Node/a").is_some());
        assert!(!dir.join("raft").exists());
        let (kept, at, _) = load(&dir).unwrap().unwrap();
        assert!(at == 5 && kept.get("Node/a").is_some());
        // From here on a change is asked of the control node, and Raft's routes are not served.
        let write = shared.write(Command::Patch { statuses: Vec::new() }).await;
        assert!(write.unwrap_err().to_string().contains("this node is a worker"));
    }

    /// A change the control node refuses (403) is a refusal, which the caller may go on from: the next change
    /// is sent and taken. Only a status that says nothing of the change is the control node's trouble (Io).
    /// (K-43 review: the devices loop stopped its pass on any error that was not a refusal.)
    #[tokio::test]
    async fn a_worker_change_refused_by_the_control_node_is_a_refusal_and_the_next_is_sent() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = crate::scratch::Scratch::new("kith-refused-write");
        let ca = pki::Ca::create().unwrap();
        let node = |name: &str| {
            let (cert, key) = ca.issue(name).unwrap();
            pki::Identity {
                name: name.into(),
                ca: ca.cert.clone(),
                cert,
                key,
            }
        };
        let (a, w) = (node("a"), node("w"));
        let cluster = crate::cluster::Cluster::new(w, None).unwrap();
        let shared = crate::replica(Some(cluster), &dir, Duration::from_secs(300))
            .await
            .unwrap();
        // This node's view has reached the index the control node answers with.
        shared.view.send_replace(Some(7));
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let app = axum::Router::new().route(
            "/v1/raft/write",
            axum::routing::post(move || {
                let first = counter.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    if first {
                        let refusal = serde_json::json!({ "error": "a worker may not write that" });
                        return (StatusCode::FORBIDDEN, axum::Json(refusal)).into_response();
                    }
                    let taken: Option<(Reply, u64)> = Some((Ok(Done::Nothing), 1));
                    axum::Json(taken).into_response()
                }
            }),
        );
        let port = serve_as(&a, app).await;
        let upstream = Upstream {
            name: "a".into(),
            address: format!("127.0.0.1:{port}"),
            certificate: Some(pki::print_of(&a.cert).unwrap()),
        };
        let client = shared.cluster.as_ref().unwrap().to(&upstream).unwrap();
        *shared.upstream.lock().unwrap() = Some((upstream.address.clone(), client));
        let command = Command::Patch { statuses: Vec::new() };
        let refused = write(&shared, &command).await;
        assert!(
            matches!(refused, Err(Error::Invalid(_))),
            "a 403 is a refusal of the change"
        );
        let sent = write(&shared, &command).await;
        assert!(sent.is_ok(), "the next change is sent and taken");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// A control node that completes the handshake and then never answers the request gives up its
    /// headers after `SILENT`: the request is not held up past that, and another control node is called.
    /// (A node that does not even complete the handshake is cut off by the client's 5 s connect timeout.)
    #[tokio::test(start_paused = true)]
    async fn a_view_request_that_gets_no_reply_gives_up_after_silent() {
        let dir = crate::scratch::Scratch::new("kith-stalled");
        let ca = pki::Ca::create().unwrap();
        let node = |name: &str| {
            let (cert, key) = ca.issue(name).unwrap();
            pki::Identity {
                name: name.into(),
                ca: ca.cert.clone(),
                cert,
                key,
            }
        };
        let (a, w) = (node("a"), node("w"));
        let cluster = crate::cluster::Cluster::new(w, None).unwrap();
        let shared = crate::replica(Some(cluster), &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let first = None;
        let mut follower = Follower {
            shared: &shared,
            state: &dir,
            first: &first,
            stale: false,
            saved: Instant::now(),
            kept: false,
            said: BTreeMap::new(),
        };
        let mut stopping = shared.stop.subscribe();
        // Its certificate is `a`'s; its view is never answered.
        let silent = axum::Router::new().route("/v1/view", axum::routing::get(std::future::pending::<&'static str>));
        let port = serve_as(&a, silent).await;
        let upstream = Upstream {
            name: "a".into(),
            address: format!("127.0.0.1:{port}"),
            certificate: Some(pki::print_of(&a.cert).unwrap()),
        };
        let began = tokio::time::Instant::now();
        let said = stream(&mut follower, &upstream, &mut stopping).await;
        assert_eq!(said, Err("it sent no reply".to_string()));
        assert!(
            began.elapsed() >= SILENT && began.elapsed() < SILENT + std::time::Duration::from_secs(1),
            "{:?}",
            began.elapsed()
        );
    }

    #[tokio::test]
    async fn a_whole_view_that_replaces_the_store_moves_the_zone_counts() {
        use axum::routing::get;
        let dir = crate::scratch::Scratch::new("kith-replace");
        let ca = pki::Ca::create().unwrap();
        let node = |name: &str| {
            let (cert, key) = ca.issue(name).unwrap();
            pki::Identity {
                name: name.into(),
                ca: ca.cert.clone(),
                cert,
                key,
            }
        };
        let (a, w) = (node("a"), node("w"));
        let cluster = crate::cluster::Cluster::new(w, None).unwrap();
        let shared = crate::replica(Some(cluster), &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        // The control node says Node/a is at one address, then at another: the same resources,
        // so the store that replaces the one a worker has is the same shape.
        let whole = |address: &str| {
            let mut node = store().get("Node/a").unwrap().clone();
            let mut status = node.status.take().unwrap_or(json!({}));
            status["address"] = json!(address);
            node.status = Some(status);
            let line = format!(
                "{}\n",
                serde_json::to_string(&Sent::Whole {
                    at: 5,
                    resources: vec![node]
                })
                .unwrap()
            );
            axum::Router::new().route("/v1/view", get(move || std::future::ready(line.clone())))
        };
        let first = None;
        let mut follower = Follower {
            shared: &shared,
            state: &dir,
            first: &first,
            stale: false,
            saved: Instant::now(),
            kept: false,
            said: BTreeMap::new(),
        };
        let mut stopping = shared.stop.subscribe();
        let print = pki::print_of(&a.cert).unwrap();
        let at = |port: u16| Upstream {
            name: "a".into(),
            address: format!("127.0.0.1:{port}"),
            certificate: Some(print.clone()),
        };

        let port = serve_as(&a, whole("10.1.2.3:7443")).await;
        assert_eq!(stream(&mut follower, &at(port), &mut stopping).await, Ok(true));
        let mut built = crate::dns::Built::default();
        let (node_count, zones) = {
            let state = shared.store.lock().unwrap();
            (state.store.changes("Node"), built.changed(&state.store))
        };
        assert!(zones, "the first view builds the zones");

        // The same shape, with only Node/a's address moved: its zones must be built again.
        let port = serve_as(&a, whole("10.9.9.9:7443")).await;
        assert_eq!(stream(&mut follower, &at(port), &mut stopping).await, Ok(true));
        let state = shared.store.lock().unwrap();
        assert!(
            state.store.changes("Node") > node_count,
            "the Node count moved past the old store's"
        );
        assert!(built.changed(&state.store), "a changed Node address is a changed zone");
    }

    #[test]
    fn a_view_is_kept_whole_for_kithd_alone_and_read_back() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::scratch::Scratch::new("kith-view");
        assert!(load(&dir).unwrap().is_none());
        let first = Upstream {
            name: "a".into(),
            address: "10.0.0.1:7443".into(),
            certificate: Some("print".into()),
        };
        begin(&dir, &first).unwrap();
        let (empty, at, through) = load(&dir).unwrap().unwrap();
        assert_eq!((empty, at, through.as_ref()), (Store::default(), 0, Some(&first)));
        let store = store();
        save(&dir, 41, Some(&first), &store).unwrap();
        let (kept, at, _) = load(&dir).unwrap().unwrap();
        assert_eq!(at, 41);
        // As it was sent: each resource with its status, and nothing of its history.
        let web = kept.get("Workload/default/web").unwrap();
        assert_eq!(Some(web), store.get("Workload/default/web"));
        assert_eq!(kept.history("Workload/default/web").unwrap().len(), 1);
        let mode = std::fs::metadata(path(&dir)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A file of a kithd that is newer is not read as if it were this one's.
        std::fs::write(path(&dir), r#"{"format":2,"at":1,"resources":[]}"#).unwrap();
        assert!(load(&dir).unwrap_err().contains("newer kithd"));
    }

    /// A control node whose view failed (and was said so) is said to send its view again once a
    /// pass takes it; said once, and not again while it still sends it.
    #[test]
    fn alone_a_view_that_comes_back_is_said_once() {
        let mut said = BTreeMap::new();
        assert!(back(&mut said, "n1", "10.9.0.1:7443").is_none());
        said.insert(
            "n1".to_string(),
            "node n1 (10.9.0.1:7443) sends no view: Host is unreachable".to_string(),
        );
        said.insert(
            "n2".to_string(),
            "node n2 (10.9.0.2:7443) sends no view: Host is unreachable".to_string(),
        );
        assert_eq!(
            back(&mut said, "n1", "10.9.0.1:7443").as_deref(),
            Some("kithd: node n1 (10.9.0.1:7443) sends its view again")
        );
        assert!(
            !said.contains_key("n1") && said.contains_key("n2"),
            "the other node is still said"
        );
        assert!(back(&mut said, "n1", "10.9.0.1:7443").is_none());
    }

    /// A node that alternates with another is said once per reason: the follower's record of what
    /// each node last failed with is per node.
    #[test]
    fn a_node_is_said_once_per_reason_not_once_per_turn() {
        let mut said: BTreeMap<String, String> = BTreeMap::new();
        let turns = [
            ("a", "503"),
            ("b", "503"),
            ("a", "503"),
            ("b", "503"),
            ("a", "reset"),
            ("b", "503"),
        ];
        let printed: Vec<bool> = turns
            .into_iter()
            .map(|(node, why)| said_now(&mut said, node, why))
            .collect();
        assert_eq!(
            printed,
            [true, true, false, false, true, false],
            "a, b, then a's reason changes; b's repeats are not said"
        );
    }

    /// A control node cut off from its majority ends its view once that has lasted SILENT, and not
    /// before; a current one clears the wait, so a short election drops no worker.
    #[test]
    fn a_control_node_cut_off_from_its_majority_ends_its_view_after_silent() {
        let began = tokio::time::Instant::now();
        let mut since = None;
        assert!(!cut_off_for(&mut since, true, began));
        assert!(!cut_off_for(&mut since, false, began));
        assert!(!cut_off_for(&mut since, false, began + SILENT - Duration::from_secs(1)));
        assert!(cut_off_for(&mut since, false, began + SILENT));
        assert!(!cut_off_for(&mut since, true, began + SILENT * 2));
        assert!(since.is_none());
        assert!(
            !cut_off_for(&mut since, false, began + SILENT * 3),
            "a new wait starts now"
        );
    }

    /// A control node that has lost its majority answers a view with 503, and ends a view it sent
    /// before once that has lasted SILENT (a worker is then sent to another control node). Both are
    /// the wiring of `raft::current` in `serve` and in `Sender::next`: take either out and this fails.
    #[tokio::test(start_paused = true)]
    async fn a_control_node_that_lost_its_majority_answers_503_and_ends_its_view() {
        use crate::cluster::pinned_peer::{node, shared_of};
        use std::sync::atomic::Ordering;
        let ca = pki::Ca::create().unwrap();
        let control = crate::cluster::Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("view-lost-majority", control, &[]).await;
        // A worker the control node admits: its Node says worker, and has a raft id and no certificate.
        {
            let source = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: w}\nspec: {trust: worker}\n";
            let worker = kith_api::Resource::from_source(source).unwrap().remove(0).unwrap();
            let mut state = shared.store.lock().unwrap();
            state.store.apply(worker).unwrap();
            let status = json!({ "raftId": "1", "address": "127.0.0.1:1", "state": "ready" });
            state.store.set_status("Node/w", Some(status)).unwrap();
        }
        let from_worker = || Peer {
            comparison: None,
            addr: "127.0.0.1:1".parse().unwrap(),
            subject: Some(pki::Subject::Node("w".into(), vec![1; 32], None)),
        };
        let view = serve(State(shared.clone()), ConnectInfo(from_worker())).await;
        assert_eq!(
            view.status(),
            StatusCode::OK,
            "a control node with its majority sends the view"
        );
        // Cut off, the view that was sent is ended, not held on: its stream ends by itself.
        shared.lost_majority.store(true, Ordering::SeqCst);
        let ended = tokio::time::timeout(
            Duration::from_secs(120),
            axum::body::to_bytes(view.into_body(), usize::MAX),
        )
        .await;
        assert!(
            ended.is_ok(),
            "the view of a control node cut off from its majority did not end"
        );
        // A new view asked of it is refused, so the worker calls another control node.
        let refused = serve(State(shared.clone()), ConnectInfo(from_worker())).await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        let text = axum::body::to_bytes(refused.into_body(), 4096).await.unwrap();
        assert!(String::from_utf8_lossy(&text).contains("cut off from the store's majority"));
    }

    /// A line that comes in pieces is searched once: each piece is searched from where the last
    /// left off, and the whole line is taken when its newline arrives.
    #[test]
    fn a_line_in_pieces_is_searched_once_and_taken_whole() {
        let mut bytes = vec![b'x'; 8 << 20];
        bytes.push(b'\n');
        bytes.extend_from_slice(b"{}\n");
        let (mut buffer, mut scanned, mut lines) = (Vec::new(), 0, Vec::new());
        for piece in bytes.chunks(16 << 10) {
            buffer.extend_from_slice(piece);
            lines.extend(take_lines(&mut buffer, &mut scanned));
            assert_eq!(scanned, buffer.len(), "the next piece is searched from here");
        }
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), (8 << 20) + 1);
        assert_eq!(lines[1], b"{}\n");
        assert!(buffer.is_empty() && scanned == 0);
    }

    /// A worker's view, taken whole and then changed. A whole view is no delta (the log cannot say
    /// what it moved), and across a change the log holds exactly the keys it put and the keys it
    /// took away: if one of them is dropped, a page on this worker keeps a deleted resource.
    #[tokio::test]
    async fn a_follower_logs_a_change_by_its_keys_and_not_across_a_whole_view() {
        let dir = crate::scratch::Scratch::new("kithd-view-follower-log");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let config = |name: &str| -> Resource {
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
                "metadata": { "name": name, "namespace": "default" }, "spec": { "data": { "value": "1" } },
            }))
            .unwrap()
        };
        let mut follower = Follower {
            shared: &shared,
            state: &dir,
            first: &None,
            stale: false,
            saved: Instant::now(),
            kept: false,
            said: BTreeMap::new(),
        };
        let start = *shared.generation.borrow();
        follower
            .take(Sent::Whole {
                at: 1,
                resources: vec![config("a")],
            })
            .await
            .unwrap();
        let whole = *shared.generation.borrow();
        assert_eq!(shared.moves.lock().unwrap().since(start, whole), None);

        follower
            .take(Sent::Changed {
                at: 2,
                put: vec![config("b")],
                gone: vec!["ConfigMap/default/a".into()],
            })
            .await
            .unwrap();
        let changed = *shared.generation.borrow();
        let moved = shared
            .moves
            .lock()
            .unwrap()
            .since(whole, changed)
            .map(|keys| keys.into_iter().map(String::from).collect::<Vec<_>>());
        assert_eq!(
            moved,
            Some(vec![
                "ConfigMap/default/a".to_string(),
                "ConfigMap/default/b".to_string()
            ])
        );
    }
}
