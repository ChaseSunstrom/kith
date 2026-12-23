//! `kubectl exec` and `kubectl cp` (a tar run by exec) into a replica: a process run in the
//! replica's own mount, pid and net namespaces on the node that runs it, its stdin, stdout, stderr
//! and exit status carried as the channels of a WebSocket (`v5.channel.k8s.io`, or `v4`): channel
//! 0 is stdin, 1 stdout, 2 stderr, 3 the Status that says how it ended, 4 the size of the terminal
//! (`{"Width": W, "Height": H}`), and `[255, 0]` (v5) that stdin is over. With `tty=true` the process runs
//! on a terminal (tty.rs): its output is all on channel 1, and a client that goes hangs it up.
//!
//! ```text
//! kubectl --WebSocket--> node A (checks Exec on the pod's owner)
//!                          \-- replica here:  enters the container, speaks the channels
//!                          \-- replica there: POST /v1/pod-hop --> node B (checks it again in
//!                                             its own store, enters, speaks the channels)
//! ```
//! `/v1/pod-hop` is the one route between nodes for a pod, of three kinds: exec (above), `kubectl port-forward`
//! (kube/portforward.rs), which asks it for a byte stream to a port ([`Spec::Connect`]), and a VM's live
//! migration (vm_migrate.rs), the stream to the QEMU waiting for it ([`Spec::Migrate`]: answered at once, by
//! the node's certificate, with no caller to check). It has one gate ([`hop`]) and one sender ([`send`]); what
//! the gate lets through is run by what the body asks.
//! Node A passes the client's bytes on without reading them (the WebSocket is the client's, to
//! node B, which is the one that answers it). A failure after the upgrade is a Status on channel
//! 3 and a close: a client that was refused an upgrade would fall back to another protocol.
//!
//! Not carried, said in that Status: attach to the main process, and a NodeWorkload's exec unit
//! (it runs on the host, not in a container; its containers are entered as any other).
//!
//! When the client leaves, the session ends with its processes. A blocked stdin
//! still reads ahead for the client's close within the bound in [`HELD`].

use crate::Shared;
use crate::access::Caller;
use crate::api::permit;
use crate::cluster::{POD_HOP, Peer, refuse};
use crate::pki::Subject;
use crate::view::Upstream;
use crate::websocket::{self, Op};
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use hyper_util::rt::TokioIo;
use kith_api::kinds::Verb;
use kith_runtime::Entered;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::sync::{Mutex, watch};

mod tty;
use tty::Pty;

/// The largest frame a client may send: a frame longer than this is refused before its body is read.
// ponytail: one frame's bytes held at a time; a stdin larger than this comes as more frames.
pub(crate) const FRAME_MAX: usize = 1 << 20;

const PROTOCOL: &str = "kith-pod-hop";
/// How long the node that runs the replica has to answer the hop.
const HOP: Duration = Duration::from_secs(15);
/// How long a session may take to say how it ended and read the client's close back.
const FAREWELL: Duration = Duration::from_secs(5);
/// Once the command has ended: how long a client may take none of what is sent to it before the rest is
/// cut off, and the session with it. Each write that takes bytes counts as progress (see `write_frame`). While
/// the command runs, a slow client is only waited for.
const STALL: Duration = Duration::from_secs(10);
/// Once the command has ended: the most time its pipes are waited for in all, not counting the time the
/// client takes to read (a program it started that holds a pipe is not waited for longer than this).
const DRAIN: Duration = Duration::from_secs(2);
/// Once the command has ended: the most a pipe gives beyond what the command wrote, which is all in it
/// already. A program it started may keep writing to the pipe, and this bounds that.
const TAIL: usize = 4 << 20;
/// How long a process on a terminal that went away has to end on its SIGHUP before it is killed.
const HANGUP: Duration = Duration::from_secs(3);
/// The size a terminal starts with, until the client's first resize says its own.
const WINDOW: (u16, u16) = (24, 80);
/// The most a command may be, in bytes of all its words: the hop's body has room for it.
const COMMAND_MAX: usize = 32 << 10;

/// The most exec sessions open on this node at once, and the most one caller holds: each is a
/// process, three pipes and a task, so a loop of `kubectl exec` is refused, not queued. A test
/// runner holds one per test slot on every worker it reaches through this node, and a tree's
/// stream in beside them (24 slots on three nodes, T-1602): half the node's.
const SESSIONS_MAX: usize = 64;
const PER_CALLER: usize = SESSIONS_MAX / 2;

/// The sessions open on one node, by the caller that asked. Each node has its own (`Shared::sessions`),
/// so the caps are that node's and a test's node is its own.
#[derive(Default)]
pub struct Sessions(std::sync::Mutex<BTreeMap<String, usize>>);

/// A place among the open sessions, given back when it is dropped.
pub struct Slot {
    sessions: Arc<Sessions>,
    who: String,
}

impl Sessions {
    /// A place for a session of `who`, or the refusal that says which cap it met.
    pub(crate) fn take(self: &Arc<Self>, who: &str) -> Result<Slot, Failed> {
        let mut open = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let full = |why: String| Failed::new(429, "TooManyRequests", why);
        if open.values().sum::<usize>() >= SESSIONS_MAX {
            return Err(full(format!(
                "this node has {SESSIONS_MAX} exec sessions open: try again when one ends"
            )));
        }
        if open.get(who).is_some_and(|n| *n >= PER_CALLER) {
            return Err(full(format!(
                "{who} has {PER_CALLER} exec sessions open: end one first"
            )));
        }
        *open.entry(who.to_string()).or_default() += 1;
        Ok(Slot {
            sessions: self.clone(),
            who: who.to_string(),
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.sessions.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.who) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.who);
            }
        }
    }
}

/// What a client asked of `exec`, from the query of its request.
#[derive(Serialize, Deserialize, Default, Debug, PartialEq)]
pub struct Ask {
    pub command: Vec<String>,
    pub container: Option<String>,
    pub stdin: bool,
    /// Run it on a terminal (`kubectl exec -t`). (Defaults: a hop from a node older than this has neither.)
    #[serde(default)]
    pub tty: bool,
    /// Run it as root of the container's own user namespace (`kith machine shell --root`); refused
    /// where that would be the node's root.
    #[serde(default)]
    pub root: bool,
}

/// An answer that is no: the Status's code and reason, and what it says.
#[derive(Debug)]
pub(crate) struct Failed {
    code: u16,
    reason: &'static str,
    pub(crate) message: String,
}

impl Failed {
    fn new(code: u16, reason: &'static str, message: impl std::fmt::Display) -> Failed {
        Failed {
            code,
            reason,
            message: message.to_string(),
        }
    }

    /// What another node's refusal of the hop says, as a Status says it.
    fn of(status: StatusCode, message: String) -> Failed {
        let reason = match status {
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => "Forbidden",
            StatusCode::NOT_FOUND => "NotFound",
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => "Invalid",
            StatusCode::TOO_MANY_REQUESTS => "TooManyRequests",
            _ => "InternalError",
        };
        Failed::new(status.as_u16(), reason, message)
    }

    fn status(&self) -> Value {
        json!({
            "kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
            "reason": self.reason, "code": self.code, "message": self.message,
        })
    }
}

impl Ask {
    /// The query of `exec`: `command` once for each word, `container`, and `stdin`, `stdout`,
    /// `stderr` and `tty` as `true` or `false`, and (kith's own) `root`.
    fn parse(query: &str) -> Result<Ask, Failed> {
        let invalid = |why: String| Failed::new(400, "BadRequest", why);
        let url = reqwest::Url::parse(&format!("http://kith/?{query}")).map_err(|e| invalid(e.to_string()))?;
        let mut ask = Ask::default();
        for (name, value) in url.query_pairs() {
            match &*name {
                "command" => ask.command.push(value.into_owned()),
                "container" => ask.container = Some(value.into_owned()).filter(|c| !c.is_empty()),
                "stdin" => ask.stdin = value == "true",
                "tty" => ask.tty = value == "true",
                "root" => ask.root = value == "true",
                _ => {}
            }
        }
        if ask.command.is_empty() {
            return Err(invalid("exec asks for a command".into()));
        }
        if ask.command.iter().map(String::len).sum::<usize>() > COMMAND_MAX {
            return Err(invalid(format!("a command over {COMMAND_MAX} bytes is refused")));
        }
        Ok(ask)
    }
}

/// Whether an exec's query asks for root (a query that is no exec's is refused later, where it is parsed).
pub(crate) fn asks_root(query: &str) -> bool {
    Ask::parse(query).is_ok_and(|ask| ask.root)
}

/// Where a pod's unit runs: its container's id, and the node.
struct Placed {
    id: String,
    node: String,
    /// Where to reach the node (`None`: this one).
    there: Option<Upstream>,
}

/// The container that `pod` of `namespace` is, by what this node's store holds, and the node that
/// runs it. The id is made from the stored resource, never from what the client sent.
fn place(shared: &Shared, namespace: &str, pod: &str, container: Option<&str>) -> Result<Placed, Failed> {
    let missing = || Failed::new(404, "NotFound", format!("pod {namespace}/{pod} is not found"));
    let me = shared.cluster.as_ref().map_or("local", |c| c.me.name.as_str());
    let state = shared.store.lock().expect("a handler panicked holding the store");
    // (A bare Pod's name too: it is held under the name it was sent as.)
    let (holder, owner, replica) = crate::kube::resolve_pod(&state.store, namespace, pod).ok_or_else(missing)?;
    let resource = state
        .store
        .get(&format!("{holder}/{namespace}/{owner}"))
        .ok_or_else(missing)?;
    // A NodeWorkload's container is entered as any other; its exec unit is a process of the host.
    if holder == "NodeWorkload" {
        let template = crate::controller::template_of(resource).map(|(t, _)| t);
        let named = |t: &kith_api::kinds::Template| match container {
            Some(name) => t.containers.iter().any(|c| c.name == name),
            None => t
                .units()
                .next()
                .is_some_and(|first| t.containers.iter().any(|c| &c.name == first)),
        };
        if !template.as_ref().is_ok_and(named) {
            let why =
                "a NodeWorkload's exec unit runs on the host, not in a container: `kith run` runs a command there";
            return Err(Failed::new(501, "NotImplemented", why));
        }
    }
    let (id, _) = crate::controller::log_of(resource, container, replica)
        .map_err(|e| Failed::new(404, "NotFound", format!("pod {namespace}/{pod}: {e}")))?;
    // (A Job is run by one node, all of its runs.)
    let at = if holder == "Job" { 0 } else { replica };
    let status = resource.status.as_ref();
    let node = status.and_then(|s| s["nodes"][at.to_string()].as_str()).unwrap_or(me);
    let there = match node == me {
        true => None,
        false => {
            let known = state.store.get(&format!("Node/{node}")).and_then(Upstream::of);
            Some(known.ok_or_else(|| Failed::new(502, "InternalError", format!("node {node} is not known")))?)
        }
    };
    Ok(Placed {
        id,
        node: node.to_string(),
        there,
    })
}

type Enter = fn(&str, &[String], kith_runtime::Options) -> Result<Entered, String>;

/// Enters the container `id`, off the runtime's threads: it forks and waits for a helper.
async fn enter(id: String, ask: &Ask, start: Enter) -> Result<Entered, Failed> {
    let options = kith_runtime::Options {
        tty: ask.tty.then_some(WINDOW),
        root: ask.root,
        wait: None,
    };
    let command = ask.command.clone();
    let entered = tokio::task::spawn_blocking(move || start(&id, &command, options)).await;
    match entered {
        Ok(Ok(entered)) => Ok(entered),
        Ok(Err(why)) => Err(Failed::new(422, "Invalid", why)),
        Err(e) => Err(Failed::new(500, "InternalError", e)),
    }
}

/// Where an exec that was let through runs: in a container here, or on the node that has it.
enum Run {
    Here(Entered, bool),
    There(reqwest::Upgraded),
}

/// The WebSocket of an upgraded `exec` of `pod`: the process is run here, or the node that runs
/// the replica is asked to, and what it does goes to the client. Ends when the session does.
pub async fn session<IO>(
    shared: Arc<Shared>,
    who: Caller,
    verb: String,
    namespace: String,
    pod: String,
    query: String,
    io: IO,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let stop = shared.stop.subscribe();
    // (The slot is held until the session ends, whichever way it goes.)
    let (run, _slot) = match shared.sessions.take(&who.to_string()) {
        Ok(slot) => (
            prepare(&shared, &who, &verb, &namespace, &pod, &query).await,
            Some(slot),
        ),
        Err(failed) => (Err(failed), None),
    };
    let failed = match run {
        Ok(Run::There(far)) => return crate::api::run::join(stop, io, far).await,
        Ok(Run::Here(run, stdin)) => {
            let (from, to) = tokio::io::split(io);
            return pump(from, to, run, stdin, stop).await;
        }
        Err(failed) => failed,
    };
    let (from, to) = tokio::io::split(io);
    let to = Mutex::new(Link { io: to, broken: false });
    // (No command ran: its end is the one that counts, so the Status is given at once.)
    let (_command_ended, mut ended_rx) = watch::channel(true);
    // (The close frame's reason is what kubectl prints of a refusal: it holds 123 bytes.)
    let why: String = failed
        .message
        .chars()
        .scan(0, |n, c| {
            *n += c.len_utf8();
            (*n <= 123).then_some(c)
        })
        .collect();
    let said = status_frames(failed.status(), &websocket::close_body(1011, &why));
    farewell(
        &to,
        said,
        listen(from, &to, None, None, ended_rx.clone()),
        &mut ended_rx,
    )
    .await;
}

async fn prepare(
    shared: &Arc<Shared>,
    who: &Caller,
    verb: &str,
    namespace: &str,
    pod: &str,
    query: &str,
) -> Result<Run, Failed> {
    if verb == "attach" {
        let why = "attach to the main process is not carried: `kubectl exec` runs a process in the replica";
        return Err(Failed::new(501, "NotImplemented", why));
    }
    let ask = Ask::parse(query)?;
    let placed = place(shared, namespace, pod, ask.container.as_deref())?;
    let Some(there) = &placed.there else {
        return Ok(Run::Here(
            enter(placed.id, &ask, crate::root_part::enter).await?,
            ask.stdin,
        ));
    };
    // The replica is on another node: its session is that node's, and this one passes the bytes.
    send(shared, who, namespace, pod, Spec::Exec(ask), &placed.node, there)
        .await
        .map(Run::There)
}

/// The one sender of the hop: asks the node that runs the replica to do `spec` for `who`, and gives the
/// connection it upgrades to (the client's WebSocket for an exec, a byte stream for a connect).
pub(crate) async fn send(
    shared: &Shared,
    who: &Caller,
    namespace: &str,
    pod: &str,
    spec: Spec,
    node: &str,
    there: &Upstream,
) -> Result<reqwest::Upgraded, Failed> {
    let Some(cluster) = &shared.cluster else {
        return Err(Failed::new(422, "Invalid", "this kithd is not part of a cluster"));
    };
    let hop = Hop {
        namespace: namespace.into(),
        pod: pod.into(),
        caller: who.to_string(),
        spec,
    };
    let down = |why: String| Failed::new(502, "InternalError", format!("node {node} {why}"));
    let client = cluster.to(there).map_err(|e| Failed::new(502, "InternalError", e))?;
    let send = crate::access_sign::pass_on(client.post(format!("https://{}{POD_HOP}", there.address)))
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, PROTOCOL)
        .json(&hop)
        .send();
    let reply = match tokio::time::timeout(HOP, send).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(e)) => return Err(down(format!("did not answer: {}", crate::cluster::why(&e)))),
        Err(_) => return Err(down("did not answer in time".into())),
    };
    let status = reply.status();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        let said = reply.text().await.unwrap_or_default();
        let said: Value = serde_json::from_str(&said).unwrap_or(Value::String(said));
        let said = said["error"].as_str().map_or_else(|| said.to_string(), str::to_string);
        return Err(Failed::of(status, said));
    }
    match tokio::time::timeout(HOP, reply.upgrade()).await {
        Ok(Ok(far)) => Ok(far),
        Ok(Err(_)) => Err(down("did not give the session".into())),
        Err(_) => Err(down("did not give the session in time".into())),
    }
}

/// What node A asks node B: the pod, the caller, and what to do for it.
#[derive(Serialize, Deserialize)]
struct Hop {
    namespace: String,
    pod: String,
    /// Who asked node A.
    caller: String,
    spec: Spec,
}

/// What node B does for the pod: runs a command in it (the client's WebSocket is then node B's to answer), or
/// connects to a port of it and passes the bytes.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Spec {
    Exec(Ask),
    Connect {
        port: u16,
    },
    /// The migration stream of a VM replica waiting for one (nodes only: `vm_migrate`).
    Migrate,
}

/// `POST /v1/pod-hop`: the node that runs the replica, asked by the node the client reached
/// (members only). It checks, in its own store, that the caller named may exec on what runs the
/// pod (a connection to a port of it takes the same right), then does what the body asks on the connection it is given.
pub async fn hop(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    request: Request,
) -> Response {
    answer_hop(shared, peer, request, crate::root_part::enter).await
}

async fn answer_hop(shared: Arc<Shared>, peer: Peer, mut request: Request, start: Enter) -> Response {
    let say = |status, why: String| refuse(status, why).into_response();
    let Some(Subject::Node(from, ..)) = peer.subject else {
        return say(StatusCode::FORBIDDEN, "this is for the cluster's nodes".into());
    };
    if request.headers().get(header::UPGRADE).is_none_or(|v| v != PROTOCOL) {
        return say(StatusCode::BAD_REQUEST, format!("ask with `Upgrade: {PROTOCOL}`"));
    }
    let signed = request
        .headers()
        .get(crate::access_sign::SIGNED)
        .map(|header| header.to_str().unwrap_or_default().to_string());
    let path = request.uri().path_and_query().map_or(POD_HOP, |p| p.as_str());
    let path = path.to_string();
    let upgrade = hyper::upgrade::on(&mut request);
    let body = match to_bytes(request.into_body(), 64 << 10).await {
        Ok(body) => body,
        Err(e) => return say(StatusCode::PAYLOAD_TOO_LARGE, e.to_string()),
    };
    let hop: Hop = match serde_json::from_slice(&body) {
        Ok(hop) => hop,
        Err(e) => return say(StatusCode::BAD_REQUEST, e.to_string()),
    };
    // A migration is a node's own business (no user asked), so it is answered here: the node's certificate is the gate.
    if matches!(hop.spec, Spec::Migrate) {
        return crate::vm_migrate::hop(&shared, &from, &hop.namespace, &hop.pod, upgrade).await;
    }
    // The first node checked the caller, and so does this one, in its own store: it takes a
    // node's word for who asked, not for what they may do.
    let Some(who) = Caller::named(&hop.caller) else {
        return say(
            StatusCode::BAD_REQUEST,
            format!("caller: {:?} is no caller a node passes on", hop.caller),
        );
    };
    let asked = crate::access_sign::Asked {
        method: "POST",
        path: &path,
        body: &body,
    };
    let held = crate::access_sign::hop(&shared, from.as_str(), signed.as_deref(), &asked, Some(&who), false);
    let who = crate::access::passed(&shared, from, who);
    let verb = match hop.spec {
        Spec::Exec(_) => "exec",
        Spec::Connect { .. } => "portforward",
        Spec::Migrate => "migrate",
    };
    let audit = |outcome| {
        let what = vec![format!("pod {}/{}", hop.namespace, hop.pod)];
        shared.audit.record(&who, verb, what, outcome);
    };
    if let Err(why) = held {
        audit(Err(why.clone()));
        return say(StatusCode::FORBIDDEN, why);
    }
    // (What the pod's name says is enough to ask: a caller without the right is refused whether or not the pod is there.)
    let named = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let named = crate::kube::resolve_pod(&state.store, &hop.namespace, &hop.pod);
        named.map(|(holder, owner, replica)| (holder, owner.to_string(), replica))
    };
    let Some((holder, owner, replica)) = named else {
        let why = format!("pod {}/{} is not found", hop.namespace, hop.pod);
        audit(Err(why.clone()));
        return say(StatusCode::NOT_FOUND, why);
    };
    // (Root of the container's user namespace takes Apply on the holder as well: whoever may only exec gets a plain exec.)
    let rooted = matches!(&hop.spec, Spec::Exec(ask) if ask.root);
    let verbs = [Some(Verb::Exec), rooted.then_some(Verb::Apply)];
    for verb in verbs.into_iter().flatten() {
        let right = vec![(holder.to_string(), Some(hop.namespace.clone()))];
        if let Err(refused) = permit(&shared, &who, verb, |_| right) {
            audit(Err("refused".into()));
            return refused.into_response();
        }
    }
    // (Past the gate: what is asked is done here, or refused with a status that says why.)
    let done = match hop.spec {
        Spec::Exec(ask) => exec_here(&shared, &hop.namespace, &hop.pod, &hop.caller, ask, start, upgrade).await,
        // (A NodeWorkload's unit runs on the host: there is no pod to connect to.)
        Spec::Connect { .. } if holder == "NodeWorkload" => {
            let why = "port-forward does not reach a NodeWorkload's unit, which runs on the host";
            Err((StatusCode::NOT_IMPLEMENTED, why.to_string()))
        }
        Spec::Connect { port: 0 } => Err((StatusCode::BAD_REQUEST, "port 0 is no port".to_string())),
        Spec::Connect { port } => {
            let key = format!("{holder}/{}/{owner}", hop.namespace);
            crate::kube::portforward::tunnel(&shared, &key, replica, port, upgrade).await
        }
        // (Answered above, by the node's certificate alone: a user's hop never gets here.)
        Spec::Migrate => Err((StatusCode::FORBIDDEN, "a migration is a node's".to_string())),
    };
    if let Err((status, why)) = done {
        audit(Err(why.clone()));
        return say(status, why);
    }
    audit(Ok(()));
    switching()
}

/// The `101` that hands the connection over to what the hop set up.
pub(crate) fn switching() -> Response {
    let mut reply = Response::new(Body::empty());
    *reply.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = reply.headers_mut();
    headers.insert(header::CONNECTION, "upgrade".parse().expect("a header value"));
    headers.insert(header::UPGRADE, PROTOCOL.parse().expect("a header value"));
    reply
}

/// An exec the gate let through, run here: the container is entered and the client's connection (once it is
/// upgraded) is given to `pump`. The replica is on this node, or the hop is refused.
async fn exec_here(
    shared: &Arc<Shared>,
    namespace: &str,
    pod: &str,
    caller: &str,
    ask: Ask,
    start: Enter,
    upgrade: hyper::upgrade::OnUpgrade,
) -> Result<(), (StatusCode, String)> {
    let no = |failed: Failed, code| (code, failed.message);
    let placed = place(shared, namespace, pod, ask.container.as_deref()).map_err(|failed| {
        let code = StatusCode::from_u16(failed.code).unwrap_or(StatusCode::BAD_REQUEST);
        no(failed, code)
    })?;
    // (Passed on once: the node it is passed to is the one that runs it, or it is refused.)
    if placed.there.is_some() {
        let why = format!("pod {namespace}/{pod} does not run on this node");
        return Err((StatusCode::CONFLICT, why));
    }
    let slot = shared
        .sessions
        .take(caller)
        .map_err(|failed| no(failed, StatusCode::TOO_MANY_REQUESTS))?;
    let run = enter(placed.id, &ask, start)
        .await
        .map_err(|failed| no(failed, StatusCode::UNPROCESSABLE_ENTITY))?;
    let (stop, stdin) = (shared.stop.subscribe(), ask.stdin);
    tokio::spawn(async move {
        let _slot = slot;
        match upgrade.await {
            Ok(upgraded) => {
                let (from, to) = tokio::io::split(TokioIo::new(upgraded));
                pump(from, to, run, stdin, stop).await;
            }
            // The client never took the connection: nobody is left to end the process.
            Err(_) => run.disconnect(),
        }
    });
    Ok(())
}

/// The Status on channel 3 and the close that follows it, as one write.
fn status_frames(status: Value, closing: &[u8]) -> Vec<u8> {
    let mut error = vec![3u8];
    error.extend_from_slice(status.to_string().as_bytes());
    [
        websocket::encode(Op::Binary, &error, None),
        websocket::encode(Op::Close, closing, None),
    ]
    .concat()
}

/// The client's end of a session, written by whichever task has a frame to send. `broken` is set while
/// a frame is written and stays set when that write is not finished (a stall, a failure, or a task
/// dropped in the middle of it): then no task writes to the client again.
struct Link<W> {
    io: W,
    broken: bool,
}

/// The stream was cut short: nothing more goes to the client.
#[derive(Debug)]
struct Broken;

/// Writes `frame` to the client under the one lock (taking the lock is not timed). Once the command has
/// ended (`exited`), a client that takes none of it for `limit` cuts the stream short; each write that
/// takes bytes counts as progress. While the command runs, a slow client is only waited for.
async fn write_frame<W: AsyncWrite + Unpin>(
    to: &Mutex<Link<W>>,
    frame: &[u8],
    exited: &mut watch::Receiver<bool>,
    limit: Duration,
) -> Result<(), Broken> {
    // (Once the command has ended, the wait for the lock is bounded like the write: the one holding it may
    // be a write to a client that has stopped, not yet cut short.)
    // (The select only decides; the bounded wait is awaited after it, so no guard of `exited` is held over it.)
    let won = tokio::select! {
        biased;
        link = to.lock() => Ok(link),
        _ = exited.wait_for(|done| *done) => Err(()),
    };
    let mut link = match won {
        Ok(link) => link,
        Err(()) => tokio::time::timeout(limit, to.lock()).await.map_err(|_| Broken)?,
    };
    if link.broken {
        return Err(Broken);
    }
    link.broken = true;
    let mut sent = 0;
    while sent < frame.len() {
        let step = if *exited.borrow() {
            tokio::select! {
                wrote = link.io.write(&frame[sent..]) => Some(wrote),
                _ = tokio::time::sleep(limit) => return Err(Broken),
            }
        } else {
            tokio::select! {
                wrote = link.io.write(&frame[sent..]) => Some(wrote),
                _ = exited.wait_for(|done| *done) => None,
            }
        };
        match step {
            Some(Ok(n)) if n > 0 => sent += n,
            Some(_) => return Err(Broken),
            // (The command has ended meanwhile: the write goes on under its limit.)
            None => {}
        }
    }
    link.broken = false;
    Ok(())
}

/// Says `said` (the Status), then waits for `closed` (the client's close read back), then shuts the
/// connection down. The Status gets [`FAREWELL`] without progress; the close and the shutdown together
/// [`FAREWELL`] too: a client that stopped answering is given up on, one that is slow is not.
async fn farewell<W: AsyncWrite + Unpin>(
    to: &Mutex<Link<W>>,
    said: Vec<u8>,
    closed: impl Future<Output = ()>,
    exited: &mut watch::Receiver<bool>,
) {
    // (The client's side is read while the Status is written: the lock the Status waits for may be held by
    // `listen`, writing a pong that waits on this client, and only a reading that goes on frees it.)
    tokio::pin!(closed);
    let mut closed_done = false;
    let wrote = {
        let write = write_frame(to, &said, exited, FAREWELL);
        tokio::pin!(write);
        loop {
            tokio::select! {
                biased;
                wrote = &mut write => break wrote,
                _ = &mut closed, if !closed_done => closed_done = true,
            }
        }
    };
    if wrote.is_err() {
        return;
    }
    let _ = tokio::time::timeout(FAREWELL, async {
        if !closed_done {
            closed.await;
        }
        let mut link = to.lock().await;
        if !link.broken {
            let _ = link.io.shutdown().await;
        }
    })
    .await;
}

/// Where the client's stdin goes: the pipe of a process, or the terminal it runs on.
type Stdin = Box<dyn AsyncWrite + Unpin + Send>;
/// Where its output comes from.
type Output = Box<dyn AsyncRead + Unpin + Send>;

/// While the program's stdin is blocked, read up to two more frames' worth of
/// bytes to notice a disconnect. At that limit allow a slow reader to keep
/// making progress, but bound the time a stalled session holds a slot.
const HELD: usize = 2 * FRAME_MAX;
const INPUT_STALL: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Input {
    buf: Vec<u8>,
    at: usize,
    // End of the frames already checked for Close while waiting on stdin.
    checked: usize,
}

enum Fed {
    Sent,
    PipeClosed,
    Gone,
}

impl Input {
    async fn read(&mut self, from: &mut (impl AsyncRead + Unpin)) -> bool {
        // Compact only on a read, never shift the whole queue for every small frame.
        if self.at >= self.buf.len() / 2 {
            self.buf.drain(..self.at);
            self.checked = self.checked.saturating_sub(self.at);
            self.at = 0;
        }
        let mut chunk = [0u8; 16 << 10];
        let room = chunk.len().min(HELD - (self.buf.len() - self.at));
        match from.read(&mut chunk[..room]).await {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                true
            }
        }
    }

    // Polled only when stdin is blocked. Look for a close without taking the
    // frames away from listen. At the limit, each successful write cancels the timer.
    async fn ahead(&mut self, from: &mut (impl AsyncRead + Unpin)) -> bool {
        self.checked = self.checked.max(self.at);
        loop {
            match websocket::inspect(&self.buf[self.checked..], true, FRAME_MAX, false) {
                Ok(Some(frame)) if frame.op != Op::Close => self.checked += frame.end,
                Ok(None) => break,
                _ => return false,
            }
        }
        if self.buf.len() - self.at == HELD {
            tokio::time::sleep(INPUT_STALL).await;
            return false;
        }
        self.read(from).await
    }

    async fn feed(&mut self, from: &mut (impl AsyncRead + Unpin), pipe: &mut Stdin, mut data: &[u8]) -> Fed {
        while !data.is_empty() {
            let written = tokio::select! {
                biased;
                n = pipe.write(data) => n,
                more = self.ahead(from) => if more { continue } else { return Fed::Gone },
            };
            match written {
                Ok(0) | Err(_) => return Fed::PipeClosed,
                Ok(n) => data = &data[n..],
            }
        }
        Fed::Sent
    }
}

/// Reads the client's frames until it closes or ends. What is on channel 0 goes to `stdin`,
/// `[255, 0]` ends it, and what is on channel 4 sizes `pty`; a ping is answered with its pong. (A
/// message in parts keeps the channel its first part named.)
async fn listen<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut from: R,
    to: &Mutex<Link<W>>,
    mut stdin: Option<Stdin>,
    pty: Option<Pty>,
    mut exited: watch::Receiver<bool>,
) {
    let (mut input, mut channel) = (Input::default(), None);
    loop {
        match websocket::decode(&input.buf[input.at..], true, FRAME_MAX) {
            Ok(Some((frame, used))) => {
                input.at += used;
                let data = match frame.op {
                    Op::Close => return,
                    Op::Ping => {
                        let pong = websocket::encode(Op::Pong, &frame.payload, None);
                        if write_frame(to, &pong, &mut exited, STALL).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    Op::Pong | Op::Text => continue,
                    Op::Binary => match frame.payload.split_first() {
                        Some((first, rest)) => {
                            channel = Some(*first);
                            // (v5's signal that a channel is closed: stdin's end.)
                            if *first == 255 && rest.first() == Some(&0) {
                                stdin = None;
                            }
                            rest
                        }
                        None => continue,
                    },
                    Op::Continue => &frame.payload[..],
                };
                match channel {
                    Some(0) => {
                        if let Some(pipe) = stdin.as_mut() {
                            match input.feed(&mut from, pipe, data).await {
                                Fed::Sent => {}
                                Fed::PipeClosed => stdin = None,
                                Fed::Gone => return,
                            }
                        }
                    }
                    Some(4) => {
                        if let Some(pty) = &pty {
                            pty.resize(data);
                        }
                    }
                    _ => {}
                }
            }
            Ok(None) => {
                if !input.read(&mut from).await {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

/// What a process wrote (to a pipe, or its terminal), as frames of `channel`, until it ends. A client that
/// did not ask for it (`kept`) has it read and dropped, so the process is not held up writing it. While
/// the command runs, each read waits for what it writes. Once it has ended, the pipe's reads are waited
/// for a total of [`DRAIN`] (the client's time to take what is sent is not counted), and at most [`TAIL`]
/// bytes more are taken: what the command wrote is in the pipe already, and a program it started that
/// keeps the pipe cannot hold the end back. A broken stream ends this with `Err`.
async fn carry<W: AsyncWrite + Unpin>(
    to: &Mutex<Link<W>>,
    channel: u8,
    pipe: Option<Output>,
    kept: bool,
    mut exited: watch::Receiver<bool>,
) -> Result<(), Broken> {
    let Some(mut pipe) = pipe else {
        return Ok(());
    };
    let mut chunk = [channel; 1 + (16 << 10)];
    let (mut waited, mut tail) = (Duration::ZERO, 0usize);
    loop {
        let ended = *exited.borrow();
        let read = if ended {
            let left = DRAIN.saturating_sub(waited);
            let since = tokio::time::Instant::now();
            let read = tokio::select! {
                read = pipe.read(&mut chunk[1..]) => Some(read),
                _ = tokio::time::sleep(left) => None,
            };
            waited += since.elapsed();
            read
        } else {
            tokio::select! {
                read = pipe.read(&mut chunk[1..]) => Some(read),
                _ = exited.wait_for(|done| *done) => None,
            }
        };
        let n = match read {
            Some(Ok(n)) if n > 0 => n,
            Some(_) => return Ok(()),
            // (Its budget is spent: what the pipe holds beyond it is not waited for.)
            None if ended => return Ok(()),
            // (The command has ended meanwhile: the reads go on under the budget.)
            None => continue,
        };
        if ended {
            tail += n;
        }
        if kept {
            let frame = websocket::encode(Op::Binary, &chunk[..=n], None);
            write_frame(to, &frame, &mut exited, STALL).await?;
        }
        if ended && tail >= TAIL {
            return Ok(());
        }
    }
}

/// The Status that says how a process ended: `Success`, or the exit code `kubectl` reads.
fn ended(code: Result<i32, String>) -> Value {
    match code {
        Ok(0) => json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Success"}),
        Ok(code) => json!({
            "kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
            "reason": "NonZeroExitCode",
            "message": format!("command terminated with non-zero exit code: exit status {code}"),
            "details": {"causes": [{"reason": "ExitCode", "message": code.to_string()}]},
        }),
        Err(why) => Failed::new(500, "InternalError", why).status(),
    }
}

/// Runs the session of `run` with the client: its output goes to the client as frames, what the
/// client sends to it, and when it ends, how, and the client's close read back. The client going
/// (or kithd stopping) ends the process.
async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    from: R,
    to: W,
    mut run: Entered,
    stdin: bool,
    mut stop: watch::Receiver<bool>,
) {
    let to = Mutex::new(Link { io: to, broken: false });
    // (On a terminal the process's output is one stream, and its input the same one: all on the master.)
    let pty = run.tty.take().and_then(|master| Pty::new(master).ok());
    let tty = pty.is_some();
    let piped = |file: Option<std::fs::File>| -> Option<Output> {
        let pipe = pipe::Receiver::from_file(file?).ok()?;
        Some(Box::new(pipe))
    };
    let (out, err): (Option<Output>, Option<Output>) = match &pty {
        Some(pty) => (Some(Box::new(pty.clone())), None),
        None => (piped(run.stdout.take()), piped(run.stderr.take())),
    };
    let stdin: Option<Stdin> = match &pty {
        Some(pty) => Some(Box::new(pty.clone()) as Stdin),
        None => run
            .stdin
            .take()
            .and_then(|file| pipe::Sender::from_file(file).ok())
            .map(|pipe| Box::new(pipe) as Stdin),
    }
    .filter(|_| stdin);
    let run = Arc::new(run);
    let mut wait = {
        let run = run.clone();
        tokio::task::spawn_blocking(move || run.wait().map_err(|e| e.to_string()))
    };
    // Sent once the command has ended: from then on a client's stall is counted (see `write_frame`).
    let (exit, mut exited) = watch::channel(false);
    let listening = listen(from, &to, stdin, pty, exited.clone());
    tokio::pin!(listening);
    let main = async {
        let drain = async {
            tokio::try_join!(
                carry(&to, 1, out, true, exited.clone()),
                carry(&to, 2, err, true, exited.clone())
            )
        };
        tokio::pin!(drain);
        let code = tokio::select! {
            done = &mut drain => {
                // A stream cut short (or a client that went): the command goes with it, the rest is not sent.
                if done.is_err() {
                    if tty {
                        run.hangup();
                        let _ = tokio::time::timeout(HANGUP, &mut wait).await;
                    }
                    run.disconnect();
                    return None;
                }
                (&mut wait).await
            }
            code = &mut wait => {
                // The command has ended: what its pipes hold goes out as it is (see `carry`).
                let _ = exit.send(true);
                if (&mut drain).await.is_err() {
                    return None;
                }
                code
            }
        };
        let _ = exit.send(true);
        Some(code.unwrap_or_else(|e| Err(e.to_string())))
    };
    let code = tokio::select! {
        code = main => code,
        _ = &mut listening => {
            // The client is gone: the process goes with it (one on a terminal is hung up on first).
            if tty {
                run.hangup();
                let _ = tokio::time::timeout(HANGUP, &mut wait).await;
            }
            run.disconnect();
            return;
        }
        // (Its guard is not `Send`, and the arm above awaits.)
        _ = async { let _ = stop.wait_for(|stopped| *stopped).await; } => {
            run.disconnect();
            return;
        }
    };
    // A stream cut short gets nothing more, the Status included: the connection closes as it is.
    let Some(code) = code else {
        return;
    };
    let said = status_frames(ended(code), &websocket::close_body(1000, ""));
    farewell(&to, said, &mut listening, &mut exited).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{DuplexStream, ReadBuf};

    /// The next frame the server sends, read from `client` with what `buf` already holds.
    async fn frame(client: &mut (impl AsyncRead + Unpin), buf: &mut Vec<u8>) -> websocket::Frame {
        loop {
            match websocket::decode(buf, false, FRAME_MAX) {
                Ok(Some((frame, used))) => {
                    buf.drain(..used);
                    return frame;
                }
                Ok(None) => {}
                Err(_) => panic!("the server sent a malformed frame"),
            }
            let mut chunk = [0u8; 4096];
            let n = client.read(&mut chunk).await.unwrap();
            assert!(n > 0, "the server ended before its frame");
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// A stream whose shutdown never completes, as a peer that stopped answering leaves it.
    struct StuckShutdown(DuplexStream);

    impl AsyncRead for StuckShutdown {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for StuckShutdown {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    /// A failure, as `session` ends it: the Status and the close, the client's close read back, the shutdown.
    async fn fail<IO: AsyncRead + AsyncWrite + Unpin>(io: IO) {
        let (from, to) = tokio::io::split(io);
        let to = Mutex::new(Link { io: to, broken: false });
        let (_command_ended, mut ended_rx) = watch::channel(true);
        let said = status_frames(
            Failed::new(501, "NotImplemented", "x").status(),
            &websocket::close_body(1011, "x"),
        );
        farewell(
            &to,
            said,
            listen(from, &to, None, None, ended_rx.clone()),
            &mut ended_rx,
        )
        .await;
    }

    /// A caller holds at most `PER_CALLER` sessions and the node `SESSIONS_MAX`: the next is a
    /// named 429, and a place given back is free for the next.
    #[test]
    fn sessions_are_capped_per_caller_and_per_node_and_given_back() {
        // (This node's own: the caps are per node, and parallel tests each have a node of their own.)
        let node = Arc::new(Sessions::default());
        // A test runner's sessions on three workers and a tree's stream in beside them (T-1602).
        let runner: Vec<Slot> = (0..21).map(|_| node.take("cap-runner").unwrap()).collect();
        drop(runner);
        let mut held: Vec<Slot> = (0..PER_CALLER).map(|_| node.take("cap-alice").unwrap()).collect();
        let refused = node.take("cap-alice").err().expect("a ninth session of one caller");
        assert_eq!((refused.code, refused.reason), (429, "TooManyRequests"));
        assert!(refused.message.contains("cap-alice"), "{}", refused.message);
        assert!(node.take("cap-bob").is_ok(), "another caller is not held up by it");
        held.pop();
        let again = node.take("cap-alice").expect("a place given back is free");
        drop((held, again));
        assert!(
            !node.0.lock().unwrap().contains_key("cap-alice"),
            "no entry is left once all are back"
        );
        let many: Vec<Slot> = (0..SESSIONS_MAX)
            .map(|n| node.take(&format!("cap-{n}")).unwrap())
            .collect();
        let refused = node.take("cap-last").err().expect("a session over the node's cap");
        assert!(
            refused.message.contains(&SESSIONS_MAX.to_string()),
            "{}",
            refused.message
        );
        drop(many);
        assert!(node.take("cap-last").is_ok());
    }

    #[test]
    fn exec_asks_for_a_command_in_the_words_it_was_sent() {
        let ask = Ask::parse(
            "command=sh&command=-c&command=echo%20a%26b&container=app&stdin=true&stdout=true&stderr=true&tty=false",
        );
        assert_eq!(
            ask.ok(),
            Some(Ask {
                command: vec!["sh".into(), "-c".into(), "echo a&b".into()],
                container: Some("app".into()),
                stdin: true,
                tty: false,
                root: false,
            })
        );
        assert_eq!(Ask::parse("stdout=true").err().map(|f| f.code), Some(400));
        let long = format!("command={}", "a".repeat(COMMAND_MAX + 1));
        assert_eq!(Ask::parse(&long).err().map(|f| f.code), Some(400));
    }

    /// What a process wrote is carried on its channel, and how it ended is the Status: Success for
    /// 0, and the code in a cause for any other.
    #[test]
    fn exec_says_how_a_process_ended_the_way_kubectl_reads_it() {
        assert_eq!(ended(Ok(0))["status"], "Success");
        let said = ended(Ok(7));
        assert_eq!(
            (&said["reason"], &said["details"]["causes"][0]["message"]),
            (&json!("NonZeroExitCode"), &json!("7"))
        );
        assert_eq!(ended(Err("lost".into()))["code"], 500);
    }

    #[tokio::test]
    async fn exec_answers_a_masked_ping_with_its_pong() {
        let (server, mut client) = tokio::io::duplex(1 << 16);
        let failing = tokio::spawn(fail(server));
        let mut buf = Vec::new();
        assert_eq!(frame(&mut client, &mut buf).await.op, Op::Binary);
        assert_eq!(frame(&mut client, &mut buf).await.op, Op::Close);
        client
            .write_all(&websocket::encode(Op::Ping, b"hi", Some([1, 2, 3, 4])))
            .await
            .unwrap();
        let pong = frame(&mut client, &mut buf).await;
        assert_eq!((pong.op, pong.payload.as_slice()), (Op::Pong, &b"hi"[..]));
        failing.abort();
    }

    #[tokio::test]
    async fn exec_ends_when_the_client_closes() {
        let (server, mut client) = tokio::io::duplex(1 << 16);
        let failing = tokio::spawn(fail(server));
        let mut buf = Vec::new();
        let said = frame(&mut client, &mut buf).await;
        assert_eq!(said.op, Op::Binary);
        assert_eq!(said.payload[0], 3, "the Status is on the error channel");
        assert_eq!(frame(&mut client, &mut buf).await.op, Op::Close);
        let closing = websocket::close_body(1000, "bye");
        client
            .write_all(&websocket::encode(Op::Close, &closing, Some([9, 8, 7, 6])))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), failing)
            .await
            .expect("it ends")
            .unwrap();
    }

    /// A client that never reads its reply does not hold the session past the five seconds.
    #[tokio::test(start_paused = true)]
    async fn exec_returns_within_the_cap_when_the_client_never_reads() {
        // A 16-byte buffer cannot take the reply, and the client keeps its end open without reading.
        let (server, _client) = tokio::io::duplex(16);
        let started = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(60), fail(server))
            .await
            .expect("it returned");
        assert!(started.elapsed() <= Duration::from_secs(6), "{:?}", started.elapsed());
    }

    const HOP_STORE: &str = "
apiVersion: kith.dev/v1
kind: Workload
metadata: {name: web, namespace: default}
spec: {replicas: 1, template: {exec: [{name: sleep, command: [sleep, '3600']}]}}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: {name: far, namespace: default}
spec: {replicas: 1, template: {exec: [{name: sleep, command: [sleep, '3600']}]}}
---
apiVersion: kith.dev/v1
kind: Workload
metadata:
  name: solo
  namespace: default
  annotations:
    kith.dev/pod: 'true'
    kube.kith.dev/sent: '{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"solo\",\"namespace\":\"default\"}}'
spec: {replicas: 1, template: {exec: [{name: sleep, command: [sleep, '3600']}]}}
---
apiVersion: kith.dev/v1
kind: NodeWorkload
metadata: {name: agent, namespace: default}
spec: {template: {exec: [{name: sleep, command: [sleep, '3600']}]}}
---
apiVersion: kith.dev/v1
kind: NodeWorkload
metadata: {name: workers, namespace: default}
spec: {template: {containers: [{name: run, image: busybox}]}}
---
apiVersion: kith.dev/v1
kind: Role
metadata: {name: execer}
spec:
  rules:
    - {kinds: [Workload, NodeWorkload], verbs: [exec], namespaces: [default]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: alice-execer}
spec: {role: execer, subjects: [alice]}
";

    /// Under `signing: required`: the Identity `erin` may exec the pod's Workload, and the cluster says so.
    const SIGNED_STORE: &str = "
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: erin-execer}
spec: {role: execer, subjects: [erin]}
---
apiVersion: kith.dev/v1
kind: Cluster
metadata: {name: home}
spec: {adminKey: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', signing: required}
";

    /// A hop to node b as `caller`, with the request signed by `key` (the caller's PEM) for the cluster
    /// `cluster`, sent by node a the way a signed request is passed on (`x-kith-signed`).
    async fn ask_signed(
        client: &reqwest::Client,
        port: u16,
        cluster: &str,
        key: &str,
        caller: &str,
        pod: &str,
        spec: &Value,
    ) -> (u16, String) {
        let reply = signed_response(client, port, cluster, key, caller, pod, spec).await;
        let status = reply.status().as_u16();
        let said: Value = reply.json().await.unwrap_or_default();
        (status, said["error"].as_str().unwrap_or_default().to_string())
    }

    async fn signed_response(
        client: &reqwest::Client,
        port: u16,
        cluster: &str,
        key: &str,
        caller: &str,
        pod: &str,
        spec: &Value,
    ) -> reqwest::Response {
        use base64::Engine;
        use rustls::pki_types::pem::PemObject;
        let body =
            serde_json::to_vec(&json!({"namespace": "default", "pod": pod, "caller": caller, "spec": spec})).unwrap();
        static NONCES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = format!("{:032x}", NONCES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1);
        let expires = kith_api::store::now() + 300;
        let asked = crate::access_sign::Asked {
            method: "POST",
            path: POD_HOP,
            body: &body,
        };
        let message = crate::access_sign::bytes(cluster, "b", &asked, caller, expires, &nonce);
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let rng = ring::rand::SystemRandom::new();
        let pair = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            der.secret_pkcs8_der(),
            &rng,
        )
        .unwrap();
        let sig = base64::engine::general_purpose::STANDARD.encode(pair.sign(&rng, message.as_bytes()).unwrap());
        let signed = format!("v1; who={caller}; target=b; expires={expires}; nonce={nonce}; sig={sig}");
        client
            .post(format!("https://127.0.0.1:{port}{POD_HOP}"))
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, PROTOCOL)
            .header(header::CONTENT_TYPE, "application/json")
            .header(crate::access_sign::SIGNED, signed)
            .body(body)
            .send()
            .await
            .unwrap()
    }

    /// What the node the hop is sent to answers when it is asked as node a: the status and what it says.
    async fn ask_hop(client: &reqwest::Client, port: u16, caller: &str, pod: &str, spec: &Value) -> (u16, String) {
        ask_at(client, port, POD_HOP, caller, pod, spec).await
    }

    async fn ask_at(
        client: &reqwest::Client,
        port: u16,
        path: &str,
        caller: &str,
        pod: &str,
        spec: &Value,
    ) -> (u16, String) {
        let body = json!({"namespace": "default", "pod": pod, "caller": caller, "spec": spec});
        let reply = client
            .post(format!("https://127.0.0.1:{port}{path}"))
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, PROTOCOL)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = reply.status().as_u16();
        let said: Value = reply.json().await.unwrap_or_default();
        (status, said["error"].as_str().unwrap_or_default().to_string())
    }

    /// The two things a node is asked to do for a pod, as the hop's body says them.
    fn specs() -> [Value; 2] {
        [
            json!({"exec": {"command": ["true"], "container": null, "stdin": false}}),
            json!({"connect": {"port": 80}}),
        ]
    }

    /// The node the replica runs on asks its own store whether the caller a node names may exec,
    /// and answers for what it finds there, for an exec and for a connection to a port alike (one route, one
    /// gate); nothing is entered or connected for a caller it refuses.
    #[tokio::test]
    async fn hop_checks_the_named_caller_and_the_pod_on_the_node_it_arrives_at() {
        let world = crate::api::run::tests::World::new("pod-hop").await;
        let alice = world.user("alice");
        world.user("bob");
        for shared in [&world.a, &world.b] {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(HOP_STORE).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            // web runs on b, far and the host's agent elsewhere.
            for (key, node) in [
                ("Workload/default/web", "b"),
                ("Workload/default/far", "a"),
                ("Workload/default/solo", "b"),
                ("NodeWorkload/default/workers", "b"),
            ] {
                let unit = json!({"replica": 0, "node": node, "state": "running"});
                let status = json!({"nodes": {"0": node}, "containers": [unit]});
                state.store.set_status(key, Some(status)).unwrap();
            }
        }
        let a = world.a.cluster.as_ref().unwrap().client.clone();
        for spec in specs() {
            let ask = |caller: &'static str, pod: &'static str| ask_hop(&a, world.b_port, caller, pod, &spec);

            let (status, why) = ask("bob", "web-0").await;
            assert_eq!(status, 403, "{spec}: {why}");
            assert!(why.contains("bob via node a may not exec Workload"), "{why}");
            // Refused for what it is, whatever the pod: a caller without the right learns nothing of it.
            assert_eq!(ask("bob", "ghost-0").await.0, 403, "{spec}");
            assert_eq!(ask("mallory", "web-0").await.0, 403, "{spec}");
            // Not a caller a hop is for.
            for caller in ["node a", "alice via node b", ""] {
                assert_eq!(ask(caller, "web-0").await.0, 400, "{spec} {caller:?}");
            }
            // A pod that runs on another node is not reached from here, and no pod is not found.
            assert_eq!(ask("alice", "far-0").await.0, 409, "{spec}");
            assert_eq!(ask("alice", "ghost-0").await.0, 404, "{spec}");
            assert_eq!(ask("alice", "ghost").await.0, 404, "{spec}");
            // A NodeWorkload's exec unit is the host's, not a container's.
            assert_eq!(ask("alice", "agent-n0").await.0, 501, "{spec}");
            // An Identity is no node: the hop is not its way past node a.
            assert_eq!(ask_hop(&alice, world.b_port, "alice", "web-0", &spec).await.0, 403);
        }
        // Who may exec: the hop goes on to enter the container, which this node did not make, or to
        // connect to a pod that has no network here.
        let [exec, connect] = specs();
        let (status, why) = ask_hop(&a, world.b_port, "alice", "web-0", &exec).await;
        assert_eq!(status, 422, "{why}");
        assert!(why.contains("not a unit made here"), "{why}");
        // A bare Pod's replica on that node is found by its own name, as web-0 is: the exec goes on to enter.
        let (status, why) = ask_hop(&a, world.b_port, "alice", "solo", &exec).await;
        assert_eq!(status, 422, "{why}");
        assert_eq!(ask_hop(&a, world.b_port, "bob", "solo", &exec).await.0, 403);
        let (status, why) = ask_hop(&a, world.b_port, "alice", "web-0", &connect).await;
        assert_eq!(status, 502, "{why}");
        // A NodeWorkload's container is a container: the exec goes on to enter it; a port is still not reached.
        let (status, why) = ask_hop(&a, world.b_port, "alice", "workers-n0", &exec).await;
        assert_eq!(status, 422, "{why}");
        assert!(why.contains("not a unit made here"), "{why}");
        assert_eq!(ask_hop(&a, world.b_port, "alice", "workers-n0", &connect).await.0, 501);
        // Neither a spec that names nothing nor one that names both is a hop.
        for spec in [
            json!({}),
            json!({"exec": {"command": ["true"]}, "connect": {"port": 80}}),
            json!({"connect": {"port": 0}}),
        ] {
            let (status, why) = ask_hop(&a, world.b_port, "alice", "web-0", &spec).await;
            assert_eq!(status, 400, "{spec}: {why}");
        }

        let entries = world.b.audit.tail(60).unwrap();
        let verbs = |who: &str| {
            let refused = entries.iter().filter(|e| e["who"] == who && e["ok"] == false);
            refused
                .map(|e| e["verb"].as_str().unwrap_or_default().to_string())
                .collect::<Vec<_>>()
        };
        let bob = verbs("bob via node a");
        assert!(
            bob.contains(&"exec".to_string()) && bob.contains(&"portforward".to_string()),
            "{bob:?}"
        );
        assert!(!verbs("alice via node a").is_empty(), "{entries:?}");
    }

    /// Root of the container's user namespace is a hand on the Workload's own unit: it takes Apply on the
    /// holder as well as Exec, checked where the hop arrives. A caller with Exec alone still gets a plain exec.
    #[tokio::test]
    async fn exec_root_needs_apply_on_the_holder_where_the_hop_arrives() {
        let world = crate::api::run::tests::World::new("pod-hop-root").await;
        world.user("alice");
        let rooter = "
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: dana}
spec: {}
---
apiVersion: kith.dev/v1
kind: Role
metadata: {name: rooter}
spec:
  rules:
    - {kinds: [Workload], verbs: [exec, apply], namespaces: [default]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: dana-rooter}
spec: {role: rooter, subjects: [dana]}
";
        for shared in [&world.a, &world.b] {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(&format!("{HOP_STORE}{rooter}")).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            let unit = json!({"replica": 0, "node": "b", "state": "running"});
            let status = json!({"nodes": {"0": "b"}, "containers": [unit]});
            state.store.set_status("Workload/default/web", Some(status)).unwrap();
        }
        let client = world.a.cluster.as_ref().unwrap().client.clone();
        let exec = |root: bool| json!({"exec": {"command": ["true"], "container": null, "stdin": false, "root": root}});
        let (status, why) = ask_hop(&client, world.b_port, "alice", "web-0", &exec(true)).await;
        assert_eq!(status, 403, "{why}");
        assert!(why.contains("alice via node a may not apply Workload"), "{why}");
        // (Past the gate the hop goes on to enter a container this node did not make: 422.)
        for (who, root) in [("alice", false), ("dana", true), ("dana", false)] {
            let (status, why) = ask_hop(&client, world.b_port, who, "web-0", &exec(root)).await;
            assert_eq!(status, 422, "{who} root={root}: {why}");
        }
        let entries = world.b.audit.tail(60).unwrap();
        let refused = |verb: &str, error: &str| {
            let refused = |e: &&Value| e["who"] == "alice via node a" && e["ok"] == false && e["verb"] == verb;
            entries
                .iter()
                .filter(refused)
                .filter(|e| e["error"].as_str().unwrap_or_default().contains(error))
                .count()
        };
        assert_eq!(refused("apply", "may not apply Workload"), 1, "{entries:?}");
        assert_eq!(refused("exec", "refused"), 1, "{entries:?}");
    }

    /// The two routes this one replaced are gone: a node that asks for either is told there is no such route,
    /// and a worker is refused this one as it was refused port-forward's.
    #[tokio::test]
    async fn hop_is_one_route_and_the_old_exec_route_is_gone() {
        let world = crate::api::run::tests::World::new("pod-hop-one").await;
        world.user("alice");
        for shared in [&world.a, &world.b] {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(HOP_STORE).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let a = world.a.cluster.as_ref().unwrap().client.clone();
        let [exec, connect] = specs();
        for (path, spec) in [("/v1/exec-hop", &exec), ("/v1/exec-hop", &connect)] {
            assert_eq!(
                ask_at(&a, world.b_port, path, "alice", "web-0", spec).await.0,
                404,
                "{path}"
            );
        }
        assert_ne!(ask_at(&a, world.b_port, POD_HOP, "alice", "web-0", &exec).await.0, 404);
        // b's store says a is a worker: a worker's hop is refused for either, whoever it names.
        let text = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: a}\nspec: {trust: worker}\n";
        let node = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        world.b.store.lock().unwrap().store.apply(node).unwrap();
        for spec in [&exec, &connect] {
            let (status, why) = ask_hop(&a, world.b_port, "alice", "web-0", spec).await;
            assert_eq!(status, 403, "{why}");
            assert!(
                why.contains("node a is a worker: only a control node sends this"),
                "{why}"
            );
        }
    }

    /// The shutdown is inside the five seconds too: a shutdown that never completes is given up.
    #[tokio::test(start_paused = true)]
    async fn exec_gives_up_a_shutdown_that_never_completes() {
        let (server, mut client) = tokio::io::duplex(1 << 16);
        // The client's close is already sent, so the reading back ends at once and only the shutdown is left.
        let closing = websocket::close_body(1000, "");
        client
            .write_all(&websocket::encode(Op::Close, &closing, Some([1, 1, 1, 1])))
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(60), fail(StuckShutdown(server)))
            .await
            .expect("it returned");
        assert!(started.elapsed() <= Duration::from_secs(6), "{:?}", started.elapsed());
    }

    /// The places of a signed hop are taken after its signature checks out (T-1523): a caller holding the
    /// most it may is refused 429 with the open-sessions message for a signed hop, 403 for an unsigned one
    /// (the cluster says `spec.signing: required`), and the same signed hop gets past the cap once its
    /// places are given back (422: the container is not one this node made).
    #[tokio::test]
    async fn signed_exec_hop_is_capped_per_caller_after_its_signature_checks() {
        let world = crate::api::run::tests::World::new("pod-hop-signed").await;
        world.user("erin");
        for shared in [&world.a, &world.b] {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(HOP_STORE).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            for resource in kith_api::Resource::from_source(SIGNED_STORE).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            let unit = json!({"replica": 0, "node": "b", "state": "running"});
            state
                .store
                .set_status(
                    "Workload/default/web",
                    Some(json!({"nodes": {"0": "b"}, "containers": [unit]})),
                )
                .unwrap();
        }
        let a = world.a.cluster.as_ref().unwrap().client.clone();
        let cluster = crate::pki::fingerprint(&world.b.cluster.as_ref().unwrap().me.ca).unwrap();
        let key = world.key_of("erin");
        let exec = json!({"exec": {"command": ["true"], "container": null, "stdin": false}});
        let signed = || ask_signed(&a, world.b_port, &cluster, &key, "erin", "web-0", &exec);

        let (status, why) = signed().await;
        assert_eq!(status, 422, "a free place: the hop goes on to enter ({why})");
        assert!(why.contains("not a unit made here"), "{why}");

        let held: Vec<Slot> = (0..PER_CALLER)
            .map(|_| world.b.sessions.take("erin").unwrap())
            .collect();
        let (status, why) = signed().await;
        assert_eq!(status, 429, "{why}");
        assert!(why.contains("erin has 32 exec sessions open"), "{why}");
        assert_eq!(
            ask_hop(&a, world.b_port, "erin", "web-0", &exec).await.0,
            403,
            "unsigned, while capped"
        );
        drop(held);

        let (status, why) = signed().await;
        assert_eq!(status, 422, "given back: the hop goes on again ({why})");
    }

    #[tokio::test(start_paused = true)]
    async fn pod_exec_stdin_blocked_close_at_limit_needs_no_timer() {
        let mask = Some([1, 2, 3, 4]);
        let close = websocket::encode(Op::Close, &[], mask);
        let mut bytes = websocket::encode(Op::Binary, &vec![0; FRAME_MAX - 14], mask);
        bytes.extend(websocket::encode(
            Op::Binary,
            &vec![0; FRAME_MAX - 14 - close.len()],
            mask,
        ));
        bytes.extend(close);
        assert_eq!(bytes.len(), HELD);
        let (pipe, _reader) = tokio::io::duplex(1);
        let mut pipe: Stdin = Box::new(pipe);
        let mut input = Input::default();
        let mut from = bytes.as_slice();
        let since = tokio::time::Instant::now();
        assert!(matches!(input.feed(&mut from, &mut pipe, b"ab").await, Fed::Gone));
        assert_eq!(since.elapsed(), Duration::ZERO);
        assert!(input.buf == bytes);
    }

    #[tokio::test(start_paused = true)]
    async fn pod_exec_stdin_blocked_past_the_read_ahead_is_bounded() {
        let frame = websocket::encode(Op::Binary, &vec![0; 64 << 10], Some([1, 2, 3, 4]));
        let queued = frame.repeat(40);
        let mut from = queued.as_slice();
        let (pipe, _reader) = tokio::io::duplex(1);
        let mut pipe: Stdin = Box::new(pipe);
        let mut input = Input::default();
        let since = tokio::time::Instant::now();
        assert!(matches!(input.feed(&mut from, &mut pipe, b"ab").await, Fed::Gone));
        assert_eq!(queued.len() - from.len(), HELD);
        assert_eq!(since.elapsed(), INPUT_STALL);
    }

    #[tokio::test(start_paused = true)]
    async fn pod_exec_stdin_blocked_at_limit_waits_only_while_progress_continues() {
        let mask = Some([1, 2, 3, 4]);
        // Each masked frame has 14 bytes of header.
        let frame = websocket::encode(Op::Binary, &vec![0; FRAME_MAX - 14], mask);
        let mut input = Input {
            buf: frame.repeat(2),
            ..Input::default()
        };
        assert_eq!(input.buf.len(), HELD);
        let (mut from, _client) = tokio::io::duplex(1);
        let (pipe, mut reader) = tokio::io::duplex(1);
        let mut pipe: Stdin = Box::new(pipe);
        let slow = tokio::spawn(async move {
            for _ in 0..2 {
                tokio::time::sleep(INPUT_STALL * 2 / 3).await;
                reader.read_exact(&mut [0]).await.unwrap();
            }
            reader
        });
        assert!(matches!(input.feed(&mut from, &mut pipe, b"abc").await, Fed::Sent));
        let _reader = slow.await.unwrap();
        let since = tokio::time::Instant::now();
        assert!(matches!(input.feed(&mut from, &mut pipe, b"d").await, Fed::Gone));
        assert_eq!(since.elapsed(), INPUT_STALL);
    }

    /// The frames of a session until its Status: what the process wrote on channels 1 and 2, and the Status.
    async fn until_status(client: &mut (impl AsyncRead + Unpin), buf: &mut Vec<u8>) -> (String, String, Value) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        loop {
            let said = tokio::time::timeout(Duration::from_secs(10), frame(client, buf)).await;
            let said = said.expect("the session says how it ended");
            assert_eq!(said.op, Op::Binary, "{said:?}");
            let (channel, data) = said.payload.split_first().unwrap();
            match channel {
                1 => out.extend_from_slice(data),
                2 => err.extend_from_slice(data),
                3 => {
                    let status = serde_json::from_slice(data).unwrap();
                    let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
                    return (text(out), text(err), status);
                }
                other => panic!("channel {other}"),
            }
        }
    }

    /// The close that follows the Status, and the client's own back.
    async fn close(client: &mut (impl AsyncRead + AsyncWrite + Unpin), buf: &mut Vec<u8>) {
        assert_eq!(frame(client, buf).await.op, Op::Close);
        let closing = websocket::encode(Op::Close, &websocket::close_body(1000, ""), Some([4, 3, 2, 1]));
        client.write_all(&closing).await.unwrap();
    }

    // Substitute only the final container entry in this pair of test nodes.
    // Run fixed commands regardless of the contents of the request.
    fn local_entry(_: &str, argv: &[String], _: kith_runtime::Options) -> Result<Entered, String> {
        let script = if argv == ["success"] {
            "echo out"
        } else if argv == ["failure"] {
            "echo out; echo err >&2; exit 3"
        } else {
            return Err("unexpected test command".into());
        };
        Entered::on_host(&["sh", "-c", script], None).map_err(|e| e.to_string())
    }

    async fn far_world(tag: &str, signed: bool) -> crate::api::run::tests::World {
        let world = crate::api::run::tests::World::with_router(tag, |shared| {
            axum::Router::new()
                .route(
                    POD_HOP,
                    axum::routing::post(|State(shared), ConnectInfo(peer), request: Request| {
                        answer_hop(shared, peer, request, local_entry)
                    }),
                )
                .with_state(shared)
        })
        .await;
        world.user(if signed { "erin" } else { "alice" });
        for shared in [&world.a, &world.b] {
            let mut state = shared.store.lock().unwrap();
            for source in [HOP_STORE, SIGNED_STORE].into_iter().take(if signed { 2 } else { 1 }) {
                for resource in kith_api::Resource::from_source(source).unwrap() {
                    state.store.apply(resource.unwrap()).unwrap();
                }
            }
            let unit = json!({"replica": 0, "node": "b", "state": "running"});
            state
                .store
                .set_status(
                    "Workload/default/web",
                    Some(json!({"nodes": {"0": "b"}, "containers": [unit]})),
                )
                .unwrap();
        }
        world
    }

    #[tokio::test]
    async fn pod_exec_hop_far_node_carries_both_outputs_and_status() {
        let world = far_world("exec-far", false).await;
        for (command, success) in [("success", true), ("failure", false)] {
            let (server, mut client) = tokio::io::duplex(1 << 16);
            let serving = tokio::spawn(session(
                world.a.clone(),
                Caller::named("alice").unwrap(),
                "exec".into(),
                "default".into(),
                "web-0".into(),
                format!("command={command}&stdin=false"),
                server,
            ));
            let mut buf = Vec::new();
            let (out, err, status) = until_status(&mut client, &mut buf).await;
            assert_eq!(out, "out\n", "{status}");
            if success {
                assert_eq!(status["status"], "Success", "{status}");
                assert!(err.is_empty());
            } else {
                assert_eq!(err, "err\n");
                assert_eq!(status["reason"], "NonZeroExitCode", "{status}");
                assert_eq!(status["details"]["causes"][0]["message"], "3");
            }
            close(&mut client, &mut buf).await;
            client.shutdown().await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), serving)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn pod_exec_hop_far_node_under_signing_required() {
        let world = far_world("exec-signed", true).await;
        let client = &world.a.cluster.as_ref().unwrap().client;
        let cluster = crate::pki::fingerprint(&world.b.cluster.as_ref().unwrap().me.ca).unwrap();
        let spec = json!({"exec": {"command": ["success"], "container": null, "stdin": false}});
        let key = world.key_of("erin");
        let reply = signed_response(client, world.b_port, &cluster, &key, "erin", "web-0", &spec).await;
        assert_eq!(reply.status(), StatusCode::SWITCHING_PROTOCOLS);
        let mut io = reply.upgrade().await.unwrap();
        let mut buf = Vec::new();
        let (out, err, status) = until_status(&mut io, &mut buf).await;
        assert_eq!(status["status"], "Success", "{status}");
        assert_eq!(out, "out\n");
        assert!(err.is_empty());
        close(&mut io, &mut buf).await;
    }

    // Fill the caller's last slot with a command whose pipe cannot take the whole first
    // frame. The next client must be able to take that slot when this one leaves.
    async fn blocked_input(close: bool) {
        let sessions = Arc::new(Sessions::default());
        let _busy: Vec<_> = (1..PER_CALLER).map(|_| sessions.take("sam").unwrap()).collect();
        let last = sessions.take("sam").unwrap();
        assert!(sessions.take("sam").is_err());
        let run = Entered::on_host(&["sleep", "30"], None).unwrap();
        let pid = run.pid();
        let (server, mut client) = tokio::io::duplex(16 << 10);
        let (_stop, stopping) = watch::channel(false);
        let serving = tokio::spawn(async move {
            let _slot = last;
            let (from, to) = tokio::io::split(server);
            pump(from, to, run, true, stopping).await;
        });
        let mask = Some([1, 2, 3, 4]);
        let frame = websocket::encode(Op::Binary, &vec![0; 256 << 10], mask);
        client.write_all(&frame).await.unwrap();
        if close {
            client
                .write_all(&websocket::encode(Op::Close, &[], mask))
                .await
                .unwrap();
        } else {
            client.shutdown().await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), serving)
            .await
            .expect("blocked stdin must not hold the slot after disconnect")
            .unwrap();
        let _next = sessions.take("sam").expect("the caller can start another session");
        tokio::time::timeout(Duration::from_secs(5), async {
            let path = std::path::PathBuf::from(format!("/proc/{pid}"));
            while path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the session process was reaped");
    }

    #[tokio::test]
    async fn pod_exec_stdin_blocked_disconnect_returns_a_slot_on_eof() {
        blocked_input(false).await;
    }

    #[tokio::test]
    async fn pod_exec_stdin_blocked_disconnect_returns_a_slot_on_close() {
        blocked_input(true).await;
    }

    /// The last frame of a command that has ended waits on a client that does not read; a ping arrives
    /// meanwhile, and its pong queues on the lock behind that frame. When the client reads on, the Status
    /// and the close arrive and the session ends: the farewell must keep reading the client while it waits
    /// for the lock (a `listen` that holds the lock, unpolled, would hold the Status back for ever).
    #[tokio::test]
    async fn exec_status_arrives_when_a_ping_queues_behind_the_last_frame() {
        // One frame: the only one is the last, and the pong queues behind it on the lock.
        const SIZE: usize = 16 << 10;
        let argv = format!("head -c {SIZE} /dev/zero | tr '\\0' a");
        let run = Entered::on_host(&["sh", "-c", &argv], None).expect("a process on the host");
        let (from, mut client_in) = tokio::io::duplex(64);
        let (server, mut client) = tokio::io::duplex(64);
        let (_stop_tx, stop) = watch::channel(false);
        let pumped = tokio::spawn(pump(from, server, run, false, stop));
        // The command has ended, and its first frame waits on the client.
        tokio::time::sleep(Duration::from_millis(500)).await;
        client_in
            .write_all(&websocket::encode(Op::Ping, b"ping", Some([1, 2, 3, 4])))
            .await
            .unwrap();
        // The pong queues on the lock behind that frame.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (mut buf, mut output, mut status) = (Vec::new(), Vec::new(), None);
        let read = async {
            let mut closed = false;
            while !closed {
                let f = frame(&mut client, &mut buf).await;
                match (f.op, f.payload.split_first()) {
                    (Op::Binary, Some((1, rest))) => output.extend_from_slice(rest),
                    (Op::Binary, Some((3, rest))) => status = Some(rest.to_vec()),
                    (Op::Close, _) => closed = true,
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), read)
            .await
            .expect("the Status and the close arrive");
        tokio::time::timeout(Duration::from_secs(20), pumped)
            .await
            .expect("the session ends")
            .unwrap();
        assert_eq!(output.len(), SIZE, "every byte the command wrote arrives");
        let status: Value = serde_json::from_slice(&status.expect("a Status before the close")).unwrap();
        assert_eq!(status["status"], "Success", "{status}");
    }

    /// The pong to a ping is blocked half-way on a client with almost no room, holding the lock, and the
    /// command ends meanwhile: the Status waits on that lock. The session reads the client while it waits,
    /// so when the client reads, the pong, the Status and the close all arrive and the session ends.
    #[tokio::test]
    async fn exec_status_arrives_when_the_pong_is_blocked_half_way_as_the_command_ends() {
        let run = Entered::on_host(&["sh", "-c", "sleep 1"], None).expect("a process on the host");
        let (from, mut client_in) = tokio::io::duplex(64);
        let (server, mut client) = tokio::io::duplex(8);
        let (_stop_tx, stop) = watch::channel(false);
        let pumped = tokio::spawn(pump(from, server, run, false, stop));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let payload = [7u8; 64];
        client_in
            .write_all(&websocket::encode(Op::Ping, &payload, Some([1, 2, 3, 4])))
            .await
            .unwrap();
        // The command ends while the pong waits; the client reads only after that.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let (mut buf, mut pongs, mut status) = (Vec::new(), Vec::new(), None);
        let read = async {
            let mut closed = false;
            while !closed {
                let f = frame(&mut client, &mut buf).await;
                match (f.op, f.payload.split_first()) {
                    (Op::Pong, _) => pongs.push(f.payload.clone()),
                    (Op::Binary, Some((3, rest))) => status = Some(rest.to_vec()),
                    (Op::Close, _) => closed = true,
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), read)
            .await
            .expect("the pong, the Status and the close arrive");
        tokio::time::timeout(Duration::from_secs(20), pumped)
            .await
            .expect("the session ends")
            .unwrap();
        assert_eq!(pongs, vec![payload.to_vec()], "the pong arrives whole");
        let status: Value = serde_json::from_slice(&status.expect("a Status before the close")).unwrap();
        assert_eq!(status["status"], "Success", "{status}");
    }

    /// The client goes while the last frame of a command that has ended is waiting on it: the session ends
    /// (its place is given back with its task), and the command is not left running.
    #[tokio::test]
    async fn exec_ends_and_gives_its_place_back_when_the_client_goes_mid_output() {
        const SIZE: usize = 60 << 10;
        let argv = format!("head -c {SIZE} /dev/zero | tr '\\0' a");
        let run = Entered::on_host(&["sh", "-c", &argv], None).expect("a process on the host");
        let (from, client_in) = tokio::io::duplex(64);
        let (server, client) = tokio::io::duplex(64);
        drop(client);
        drop(client_in);
        let (_stop_tx, stop) = watch::channel(false);
        let pumped = tokio::spawn(pump(from, server, run, false, stop));
        tokio::time::timeout(Duration::from_secs(15), pumped)
            .await
            .expect("the session ends once the client is gone")
            .unwrap();
    }

    /// A terminal whose client fails is hung up on, and given the grace of a hangup before it is killed: the
    /// shell's HUP trap runs (it leaves a mark), where a kill would leave none (review: the write error
    /// killed at once).
    #[tokio::test]
    async fn exec_tty_whose_client_fails_is_hung_up_on_before_it_is_killed() {
        // (Its own name: the tty test of the same process makes a directory of `kith-tty-hup-PID`, and a file
        // of that name here would not be written, so the mark was lost whenever both ran.)
        let mark = std::env::temp_dir().join(format!("kith-pod-exec-hup-{}", std::process::id()));
        let _ = std::fs::remove_file(&mark);
        // (Ready: the trap is set when the shell says so, or a hangup that comes first kills it, not the trap.)
        let script = format!(
            "trap 'echo hup > {}; exit 0' HUP; echo ready; while true; do echo x; sleep 0.05; done",
            mark.display()
        );
        let run = Entered::on_host(&["sh", "-c", &script], Some(WINDOW)).expect("a process on a pty");
        let (from, _client_in) = tokio::io::duplex(64);
        let (server, mut client) = tokio::io::duplex(64);
        let (_stop_tx, stop) = watch::channel(false);
        let pumped = tokio::spawn(pump(from, server, run, false, stop));
        {
            use tokio::io::AsyncReadExt;
            let mut seen = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), async {
                while !String::from_utf8_lossy(&seen).contains("ready") {
                    let mut chunk = [0u8; 64];
                    let n = client.read(&mut chunk).await.expect("the shell's output");
                    assert!(n > 0, "the shell ended before it was ready");
                    seen.extend_from_slice(&chunk[..n]);
                }
            })
            .await
            .expect("the shell says it is ready");
        }
        drop(client);
        tokio::time::timeout(Duration::from_secs(20), pumped)
            .await
            .expect("the session ends")
            .unwrap();
        let said = std::fs::read_to_string(&mark).unwrap_or_default();
        let _ = std::fs::remove_file(&mark);
        assert_eq!(said.trim(), "hup", "the shell was hung up on before it was killed");
    }

    /// Once the command has ended, a client that takes none of a frame for `STALL` cuts the stream short, and
    /// then no writer puts anything more into it: the frame's first part is all the client gets of it (the
    /// other channel's frame may not follow it, nor the Status). Paused time: the client never reads.
    #[tokio::test(start_paused = true)]
    async fn a_frame_cut_short_refuses_every_later_writer() {
        let (server, mut client) = tokio::io::duplex(16);
        let to = Mutex::new(Link {
            io: server,
            broken: false,
        });
        let (_ended, mut exited) = watch::channel(true);
        let first = write_frame(&to, &[7u8; 64], &mut exited, STALL).await;
        assert!(first.is_err(), "a frame the client does not take is cut short");
        let second = write_frame(&to, b"other channel", &mut exited, STALL).await;
        assert!(second.is_err(), "a writer after a cut frame is refused");
        drop(to);
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(
            got,
            vec![7u8; 16],
            "only what fitting the buffer took of the first frame"
        );
    }

    /// While the command runs, a client that takes nothing for longer than `STALL` is only waited for: the
    /// frame goes out in full once it reads (paused time, as the stall is not counted while running).
    #[tokio::test(start_paused = true)]
    async fn while_the_command_runs_a_stalled_client_is_only_waited_for() {
        let (server, mut client) = tokio::io::duplex(16);
        let to = Mutex::new(Link {
            io: server,
            broken: false,
        });
        let (_running, mut exited) = watch::channel(false);
        let writing = tokio::spawn(async move {
            let sent = write_frame(&to, &[9u8; 64], &mut exited, STALL).await;
            (sent, to)
        });
        tokio::time::sleep(STALL * 3).await;
        let mut got = vec![0u8; 64];
        client.read_exact(&mut got).await.unwrap();
        let (sent, _to) = writing.await.unwrap();
        assert!(sent.is_ok(), "no stall is counted while the command runs");
        assert_eq!(got, vec![9u8; 64]);
    }

    /// Once the command has ended, what its pipes hold is waited for a total of `DRAIN`, not counting the
    /// client's time: a program it started that keeps a pipe and writes a little every 100 ms cannot hold
    /// the Status back (a read of its own each time would never end the session).
    #[tokio::test]
    async fn exec_ends_when_a_program_it_started_keeps_writing_after_the_command_ends() {
        // The assertion below needs the marker first, even when the child runs immediately.
        let argv = "echo started; (while true; do echo tick; sleep 0.1; done) &";
        let run = Entered::on_host(&["sh", "-c", argv], None).expect("a process on the host");
        let (from, _client_input) = tokio::io::duplex(64);
        let (server, mut client) = tokio::io::duplex(1 << 16);
        let (_stop_tx, stop) = watch::channel(false);
        let started = tokio::time::Instant::now();
        let pumped = tokio::spawn(async move { pump(from, server, run, false, stop).await });
        let (mut buf, mut output, mut status) = (Vec::new(), Vec::new(), None);
        let read = async {
            let mut closed = false;
            while !closed {
                let f = frame(&mut client, &mut buf).await;
                match (f.op, f.payload.split_first()) {
                    (Op::Binary, Some((1, rest))) => output.extend_from_slice(rest),
                    (Op::Binary, Some((3, rest))) => status = Some(rest.to_vec()),
                    (Op::Close, _) => closed = true,
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), read)
            .await
            .expect("the session ends although a grandchild keeps writing");
        let took = started.elapsed();
        let _ = tokio::time::timeout(Duration::from_secs(10), pumped).await;
        assert!(output.starts_with(b"started"), "{:?}", String::from_utf8_lossy(&output));
        assert!(took < Duration::from_secs(8), "{took:?}");
        let status: Value = serde_json::from_slice(&status.expect("a Status before the close")).unwrap();
        assert_eq!(status["status"], "Success", "{status}");
    }

    /// A client that takes nothing after the command has ended, for longer than a stall, gets no more of
    /// the output once a frame is cut short: the rest of it, the Status included, is not sent, so no byte
    /// of the other channel is put inside a frame of this one (the two pipes share the one client).
    #[tokio::test]
    async fn exec_cut_short_mid_frame_sends_nothing_after_the_cut() {
        const SIZE: usize = 60 << 10;
        let argv = format!("head -c {SIZE} /dev/zero | tr '\\0' a; head -c {SIZE} /dev/zero | tr '\\0' b >&2");
        let run = Entered::on_host(&["sh", "-c", &argv], None).expect("a process on the host");
        let (from, _client_input) = tokio::io::duplex(64);
        let (server, mut client) = tokio::io::duplex(1 << 12);
        let (_stop_tx, stop) = watch::channel(false);
        let pumped = tokio::spawn(async move { pump(from, server, run, false, stop).await });
        tokio::time::sleep(Duration::from_secs(12)).await;
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), client.read_to_end(&mut rest))
            .await
            .expect("the stream ends")
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(10), pumped).await;
        let mut at = 0;
        while let Ok(Some((frame, used))) = websocket::decode(&rest[at..], false, FRAME_MAX) {
            at += used;
            let (channel, data) = frame.payload.split_first().expect("a channel");
            assert!(
                *channel == 1 || *channel == 2,
                "a frame of channel {channel} before the cut"
            );
            let letter = if *channel == 1 { b'a' } else { b'b' };
            assert!(
                data.iter().all(|b| *b == letter),
                "a frame of channel {channel} holds other bytes"
            );
        }
        let letters: std::collections::BTreeSet<u8> = rest[at..]
            .iter()
            .copied()
            .filter(|b| *b == b'a' || *b == b'b')
            .collect();
        assert!(
            letters.len() <= 1,
            "the cut frame holds the bytes of both channels: {letters:?}"
        );
        assert!(!rest.is_empty(), "some of the output came before the stall");
    }

    /// While the command runs, a client that takes nothing for longer than a stall is only waited for: a
    /// stall is counted from the command's end (`STALL`), so the client gets all the output, then the Status.
    #[tokio::test]
    async fn exec_waits_for_a_client_that_pauses_while_the_command_runs() {
        const SIZE: usize = 60 << 10;
        let argv = format!("head -c {SIZE} /dev/zero | tr '\\0' a; sleep 12");
        let run = Entered::on_host(&["sh", "-c", &argv], None).expect("a process on the host");
        let (from, _client_input) = tokio::io::duplex(64);
        let (server, mut client) = tokio::io::duplex(1 << 12);
        let (_stop_tx, stop) = watch::channel(false);
        let pumped = tokio::spawn(async move { pump(from, server, run, false, stop).await });
        tokio::time::sleep(Duration::from_secs(11)).await;
        let (mut buf, mut output, mut status) = (Vec::new(), Vec::new(), None);
        loop {
            let f = frame(&mut client, &mut buf).await;
            match (f.op, f.payload.split_first()) {
                (Op::Binary, Some((1, rest))) => output.extend_from_slice(rest),
                (Op::Binary, Some((3, rest))) => status = Some(rest.to_vec()),
                (Op::Close, _) => break,
                _ => {}
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), pumped).await;
        assert_eq!(output.len(), SIZE, "every byte the command wrote arrives");
        let status: Value = serde_json::from_slice(&status.expect("a Status before the close")).unwrap();
        assert_eq!(status["status"], "Success", "{status}");
    }

    /// A process writes 60 KiB and ends with 0, and a client that reads only after 3 seconds (its
    /// connection holds little) still gets all of it, then the Status and the close: the end of the
    /// output is not dropped when the process ends before the client takes it (AF2, `pump`'s drain
    /// gave the pipes 2 seconds in all, and a write cut short by that left the frames broken).
    #[tokio::test]
    async fn exec_sends_the_end_of_the_output_to_a_client_that_reads_late() {
        const SIZE: usize = 60 << 10;
        let argv = format!("head -c {SIZE} /dev/zero | tr '\\0' a");
        let run = Entered::on_host(&["sh", "-c", &argv], None).expect("a process on the host");
        // The client's input stays open and silent: the session is neither ended by it nor by its end.
        let (from, _client_input) = tokio::io::duplex(64);
        let (server, mut client) = tokio::io::duplex(1 << 12);
        let (_stop_tx, stop) = watch::channel(false);
        let pumped = tokio::spawn(async move {
            pump(from, server, run, false, stop).await;
        });
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut buf = Vec::new();
        let mut output = Vec::new();
        let mut status = None;
        let mut closed = false;
        while !closed {
            let f = frame(&mut client, &mut buf).await;
            match (f.op, f.payload.split_first()) {
                (Op::Binary, Some((1, rest))) => output.extend_from_slice(rest),
                (Op::Binary, Some((3, rest))) => status = Some(rest.to_vec()),
                (Op::Close, _) => closed = true,
                _ => {}
            }
        }
        assert_eq!(output.len(), SIZE, "every byte the process wrote arrives");
        assert!(output.iter().all(|&b| b == b'a'), "and they are the process's");
        let status: Value = serde_json::from_slice(&status.expect("a Status before the close")).unwrap();
        assert_eq!(status["status"], "Success", "{status}");
        let _ = tokio::time::timeout(Duration::from_secs(10), pumped).await;
    }
}
