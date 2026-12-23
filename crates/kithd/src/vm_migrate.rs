//! A VM's live migration between two nodes (T-1135, slice C1): kithd carries the stream QEMU writes at the
//! source across the authenticated node hop (`/v1/pod-hop`, `Spec::Migrate`, nodes only) to the QEMU that
//! waits for it at the target, and drives both QEMUs over QMP (`qmp.rs`). A migration that fails, is
//! cancelled or runs too long leaves the source running and quits the target.
//!
//! QEMU's `migrate-incoming` listens and `migrate` connects, so each kithd meets its QEMU the other way
//! round: the source's binds a socket in the replica's private directory for QEMU to connect to, the
//! target's connects to the socket QEMU listens at.
//!
//! The target takes a stream only from the node the store places the replica on now (the source: the
//! placement is switched after the stream), so another node with a valid certificate is refused 403 and
//! cannot overwrite a replica waiting in `inmigrate`.
//!
//! The source's driver (`drive_out`) is started by the controller for a replica whose record says `listening`.
//! ponytail: it takes the pod's name to be the same on both nodes (a replica's name is its owner's).
//!
//! The record of a move (`status.migrations`, [`RECORDS`]) goes from `asked` over `listening` (the target's
//! QEMU waits), `streaming` and `completed` (the target said over the hop that it has all of it) to `starting`
//! (the leader placed the replica on the target) and `running` (the target says so, and the record goes). The
//! source keeps its machine, stopped, up to there: a target that fails, or is lost, before `running` gives the
//! replica back (`switch`), and the source runs on (`settle`). So at each point one of the two has the machine
//! and neither starts it without the store's word; a machine that ends meanwhile is started by nobody (`Part`).
//! (A target that is cut off may run its copy until it is heard again, as a lost node may any replica.)
//!
//! The target's QEMU starts paused (`-S`, `vm::control`) and stays so after the stream completes, until its
//! controller starts it (`cont`, `cutover`). Markers in the replica's directory say that a machine waits for that
//! (`RESUME`) or was streamed out (`LEAVING`), so a kithd that starts again in the middle goes on from there.

use crate::Shared;
use crate::access::Caller;
use crate::pod_exec::{self, Spec};
use crate::qmp::{self, Qmp};
use crate::view::Upstream;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::future::Future;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

/// The time one QMP call has (a connection is made for each: QEMU serves one client at a time).
const CALL: Duration = Duration::from_secs(10);
/// The sockets a migration is carried over, in the replica's directory: where the target's QEMU listens,
/// and where the source's kithd does.
const INCOMING: &str = "migrate-in.sock";
const OUT: &str = "migrate-out.sock";
/// The longest a socket's path may be (the kernel's limit is a little over 100 bytes).
const PATH_MAX: usize = 100;
/// The longest the machine may be stopped for the last of its memory.
const DOWNTIME_MS: u64 = 300;
/// How long the target waits for the source's end of the hop after it said yes.
const UPGRADE_WAIT: Duration = Duration::from_secs(15);

/// The clock of one migration: how often progress is read, how long it may take in all, and how long the
/// stream is given to drain once one end of it is done.
#[derive(Clone, Copy)]
pub(crate) struct Pace {
    pub tick: Duration,
    pub cap: Duration,
    pub end: Duration,
}

impl Pace {
    // ponytail: one cap for every machine (30 min); size it by memory and the link once a move has been seen to run.
    pub(crate) const LIVE: Pace = Pace {
        tick: Duration::from_millis(500),
        cap: Duration::from_secs(30 * 60),
        end: Duration::from_secs(10),
    };
}

/// The machines (by control socket) a migration is going into or out of here: one at a time each, or a second
/// hop would quit the first one's target.
static BUSY: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

struct Busy(PathBuf);

impl Busy {
    fn take(path: &Path) -> Option<Busy> {
        let mut busy = BUSY.lock().unwrap_or_else(|e| e.into_inner());
        if busy.iter().any(|held| held == path) {
            return None;
        }
        busy.push(path.to_path_buf());
        Some(Busy(path.to_path_buf()))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|held| *held != self.0);
    }
}

/// `call` on a fresh connection to the QEMU at `path` (on a blocking thread: the client is blocking).
async fn ask<T: Send + 'static>(
    path: &Path,
    call: impl FnOnce(&mut Qmp) -> Result<T, qmp::Error> + Send + 'static,
) -> Result<T, String> {
    let path = path.to_path_buf();
    let done = tokio::task::spawn_blocking(move || call(&mut Qmp::again(&path, CALL, CALL * 3)?));
    done.await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
}

/// The private directory (mode 0700) where the replica `replica` of the Workload `owner` (its store key) keeps
/// its control socket and its incoming socket on this node. `state` is the state directory; made here, at the
/// start of the unit that needs it.
pub(crate) fn incoming_dir(state: &Path, owner: &str, replica: u32) -> Result<PathBuf, String> {
    let dir = own_dir(state, owner, replica);
    if dir.as_os_str().len() + 1 + OUT.len().max(INCOMING.len()) > PATH_MAX {
        return Err(format!(
            "the state directory's path is too long for a socket in {}",
            dir.display()
        ));
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for dir in [dir.parent().unwrap_or(&dir), &dir] {
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(dir)
}

/// Where `incoming_dir` puts the replica's directory; nothing is made here.
fn own_dir(state: &Path, owner: &str, replica: u32) -> PathBuf {
    state
        .join(crate::files::REPLICAS)
        .join(crate::controller::pod_of(owner, replica))
}

/// The marker in a replica's directory: its machine was started paused, to be started once it is the replica's own.
const RESUME: &str = "resume";

/// Says (`on`) or says no more that the machine started in `dir` waits for its cutover. A machine started with
/// no incoming flags is not waiting, so a marker an earlier migration left does not start it.
pub(crate) fn wait_for_cutover(dir: &Path, on: bool) -> Result<(), String> {
    let _ = std::fs::remove_file(dir.join(LEAVING)); // (of a machine that ran here before)
    let marker = dir.join(RESUME);
    let done = if on {
        std::fs::write(&marker, b"")
    } else {
        std::fs::remove_file(&marker).or_else(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(e)
            }
        })
    };
    done.map_err(|e| format!("{}: {e}", marker.display()))
}

/// Whether the machine of the replica `replica` of `owner` was started paused and not started since.
#[cfg(test)]
pub(crate) fn awaits_cutover(state: &Path, owner: &str, replica: u32) -> bool {
    own_dir(state, owner, replica).join(RESUME).exists()
}

/// The target's cutover (T-1270): the machine in `dir`, which the store now places on this node, is started
/// (`cont`), and its replica's record says `running` once QEMU says it runs: till then the source keeps its
/// own. One that got nothing (`inmigrate`: QEMU takes `cont` there too, and waits on), or that does not run
/// after `cont`, is quit, and `tend` says so of a machine that is gone. One that cannot be asked is tried
/// again at the next pass, and killed (`pid`) after `STUCK`; one a migration is still going into is left to that.
async fn cutover(shared: Arc<Shared>, key: String, replica: u32, dir: PathBuf, pid: i32) {
    let qmp_path = dir.join(crate::vm::CONTROL);
    let Some(_busy) = Busy::take(&qmp_path) else { return };
    let runs = async {
        let mut status = ask(&qmp_path, |qmp| qmp.status()).await?;
        if !status.running && status.state != "inmigrate" {
            status = ask(&qmp_path, |qmp| qmp.cont().and_then(|()| qmp.status())).await?;
        }
        Ok::<_, String>(status)
    };
    let runs = runs.await;
    let record = record_of(&shared, &key, replica).filter(|record| record["phase"] == "starting");
    match runs {
        Ok(status) if status.running => {
            if (record.is_none() || say_phase(&shared, &key, replica, "running", None).await)
                && let Err(e) = wait_for_cutover(&dir, false)
            {
                eprintln!("kithd: {e}");
            }
        }
        Ok(status) => quit(&qmp_path, &format!("it is {} and does not run", status.state)).await,
        Err(e) => {
            eprintln!("kithd: starting the migrated machine at {}: {e}", qmp_path.display());
            // (It says nothing, and nobody else may run it: its end gives it back to the source.)
            if record.is_some_and(|record| record["at"].as_u64().is_some_and(|at| at + STUCK < now_secs())) {
                let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGKILL);
            }
        }
    }
}

/// The seconds a machine that arrived is asked to start before it is given up.
const STUCK: u64 = 120;

/// What this node has of a replica that is moving, beside what the store places on it. Only a machine that
/// is asked for is started: one that ends later is not started over, for its copy may run by then.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Part {
    /// The target's, asked for: started paused, to wait for the stream.
    Asked,
    /// The target's, that waits or is streamed into.
    Target,
    /// The target's own by now, all of it there: to be started, and that it runs to be said.
    Starting,
    /// The source's, from its stream on until the target's runs.
    Source,
}

/// Which part of the move of `replica` the node `me` has, by the Workload's `status`.
pub(crate) fn part(status: &Value, replica: u32, me: &str) -> Option<Part> {
    let replica = replica.to_string();
    let record = &status[RECORDS][&replica];
    let (here, target) = (status["nodes"][&replica] == *me, record["to"] == *me);
    match record["phase"].as_str()? {
        "starting" if record["from"] == *me => Some(Part::Source),
        "starting" => (here && target).then_some(Part::Starting),
        "streaming" | "completed" if here => Some(Part::Source),
        "asked" => (target && !here).then_some(Part::Asked),
        "listening" | "streaming" | "completed" => (target && !here).then_some(Part::Target),
        _ => None,
    }
}

/// What the controller does each pass for a replica that has a part in a move here, or whose machine was
/// left waiting (`RESUME`) or paused (`LEAVING`) by one: `pid` is its hypervisor's while it runs. `over`: it
/// does not, and is not to be started.
pub(crate) fn tend(shared: &Arc<Shared>, key: &str, replica: u32, part: Option<Part>, pid: Option<i32>, over: bool) {
    let (shared, key) = (shared.clone(), key.to_string());
    let dir = own_dir(shared.logs.parent().unwrap_or(&shared.logs), &key, replica);
    let waits = |marker| pid.is_some() && dir.join(marker).exists();
    match part {
        // (Each pass till the record has it: a word with no leader to take it is lost. Not before QEMU answers that
        // it waits: the source comes at once, and one that finds no socket fails the move.)
        Some(Part::Asked) if pid.is_some() => {
            tokio::spawn(async move {
                let status = ask(&dir.join(crate::vm::CONTROL), |qmp| qmp.status()).await;
                if status.is_ok_and(|status| status.state == "inmigrate") {
                    say_phase(&shared, &key, replica, "listening", None).await;
                }
            });
        }
        Some(_) if over => {
            // (A source's machine that ended with all of it at the target is the target's to run.)
            if part != Some(Part::Source) || phase_of(&shared, &key, replica).as_deref() == Some("streaming") {
                let why = Some("its machine ended while it moved".to_string());
                tokio::spawn(async move { say_phase(&shared, &key, replica, "failed", why).await });
            }
        }
        None | Some(Part::Starting) if waits(RESUME) => {
            tokio::spawn(cutover(shared, key, replica, dir, pid.unwrap_or_default()));
        }
        None | Some(Part::Source) if waits(LEAVING) => {
            tokio::spawn(settle(shared, key, replica, dir));
        }
        _ => {}
    }
}

/// The target's word where it has no machine for a move the record names it for (`has`, by replica): its template
/// is no machine's any more, or not this node's to run. Unsaid, the replica would be held here with nothing running.
pub(crate) fn turn_down(shared: &Arc<Shared>, resource: &kith_api::Resource, me: &str, has: impl Fn(u32) -> bool) {
    let status = resource.status.as_ref().unwrap_or(&Value::Null);
    let records = status[RECORDS].as_object().into_iter().flatten();
    for replica in records.filter_map(|(replica, _)| replica.parse::<u32>().ok()) {
        let target = part(status, replica, me).is_some_and(|part| part != Part::Source);
        if target && !has(replica) {
            let (shared, key) = (shared.clone(), resource.key());
            let why = Some(format!("node {me} does not run it as a machine"));
            tokio::spawn(async move { say_phase(&shared, &key, replica, "failed", why).await });
        }
    }
}

/// The marker in a replica's directory: its running machine is being streamed out, and once the stream is
/// over it is paused. It is this node's to run on until the store says the replica is the other node's.
const LEAVING: &str = "leaving";

/// Ends, on the source, what a move left open, asked each pass while the marker is in `dir`. The machine is
/// paused from the end of its stream to the switch, and a driver that ended (with its kithd, say) or a
/// record the leader failed meanwhile leaves nobody to start it again: with no driver going, a record still
/// `streaming` is said to have failed, and a machine whose record is not on its way to the other node runs
/// on. (Only the switch, which takes a `completed` record, starts the copy there: never both.)
async fn settle(shared: Arc<Shared>, key: String, replica: u32, dir: PathBuf) {
    let Some(_driving) = Busy::take(&dir.join(OUT)) else {
        return;
    };
    let phase = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let status = state.store.get(&key).and_then(|live| live.status.as_ref());
        let me = shared.cluster.as_ref().map(|cluster| cluster.me.name.as_str());
        let number = replica.to_string();
        // (Another node's now: its unit here is stopped, not started.)
        if me.is_none() || status.and_then(|status| status["nodes"][&number].as_str()) != me {
            return;
        }
        let phase = status.and_then(|status| status[RECORDS][&number]["phase"].as_str());
        phase.unwrap_or_default().to_string()
    };
    match phase.as_str() {
        "completed" => {}
        "streaming" => {
            let why = "the move was cut off: this node's kithd stopped while it went".to_string();
            say_phase(&shared, &key, replica, "failed", Some(why)).await;
        }
        _ => {
            let why = resume(&dir.join(crate::vm::CONTROL), true, String::new()).await;
            match why.is_empty() {
                true => eprintln!("kithd: {key} replica {replica} runs on here: its move did not happen"),
                false => eprintln!("kithd: {key} replica {replica}{why}"),
            }
        }
    }
}

/// Whether `text` is a resource's name. The names come from another node, so none with a `/`, `..` or `_` gets
/// into a path or a store key.
fn resource_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 63
        && !text.contains("..")
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn namespace_checked(namespace: &str) -> Result<(), (StatusCode, String)> {
    if resource_name(namespace) {
        return Ok(());
    }
    Err((
        StatusCode::BAD_REQUEST,
        format!("namespace {namespace:?} is no namespace"),
    ))
}

/// The private directory of the replica `pod` of `namespace` on this node. Nothing is made here.
fn replica_dir(shared: &Shared, namespace: &str, pod: &str) -> Result<PathBuf, (StatusCode, String)> {
    namespace_checked(namespace)?;
    let Some((holder, owner, replica)) = crate::kube::pod_owner(pod).filter(|(_, owner, _)| resource_name(owner))
    else {
        return Err((StatusCode::NOT_FOUND, format!("pod {namespace}/{pod} is not found")));
    };
    let id = crate::controller::pod_of(&format!("{holder}/{namespace}/{owner}"), replica);
    let state = shared.logs.parent().unwrap_or(&shared.logs);
    let dir = state.join(crate::files::REPLICAS).join(id);
    if dir.as_os_str().len() + 1 + OUT.len().max(INCOMING.len()) > PATH_MAX {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "the state directory's path is too long for a socket in {}",
                dir.display()
            ),
        ));
    }
    Ok(dir)
}

/// What the target says over the hop once its QEMU has loaded all of the machine.
const ARRIVED: u8 = b'+';

/// Sends what QEMU writes (`from`) to the target and waits for its word that it has the machine: QEMU here
/// is done once its last bytes are sent, and the target's may fail on them. (The caller bounds the wait.)
async fn send<A, B>(mut from: A, mut far: B) -> io::Result<()>
where
    A: AsyncRead + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy(&mut from, &mut far).await?;
    far.shutdown().await?;
    let mut said = [0];
    match far.read_exact(&mut said).await {
        Ok(_) if said[0] == ARRIVED => Ok(()),
        _ => Err(io::Error::other("the target did not say that it has the machine")),
    }
}

/// Quit the QEMU at `path` (what a migration into it that did not happen leaves), and say so.
async fn quit(path: &Path, why: &str) {
    eprintln!("kithd: migration into {}: {why}; quitting it", path.display());
    if let Err(e) = ask(path, |qmp| qmp.quit()).await {
        eprintln!("kithd: quit {}: {e}", path.display());
    }
}

/// Quits the QEMU at its path when dropped armed: `incoming`'s future is dropped if the hop's request is (the
/// peer hung up), and a QEMU told to listen would wait for ever. The machine's `Busy` goes with it into the
/// cleanup, so a second migration cannot start (and be quit by this one) before it is done.
struct QuitOnDrop(Option<(PathBuf, Busy)>);

impl QuitOnDrop {
    /// Nothing is left to undo: the `Busy` is given back.
    fn disarm(&mut self) -> Option<Busy> {
        self.0.take().map(|(_, busy)| busy)
    }
}

impl Drop for QuitOnDrop {
    fn drop(&mut self) {
        if let Some((path, busy)) = self.0.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                quit(&path, "the hop was dropped").await;
                drop(busy);
            });
        }
    }
}

/// The target's: the QEMU at `qmp_path` must be waiting for a migration (`-incoming defer`); it is told to
/// listen at a socket of its replica's directory, and the connection to it is given (with the machine's `busy`,
/// which a refusal or a failure lets go of).
async fn incoming(qmp_path: &Path, busy: Busy) -> Result<(UnixStream, Option<Busy>), (StatusCode, String)> {
    let down = |what: &str, e: String| (StatusCode::BAD_GATEWAY, format!("{what}: {e}"));
    let state = ask(qmp_path, |qmp| qmp.status())
        .await
        .map_err(|e| down("query-status", e))?;
    if state.state != "inmigrate" {
        let why = format!("the machine is {}, not waiting for a migration", state.state);
        return Err((StatusCode::CONFLICT, why));
    }
    let sock = qmp_path.with_file_name(INCOMING);
    // (Ours to remove: the directory is the replica's own, and a QEMU that listens there makes it new.)
    let _ = std::fs::remove_file(&sock);
    let uri = format!("unix:{}", sock.display());
    let mut guard = QuitOnDrop(Some((qmp_path.to_path_buf(), busy)));
    if let Err(e) = ask(qmp_path, move |qmp| qmp.migrate_incoming(&uri)).await {
        guard.disarm(); // (refused: it does not listen)
        return Err(down("migrate-incoming", e));
    }
    let reached = async {
        loop {
            match UnixStream::connect(&sock).await {
                Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {
                    sleep(Duration::from_millis(20)).await;
                }
                other => return other,
            }
        }
    };
    let reached = timeout(CALL, reached).await;
    let busy = guard.disarm();
    match reached {
        Ok(Ok(stream)) => Ok((stream, busy)),
        failed => {
            let e = failed.map_or_else(
                |_| "timed out".to_string(),
                |r| r.err().map(|e| e.to_string()).unwrap_or_default(),
            );
            quit(qmp_path, &format!("its socket is out of reach: {e}")).await;
            Err(down("migrate-incoming's socket", e))
        }
    }
}

/// The target's, once it listens: the stream between the source (`near`, the other end of the hop) and the
/// QEMU is carried, and B's progress is read until it is `completed`: that B has it is said to the source,
/// which says `completed` in the record on that word alone. Any other end (QEMU says failed, a QMP call
/// fails, the time is up, kithd is stopping, the stream ended with nothing completed, the source is gone)
/// quits the QEMU.
async fn finish<S>(
    qmp_path: PathBuf,
    qemu: UnixStream,
    near: impl Future<Output = io::Result<S>> + Send + 'static,
    pace: Pace,
    mut stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut relaying = tokio::spawn(async move {
        let (mut qemu, mut near) = (qemu, near.await?);
        tokio::io::copy(&mut near, &mut qemu).await?;
        // (Its end is told; a QEMU that has all of it may have hung up.)
        let _ = qemu.shutdown().await;
        Ok::<_, io::Error>(near)
    });
    let (start, mut ended) = (Instant::now(), None);
    let why = loop {
        tokio::select! {
            _ = sleep(pace.tick) => {}
            _ = stop.changed() => break "kithd is stopping".to_string(),
        }
        if start.elapsed() > pace.cap {
            break format!("not finished in {} s", pace.cap.as_secs());
        }
        match ask(&qmp_path, |qmp| qmp.migration()).await {
            Ok(got) if got.status == "completed" => {
                if let Ok(Ok(Ok(mut near))) = timeout(pace.end, &mut relaying).await
                    && near.write_all(&[ARRIVED]).await.is_ok()
                    && near.shutdown().await.is_ok()
                {
                    return;
                }
                break "the source was gone before it heard that all of it came".to_string();
            }
            Ok(got) if got.status == "failed" => break format!("failed: {}", got.error.unwrap_or_default()),
            Ok(_) => {}
            Err(e) => break e,
        }
        // (The stream is over and QEMU has had `end` to say it got all of it.)
        if relaying.is_finished() && ended.get_or_insert_with(Instant::now).elapsed() > pace.end {
            break "the stream ended before the migration did".to_string();
        }
    };
    relaying.abort();
    quit(&qmp_path, &why).await;
}

/// Refuses (403) a migration from any node but the one the store places the pod's replica on now: the source
/// (slice C2 switches the placement only after the stream). The node's certificate says who `from` is; this
/// says it may send into this replica. No resource, no placement or another node's is a refusal.
fn placed_on(shared: &Shared, from: &str, namespace: &str, pod: &str) -> Result<(), (StatusCode, String)> {
    namespace_checked(namespace)?;
    // The name is read as `replica_dir` reads it, and the store once, under one lock: the gate and the directory agree.
    let placed = {
        let state = shared.store.lock().unwrap_or_else(|e| e.into_inner());
        crate::kube::pod_owner(pod)
            .filter(|(_, owner, _)| resource_name(owner))
            .and_then(|(holder, owner, replica)| {
                state
                    .store
                    .get(&format!("{holder}/{namespace}/{owner}"))
                    .and_then(|row| {
                        row.status.as_ref()?["nodes"][replica.to_string()]
                            .as_str()
                            .map(String::from)
                    })
            })
    };
    if placed.as_deref() == Some(from) {
        return Ok(());
    }
    let at = placed.map_or("on no node".to_string(), |node| format!("on node {node}"));
    Err((
        StatusCode::FORBIDDEN,
        format!("node {from} may not migrate into pod {namespace}/{pod}: the store places it {at}"),
    ))
}

/// The far end of the hop, on the target: the gate's checks, QEMU told to listen, and a task that carries the
/// stream (the hop is answered `101` first) and quits QEMU if the migration does not complete.
async fn receive(
    shared: &Arc<Shared>,
    from: &str,
    namespace: &str,
    pod: &str,
    upgrade: hyper::upgrade::OnUpgrade,
) -> Result<(), (StatusCode, String)> {
    // The gate comes first: a node the store does not place the replica on is refused 403, whatever the directory is.
    placed_on(shared, from, namespace, pod)?;
    let dir = replica_dir(shared, namespace, pod)?;
    let qmp_path = dir.join(crate::vm::CONTROL);
    if !std::fs::symlink_metadata(&qmp_path).is_ok_and(|meta| meta.file_type().is_socket()) {
        let why = format!("pod {namespace}/{pod} has no control socket here: it is no VM of this node");
        return Err((StatusCode::NOT_FOUND, why));
    }
    let Some(busy) = Busy::take(&qmp_path) else {
        return Err((
            StatusCode::CONFLICT,
            "a migration into this machine is already going".into(),
        ));
    };
    let (qemu, busy) = incoming(&qmp_path, busy).await?;
    let stop = shared.stop.subscribe();
    tokio::spawn(async move {
        let _busy = busy;
        let near = async {
            match timeout(UPGRADE_WAIT, upgrade).await {
                Ok(Ok(upgraded)) => Ok(TokioIo::new(upgraded)),
                Ok(Err(e)) => Err(io::Error::other(e)),
                Err(_) => Err(io::ErrorKind::TimedOut.into()),
            }
        };
        finish(qmp_path, qemu, near, Pace::LIVE, stop).await;
    });
    Ok(())
}

/// `Spec::Migrate` of the node hop, for `from` (a node: the certificate is the gate, checked by the caller).
pub(crate) async fn hop(
    shared: &Arc<Shared>,
    from: &str,
    namespace: &str,
    pod: &str,
    upgrade: hyper::upgrade::OnUpgrade,
) -> Response {
    let done = receive(shared, from, namespace, pod, upgrade).await;
    let outcome = done.as_ref().map(|_| ()).map_err(|(_, why)| why.clone());
    shared.audit.record(
        &Caller::Node(from.to_string()),
        "migrate",
        vec![format!("pod {namespace}/{pod}")],
        outcome,
    );
    match done {
        Ok(()) => pod_exec::switching(),
        Err((status, why)) => crate::cluster::refuse(status, why).into_response(),
    }
}

/// The source's: A's QEMU is told to send to a socket kithd listens at, and what it sends crosses `far` (the hop
/// to the target); progress is read until `completed` (the bytes sent are the result). A migration that fails, is
/// cancelled (`cancel` turns true), or runs past `pace.cap` is stopped and A is left as it was: running again if it
/// was running.
async fn near<S>(
    qmp_path: &Path,
    sock: &Path,
    far: S,
    pace: Pace,
    mut cancel: watch::Receiver<bool>,
    busy: Busy,
) -> Result<u64, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let was = ask(qmp_path, |qmp| qmp.status()).await?.running;
    let mut undo = Undo {
        qmp: qmp_path.to_path_buf(),
        was,
        relaying: None,
        armed: true,
        busy: Some(busy),
    };
    let outcome = 'go: {
        let started = async {
            ask(qmp_path, |qmp| {
                qmp.set_capabilities(&[("events", true), ("auto-converge", true)])
            })
            .await?;
            ask(qmp_path, |qmp| qmp.set_downtime_limit(DOWNTIME_MS)).await?;
            let _ = std::fs::remove_file(sock);
            let listener = UnixListener::bind(sock).map_err(|e| format!("{}: {e}", sock.display()))?;
            let uri = format!("unix:{}", sock.display());
            // (Before it can be paused: see `settle`. One that was stopped by its owner stays stopped.)
            if was {
                let marker = qmp_path.with_file_name(LEAVING);
                std::fs::write(&marker, b"").map_err(|e| format!("{}: {e}", marker.display()))?;
            }
            ask(qmp_path, move |qmp| qmp.migrate(&uri)).await?;
            Ok::<_, String>(listener)
        };
        let listener = match started.await {
            Ok(listener) => listener,
            Err(e) => break 'go Err(e),
        };
        undo.relaying = Some(tokio::spawn(async move {
            let (qemu, _) = listener.accept().await?;
            send(qemu, far).await
        }));
        let (start, mut sent) = (Instant::now(), 0);
        loop {
            let stopped = *cancel.borrow()
                || tokio::select! {
                    _ = sleep(pace.tick) => false,
                    gone = cancel.changed() => gone.is_err() || *cancel.borrow(),
                };
            if stopped {
                break 'go Err("cancelled".to_string());
            }
            if start.elapsed() > pace.cap {
                break 'go Err(format!("not finished in {} s", pace.cap.as_secs()));
            }
            let got = match ask(qmp_path, |qmp| qmp.migration()).await {
                Ok(got) => got,
                Err(e) => break 'go Err(e),
            };
            sent = got.ram.map_or(sent, |(transferred, ..)| transferred);
            match got.status.as_str() {
                "completed" => break 'go Ok(sent),
                "failed" => break 'go Err(format!("failed: {}", got.error.unwrap_or_default())),
                "cancelled" => break 'go Err("cancelled".to_string()),
                _ => {}
            }
        }
    };
    let _ = std::fs::remove_file(sock);
    let outcome = match (outcome, undo.relaying.take()) {
        (Ok(sent), Some(mut carrying)) => {
            // QEMU says completed once the last bytes are in the socket, not once the target has them: the
            // stream is given time to drain (the relay itself waits up to `end` for the other direction), and a
            // break in it is a failure, the machine here paused (postmigrate) and the target without its tail.
            match timeout(pace.end * 2, &mut carrying).await {
                Ok(Ok(Ok(()))) => Ok(sent),
                Ok(Ok(Err(e))) => Err(format!("the stream to the target broke: {e}")),
                Ok(Err(e)) => Err(format!("the stream's task: {e}")),
                Err(_) => {
                    carrying.abort();
                    Err(format!(
                        "the target did not say in {} ms that it has the machine",
                        pace.end.as_millis() * 2
                    ))
                }
            }
        }
        (Ok(sent), None) => Ok(sent),
        (Err(why), carrying) => {
            if let Some(carrying) = carrying {
                carrying.abort();
            }
            Err(why)
        }
    };
    // (Disarmed only once the machine is resumed: a drop during `resume` has it resumed again, which is no change.)
    let outcome = match outcome {
        Ok(sent) => Ok(sent),
        Err(why) => Err(resume(qmp_path, was, why).await),
    };
    undo.armed = false;
    outcome
}

/// What `near` leaves undone if its future is dropped (the caller gave up): the stream is cut and the machine
/// resumed, as for a failure. The machine's `Busy` goes with it into the cleanup, so a second migration cannot
/// start (and be cancelled by this one) before it is done.
struct Undo {
    qmp: PathBuf,
    was: bool,
    relaying: Option<tokio::task::JoinHandle<io::Result<()>>>,
    armed: bool,
    busy: Option<Busy>,
}

impl Drop for Undo {
    fn drop(&mut self) {
        if let Some(carrying) = &self.relaying {
            carrying.abort();
        }
        if self.armed
            && let Some(busy) = self.busy.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let (qmp, was) = (self.qmp.clone(), self.was);
            runtime.spawn(async move {
                eprintln!("kithd: migration out of {} was dropped", qmp.display());
                resume(&qmp, was, String::new()).await;
                drop(busy);
            });
        }
    }
}

/// A failed migration's end on the source: the migration stopped if it still is one, and the machine running
/// again if it was running before (`cont` on a running machine is no change). `why` with what could not be done.
async fn resume(qmp_path: &Path, was: bool, why: String) -> String {
    let done = ask(qmp_path, move |qmp| {
        // (Not going, or over: a refusal is no news.)
        let _ = qmp.migrate_cancel();
        if was { qmp.cont() } else { Ok(()) }
    })
    .await;
    match done {
        Ok(()) => {
            let _ = std::fs::remove_file(qmp_path.with_file_name(LEAVING));
            why
        }
        // (The marker stays: `settle` tries again.)
        Err(e) => format!("{why}; the machine could not be resumed: {e}"),
    }
}

/// Move the VM replica `pod` of `namespace` from this node to `node` (`there`): the target's gate is asked over the
/// hop, then the migration is driven here. The bytes sent when it completed, or why it did not (the machine here
/// is running as before). It says its phase as it goes, through `say`: `streaming` once the target let the hop
/// through, `completed` once QMP did, `failed` with why otherwise. Not when another migration of this machine is
/// already going: that one says its own.
pub(crate) async fn migrate_out<F, Fut>(
    shared: &Arc<Shared>,
    namespace: &str,
    pod: &str,
    node: &str,
    there: &Upstream,
    mut say: F,
) -> Result<u64, String>
where
    F: FnMut(&'static str, Option<String>) -> Fut,
    Fut: Future<Output = ()>,
{
    // (Not this driver's to say when another migration of the machine is going: that one says its own phases.)
    let dir = match replica_dir(shared, namespace, pod) {
        Ok(dir) => dir,
        Err((_, why)) => {
            say("failed", Some(why.clone())).await;
            return Err(why);
        }
    };
    let qmp_path = dir.join(crate::vm::CONTROL);
    let Some(busy) = Busy::take(&qmp_path) else {
        return Err("a migration of this machine is already going".into());
    };
    let sent = async {
        let Some(cluster) = &shared.cluster else {
            return Err("this kithd is not part of a cluster".into());
        };
        let me = Caller::Node(cluster.me.name.clone());
        let far = pod_exec::send(shared, &me, namespace, pod, Spec::Migrate, node, there)
            .await
            .map_err(|failed| failed.message)?;
        say("streaming", None).await;
        near(
            &qmp_path,
            &dir.join(OUT),
            far,
            Pace::LIVE,
            shared.stop.subscribe(),
            busy,
        )
        .await
    }
    .await;
    match &sent {
        Ok(_) => say("completed", None).await,
        Err(why) => say("failed", Some(why.clone())).await,
    }
    sent
}

/// The driver the controller starts for a replica this node holds whose record says `listening` (T-1270): it
/// streams the replica to the node the record names, and says its phases in the record. A driver that finds
/// another already going is refused by `migrate_out`'s busy guard, and says nothing.
pub(crate) async fn drive_out(shared: Arc<Shared>, key: String, replica: u32) {
    // (One driver of a replica at a time, to its last word: `settle` ends what one that is gone left.)
    let dir = own_dir(shared.logs.parent().unwrap_or(&shared.logs), &key, replica);
    let Some(_driving) = Busy::take(&dir.join(OUT)) else {
        return;
    };
    let (namespace, pod, to, there) = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let Some(live) = state.store.get(&key) else { return };
        let Some(to) = live
            .status
            .as_ref()
            .and_then(|status| status[RECORDS][replica.to_string()]["to"].as_str())
        else {
            return;
        };
        let there = state.store.get(&format!("Node/{to}")).and_then(Upstream::of);
        let namespace = live.metadata.namespace.clone().unwrap_or_default();
        (
            namespace,
            format!("{}-{replica}", live.metadata.name),
            to.to_string(),
            there,
        )
    };
    let say = |phase: &'static str, why: Option<String>| {
        let (shared, key) = (shared.clone(), key.clone());
        async move {
            // (The machine is paused once its stream is over: that word is said until it is taken, or the
            // record is not `streaming` any more.)
            while !say_phase(&shared, &key, replica, phase, why.clone()).await && phase == "completed" {
                let stopping = *shared.stop.subscribe().borrow();
                if stopping || phase_of(&shared, &key, replica).as_deref() != Some("streaming") {
                    break;
                }
                sleep(SAY_AGAIN).await;
            }
        }
    };
    // (Said as failed: the record names a node this kithd cannot stream to, so the migration cannot go on.)
    let Some(there) = there else {
        let why = format!("node {to} has no address to stream to, or is gone");
        say("failed", Some(why.clone())).await;
        eprintln!("kithd: migrating {key} replica {replica} to {to}: {why}");
        return;
    };
    if let Err(why) = migrate_out(&shared, &namespace, &pod, &to, &there, say).await {
        eprintln!("kithd: migrating {key} replica {replica} to {to}: {why}");
    }
}

/// How long a last word that was not taken waits to be said again (no leader, for one).
const SAY_AGAIN: Duration = Duration::from_secs(2);

/// How far this node's store says the move of a replica is.
fn phase_of(shared: &Shared, key: &str, replica: u32) -> Option<String> {
    Some(record_of(shared, key, replica)?["phase"].as_str()?.to_string())
}

/// The record of the move of a replica, as this node's store has it.
fn record_of(shared: &Shared, key: &str, replica: u32) -> Option<Value> {
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let status = state.store.get(key)?.status.as_ref()?;
    Some(status[RECORDS][replica.to_string()].clone())
}

/// Says a replica's record in `phase` (with `why` once failed): this node's own write, which `worker::patch`
/// takes only from the node whose word it is, one phase after another. Whether it was taken: a record that is
/// gone says nothing.
pub(crate) async fn say_phase(
    shared: &Arc<Shared>,
    key: &str,
    replica: u32,
    phase: &'static str,
    why: Option<String>,
) -> bool {
    // (A patch replaces the whole `migrations` map, so every replica's record is written back as it is, this one said.
    // The lock is held from the read to the write, so two replicas of one Workload saying at once cannot write back
    // each other's stale copy. ponytail: a process-wide lock; the scheduler's and the ask's own writes of the map are
    // not under it, per-replica fields in the store would be the fix.)
    static SAYING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _saying = SAYING.lock().await;
    let stored = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let status = state.store.get(key).and_then(|live| live.status.as_ref());
        status.and_then(|status| status[RECORDS].as_object().cloned())
    };
    let Some(mut records) = stored else { return false };
    let Some(Value::Object(record)) = records.get(&replica.to_string()).cloned() else {
        return false;
    };
    records.insert(replica.to_string(), Value::Object(said(&record, phase, why)));
    let fields = serde_json::Map::from_iter([(RECORDS.to_string(), Value::Object(records))]);
    let statuses = vec![(key.to_string(), fields)];
    match shared.submit_node(kith_store::Command::Patch { statuses }).await {
        Ok(_) => true,
        Err(e) => {
            eprintln!("kithd: migrating {key} replica {replica}: saying {phase}: {e}");
            false
        }
    }
}

/// The record `record` in `phase`: `reason` is `why`, and there is one only once failed.
fn said(record: &serde_json::Map<String, Value>, phase: &str, why: Option<String>) -> serde_json::Map<String, Value> {
    let mut out = record.clone();
    out.insert("phase".into(), phase.into());
    out.remove("reason");
    if let Some(why) = why {
        // (As `worker::patch` takes it: a line of at most 1 KiB. QEMU's or a node's own words may be more.)
        let mut line: String = why
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(1024)
            .collect();
        while line.len() > 1024 {
            line.pop();
        }
        out.insert("reason".into(), line.into());
    }
    out
}

/// The field of a Workload's status that holds the migrations asked for: replica number to `{to, phase, at,
/// spec, reason, from}` (`at`: the seconds the ask, or the switch, was made; `spec`: the Workload's spec then;
/// `reason`: once failed; `from`: the node it came from, once it is switched).
/// The API writes a record (`refusal` is checked first), the scheduler checks the open ones again (`recheck`),
/// and its `switch` moves the replica once its phase is `completed` and clears the record once it is `running`.
pub(crate) const RECORDS: &str = "migrations";

/// The seconds since the epoch, as a record's `at`.
pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Whether replica `replica` of the Workload at `key` may be migrated to node `to` now: `Ok`, or why not.
/// `ready` says whether a node is Ready (heard from, has said what it has, and not lost). A record that
/// `failed` does not block a new ask.
pub(crate) fn refusal(
    store: &kith_api::store::Store,
    key: &str,
    replica: u32,
    to: &str,
    ready: &dyn Fn(&str) -> bool,
    fit: &crate::sched::Decision,
) -> Result<(), kith_api::store::Error> {
    use kith_api::store::Error;
    let open = store
        .get(key)
        .and_then(|resource| resource.status.as_ref())
        .is_some_and(|status| is_open(&status[RECORDS][replica.to_string()]));
    if !store.fields() {
        return Err(Error::Conflict(
            "a VM moves once the store is in format 11: every control node has to be updated first".into(),
        ));
    }
    if open {
        return Err(Error::Conflict(format!("{key} replica {replica} is already migrating")));
    }
    placement(store, key, replica, to, Some(ready), fit)
}

/// Whether a Node's spec cordons it: `unschedulable`, or the drain's or an OS update's cordon record.
pub(crate) fn cordoned(spec: &Value) -> bool {
    spec["unschedulable"] == true
        || crate::sched::has_record(spec, kith_sched::DRAIN)
        || crate::sched::has_record(spec, crate::sched::UPDATE_CORDON)
}

/// Whether replica `replica` of the Workload at `key` sits where a migration to node `to` can start: a QEMU VM
/// that is running, with no passed-through device and no writable or replicated disk, and a `to` that is another
/// node, not cordoned or tainted, and Ready when `ready` is given (the scheduler's view: a node that flickers
/// for less than the grace is still Ready, so a stream is not failed by a flicker).
fn placement(
    store: &kith_api::store::Store,
    key: &str,
    replica: u32,
    to: &str,
    ready: Option<&dyn Fn(&str) -> bool>,
    fit: &crate::sched::Decision,
) -> Result<(), kith_api::store::Error> {
    use kith_api::kinds::{Hypervisor, Template};
    use kith_api::store::Error;
    let refuse = |why: String| Err(Error::Invalid(format!("{key} replica {replica}: {why}")));
    if !key.starts_with("Workload/") {
        return refuse("only a Workload's replica is migrated".into());
    }
    let resource = store.get(key).ok_or_else(|| Error::NotFound(key.to_string()))?;
    let status = resource.status.as_ref().unwrap_or(&Value::Null);
    let Some(from) = status["nodes"][replica.to_string()].as_str() else {
        return refuse("it is not running".into());
    };
    if from == to {
        return refuse(format!("it already runs on {to}"));
    }
    let Some(node) = store.get(&format!("Node/{to}")) else {
        return refuse(format!("node {to} is not known"));
    };
    if cordoned(&node.spec) {
        return refuse(format!("node {to} is cordoned"));
    }
    if node.spec["taints"].as_array().is_some_and(|taints| !taints.is_empty()) {
        return refuse(format!("node {to} is tainted"));
    }
    if ready.is_some_and(|ready| !ready(to)) {
        return refuse(format!("node {to} is not Ready"));
    }
    let template: Template =
        serde_json::from_value(resource.spec["template"].clone()).map_err(|e| Error::Invalid(format!("{key}: {e}")))?;
    if template.vms.is_empty() {
        return refuse("it is not a VM".into());
    }
    // (One stream, one control socket: what else the replica runs would be stopped and started again.)
    if template.vms.len() > 1 || template.containers().next().is_some() || !template.exec.is_empty() {
        return refuse("it has other units beside its machine".into());
    }
    if template
        .vms
        .iter()
        .any(|vm| !matches!(vm.hypervisor, None | Some(Hypervisor::Qemu)))
    {
        return refuse("it is not QEMU".into());
    }
    let off = |vm: &kith_api::kinds::VmUnit| !crate::controller::off_as(status, replica, &vm.name).is_null();
    if template.vms.iter().any(off) {
        return refuse("its guest switched itself off".into());
    }
    if !template.device_claims.is_empty() {
        return refuse("it holds a passed-through device".into());
    }
    if template.confidential == Some(true) {
        return refuse("it is confidential: its memory cannot be read to be sent".into());
    }
    // A guest goes on with the processor and the machine it was started on: not another's.
    let has = |node: &str| {
        let node = store.get(&format!("Node/{node}"));
        node.and_then(|node| node.status.as_ref())
            .map_or(Value::Null, |status| status["vms"].clone())
    };
    let (here, there) = (has(from), has(to));
    for (what, field) in [("processor", "cpu"), ("QEMU", "qemu")] {
        match (here[field].as_str(), there[field].as_str()) {
            (Some(here), Some(there)) if here == there => {}
            (Some(_), Some(_)) => return refuse(format!("node {to} has not the {what} of node {from}")),
            (here, _) => {
                let node = if here.is_none() { from } else { to };
                return refuse(format!("node {node} does not say what {what} it has"));
            }
        }
    }
    // ponytail: a disk that is written is not mirrored to the other node yet (QEMU can, over NBD): only a
    // machine whose disks are read-only images there too is moved as it runs.
    for disk in template.vms.iter().flat_map(|vm| &vm.disks) {
        if let Some(volume) = &disk.volume {
            return refuse(format!(
                "its disk is on the Volume {volume}, which is replicated by copies and not as it is written"
            ));
        }
        if disk.read_only != Some(true) {
            let path = disk.path.as_deref().unwrap_or_default();
            return refuse(format!("its disk {path} is a writable local disk"));
        }
    }
    // And it fits there, by the scheduler's own rules: what is bound to `to`, or is coming there
    // from another open migration, is not free. This replica's own slot is not counted.
    let Some(room) = fit.nodes.iter().find(|node| node.name == to) else {
        return refuse(format!("node {to} is not known to the scheduler"));
    };
    let id = format!("{key}#{replica}");
    let Some(me) = fit.replicas.iter().find(|r| r.id == id) else {
        return refuse("it has no placement the scheduler can give it".into());
    };
    let others: Vec<_> = {
        let incoming = fit.incoming.borrow();
        // (What the scheduler sends there in this pass is on its way as well, but for one that moves elsewhere.)
        let there = |r: &&kith_sched::Replica| {
            let goes = incoming.get(&r.id).or_else(|| fit.made.bind.get(&r.id));
            r.id != id && (r.bound.as_deref() == Some(to) || goes.is_some_and(|node| node == to))
        };
        fit.replicas.iter().filter(there).collect()
    };
    let used = others
        .iter()
        .fold(kith_sched::Amount::default(), |used, r| kith_sched::Amount {
            cpu: used.cpu + r.requests.cpu,
            memory: used.memory + r.requests.memory,
        });
    let ports: Vec<_> = others.iter().flat_map(|r| r.ports.iter().copied()).collect();
    if let Some(why) = kith_sched::reject(room, me, used, &ports) {
        return refuse(format!("node {to} cannot take it: {why}"));
    }
    Ok(())
}

/// Whether a record is of a migration that is still going: one that failed is kept for its reason alone.
pub(crate) fn is_open(record: &Value) -> bool {
    record.is_object() && record["phase"] != "failed"
}

/// The placement of a Workload's replicas (`bound`, as the scheduler has it) once its `records` are taken
/// into account: a replica that is moving stays on the node its status names while that node is `ready`.
/// One whose record is `completed` (the target says it has all of the machine) moves to the record's node,
/// and its record goes on as `starting`, with the node it came `from`: that one keeps its own machine, as
/// it stopped, until the target says that the copy runs (`running`: the move is over, and its record goes).
/// Where the target says it cannot (`failed`), or is `gone`, the replica is the node's it came from again.
/// A record for a replica the spec no longer has (at or past `replicas`) is dropped. Returns the nodes and
/// the records kept (what `RECORDS` then holds).
pub(crate) fn switch(
    status: &Value,
    records: &Value,
    mut bound: Value,
    replicas: u64,
    ready: &dyn Fn(&str) -> bool,
    gone: &dyn Fn(&str) -> bool,
    now: u64,
) -> (Value, Value) {
    let mut kept = serde_json::Map::new();
    for (replica, record) in records.as_object().into_iter().flatten() {
        if !replica.parse::<u64>().is_ok_and(|number| number < replicas) {
            continue;
        }
        let mut record = record.clone();
        let to = record["to"].as_str().unwrap_or_default().to_string();
        let at = &status["nodes"][replica];
        match record["phase"].as_str() {
            Some("running") => continue,
            Some("completed") => {
                (record["from"], record["phase"], record["at"]) = (at.clone(), "starting".into(), now.into());
                bound[replica] = to.into();
            }
            Some("starting") if !gone(&to) => bound[replica] = to.into(),
            Some("starting" | "failed") => {
                if let Some(from) = record.as_object_mut().and_then(|record| record.remove("from")) {
                    if from.as_str().is_some_and(|from| !gone(from)) {
                        bound[replica] = from;
                    }
                    if record["phase"] == "starting" {
                        record["reason"] = format!("node {to} was lost before it said that the machine runs").into();
                        record["phase"] = "failed".into();
                    }
                }
            }
            _ if at.as_str().is_some_and(ready) => bound[replica] = at.clone(),
            _ => {}
        }
        kept.insert(replica.clone(), record);
    }
    (bound, Value::Object(kept))
}

/// What a drain asks of the VMs on its node (T-1135, slice D; an OS update empties a node by one too): a
/// replica the scheduler takes off a drained node (`bound`: where to) is moved there as it runs, where it
/// can be: a record is made for it in `records`, and it stays where it is till the switch. One that cannot
/// move, or whose move failed lately, is stopped and started again there, as any other replica is; one is
/// not asked for before every node takes the word of the others on it (format 11).
pub(crate) fn drained(
    store: &kith_api::store::Store,
    resource: &kith_api::Resource,
    bound: &mut Value,
    records: &mut Value,
    ready: &dyn Fn(&str) -> bool,
    fit: &crate::sched::Decision,
    now: u64,
) {
    let vms = resource.spec["template"]["vms"].as_array();
    if resource.kind != "Workload" || vms.is_none_or(Vec::is_empty) || !store.fields() {
        return;
    }
    let (key, status) = (resource.key(), resource.status.as_ref().unwrap_or(&Value::Null));
    let draining = |node: &str| {
        let node = store.get(&format!("Node/{node}"));
        node.is_some_and(|node| crate::sched::has_record(&node.spec, kith_sched::DRAIN))
    };
    for (replica, from) in status["nodes"].as_object().into_iter().flatten() {
        let (Ok(number), Some(from)) = (replica.parse::<u32>(), from.as_str()) else {
            continue;
        };
        let Some(to) = bound[replica].as_str().filter(|to| *to != from).map(String::from) else {
            continue;
        };
        let record = &records[replica];
        let lately = record["at"]
            .as_u64()
            .is_some_and(|at| now.saturating_sub(at) <= 2 * Pace::LIVE.cap.as_secs());
        if is_open(record) || lately || !draining(from) || !ready(from) {
            continue;
        }
        // (Another node will do where that one cannot take it as it runs: one with this one's processor.)
        let others = fit
            .nodes
            .iter()
            .map(|node| node.name.clone())
            .filter(|other| *other != to);
        let takes = |to: &String| placement(store, &key, number, to, Some(ready), fit).is_ok();
        if let Some(to) = std::iter::once(to.clone()).chain(others).find(takes) {
            fit.incoming.borrow_mut().insert(format!("{key}#{replica}"), to.clone());
            records[replica] = asked(&to, &resource.spec, now);
            bound[replica] = from.into();
        }
    }
}

/// A new record: replica to be moved to node `to`, of a Workload whose spec is `spec`.
pub(crate) fn asked(to: &str, spec: &Value, now: u64) -> Value {
    serde_json::json!({ "to": to, "phase": "asked", "at": now, "spec": spec })
}

/// The `open` records of the Workload at `key`, checked again (the scheduler runs this every pass): a record fails,
/// with its reason, when the Workload's spec changed since the ask, when its replica can no longer move, when
/// its `to` node is not Ready (`ready`: lost past the grace, or not known), or when it ran past the cap. A failed
/// record stays, with its reason, until a new ask replaces it.
pub(crate) fn recheck(
    store: &kith_api::store::Store,
    key: &str,
    spec: &Value,
    open: Value,
    ready: &dyn Fn(&str) -> bool,
    fit: &crate::sched::Decision,
    now: u64,
) -> Value {
    let mut records = match open {
        Value::Object(records) => records,
        other => return other,
    };
    for (replica, record) in records.iter_mut() {
        // (A template that is another now: there is no machine to give back. The replica is the target's, to be
        // started there as it is asked for, and the record is over.)
        if record["phase"] == "starting" && record["spec"]["template"] != spec["template"] {
            record["phase"] = "running".into();
        }
        // (Once the replica is the target's, that node's word ends the move, or its loss: `switch`.)
        let over = |phase| record["phase"] == phase;
        if !record.is_object() || ["failed", "starting", "running"].into_iter().any(over) {
            continue;
        }
        let Ok(number) = replica.parse::<u32>() else {
            continue;
        };
        let to = record["to"].as_str().unwrap_or_default().to_string();
        let why = if record["phase"] == "completed" {
            // (All of it is there: the switch is what is left, whatever changed since, but to a node that is gone.)
            if ready(&to) {
                continue;
            }
            format!("node {to} was lost before the machine was its own")
        } else if record["spec"] != *spec {
            "the Workload's spec changed".to_string()
        } else if let Err(e) = placement(store, key, number, &to, Some(ready), fit) {
            e.to_string()
        } else if record["at"]
            .as_u64()
            .is_some_and(|at| now.saturating_sub(at) > Pace::LIVE.cap.as_secs())
        {
            "the migration ran past its deadline".to_string()
        } else {
            continue;
        };
        record["phase"] = "failed".into();
        record["reason"] = why.into();
    }
    Value::Object(records)
}

#[cfg(test)]
mod fakes {
    //! A fake QEMU: a QMP socket in a directory of its own, answering what a migration asks, and
    //! (source) sending a payload to the socket it is told to `migrate` to, or (target) listening at
    //! the socket it is told to `migrate-incoming` at and reading what arrives.
    use serde_json::{Value, json};
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const GREETING: &str = r#"{"QMP":{"version":{"qemu":{"major":9,"minor":0,"micro":0}},"capabilities":["oob"]}}"#;

    /// How a source's migration ends.
    #[derive(Clone, Copy)]
    pub enum End {
        Complete,
        /// The stream breaks after a little, and QEMU says it failed with the machine stopped.
        Die,
        /// It never ends: only `migrate_cancel` does.
        Hang,
    }

    #[derive(Clone)]
    pub enum Role {
        Source {
            payload: Vec<u8>,
            end: End,
        },
        Target {
            expect: usize,
        },
        /// A target that is gone once it has read so many bytes.
        Dies {
            after: usize,
        },
    }

    pub struct Sim {
        /// Every command it was given (but the handshake's), in order.
        pub calls: Vec<String>,
        pub running: bool,
        pub state: &'static str,
        pub migration: &'static str,
        pub error: Option<String>,
        pub sent: u64,
        pub received: Vec<u8>,
        /// A command it answers with an error.
        pub refuse: Option<&'static str>,
        /// A command it takes its time (ms) to answer, and has not recorded until then.
        pub slow: Option<(&'static str, u64)>,
        /// Its process has ended: it answers nobody.
        pub gone: bool,
    }

    pub type Machine = Arc<Mutex<Sim>>;

    pub fn machine(running: bool, state: &'static str) -> Machine {
        Arc::new(Mutex::new(Sim {
            calls: Vec::new(),
            running,
            state,
            migration: "none",
            error: None,
            sent: 0,
            received: Vec::new(),
            refuse: None,
            slow: None,
            gone: false,
        }))
    }

    pub fn calls(machine: &Machine) -> Vec<String> {
        machine.lock().unwrap().calls.clone()
    }

    /// A private directory (mode 0700) for a test, removed when dropped.
    pub struct TestDir(PathBuf);

    impl std::ops::Deref for TestDir {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A directory for the test `name`.
    pub fn dir(name: &str) -> TestDir {
        let dir = std::env::temp_dir().join(format!("kithd-vm-migrate-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).unwrap();
        TestDir(dir)
    }

    pub fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    /// Waits (up to 10 s) for `what` to hold.
    pub async fn until(what: &str, mut holds: impl FnMut() -> bool) {
        for _ in 0..500 {
            if holds() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("never: {what}");
    }

    /// Serves `machine` at `dir`/qmp.sock; the socket's path.
    pub fn serve(dir: &Path, machine: Machine, role: Role) -> PathBuf {
        let path = dir.join(crate::vm::CONTROL);
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (machine, role) = (machine.clone(), role.clone());
                std::thread::spawn(move || talk(stream, &machine, &role));
            }
        });
        path
    }

    fn talk(mut stream: UnixStream, machine: &Machine, role: &Role) {
        if machine.lock().unwrap().gone {
            return;
        }
        let _ = writeln!(stream, "{GREETING}");
        let (mut buf, mut chunk) = (Vec::new(), [0u8; 1024]);
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            while let Some(at) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=at).collect();
                let said: Value = serde_json::from_slice(&line).unwrap();
                let command = said["execute"].as_str().unwrap();
                let reply = match command_result(machine, role, command, &said["arguments"]) {
                    Ok(value) => json!({ "return": value, "id": said["id"] }),
                    Err(desc) => json!({ "error": { "class": "GenericError", "desc": desc }, "id": said["id"] }),
                };
                if writeln!(stream, "{reply}").is_err() {
                    return;
                }
            }
        }
    }

    fn command_result(machine: &Machine, role: &Role, command: &str, arguments: &Value) -> Result<Value, String> {
        let slow = machine.lock().unwrap().slow;
        if let Some((slow, ms)) = slow
            && slow == command
        {
            std::thread::sleep(Duration::from_millis(ms)); // (the lock is free: the others are answered)
        }
        let mut sim = machine.lock().unwrap();
        if command != "qmp_capabilities" {
            sim.calls.push(command.to_string());
        }
        if sim.gone {
            return Err("it is gone".into());
        }
        if sim.refuse == Some(command) {
            return Err(format!("{command} refused"));
        }
        let socket = || PathBuf::from(arguments["uri"].as_str().unwrap().strip_prefix("unix:").unwrap());
        match (command, role) {
            ("query-status", _) => Ok(json!({ "running": sim.running, "status": sim.state })),
            // (As QEMU: taken, and it waits on.)
            ("cont", _) if sim.state == "inmigrate" => Ok(json!({})),
            ("quit", _) => {
                (sim.gone, sim.running) = (true, false);
                Ok(json!({}))
            }
            ("cont", _) => {
                (sim.running, sim.state) = (true, "running");
                Ok(json!({}))
            }
            ("migrate_cancel", _) => {
                // (The machine stays stopped: QEMU would start it, and this one makes the caller `cont`.)
                if sim.migration == "active" {
                    sim.migration = "cancelled";
                }
                Ok(json!({}))
            }
            ("query-migrate", _) => {
                let mut said = json!({ "status": sim.migration });
                if sim.migration != "none" {
                    said["ram"] = json!({ "transferred": sim.sent, "remaining": 1, "total": 4 << 20 });
                }
                if let Some(error) = &sim.error {
                    said["error-desc"] = json!(error);
                }
                Ok(if sim.migration == "none" { json!({}) } else { said })
            }
            ("migrate", Role::Source { payload, end }) => {
                sim.migration = "active";
                let (machine, payload, end, socket) = (machine.clone(), payload.clone(), *end, socket());
                std::thread::spawn(move || send(&machine, &payload, end, &socket));
                Ok(json!({}))
            }
            ("migrate-incoming", Role::Dies { after }) => {
                let listener = UnixListener::bind(socket()).map_err(|e| e.to_string())?;
                sim.migration = "active";
                let (machine, after) = (machine.clone(), *after);
                std::thread::spawn(move || dies(&machine, &listener, after));
                Ok(json!({}))
            }
            ("migrate-incoming", Role::Target { expect }) => {
                let listener = UnixListener::bind(socket()).map_err(|e| e.to_string())?;
                sim.migration = "active";
                let (machine, expect) = (machine.clone(), *expect);
                std::thread::spawn(move || receive(&machine, &listener, expect));
                Ok(json!({}))
            }
            _ => Ok(json!({})),
        }
    }

    fn send(machine: &Machine, payload: &[u8], end: End, socket: &Path) {
        let mut stream = UnixStream::connect(socket).unwrap();
        let cut = match end {
            End::Complete => payload.len(),
            End::Die | End::Hang => 1024,
        };
        let _ = stream.write_all(&payload[..cut]);
        match end {
            End::Complete => {
                let mut sim = machine.lock().unwrap();
                (sim.sent, sim.migration, sim.running, sim.state) =
                    (payload.len() as u64, "completed", false, "postmigrate");
            }
            End::Die => {
                drop(stream);
                let mut sim = machine.lock().unwrap();
                (sim.migration, sim.error, sim.running) = ("failed", Some("boom".into()), false);
            }
            End::Hang => {
                while machine.lock().unwrap().migration == "active" {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    fn receive(machine: &Machine, listener: &UnixListener, expect: usize) {
        let Ok((mut stream, _)) = listener.accept() else { return };
        let mut got = Vec::new();
        let _ = stream.read_to_end(&mut got);
        let mut sim = machine.lock().unwrap();
        (sim.migration, sim.state) = match got.len() == expect {
            true => ("completed", "paused"),
            false => ("failed", "inmigrate"),
        };
        sim.received = got;
    }

    /// The target's QEMU that is gone (it cannot load what comes, or was killed) once it has read `after` bytes.
    fn dies(machine: &Machine, listener: &UnixListener, after: usize) {
        let Ok((mut stream, _)) = listener.accept() else { return };
        let _ = stream.read_exact(&mut vec![0; after]);
        let mut sim = machine.lock().unwrap();
        (sim.gone, sim.running) = (true, false);
    }
}

#[cfg(test)]
mod sending {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Several MiB cross unchanged and their end is told; the stream is sent once the target says that it has
    /// the machine, and not before.
    #[tokio::test]
    async fn send_carries_several_mib_unchanged_and_waits_for_the_targets_word() {
        let (mut qemu, a) = tokio::io::duplex(1 << 16);
        let (b, mut target) = tokio::io::duplex(1 << 16);
        let sending = tokio::spawn(send(a, b));
        let memory = fakes::payload(4 << 20);
        let (out, mut got) = (memory.clone(), Vec::new());
        tokio::spawn(async move {
            qemu.write_all(&out).await.unwrap();
            qemu.shutdown().await.unwrap();
        });
        target.read_to_end(&mut got).await.unwrap();
        assert!(got == memory, "the stream is changed");
        sleep(Duration::from_millis(100)).await;
        assert!(!sending.is_finished(), "the target has said nothing yet");
        target.write_all(&[ARRIVED]).await.unwrap();
        timeout(Duration::from_secs(5), sending)
            .await
            .expect("it is sent")
            .unwrap()
            .unwrap();
    }

    /// A target that hangs up on the stream, or after all of it without its word, or that says something else,
    /// has not the machine.
    #[tokio::test]
    async fn send_fails_where_the_target_does_not_say_that_it_has_the_machine() {
        for (reads, says) in [(3, &b""[..]), (1 << 20, b""), (1 << 20, b"-")] {
            let (mut qemu, a) = tokio::io::duplex(1 << 12);
            let (b, mut target) = tokio::io::duplex(1 << 12);
            let sending = tokio::spawn(send(a, b));
            tokio::spawn(async move {
                let _ = qemu.write_all(&fakes::payload(1 << 20)).await;
                let _ = qemu.shutdown().await;
            });
            let mut got = vec![0; reads];
            target.read_exact(&mut got).await.unwrap();
            target.write_all(says).await.unwrap();
            drop(target);
            let ended = timeout(Duration::from_secs(5), sending)
                .await
                .expect("it ends")
                .unwrap();
            assert!(ended.is_err(), "read {reads}, said {says:?}");
        }
    }
}

#[cfg(test)]
mod drive {
    use super::fakes::*;
    use super::*;
    use std::time::Duration;
    use tokio::sync::watch;

    struct Rig {
        a: Machine,
        b: Machine,
        data: Vec<u8>,
        result: Result<u64, String>,
    }

    /// Two fake QEMUs and one migration between them: B's end (`incoming`, `finish`) and A's (`near`) joined
    /// by a pipe where the node hop is.
    async fn migrate(
        name: &str,
        end: End,
        cap_ms: u64,
        cancel_after_ms: Option<u64>,
        tweak: impl FnOnce(&mut Sim),
    ) -> Rig {
        migrate_into(None, name, end, cap_ms, cancel_after_ms, tweak).await
    }

    /// The same, with another stand-in for B than the one that takes all of it.
    async fn migrate_into(
        into: Option<Role>,
        name: &str,
        end: End,
        cap_ms: u64,
        cancel_after_ms: Option<u64>,
        tweak: impl FnOnce(&mut Sim),
    ) -> Rig {
        let data = payload(3 << 20);
        let (a_dir, b_dir) = (dir(&format!("{name}-a")), dir(&format!("{name}-b")));
        let (a, b) = (machine(true, "running"), machine(false, "inmigrate"));
        tweak(&mut a.lock().unwrap());
        let a_qmp = serve(
            &a_dir,
            a.clone(),
            Role::Source {
                payload: data.clone(),
                end,
            },
        );
        let b_qmp = serve(&b_dir, b.clone(), into.unwrap_or(Role::Target { expect: data.len() }));
        let pace = Pace {
            tick: Duration::from_millis(20),
            cap: Duration::from_millis(cap_ms),
            end: Duration::from_millis(500),
        };
        let (qemu, _busy) = incoming(&b_qmp, Busy::take(&b_qmp).unwrap()).await.unwrap();
        let (near_end, far_end) = tokio::io::duplex(1 << 16);
        let (_stop, stop_rx) = watch::channel(false);
        let b_side = tokio::spawn(finish(b_qmp, qemu, async move { Ok(far_end) }, pace, stop_rx));
        let (cancel, cancel_rx) = watch::channel(false);
        if let Some(ms) = cancel_after_ms {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                cancel.send(true).unwrap();
            });
        } else {
            std::mem::forget(cancel);
        }
        let busy = Busy::take(&a_qmp).unwrap();
        let result = near(&a_qmp, &a_dir.join("out.sock"), near_end, pace, cancel_rx, busy).await;
        tokio::time::timeout(Duration::from_secs(10), b_side)
            .await
            .expect("B's end finished")
            .unwrap();
        Rig { a, b, data, result }
    }

    fn has(calls: &[String], command: &str) -> bool {
        calls.iter().any(|call| call == command)
    }

    /// The whole of it: B told to listen, A told to send, the capabilities and the downtime set, the progress
    /// read until completed, and the bytes of A's memory arrive at B as they left.
    #[tokio::test]
    async fn drive_moves_a_machine_from_one_fake_qemu_to_another() {
        let rig = migrate("done", End::Complete, 10_000, None, |_| {}).await;
        assert_eq!(rig.result, Ok(rig.data.len() as u64));
        let (a, b) = (calls(&rig.a), calls(&rig.b));
        for command in [
            "query-status",
            "migrate-set-capabilities",
            "migrate-set-parameters",
            "migrate",
            "query-migrate",
        ] {
            assert!(has(&a, command), "A was not told {command}: {a:?}");
        }
        assert!(has(&b, "migrate-incoming"), "{b:?}");
        assert!(
            rig.b.lock().unwrap().received == rig.data,
            "B got other bytes than A sent"
        );
        // Nothing is undone: A is left as the migration made it (stopped), for the cutover; B is not quit.
        assert!(!has(&a, "migrate_cancel") && !has(&a, "cont"), "{a:?}");
        assert!(!has(&b, "quit"), "{b:?}");
    }

    /// What a failed, cancelled or capped migration leaves: A running (`cont`, after a cancel), B quit.
    fn resumed(rig: &Rig) {
        let (a, b) = (calls(&rig.a), calls(&rig.b));
        assert!(has(&a, "migrate_cancel") && has(&a, "cont"), "A was not resumed: {a:?}");
        assert!(rig.a.lock().unwrap().running);
        assert!(has(&b, "quit"), "B was not quit: {b:?}");
    }

    /// A target whose QEMU is gone before, during or right after the last bytes: A says completed all the same
    /// (they were in the socket), and the move fails, for the target never said that it has the machine.
    #[tokio::test]
    async fn drive_a_target_that_dies_at_any_byte_resumes_a() {
        let all = 3 << 20;
        for after in [0, all / 2, all - 1, all] {
            let into = Some(Role::Dies { after });
            let rig = migrate_into(into, &format!("dies{after}"), End::Complete, 10_000, None, |_| {}).await;
            assert!(rig.result.is_err(), "gone after {after} bytes: {:?}", rig.result);
            let a = calls(&rig.a);
            assert!(has(&a, "cont") && rig.a.lock().unwrap().running, "{after}: {a:?}");
            assert!(!rig.b.lock().unwrap().running);
        }
    }

    /// The source that is gone before it hears the word: it would run on, so B is quit, with all of it there.
    #[tokio::test]
    async fn drive_a_source_that_is_gone_before_the_word_leaves_no_copy() {
        let b_dir = dir("unheard");
        let (b, data) = (machine(false, "inmigrate"), payload(1 << 20));
        let b_qmp = serve(&b_dir, b.clone(), Role::Target { expect: data.len() });
        let pace = Pace {
            tick: Duration::from_millis(20),
            cap: Duration::from_secs(10),
            end: Duration::from_millis(500),
        };
        let (qemu, _busy) = incoming(&b_qmp, Busy::take(&b_qmp).unwrap()).await.unwrap();
        let (mut near_end, far_end) = tokio::io::duplex(1 << 16);
        let (_stop, stop_rx) = watch::channel(false);
        let b_side = tokio::spawn(finish(b_qmp, qemu, async move { Ok(far_end) }, pace, stop_rx));
        near_end.write_all(&data).await.unwrap();
        drop(near_end);
        b_side.await.unwrap();
        assert_eq!(b.lock().unwrap().migration, "completed");
        assert!(has(&calls(&b), "quit"), "{:?}", calls(&b));
    }

    #[tokio::test]
    async fn drive_a_failed_migration_resumes_a_and_quits_b() {
        let rig = migrate("failed", End::Die, 10_000, None, |_| {}).await;
        assert!(
            rig.result.as_ref().is_err_and(|why| why.contains("boom")),
            "{:?}",
            rig.result
        );
        resumed(&rig);
    }

    #[tokio::test]
    async fn drive_a_cancelled_migration_resumes_a_and_quits_b() {
        let rig = migrate("cancelled", End::Hang, 10_000, Some(200), |_| {}).await;
        assert!(
            rig.result.as_ref().is_err_and(|why| why.contains("cancelled")),
            "{:?}",
            rig.result
        );
        resumed(&rig);
    }

    #[tokio::test]
    async fn drive_a_migration_past_its_cap_resumes_a_and_quits_b() {
        let rig = migrate("capped", End::Hang, 300, None, |_| {}).await;
        assert!(
            rig.result.as_ref().is_err_and(|why| why.contains("not finished")),
            "{:?}",
            rig.result
        );
        resumed(&rig);
    }

    /// A says completed once its last bytes are in the socket; a hop that breaks over them leaves A paused and B
    /// without its tail, so the move fails and A is resumed.
    #[tokio::test]
    async fn drive_a_stream_that_breaks_after_a_completed_resumes_a() {
        let a_dir = dir("broken");
        let a = machine(true, "running");
        let role = Role::Source {
            payload: payload(1 << 20),
            end: End::Complete,
        };
        let a_qmp = serve(&a_dir, a.clone(), role);
        let (near_end, far_end) = tokio::io::duplex(1 << 16);
        drop(far_end); // (the far end is gone: what is written to it is an error)
        let (_cancel, cancel_rx) = watch::channel(false);
        let pace = Pace {
            tick: Duration::from_millis(20),
            cap: Duration::from_secs(10),
            end: Duration::from_millis(200),
        };
        let busy = Busy::take(&a_qmp).unwrap();
        let result = near(&a_qmp, &a_dir.join("out.sock"), near_end, pace, cancel_rx, busy).await;
        assert!(result.as_ref().is_err_and(|why| why.contains("stream")), "{result:?}");
        let calls = calls(&a);
        assert!(has(&calls, "cont"), "A was not resumed: {calls:?}");
        assert!(a.lock().unwrap().running);
    }

    /// A `near` the caller gives up on (its future dropped mid-migration) still cancels the migration and resumes A,
    /// and the machine stays `Busy` until that is done: a second migration cannot start into the old one's cleanup.
    #[tokio::test]
    async fn drive_a_dropped_move_resumes_a_and_holds_the_machine_until_it_has() {
        let a_dir = dir("undo");
        let a = machine(true, "running");
        let role = Role::Source {
            payload: payload(1 << 20),
            end: End::Hang,
        };
        let a_qmp = serve(&a_dir, a.clone(), role);
        let (near_end, _far_end) = tokio::io::duplex(1 << 16);
        let (_cancel, cancel_rx) = watch::channel(false);
        let pace = Pace {
            tick: Duration::from_millis(20),
            cap: Duration::from_secs(60),
            end: Duration::from_millis(200),
        };
        let busy = Busy::take(&a_qmp).unwrap();
        let out = a_dir.join("out.sock");
        let moving = near(&a_qmp, &out, near_end, pace, cancel_rx, busy);
        let gone = tokio::time::timeout(Duration::from_millis(200), moving).await;
        assert!(gone.is_err(), "the migration was to hang");
        // (Nothing has yielded since the drop: the cleanup is queued, not done.)
        assert!(
            Busy::take(&a_qmp).is_none(),
            "the machine was let go before its cleanup"
        );
        until("A is resumed", || {
            let calls = calls(&a);
            has(&calls, "migrate_cancel") && has(&calls, "cont")
        })
        .await;
        assert!(a.lock().unwrap().running);
        until("the machine is free", || Busy::take(&a_qmp).is_some()).await;
    }

    /// An `incoming` the caller gives up on while QEMU is still being told to listen quits that QEMU, and holds the
    /// machine `Busy` until it has.
    #[tokio::test]
    async fn drive_a_dropped_incoming_quits_b_and_holds_the_machine_until_it_has() {
        let b_dir = dir("quit-on-drop");
        let b = machine(false, "inmigrate");
        b.lock().unwrap().slow = Some(("migrate-incoming", 1000));
        let b_qmp = serve(&b_dir, b.clone(), Role::Target { expect: 1 << 30 });
        let busy = Busy::take(&b_qmp).unwrap();
        let listening = tokio::time::timeout(Duration::from_millis(300), incoming(&b_qmp, busy)).await;
        assert!(listening.is_err(), "the listen was to be slow");
        assert!(
            Busy::take(&b_qmp).is_none(),
            "the machine was let go before its cleanup"
        );
        until("B is quit", || has(&calls(&b), "quit")).await;
        until("the machine is free", || Busy::take(&b_qmp).is_some()).await;
    }

    /// A that refuses `migrate` fails the move, and a machine that was not running is not started by it.
    #[tokio::test]
    async fn drive_a_machine_that_was_stopped_stays_stopped_when_the_move_fails() {
        let rig = migrate("stopped", End::Complete, 10_000, None, |a| {
            (a.running, a.state, a.refuse) = (false, "paused", Some("migrate"));
        })
        .await;
        assert!(
            rig.result.as_ref().is_err_and(|why| why.contains("refused")),
            "{:?}",
            rig.result
        );
        let (a, b) = (calls(&rig.a), calls(&rig.b));
        assert!(!has(&a, "cont") && !rig.a.lock().unwrap().running, "{a:?}");
        assert!(has(&b, "quit"), "{b:?}");
    }
}

/// The target's end of the switch: its machine, started paused, is started once the replica is its own.
#[cfg(test)]
mod switch {
    use super::fakes::*;
    use super::*;
    use crate::api::run::tests::World;

    /// (No process has it: nothing is killed by it.)
    const NOBODY: i32 = i32::MAX;

    /// A machine that waits for its cutover (the marker in its directory) is told `cont` and stops waiting: it
    /// runs, and a pass after that asks it nothing. One that cannot be started keeps waiting, for the next pass.
    #[tokio::test]
    async fn migrate_switch_starts_the_paused_target_once_and_stops_waiting() {
        let world = World::new("cut").await;
        let (state, owner) = (dir("cut"), "Workload/default/vm");
        let machine_dir = incoming_dir(&state, owner, 0).unwrap();
        let cutover = || super::cutover(world.b.clone(), owner.into(), 0, machine_dir.clone(), NOBODY);
        let b = machine(false, "paused");
        serve(&machine_dir, b.clone(), Role::Target { expect: 0 });
        wait_for_cutover(&machine_dir, true).unwrap();
        assert!(awaits_cutover(&state, owner, 0));
        assert!(
            !awaits_cutover(&state, owner, 1),
            "another replica's directory has no marker"
        );

        b.lock().unwrap().refuse = Some("cont");
        cutover().await;
        assert!(
            awaits_cutover(&state, owner, 0),
            "a cont that was refused is tried again"
        );
        assert!(!b.lock().unwrap().running);

        b.lock().unwrap().refuse = None;
        cutover().await;
        assert!(b.lock().unwrap().running, "the target was not started");
        assert!(!awaits_cutover(&state, owner, 0));
        let told = calls(&b).len();
        // (No marker, no pass's call: `awaits_cutover` is what the controller asks first.)
        wait_for_cutover(&machine_dir, false).unwrap();
        assert_eq!(calls(&b).len(), told);
    }

    /// A machine a migration is still going into (its `Busy` held) is not started under it. One that got
    /// nothing takes `cont` and waits on: it is quit, not taken for one that runs.
    #[tokio::test]
    async fn migrate_switch_leaves_a_machine_that_is_being_migrated_into() {
        let world = World::new("cutb").await;
        let (state, owner) = (dir("cutb"), "Workload/default/vm");
        let machine_dir = incoming_dir(&state, owner, 0).unwrap();
        let cutover = || super::cutover(world.b.clone(), owner.into(), 0, machine_dir.clone(), NOBODY);
        let b = machine(false, "inmigrate");
        let qmp = serve(&machine_dir, b.clone(), Role::Target { expect: 0 });
        wait_for_cutover(&machine_dir, true).unwrap();
        let busy = Busy::take(&qmp).unwrap();
        cutover().await;
        assert!(!has(&b, "cont") && awaits_cutover(&state, owner, 0));
        drop(busy);
        cutover().await;
        assert!(has(&b, "quit") && !b.lock().unwrap().running);
        assert!(awaits_cutover(&state, owner, 0), "it never ran");
    }

    fn has(machine: &Machine, command: &str) -> bool {
        calls(machine).iter().any(|call| call == command)
    }
}

/// Two real QEMUs, small and without a guest to speak of. Skipped without QEMU, or where a socket's path is too long.
#[cfg(test)]
mod real {
    use super::fakes::dir;
    use super::*;
    use std::process::{Child, Command, Stdio};

    struct Qemu(Child);
    impl Drop for Qemu {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start(dir: &Path, incoming: bool, more: &[&str]) -> Option<Qemu> {
        let words = "qemu-system-x86_64 -nodefaults -no-user-config -display none -m 32 -accel kvm -accel tcg";
        let mut line: Vec<String> = words.split(' ').chain(more.iter().copied()).map(String::from).collect();
        crate::vm::control(&mut line, &dir.join(crate::vm::CONTROL), incoming).unwrap();
        let mut command = Command::new(&line[0]);
        let command = command.args(&line[1..]).stdin(Stdio::null()).stdout(Stdio::null());
        match command.stderr(Stdio::null()).spawn() {
            Ok(child) if dir.as_os_str().len() + 20 < PATH_MAX => Some(Qemu(child)),
            _ => {
                println!("skipped: qemu-system-x86_64 is not on this machine, or TMPDIR is too long");
                None
            }
        }
    }

    /// Two ends of a hop with a network between: what one end sent is on its way, whatever became of the other,
    /// and only its end is told back.
    fn wire() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        let (near, here) = tokio::io::duplex(1 << 16);
        let (there, far) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let ((mut from, mut back), (mut answer, mut to)) = (tokio::io::split(here), tokio::io::split(there));
            let out = async {
                let _ = tokio::io::copy(&mut from, &mut to).await;
                let _ = to.shutdown().await;
                let _ = tokio::io::copy(&mut from, &mut tokio::io::sink()).await;
            };
            let home = async {
                let _ = tokio::io::copy(&mut answer, &mut back).await;
                let _ = back.shutdown().await;
            };
            tokio::join!(out, home);
        });
        (near, far)
    }

    /// A target that lacks a device of the source's reads all of the stream and ends on the last of it. The
    /// source's QEMU says `completed` all the same; the move does not, and the source runs on. The same move to
    /// one that has the device arrives, and runs once it is told to; one that waits for a stream does not.
    #[tokio::test]
    async fn a_real_target_that_cannot_load_the_machine_leaves_the_source_running() {
        let pace = Pace {
            tick: Duration::from_millis(50),
            cap: Duration::from_secs(60),
            end: Duration::from_secs(5),
        };
        let device = ["-device", "virtio-rng-pci"];
        for (name, has, arrives) in [("lacks", &device[..0], false), ("has", &device[..], true)] {
            let (a_dir, b_dir) = (dir(&format!("ra-{name}")), dir(&format!("rb-{name}")));
            let (Some(_a), Some(mut b)) = (start(&a_dir, false, &device), start(&b_dir, true, has)) else {
                return;
            };
            let (a_qmp, b_qmp) = (a_dir.join(crate::vm::CONTROL), b_dir.join(crate::vm::CONTROL));
            // (A real QEMU takes `cont` while it waits, and waits on.)
            let waits = ask(&b_qmp, |qmp| qmp.cont().and_then(|()| qmp.status())).await.unwrap();
            assert_eq!((waits.running, waits.state.as_str()), (false, "inmigrate"));
            assert!(ask(&a_qmp, |qmp| qmp.status()).await.unwrap().running);
            let (qemu, _busy) = incoming(&b_qmp, Busy::take(&b_qmp).unwrap()).await.unwrap();
            let (near_end, far_end) = wire();
            let (_stop, stop_rx) = watch::channel(false);
            let target = tokio::spawn(finish(b_qmp.clone(), qemu, async move { Ok(far_end) }, pace, stop_rx));
            let (_cancel, cancel) = watch::channel(false);
            let busy = Busy::take(&a_qmp).unwrap();
            let moved = near(&a_qmp, &a_dir.join(OUT), near_end, pace, cancel, busy).await;
            target.await.unwrap();
            assert_eq!(moved.is_ok(), arrives, "{name}: {moved:?}");
            let heard = moved.err().is_none_or(|why| why.contains("did not say that it has"));
            assert!(heard, "{name}: its end is noticed, not waited out");
            assert_eq!(
                ask(&a_qmp, |qmp| qmp.status()).await.unwrap().running,
                !arrives,
                "{name}"
            );
            if arrives {
                let runs = ask(&b_qmp, |qmp| qmp.cont().and_then(|()| qmp.status())).await.unwrap();
                assert!(runs.running, "{runs:?}");
            } else {
                assert!(!b.0.wait().unwrap().success(), "it could not load it");
            }
        }
    }
}

/// Whole moves between two kithds, each with a store of its own here: what the leader does (`sched::plan`), what
/// each node says of a move (through its own checked write) and what its controller does each pass (`tend`).
#[cfg(test)]
mod moves {
    use super::fakes::*;
    use super::*;
    use crate::api::run::tests::World;
    use kith_store::openraft::BasicNode;
    use serde_json::json;
    use std::collections::BTreeMap;

    const VM: &str = "Workload/default/vm";
    const LEN: usize = 2 << 20;

    struct Move {
        world: World,
        a: Machine,
        b: Machine,
        /// How often the leader was asked: each time the other node's store is the leader's.
        rounds: usize,
    }

    fn state(shared: &Shared) -> &Path {
        shared.logs.parent().unwrap()
    }

    impl Move {
        /// VM runs on a, and is asked to go to b, whose QEMU is as `into` has it.
        async fn new(tag: &str, into: Role) -> Move {
            let world = World::new(tag).await;
            let text = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: vm }\nspec:\n  template:\n    \
                        vms: [{ name: machine, memory: 1Gi, disks: [{ path: /srv/os.img, readOnly: true }] }]\n";
            for shared in [&world.a, &world.b] {
                let id = shared.raft.metrics().borrow().id;
                let one = BTreeMap::from([(id, BasicNode::new(""))]);
                shared.raft.initialize(one).await.unwrap();
                let leads = shared.raft.wait(Some(Duration::from_secs(20)));
                leads.current_leader(id, "leads").await.unwrap();
                let mut state = shared.store.lock().unwrap();
                state.store.mark_fields();
                let vm = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
                state.store.apply(vm).unwrap();
                for node in ["Node/a", "Node/b"] {
                    if state.store.get(node).is_none() {
                        let name = node.trim_start_matches("Node/");
                        let text =
                            format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{}}\n");
                        let node = kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap();
                        state.store.apply(node).unwrap();
                    }
                    let mut status = state.store.get(node).unwrap().status.clone().unwrap_or(json!({}));
                    status["vms"] = json!({ "cpu": "1f", "qemu": "9.1.0" });
                    state.store.set_status(node, Some(status)).unwrap();
                }
            }
            let (a, b) = (machine(true, "running"), machine(false, "inmigrate"));
            let source = Role::Source {
                payload: payload(LEN),
                end: End::Complete,
            };
            serve(&incoming_dir(state(&world.a), VM, 0).unwrap(), a.clone(), source);
            let waits = incoming_dir(state(&world.b), VM, 0).unwrap();
            serve(&waits, b.clone(), into);
            wait_for_cutover(&waits, true).unwrap();
            let spec = world.a.store.lock().unwrap().store.get(VM).unwrap().spec.clone();
            let ask = json!({ "0": asked("b", &spec, now_secs()) });
            let mv = Move { world, a, b, rounds: 0 };
            mv.both(json!({ "nodes": { "0": "a" }, RECORDS: ask }));
            mv
        }

        fn status(&self, shared: &Arc<Shared>) -> Value {
            let state = shared.store.lock().unwrap();
            state.store.get(VM).unwrap().status.clone().unwrap()
        }

        fn both(&self, status: Value) {
            for shared in [&self.world.a, &self.world.b] {
                let mut state = shared.store.lock().unwrap();
                state.store.set_status(VM, Some(status.clone())).unwrap();
            }
            self.one_runs();
        }

        fn one_runs(&self) {
            let runs = [&self.a, &self.b].map(|machine| machine.lock().unwrap().running);
            assert_ne!(runs, [true, true], "two run");
        }

        fn phase(&self, shared: &Arc<Shared>) -> String {
            phase_of(shared, VM, 0).unwrap_or_default()
        }

        /// The controller's pass on `shared`'s node: its QEMU is there unless it is gone, and one that is gone
        /// is not started. What it says is then in the other's store too.
        async fn pass(&self, shared: &Arc<Shared>, until_phase: &str) {
            let on_a = Arc::ptr_eq(shared, &self.world.a);
            let machine = if on_a { &self.a } else { &self.b };
            let part = part(&self.status(shared), 0, if on_a { "a" } else { "b" });
            let gone = machine.lock().unwrap().gone;
            tend(shared, VM, 0, part, (!gone).then_some(i32::MAX), gone);
            until(until_phase, || self.phase(shared) == until_phase).await;
            self.both(self.status(shared));
        }

        /// The source's driver, from its first word to its last.
        async fn drive(&self) {
            drive_out(self.world.a.clone(), VM.into(), 0).await;
            self.both(self.status(&self.world.a));
        }

        /// A round of the leader, another node each time (a new one goes on from the store alone), after a report
        /// of each node (which takes nothing of the move away). `lost`: not heard from for longer than the grace.
        fn lead(&mut self, lost: &[&str]) -> Value {
            let shared = [&self.world.a, &self.world.b][self.rounds % 2].clone();
            self.rounds += 1;
            let grace = Duration::from_secs(300);
            let seen = |node: &str| {
                let gone = lost.contains(&node).then_some(grace * 2);
                (Some((4.0, 8e9)), gone)
            };
            let mut state = shared.store.lock().unwrap();
            for node in ["a", "b"] {
                let statuses = vec![(VM.to_string(), Some(json!({ "replicas": 1, "containers": [] })))];
                let node = node.to_string();
                kith_store::run(&mut state.store, kith_store::Command::Report { node, statuses }).unwrap();
            }
            let ((statuses, _), _) = crate::sched::plan(&state.store, &seen, grace);
            kith_store::run(&mut state.store, kith_store::Command::Patch { statuses }).unwrap();
            drop(state);
            let status = self.status(&shared);
            self.both(status.clone());
            status
        }

        /// The move up to where the target has all of it, and the leader has switched.
        async fn arrived(&mut self) {
            self.pass(&self.world.b, "listening").await;
            assert_eq!(self.lead(&[])["nodes"]["0"], "a");
            self.drive().await;
            assert_eq!(self.phase(&self.world.a), "completed");
            assert!(!self.a.lock().unwrap().running && !self.b.lock().unwrap().running);
            let status = self.lead(&[]);
            assert_eq!(status["nodes"]["0"], "b", "{status}");
            assert_eq!(status[RECORDS]["0"]["phase"], "starting", "{status}");
            assert_eq!(
                part(&status, 0, "a"),
                Some(Part::Source),
                "a keeps what it has: {status}"
            );
        }

        /// The replica is a's again: its record says why, b has no part in it, and the machine goes on.
        async fn a_goes_on(&mut self, lost: &[&str], why: &str) {
            let status = self.lead(lost);
            assert_eq!(status["nodes"]["0"], "a", "{status}");
            let record = &status[RECORDS]["0"];
            assert_eq!(
                (&record["phase"], &record["from"]),
                (&json!("failed"), &Value::Null),
                "{status}"
            );
            assert!(record["reason"].as_str().unwrap().contains(why), "{status}");
            assert_eq!((part(&status, 0, "a"), part(&status, 0, "b")), (None, None));
            self.b.lock().unwrap().running = false; // (Not b's to run: its unit is stopped.)
            self.pass(&self.world.a, "failed").await;
            until("a goes on", || self.a.lock().unwrap().running).await;
            self.one_runs();
            assert_eq!(self.lead(lost)["nodes"]["0"], "a", "and stays");
        }
    }

    #[tokio::test]
    async fn move_ends_once_the_target_says_that_the_machine_runs() {
        let mut mv = Move::new("mv-good", Role::Target { expect: LEN }).await;
        mv.arrived().await;
        assert_eq!(mv.lead(&[])["nodes"]["0"], "b", "a round more changes nothing");
        // (The source is asked nothing: it has the machine, stopped, till the end.)
        tend(&mv.world.a, VM, 0, Some(Part::Source), Some(i32::MAX), false);
        mv.pass(&mv.world.b, "running").await;
        assert!(mv.b.lock().unwrap().running && !mv.a.lock().unwrap().running);
        until("it waits no more", || !awaits_cutover(state(&mv.world.b), VM, 0)).await;
        let status = mv.lead(&[]);
        assert_eq!((&status["nodes"]["0"], &status[RECORDS]), (&json!("b"), &json!({})));
        assert_eq!(part(&status, 0, "a"), None, "a's is stopped now");
    }

    /// The target's QEMU is gone before it reads anything, in the middle, and right after the last byte.
    #[tokio::test]
    async fn move_whose_target_dies_during_the_stream_leaves_the_source_running() {
        for after in [0, LEN / 2, LEN] {
            let mut mv = Move::new(&format!("mv-{after}"), Role::Dies { after }).await;
            mv.pass(&mv.world.b, "listening").await;
            mv.drive().await;
            assert_eq!(mv.phase(&mv.world.a), "failed", "gone after {after}");
            assert!(mv.a.lock().unwrap().running, "gone after {after}");
            mv.a_goes_on(&[], "").await;
        }
    }

    /// The target's QEMU is gone once all of it was there: before the leader's switch, and after it.
    #[tokio::test]
    async fn move_whose_target_dies_after_the_stream_gives_the_machine_back() {
        let mut mv = Move::new("mv-early", Role::Target { expect: LEN }).await;
        mv.pass(&mv.world.b, "listening").await;
        mv.drive().await;
        mv.b.lock().unwrap().gone = true;
        mv.pass(&mv.world.b, "failed").await;
        mv.a_goes_on(&[], "ended while it moved").await;

        let mut mv = Move::new("mv-late", Role::Target { expect: LEN }).await;
        mv.arrived().await;
        mv.b.lock().unwrap().gone = true;
        mv.pass(&mv.world.b, "failed").await;
        mv.a_goes_on(&[], "ended while it moved").await;
    }

    /// One that has nothing takes `cont` and waits on: it does not run, is quit, and the source goes on.
    #[tokio::test]
    async fn move_whose_target_waits_after_cont_gives_the_machine_back() {
        let mut mv = Move::new("mv-waits", Role::Target { expect: LEN }).await;
        mv.arrived().await;
        mv.b.lock().unwrap().state = "inmigrate";
        let part = part(&mv.status(&mv.world.b), 0, "b");
        assert_eq!(part, Some(Part::Starting));
        tend(&mv.world.b, VM, 0, part, Some(i32::MAX), false);
        until("it is quit", || mv.b.lock().unwrap().gone).await;
        assert_eq!(mv.phase(&mv.world.b), "starting", "it said nothing of running");
        mv.pass(&mv.world.b, "failed").await;
        mv.a_goes_on(&[], "ended while it moved").await;
    }

    /// The Workload is changed while its machine is about to run on the target: another template leaves nothing to
    /// give back, so the record is over and the replica the target's; more replicas of the same change nothing.
    #[tokio::test]
    async fn move_of_a_template_that_changed_at_its_end_is_over_at_the_target() {
        let mut mv = Move::new("mv-changed", Role::Target { expect: LEN }).await;
        mv.arrived().await;
        let change = |mv: &Move, change: &dyn Fn(&mut Value)| {
            for shared in [&mv.world.a, &mv.world.b] {
                let mut state = shared.store.lock().unwrap();
                let mut vm = state.store.get(VM).unwrap().clone();
                change(&mut vm.spec);
                state.store.apply(vm).unwrap();
            }
        };
        change(&mv, &|spec| spec["replicas"] = 2.into());
        let status = mv.lead(&[]);
        assert_eq!(status[RECORDS]["0"]["phase"], "starting", "{status}");
        change(&mv, &|spec| {
            spec["template"] = json!({ "containers": [{ "name": "c", "image": "example.org/c" }] });
        });
        let status = mv.lead(&[]);
        assert_eq!(
            (&status["nodes"]["0"], &status[RECORDS]),
            (&json!("b"), &json!({})),
            "{status}"
        );
        assert_eq!((part(&status, 0, "a"), part(&status, 0, "b")), (None, None));
    }

    /// The target's node is lost with the machine not said to run: the source has it again. The source's is
    /// lost instead: the target goes on.
    #[tokio::test]
    async fn move_goes_on_with_whichever_node_is_left() {
        let mut mv = Move::new("mv-lost-b", Role::Target { expect: LEN }).await;
        mv.arrived().await;
        mv.a_goes_on(&["b"], "node b was lost").await;

        let mut mv = Move::new("mv-lost-a", Role::Target { expect: LEN }).await;
        mv.arrived().await;
        assert_eq!(mv.lead(&["a"])["nodes"]["0"], "b");
        mv.pass(&mv.world.b, "running").await;
        assert_eq!(mv.lead(&["a"])["nodes"]["0"], "b");
        assert!(mv.b.lock().unwrap().running);
    }

    /// The source's QEMU is gone in the middle: no driver says so any more, its node does, and the replica
    /// stays that node's, to be started anew. Lost with its node, it is another's.
    #[tokio::test]
    async fn move_whose_source_dies_is_over_and_the_replica_is_started_anew() {
        let mut mv = Move::new("mv-source", Role::Target { expect: LEN }).await;
        mv.pass(&mv.world.b, "listening").await;
        let mut status = mv.status(&mv.world.a);
        status[RECORDS]["0"]["phase"] = "streaming".into();
        mv.both(status);
        {
            let mut a = mv.a.lock().unwrap();
            (a.gone, a.running) = (true, false);
        }
        mv.pass(&mv.world.a, "failed").await;
        let status = mv.lead(&[]);
        assert_eq!(status["nodes"]["0"], "a", "{status}");
        assert_eq!((part(&status, 0, "a"), part(&status, 0, "b")), (None, None));
        assert_eq!(mv.lead(&["a"])["nodes"]["0"], "b");
    }

    /// A target whose monitor answers nobody after it arrived is killed once it had its time: its end is what
    /// gives the machine back, so that it cannot run beside the source.
    #[tokio::test]
    async fn move_whose_target_cannot_be_asked_is_ended_in_time() {
        let mut mv = Move::new("mv-stuck", Role::Target { expect: LEN }).await;
        mv.arrived().await;
        mv.b.lock().unwrap().refuse = Some("query-status");
        let mut qemu = std::process::Command::new("sleep").arg("600").spawn().unwrap();
        let (dir, pid) = (own_dir(state(&mv.world.b), VM, 0), qemu.id() as i32);
        let cutover = || cutover(mv.world.b.clone(), VM.into(), 0, dir.clone(), pid);
        cutover().await;
        assert!(qemu.try_wait().unwrap().is_none(), "it has its time");
        let mut status = mv.status(&mv.world.b);
        status[RECORDS]["0"]["at"] = (now_secs() - STUCK - 5).into();
        mv.both(status);
        cutover().await;
        assert!(!qemu.wait().unwrap().success());
    }
}

#[cfg(test)]
mod hop {
    use super::fakes::*;
    use super::{hop, migrate_out, placed_on, said};
    use crate::access::Caller;
    use crate::api::run::tests::World;
    use crate::pod_exec::{self, Spec};
    use crate::view::Upstream;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;

    /// The private directory of replica 0 of Workload `owner` in `default` on `shared`'s node.
    fn replica(shared: &crate::Shared, owner: &str) -> std::path::PathBuf {
        let state = shared.logs.parent().unwrap();
        let id = crate::controller::pod_of(&format!("Workload/default/{owner}"), 0);
        let dir = state.join(crate::files::REPLICAS).join(id);
        std::fs::create_dir_all(&dir).unwrap();
        for dir in [dir.parent().unwrap(), &dir] {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        }
        dir
    }

    /// B's store has Workload `owner` of `default` with its replica 0 placed on `node`.
    fn place(world: &World, owner: &str, node: &str) {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{name: {owner}, namespace: default}}\nspec: {{template: {{containers: [{{name: c, image: i}}]}}}}\n"
        );
        let resource = kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap();
        let mut state = world.b.store.lock().unwrap();
        state.store.apply(resource).unwrap();
        let status = serde_json::json!({"nodes": {"0": node}});
        state
            .store
            .set_status(&format!("Workload/default/{owner}"), Some(status))
            .unwrap();
    }

    /// The placement gate's status for a hop from `from` into `pod`, as `receive` answers it before any socket is touched.
    fn gate_status(world: &World, from: &str, pod: &str) -> axum::http::StatusCode {
        placed_on(&world.b, from, "default", pod).unwrap_err().0
    }

    fn b_of(world: &World) -> Upstream {
        let state = world.a.store.lock().unwrap();
        Upstream::of(state.store.get("Node/b").unwrap()).unwrap()
    }

    async fn ask(world: &World, namespace: &str, pod: &str) -> Result<reqwest::Upgraded, String> {
        let a = Caller::Node("a".into());
        pod_exec::send(&world.a, &a, namespace, pod, Spec::Migrate, "b", &b_of(world))
            .await
            .map_err(|failed| failed.message)
    }

    /// The status the target answers a hop from `from` into `pod` (of `default`) with: `hop` is the wire's answer.
    async fn hop_status(world: &World, from: &str, pod: &str) -> axum::http::StatusCode {
        let mut request = axum::http::Request::new(());
        let upgrade = hyper::upgrade::on(&mut request);
        hop(&world.b, from, "default", pod, upgrade).await.status()
    }

    /// A node's hop reaches the incoming socket of a VM replica waiting for its migration, B's QEMU is told to
    /// listen, and the stream written at A's end arrives there as it was written.
    #[tokio::test]
    async fn hop_carries_a_migration_stream_to_a_vm_replicas_incoming_socket() {
        let world = World::new("migrate-hop").await;
        place(&world, "vm", "a");
        let data = payload(2 << 20);
        let b = machine(false, "inmigrate");
        serve(&replica(&world.b, "vm"), b.clone(), Role::Target { expect: data.len() });
        let mut far = ask(&world, "default", "vm-0").await.expect("the hop is let through");
        far.write_all(&data).await.unwrap();
        far.shutdown().await.unwrap();
        until("B has the stream", || b.lock().unwrap().migration == "completed").await;
        assert!(b.lock().unwrap().received == data, "B got other bytes");
        assert!(calls(&b).contains(&"migrate-incoming".to_string()));
        let entries = world.b.audit.tail(10).unwrap();
        let entry = entries
            .iter()
            .find(|entry| entry["verb"] == "migrate")
            .expect("audited");
        assert_eq!(entry["who"], "node a");
        assert_eq!(entry["ok"], true);
    }

    /// A record with its phase said: `to`, `at` and `spec` kept, `reason` only once failed.
    #[test]
    fn migrate_says_a_phase_with_its_reason_only_once_failed() {
        use serde_json::{Value, json};
        let Value::Object(record) = json!({ "to": "b", "phase": "listening", "at": 7, "spec": 2, "reason": "old" })
        else {
            panic!("an object")
        };
        let streaming = Value::Object(said(&record, "streaming", None));
        assert_eq!(
            streaming,
            json!({ "to": "b", "phase": "streaming", "at": 7, "spec": 2 })
        );
        let failed = Value::Object(said(&record, "failed", Some("boom".into())));
        assert_eq!(
            failed,
            json!({ "to": "b", "phase": "failed", "at": 7, "spec": 2, "reason": "boom" })
        );
        // Whatever a program said, the reason is one the store takes: a line of at most 1 KiB.
        let long = said(&record, "failed", Some(format!("no\nroom\t{}", "é".repeat(1200))));
        let long = long["reason"].as_str().unwrap();
        assert!(long.starts_with("no room é") && long.len() <= 1024 && !long.contains(char::is_control));
    }

    /// The source's machine is paused from the end of its stream to the switch. Where the switch does not
    /// come (the leader failed the record, or it is gone) it is started again, once; while the record is
    /// `completed`, or the replica is the other node's by now, it is not: it would run in two places.
    #[tokio::test]
    async fn a_source_runs_on_when_its_move_does_not_happen_and_never_beside_the_copy() {
        let world = World::new("migrate-settle").await;
        let key = "Workload/default/vm".to_string();
        place(&world, "vm", "b"); // (b is the source here: `place` writes b's store)
        let (dir, source) = (replica(&world.b, "vm"), machine(false, "postmigrate"));
        serve(&dir, source.clone(), Role::Target { expect: 0 });
        std::fs::write(dir.join(super::LEAVING), b"").unwrap();
        let marked = || dir.join(super::LEAVING).exists();
        let says = |status: serde_json::Value| {
            let mut state = world.b.store.lock().unwrap();
            state.store.set_status(&key, Some(status)).unwrap();
        };
        let settle = || super::settle(world.b.clone(), key.clone(), 0, dir.clone());
        let ran = || calls(&source).iter().any(|call| call == "cont");
        let record = |phase: &str| serde_json::json!({ "0": { "to": "a", "phase": phase, "at": 1, "spec": 1 } });
        says(serde_json::json!({ "nodes": { "0": "b" }, "migrations": record("completed") }));
        settle().await;
        assert!(!ran() && marked(), "the switch is next");
        says(serde_json::json!({ "nodes": { "0": "a" }, "migrations": {} }));
        settle().await;
        assert!(!ran() && marked(), "the copy runs on a");
        // A driver that is still going has the last word.
        says(serde_json::json!({ "nodes": { "0": "b" }, "migrations": record("failed") }));
        let driving = super::Busy::take(&dir.join(super::OUT)).unwrap();
        settle().await;
        assert!(!ran() && marked());
        drop(driving);
        source.lock().unwrap().refuse = Some("cont");
        settle().await;
        assert!(marked(), "one that could not be started is asked again");
        source.lock().unwrap().refuse = None;
        settle().await;
        assert!(source.lock().unwrap().running && !marked());
    }

    /// The source's end says its phases as the migration goes: `streaming` once B's hop is let through and
    /// `completed` only after QMP says so, and the bytes arrive at B. A migration that dies says `failed` with why.
    #[tokio::test]
    async fn migrate_out_says_streaming_then_completed_and_failed_with_why() {
        let world = World::new("migrate-out-says").await;
        place(&world, "vm", "a");
        let data = payload(2 << 20);
        let b = machine(false, "inmigrate");
        serve(&replica(&world.b, "vm"), b.clone(), Role::Target { expect: data.len() });
        let a = machine(true, "running");
        serve(
            &replica(&world.a, "vm"),
            a.clone(),
            Role::Source {
                payload: data.clone(),
                end: End::Complete,
            },
        );
        let said = Mutex::new(Vec::new());
        let say = |phase: &'static str, why: Option<String>| {
            said.lock().unwrap().push((phase, why));
            std::future::ready(())
        };
        let sent = migrate_out(&world.a, "default", "vm-0", "b", &b_of(&world), say).await;
        assert_eq!(sent, Ok(data.len() as u64));
        assert_eq!(
            said.lock().unwrap().clone(),
            vec![("streaming", None), ("completed", None)]
        );
        until("B has the stream", || b.lock().unwrap().migration == "completed").await;
        assert!(b.lock().unwrap().received == data, "B got other bytes");

        let world = World::new("migrate-out-dies").await;
        place(&world, "vm", "a");
        serve(
            &replica(&world.b, "vm"),
            machine(false, "inmigrate"),
            Role::Target { expect: data.len() },
        );
        serve(
            &replica(&world.a, "vm"),
            machine(true, "running"),
            Role::Source {
                payload: data.clone(),
                end: End::Die,
            },
        );
        let said = Mutex::new(Vec::new());
        let say = |phase: &'static str, why: Option<String>| {
            said.lock().unwrap().push((phase, why));
            std::future::ready(())
        };
        let sent = migrate_out(&world.a, "default", "vm-0", "b", &b_of(&world), say).await;
        assert!(sent.as_ref().is_err_and(|why| why.contains("boom")), "{sent:?}");
        let said = said.lock().unwrap().clone();
        assert_eq!(said.first(), Some(&("streaming", None)), "{said:?}");
        assert!(
            matches!(said.last(), Some(("failed", Some(why))) if why.contains("boom")),
            "{said:?}"
        );
    }

    /// T-1270: a migration whose replica has no directory to be driven from says `failed` with why, once, so
    /// its record does not stay `listening` for ever (no phase said was the old gap).
    #[tokio::test]
    async fn migrate_out_says_failed_when_its_replica_has_no_directory() {
        let world = World::new("migrate-out-no-dir").await;
        let said = Mutex::new(Vec::new());
        let say = |phase: &'static str, why: Option<String>| {
            said.lock().unwrap().push((phase, why));
            std::future::ready(())
        };
        let sent = migrate_out(&world.a, "../escape", "vm-0", "b", &b_of(&world), say).await;
        assert!(sent.is_err(), "{sent:?}");
        let said = said.lock().unwrap().clone();
        assert!(
            matches!(said.as_slice(), [("failed", Some(why))] if !why.is_empty()),
            "{said:?}"
        );
    }

    #[tokio::test]
    async fn hop_refuses_what_is_no_node_and_what_is_no_vm_waiting_for_its_migration() {
        let world = World::new("migrate-refused").await;
        // A person's certificate is no node's.
        let alice = world.user("alice");
        let reply = alice
            .post(format!("https://127.0.0.1:{}/v1/pod-hop", world.b_port))
            .header("connection", "upgrade")
            .header("upgrade", "kith-pod-hop")
            .json(&serde_json::json!({"namespace": "default", "pod": "vm-0", "caller": "node a", "spec": "migrate"}))
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 403);
        // A pod placed on A with no control socket here: not a VM of this node.
        place(&world, "web", "a");
        place(&world, "run", "a");
        let why = ask(&world, "default", "web-0").await.unwrap_err();
        assert!(why.contains("no control socket"), "{why}");
        // A machine that is running, not waiting for a migration: nothing is asked of it.
        let running = machine(true, "running");
        serve(&replica(&world.b, "run"), running.clone(), Role::Target { expect: 0 });
        let why = ask(&world, "default", "run-0").await.unwrap_err();
        assert!(why.contains("not waiting for a migration"), "{why}");
        assert!(
            calls(&running).iter().all(|call| call == "query-status"),
            "{:?}",
            calls(&running)
        );
        // Names that are no resource's are refused before they are a path.
        let why = ask(&world, "../x", "vm-0").await.unwrap_err();
        assert!(why.contains("namespace"), "{why}");
        // A name with no dash is no pod's name for the gate or the directory: refused 403 as any unplaced node.
        let why = ask(&world, "default", "nonsense").await.unwrap_err();
        assert!(why.contains("on no node"), "{why}");
        assert_eq!(
            hop_status(&world, "a", "nonsense").await,
            axum::http::StatusCode::FORBIDDEN
        );
    }

    /// The gate comes before the replica's directory: a node the store does not place the replica on is refused 403
    /// even where the directory's path is too long for a socket (that 400 is for the placed node, shown first).
    #[tokio::test]
    async fn hop_refuses_an_unplaced_node_before_the_replicas_path_is_measured() {
        let world = World::new(&format!("migrate-long-{}", "x".repeat(90))).await;
        place(&world, "vm", "a");
        assert_eq!(
            hop_status(&world, "a", "vm-0").await,
            axum::http::StatusCode::BAD_REQUEST
        );
        place(&world, "vm", "b");
        assert_eq!(hop_status(&world, "a", "vm-0").await, axum::http::StatusCode::FORBIDDEN);
    }

    /// A node with a valid certificate may not stream into a replica the store does not place on it: the
    /// refusal (403, audited) comes before the control socket is looked at or QEMU is asked anything.
    #[tokio::test]
    async fn hop_refuses_a_node_the_store_does_not_place_the_replica_on() {
        let world = World::new("migrate-placement").await;
        let target = machine(false, "inmigrate");
        serve(&replica(&world.b, "vm"), target.clone(), Role::Target { expect: 0 });
        // Placed on another node (not A, the sender): refused 403, and QEMU is not asked anything.
        place(&world, "vm", "b");
        let why = ask(&world, "default", "vm-0").await.unwrap_err();
        assert!(
            why.contains("node a may not migrate") && why.contains("on node b"),
            "{why}"
        );
        assert_eq!(hop_status(&world, "a", "vm-0").await, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(gate_status(&world, "a", "vm-0"), axum::http::StatusCode::FORBIDDEN);
        // The node the store places it on passes the gate.
        assert!(placed_on(&world.b, "b", "default", "vm-0").is_ok());
        // Not placed at all (no resource), and a resource without a placement of that replica.
        assert_eq!(gate_status(&world, "a", "nobody-0"), axum::http::StatusCode::FORBIDDEN);
        let why = ask(&world, "default", "nobody-0").await.unwrap_err();
        assert!(why.contains("on no node"), "{why}");
        assert_eq!(
            hop_status(&world, "a", "nobody-0").await,
            axum::http::StatusCode::FORBIDDEN
        );
        place(&world, "vm", "a");
        {
            let mut state = world.b.store.lock().unwrap();
            let status = serde_json::json!({"nodes": {"1": "a"}});
            state.store.set_status("Workload/default/vm", Some(status)).unwrap();
        }
        assert_eq!(gate_status(&world, "a", "vm-0"), axum::http::StatusCode::FORBIDDEN);
        let why = ask(&world, "default", "vm-0").await.unwrap_err();
        assert!(why.contains("on no node"), "{why}");
        assert_eq!(hop_status(&world, "a", "vm-0").await, axum::http::StatusCode::FORBIDDEN);
        assert!(calls(&target).is_empty(), "{:?}", calls(&target));
        let entries = world.b.audit.tail(20).unwrap();
        let refused: Vec<_> = entries.iter().filter(|e| e["verb"] == "migrate").collect();
        // (Each refusal above is audited once per hop: the message's `ask` and the status's `hop_status`.)
        assert_eq!(refused.len(), 6);
        assert!(refused.iter().all(|e| e["ok"] == false && e["who"] == "node a"));
        // Placed on A: past the gate (the later 404 shows it: nothing serves a control socket for `ghost`).
        place(&world, "ghost", "a");
        let why = ask(&world, "default", "ghost-0").await.unwrap_err();
        assert!(why.contains("no control socket"), "{why}");
    }

    #[tokio::test]
    async fn hop_refuses_a_second_migration_into_a_replica_that_has_one() {
        let world = World::new("migrate-busy").await;
        place(&world, "vm", "a");
        serve(
            &replica(&world.b, "vm"),
            machine(false, "inmigrate"),
            Role::Target { expect: 1 << 30 },
        );
        let _first = ask(&world, "default", "vm-0").await.expect("the first is let through");
        let why = ask(&world, "default", "vm-0").await.unwrap_err();
        assert!(why.contains("already"), "{why}");
    }
}

#[cfg(test)]
mod asking {
    use super::*;
    use kith_api::Resource;
    use kith_api::store::{Error, Store};
    use serde_json::json;

    const NODES: &str = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
";

    const VM: &str = "
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: vm }
spec:
  template:
    vms: [{ name: machine, memory: 1Gi, disks: [{ path: /srv/os.img, readOnly: true }] }]
";

    /// The store with `nodes` and the Workload `vm` (YAML documents), its replica 0 on node a.
    fn store(nodes: &str, vm: &str) -> Store {
        let mut store = Store::default();
        store.mark_fields();
        for resource in Resource::from_source(&format!("{nodes}{vm}")).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        for node in ["Node/a", "Node/b"] {
            says(&mut store, node, json!({ "cpu": "1f", "qemu": "9.1.0" }));
        }
        store
            .set_status("Workload/default/vm", Some(json!({ "nodes": { "0": "a" } })))
            .unwrap();
        store
    }

    /// `node` says `vms` of the machines it runs.
    fn says(store: &mut Store, node: &str, vms: Value) {
        store.set_status(node, Some(json!({ "vms": vms }))).unwrap();
    }

    /// A guest goes on with the processor and the QEMU it was started on: a node with others, or one that
    /// does not say, is refused. So is a machine whose memory nobody can read, and any before format 11.
    #[test]
    fn migrate_refused_says_why_another_processor_or_qemu_is_refused() {
        let mut there = store(NODES, VM);
        says(&mut there, "Node/b", json!({ "cpu": "2e", "qemu": "9.1.0" }));
        assert!(refused(&there, "b").contains("node b has not the processor of node a"));
        says(&mut there, "Node/b", json!({ "cpu": "1f", "qemu": "10.0.2" }));
        assert!(refused(&there, "b").contains("node b has not the QEMU of node a"));
        says(&mut there, "Node/b", json!({ "cpu": "1f" }));
        assert!(refused(&there, "b").contains("node b does not say what QEMU it has"));
        says(&mut there, "Node/a", json!({}));
        assert!(refused(&there, "b").contains("node a does not say what processor it has"));
        let sealed = "\n    confidential: true\n    vms: [{ name: machine, firmware: /fw, disks: [{ path: /d.raw }], memory: 1Gi }]\n";
        let sealed = VM.split("\n    vms:").next().unwrap().to_string() + sealed;
        assert!(refused(&store(NODES, &sealed), "b").contains("confidential"));
        let mut before = Store::default();
        for resource in Resource::from_source(&format!("{NODES}{VM}")).unwrap() {
            before.apply(resource.unwrap()).unwrap();
        }
        assert!(refused(&before, "b").contains("format 11"));
    }

    /// The room of every node: `a` and `b` as `ROOMY`, unless one is given another below.
    const ROOMY: (f64, f64) = (8.0, 16e9);

    /// The scheduler's view of `store` (every node Ready), with node `b` having `room` (cpu, memory).
    fn fit_of(store: &Store, room: (f64, f64)) -> crate::sched::Decision {
        let seen = |node: &str| -> (Option<(f64, f64)>, Option<std::time::Duration>) {
            (Some(if node == "b" { room } else { ROOMY }), None)
        };
        crate::sched::decide(store, &seen, crate::members::GRACE, None)
    }

    /// The refusal of moving replica 0 of `vm` to `to`, every node Ready, or why it is refused.
    fn refused(store: &Store, to: &str) -> String {
        match refusal(store, "Workload/default/vm", 0, to, &|_| true, &fit_of(store, ROOMY)) {
            Ok(()) => panic!("{to} is not refused"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn migrate_refused_takes_a_qemu_vm_with_no_writable_local_disk_to_a_ready_node() {
        let store = store(NODES, VM);
        assert!(refusal(&store, "Workload/default/vm", 0, "b", &|_| true, &fit_of(&store, ROOMY)).is_ok());
    }

    #[test]
    fn migrate_refused_says_why_a_vm_that_is_not_qemu_is_refused() {
        let vm = VM.replace("name: machine,", "name: machine, hypervisor: cloudHypervisor,");
        assert!(refused(&store(NODES, &vm), "b").contains("not QEMU"));
    }

    #[test]
    fn migrate_refused_says_why_a_passed_through_device_is_refused() {
        let vm = VM.replace("  template:", "  template:\n    deviceClaims: [gpu]");
        assert!(refused(&store(NODES, &vm), "b").contains("passed-through device"));
    }

    #[test]
    fn migrate_refused_says_why_a_replicated_volume_disk_is_refused() {
        let vm = VM.replace(
            "disks: [{ path: /srv/os.img, readOnly: true }]",
            "disks: [{ volume: data, size: 1Gi }]",
        );
        assert!(refused(&store(NODES, &vm), "b").contains("Volume"));
    }

    #[test]
    fn migrate_refused_says_why_a_writable_local_disk_is_refused() {
        let vm = VM.replace("readOnly: true", "readOnly: false");
        assert!(refused(&store(NODES, &vm), "b").contains("writable local disk"));
    }

    #[test]
    fn migrate_refused_says_why_a_replica_not_running_is_refused() {
        let mut store = store(NODES, VM);
        store
            .set_status("Workload/default/vm", Some(json!({ "nodes": {} })))
            .unwrap();
        assert!(refused(&store, "b").contains("not running"));
    }

    #[test]
    fn migrate_refused_says_why_the_same_node_is_refused() {
        assert!(refused(&store(NODES, VM), "a").contains("already runs"));
    }

    #[test]
    fn migrate_refused_says_why_a_cordoned_or_tainted_destination_is_refused() {
        let cordoned = NODES.replace(
            "metadata: { name: b }\nspec: {}",
            "metadata: { name: b }\nspec: { unschedulable: true }",
        );
        assert!(refused(&store(&cordoned, VM), "b").contains("cordoned"));
        let tainted = NODES.replace(
            "metadata: { name: b }\nspec: {}",
            "metadata: { name: b }\nspec: { taints: [{ key: kith.dev/other, effect: noSchedule }] }",
        );
        assert!(refused(&store(&tainted, VM), "b").contains("tainted"));
    }

    #[test]
    fn migrate_refused_says_why_a_destination_that_is_not_ready_is_refused() {
        let store = store(NODES, VM);
        let why = refusal(
            &store,
            "Workload/default/vm",
            0,
            "b",
            &|node| node != "b",
            &fit_of(&store, ROOMY),
        )
        .unwrap_err();
        assert!(why.to_string().contains("not Ready"), "{why}");
    }

    #[test]
    fn migrate_refused_says_why_an_unknown_destination_is_refused() {
        assert!(refused(&store(NODES, VM), "c").contains("not known"));
    }

    #[test]
    fn migrate_refused_a_second_migration_of_a_replica_is_a_conflict() {
        let mut store = store(NODES, VM);
        store
            .set_status(
                "Workload/default/vm",
                Some(json!({ "nodes": { "0": "a" }, "migrations": { "0": { "to": "b", "phase": "asked" } } })),
            )
            .unwrap();
        let why = refusal(&store, "Workload/default/vm", 0, "b", &|_| true, &fit_of(&store, ROOMY)).unwrap_err();
        assert!(matches!(why, Error::Conflict(_)), "{why}");
    }

    #[test]
    fn migrate_refused_a_failed_record_does_not_block_a_new_ask() {
        let mut store = store(NODES, VM);
        store
            .set_status(
                "Workload/default/vm",
                Some(json!({ "nodes": { "0": "a" }, "migrations": { "0": { "to": "b", "phase": "failed" } } })),
            )
            .unwrap();
        assert!(refusal(&store, "Workload/default/vm", 0, "b", &|_| true, &fit_of(&store, ROOMY)).is_ok());
    }

    #[test]
    fn migrate_refused_a_spec_edit_fails_the_open_record() {
        let store = store(NODES, VM);
        let spec = store.get("Workload/default/vm").unwrap().spec.clone();
        let open = json!({ "0": { "to": "b", "phase": "asked", "at": 1, "spec": {} } });
        let open = recheck(
            &store,
            "Workload/default/vm",
            &spec,
            open,
            &|_| true,
            &fit_of(&store, ROOMY),
            1,
        );
        assert_eq!(open["0"]["phase"], "failed", "{open}");
        assert!(open["0"]["reason"].as_str().unwrap().contains("spec changed"), "{open}");
    }

    #[test]
    fn migrate_refused_a_record_whose_vm_became_refused_fails() {
        let store = store(NODES, &VM.replace("readOnly: true", "readOnly: false"));
        let spec = store.get("Workload/default/vm").unwrap().spec.clone();
        let open = json!({ "0": { "to": "b", "phase": "streaming", "at": 1, "spec": spec } });
        let open = recheck(
            &store,
            "Workload/default/vm",
            &spec,
            open,
            &|_| true,
            &fit_of(&store, ROOMY),
            1,
        );
        assert!(
            open["0"]["reason"].as_str().unwrap().contains("writable local disk"),
            "{open}"
        );
    }

    #[test]
    fn migrate_refused_a_record_past_its_cap_fails_and_a_young_one_stays() {
        let store = store(NODES, VM);
        let spec = store.get("Workload/default/vm").unwrap().spec.clone();
        let cap = super::Pace::LIVE.cap.as_secs();
        let record = |at: u64| json!({ "0": { "to": "b", "phase": "asked", "at": at, "spec": spec } });
        let fit = fit_of(&store, ROOMY);
        let late = recheck(
            &store,
            "Workload/default/vm",
            &spec,
            record(0),
            &|_| true,
            &fit,
            cap + 1,
        );
        assert_eq!(late["0"]["phase"], "failed", "{late}");
        let young = recheck(&store, "Workload/default/vm", &spec, record(0), &|_| true, &fit, cap);
        assert_eq!(young["0"]["phase"], "asked", "{young}");
    }

    #[test]
    fn migrate_refused_a_record_whose_to_is_not_ready_or_gone_fails() {
        let store = store(NODES, VM);
        let spec = store.get("Workload/default/vm").unwrap().spec.clone();
        let record = |to: &str| json!({ "0": { "to": to, "phase": "streaming", "at": 1, "spec": spec } });
        let lost = recheck(
            &store,
            "Workload/default/vm",
            &spec,
            record("b"),
            &|node| node != "b",
            &fit_of(&store, ROOMY),
            1,
        );
        assert_eq!(lost["0"]["phase"], "failed", "{lost}");
        assert!(lost["0"]["reason"].as_str().unwrap().contains("not Ready"), "{lost}");
        let gone = recheck(
            &store,
            "Workload/default/vm",
            &spec,
            record("c"),
            &|_| true,
            &fit_of(&store, ROOMY),
            1,
        );
        assert!(gone["0"]["reason"].as_str().unwrap().contains("not known"), "{gone}");
    }

    #[test]
    fn migrate_refused_a_destination_without_room_for_the_replica_is_refused() {
        let store = store(NODES, VM);
        // b has half a cpu: one VM (one cpu) does not fit.
        let why = refusal(
            &store,
            "Workload/default/vm",
            0,
            "b",
            &|_| true,
            &fit_of(&store, (0.5, 16e9)),
        )
        .unwrap_err();
        assert!(why.to_string().contains("cannot take it: not enough cpu"), "{why}");
    }

    #[test]
    fn migrate_refused_a_slot_another_open_migration_takes_is_not_room() {
        let mut store = store(NODES, &VM.replace("  template:", "  replicas: 2\n  template:"));
        store
            .set_status(
                "Workload/default/vm",
                Some(
                    json!({ "nodes": { "0": "a", "1": "a" }, "migrations": { "0": { "to": "b", "phase": "asked" } } }),
                ),
            )
            .unwrap();
        // b has room for one VM (one cpu, 1Gi), not for two: the slot replica 0 is moving into is taken.
        let fit = fit_of(&store, (1.0, 2e9));
        let why = refusal(&store, "Workload/default/vm", 1, "b", &|_| true, &fit).unwrap_err();
        assert!(why.to_string().contains("cannot take it: not enough cpu"), "{why}");
    }

    #[test]
    fn migrate_recheck_keeps_a_record_whose_own_slot_fits_and_fails_one_that_does_not() {
        let mut store = store(NODES, VM);
        let spec = store.get("Workload/default/vm").unwrap().spec.clone();
        let record = json!({ "to": "b", "phase": "streaming", "at": 1, "spec": spec });
        store
            .set_status(
                "Workload/default/vm",
                Some(json!({ "nodes": { "0": "a" }, "migrations": { "0": record.clone() } })),
            )
            .unwrap();
        let open = json!({ "0": record });
        // b has room for exactly this VM: its own slot is not counted against it.
        let fit = fit_of(&store, (1.0, 2e9));
        let kept = recheck(&store, "Workload/default/vm", &spec, open.clone(), &|_| true, &fit, 1);
        assert_eq!(kept["0"]["phase"], "streaming", "{kept}");
        let fit = fit_of(&store, (0.5, 2e9));
        let failed = recheck(&store, "Workload/default/vm", &spec, open, &|_| true, &fit, 1);
        assert_eq!(failed["0"]["phase"], "failed", "{failed}");
        assert!(
            failed["0"]["reason"].as_str().unwrap().contains("not enough cpu"),
            "{failed}"
        );
    }
}
