//! The controller: makes the containers and exec units on this node match the
//! `Workload`s, `NodeWorkload`s and `Job`s in the store, restarts them when they exit, and reports
//! what it sees in each one's status.
//!
// ponytail: this node's share of each (the scheduler says which replicas are its own).
// A container's ports only name them (units share the host's network).
// A rolling update replaces one replica at a time. A replica that is a pod (as root, no
// device, seat or volume, and room on the node for a second) is replaced by surge: the new
// one starts beside the old (the generations take turns at ids with and without a `b`:
// `unit_id`, `pod_id`), and the old is stopped once the new is ready and has answered for
// a `DRAIN`. Any other is stopped before its replacement starts, and says why in a note.
// Images are pulled one at a time; the layers of one image are fetched side by side (a few at once).
// The pull counts in the status stay at all layers while an image unpacks, until the pull ends.
// A Job's progress lives in memory: kithd restarted under a running Job starts it over.

mod prune;
pub mod storage;

use crate::Shared;
use crate::root_part::{Direct, Engine, Made as Handle, Root};
use crate::vm_migrate::Part;
use futures_util::FutureExt;
use kith_api::Resource;
use kith_api::kinds::{
    ConfigMapSpec, Container, EnvVar, ExecUnit, Field, JobSpec, NodePort, NodeWorkloadSpec, PullPolicy, Resources,
    RestartPolicy, SecretSpec, Strategy, Template, WorkloadSpec,
};
use kith_api::store::Error;
use kith_runtime::Unit;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, watch};

/// How long a unit must have run for its next restart to be immediate again.
const SETTLED: Duration = Duration::from_secs(60);
/// How long what a machine said as it ended is waited for once it has: it was said before.
const TOLD: Duration = Duration::from_secs(1);
/// What a machine that switched itself off says, for as long as it is off (`off_as`).
pub(crate) const OFF: &str = "the guest switched itself off";
/// How what is said of one that did not begins: said on while it runs again.
const ENDED: &str = "its QEMU ended";
/// With nothing else to wake it, the controller still looks around this often. A store change
/// or a child exit wakes it sooner (`until_woken`). What this covers is a Job's next run and a
/// failed status report, retried on the next pass. Neither is on the measured paths (T-0185).
const TICK: Duration = Duration::from_secs(10);
/// How long a unit whose stop failed with processes left waits before its stop is tried again: a try
/// can block for about 100 ms, on the async thread.
const STOP_RETRY: Duration = Duration::from_secs(2);
/// Failed runs a Job shrugs off when it does not say (`retries`).
const JOB_RETRIES: u32 = 3;

/// What a slot runs.
// Most slots are containers, so boxing the big variant would save nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
enum Run {
    Container(Container),
    Exec(ExecUnit),
}

impl Run {
    fn name(&self) -> &str {
        match self {
            Run::Container(c) => &c.name,
            Run::Exec(e) => &e.name,
        }
    }
}

/// A ConfigMap or a Secret one of a container's mounts is the files of.
#[derive(Clone, PartialEq)]
struct Files {
    /// Which of its container's `volumeMounts`.
    mount: usize,
    secret: bool,
    /// A path inside the mount, to what is in the file.
    data: BTreeMap<String, String>,
    mode: u32,
}

/// One unit of one replica of one Workload, of one copy of a NodeWorkload, or of one run of a Job.
struct Slot {
    /// Store key of the Workload, NodeWorkload or Job.
    owner: String,
    /// The revision of its owner it runs: the one it was made for, or a later one that
    /// would run it no differently.
    revision: Option<u64>,
    replica: u32,
    run: Run,
    policy: RestartPolicy,
    /// Its environment with every Secret and ConfigMap reference looked up, or why that failed.
    /// A unit whose looked-up values changed is replaced like one whose definition changed.
    env: Result<Vec<(String, String)>, String>,
    /// Replace changed replicas one at a time (a Workload unless its strategy is `recreate`).
    rolling: bool,
    probes: Option<crate::probe::Probes>,
    /// The pod it is of, where its template says `pod`: the pod's id (`pod_of`) and its host name.
    pod: Option<(String, String)>,
    /// The Exit its pod leaves by, where its template names one.
    exit: Option<String>,
    /// Its template's notes: a unit whose notes changed is replaced, as one whose definition changed.
    notes: BTreeMap<String, String>,
    /// The device nodes its DeviceClaims give it (a changed set replaces the unit, like a changed value).
    devices: Vec<PathBuf>,
    /// The read-only input database mounted for this generation, if any.
    input_db: Option<Box<Path>>,
    /// Whether the input database is not written for the devices the slot has now (a write failed):
    /// tried again at the next pass.
    input_stale: bool,
    /// The dmem regions its GPU shares are a ceiling on, and the bytes of each (`claims::Granted`).
    dmem: Vec<(String, u64)>,
    /// The seat whose directory it has at `/run/seat`, and whether to read only.
    seat: Option<(String, bool)>,
    /// What its containers mount: the Volume's directory, where in the container, and read-only
    /// (a changed one replaces the unit, as a changed value does). An exec unit mounts nothing.
    volumes: Vec<(crate::volumes::Dir, String, bool)>,
    /// The disk images of a VM's Volumes, made where they are when it starts if they are not there.
    images: Vec<crate::vm::Image>,
    /// The ConfigMaps and Secrets it mounts as files, as they are, or why one cannot be
    /// read. One that changes is written again where it is mounted: nothing is started over.
    //
    // ponytail: each unit keeps what its maps hold, to tell when one changed; a hash of
    // it when maps mounted by many units are big enough to show in kithd's memory.
    files: Result<Vec<Files>, String>,
    /// One of its template's `initContainers`: run to its end, once.
    init: bool,
    /// How many init containers of its replica end well before it is started.
    after: u32,
    /// Not started yet for that: waiting, with no time to be woken at.
    held: bool,
    /// Its handle could not be deleted while processes remain: it is still stopping, and its
    /// id and device nodes are held back from new units until a later pass finds it gone.
    leaving: bool,
    /// Stopped to be replaced or dropped (stale or no longer wanted): once it is gone its slot goes,
    /// and what is wanted starts afresh. Not set for one that ended on its own (see `kept_once_gone`).
    drop: bool,
    /// When its stop was last tried: one still stopping is tried again at most every `STOP_RETRY`.
    tried: Option<Instant>,
    /// Its job run was counted as ended (a run stopped by its revision is counted once).
    accounted: bool,
    /// What its cgroup was last told for its node's seats (memory guaranteed, CPU limit), if
    /// anything; none again each time it starts.
    tuned: Option<(Option<u64>, Option<u64>)>,
    /// Why a machine ends, once its QEMU says so ([`crate::vm::told`]).
    ending: Option<tokio::sync::oneshot::Receiver<String>>,
    /// Its template says `priority: idle` (T-1118): its cgroup is told so once it runs.
    idle: bool,
    /// What this node has of a VM replica that moves (T-1270): one that is streamed into is started paused with its
    /// incoming flags, and told where from by its control socket. Not in its mark: the switch that makes
    /// it the replica's own leaves the unit it started as running.
    moving: Option<Part>,
    handle: Option<Handle>,
    state: &'static str,
    restarts: u32,
    /// Failures in a row, for the backoff.
    failures: u32,
    exit_code: Option<i32>,
    message: Option<String>,
    started: Instant,
    /// When to (re)start it; `None` when it is running or done for good.
    start_at: Option<Instant>,
    /// Its last run was ended for what its pod wrote (`replace`): its next run says so.
    replaced: bool,
    /// When a `kubectl delete pod` last restarted it (seconds): its pod's start time from then.
    restarted: Option<u64>,
}

impl Slot {
    fn ready(&self) -> bool {
        if self.leaving || !matches!(self.moving, None | Some(Part::Source)) {
            return false;
        }
        match self.init {
            // (What ran first and ended well holds nothing back.)
            true => self.done(),
            false => self.state == "running" && self.probes.as_ref().is_none_or(|p| p.health.borrow().ready),
        }
    }

    /// An init container that ran to its end, well.
    fn done(&self) -> bool {
        self.init && self.state == "exited" && self.exit_code == Some(0)
    }
}

/// How far one Job has come. Kept in memory: a kithd that restarts runs an
/// unfinished Job again from the start; a finished one is recognised by its status.
struct Progress {
    /// The Job revision this is the progress of: a changed Job runs again.
    revision: Option<u64>,
    /// Which run of a delete hook the Job is ([`crate::releases::HOOK_RUN`]), said with its outcome. A Job
    /// deleted and made again under its name has the same revision, and this node may not have seen it
    /// gone: without this what the earlier one came to would be said of the new one.
    run: Option<String>,
    succeeded: BTreeSet<u32>,
    failed: u32,
    began: Instant,
    /// The next run after a failure waits until then.
    retry_at: Instant,
    /// `succeeded` or `failed`, once it is over.
    outcome: Option<&'static str>,
    message: Option<String>,
}

impl Progress {
    /// Of the Job `resource`, that has not run.
    fn new(resource: &Resource) -> Progress {
        Progress {
            revision: resource.metadata.revision,
            run: hook_run(resource),
            succeeded: BTreeSet::new(),
            failed: 0,
            began: Instant::now(),
            retry_at: Instant::now(),
            outcome: None,
            message: None,
        }
    }

    /// Of the Job `resource` as its status says it, after a restart: one that had finished stays finished.
    fn found(resource: &Resource) -> Progress {
        let mut job = Progress::new(resource);
        let status = resource.status.clone().unwrap_or_default();
        job.outcome = match status["state"].as_str() {
            _ if status["observedRevision"].as_u64() != job.revision => None,
            _ if status["hookRun"].as_str() != job.run.as_deref() => None,
            Some("succeeded") => Some("succeeded"),
            Some("failed") => Some("failed"),
            _ => None,
        };
        if job.outcome.is_some() {
            job.succeeded = (0..status["succeeded"].as_u64().unwrap_or(0) as u32).collect();
            job.failed = status["failed"].as_u64().unwrap_or(0) as u32;
            job.message = status["message"].as_str().map(String::from);
        }
        job
    }

    /// Is this of the Job `resource` as it is now, and not of an earlier one of its name?
    fn is_of(&self, resource: &Resource) -> bool {
        self.revision == resource.metadata.revision && self.run == hook_run(resource)
    }
}

/// Which run of a delete hook the Job `resource` is, if it is one.
fn hook_run(resource: &Resource) -> Option<String> {
    resource.metadata.annotations.get(crate::releases::HOOK_RUN).cloned()
}

/// Where each unit started is written down for the next kithd ([`kith_runtime::Runtime::record`]).
pub const UNITS: &str = "/run/kith/units";

/// The record of the policy the kithd before this one ran under, at `path`: null where it left none. (Only
/// what process 1 started outlives its kithd.)
fn before(path: &Path) -> Option<(PathBuf, Value)> {
    let read = || serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok();
    crate::init::is_init().then(|| (path.to_path_buf(), read().unwrap_or_default()))
}

/// What a pass takes of the unit wanted now (`new`) into the slot (`slot`) that is the same unit: nothing is
/// started over for these. `moving` is one of them: the switch makes a streamed-in replica the replica's own, and
/// a slot that kept it would start the machine over as an incoming one. A machine that ended while it moved (one
/// that runs elsewhere may be its copy) starts again once it moves no more and is still wanted here.
fn refreshed(slot: &mut Slot, new: &Slot) {
    (slot.revision, slot.init, slot.after) = (new.revision, new.init, new.after);
    let moved = std::mem::replace(&mut slot.moving, new.moving).is_some() && slot.moving.is_none();
    if moved && slot.handle.is_none() && slot.start_at.is_none() && slot.state != "exited" {
        slot.start_at = Some(Instant::now());
    }
}

/// What a unit was started as: what `differs` compares, hashed (its values hold secrets). A
/// kithd started again takes back a running unit only if its slot's mark is the same.
fn mark(slot: &Slot) -> String {
    use sha2::Digest;
    let what = format!(
        "{:?}",
        (
            &slot.run,
            &slot.pod,
            &slot.exit,
            &slot.notes,
            &slot.policy,
            &slot.devices,
            &slot.seat,
            &slot.volumes,
            slot.env.as_ref().ok()
        )
    );
    // (A unit with no GPU share has the mark it had before shares were ceilings.)
    let what = match slot.dmem.is_empty() {
        true => what,
        false => format!("{what}{:?}", slot.dmem),
    };
    sha2::Sha256::digest(what.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Controller {
    /// This node's policy.
    policy: crate::policy::Policy,
    /// Until the first pass has judged them: the record of the policy the adopted units were started under,
    /// and where this node's is written for the next kithd (in the state directory, where the serving part may too).
    before: Option<(PathBuf, Value)>,
    /// Those with a unit that was stopped because this node's policy is stricter now, and this kithd cannot
    /// read what they ask for.
    refused: BTreeSet<String>,
    /// Units a kithd before this one started that still run, with their marks: each is taken
    /// by its slot when that slot would start, or stopped if it is not wanted or not the same.
    adopted: BTreeMap<String, (Handle, String)>,
    /// When the stop of an adopted unit, or of one in `left`, last failed (it stays in its map,
    /// tried again after STOP_RETRY).
    stuck: BTreeMap<String, Instant>,
    /// Units an earlier kithd left running that the start's sweep could not remove (processes of
    /// theirs remain), by id. They have no slot: they are leaving with no owner (see `leaving_of`),
    /// so their ids and devices go to no other unit, and each is deleted once its processes are gone.
    left: BTreeMap<String, Left>,
    /// (An `Arc`: a container's create runs on the blocking pool, see `blocking_create`.)
    runtime: std::sync::Arc<Engine>,
    logs: PathBuf,
    log_cap: u64,
    slots: BTreeMap<String, Slot>,
    jobs: BTreeMap<String, Progress>,
    /// Log file prefixes of the Workloads, NodeWorkloads and Jobs seen last pass; `None` before the first.
    owners: Option<BTreeSet<String>>,
    /// The status report on its way to the store, if one is.
    report: Option<tokio::task::JoinHandle<()>>,
    /// The removal of the data of made Volumes whose claim is gone, and then their deletion.
    wiping: Option<tokio::task::JoinHandle<()>>,
    /// Bytes the state disk keeps free: under them the pod that wrote the most is replaced.
    /// `None` for the default (`storage::default_reserve`); 0 for none.
    reserve: Option<u64>,
    /// The count of what pods wrote outside their volumes, on its way.
    count: Option<Job<Counted>>,
    /// When the last count ended.
    counted: Option<Instant>,
    /// The removal of scratch set aside and left (`storage::sweep`), beside the count, on its way.
    leftovers: Option<Job<()>>,
    /// The removal of the directories of gone replicas and pods set aside (`files::set_aside`), and
    /// of those a kithd that stopped left, on its way; it says whether an error left one behind.
    gone: Option<Job<bool>>,
    /// When the removal may start again after one that left directories behind (a tick after it).
    gone_retry: Option<Instant>,
    /// The state disk is under its reserve with no pod to replace for it, and it was said.
    low: bool,
    /// The pods replaced for what they wrote, when, and the removal of what they wrote once no run
    /// from before is left: till it is done they are not counted and none is replaced for the reserve.
    replacing: BTreeMap<String, (Instant, Option<Job<()>>)>,
    /// The limited pods whose last count did not finish (`storage::missed`).
    missed: BTreeSet<String>,
    /// Set as kithd stops: a count or removal under way gives up, so the state disk can go.
    stop: std::sync::Arc<AtomicBool>,
    /// How long an image no unit uses is kept (`--image-grace`); zero keeps every image.
    image_grace: Duration,
    /// The removal of unused images on its way, and what it will say; an error is the look at
    /// them failing, which removes nothing.
    pruning: Option<Job<Result<Vec<String>, String>>>,
    /// When the last one ended.
    pruned: Option<Instant>,
    /// The boot and wall clocks as the last one began, to tell a clock set forward.
    clocks: Option<(Duration, SystemTime)>,
    /// No image is unused from before this: this kithd's start (what came before, and the time
    /// it was down, is not known), moved to now by a clock set forward, or back past it.
    floor: SystemTime,
    /// What the last failed look said, said once until it changes.
    look_failed: Option<String>,
    /// Each pod's project, where the state disk holds pods to their limits as they write
    /// (`storage::held_at_write`); `None` where they are counted.
    projects: Option<storage::Projects>,
    /// What this node last found its own hardware to be (`devices::scan`), and when: kept for
    /// `SCAN_KEPT`, where a pass at each change of the store would walk `/sys` every time.
    scanned: Option<(Instant, Vec<Resource>)>,
    /// The node runs alone (`alone: run`, no leader answered at its start) until a write comes back
    /// (`record_alone`): its Jobs wait meanwhile (`held_alone`).
    alone: std::sync::Arc<AtomicBool>,
    /// Per (Workload, replica) that has been replaced by surge: which generation is the current
    /// one (false: the ids a replica has always had; true: those with a `b`).
    gens: BTreeMap<(String, u32), bool>,
    /// Per replica being replaced by surge: when it began, and `None` while the new generation is
    /// not ready, then when it became ready (the old one goes `DRAIN` after).
    surging: Surging,
    /// Per Workload: the replica stopped before it is replaced, and why.
    stopped_first: BTreeMap<String, (u32, String)>,
}

type Surging = BTreeMap<(String, u32), (Instant, Option<Instant>)>;

/// How long a look at the node's own hardware is gone by (a walk of `/sys` measured 3.3 ms in
/// a debug build on a machine with 45 devices). Under `TICK`, so an idle node looks at each
/// one; a device plugged in or taken out shows within this.
const SCAN_KEPT: Duration = Duration::from_secs(5);

/// What `slot` holds if it was made less than `kept` ago; else what `make` gives now, kept.
fn fresh<T>(slot: &mut Option<(Instant, T)>, kept: Duration, make: impl FnOnce() -> T) -> &T {
    if slot.as_ref().is_none_or(|(at, _)| at.elapsed() >= kept) {
        *slot = Some((Instant::now(), make()));
    }
    &slot.as_ref().expect("filled above").1
}

/// Free bytes on the state disk, its reserve, and the pods as counted.
type Counted = (u64, u64, Vec<storage::Pod>);

/// What a thread of its own is doing (a blocking walk of the disk), to be had once it is done.
struct Job<T> {
    began: Instant,
    waiting: tokio::sync::oneshot::Receiver<T>,
    /// It was said to have run a minute.
    slow: bool,
}

/// How long a job runs before it is said not to have ended: a thread cannot be killed.
const HUNG: Duration = Duration::from_secs(60);

/// How long a node whose Node spec says `alone: run` waits, with no write come back, before it runs alone.
const ALONE_AFTER: Duration = Duration::from_secs(30);
/// What running alone risks: said on the console and in the Node's `alone` status.
const ALONE_RISKS: &str = "A replica moved off this node meanwhile runs twice; a Secret or ConfigMap changed meanwhile is the old one; a Job is not started alone.";

/// How a node's start went: a write came back (its copy is the cluster's), or none did in time and
/// it runs alone from its copy, with the last error it had.
#[derive(Debug, PartialEq)]
enum Start {
    Leader,
    Alone(String),
}

/// Waits for a write to come back. Alone (`alone`), gives up after `after` with none and says `Start::Alone`;
/// otherwise waits as long as it takes.
async fn started<T, E: std::fmt::Display, F: std::future::Future<Output = Result<T, E>>>(
    alone: bool,
    after: Duration,
    submit: impl Fn() -> F,
) -> Start {
    let mut last = String::new();
    let caught_up = async {
        let mut said = false;
        loop {
            match submit().await {
                Ok(_) => return Start::Leader,
                Err(e) => {
                    last = e.to_string();
                    if !std::mem::replace(&mut said, true) {
                        eprintln!("kithd: workloads start once this node has the cluster's store: {e}");
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    };
    if !alone {
        return caught_up.await;
    }
    tokio::time::timeout(after, caught_up)
        .await
        .unwrap_or(Start::Alone(last))
}

/// Whether a resource of this kind waits while its node runs alone. A Job does: its runs are the
/// cluster's to start. A Workload or a NodeWorkload runs from the copy.
fn held_alone(kind: &str, alone: bool) -> bool {
    alone && kind == "Job"
}

fn unix(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// The Node's `alone` status: since when the node ran alone, until when (the write that came back),
/// and the risks.
fn alone_status(since: SystemTime, until: SystemTime) -> serde_json::Map<String, Value> {
    let alone = json!({ "since": unix(since), "until": unix(until), "risks": ALONE_RISKS });
    json!({ "alone": alone }).as_object().cloned().unwrap_or_default()
}

/// How many times the `alone` status is written once a leader answers, two seconds apart.
const ALONE_STATUS_TRIES: usize = 3;

/// Ends running alone once a leader answers `probe` (an empty write: a refusal of the status is an
/// answer too, so an old leader that lacks the field cannot keep the node alone). Then the status is
/// written up to `ALONE_STATUS_TRIES` times, and a refusal that stays is said once.
async fn end_alone<
    T,
    E: std::fmt::Display,
    P: std::future::Future<Output = Result<T, E>>,
    S: std::future::Future<Output = Result<T, E>>,
>(
    alone: &AtomicBool,
    probe: impl Fn() -> P,
    status: impl Fn() -> S,
) {
    while probe().await.is_err() {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    alone.store(false, Ordering::Relaxed);
    for attempt in 1..=ALONE_STATUS_TRIES {
        match status().await {
            Ok(_) => break,
            Err(e) => {
                if attempt == 1 {
                    eprintln!("kithd: the alone status is not written: {e}");
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

/// Ends running alone once a leader answers, and writes the `alone` status then. The node is no
/// longer alone from that answer on, so the reconcile may start Jobs and catch up.
fn record_alone(shared: std::sync::Arc<Shared>, node: String, alone: std::sync::Arc<AtomicBool>, since: SystemTime) {
    tokio::spawn(async move {
        let key = format!("Node/{node}");
        let nothing = || kith_store::Command::Patch { statuses: Vec::new() };
        let status = || kith_store::Command::Patch {
            statuses: vec![(key.clone(), alone_status(since, SystemTime::now()))],
        };
        end_alone(&alone, || shared.submit(nothing()), || shared.submit(status())).await;
        eprintln!(
            "kithd: a leader answers: this node ran alone since unix {}s; it catches up with the cluster's store",
            unix(since)
        );
    });
}

/// A unit an earlier kithd left running that the start's sweep could not remove
/// ([`kith_runtime::Left`]), as this controller has a unit.
struct Left {
    id: String,
    devices: Vec<PathBuf>,
    handle: Handle,
}

pub fn run(
    shared: std::sync::Arc<Shared>,
    runtime: Result<Engine, String>,
    log_cap: u64,
    reserve: Option<u64>,
    image_grace: Duration,
    stopping: watch::Receiver<bool>,
) -> impl std::future::Future<Output = ()> {
    drive(crate::split::serving(), move || {
        units(shared, runtime, log_cap, reserve, image_grace, stopping)
    })
}

/// In split mode even a device change or a storage limit can wait on the root socket.
/// Poll the controller in order on its own thread. The daemon keeps driving I/O and
/// timers, and the blocking pool stays available for the starts the controller awaits.
async fn drive<F: std::future::Future<Output = ()>>(split: bool, work: impl FnOnce() -> F + Send + 'static) {
    if !split {
        return work().await;
    }
    let runtime = tokio::runtime::Handle::current();
    let (finished, done) = tokio::sync::oneshot::channel();
    let worker = std::thread::Builder::new().name("units".into()).spawn(move || {
        runtime.block_on(work());
        let _ = finished.send(());
    });
    match worker {
        Ok(thread) => {
            // Wait for the controller to stop its units before the daemon shuts down.
            let _ = done.await;
            if let Err(panic) = thread.join() {
                std::panic::resume_unwind(panic);
            }
        }
        Err(e) => eprintln!("kithd: workloads will not run: cannot start the unit controller: {e}"),
    }
}

async fn units(
    shared: std::sync::Arc<Shared>,
    runtime: Result<Engine, String>,
    log_cap: u64,
    reserve: Option<u64>,
    image_grace: Duration,
    mut stopping: watch::Receiver<bool>,
) {
    // Kept by process 1 (kith OS), what a kithd before this one started runs on: what of it is
    // still wanted is taken back below, the rest stopped; elsewhere all of it is stopped here.
    let runtime = runtime.map(|mut rt| {
        if let Some(here) = &mut rt.here {
            here.records = crate::init::is_init().then(|| UNITS.into());
        }
        rt
    });
    let swept = runtime.and_then(|rt| {
        // What a kithd before this one made, and this one takes back, is made here too: one the
        // root part does not take is left to the sweep below.
        let adopted = Direct::today(&shared.pods, rt.here.as_ref()).adopt();
        let kept = adopted.keys().cloned().collect();
        let left = |(id, devices, handle)| Left { id, devices, handle };
        let old = match &rt.here {
            // (The root part swept as it took those back, and said how many it removed.)
            None => (0, crate::root_part::remains().into_iter().map(left).collect()),
            Some(here) => {
                let (old, remain) = here.cleanup_but(&kept).map_err(|e| e.to_string())?;
                let remain = remain
                    .into_iter()
                    .map(|unit| left((unit.id, unit.devices, unit.handle.into())));
                (old, remain.collect::<Vec<_>>())
            }
        };
        Ok((rt, old, adopted))
    });
    let (runtime, adopted, left) = match swept {
        Ok((runtime, (old, left), adopted)) => {
            if old > 0 {
                eprintln!("kithd: removed {old} unit(s) left by an earlier run");
            }
            // Those the sweep could not remove still run: they hold their ids and devices, and are
            // deleted through the root part (made as the units it took back are) once they are gone.
            // One the root part does not take is not held (it could never be deleted): said once.
            let left = left
                .into_iter()
                .filter(|unit| match Direct::units().keep(&unit.id) {
                    Ok(()) => {
                        eprintln!(
                            "kithd: {} of an earlier run still has processes: stopping, it keeps its name and devices until they are gone",
                            unit.id
                        );
                        true
                    }
                    Err(e) => {
                        eprintln!("kithd: {e}");
                        false
                    }
                })
                .map(|unit| (unit.id.clone(), unit))
                .collect();
            if !adopted.is_empty() {
                let ids: Vec<&str> = adopted.keys().map(String::as_str).collect();
                eprintln!(
                    "kithd: {} unit(s) of an earlier run still run, or ended while no kithd did: taken back where still wanted ({})",
                    ids.len(),
                    ids.join(", ")
                );
            }
            (runtime, adopted, left)
        }
        Err(e) => {
            // The API still works, so resources can be inspected and edited.
            eprintln!("kithd: workloads will not run: {e}");
            let _ = stopping.changed().await;
            return;
        }
    };
    if let Err(e) = std::fs::create_dir_all(&shared.logs) {
        eprintln!("kithd: creating {}: {e}", shared.logs.display());
    }
    let disk = nix::sys::statvfs::statvfs(shared.logs.parent().unwrap_or(&shared.logs));
    if let (Some(reserve), Ok(disk)) = (reserve, disk)
        && reserve > disk.blocks() * disk.fragment_size()
    {
        eprintln!(
            "kithd: --storage-reserve {reserve} is more than the state disk holds, {} bytes: the disk is always under it, and the pod that wrote the most is replaced each count",
            disk.blocks() * disk.fragment_size()
        );
    }
    // After a restart this node's copy of the store is old news: a replica that was moved
    // off it while it was away is still written down as its own. So first catch up: a
    // write that has come back has everything before it.
    // With no leader, a node whose copy says `alone: run` goes on from the copy after `ALONE_AFTER`,
    // and says so (`record_alone`); any other waits for one.
    let alone = std::sync::Arc::new(AtomicBool::new(false));
    if let Some(cluster) = &shared.cluster {
        let runs_alone = {
            let file_store = shared.store.lock().expect("a handler panicked holding the store");
            file_store
                .store
                .get(&format!("Node/{}", cluster.me.name))
                .is_some_and(|node| node.spec["alone"] == "run")
        };
        let nothing = || kith_store::Command::Patch { statuses: Vec::new() };
        let start = tokio::select! {
            start = started(runs_alone, ALONE_AFTER, || shared.submit(nothing())) => start,
            _ = stopping.changed() => return,
        };
        if let Start::Alone(last) = start {
            eprintln!(
                "kithd: no leader answered for {}s ({last}): running alone from this node's copy of the store. {ALONE_RISKS}",
                ALONE_AFTER.as_secs()
            );
            alone.store(true, Ordering::Relaxed);
            record_alone(
                shared.clone(),
                cluster.me.name.clone(),
                alone.clone(),
                SystemTime::now(),
            );
        }
    }
    let mut exited = signal(SignalKind::child()).expect("installing a signal handler");
    let state = shared.logs.parent().unwrap_or(&shared.logs);
    let held = storage::held_at_write(state);
    eprintln!("kithd: pods' storage limits are held {}", storage::how(held));
    let projects = held.then(|| storage::Projects::read(state));
    let mut controller = Controller {
        runtime: std::sync::Arc::new(runtime),
        logs: shared.logs.clone(),
        log_cap,
        slots: BTreeMap::new(),
        jobs: BTreeMap::new(),
        owners: None,
        report: None,
        wiping: None,
        reserve,
        count: None,
        counted: None,
        leftovers: None,
        gone: None,
        gone_retry: None,
        low: false,
        replacing: BTreeMap::new(),
        missed: BTreeSet::new(),
        stop: std::sync::Arc::new(AtomicBool::new(false)),
        image_grace,
        pruning: None,
        pruned: None,
        clocks: None,
        floor: SystemTime::now(),
        look_failed: None,
        projects,
        scanned: None,
        adopted,
        policy: crate::policy::get(),
        before: before(&state.join("policy.json")),
        refused: BTreeSet::new(),
        alone,
        stuck: BTreeMap::new(),
        left,
        gens: BTreeMap::new(),
        surging: BTreeMap::new(),
        stopped_first: BTreeMap::new(),
    };
    loop {
        let wake = controller.reconcile(&shared, &stopping).await;
        if until_woken(&shared.changed, &mut exited, wake, &mut stopping).await {
            break;
        }
    }
    controller.stop.store(true, Ordering::Relaxed);
    stop_all(&mut controller.slots, crate::init::handing_over()).await;
    // A count or removal holds directories of the state disk open: it is waited for, a little,
    // so the disk can be unmounted once kithd is gone.
    let counts = controller
        .count
        .into_iter()
        .map(|job| ("the storage count".to_string(), job.waiting.map(drop).boxed()));
    let removals = controller.replacing.into_iter().filter_map(|(pod, (_, job))| {
        Some((
            format!("the removal of pod {pod}'s old files"),
            job?.waiting.map(drop).boxed(),
        ))
    });
    // An image's tree is one `remove_dir_all`, which the stop does not cut.
    let pruning = controller.pruning.into_iter().map(|job| {
        (
            "the removal of unused images".to_string(),
            job.waiting.map(drop).boxed(),
        )
    });
    // (A removal of set-aside directories, and of the scratch an earlier run left, holds the disk too.)
    let gone = controller.gone.into_iter().map(|job| {
        (
            "the removal of gone directories".to_string(),
            job.waiting.map(drop).boxed(),
        )
    });
    let leftovers = controller.leftovers.into_iter().map(|job| {
        (
            "the removal of scratch left by an earlier run".to_string(),
            job.waiting.map(drop).boxed(),
        )
    });
    let all = counts.chain(removals).chain(pruning).chain(gone).chain(leftovers);
    let left = wait_for_storage(all.collect(), Duration::from_secs(2)).await;
    if !left.is_empty() {
        eprintln!(
            "kithd: gave up waiting after 2 s for {}: the state disk may be busy; what a removal left (the scratch and the scratch.* levels beside it, each listed once, at most four directories open, never `..`, never across a file system) goes as trees of their own at its pod's next count, or with its replica directory once the pod is gone; an image half removed is out of the images already, and goes at the next look at them",
            left.join(", ")
        );
    }
}

/// Every unit stopped at kithd's end; but a hand-over to the next kithd (update.rs) stops none:
/// they run on, and it takes them back.
async fn stop_all(slots: &mut BTreeMap<String, Slot>, handing_over: bool) {
    if handing_over {
        eprintln!("kithd: handing over: units left running for the next kithd");
        return;
    }
    for (id, slot) in slots {
        stop(id, slot).await;
    }
}

/// Waits for the jobs (named for the log) to be done, up to `bound`: the names of those that
/// were not. A removal looks at the stop every 1,024 steps, so it is soon.
async fn wait_for_storage(
    jobs: Vec<(String, futures_util::future::BoxFuture<'static, ()>)>,
    bound: Duration,
) -> Vec<String> {
    let mut left: BTreeSet<String> = jobs.iter().map(|(what, _)| what.clone()).collect();
    let mut running: futures_util::stream::FuturesUnordered<_> =
        jobs.into_iter().map(|(what, job)| job.map(move |()| what)).collect();
    let deadline = tokio::time::Instant::now() + bound;
    while let Ok(Some(what)) = tokio::time::timeout_at(deadline, futures_util::StreamExt::next(&mut running)).await {
        left.remove(&what);
    }
    left.into_iter().collect()
}

/// Waits for the next pass: a store change or a child exit ends the wait at once, and `wake`
/// is the longest it lasts. Returns true when the node is stopping.
async fn until_woken(
    changed: &Notify,
    exited: &mut tokio::signal::unix::Signal,
    wake: Duration,
    stopping: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        _ = changed.notified() => false,
        _ = exited.recv() => false,
        // (Told by the root part, whose children they are, where that is a process of its own.)
        () = crate::split::ENDS.notified() => false,
        _ = tokio::time::sleep(wake) => false,
        _ = stopping.changed() => true,
    }
}

/// Deletes a unit's handle. One whose processes remain keeps it: the slot is `leaving` (its id
/// and devices held back) until a later pass finds it gone. A cleanup-only failure holds nothing.
async fn stop(id: &str, slot: &mut Slot) {
    let Some(handle) = slot.handle.take() else {
        slot.leaving = false;
        return;
    };
    slot.tried = Some(Instant::now());
    let deleted = delete(id, handle).await;
    stopped(id, slot, deleted);
}

/// What a delete gives back when the unit is still there: its handle, if it has one, and why.
type Undeleted = (Option<Handle>, String);

/// The unit `id` deleted by the root part, on a thread of its own: a delete kills the unit and
/// then waits, asleep between tries, for its cgroup to empty, and on kithd's thread the API, the
/// proxy and DNS would wait with it. Where the node has no thread to give, it runs here after all.
#[allow(clippy::result_large_err)] // the handle that comes back is the answer itself, moved once
async fn delete(id: &str, handle: Handle) -> Result<(), Undeleted> {
    let cell = std::sync::Arc::new(std::sync::Mutex::new(Some(handle)));
    let (theirs, (done, said)) = (cell.clone(), tokio::sync::oneshot::channel());
    let name = id.to_string();
    let spawned = std::thread::Builder::new().name("stop".into()).spawn(move || {
        let handle = theirs.lock().expect("nothing panics holding it").take();
        if let Some(handle) = handle {
            let _ = done.send(Direct::units().delete(handle, &name));
        }
    });
    if spawned.is_ok()
        && let Ok(deleted) = said.await
    {
        return deleted;
    }
    let handle = cell.lock().expect("nothing panics holding it").take();
    Direct::units().delete(
        handle.expect("the stop's thread took the handle and answered nothing: it panicked"),
        id,
    )
}

/// The unit `id` deleted again after a stop that failed (`stuck`: when each last failed). Its handle
/// comes back while processes of it remain; with none left, only a cleanup that failed, nothing is
/// held. A failure is said once, not at each retry.
async fn delete_again(id: &str, handle: Handle, stuck: &mut BTreeMap<String, Instant>) -> Option<Handle> {
    kept_if_stuck(id, delete(id, handle).await, stuck)
}

/// [`delete_again`] once the delete was tried: what is kept (and when it failed) is what still has processes.
fn kept_if_stuck<H>(
    id: &str,
    deleted: Result<(), (Option<H>, String)>,
    stuck: &mut BTreeMap<String, Instant>,
) -> Option<H> {
    let Err((left, error)) = deleted else {
        stuck.remove(id);
        return None;
    };
    if !stuck.contains_key(id) {
        eprintln!("kithd: {id}: {error}");
    }
    match left {
        Some(handle) => {
            stuck.insert(id.to_string(), Instant::now());
            Some(handle)
        }
        None => {
            stuck.remove(id);
            None
        }
    }
}

/// What a stop leaves in its slot once the delete was tried with `deleted`.
fn stopped(id: &str, slot: &mut Slot, deleted: Result<(), Undeleted>) {
    match deleted {
        Ok(()) => {
            // Gone: the "stopping" message of an earlier pass is over.
            if slot.message.as_deref().is_some_and(|m| m.starts_with("stopping: ")) {
                slot.message = None;
            }
        }
        Err((handle, error)) => {
            slot.handle = handle;
            if slot.handle.is_some() {
                slot.probes = None;
                if slot.state == "running" {
                    slot.state = "stopping";
                }
                let message = format!("stopping: {error}; its devices and name are held until it is gone");
                // Said once, not on every pass while it stays stuck.
                if slot.message.as_ref() != Some(&message) {
                    eprintln!("kithd: {id}: {error}");
                }
                slot.message = Some(message);
            } else {
                eprintln!("kithd: {id}: {error}");
                // (Its processes are gone: only the cleanup failed, and nothing is held.)
                if slot.message.as_deref().is_some_and(|m| m.starts_with("stopping: ")) {
                    slot.message = None;
                }
            }
        }
    }
    slot.leaving = slot.handle.is_some();
}

/// Stops the unit `id` if it has one. Its slot is kept while it is `leaving`, and once it is gone
/// unless it is dropped: `drop` marks one stopped to be replaced or dropped (see `kept_once_gone`).
async fn stop_unit(slots: &mut BTreeMap<String, Slot>, id: &str, drop: bool) {
    if let Some(mut slot) = slots.remove(id) {
        slot.drop |= drop;
        stop(id, &mut slot).await;
        if slot.leaving || kept_once_gone(slot.drop) {
            slots.insert(id.to_string(), slot);
        } else if let Some(dir) = slot.input_db {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Restarts what `kubectl delete pod` asked for (`marked`, taken here): each replica's slots are
/// stopped and set to start at once, whatever their restart policy says (`again`). The start is the
/// pass's own (step 3), which starts a slot once its `start_at` is due.
async fn apply_restarts(slots: &mut BTreeMap<String, Slot>, marked: &mut BTreeSet<(String, u32)>, now: Instant) {
    for (owner, replica) in std::mem::take(marked) {
        let ids: Vec<String> = slots
            .iter()
            .filter(|(_, slot)| slot.owner == owner && slot.replica == replica)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            stop_unit(slots, &id, false).await;
            if let Some(slot) = slots.get_mut(&id) {
                slot.state = "waiting";
                slot.start_at = Some(now);
                slot.restarted = Some(kith_api::store::now());
            }
        }
    }
}

/// Whether a slot whose handle is gone is kept. One stopped to be replaced or dropped is not: what
/// is wanted starts afresh. One that ended on its own is, with its state, exit code and restarts
/// (and its backoff), so it is not run again.
fn kept_once_gone(drop: bool) -> bool {
    !drop
}

/// Whether the running container `slot` takes the devices of `new` as it runs, with no new start
/// (see `in_place`). Then a difference in devices alone is no reason to replace it: a plug that is
/// refused is tried again at the next pass, and the unit keeps running.
fn plugs_in_place(slot: &Slot, new: &Slot) -> bool {
    let running = slot.handle.is_some() && !slot.leaving && matches!(slot.run, Run::Container(_));
    running && devices_in_place(slot, new)
}

/// Whether `new` differs from `slot` in input devices alone, all of which the container takes as it
/// runs (see `in_place`). Only a running container can be given them (see `plugs_in_place`).
fn devices_in_place(slot: &Slot, new: &Slot) -> bool {
    let (was, now): (BTreeSet<&PathBuf>, BTreeSet<&PathBuf>) =
        (slot.devices.iter().collect(), new.devices.iter().collect());
    let gone: Vec<&PathBuf> = was.difference(&now).copied().filter(|path| !path.exists()).collect();
    in_place(&was, &now, &gone)
}

/// Why a unit `id` of `owner`, with the device nodes `devices`, waits: a unit still stopping has its
/// id, and the device nodes it had (its processes may still hold them). Units of one owner share one
/// set of devices, so a sibling's hold is the owner's own and does not hold it back. `None` when
/// nothing is held.
fn held_by_leaving(
    id: &str,
    owner: &str,
    devices: &[PathBuf],
    leaving: &[(String, String, Vec<PathBuf>)],
) -> Option<String> {
    leaving.iter().find_map(|(other, other_owner, held)| {
        if other == id {
            return Some(format!("waiting: {other} is still stopping: its processes remain"));
        }
        if other_owner == owner {
            return None;
        }
        devices
            .iter()
            .find(|path| held.contains(path))
            .map(|path| format!("waiting: {other} is still stopping and has {}", path.display()))
    })
}

/// The units still stopping, each with its owner and the device nodes it holds: the slots that
/// leave, and `left`, the units an earlier kithd left running, which have no slot and no owner (so
/// nobody shares their devices: they are refused to every other unit).
fn leaving_of<'a>(
    slots: &BTreeMap<String, Slot>,
    left: impl Iterator<Item = (&'a String, &'a [PathBuf])>,
) -> Vec<(String, String, Vec<PathBuf>)> {
    let slots = slots.iter().filter(|(_, s)| s.leaving);
    let slots = slots.map(|(id, s)| (id.clone(), s.owner.clone(), s.devices.clone()));
    slots
        .chain(left.map(|(id, devices)| (id.clone(), String::new(), devices.to_vec())))
        .collect()
}

/// May a container that was given the device nodes `was` be given `now` as it runs, with
/// no new start? Where input devices alone came or went, it had one when it started (so
/// its `/dev/input` is there), and each it loses is in `gone`: no longer on the node.
fn in_place(was: &BTreeSet<&PathBuf>, now: &BTreeSet<&PathBuf>, gone: &[&PathBuf]) -> bool {
    let plugged = |path: &&PathBuf| kith_runtime::plugged(path);
    was != now
        && was.iter().any(plugged)
        && was.symmetric_difference(now).all(plugged)
        && was.difference(now).all(|path| gone.contains(path))
}

/// Is a unit that ended with `code` started again? One that runs first (`init`) is run
/// until it ends well, and then no more. A machine whose guest did not switch it off (`reset`) did not
/// end for good, though its hypervisor ended well.
fn again(policy: &RestartPolicy, init: bool, code: i32, reset: bool) -> bool {
    match (policy, init) {
        (RestartPolicy::Never, _) => false,
        (RestartPolicy::OnFailure, _) | (_, true) => code != 0 || reset,
        (RestartPolicy::Always, false) => true,
    }
}

/// Whether a machine is off now that its QEMU ended, with `code` and `told` why (nothing: it was not heard), and
/// what is said of it. QEMU ends well for a guest that switched itself off, for one that asked for a restart
/// and for a signal: only the first is off.
pub(crate) fn machine_end(told: Option<&str>, code: i32) -> (bool, Option<String>) {
    match told {
        Some("guest-shutdown") => (true, Some(OFF.into())),
        Some("guest-reset") => (false, Some("the guest asked for a restart".into())),
        Some(why) => (false, Some(format!("{ENDED}, not by its guest: {why}"))),
        None if code == 0 => (false, Some(format!("{ENDED} and did not say why"))),
        None => (false, None),
    }
}

/// Is the unit `said` (of a status) a machine that switched itself off? (What else is said of it comes after.)
pub(crate) fn is_off(said: &Value) -> bool {
    said["state"] == "exited" && said["message"].as_str().is_some_and(|why| why.starts_with(OFF))
}

/// The revision of the Workload under which its machine `unit` of `replica` switched itself off, or null: what
/// the unit's node says (`containers`) or, where no node says anything of it, what the leader kept (`off`).
pub(crate) fn off_as<'a>(status: &'a Value, replica: u32, unit: &str) -> &'a Value {
    let mut said = status["containers"].as_array().into_iter().flatten();
    match said.find(|said| said["replica"] == replica && said["name"] == unit) {
        Some(said) if is_off(said) => &said["revision"],
        Some(said) if said["state"] == "running" => &Value::Null,
        _ => &status["off"][format!("{replica}/{unit}")],
    }
}

/// The machines of the Workload `resource` that are off by their guest's own hand (`off` of its status, kept by
/// the leader): `REPLICA/UNIT` to the revision they ran as. They stay off wherever their replica goes, until the
/// Workload is applied anew or the replica is restarted.
pub(crate) fn off(resource: &Resource, replicas: u64) -> Value {
    let status = resource.status.as_ref().unwrap_or(&Value::Null);
    let vms = resource.spec["template"]["vms"].as_array().into_iter().flatten();
    let names: Vec<&str> = vms.filter_map(|vm| vm["name"].as_str()).collect();
    let all = (0..replicas as u32).flat_map(|replica| names.iter().map(move |name| (replica, *name)));
    let all = all.map(|(replica, name)| (format!("{replica}/{name}"), off_as(status, replica, name).clone()));
    // (Applied since, it is started: a revision that is not the Workload's any more is of no use.)
    let now = resource.metadata.revision;
    Value::Object(all.filter(|(_, was)| was.is_u64() && was.as_u64() == now).collect())
}

/// How long a unit that ended waits before it is started again, having ended `failures`
/// times in a row (a unit that ran a minute starts the count over, and is started at once
/// that time too): not at all the first time, then as [`backoff`] has it for one that
/// keeps ending.
fn restart_wait(failures: u32) -> Duration {
    failures.checked_sub(2).map_or(Duration::ZERO, backoff)
}

/// `1s, 2s, 4s … 60s`.
fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1 << failures.min(6)).min(Duration::from_secs(60))
}

/// What every unit id (so every log file and cgroup) of one Workload, NodeWorkload or Job starts
/// with. `_` cannot appear in a resource name, so it separates the parts.
fn id_prefix(kind: &str, namespace: &str, name: &str) -> String {
    let kind = match kind {
        "Job" => "j",
        "NodeWorkload" => "n",
        _ => "w",
    };
    format!("{kind}_{namespace}_{name}_")
}

/// The Workload (`NS/NAME`) the unit with id `id` (`w_NS_NAME_REPLICA_UNIT`) is a unit of: what
/// [`id_prefix`] made, read back. None for a Job's or a NodeWorkload's unit, and for what is no
/// unit id.
pub fn workload_of_unit(id: &str) -> Option<String> {
    let mut parts = id.splitn(4, '_');
    let (_, namespace, name, rest) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    (!rest.is_empty() && id.starts_with(&id_prefix("Workload", namespace, name))).then(|| format!("{namespace}/{name}"))
}

/// The id of the pod that replica `replica` of the resource with the store key `owner` is,
/// where its template says `pod`: what its units' ids start with.
pub fn pod_of(owner: &str, replica: u32) -> String {
    let mut parts = owner.split('/');
    let (kind, namespace, name) = (parts.next(), parts.next(), parts.next());
    let prefix = id_prefix(
        kind.unwrap_or_default(),
        namespace.unwrap_or_default(),
        name.unwrap_or_default(),
    );
    format!("{prefix}{replica}")
}

/// The pod whose storage a unit is counted, limited and replaced with: its own, so that the two
/// generations of a replica being replaced beside the old have each a limit and a project, and what
/// one writes past its own does not replace the other. (Files and scratch stay the replica's: `pod_of`.)
fn storage_pod(slot: &Slot) -> String {
    let own = slot.pod.as_ref().map(|(pod, _)| pod.clone());
    own.unwrap_or_else(|| pod_of(&slot.owner, slot.replica))
}

/// Per pod with a container: its storage limit, the sum of what its containers state in
/// `resources.storage` (`None` where none does).
fn pod_limits(slots: &BTreeMap<String, Slot>) -> BTreeMap<String, Option<u64>> {
    let mut limits: BTreeMap<String, Option<u64>> = BTreeMap::new();
    for slot in slots.values() {
        let Run::Container(c) = &slot.run else { continue };
        let limit = limits.entry(storage_pod(slot)).or_default();
        if let Some(bytes) = c.resources.as_ref().and_then(|r| r.storage.as_ref()?.bytes()) {
            *limit = Some(limit.unwrap_or(0).saturating_add(bytes));
        }
    }
    limits
}

/// The id of a unit: of the second generation of its replica where `b` (see `pod_id`).
fn unit_id(prefix: &str, replica: u32, b: bool, unit: &str) -> Result<String, String> {
    // (Not `.` or `..`: a unit's name is a directory's too, under its replica's.)
    let ok = !unit.is_empty()
        && unit.bytes().any(|b| b != b'.')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    match ok {
        // (And one the root part takes for a name: it is asked of a unit by its id alone.)
        true => {
            let id = format!("{prefix}{replica}{}_{unit}", if b { "b" } else { "" });
            crate::root_part::label("unit id", &id).map(|()| id)
        }
        false => Err(format!("unit name `{unit}`: use letters, digits, `-` and `.`")),
    }
}

/// The pod of one generation of a replica: `pod_of`'s for the first, and for the second (the new
/// replica a rolling update starts beside the old) another network namespace, as its own.
fn pod_id(owner: &str, replica: u32, b: bool) -> String {
    format!("{}{}", pod_of(owner, replica), if b { "b" } else { "" })
}

/// A slot of the second generation of its replica (its pod is not the one `pod_of` names).
fn is_second(slot: &Slot) -> bool {
    slot.pod
        .as_ref()
        .is_some_and(|(pod, _)| *pod != pod_of(&slot.owner, slot.replica))
}

/// The generation that answers for a replica (true: the second): the one its update began,
/// once that is ready, or the only one.
fn live_gen(
    gens: &BTreeMap<(String, u32), bool>,
    surging: &Surging,
    slots: &BTreeMap<String, Slot>,
    owner: &str,
    replica: u32,
) -> bool {
    let key = (owner.to_string(), replica);
    let new = gens.get(&key).copied().unwrap_or(false);
    match surging.contains_key(&key) && !second_is_live(slots, owner, replica, new) {
        true => !new,
        false => new,
    }
}

/// Of a replica being replaced beside the old, the generation that answers: the one the status tells of.
fn answers(
    gens: &BTreeMap<(String, u32), bool>,
    surging: &Surging,
    slots: &BTreeMap<String, Slot>,
    slot: &Slot,
) -> bool {
    is_second(slot) == live_gen(gens, surging, slots, &slot.owner, slot.replica)
}

#[derive(Debug, PartialEq, Eq)]
enum RollStep {
    Wait,
    InProgress,
    Replace,
    Start,
}

/// Choose a step before changing any slots. A pending replacement can be
/// discarded while its old generation still serves.
fn roll_step(surge: Option<Option<Instant>>, ready: bool, allowed: impl FnOnce(bool) -> bool) -> RollStep {
    let serving = match surge {
        Some(Some(_)) => return RollStep::InProgress, // The old generation is draining.
        Some(None) => false,                          // Only the pending generation would stop.
        None => ready,
    };
    if !allowed(serving) {
        if surge.is_some() {
            RollStep::InProgress
        } else {
            RollStep::Wait
        }
    } else if serving {
        RollStep::Start
    } else {
        RollStep::Replace
    }
}

/// Each node chooses its lowest changed replica locally. A serving replica must also wait
/// for every other placement to report ready and each lower number to reach this revision.
/// During a move only the node named by the scheduler speaks for a replica.
fn may_roll(
    ready: bool,
    others_ready: bool,
    pick: u32,
    current: Option<&Resource>,
    me: &str,
    revision: Option<u64>,
    unreachable: impl Fn(&str) -> bool,
) -> bool {
    // Placement can change without a new spec revision. Even a failed copy has
    // to belong to this node and the update must still be current.
    let Some(status) = current
        .filter(|r| r.metadata.revision == revision)
        .and_then(|r| r.status.as_ref())
    else {
        return false;
    };
    let Some(nodes) = status["nodes"].as_object() else {
        return false;
    };
    if nodes.get(&pick.to_string()).and_then(Value::as_str) != Some(me) {
        return false;
    }
    if !ready {
        return true;
    }
    if !others_ready {
        return false;
    }
    let mut remote = BTreeMap::new();
    for (number, node) in nodes {
        let (Ok(number), Some(node)) = (number.parse::<u32>(), node.as_str()) else {
            return false;
        };
        if node != me {
            if unreachable(node) {
                return false;
            }
            remote.insert(number, (node, false));
        }
    }
    for unit in status["containers"].as_array().into_iter().flatten() {
        let Some(number) = unit["replica"].as_u64().and_then(|n| u32::try_from(n).ok()) else {
            continue;
        };
        let Some((node, seen)) = remote.get_mut(&number) else {
            continue;
        };
        if unit["node"].as_str() != Some(*node) {
            continue;
        }
        if unit["ready"] != true || (number < pick && unit["revision"].as_u64() != revision) {
            return false;
        }
        *seen = true;
    }
    remote.values().all(|(_, seen)| *seen)
}

/// What the status says of a unit: its revision and whether it is ready (a probe passed, if it has one).
fn unit_status(slot: &Slot) -> Value {
    json!({ "name": slot.run.name(), "replica": slot.replica, "state": slot.state, "ready": slot.ready(), "restarts": slot.restarts, "revision": slot.revision })
}

/// How often the status says how far a pull is.
const PULL_SAID: Duration = Duration::from_secs(1);

/// The status of a workload while this node pulls the image of `unit`: what `live` says of the
/// units of this node, as it says it (a serving unit of a replica being updated stays ready, with
/// its `gen`), the unit of the pull with `pull` (layers and bytes, done and in all) added. Only
/// what a worker may report is in it (`worker::report`), and no unit is taken away; `unit` is added
/// only where this node has said nothing of that replica yet. No other unit keeps a `pull`: one
/// pull goes on at a time here, so a `pull` left on another unit is a stale one.
///
/// With no `pull` (the pull of `unit` is over) it is the same status with every `pull` taken off,
/// or none at all where no unit of this node carries one (nothing to take off: a report of no
/// units would say that this node runs none).
fn pulling(
    live: Option<&Value>,
    node: &str,
    job: bool,
    unit: &Value,
    pull: Option<kith_runtime::Progress>,
) -> Option<Value> {
    pulling_from(live, node, job, unit, pull, false)
}

/// `pulling`, with `sure` for a clear that is made even where `live` shows no `pull` to take off:
/// a report that was cut off may still land, and `live` does not have it yet. The status then holds
/// the units of this node as they are, `unit` among them (never none: that would say it runs none).
fn pulling_from(
    live: Option<&Value>,
    node: &str,
    job: bool,
    unit: &Value,
    pull: Option<kith_runtime::Progress>,
    sure: bool,
) -> Option<Value> {
    // (What `worker::report` takes of a Job, and of the rest.)
    const JOB: [&str; 8] = [
        "state",
        "succeeded",
        "failed",
        "observedRevision",
        "containers",
        "message",
        "notes",
        "hookRun",
    ];
    const REST: [&str; 3] = ["replicas", "containers", "notes"];
    let said: &[&str] = if job { &JOB } else { &REST };
    let mut status = json!({});
    for (field, value) in live.and_then(Value::as_object).into_iter().flatten() {
        if said.contains(&field.as_str()) {
            status[field] = value.clone();
        }
    }
    let mut ours: Vec<Value> = status["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|other| other["node"].as_str().is_none_or(|n| n == node))
        .cloned()
        .collect();
    let stale = ours.iter().any(|other| other.get("pull").is_some());
    // (Each unit as a worker may report it: the store's `node` and the leader's `restarted` are not
    // the node's to send back, and `worker::report` refuses the whole report for either. The `pull`
    // is taken off here and given below.)
    for other in &mut ours {
        if let Some(other) = other.as_object_mut() {
            other.retain(|field, _| field.as_str() != "pull" && crate::worker::UNIT.contains(&field.as_str()));
        }
    }
    let Some(pull) = pull else {
        return (stale || sure).then(|| {
            if ours.is_empty() {
                ours.push(unit.clone());
            }
            status["containers"] = json!(ours);
            status
        });
    };
    let of_replica = |other: &Value| other["name"] == unit["name"] && other["replica"] == unit["replica"];
    let at = match ours.iter().position(of_replica) {
        Some(at) => at,
        None => {
            ours.push(unit.clone());
            ours.len() - 1
        }
    };
    // (The counts are a registry's word; a report holds each within its caps, whatever it said.)
    ours[at]["pull"] = json!({
        "layers": pull.layers.min(1 << 16),
        "layersTotal": pull.layers_total.min(1 << 16),
        "bytes": pull.bytes.min(1 << 50),
        "bytesTotal": pull.bytes_total.min(1 << 50),
    });
    status["containers"] = json!(ours);
    Some(status)
}

/// Whether a pull that is at `now` is worth a status write (each is one through the cluster's
/// log) after the one at `last`, said `since` ago: another layer is done, or the bytes moved by
/// a twentieth of the whole, or it has been five seconds.
fn pull_worth_saying(last: Option<kith_runtime::Progress>, now: kith_runtime::Progress, since: Duration) -> bool {
    let Some(last) = last else { return true };
    last.layers != now.layers
        || last.layers_total != now.layers_total
        || now.bytes.abs_diff(last.bytes) >= (now.bytes_total / 20).max(1)
        || (last != now && since >= Duration::from_secs(5))
}

/// Every unit of the generation `b` of the replica is ready: it answers for the replica.
fn second_is_live(slots: &BTreeMap<String, Slot>, owner: &str, replica: u32, b: bool) -> bool {
    let units: Vec<&Slot> = slots
        .values()
        .filter(|slot| slot.owner == owner && slot.replica == replica && is_second(slot) == b)
        .collect();
    !units.is_empty() && units.iter().all(|slot| slot.ready())
}

/// How long the old replica of a surge runs on once its replacement is ready: what a Service on
/// another node, still going to it, is given to see the new one answers.
const DRAIN: Duration = Duration::from_secs(3);

fn drained(ready_since: Option<Instant>) -> bool {
    ready_since.is_some_and(|at| at.elapsed() >= DRAIN)
}

/// How long a replacement is given to answer, beside the start deadlines of its liveness probes,
/// before the status says what it lacks.
const SLOW: Duration = Duration::from_secs(30);

/// The generation (true: the second) of the replica that the unit `id` is of, if it is of it.
fn gen_of(owner: &str, replica: u32, id: &str) -> Option<bool> {
    let rest = id.strip_prefix(&pod_of(owner, replica))?;
    match (rest.starts_with('_'), rest.starts_with("b_")) {
        (true, _) => Some(false),
        (_, true) => Some(true),
        _ => None,
    }
}

/// The pod a unit's id names (`{pod}_{unit}`: a unit's name has no `_`).
fn pod_of_unit(id: &str) -> &str {
    id.rsplit_once('_').map_or(id, |(pod, _)| pod)
}

/// The time `/proc/PID/stat` says its process started, in clock ticks after boot (field 22, after
/// a name that may hold spaces and parentheses).
pub(crate) fn starttime_of(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

/// Which generation a replica is wanted as when a kithd started again finds both of its generations
/// running (the old and the one its update began) and does not know which is which: the one that is
/// wanted as it runs is the new, and the other the old; where both or neither is, the one whose
/// processes started later (`starts`, by unit id); the second where that is not known either.
/// ponytail: a third update begun in the same stretch is not told apart; the old is held either way.
fn adopted_gen(
    marks: &BTreeMap<String, String>,
    starts: &BTreeMap<String, u64>,
    wanted: &BTreeMap<String, Slot>,
    owner: &str,
    replica: u32,
) -> bool {
    let runs = |second: bool| {
        wanted
            .iter()
            .filter(|(_, s)| s.owner == owner && s.replica == replica && is_second(s) == second)
            .any(|(id, s)| marks.get(id).is_some_and(|was| *was == mark(s)))
    };
    if runs(false) != runs(true) {
        return runs(true);
    }
    let began = |second: bool| {
        let of = starts
            .iter()
            .filter(|(id, _)| gen_of(owner, replica, id) == Some(second));
        of.map(|(_, at)| *at).min()
    };
    match (began(false), began(true)) {
        (Some(first), Some(second)) => second >= first,
        _ => true,
    }
}

/// What a kithd started again makes of a replica it finds running: `(second, surge)`, the generation
/// wanted and whether the other is held beside it till that answers. Both generations found: the one
/// that [`adopted_gen`] says is new, the other held. One found that is not as wanted: the other
/// generation, where the replica could run twice (as the update itself would, see `no_surge`), so that
/// it is not down for the new one's pull and init; else the one found, replaced as ever.
/// ponytail: no `no_room` check here (what runs is not in `slots`), and no stopped-first note.
fn after_restart(
    marks: &BTreeMap<String, String>,
    starts: &BTreeMap<String, u64>,
    wanted: &BTreeMap<String, Slot>,
    owner: &str,
    replica: u32,
    root: bool,
) -> (bool, bool) {
    let ran = |second: bool| marks.keys().any(|id| gen_of(owner, replica, id) == Some(second));
    if ran(false) && ran(true) {
        return (adopted_gen(marks, starts, wanted, owner, replica), true);
    }
    let found = ran(true);
    let as_wanted = marks
        .iter()
        .filter(|(id, _)| gen_of(owner, replica, id) == Some(found))
        .all(|(id, was)| wanted.get(id).is_some_and(|s| mark(s) == *was));
    let other: Vec<&Slot> = wanted
        .values()
        .filter(|s| s.owner == owner && s.replica == replica && is_second(s) != found)
        .collect();
    let surge = !as_wanted && !other.is_empty() && other.iter().all(|s| s.rolling) && no_surge(&other, root).is_none();
    (found != surge, surge)
}

/// What a slot about to start does with the unit adopted under its id, whose mark it was started as.
#[derive(Debug, PartialEq)]
enum Taken {
    /// None adopted: start it.
    Free,
    /// As it ran: taken back.
    Take,
    /// Another mark, and not stopped yet (a stop that failed): the slot waits, as for a leaving one.
    Stuck,
}

fn taken_back(was: Option<&str>, now: &str) -> Taken {
    match was {
        None => Taken::Free,
        Some(was) if was == now => Taken::Take,
        Some(_) => Taken::Stuck,
    }
}

/// A stop of an adopted unit that failed is tried again at most every `STOP_RETRY` (`tried`: the last).
fn retry_due(tried: Option<Instant>) -> bool {
    tried.is_none_or(|at| at.elapsed() >= STOP_RETRY)
}

/// What the held loop does with an adopted unit nothing wants under its mark.
#[derive(Debug, PartialEq)]
enum HeldStep {
    /// Kept: it is held by an update still going, runs, and its pod is taken back.
    Keep,
    /// Stopped: it is not held, its pod could not be taken back, or it has ended (a unit that
    /// ended answers nobody); a stop that failed before is tried again once its retry is due.
    Stop,
    /// Left for the next pass: a stop that failed too lately to be tried again.
    Wait,
}

/// Whether the set-aside directories are removed in a job now: some are waiting, and a removal that left
/// some behind was a tick ago or more (`retry`, its time).
fn gone_due(pending: bool, retry: Option<Instant>, now: Instant) -> bool {
    pending && retry.is_none_or(|at| now >= at)
}

/// What the held loop does with an adopted unit nothing wants under its mark, from its handle: whether
/// its process ended is asked of it (an ended unit answers nobody), and `adopt` takes its pod back,
/// asked only for a live unit that `holder` holds.
fn held_decision(handle: &mut Handle, holder: Option<&str>, adopt: impl FnOnce(&str) -> bool, retry: bool) -> HeldStep {
    let ended = !matches!(handle.try_wait(), Ok(None));
    let adopted = match holder {
        Some(owner) if !ended => adopt(owner),
        _ => false,
    };
    held_step(holder.is_some(), ended, adopted, retry)
}

/// The keep-or-stop choice for an adopted unit: `held` by an update, `ended` (its process is gone),
/// `adopted` (its pod taken back, which a held unit needs), `retry` (its last failed stop is due).
fn held_step(held: bool, ended: bool, adopted: bool, retry: bool) -> HeldStep {
    if held && !ended && adopted {
        HeldStep::Keep
    } else if retry {
        HeldStep::Stop
    } else {
        HeldStep::Wait
    }
}

/// The pods of the adopted units `ids` that are [`held`]: they answer without a slot, so they are
/// taken back and kept like the pods of the slots.
fn held_pods<'a>(
    ids: impl IntoIterator<Item = &'a str>,
    surging: &Surging,
    wanted: &BTreeMap<String, Slot>,
) -> BTreeSet<String> {
    let held = ids.into_iter().filter(|id| held(surging, wanted, id));
    held.map(|id| pod_of_unit(id).to_string()).collect()
}

/// An adopted unit nothing wants that is the old generation of a replica whose new one has not
/// answered (and drained) yet: it goes on answering till then.
fn held(surging: &Surging, wanted: &BTreeMap<String, Slot>, id: &str) -> bool {
    held_by(surging, wanted, id).is_some()
}

/// The owner whose update holds the unit `id`, if one does (see [`held`]).
fn held_by<'a>(surging: &'a Surging, wanted: &BTreeMap<String, Slot>, id: &str) -> Option<&'a str> {
    if wanted.contains_key(id) {
        return None;
    }
    surging.iter().find_map(|((owner, replica), (_, ready_since))| {
        let rest = id.strip_prefix(&pod_of(owner, *replica));
        let of = rest.is_some_and(|rest| rest.starts_with('_') || rest.starts_with("b_"));
        (!drained(*ready_since) && of).then_some(owner.as_str())
    })
}

/// What the status says of the replicas of `owner` being updated, `(replica, words)`: why one was
/// stopped first, and for one whose replacement does not answer after `SLOW` what that lacks.
fn update_says(
    gens: &BTreeMap<(String, u32), bool>,
    surging: &Surging,
    slots: &BTreeMap<String, Slot>,
    owner: &str,
    stopped: Option<&(u32, String)>,
) -> Vec<(u32, String)> {
    let mut says: Vec<(u32, String)> = stopped.cloned().into_iter().collect();
    for ((_, replica), (began, ready_since)) in surging.iter().filter(|((o, _), _)| o == owner) {
        let new = gens.get(&(owner.to_string(), *replica)).copied().unwrap_or(false);
        let units: Vec<&Slot> = slots
            .values()
            .filter(|s| s.owner == owner && s.replica == *replica && is_second(s) == new)
            .collect();
        let start = units.iter().filter_map(|s| match &s.run {
            Run::Container(c) => c.liveness.as_ref()?.start_seconds,
            Run::Exec(_) => None,
        });
        let given = SLOW + Duration::from_secs(start.max().unwrap_or(0).into());
        if ready_since.is_some() || units.is_empty() || began.elapsed() < given {
            continue;
        }
        let lacks: Vec<String> = units
            .iter()
            .filter(|s| !s.ready())
            .map(|s| format!("{}: {}", s.run.name(), s.message.as_deref().unwrap_or(s.state)))
            .collect();
        says.push((
            *replica,
            format!(
                "rolling update: replica {replica}'s replacement is not ready after {} s ({}); the old one still answers",
                began.elapsed().as_secs(),
                lacks.join(", ")
            ),
        ));
    }
    says
}

/// Why a replica of these units (as the update wants them) cannot run twice at once, if it
/// cannot: what is held once on a node (its network, a device, a volume) or not a container.
fn no_surge(units: &[&Slot], root: bool) -> Option<String> {
    let reason = if !root || units.iter().any(|slot| slot.pod.is_none()) {
        "its units share the node's network (a pod, which kithd makes as root, has its own)"
    } else if units
        .iter()
        .any(|slot| !slot.devices.is_empty() || slot.seat.is_some() || !slot.dmem.is_empty())
    {
        "it holds a device or a seat, which a second replica could not have as well"
    } else if units.iter().any(|slot| !slot.volumes.is_empty()) {
        "it mounts a volume, which a second replica could not have as well"
    } else if units.iter().any(|slot| match &slot.run {
        Run::Container(c) => c.volume_mounts.iter().any(|m| m.scratch.is_some()),
        Run::Exec(_) => false,
    }) {
        // (A ConfigMap's files are the replica's too, but what is written is what is wanted: ponytail.)
        "it mounts a scratch, which both its replicas would share"
    } else if units.iter().any(|slot| !matches!(slot.run, Run::Container(_))) {
        "it has a unit that is not a container"
    } else {
        return None;
    };
    Some(reason.into())
}

/// The CPUs and bytes of memory the units ask for.
fn asks(slot: &Slot) -> (f64, f64) {
    let resources = match &slot.run {
        Run::Container(c) => &c.resources,
        Run::Exec(e) => &e.resources,
    };
    let each = |q: Option<&kith_api::kinds::Quantity>| q.map_or(0.0, |q| q.value());
    resources
        .as_ref()
        .map_or((0.0, 0.0), |r| (each(r.cpu.as_ref()), each(r.memory.as_ref())))
}

/// Why the node, which has `capacity` (CPUs, bytes of memory), has no room for the units `new`
/// beside what its slots ask for, if it has none. What asks for nothing needs no room, and a
/// capacity not known (0) is no ground to refuse.
fn no_room(capacity: (f64, f64), slots: &BTreeMap<String, Slot>, new: &[&Slot]) -> Option<String> {
    let sum = |units: &mut dyn Iterator<Item = &Slot>| units.map(asks).fold((0.0, 0.0), |a, b| (a.0 + b.0, a.1 + b.1));
    let extra = sum(&mut new.iter().copied());
    let used = sum(&mut slots.values());
    if capacity.0 > 0.0 && extra.0 > 0.0 && used.0 + extra.0 > capacity.0 {
        return Some(format!(
            "this node has no CPU to spare for a second replica ({} of {})",
            used.0 + extra.0,
            capacity.0
        ));
    }
    if capacity.1 > 0.0 && extra.1 > 0.0 && used.1 + extra.1 > capacity.1 {
        return Some(format!(
            "this node has no memory to spare for a second replica ({} of {} bytes)",
            used.1 + extra.1,
            capacity.1
        ));
    }
    None
}

/// The replica numbers the scheduler gave to the nodes of a NodeWorkload (not in a row:
/// a node that stops matching leaves a gap).
fn bound(resource: &Resource) -> Vec<u32> {
    let nodes = resource.status.as_ref().and_then(|s| s["nodes"].as_object());
    nodes
        .into_iter()
        .flatten()
        .filter_map(|(number, _)| number.parse().ok())
        .collect()
}

/// The template of a Workload, NodeWorkload or Job, and how many replicas (or runs) it has.
pub(crate) fn template_of(resource: &Resource) -> Result<(Template, u32), String> {
    match resource.kind.as_str() {
        "Workload" => kith_yaml::from_value::<WorkloadSpec>(&resource.spec).map(|s| s.template),
        "Job" => kith_yaml::from_value::<JobSpec>(&resource.spec).map(|s| s.template),
        "NodeWorkload" => kith_yaml::from_value::<NodeWorkloadSpec>(&resource.spec).map(|s| s.template),
        kind => return Err(format!("a {kind} runs nothing")),
    }
    .map(|template| (template, count_of(resource)))
    .map_err(|e| format!("cannot read this {}: {e}", resource.kind))
}

/// How many replicas (or runs) a Workload, NodeWorkload or Job has, whether or not its template can be read.
pub(crate) fn count_of(resource: &Resource) -> u32 {
    let said = |field: &str| resource.spec[field].as_u64().and_then(|n| u32::try_from(n).ok());
    match resource.kind.as_str() {
        // (A sleeping Workload, T-1210, keeps its `spec.replicas` and runs none.)
        "Workload" if resource.status.as_ref().is_some_and(|status| status["asleep"] == true) => 0,
        "Workload" => said("replicas").unwrap_or(1),
        "Job" => said("completions").unwrap_or(1),
        // One copy for each node the scheduler has given a number to.
        _ => bound(resource).len() as u32,
    }
}

/// What runs here of a Workload, NodeWorkload or Job whose template this kithd cannot read: one that
/// uses a field of a newer kithd, on a node not updated yet or taken back to its earlier version. What
/// runs goes on as it was started, for as long as the replica is this node's; nothing of it is started
/// that did not run, for what the field asks (a limit, a rule) would be left out in silence.
struct Unread {
    /// Why, for the status.
    why: String,
    /// The replicas (a Job's runs) that are this node's to run.
    here: Vec<u32>,
    /// Its replicas are pods, with a network to take back.
    pod: bool,
    /// The first unit of its template, for a replica that does not run.
    first: String,
    /// Device nodes that are another's now and not its own: a unit that has one is stopped.
    taken: BTreeSet<PathBuf>,
}

impl Unread {
    fn of(
        resource: &Resource,
        me: Option<&str>,
        why: &str,
        granted: &BTreeMap<String, crate::claims::Granted>,
    ) -> Unread {
        let nodes = resource.status.as_ref().map(|status| &status["nodes"]);
        let on = |number: u32| me.is_none_or(|me| nodes.is_some_and(|nodes| nodes[number.to_string()] == me));
        let here = match (resource.kind.as_str(), me) {
            ("NodeWorkload", None) => vec![0],
            ("NodeWorkload", Some(_)) => bound(resource).into_iter().filter(|n| on(*n)).collect(),
            // (A Job is run by one node, all of its runs.)
            ("Job", _) => (0..count_of(resource)).filter(|_| on(0)).collect(),
            _ => (0..count_of(resource)).filter(|n| on(*n)).collect(),
        };
        let template = &resource.spec["template"];
        let mut units = ["containers", "exec", "vms"]
            .into_iter()
            .flat_map(|list| template[list].as_array().into_iter().flatten());
        let key = resource.key();
        let own = granted.get(&key).map(|own| &own.devices);
        let others = granted.iter().filter(|(owner, _)| **owner != key);
        Unread {
            why: format!(
                "{why}: written for a newer kithd than this node's? Nothing of it is started or changed until this node can read it"
            ),
            here,
            pod: template["pod"] == true,
            first: units.find_map(|unit| unit["name"].as_str()).unwrap_or("?").into(),
            taken: others
                .flat_map(|(_, theirs)| &theirs.devices)
                .filter(|path| !own.is_some_and(|own| own.contains(path)))
                .cloned()
                .collect(),
        }
    }

    /// What is said of what runs. (Only what process 1 started outlives its kithd.)
    fn runs(&self) -> String {
        let when = if crate::init::is_init() {
            " under a policy that allows less"
        } else {
            ""
        };
        format!(
            "{}; what runs of it goes on as it was started, but a restart of this node's kithd{when} stops it",
            self.why
        )
    }

    /// Whether `slot`, of this resource, goes on running.
    fn keeps(&self, slot: &Slot) -> bool {
        self.here.contains(&slot.replica) && !slot.devices.iter().any(|path| self.taken.contains(path))
    }
}

/// Why what ran of an [`Unread`] one does not any more.
const REFUSED: &str =
    "what ran of it is stopped: this node's policy changed, and this kithd cannot read what it asks for";

/// A unit an earlier kithd left running whose template this one cannot read (see [`Unread`]): it has no
/// slot, for what it was started as is not known here.
struct Kept {
    id: String,
    owner: String,
    replica: u32,
    second: bool,
}

/// Which of the adopted units `ids` are of `unread`.
fn kept_of<'a>(ids: impl IntoIterator<Item = &'a String>, unread: &BTreeMap<String, Unread>) -> Vec<Kept> {
    let find = |id: &String| {
        unread.iter().find_map(|(owner, unread)| {
            let of = |replica: &u32| Some((*replica, gen_of(owner, *replica, id)?));
            let (replica, second) = unread.here.iter().find_map(of)?;
            Some(Kept {
                id: id.clone(),
                owner: owner.clone(),
                replica,
                second,
            })
        })
    };
    ids.into_iter().filter_map(find).collect()
}

/// The generation that answers for each replica of `kept`, `(owner, replica)`: of two left running by an
/// update cut short, the one that runs the longest (`started`: when, by unit id), which answered before.
fn answers_of(kept: &[Kept], started: impl Fn(&str) -> Option<u64>) -> BTreeMap<(String, u32), bool> {
    let mut oldest: BTreeMap<(String, u32), (u64, bool)> = BTreeMap::new();
    for unit in kept {
        let this = (started(&unit.id).unwrap_or(u64::MAX), unit.second);
        let oldest = oldest.entry((unit.owner.clone(), unit.replica)).or_insert(this);
        *oldest = this.min(*oldest);
    }
    oldest
        .into_iter()
        .map(|(replica, (_, second))| (replica, second))
        .collect()
}

/// For the logs API: the id whose log files hold the output of one unit of
/// `resource`, and whether more output may still come. The id is built from the
/// stored resource, never from what the caller sent.
pub fn log_of(resource: &Resource, unit: Option<&str>, replica: u32) -> Result<(String, bool), Error> {
    let (template, replicas) = template_of(resource).map_err(Error::Invalid)?;
    let name = unit_named(&template, unit);
    let key = resource.key();
    let name = name.ok_or_else(|| Error::NotFound(format!("{key} has no unit `{}`", unit.unwrap_or("?"))))?;
    let numbered = resource.status.as_ref().is_some_and(|s| s.get("nodes").is_some());
    let (has, copies) = match resource.kind.as_str() {
        // A node alone has no scheduler to number its one copy: that is copy 0.
        "NodeWorkload" if !numbered => (replica == 0, String::new()),
        "NodeWorkload" => {
            let mut numbers = bound(resource);
            kith_sort::all(&mut numbers);
            let list: Vec<_> = numbers.iter().map(u32::to_string).collect();
            let said = match list.is_empty() {
                true => ": it has no copies".to_string(),
                false => format!(": its copies are {}; pick one with --replica", list.join(", ")),
            };
            (numbers.contains(&replica), said)
        }
        _ => (replica < replicas, String::new()),
    };
    if !has {
        return Err(Error::NotFound(format!("{key} has no replica {replica}{copies}")));
    }
    let namespace = resource.metadata.namespace.as_deref().unwrap_or_default();
    let prefix = id_prefix(&resource.kind, namespace, &resource.metadata.name);
    let status = resource.status.as_ref();
    // (A replica a rolling update has replaced runs as its second generation: status says so.)
    let second = status.is_some_and(|s| {
        let mut units = s["containers"].as_array().into_iter().flatten();
        units.any(|u| u["replica"] == replica && u["gen"] == 1)
    });
    let id = unit_id(&prefix, replica, second, name).map_err(Error::Invalid)?;
    let more = match status.and_then(|s| s["state"].as_str()) {
        // A Job: until it is over, another run may write more.
        Some(state) => state == "running",
        None => status.is_none_or(|s| {
            let mut units = s["containers"].as_array().into_iter().flatten();
            units.any(|u| u["name"] == **name && u["replica"] == replica && u["state"] != "exited")
        }),
    };
    Ok((id, more))
}

/// The unit of `template` the logs API is asked for: the one called `unit`, or the first. (One that runs
/// before the others is asked for by its name; without a name it is not the one meant.)
fn unit_named<'a>(template: &'a Template, unit: Option<&str>) -> Option<&'a String> {
    let mut names = template.units().chain(template.init_containers.iter().map(|c| &c.name));
    match unit {
        Some(unit) => names.find(|name| *name == unit),
        None => names.next(),
    }
}

/// For the logs API, of a Workload that runs no replica now (stopped or asleep), which [`log_of`] refuses:
/// the ids whose log files may hold what `replica` last wrote, one for each generation (its status no
/// longer says which ran). None for anything else. The files stay for as long as the Workload is there.
pub fn stopped_log_of(resource: &Resource, unit: Option<&str>, replica: u32) -> Option<[String; 2]> {
    let (template, replicas) = template_of(resource).ok()?;
    if resource.kind != "Workload" || replicas > 0 {
        return None;
    }
    let name = unit_named(&template, unit)?;
    let namespace = resource.metadata.namespace.as_deref().unwrap_or_default();
    let prefix = id_prefix(&resource.kind, namespace, &resource.metadata.name);
    let id = |second| unit_id(&prefix, replica, second, name).ok();
    Some([id(false)?, id(true)?])
}

impl Controller {
    /// One pass: returns how long the controller may sleep if nothing happens.
    async fn reconcile(&mut self, shared: &std::sync::Arc<Shared>, stopping: &watch::Receiver<bool>) -> Duration {
        // 1. What should run, from a snapshot of the store.
        // And, per workload this node may run that holds DeviceClaims, the device nodes of its own
        // Devices they come to (`granted` knows no other node's).
        // And, the same way, the Volumes of this node they mount.
        // And what its seats ask of each workload's cgroups here (a guarantee, or holding back).
        // (Where this node's policy names the classes of Device it hands out, a Device is what
        // the node finds itself: looked for before the store is held.)
        let node_policy = self.policy.clone();
        let before = self.before.as_ref();
        let stricter = before.is_some_and(|(_, was)| node_policy.stricter_than(was));
        let me = shared.cluster.as_ref().map(|cluster| cluster.me.name.as_str());
        let found = me.filter(|_| node_policy.names_devices());
        let found = found.map(|me| {
            fresh(&mut self.scanned, SCAN_KEPT, || {
                crate::devices::scan(Path::new("/sys"), me)
            })
        });
        let (resources, granted, mounted, tunes, found): (Vec<Resource>, _, _, _, _) = {
            let file_store = shared.store.lock().expect("a handler panicked holding the store");
            let store = &file_store.store;
            let found = found.map(|found| crate::devices::as_found(store, found));
            let kinds = ["Workload", "NodeWorkload", "Job"];
            let resources = kinds
                .into_iter()
                .flat_map(|kind| store.list(Some(kind)))
                .cloned()
                .collect();
            let me = shared.cluster.as_ref().map(|cluster| cluster.me.name.as_str());
            let granted = me.map(|me| crate::claims::granted(store, me, Path::new("/sys")));
            let mounted = me.map(|me| crate::volumes::mounts(store, me));
            let tunes = me.map(|me| crate::seats::tunes(store, me));
            (
                resources,
                granted.unwrap_or_default(),
                mounted.unwrap_or_default(),
                tunes.unwrap_or_default(),
                found,
            )
        };
        // What the root part will give a container: these device nodes and no others.
        crate::root_part::claim(crate::claims::root_part_nodes(&granted));
        let mut wanted: BTreeMap<String, Slot> = BTreeMap::new();
        // Replicas found running as both generations, which one is wanted is not known yet.
        let mut undecided: Vec<(String, u32)> = Vec::new();
        // Per Workload, NodeWorkload or Job key: things to say in its status that belong to no unit.
        let mut notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut owners = BTreeSet::new();
        // Alone, this node runs everything; in a cluster, the replicas the scheduler bound
        // to it (`nodes` in the status), and a Job when its one binding is here.
        let me = shared.cluster.as_ref().map(|cluster| cluster.me.name.as_str());
        let alone = self.alone.load(Ordering::Relaxed);
        // Per key: how many replicas the spec asks for; and the keys this node has a say on.
        let mut counts: BTreeMap<String, u32> = BTreeMap::new();
        let mut ours: BTreeSet<String> = BTreeSet::new();
        // Per key: those whose template this kithd cannot read.
        let mut unread: BTreeMap<String, Unread> = BTreeMap::new();
        self.jobs.retain(|key, _| resources.iter().any(|r| r.key() == *key));
        let state = self.logs.parent().unwrap_or(&self.logs).to_path_buf();
        for resource in &resources {
            let key = resource.key();
            let note = notes.entry(key.clone()).or_default();
            let namespace = resource.metadata.namespace.clone().unwrap_or_default();
            let prefix = id_prefix(&resource.kind, &namespace, &resource.metadata.name);
            owners.insert(prefix.clone());
            let (template, replicas) = match template_of(resource) {
                Ok(found) => found,
                Err(e) => {
                    let left = Unread::of(resource, me, &e, &granted);
                    // (As the nodes that can read it say it: one status.)
                    counts.insert(key.clone(), count_of(resource));
                    let job = resource.kind == "Job";
                    if left.here.is_empty() {
                        self.jobs.remove(&key);
                    } else if job {
                        // (Its state is said as it was: one that is over is not run again for this.)
                        let found = || Progress::found(resource);
                        self.jobs.entry(key.clone()).or_insert_with(found);
                    }
                    // In a cluster each unit says why: a note of this node alone would be taken out by
                    // the nodes that can read it, for ever. Of what no node has yet, any may speak.
                    let nodes = resource.status.as_ref().and_then(|status| status["nodes"].as_object());
                    let anyones = me.is_none() || nodes.is_none_or(|nodes| nodes.is_empty());
                    if anyones || (job && !left.here.is_empty()) {
                        note.push(match (left.here.is_empty(), stricter || self.refused.contains(&key)) {
                            (true, _) => left.why.clone(),
                            (_, true) => format!("{}; {REFUSED}", left.why),
                            _ => left.runs(),
                        });
                    }
                    if anyones || !left.here.is_empty() {
                        ours.insert(key.clone());
                    }
                    unread.insert(key, left);
                    continue;
                }
            };
            // The device nodes its claims come to here; a workload with claims that do not come to
            // this node is not run by it (the scheduler has, or will have, put it where they do).
            // ponytail: a NodeWorkload cannot claim (a copy on every node, a device on one), and
            // alone, a node has no name for the Devices to name: both run nothing, and say so.
            let claimed = !template.device_claims.is_empty();
            let crate::claims::Granted {
                devices,
                seat,
                sockets,
                classes,
                dmem,
                refused: unusable,
            } = granted.get(&key).cloned().unwrap_or_default();
            let allowed = !claimed || (resource.kind != "NodeWorkload" && granted.contains_key(&key));
            // What this node's own policy refuses of it is not run here, whoever wrote it and
            // whatever the store says (docs/adr-privilege.md): said where a replica is this
            // node's to run.
            let pci = crate::vm::pci(&devices);
            let mut refused = node_policy.refuses(&template, !pci.is_empty(), resource.kind == "NodeWorkload");
            // A Device node that is not there or may not be given: not run without it, and said.
            refused.extend(unusable);
            let kept = |(name, class): &&(String, kith_api::kinds::DeviceClass)| {
                !node_policy.device(class) || found.as_ref().is_some_and(|found| !found.contains(name))
            };
            let kept: Vec<&str> = classes.iter().filter(kept).map(|(name, _)| name.as_str()).collect();
            if !kept.is_empty() {
                refused.push(format!(
                    "this node's policy hands out no Device of the class of {}, or it is not what this node finds its own hardware to be (`--node-policy devices=…` where the node's kithd is started names the classes it does)",
                    kept.join(", ")
                ));
            }
            let allowed = allowed && refused.is_empty();
            let nodes = resource.status.as_ref().and_then(|status| status["nodes"].as_object());
            let placed = me.is_none_or(|me| nodes.is_some_and(|nodes| nodes.values().any(|node| node == me)));
            if placed {
                note.extend(refused);
                if let Some(why) = crate::vm::no_pci_note(template.vms.len(), claimed, &pci) {
                    note.push(why.into());
                }
            }
            if claimed && resource.kind == "NodeWorkload" {
                note.push("a NodeWorkload cannot hold DeviceClaims: it runs nothing (use a Workload)".into());
            } else if claimed && me.is_none() {
                note.push("DeviceClaims need a node with a name in a cluster: this one runs nothing".into());
            }
            // The same for its volumes: it runs where they are (the scheduler has put it there), and
            // not as a NodeWorkload, nor alone (a Volume names a node).
            let volumes = mounted.get(&key).cloned().unwrap_or_default();
            // (A ConfigMap, a Secret and a scratch are on whichever node the replica is.)
            let mut mounts = template.containers().flat_map(|c| &c.volume_mounts);
            let mounts = mounts.any(|mount| mount.volume.is_some())
                || template
                    .vms
                    .iter()
                    .flat_map(|vm| &vm.disks)
                    .any(|disk| disk.volume.is_some());
            let (may, said) = volume_gate(&resource.kind, mounts, mounted.contains_key(&key), me.is_some());
            note.extend(said.map(String::from));
            // A VM whose disk is a Volume's file runs where the Volume is, with the path it has
            // here: one that cannot be had is no machine of this node's (and says why).
            let (mut vms, mut images, mut resolved) = (Vec::new(), BTreeMap::new(), true);
            for vm in template.vms.iter().filter(|_| may) {
                match crate::vm::resolve(vm, &state, me.unwrap_or_default(), &volumes) {
                    Ok((mut vm, made)) => {
                        let closed = crate::vm::keep_low(&mut vm, node_policy.low_ports());
                        note.extend(closed.into_iter().filter(|_| placed));
                        images.insert(vm.name.clone(), made);
                        vms.push(vm);
                    }
                    Err(why) => {
                        note.push(format!("vm {}: {why}", vm.name));
                        resolved = false;
                    }
                }
            }
            let allowed = allowed && may && resolved;
            // And a pod that leaves by an exit starts only with its tunnel up here (fail closed).
            let ready = template
                .exit
                .as_deref()
                .map(|name| crate::exits::ready(shared, name, &namespace));
            if let Some(Err(why)) = &ready {
                let mut nodes = resource
                    .status
                    .iter()
                    .flat_map(|s| s["nodes"].as_object())
                    .flat_map(|n| n.values());
                if me.is_none() || nodes.any(|node| *node == *me.unwrap_or_default()) {
                    note.push(why.clone());
                }
            }
            let allowed = allowed && !matches!(ready, Some(Err(_)));
            let here = |replica: u32| {
                let bound = |status: &Value| status["nodes"][replica.to_string()] == *me.unwrap_or_default();
                allowed && (me.is_none() || resource.status.as_ref().is_some_and(bound))
            };
            // What this node has of a replica that moves (T-1270): the target has it before it is its own, and
            // the source for a while after.
            let moving = |replica: u32| {
                let status = resource
                    .status
                    .as_ref()
                    .filter(|_| allowed && resource.kind == "Workload")?;
                crate::vm_migrate::part(status, replica, me?)
            };
            if (resource.kind == "Job" && !here(0)) || held_alone(&resource.kind, alone) {
                // Bound here again later, or back from alone, it starts over, like after a restart.
                self.jobs.remove(&key);
                continue;
            }
            // The replicas of a NodeWorkload are the numbers it has nodes for. Alone, there is
            // one copy, unless a selector asks for nodes there are none of.
            let numbers: Vec<u32> = match (resource.kind.as_str(), me) {
                ("NodeWorkload", Some(_)) => bound(resource),
                ("NodeWorkload", None) if resource.spec["selector"].as_object().is_none_or(|s| s.is_empty()) => vec![0],
                ("NodeWorkload", None) => {
                    note.push("no node matches the selector: this one has no labels".into());
                    Vec::new()
                }
                _ => (0..replicas).collect(),
            };
            let replicas = if resource.kind == "NodeWorkload" {
                numbers.len() as u32
            } else {
                replicas
            };
            counts.insert(key.clone(), replicas);
            let strategy = resource.spec["strategy"].clone();
            let strategy = kith_yaml::from_value::<Option<Strategy>>(&strategy).ok().flatten();
            if strategy == Some(Strategy::BlueGreen) {
                note.push("strategy blueGreen is not done yet: this Workload is updated rolling".into());
            }
            let rolling = resource.kind == "Workload" && strategy != Some(Strategy::Recreate);
            // Which replicas (or runs of a Job) should exist, started no sooner than when, restarted how.
            let (replicas, not_before, policy) = match resource.kind.as_str() {
                "Job" => {
                    if template.restart_policy.is_some() {
                        note.push("restartPolicy is ignored: a Job retries whole runs (`retries`)".into());
                    }
                    // The units a run really has: a name counts once, and only if it can be an id.
                    let first = template.init_containers.iter().map(|c| &c.name);
                    let names: BTreeSet<_> = template.units().chain(first).collect();
                    let units = names
                        .iter()
                        .filter(|name| unit_id(&prefix, 0, false, name).is_ok())
                        .count();
                    let (runs, not_before) = self.job_runs(&key, resource, replicas, units).await;
                    // A Job retries whole runs, so a unit that exits stays exited.
                    (runs, not_before, RestartPolicy::Never)
                }
                _ => (
                    numbers
                        .into_iter()
                        .filter(|replica| here(*replica) || moving(*replica).is_some())
                        .collect(),
                    Instant::now(),
                    template.restart_policy.clone().unwrap_or(RestartPolicy::Always),
                ),
            };
            // (Alone, nobody else says that nothing runs.)
            if resource.kind == "Job" || !replicas.is_empty() || me.is_none() {
                ours.insert(key.clone());
            }
            // (Those that run first are first: `after` below counts them.)
            let inits = template.init_containers.len();
            let containers = template.containers().cloned().map(Run::Container);
            // (A VM is the process of its hypervisor: an exec unit, with the command line made here.)
            // A confidential template on a node whose processor encrypts no guest: none of it.
            let guard = crate::vm::confidential(template.confidential, crate::vm::guard(Path::new("/sys")));
            // (Where the node does not run them, `vms` is empty: a template with none of its own.)
            let vms = vms
                .iter()
                .map(|vm| Run::Exec(crate::vm::exec(vm, &devices, guard.clone().ok().flatten())));
            let mut units: Vec<Run> = containers
                .chain(template.exec.iter().cloned().map(Run::Exec))
                .chain(vms)
                .collect();
            if let Err(why) = &guard {
                note.push(why.clone());
                units.clear();
            } else if units.is_empty() {
                note.push("the template has nothing to run".into());
            }
            for (i, unit) in units.iter().enumerate() {
                if units[..i].iter().any(|earlier| earlier.name() == unit.name()) {
                    note.push(format!(
                        "{}: two units have this name; only the first runs",
                        unit.name()
                    ));
                }
                if let Run::Container(c) = unit {
                    note.extend(crate::probe::problems(c));
                }
            }
            let envs: Vec<_> = units
                .iter()
                .map(|unit| {
                    let env = match unit {
                        Run::Container(c) => &c.env,
                        Run::Exec(e) => &e.env,
                    };
                    let value = |var: &EnvVar| Ok((var.name.clone(), env_value(shared, &namespace, var)?));
                    let from = match unit {
                        Run::Container(c) => env_from(shared, &namespace, c)?,
                        Run::Exec(_) => Vec::new(),
                    };
                    let said = env.iter().map(value).collect::<Result<Vec<_>, String>>()?;
                    let mut values = from;
                    values.extend(said);
                    if matches!(unit, Run::Container(_)) {
                        seat_env(&mut values, &sockets);
                    }
                    Ok(values)
                })
                .collect();
            let files: Vec<_> = units.iter().map(|unit| files_of(shared, &namespace, unit)).collect();
            for replica in replicas {
                // A replica's own claim whose Volume is not here is not started, whatever else
                // is: it would be on an empty directory, with its data on another node or lost.
                let lacking = template.containers().flat_map(|c| &c.volume_mounts).find_map(|mount| {
                    let name = format!("{}-{replica}", mount.volume.as_ref()?);
                    (mount.per_replica == Some(true) && !volumes.contains_key(&name)).then_some(name)
                });
                if let Some(name) = lacking {
                    let why = format!("replica {replica} waits: its Volume {name} is not ready on this node");
                    if !note.contains(&why) {
                        note.push(why);
                    }
                    continue;
                }
                // A migration this node is the source of (T-1270): its record says `listening`, and the
                // driver streams the replica to the node it names. Asked again each pass: a driver already
                // going refuses the ask, and says nothing.
                let leaving = me.is_some_and(|me| {
                    resource.status.as_ref().is_some_and(|status| {
                        let record = &status[crate::vm_migrate::RECORDS][replica.to_string()];
                        here(replica) && record["phase"] == "listening" && record["to"] != *me
                    })
                });
                if leaving {
                    tokio::spawn(crate::vm_migrate::drive_out(shared.clone(), key.clone(), replica));
                }
                // Which generation of the replica is wanted: the second where a rolling update has
                // started it beside the old (see `gens`); one found running as it, by a kithd that
                // was started again, is the one it was.
                let surges = resource.kind == "Workload" && template.pod == Some(true);
                let seen = |ran: String| self.adopted.keys().any(|id| id.starts_with(&ran));
                let second = match self.gens.get(&(key.clone(), replica)) {
                    Some(second) => Some(*second),
                    // Found running as both (an update was begun), or as one a rolling update could
                    // replace beside it: both are wanted below, and `after_restart` says which, once
                    // the marks are known.
                    None if surges
                        && (seen(format!("{prefix}{replica}b_")) && seen(format!("{prefix}{replica}_"))
                            || rolling
                                && (seen(format!("{prefix}{replica}b_")) || seen(format!("{prefix}{replica}_")))) =>
                    {
                        undecided.push((key.clone(), replica));
                        None
                    }
                    None => Some(surges && seen(format!("{prefix}{replica}b_"))),
                };
                if let Some(second) = second.filter(|_| surges) {
                    self.gens.insert((key.clone(), replica), second);
                }
                let tries = second.map_or(vec![false, true], |second| vec![second]);
                let each = tries.iter().flat_map(|second| {
                    units
                        .iter()
                        .zip(&envs)
                        .zip(&files)
                        .enumerate()
                        .map(move |x| (*second, x))
                });
                for (second, (at, ((unit, env), files))) in each {
                    // What a variable says of the replica itself (its address is known when
                    // it starts: `start`).
                    let mut env = env.clone();
                    let fields = match unit {
                        Run::Container(c) => &c.env,
                        Run::Exec(e) => &e.env,
                    };
                    for var in fields {
                        let value = match var.field {
                            Some(Field::Name) => format!("{}-{replica}", resource.metadata.name),
                            Some(Field::Namespace) => namespace.clone(),
                            Some(Field::Node) => shared.members.me().to_string(),
                            Some(Field::Address) | None => continue,
                        };
                        let named = env.iter_mut().flatten().find(|(name, _)| *name == var.name);
                        if let Some((_, was)) = named {
                            *was = value;
                        }
                    }
                    match unit_id(&prefix, replica, second, unit.name()) {
                        // Every node that runs a replica says so, in the same words (one status).
                        Err(e) if !note.contains(&e) => note.push(e),
                        Err(_) => {}
                        Ok(id) => {
                            // (One that switched itself off stays so in a new slot too: over a restart of
                            // kithd or of the node, and on the node it is moved to.)
                            let machine = matches!(unit, Run::Exec(e) if crate::vm::is_qemu(&e.command));
                            let status = resource
                                .status
                                .as_ref()
                                .filter(|_| machine && policy != RestartPolicy::Always);
                            let was = status.map_or(&Value::Null, |status| off_as(status, replica, unit.name()));
                            let off = was.as_u64().is_some_and(|was| Some(was) == resource.metadata.revision)
                                && !self.adopted.contains_key(&id);
                            wanted.entry(id).or_insert(Slot {
                                owner: key.clone(),
                                revision: resource.metadata.revision,
                                replica,
                                run: unit.clone(),
                                policy: policy.clone(),
                                env,
                                rolling,
                                probes: None,
                                pod: (template.pod == Some(true)).then(|| {
                                    let name = &resource.metadata.name;
                                    (pod_id(&key, replica, second), format!("{name}-{replica}"))
                                }),
                                exit: template.exit.clone().filter(|_| template.pod == Some(true)),
                                notes: template.annotations.clone(),
                                devices: devices.clone(),
                                input_db: None,
                                input_stale: false,
                                dmem: dmem.clone(),
                                seat: seat.clone(),
                                volumes: mounts_of(unit, &volumes, replica),
                                images: match unit {
                                    Run::Exec(e) => images.get(&e.name).cloned().unwrap_or_default(),
                                    Run::Container(_) => Vec::new(),
                                },
                                files: files.clone(),
                                init: at < inits,
                                after: at.min(inits) as u32,
                                held: false,
                                leaving: false,
                                drop: false,
                                tried: None,
                                accounted: false,
                                tuned: None,
                                ending: None,
                                idle: template.priority == Some(kith_api::kinds::Priority::Idle),
                                moving: moving(replica),
                                handle: None,
                                state: if off { "exited" } else { "pending" },
                                restarts: 0,
                                failures: 0,
                                exit_code: off.then_some(0),
                                message: off.then(|| OFF.into()),
                                started: Instant::now(),
                                start_at: (!off).then_some(not_before),
                                replaced: false,
                                restarted: None,
                            });
                        }
                    }
                }
            }
        }

        // 2. Stop what is no longer wanted, and replace what changed: its own definition, or
        // a Secret or ConfigMap value it was started with (a value that can no longer be looked
        // up stops nothing). Scaling or relabelling a Workload leaves its running units alone.
        //
        // But an input device plugged in or pulled (a controller, a keyboard) is given to,
        // or taken from, a container as it runs: a session is not started over for that.
        // (One that is still on the node and no longer the container's is another matter:
        // what the container has open stays open until it is stopped.)
        // A unit still stopping is asked again first: once it is gone (and removed), what waits
        // for its id or its devices is started in this same pass.
        let stopping_now: Vec<String> = self
            .slots
            .iter()
            .filter(|(_, s)| s.leaving)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &stopping_now {
            // Its main may have died while the cgroup would not go: collect it, or it stays a zombie
            // that `reap_orphans` cannot pass.
            if let Some(handle) = self
                .slots
                .get_mut(id)
                .and_then(|slot| slot.handle.as_mut())
                .filter(|h| !h.is_reaped())
            {
                let _ = handle.try_wait();
            }
            // A stop that failed is tried again after STOP_RETRY: each try can block for a while.
            if self
                .slots
                .get(id)
                .and_then(|slot| slot.tried)
                .is_some_and(|at| at.elapsed() < STOP_RETRY)
            {
                continue;
            }
            // Dropped when nothing is wanted under its id: once gone it is not adopted as an exit.
            stop_unit(&mut self.slots, id, !wanted.contains_key(id)).await;
        }
        // A unit an earlier kithd left running is asked again as the units above are: once its
        // processes are gone it is deleted, and what waits for its id or its devices starts below.
        for id in self.left.keys().cloned().collect::<Vec<_>>() {
            if !retry_due(self.stuck.get(&id).copied()) {
                continue;
            }
            let Some(unit) = self.left.remove(&id) else { continue };
            if let Some(handle) = delete_again(&id, unit.handle, &mut self.stuck).await {
                self.left.insert(id, Left { handle, ..unit });
            }
        }
        // What `kubectl delete pod` asked to restart is stopped here, and started by step 3 as due.
        let mut marked = std::mem::take(&mut *shared.restarts.lock().expect("a handler panicked holding the restarts"));
        apply_restarts(&mut self.slots, &mut marked, Instant::now()).await;
        // A replica found running as both generations by a kithd started again: one is wanted (the
        // new one) and the other held below, so that a restart mid-update stops neither at once.
        let marks: BTreeMap<String, String> =
            crate::resource_index(self.adopted.iter().map(|(id, (_, was))| (id.clone(), was.clone())));
        // (When each started, for the two that are neither as wanted.)
        let starts: BTreeMap<String, u64> = match undecided.is_empty() {
            true => BTreeMap::new(),
            false => crate::resource_index(
                self.adopted
                    .iter()
                    .filter_map(|(id, (handle, _))| Some((id.clone(), handle.started()?))),
            ),
        };
        let root = crate::split::root();
        for (owner, replica) in undecided {
            let (second, surge) = after_restart(&marks, &starts, &wanted, &owner, replica, root);
            wanted.retain(|_, s| !(s.owner == owner && s.replica == replica && is_second(s) != second));
            self.gens.insert((owner.clone(), replica), second);
            if surge {
                self.surging.entry((owner, replica)).or_insert((Instant::now(), None));
            }
        }
        let mut stale: Vec<String> = Vec::new();
        let mut again_now = false;
        fn of(slot: &Slot) -> (&str, u32) {
            (slot.owner.as_str(), slot.replica)
        }
        // A replica nothing wants any more is no longer being replaced; and a replica whose new
        // generation is ready since a while (and stays so) has its old one let go below.
        let wants = |owner: &str, replica: u32| {
            let mut wanted = wanted.values();
            wanted.any(|new| new.owner == owner && new.replica == replica)
                || unread.get(owner).is_some_and(|unread| unread.here.contains(&replica))
        };
        self.surging.retain(|(owner, replica), _| wants(owner, *replica));
        self.gens.retain(|(owner, replica), _| wants(owner, *replica));
        for ((owner, replica), (_, since)) in self.surging.iter_mut() {
            let new = self.gens.get(&(owner.clone(), *replica)).copied().unwrap_or(false);
            *since = match (second_is_live(&self.slots, owner, *replica, new), *since) {
                (true, was) => was.or(Some(Instant::now())),
                (false, _) => None,
            };
        }
        // Taken back units nothing wants any more, or wants otherwise, are stopped: but the old
        // generation of a replica whose update is not over (see `held`) stays till the new one answers.
        // A held unit has no slot, so it has no restart, storage limit or probe, and no place in the
        // status: it only answers till its replacement does. Its pod is taken back here, as a slot's
        // is where it starts (no rule of its pod's link, no Service could reach it), and kept below.
        // (What it asks for cannot be told of a template that is not read: where this node's policy refuses
        // what the one it was started under allowed, no unit of one is taken back.)
        let mut kept = kept_of(self.adopted.keys(), &unread);
        if stricter {
            self.refused.extend(kept.drain(..).map(|unit| unit.owner));
        }
        let mut unwanted: Vec<String> = Vec::new();
        for (id, (handle, was)) in self.adopted.iter_mut() {
            if !wanted.get(id).is_none_or(|new| &mark(new) != was) {
                continue;
            }
            // Its pod is taken back with its owner's egress rules, as a slot's is.
            let pid = handle.pid();
            let adopt = |pod: &str, owner: &str| {
                let egress = pod_egress(shared, owner);
                let state = self.logs.parent().unwrap_or(&self.logs);
                crate::pods::take_back(shared, state, (id, pid), pod, owner, egress)
            };
            // (One whose pod cannot be taken back answers nobody: stopped, as if not held.)
            let unread_of = kept.iter().find(|unit| unit.id == *id).map(|unit| unit.owner.as_str());
            let holder = unread_of.or_else(|| held_by(&self.surging, &wanted, id));
            // (An unread one that is no pod has no network to take back.)
            let root = crate::split::root() && unread_of.is_none_or(|owner| unread[owner].pod);
            let step = held_decision(
                handle,
                holder,
                |owner| match root {
                    true => adopt(pod_of_unit(id), owner)
                        .inspect_err(|e| eprintln!("kithd: {id}: {e}"))
                        .is_ok(),
                    false => true,
                },
                retry_due(self.stuck.get(id).copied()),
            );
            if step == HeldStep::Stop {
                unwanted.push(id.clone());
            }
        }
        for id in unwanted {
            if let Some((handle, was)) = self.adopted.remove(&id) {
                // (Said once: a retry that fails again is quiet.)
                if !self.stuck.contains_key(&id) {
                    eprintln!("kithd: {id}: run by an earlier kithd and not wanted as it is: stopped");
                }
                // One that is not gone is asked again after STOP_RETRY, not forgotten running; its
                // slot, if wanted, waits for it (see `taken_back`).
                if let Some(handle) = delete_again(&id, handle, &mut self.stuck).await {
                    self.adopted.insert(id, (handle, was));
                }
            }
        }
        kept.retain(|unit| self.adopted.contains_key(&unit.id));
        // (One that could not be stopped yet is judged again, by the next kithd too.)
        if self.before.is_some()
            && kept_of(self.adopted.keys(), &unread).len() == kept.len()
            && let Some((path, _)) = self.before.take()
            && let Err(e) = crate::pki::write_whole(&path, node_policy.record().to_string().as_bytes())
        {
            eprintln!("kithd: {}: {e}", path.display());
        }
        let mut held_pods = held_pods(self.adopted.keys().map(String::as_str), &self.surging, &wanted);
        // (Of an unread unit: its pod, and its replica, whose files it has.)
        for unit in &kept {
            held_pods.extend([pod_of_unit(&unit.id).to_string(), pod_of(&unit.owner, unit.replica)]);
        }
        // Per owner, the replicas with something to replace.
        let mut changed: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
        let differs = |new: &Slot, slot: &Slot| {
            // A Job's run is not started over because a value changed under it.
            let new_values = new.env.is_ok() && new.env != slot.env && !self.jobs.contains_key(&slot.owner);
            // (Input devices plugged in or out do not replace a running container: see plugs_in_place.)
            let devices = new.devices != slot.devices && !plugs_in_place(slot, new);
            new.run != slot.run
                || new.pod != slot.pod
                || new.exit != slot.exit
                || new.notes != slot.notes
                || new.policy != slot.policy
                || new.idle != slot.idle
                || devices
                || new.dmem != slot.dmem
                || new.seat != slot.seat
                || new.volumes != slot.volumes
                || new_values
        };
        for (id, slot) in &self.slots {
            if slot.leaving {
                continue;
            }
            let Some(new) = wanted.get(id) else {
                // One whose template cannot be read goes on (but not a generation an update replaced).
                let current = self.gens.get(&(slot.owner.clone(), slot.replica)).copied();
                if is_second(slot) == current.unwrap_or(false)
                    && unread.get(&slot.owner).is_some_and(|unread| unread.keeps(slot))
                {
                    continue;
                }
                // What a replica's replacement began beside stays until that answers (and its
                // drain is over): only then is it not wanted.
                let held = self.surging.get(&(slot.owner.clone(), slot.replica));
                if !held.is_some_and(|(_, ready_since)| !drained(*ready_since)) {
                    stale.push(id.clone());
                }
                continue;
            };
            if differs(new, slot) {
                changed.entry(&slot.owner).or_default().insert(slot.replica);
            }
        }
        self.surging.retain(|_, (_, ready_since)| !drained(*ready_since));
        // What a note on a replica stopped first says is kept while its update goes on.
        self.stopped_first.retain(|owner, _| {
            changed.contains_key(owner.as_str()) || self.slots.values().any(|s| s.owner == *owner && !s.ready())
        });
        for (owner, replicas) in changed {
            let mine = || self.slots.values().filter(move |slot| slot.owner == owner);
            // (Of a replica being replaced beside the old, the one that answers.)
            let live = |slot: &Slot| {
                is_second(slot) == live_gen(&self.gens, &self.surging, &self.slots, &slot.owner, slot.replica)
            };
            let ready = |replica: u32| {
                mine()
                    .filter(|slot| slot.replica == replica && live(slot))
                    .all(Slot::ready)
            };
            let rolling = wanted.values().find(|new| new.owner == owner && new.rolling);
            let go: Vec<u32> = if let Some(target) = rolling {
                // One replica at a time: one that is down anyway first; a ready one only
                // while every other replica is ready, so at most one is ever down for the update.
                let pick = replicas
                    .iter()
                    .copied()
                    .find(|r| !ready(*r))
                    .or(replicas.first().copied());
                let pick = pick.expect("a changed owner has a changed replica");
                let others_ready = mine().all(|slot| {
                    slot.replica == pick
                        || (ready(slot.replica) && !self.surging.contains_key(&(owner.to_string(), slot.replica)))
                });
                let (ready_pick, at) = (ready(pick), (owner.to_string(), pick));
                let allowed = |serving: bool| {
                    let Some(me) = me else {
                        return !serving || others_ready;
                    };
                    let state = shared.store.lock().expect("a handler panicked holding the store");
                    let store = &state.store;
                    let unreachable = |node: &str| {
                        store
                            .get(&format!("Node/{node}"))
                            .and_then(|r| r.status.as_ref())
                            .is_some_and(|s| s["state"] == "unreachable")
                    };
                    let current = store.get(owner);
                    may_roll(serving, others_ready, pick, current, me, target.revision, unreachable)
                };
                let surge = self.surging.get(&at).map(|s| s.1);
                match roll_step(surge, ready_pick, allowed) {
                    RollStep::InProgress => Vec::new(),
                    RollStep::Wait => {
                        // (No note in a cluster: a status field only one node would say is
                        // rewritten by the others for ever.)
                        if me.is_none() {
                            let note = notes.entry(owner.into()).or_default();
                            note.push(format!(
                                "rolling update: replica {pick} is next, once the others are ready"
                            ));
                        }
                        Vec::new()
                    }
                    RollStep::Replace => vec![pick],
                    RollStep::Start => {
                        // Beside the old, the new one starts first, unless it holds what is held
                        // once, or the node has no room for both.
                        let units: Vec<&Slot> = wanted
                            .values()
                            .filter(|new| new.owner == owner && new.replica == pick)
                            .collect();
                        let room = shared.members.capacity(shared.members.me());
                        let why = no_surge(&units, crate::split::root())
                            .or_else(|| room.and_then(|room| no_room(room, &self.slots, &units)));
                        match why {
                            None => {
                                let was = self.gens.get(&at).copied().unwrap_or(false);
                                self.gens.insert(at.clone(), !was);
                                self.surging.insert(at, (Instant::now(), None));
                                // (The new one is wanted from the next pass.)
                                again_now = true;
                                Vec::new()
                            }
                            Some(why) => {
                                let said = format!("rolling update: replica {pick} is stopped first: {why}");
                                // (Said in the status on both paths: see the report below.)
                                self.stopped_first.insert(owner.into(), (pick, said));
                                vec![pick]
                            }
                        }
                    }
                }
            } else {
                replicas.into_iter().collect()
            };
            let ids = self.slots.iter().filter(|(id, slot)| {
                let new = wanted.get(*id);
                slot.owner == owner
                    && !slot.leaving
                    && go.contains(&slot.replica)
                    && new.is_some_and(|new| differs(new, slot))
            });
            stale.extend(ids.map(|(id, _)| id.clone()));
        }
        // A replica with something replaced is one made anew: what runs first runs again.
        let anew: BTreeSet<(&str, u32)> = stale.iter().filter_map(|id| self.slots.get(id)).map(of).collect();
        let first = self
            .slots
            .iter()
            .filter(|(_, slot)| slot.init && !slot.leaving && anew.contains(&of(slot)));
        let first: Vec<String> = first
            .map(|(id, _)| id.clone())
            .filter(|id| !stale.contains(id))
            .collect();
        stale.extend(first);
        for id in stale {
            stop_unit(&mut self.slots, &id, true).await;
        }
        // The input devices of running units, taken or given as they run. What was taken away
        // first, from every unit: a refused removal replaces its unit (the container may still
        // hold a node whose number the kernel gives to another device), and that unit is
        // stopped before anything is given, so what it still holds is seen below.
        let mut replace: Vec<String> = Vec::new();
        let mut changed: BTreeSet<String> = BTreeSet::new();
        for (id, slot) in &mut self.slots {
            let (Some(new), Some(handle), false) = (wanted.get(id), &slot.handle, slot.leaving) else {
                continue;
            };
            if !plugs_in_place(slot, new) {
                continue;
            }
            let gone: Vec<PathBuf> = slot
                .devices
                .iter()
                .filter(|path| !new.devices.contains(path))
                .cloned()
                .collect();
            for path in gone {
                match Direct::units().unplug(handle, id, &path) {
                    // (The slot keeps the node until what came is plugged below: whether a unit
                    // takes devices as it runs is asked of what it started with.)
                    Ok(()) => drop(changed.insert(id.clone())),
                    Err(e) => {
                        eprintln!("kithd: {id}: {e}: it is replaced");
                        replace.push(id.clone());
                        break;
                    }
                }
            }
        }
        for id in &replace {
            stop_unit(&mut self.slots, id, true).await;
        }
        // What a unit still stopping holds (one stopped this pass that did not go included) is
        // not given to another, and what waits for it says so in its status.
        let leaving_now = leaving_of(&self.slots, self.left.values().map(|l| (&l.id, &l.devices[..])));
        for (id, slot) in &mut self.slots {
            // (A database whose write failed is written again first, whatever the devices are now: the
            // check below skips a slot whose devices did not change, so it would never be tried again.)
            if needs_input_retry(slot, replace.contains(id)) {
                retry_input(Path::new("/sys"), id, slot);
            }
            let (Some(new), Some(handle), false) = (wanted.get(id), &slot.handle, slot.leaving) else {
                continue;
            };
            if replace.contains(id) || !plugs_in_place(slot, new) {
                continue;
            }
            let added: Vec<PathBuf> = new
                .devices
                .iter()
                .filter(|path| !slot.devices.contains(path))
                .cloned()
                .collect();
            if let Some(why) = held_by_leaving(id, &slot.owner, &added, &leaving_now) {
                slot.message = Some(why);
                continue;
            }
            match added.iter().try_for_each(|path| Direct::units().plug(handle, id, path)) {
                Ok(()) => {
                    if !added.is_empty() || changed.contains(id) {
                        eprintln!("kithd: {id}: its input devices changed, and it has them as it runs");
                    }
                    let before = std::mem::replace(&mut slot.devices, new.devices.clone());
                    if before != slot.devices {
                        retry_input(Path::new("/sys"), id, slot);
                    }
                    slot.message = None;
                }
                // Still running: the comparison above does not replace it for this, so the plug
                // is tried again at the next pass.
                Err(e) => {
                    eprintln!("kithd: {id}: {e}");
                    slot.message = Some(format!("waiting: {e}"));
                }
            }
        }
        let state = self.logs.parent().unwrap_or(&self.logs).to_path_buf();
        for (id, new) in wanted {
            match self.slots.get_mut(&id) {
                Some(slot) if slot.leaving => {}
                Some(slot) if !differs(&new, slot) => {
                    refreshed(slot, &new);
                    // A ConfigMap or a Secret that changed: written again where it is mounted,
                    // all its files at once, and nothing is started over. (One that can no
                    // longer be read changes nothing, as with a value.)
                    if new.files.is_ok() && new.files != slot.files {
                        let files = new.files.as_deref().unwrap_or_default();
                        match slot.handle.as_ref().map(|_| write_files(&state, &id, slot, files)) {
                            // (Not written: tried again at the next pass.)
                            Some(Err(e)) => eprintln!("kithd: {id}: {e}"),
                            _ => slot.files = new.files,
                        }
                    }
                }
                Some(_) => {}
                None => drop(self.slots.insert(id, new)),
            }
        }
        // What a machine that moves, or that a move left stopped, is to do next (T-1270), whatever kithd it was
        // started under. Each pass asks again what one could not do.
        for slot in self.slots.values().filter(|slot| matches!(slot.run, Run::Exec(_))) {
            let handle = slot
                .handle
                .as_ref()
                .filter(|_| slot.state == "running" && !slot.leaving);
            let over = slot.handle.is_none() && slot.start_at.is_none();
            let pid = handle.map(Handle::pid);
            crate::vm_migrate::tend(shared, &slot.owner, slot.replica, slot.moving, pid, over);
        }
        for resource in resources.iter().filter(|resource| resource.kind == "Workload") {
            let Some(me) = me else { break };
            let mine = |slot: &&Slot| matches!(slot.run, Run::Exec(_)) && slot.owner == resource.key();
            crate::vm_migrate::turn_down(shared, resource, me, |replica| {
                self.slots.values().filter(mine).any(|slot| slot.replica == replica)
            });
        }
        // What a replica mounted of its own goes with it.
        let replicas = self
            .slots
            .values()
            .flat_map(|slot| [pod_of(&slot.owner, slot.replica), storage_pod(slot)])
            .chain(held_pods.iter().cloned());
        let memory = crate::memory::held(&state);
        let bases: Vec<&Path> = [Some(state.as_path()), memory.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        crate::files::sweep(&bases, &replicas.collect());
        // A pod none of whose units is wanted any more is let go, its network with it.
        // (Also the pod of a held old generation, till it is stopped: its record goes with the pod then.)
        let pods: BTreeSet<String> = self
            .slots
            .values()
            .filter_map(|slot| Some(slot.pod.as_ref()?.0.clone()))
            .chain(held_pods.iter().cloned())
            .collect();
        crate::pods::keep_only(shared, pods);
        // The directories set aside by the sweep and by the keep above, and any a kithd that stopped
        // left: removed in a job of their own, which stops with kithd (no pass waits on a tree).
        let now = Instant::now();
        if let Some(job) = self.gone.as_mut()
            && let Some(failed) = job.done(|| {
                "removing the directories of gone replicas and pods has not ended in 60 s: it goes on".to_string()
            })
        {
            self.gone = None;
            // (What a removal left behind, by an error or by a thread that did not answer, is tried
            // again after a tick: a job that starts again at once is a full pass back to back.)
            if failed != Some(false) {
                self.gone_retry = Some(now + TICK);
            }
        }
        if self.gone_retry.is_some_and(|at| now >= at) {
            self.gone_retry = None;
        }
        if self.gone.is_none() && gone_due(crate::files::gone_pending(&bases), self.gone_retry, now) {
            let (bases, stop) = (
                bases.iter().map(|base| base.to_path_buf()).collect::<Vec<_>>(),
                self.stop.clone(),
            );
            self.gone = Job::start("storage", &shared.changed, move || {
                let mut failed = false;
                for base in &bases {
                    failed |= crate::files::remove_gone(base, &|| stop.load(Ordering::Relaxed));
                }
                failed
            });
        }
        self.tend_logs(owners);
        // What this node mounts from the others: a start below mounts it, and what no unit
        // here mounts any more is let go.
        let mesh = shared.cluster.as_ref();
        let mesh = mesh.map(|cluster| (crate::mesh::prefix(&cluster.me.ca), cluster.me.name.as_str()));
        // (What a unit with no slot mounts is not known: nothing is let go while there is one.)
        if let Some((_, me)) = mesh.filter(|_| kept.is_empty()) {
            let mounts = self
                .slots
                .values()
                .flat_map(|slot| slot.volumes.iter().map(|(dir, _, _)| dir));
            let theirs: Vec<_> = mounts.filter(|dir| dir.node != me).collect();
            crate::share::release(self.logs.parent().unwrap_or(&self.logs), &theirs).await;
        }

        // What pods wrote outside their volumes: one past its limit, or the biggest writer on a
        // disk under its reserve, is killed here and noticed as an exit below.
        self.tend_storage(shared, &state);
        // Images no unit uses, once each unit there is has its slot and before any starts.
        // (And none while a unit runs whose image is not known: an unread one an earlier kithd started.)
        if kept.is_empty() {
            self.tend_images(shared, &state);
        }
        // The data of a Volume made for a claim that is gone, where no unit mounts it.
        self.tend_wipes(shared, &state, &mounted);

        // 3. Notice exits, then start whatever is due.
        // A Job's unit that ended is accounted for in step 1, and a unit that started may be
        // what a rolling update waits for in step 2: go round again at once.
        let mut job_moved = false;
        // Per replica: how many of its init containers have run to their end, well.
        // (Of each generation of a replica: the new one runs its init containers itself.)
        let mut first: BTreeMap<(String, u32, bool), u32> = BTreeMap::new();
        for slot in self.slots.values().filter(|slot| slot.done()) {
            *first
                .entry((slot.owner.clone(), slot.replica, is_second(slot)))
                .or_default() += 1;
        }
        let unread_answers = answers_of(&kept, |id| {
            let (handle, _) = self.adopted.get(id)?;
            starttime_of(&std::fs::read_to_string(format!("/proc/{}/stat", handle.pid())).ok()?)
        });
        let unread_second = unread_answers
            .iter()
            .filter(|(_, second)| **second)
            .map(|(replica, _)| replica);
        // Where a Service looks for a replica: the generation that answers for it.
        let answering: BTreeMap<String, String> = crate::resource_index(
            self.gens
                .keys()
                .filter(|(owner, replica)| live_gen(&self.gens, &self.surging, &self.slots, owner, *replica))
                .chain(unread_second)
                .map(|(owner, replica)| (pod_of(owner, *replica), pod_id(owner, *replica, true))),
        );
        shared
            .pods
            .lock()
            .expect("nothing panics holding the pods")
            .set_live(answering);
        // The units still stopping, with their devices: what is due waits for them (see
        // held_by_leaving). One that starts stopping in this pass is added as it does.
        let mut leaving = leaving_of(&self.slots, self.left.values().map(|l| (&l.id, &l.devices[..])));
        let limits = pod_limits(&self.slots);
        for (id, slot) in self.slots.iter_mut() {
            if *stopping.borrow() {
                return TICK; // the caller stops everything
            }
            if slot.leaving {
                // Asked again by step 2, not here: it has no process left to watch.
                slot.held = true;
                continue;
            }
            if let Some(handle) = &mut slot.handle {
                if slot.probes.as_ref().is_some_and(|p| !p.health.borrow().live) {
                    // Killed here, noticed as an exit below or next pass, restarted like any other exit.
                    // A kill that failed is tried again next pass: the probes stay.
                    slot.message = Some("the liveness probe failed".into());
                    match Direct::units().kill(handle, id) {
                        Ok(()) => slot.probes = None,
                        Err(e) => eprintln!("kithd: {id}: {e}"),
                    }
                }
                let code = match handle.try_wait() {
                    Ok(None) => continue,
                    Ok(Some(code)) => code,
                    Err(e) => {
                        slot.message = Some(e.to_string());
                        -1
                    }
                };
                stop(id, slot).await;
                slot.probes = None;
                // (What a machine said as it went, said before it ended.)
                let told = match slot.ending.take() {
                    Some(told) => tokio::time::timeout(TOLD, told).await.ok().and_then(Result::ok),
                    None => None,
                };
                let machine = matches!(&slot.run, Run::Exec(e) if crate::vm::is_qemu(&e.command));
                let mut off = true;
                if machine {
                    let said;
                    (off, said) = machine_end(told.as_deref(), code);
                    slot.message = said.or(slot.message.take());
                }
                slot.exit_code = Some(code);
                slot.failures = if slot.started.elapsed() >= SETTLED {
                    0
                } else {
                    slot.failures + 1
                };
                let again = again(&slot.policy, slot.init, code, !off);
                slot.state = if again { "waiting" } else { "exited" };
                // (One that moves runs elsewhere, or may: `refreshed` starts it once it does not.)
                let start_at = Instant::now() + restart_wait(slot.failures);
                slot.start_at = (again && slot.moving.is_none()).then_some(start_at);
                if again {
                    slot.restarts += 1;
                }
                // (What waited for an init container starts in the pass after this one.)
                job_moved |= self.jobs.contains_key(&slot.owner) || slot.init;
                if slot.leaving {
                    // Its processes remain: it is stopping, and what is due waits for it.
                    leaving.push((id.clone(), slot.owner.clone(), slot.devices.clone()));
                    slot.held = true;
                    continue;
                }
            }
            let ended = first
                .get(&(slot.owner.clone(), slot.replica, is_second(slot)))
                .copied()
                .unwrap_or(0);
            slot.held = slot.start_at.is_some() && ended < slot.after;
            if slot.held {
                slot.message = Some(match slot.init {
                    true => "waiting for the init containers before it".into(),
                    false => "waiting for its init containers".into(),
                });
            } else if slot.start_at.is_some_and(|at| at <= Instant::now()) {
                if let Some(why) = held_by_leaving(id, &slot.owner, &slot.devices, &leaving) {
                    slot.held = true;
                    slot.message = Some(why);
                    continue;
                }
                // Its pod's project, its limit set, before anything of it starts.
                let pod = storage_pod(slot);
                let given = match (&slot.run, self.projects.as_mut()) {
                    (Run::Container(_), Some(projects)) => Some(
                        projects
                            .give(&pod, limits.get(&pod).copied().flatten())
                            .map_err(|e| format!("putting its pod's files in a project of their own: {e}")),
                    ),
                    _ => None,
                };
                let mut stop_now = stopping.clone();
                let ran_as = mark(slot);
                let taken = match taken_back(self.adopted.get(id).map(|(_, was)| was.as_str()), &ran_as) {
                    Taken::Take => {
                        self.stuck.remove(id);
                        self.adopted.remove(id)
                    }
                    Taken::Free => None,
                    // A unit of this id that could not be stopped yet: its cgroup is still there.
                    Taken::Stuck => {
                        slot.held = true;
                        slot.message = Some("stopping: the unit an earlier kithd ran is not gone yet".into());
                        continue;
                    }
                };
                if taken.is_none() && slot.moving.is_some_and(|part| part != Part::Asked) {
                    slot.start_at = None; // (Its machine runs elsewhere, or may: see `tend` and `refreshed`.)
                    continue;
                }
                // While it pulls, the status says how far (the pass waits for the start).
                let (unit, owner) = (unit_status(slot), slot.owner.clone());
                let image = match &slot.run {
                    Run::Container(c) => Some(c.image.clone()),
                    Run::Exec(_) => None,
                };
                let started = {
                    let mut reported: Option<tokio::task::JoinHandle<()>> = None;
                    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + PULL_SAID, PULL_SAID);
                    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    let adopted = taken.is_some();
                    let mut last: Option<(kith_runtime::Progress, Instant)> = None;
                    let prepared = {
                        let mut starting = std::pin::pin!(async {
                            if let Some((handle, _)) = taken {
                                eprintln!("kithd: {id}: taken back, as it ran");
                                if let Some((pod, _)) = slot.pod.as_ref().filter(|_| crate::split::root()) {
                                    let egress = pod_egress(shared, &slot.owner);
                                    let state = self.logs.parent().unwrap_or(&self.logs);
                                    let unit = (id.as_str(), handle.pid());
                                    if let Err(e) =
                                        crate::pods::take_back(shared, state, unit, pod, &slot.owner, egress)
                                    {
                                        eprintln!("kithd: {id}: {e}");
                                    }
                                }
                                return Ok(handle);
                            }
                            let project = given.transpose()?;
                            kith_runtime::timeline::mark("start");
                            prepare(shared, &self.runtime, &self.logs, mesh, id, slot, project).await
                        });
                        loop {
                            tokio::select! {
                                started = &mut starting => break started,
                                // A pull can take minutes; shutting down does not wait for it.
                                _ = stop_now.changed() => {
                                    if let Some(r) = reported.take() {
                                        r.abort();
                                    }
                                    return TICK;
                                }
                                _ = ticks.tick() => {
                                    // (By the reference the image is asked with, so another asker of the same
                                    // reference, an API pull, is read as this unit's: both pull the same layers.)
                                    let pull = image.as_deref().and_then(|i| self.runtime.images.pull_progress(i));
                                    let Some(pull) = pull else { continue };
                                    // Each report is a write through the cluster's log: only when it says more.
                                    let since = last.map_or(Duration::MAX, |(_, at)| at.elapsed());
                                    if !pull_worth_saying(last.map(|(said, _)| said), pull, since) {
                                        continue;
                                    }
                                    // Not waited for, and one at a time: a report that is late is not stacked.
                                    if reported.as_ref().is_some_and(|r| !r.is_finished()) {
                                        continue;
                                    }
                                    last = Some((pull, Instant::now()));
                                    let node = shared.members.me().to_string();
                                    let status = {
                                        let held = shared.store.lock().expect("a handler panicked holding the store");
                                        let Some(live) = held.store.get(&owner) else { continue };
                                        pulling(live.status.as_ref(), &node, live.kind == "Job", &unit, Some(pull))
                                    };
                                    let Some(status) = status else { continue };
                                    let (shared, owner) = (shared.clone(), owner.clone());
                                    reported = Some(tokio::spawn(async move {
                                        for report in crate::raft::in_parts(&node, vec![(owner, Some(status))]) {
                                            if let Err(e) = shared.submit(report).await {
                                                eprintln!("kithd: saving status: {e}");
                                            }
                                        }
                                    }));
                                }
                            }
                        }
                    };
                    // Pull and create can be cancelled. Once we have the handle, wait for
                    // start or its cleanup, including when shutdown arrives in between.
                    let started = match prepared {
                        Ok(handle) if !adopted => {
                            let (shared, runtime, name, mark) =
                                (shared.clone(), self.runtime.clone(), id.to_owned(), mark(slot));
                            let undo = name.clone();
                            let started = start_or_delete(
                                handle,
                                move |handle| {
                                    Direct::today(&shared.pods, runtime.here.as_ref())
                                        .start(handle, &name, &mark)
                                        .map_err(Box::new)
                                },
                                move |handle| Direct::units().delete(handle, &undo).map_err(Box::new),
                            )
                            .await;
                            started.map_err(|(error, deleted)| {
                                slot.tried = Some(Instant::now());
                                stopped(id, slot, deleted);
                                error
                            })
                        }
                        other => other,
                    };
                    // A report still on its way must not land after the one that takes the pull off:
                    // waited for a little, then dropped. (The pass's own report comes only at its end,
                    // and until then the next unit may be pulling for minutes: the last count would stay.)
                    let mut cut_off = false;
                    if let Some(mut r) = reported.take()
                        && tokio::time::timeout(PULL_SAID * 5, &mut r).await.is_err()
                    {
                        r.abort();
                        cut_off = true;
                    }
                    if last.is_some() {
                        let node = shared.members.me().to_string();
                        let cleared = {
                            let held = shared.store.lock().expect("a handler panicked holding the store");
                            held.store.get(&owner).and_then(|live| {
                                // (A report cut off may have reached the leader without being applied yet.)
                                pulling_from(live.status.as_ref(), &node, live.kind == "Job", &unit, None, cut_off)
                            })
                        };
                        if let Some(status) = cleared {
                            // Bounded, and shutting down does not wait for it: with no majority a submit
                            // retries for ten seconds, and the pass starts nothing meanwhile.
                            let say = async {
                                for report in crate::raft::in_parts(&node, vec![(owner.clone(), Some(status))]) {
                                    if let Err(e) = shared.submit(report).await {
                                        eprintln!("kithd: saving status: {e}");
                                    }
                                }
                            };
                            tokio::select! {
                                said = tokio::time::timeout(PULL_SAID * 5, say) => {
                                    if said.is_err() {
                                        eprintln!("kithd: {id}: the end of its pull was not saved in time");
                                    }
                                }
                                _ = stop_now.changed() => return TICK,
                            }
                        }
                    }
                    started
                };
                // A cached image starts without ever waiting; let the API answer between starts.
                tokio::task::yield_now().await;
                match started {
                    Ok(handle) => {
                        // How it runs differently from what it asked (its root read-only, where the kernel
                        // refuses an overlay) is said while it runs.
                        let note = handle.note().map(str::to_string);
                        slot.handle = Some(handle);
                        slot.tuned = None;
                        // (One taken back from a kithd before this one as well: its socket is still there.)
                        slot.ending = match &slot.run {
                            Run::Exec(e) if crate::vm::is_qemu(&e.command) => {
                                crate::vm_migrate::incoming_dir(&state, &slot.owner, slot.replica)
                                    .ok()
                                    .and_then(|dir| crate::vm::told(&dir, &e.name))
                            }
                            _ => None,
                        };
                        // Why it was replaced for what it wrote stays said while it runs again, once.
                        let replaced = std::mem::take(&mut slot.replaced);
                        let replaced = slot
                            .message
                            .take()
                            .filter(|m| replaced && m.starts_with(storage::REPLACED) || m.starts_with(ENDED));
                        (slot.state, slot.message, slot.start_at, slot.started) =
                            ("running", running_said(note.as_deref(), replaced), None, Instant::now());
                        if let Run::Container(c) = &slot.run {
                            let pod = slot.pod.as_ref().map(|(pod, _)| pod.clone());
                            slot.probes = crate::probe::start(shared.clone(), c, id, pod);
                        }
                        job_moved = true;
                    }
                    Err(message) => {
                        let message = match slot.leaving {
                            true => format!("{message}; its devices and name are held until it is gone"),
                            false => message,
                        };
                        // (A machine that was to be streamed into: the move is off, and says why. The
                        // source runs on.)
                        if slot.moving == Some(Part::Asked) {
                            let (said, key, replica) = (shared.clone(), slot.owner.clone(), slot.replica);
                            let why = format!("its machine did not start on the node it moves to: {message}");
                            tokio::spawn(async move {
                                crate::vm_migrate::say_phase(&said, &key, replica, "failed", Some(why)).await
                            });
                        }
                        (slot.state, slot.message) = ("failed", Some(message));
                        slot.start_at = Some(Instant::now() + backoff(slot.failures));
                        slot.failures += 1;
                        job_moved |= self.jobs.contains_key(&slot.owner);
                        if slot.leaving {
                            leaving.push((id.clone(), slot.owner.clone(), slot.devices.clone()));
                            slot.held = true;
                        }
                    }
                }
            }
        }

        // What the node's seats ask of the running units: the holder's guarantee, and a sliver of
        // CPU for who yields while the seat is busy. Said again only when it changes; a unit
        // never told anything is left as the runtime made it.
        for (id, slot) in self.slots.iter_mut() {
            let Some(handle) = slot.handle.as_ref().filter(|_| !slot.leaving) else {
                continue;
            };
            let asked = tunes.get(&slot.owner).map(crate::seats::Tune::limits);
            if asked.is_none() && slot.tuned.is_none() && !slot.idle {
                continue;
            }
            let (guaranteed, held_back) = asked.unwrap_or_default();
            let resources = match &slot.run {
                Run::Container(c) => &c.resources,
                Run::Exec(e) => &e.resources,
            };
            let own = resources.as_ref().and_then(|r| r.cpu.as_ref());
            let own = own.map(|q| (q.value() * 1000.0).round() as u64);
            let sliver = crate::seats::YIELD_MILLIS;
            let cpu = if held_back {
                Some(own.map_or(sliver, |own| own.min(sliver)))
            } else {
                own
            };
            if slot.tuned != Some((guaranteed, cpu)) {
                let memory = resources.as_ref().and_then(|r| r.memory.as_ref());
                let idle = slot.idle.then(|| kith_runtime::Idle {
                    memory_high: memory.map(|q| q.value() as u64),
                });
                match Direct::units().tune(handle, id, guaranteed, cpu, idle) {
                    Ok(refused) => {
                        for refused in refused {
                            eprintln!("kithd: {id}: its seat's arrangement is not all in place: {refused}");
                        }
                    }
                    Err(e) => eprintln!("kithd: {id}: its seat's arrangement is not put in place: {e}"),
                }
                slot.tuned = Some((guaranteed, cpu));
            }
        }

        // What exec units forked and left behind is ours to collect, now that every unit's own exit has been.
        // (A reaped one has no zombie left under its pid to wait for.)
        let mains: Vec<i32> = self
            .slots
            .values()
            .filter_map(|s| s.handle.as_ref())
            .filter(|h| !h.is_reaped())
            .map(Handle::pid)
            .collect();
        // (Not in a unit test: there the children are other tests'.)
        // (They are the root part's children where that is a process of its own, and its to collect.)
        if !cfg!(test) && !crate::split::serving() {
            kith_runtime::reap_orphans(&mains);
        }

        // 4. Report.
        let mut statuses = Vec::new();
        let node = shared.members.me();
        for (key, mut notes) in notes {
            // What a rolling update says: in `notes` where one node reports; in a cluster, where a
            // field only this node says is rewritten by the others, on the units of its replica.
            let says = update_says(
                &self.gens,
                &self.surging,
                &self.slots,
                &key,
                self.stopped_first.get(&key),
            );
            if me.is_none() {
                notes.extend(says.iter().map(|(_, said)| said.clone()));
            }
            // Of a replica being replaced beside the old, the one that answers.
            let mine: Vec<&Slot> = self
                .slots
                .values()
                .filter(|slot| slot.owner == key)
                .filter(|slot| answers(&self.gens, &self.surging, &self.slots, slot))
                .collect();
            // (On each unit in a cluster; a Job, and a node alone, say it once, in `notes`.)
            let unread_here = unread
                .get(&key)
                .filter(|_| me.is_some() && !self.jobs.contains_key(&key));
            let mut units: Vec<Value> = mine
                .iter()
                .map(|slot| {
                    let mut c = unit_status(slot);
                    if let Some(code) = slot.exit_code {
                        c["exitCode"] = json!(code);
                    }
                    if let Some(at) = slot.restarted {
                        c["restarted"] = json!(at);
                    }
                    let said = says
                        .iter()
                        .filter(|(r, _)| *r == slot.replica && me.is_some())
                        .map(|(_, said)| said.as_str());
                    let cannot = slot.probes.as_ref().and_then(|p| p.why());
                    let running = slot.state == "running";
                    let unread_says =
                        unread_here.map(|unread| if running { unread.runs() } else { unread.why.clone() });
                    let message: Vec<&str> = slot
                        .message
                        .as_deref()
                        .into_iter()
                        .chain(cannot.as_deref())
                        .chain(said)
                        .chain(unread_says.as_deref())
                        .collect();
                    if !message.is_empty() {
                        c["message"] = json!(message.join("; "));
                    }
                    if let Some(tune) = tunes.get(&key) {
                        tune.explain(&mut c);
                    }
                    // (The logs of a replica replaced beside the old are those of the new: `log_of`.)
                    if is_second(slot) {
                        c["gen"] = json!(1);
                    }
                    // Where kithd is root: whether its users are the node's (no range of its own:
                    // a NodeWorkload, a pod, devices, or a volume no id-mapped mount takes).
                    if let (Run::Container(_), Some(handle)) = (&slot.run, &slot.handle)
                        && crate::split::root()
                    {
                        c["hostUsers"] = json!(handle.range().is_none());
                    }
                    let pods = shared.pods.lock().expect("nothing panics holding the pods");
                    if let Some(address) = slot.pod.as_ref().and_then(|(pod, _)| pods.address(pod)) {
                        c["address"] = json!(address);
                    }
                    c
                })
                .collect();
            let answers = |unit: &&Kept| {
                unit.owner == key && unread_answers.get(&(key.clone(), unit.replica)) == Some(&unit.second)
            };
            for unit in kept.iter().filter(answers) {
                // (No probe of it is known: it runs, so a Service reaches it.)
                let name = unit.id.rsplit_once('_').map_or("?", |(_, name)| name);
                let mut c =
                    json!({ "name": name, "replica": unit.replica, "state": "running", "ready": true, "restarts": 0 });
                let pods = shared.pods.lock().expect("nothing panics holding the pods");
                if let Some(address) = pods.address(pod_of_unit(&unit.id)) {
                    c["address"] = json!(address);
                }
                if unit.second {
                    c["gen"] = json!(1);
                }
                if let Some(unread) = unread_here {
                    c["message"] = json!(unread.runs());
                }
                units.push(c);
            }
            // A replica of this node that does not run says why, too.
            if let Some(unread) = unread_here {
                let said = match self.refused.contains(&key) {
                    true => format!("{}; {REFUSED}", unread.why),
                    false => unread.why.clone(),
                };
                for replica in &unread.here {
                    if !units.iter().any(|unit| unit["replica"] == *replica) {
                        units.push(json!({
                            "name": unread.first, "replica": replica, "state": "waiting", "ready": false,
                            "restarts": 0, "message": said,
                        }));
                    }
                }
            }
            let mut status = match self.jobs.get(&key) {
                Some(job) => {
                    let mut status = json!({
                        "state": job.outcome.unwrap_or("running"),
                        "succeeded": job.succeeded.len(),
                        "failed": job.failed,
                        "observedRevision": job.revision,
                        "containers": units,
                    });
                    if let Some(message) = &job.message {
                        status["message"] = json!(message);
                    }
                    if let Some(run) = &job.run {
                        status["hookRun"] = json!(run);
                    }
                    status
                }
                // `ready` is counted in the store, over what every node says (kith_store::reported).
                // Everything else here has to follow from the spec: other nodes say it too.
                None => json!({ "replicas": counts.get(&key).copied().unwrap_or(0), "containers": units }),
            };
            if !notes.is_empty() {
                status["notes"] = json!(notes);
            }
            // It may have been deleted while this pass ran; the next pass stops its units.
            let file_store = shared.store.lock().expect("a handler panicked holding the store");
            let Some(live) = file_store.store.get(&key).map(|live| live.status.as_ref()) else {
                continue;
            };
            // What runs elsewhere is for its node to say; this one only takes back what it said.
            let said = ours.contains(&key).then_some(status);
            let units = live.and_then(|status| status["containers"].as_array());
            let spoke = units.into_iter().flatten().any(|unit| unit["node"] == *node);
            let after = kith_store::reported(live.cloned(), node, said.clone());
            if (said.is_some() || spoke) && live != Some(&after) {
                statuses.push((key, said));
            }
        }
        // Not waited for: with no leader it takes a while to fail, and the units cannot
        // wait that long. What is not reported now still differs on the next pass.
        if !statuses.is_empty() && self.report.as_ref().is_none_or(|report| report.is_finished()) {
            let (shared, node) = (shared.clone(), node.to_string());
            // In parts a control node takes from a worker, the largest report too.
            self.report = Some(tokio::spawn(async move {
                for report in crate::raft::in_parts(&node, statuses) {
                    if let Err(e) = shared.submit(report).await {
                        eprintln!("kithd: saving status: {e}");
                    }
                    kith_runtime::timeline::mark("status");
                }
            }));
        }

        if job_moved || again_now {
            return Duration::ZERO;
        }
        let waiting = self.slots.values().filter(|slot| !slot.held);
        let next = waiting.filter_map(|slot| slot.start_at).min();
        let next = next.map_or(TICK, |at| at.saturating_duration_since(Instant::now()).min(TICK));
        // (A removal that left directories behind is tried again when its tick is up.)
        let next = match self.gone_retry {
            Some(at) => next.min(at.saturating_duration_since(Instant::now())),
            None => next,
        };
        // A replica being replaced beside the old is looked at often: its new one answers and its
        // old one goes in about the drain.
        match self.surging.is_empty() {
            true => next,
            false => next.min(DRAIN / 3),
        }
    }

    /// Move one Job along: account for the runs that ended since the last pass, and
    /// say which runs should exist now and from when. A run is one replica of the
    /// template; it succeeds when every unit exits 0 and fails as soon as one does not
    /// (or cannot start). `retries` failed runs are forgiven; one more fails the Job.
    async fn job_runs(
        &mut self,
        key: &str,
        resource: &Resource,
        completions: u32,
        units: usize,
    ) -> (Vec<u32>, Instant) {
        let spec: JobSpec = kith_yaml::from_value(&resource.spec).expect("read once already");
        let job = self.jobs.entry(key.into()).or_insert_with(|| Progress::found(resource));
        let mine = |slots: &BTreeMap<String, Slot>, run: Option<u32>| -> Vec<String> {
            let of_run = |slot: &&Slot| slot.owner == key && run.is_none_or(|run| slot.replica == run);
            let ids = slots.iter().filter(|(_, slot)| of_run(slot)).map(|(id, _)| id.clone());
            ids.collect()
        };
        if !job.is_of(resource) {
            // Applied again with changes, or another Job of its name: it runs again.
            for id in mine(&self.slots, None) {
                stop_unit(&mut self.slots, &id, true).await;
            }
            *job = Progress::new(resource);
        }
        if units == 0 && job.outcome.is_none() {
            (job.outcome, job.message) = (Some("failed"), Some("the template has nothing that can run".into()));
        }
        if job.outcome.is_some() {
            return (Vec::new(), Instant::now());
        }
        let runs: BTreeSet<u32> = self
            .slots
            .values()
            .filter(|s| s.owner == key)
            .map(|s| s.replica)
            .collect();
        for run in runs {
            let ids = mine(&self.slots, Some(run));
            let slots = || ids.iter().map(|id| &self.slots[id]);
            // A run whose units are still stopping was counted when it ended: not again.
            if slots().any(|s| s.accounted) {
                continue;
            }
            let failed = slots().find(|s| s.state == "failed" || (s.state == "exited" && s.exit_code != Some(0)));
            if let Some(culprit) = failed {
                job.failed += 1;
                job.retry_at = Instant::now() + backoff(job.failed - 1);
                let why = culprit.message.clone();
                let why = why.unwrap_or_else(|| format!("exited with code {}", culprit.exit_code.unwrap_or(-1)));
                job.message = Some(format!("run {run}, {}: {why}", culprit.run.name()));
            } else if ids.len() == units && slots().all(|s| s.state == "exited") {
                job.succeeded.insert(run);
            } else {
                continue; // still going
            }
            for id in &ids {
                if let Some(slot) = self.slots.get_mut(id) {
                    slot.accounted = true;
                }
            }
            for id in ids {
                stop_unit(&mut self.slots, &id, true).await;
            }
        }
        let timeout = spec.timeout_seconds.map(|s| Duration::from_secs(s.into()));
        if job.failed > spec.retries.unwrap_or(JOB_RETRIES) {
            job.outcome = Some("failed");
        } else if timeout.is_some_and(|limit| job.began.elapsed() >= limit) {
            job.outcome = Some("failed");
            job.message = Some(format!("not finished after {} s", spec.timeout_seconds.unwrap_or(0)));
        } else if job.succeeded.len() as u32 >= completions {
            (job.outcome, job.message) = (Some("succeeded"), None);
        }
        if job.outcome.is_some() {
            for id in mine(&self.slots, None) {
                stop_unit(&mut self.slots, &id, true).await;
            }
            return (Vec::new(), Instant::now());
        }
        let parallelism = spec.parallelism.unwrap_or(1).max(1) as usize;
        let open = (0..completions).filter(|run| !job.succeeded.contains(run));
        (open.take(parallelism).collect(), job.retry_at)
    }

    /// Keep the log directory bounded: a file over the cap is moved aside (one old
    /// copy is kept), and the files of Workloads, NodeWorkloads and Jobs that are gone are removed.
    fn tend_logs(&mut self, owners: BTreeSet<String>) {
        // ponytail: checked once a pass, so a file can pass the cap by what its unit
        // writes in one tick (10 s), and output written between the copy and the
        // truncation is lost. A pipe per unit would bound both; not needed yet.
        for id in self.slots.keys() {
            for stream in ["out", "err"] {
                let path = self.logs.join(format!("{id}.{stream}"));
                if std::fs::metadata(&path).is_ok_and(|meta| meta.len() > self.log_cap) {
                    // The unit holds the file open in append mode, so it carries on at the new end.
                    let rotated = std::fs::copy(&path, self.logs.join(format!("{id}.{stream}.1")))
                        .and_then(|_| File::options().write(true).open(&path)?.set_len(0));
                    if let Err(e) = rotated {
                        eprintln!("kithd: rotating {}: {e}", path.display());
                    }
                }
            }
        }
        if self.owners.as_ref() == Some(&owners) {
            return;
        }
        for entry in std::fs::read_dir(&self.logs).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            // `w_namespace_name_` of `w_namespace_name_0_unit.out`.
            let prefix: String = name.split_inclusive('_').take(3).collect();
            if !owners.contains(&prefix) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        self.owners = Some(owners);
    }

    /// Counts what each pod wrote outside its volumes, at most every `TICK` after the last count
    /// ended, one count at a time and off the async threads; replaces what the last count says
    /// must go (`storage::choose`).
    fn tend_storage(&mut self, shared: &std::sync::Arc<Shared>, state: &Path) {
        let replicas = state.join(crate::files::REPLICAS);
        // A replaced pod's old runs gone, what they wrote outside the scratch made anew goes.
        let (slots, stop) = (&self.slots, &self.stop);
        self.replacing.retain(|pod, (at, removal)| {
            let runs: Vec<(bool, Instant)> = slots
                .values()
                .filter(|slot| slot.handle.is_some() && storage_pod(slot) == *pod)
                .map(|slot| (slot.leaving, slot.started))
                .collect();
            if storage::replacing(&runs, *at) {
                return true;
            }
            if removal.is_none() {
                let (replica, stop) = (replicas.join(pod), stop.clone());
                *removal = Job::start("storage", &shared.changed, move || storage::sweep(&replica, &stop));
            }
            // (No thread for it: tried again next pass.)
            removal.as_mut().is_none_or(|removal| {
                let hung = || format!("{pod}: removing what it wrote outside its volumes has not ended in 60 s: no pod is replaced for the reserve until it does");
                removal.done(hung).is_none()
            })
        });
        if let Some(job) = self.leftovers.as_mut() {
            let hung = || {
                "removing the scratch left by an earlier run has not ended in 60 s: it goes on, and holds no pod's count".to_string()
            };
            if job.done(hung).is_some() {
                self.leftovers = None;
            }
        }
        let hung = || "the storage count has not ended in 60 s: no pod's storage is limited until it does".to_string();
        let done = self.count.as_mut().and_then(|job| Some((job.began, job.done(hung)?)));
        if let Some((began, counted)) = done {
            self.count = None;
            self.counted = Some(Instant::now());
            if let Some((free, reserve, mut pods)) = counted {
                for i in storage::missed(&mut pods, &mut self.missed) {
                    eprintln!(
                        "kithd: {}: its files outside its volumes could not all be counted in {} s or {} directories deep: replaced if the next count cannot either",
                        pods[i].id,
                        storage::SPELL.as_secs(),
                        storage::DEEP
                    );
                }
                // While what a replaced pod wrote is not gone yet, none is replaced for the reserve.
                let waiting = !self.replacing.is_empty();
                let chosen = storage::choose(&pods, free, if waiting { 0 } else { reserve });
                // Said once for each spell the disk is under its reserve, and once every pod was counted.
                if free >= reserve {
                    self.low = false;
                } else if chosen.is_empty() && !waiting && !self.low && !pods.iter().any(|pod| pod.unasked) {
                    eprintln!(
                        "kithd: the state disk has {free} bytes free, under its reserve of {reserve}, and no pod wrote enough outside its volumes to free it"
                    );
                    self.low = true;
                }
                for (i, why) in chosen {
                    self.replace(&pods[i].id, began, &why, state);
                }
                // A held pod's running units say while it holds all its limit lets it. (Of one that was not
                // counted, what they said stays.)
                for pod in pods.iter().filter(|pod| !pod.unasked) {
                    let reached = storage::reached(pod);
                    let theirs =
                        |slot: &&mut Slot| storage_pod(slot) == pod.id && slot.handle.is_some() && !slot.leaving;
                    for slot in self.slots.values_mut().filter(theirs) {
                        let said = slot.message.as_deref();
                        if said.is_none_or(|m| m.starts_with(storage::REACHED)) {
                            slot.message = reached.clone();
                        }
                    }
                }
            }
        }
        if self.count.is_some() || self.counted.is_some_and(|at| at.elapsed() < TICK) {
            return;
        }
        // (A disk that cannot be asked keeps no reserve: the limits still hold.)
        let disk = nix::sys::statvfs::statvfs(state).ok();
        let free = disk
            .as_ref()
            .map_or(u64::MAX, |d| d.blocks_available() * d.fragment_size());
        let total = disk.as_ref().map_or(0, |d| d.blocks() * d.fragment_size());
        let root = crate::split::root();
        let reserve = self.reserve.unwrap_or_else(|| storage::default_reserve(total, root));
        // Per pod: its limit, the sum of its containers', the roots and cgroups of those running,
        // and whether one is unconfined (one with the node's users may move its files out of
        // its project: its pod is counted).
        type Paths = Vec<PathBuf>;
        let limits = pod_limits(&self.slots);
        let mut pods: BTreeMap<String, (Option<u64>, Paths, Paths, bool)> = BTreeMap::new();
        for slot in self.slots.values() {
            let Run::Container(c) = &slot.run else { continue };
            let pod = storage_pod(slot);
            let limit = limits.get(&pod).copied().flatten();
            let (_, roots, cgroups, unconfined) = pods.entry(pod).or_insert((limit, Vec::new(), Vec::new(), false));
            *unconfined |= c.seccomp.as_ref().is_some_and(|s| s.unconfined == Some(true));
            let running = slot.handle.as_ref().filter(|_| !slot.leaving);
            roots.extend(running.and_then(Handle::upper));
            cgroups.extend(running.map(|handle| handle.cgroup().to_path_buf()));
        }
        let held = self.projects.is_some();
        let pods: Vec<(storage::Pod, Paths, Paths)> = pods
            .into_iter()
            .filter(|(id, (limit, roots, _, _))| {
                !roots.is_empty() && !self.replacing.contains_key(id) && storage::walked(*limit, free, reserve)
            })
            .map(|(id, (limit, mut roots, cgroups, unconfined))| {
                roots.push(replicas.join(&id).join("scratch"));
                let pod = storage::Pod {
                    id,
                    limit,
                    bytes: 0,
                    finished: true,
                    again: false,
                    unasked: false,
                    held: held && !unconfined,
                    files: 0,
                    most: 0,
                };
                (pod, roots, cgroups)
            })
            .collect();
        if pods.is_empty() {
            return;
        }
        // (A scratch set aside and not removed, by a kithd that stopped first, goes in a job of
        // its own, one at a time: a huge one holds no pod's count, or its clock.)
        if self.leftovers.is_none() {
            let (dirs, stop) = (
                pods.iter().map(|(pod, ..)| replicas.join(&pod.id)).collect::<Vec<_>>(),
                self.stop.clone(),
            );
            self.leftovers = Job::start("storage", &shared.changed, move || {
                dirs.iter().for_each(|replica| storage::sweep(replica, &stop));
            });
        }
        let state = state.to_path_buf();
        let stop = self.stop.clone();
        self.count = Job::start("storage", &shared.changed, move || {
            let pods: Vec<storage::Pod> = pods
                .into_iter()
                .map(|(pod, roots, cgroups)| storage::measure(pod, &roots, &cgroups, &stop))
                .collect();
            let disk = nix::sys::statvfs::statvfs(&state).ok();
            let free = disk.map_or(free, |d| d.blocks_available() * d.fragment_size());
            (free, reserve, pods)
        });
        // Done, it wakes the loop to act on it; no thread for it, the next pass tries again.
    }

    /// A Volume made for a claim that is gone has its data on this node removed, off the async
    /// threads, and only then is the Volume deleted: a removal that fails (it says why) leaves
    /// the Volume, and is tried again at the next pass. What a unit here mounts, or a workload
    /// that is placed here would, waits for it to stop.
    ///
    /// ponytail: a unit that starts on the Volume while its data goes (a workload that names it
    /// by name, after its claim went) finds its directory made anew, and loses what it wrote
    /// before the Volume is deleted. Hold the Volume with a mark the scheduler reads if that shows.
    fn tend_wipes(
        &mut self,
        shared: &std::sync::Arc<Shared>,
        state: &Path,
        mounted: &BTreeMap<String, BTreeMap<String, crate::volumes::Dir>>,
    ) {
        let Some(me) = shared.cluster.as_ref().map(|cluster| cluster.me.name.clone()) else {
            return;
        };
        if self.wiping.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let mut held = mounting(mounted);
        for slot in self.slots.values() {
            held.extend(slot.volumes.iter().map(|(dir, _, _)| volume_key(dir)));
        }
        let dirs = {
            let file_store = shared.store.lock().expect("a handler panicked holding the store");
            due(&file_store.store, &me, &held)
        };
        if dirs.is_empty() {
            return;
        }
        let (shared, state) = (shared.clone(), state.to_path_buf());
        self.wiping = Some(tokio::spawn(async move {
            let removed = tokio::task::spawn_blocking(move || wipe_all(&state, dirs)).await;
            for key in removed.unwrap_or_default() {
                if let Err(e) = shared
                    .submit_node(kith_store::Command::Delete { key: key.clone() })
                    .await
                {
                    eprintln!("kithd: deleting {key} after its data was removed: {e}");
                }
            }
        }));
    }

    /// Removes the images no unit here uses (`prune`), at most every `prune::EVERY` after the
    /// last removal ended, one at a time and off the async threads. In use is the image of
    /// every unit with a slot, whatever it is doing, and every image a container is made from.
    /// With no grace it only finishes what a removal cut short (a kithd that had one) left.
    fn tend_images(&mut self, shared: &std::sync::Arc<Shared>, state: &Path) {
        if let Some(job) = self.pruning.as_mut() {
            let hung = || "removing the images no unit uses has not ended in 60 s".to_string();
            let Some(said) = job.done(hung) else { return };
            match said {
                Some(Ok(said)) => {
                    self.look_failed = None;
                    said.iter().for_each(|line| eprintln!("{line}"));
                }
                // Each pass fails alike until it is mended: said once, not each minute.
                Some(Err(e)) if self.look_failed.as_ref() != Some(&e) => {
                    eprintln!("{e}");
                    self.look_failed = Some(e);
                }
                _ => {}
            }
            (self.pruning, self.pruned) = (None, Some(Instant::now()));
        }
        if self.pruned.is_some_and(|at| at.elapsed() < prune::EVERY) {
            return;
        }
        // A wall clock set forward makes every image look unused for that much longer: the
        // images are unused from now at the earliest (so this pass removes none).
        let boot = nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME).map(Duration::from);
        let stepped = boot.ok().and_then(|boot| {
            let now = (boot, SystemTime::now());
            prune::stepped(self.clocks.replace(now), now)
        });
        if let Some(ahead) = stepped {
            eprintln!(
                "kithd: the clock moved {ahead} s further than time went: each image is kept for its grace from now"
            );
        }
        self.floor = prune::floor(self.floor, stepped.is_some(), SystemTime::now());
        let floor = self.floor;
        let keep = images_in_use(&self.slots);
        let (images, grace, stop, state) = (
            self.runtime.images.clone(),
            self.image_grace,
            self.stop.clone(),
            state.to_path_buf(),
        );
        let disk = nix::sys::statvfs::statvfs(&state).ok();
        let total = disk.as_ref().map_or(0, |d| d.blocks() * d.fragment_size());
        let root = crate::split::root();
        let reserve = self.reserve.unwrap_or_else(|| storage::default_reserve(total, root));
        self.pruning = Job::start("images", &shared.changed, move || {
            // A second back: an image a pull marks used as this begins stays, however coarse
            // the disk's clock.
            let began = SystemTime::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or(SystemTime::UNIX_EPOCH);
            // What a removal that stopped or failed left, and the layers no image names that
            // are as old as an image must be to go (none with no grace). Said whatever follows.
            let cut = Some(grace).filter(|grace| !grace.is_zero());
            let tidy = cut.and_then(|grace| began.checked_sub(grace.max(prune::LEAST)));
            // (The images and the containers made from them are the root part's to read.)
            let (tidied, unused) = match crate::split::serving() {
                true => crate::root_part::more::unused(keep, floor, tidy)
                    .map_or_else(|e| (0, Err(e)), |(tidied, unused)| (tidied, Ok(unused))),
                false => (
                    images.tidy(tidy),
                    images.unused(&keep, floor).map_err(|e| e.to_string()),
                ),
            };
            if tidied > 0 {
                eprintln!("kithd: removed what no image uses any more: {tidied} bytes freed");
            }
            if cut.is_none() {
                return Ok(Vec::new());
            }
            let unused = unused.map_err(|e| format!("kithd: no image removed: {e}"))?;
            // (A disk that cannot be asked is not under its reserve.)
            let low =
                || nix::sys::statvfs::statvfs(&state).is_ok_and(|d| d.blocks_available() * d.fragment_size() < reserve);
            // (Asked of the root part: the path of an image is its own, from the digest.)
            let remove = |digest: &str, before| crate::root_part::drop_image(digest, before);
            Ok(prune::prune(&unused, began, grace, low, remove, &stop))
        });
    }

    /// Kills every running unit of the pod `pod`, saying `why`, and sets its disk scratch aside,
    /// to be removed once they are gone: each starts again as its restart policy says, from an
    /// empty root. A pod one of whose units started after the count `began` is left to the next
    /// count; one a unit of which could not be killed is tried again then, its scratch where it is.
    fn replace(&mut self, pod: &str, began: Instant, why: &str, state: &Path) {
        let mine = |slot: &&mut Slot| storage_pod(slot) == pod && slot.handle.is_some() && !slot.leaving;
        let mut units: Vec<(&String, &mut Slot)> = self.slots.iter_mut().filter(|(_, slot)| mine(slot)).collect();
        let started: Vec<Instant> = units.iter().map(|(_, slot)| slot.started).collect();
        if !storage::replaceable(&started, began) {
            return;
        }
        eprintln!("kithd: {pod}: {why}");
        // Started again, it starts with no count missed.
        self.missed.remove(pod);
        let mut killed = true;
        for (id, slot) in &mut units {
            (slot.message, slot.replaced) = (Some(why.to_string()), true);
            if let Some(Err(e)) = slot.handle.as_mut().map(|handle| Direct::units().kill(handle, id)) {
                eprintln!("kithd: {id}: {e}");
                killed = false;
            }
        }
        if killed {
            // Moved aside at once, so what starts next makes a new one.
            storage::aside(&state.join(crate::files::REPLICAS).join(pod).join("scratch"));
            self.replacing.insert(pod.to_string(), (Instant::now(), None));
        }
    }
}

// (After `impl Controller`: an impl block before it renames its functions, and kithd.order
// links them by name.)
impl<T> Job<T> {
    /// Runs `work` on a thread of its own, waking the loop when it is done; `None` when the
    /// system gives no thread, to be tried again the next pass.
    fn start(name: &str, changed: &std::sync::Arc<Notify>, work: impl FnOnce() -> T + Send + 'static) -> Option<Self>
    where
        T: Send + 'static,
    {
        let (done, waiting) = tokio::sync::oneshot::channel();
        let changed = changed.clone();
        let run = move || {
            let _ = done.send(work());
            changed.notify_one();
        };
        match std::thread::Builder::new().name(name.into()).spawn(run) {
            Ok(_) => Some(Job {
                began: Instant::now(),
                waiting,
                slow: false,
            }),
            Err(e) => {
                eprintln!("kithd: no thread for {name}, tried again next pass: {e}");
                None
            }
        }
    }

    /// What it came to once it is done (`None` within when its thread ended without it); still
    /// on its way, `None`, and `hung` is said once it has been for `HUNG`.
    fn done(&mut self, hung: impl FnOnce() -> String) -> Option<Option<T>> {
        use tokio::sync::oneshot::error::TryRecvError;
        match self.waiting.try_recv() {
            Err(TryRecvError::Empty) => {
                if !self.slow && self.began.elapsed() >= HUNG {
                    eprintln!("kithd: {}", hung());
                    self.slow = true;
                }
                None
            }
            done => Some(done.ok()),
        }
    }
}

fn volume_key(dir: &crate::volumes::Dir) -> String {
    format!("Volume/{}/{}", dir.namespace, dir.name)
}

/// The Volumes (their keys) the workloads placed on a node mount.
fn mounting(mounted: &BTreeMap<String, BTreeMap<String, crate::volumes::Dir>>) -> BTreeSet<String> {
    mounted
        .values()
        .flat_map(|dirs| dirs.values().map(volume_key))
        .collect()
}

/// The Volumes made for a claim that is gone, with their data on `me`, that nothing mounts
/// (`held`: their keys): the ones to remove now.
fn due(store: &kith_api::store::Store, me: &str, held: &BTreeSet<String>) -> Vec<crate::volumes::Dir> {
    let mut dirs = crate::volumes::wipes(store, me);
    dirs.retain(|dir| !held.contains(&volume_key(dir)));
    dirs
}

/// Remove each Volume's data under `state`; the keys of those that are gone now, to be deleted.
/// One that is refused or cannot be removed is said and kept, with its Volume.
fn wipe_all(state: &Path, dirs: Vec<crate::volumes::Dir>) -> Vec<String> {
    let mut removed = Vec::new();
    for dir in dirs {
        match crate::root_part::volume_gone(state, &dir) {
            Ok(()) => removed.push(volume_key(&dir)),
            Err(e) => eprintln!("kithd: the data of {}: {e}", volume_key(&dir)),
        }
    }
    removed
}

/// The images of the units with a slot here: kept, whatever their units are doing.
fn images_in_use(slots: &BTreeMap<String, Slot>) -> Vec<String> {
    let images = slots.values().filter_map(|slot| match &slot.run {
        Run::Container(c) => Some(c.image.clone()),
        _ => None,
    });
    images.collect::<BTreeSet<_>>().into_iter().collect()
}

/// What the ConfigMap (or, `secret`, the Secret) `name` of `namespace` holds.
fn map_of(shared: &Shared, namespace: &str, secret: bool, name: &str) -> Result<BTreeMap<String, String>, String> {
    let kind = if secret { "Secret" } else { "ConfigMap" };
    let key = format!("{kind}/{namespace}/{name}");
    let file_store = shared.store.lock().expect("a handler panicked holding the store");
    let found = file_store.store.get(&key).map(|r| r.spec.clone());
    let spec = found.ok_or(format!("{key} does not exist"))?;
    let me = shared.cluster.as_ref().map(|cluster| cluster.me.name.as_str());
    if let Some(why) = crate::access::withheld(&file_store.store, me, &key, &spec).filter(|_| secret) {
        return Err(why);
    }
    // Both kinds are `data: {key: value}`.
    let data = match secret {
        true => kith_yaml::from_value::<SecretSpec>(&spec).map(|s| s.data),
        false => kith_yaml::from_value::<ConfigMapSpec>(&spec).map(|s| s.data),
    };
    data.map_err(|e| format!("{key}: {e}"))
}

/// The value of one environment variable, looked up in the store if it is a reference.
fn env_value(shared: &Shared, namespace: &str, var: &EnvVar) -> Result<String, String> {
    if let Some(value) = &var.value {
        return Ok(value.clone());
    }
    let (secret, key_ref) = match (&var.secret, &var.config_map) {
        (Some(key_ref), _) => (true, key_ref),
        (_, Some(key_ref)) => (false, key_ref),
        // (Something of the replica: said per replica, by who plans it.)
        _ if var.field.is_some() => return Ok(String::new()),
        _ => return Err(format!("env `{}` has no value", var.name)),
    };
    let mut data = map_of(shared, namespace, secret, &key_ref.name).map_err(|e| format!("env `{}`: {e}", var.name))?;
    data.remove(&key_ref.key).ok_or(format!(
        "env `{}`: {} has no key `{}`",
        var.name, key_ref.name, key_ref.key
    ))
}

/// Add the seat's defaults after envFrom and explicit variables. A value
/// from the workload, even an empty one, takes precedence.
fn seat_env(env: &mut Vec<(String, String)>, sockets: &[(&str, String)]) {
    for (name, socket) in sockets {
        if !env.iter().any(|(set, _)| set == name) {
            env.push(((*name).into(), format!("/run/seat/{socket}")));
        }
    }
}

/// The variables a container's `envFrom` comes to: every key of each map, in their order.
fn env_from(shared: &Shared, namespace: &str, c: &Container) -> Result<Vec<(String, String)>, String> {
    let mut env = Vec::new();
    for from in &c.env_from {
        let (secret, name) = match (&from.secret, &from.config_map) {
            (Some(name), _) => (true, name),
            (_, Some(name)) => (false, name),
            _ => continue,
        };
        let data = map_of(shared, namespace, secret, name).map_err(|e| format!("envFrom: {e}"))?;
        let prefix = from.prefix.as_deref().unwrap_or_default();
        // (As Kubernetes: a key that cannot name a variable is passed over.)
        let names = |(key, _): &(String, String)| !key.is_empty() && !key.contains(['=', '\0']);
        env.extend(
            data.into_iter()
                .filter(names)
                .map(|(key, value)| (format!("{prefix}{key}"), value)),
        );
    }
    Ok(env)
}

/// The ConfigMaps and Secrets a unit mounts as files, as they are now: only a container mounts.
fn files_of(shared: &Shared, namespace: &str, unit: &Run) -> Result<Vec<Files>, String> {
    let Run::Container(c) = unit else { return Ok(Vec::new()) };
    let mut files = Vec::new();
    for (mount, m) in c.volume_mounts.iter().enumerate() {
        let (secret, name) = match (&m.secret, &m.config_map) {
            (Some(name), _) => (true, name),
            (_, Some(name)) => (false, name),
            _ => continue,
        };
        let at = |e: String| format!("mount at `{}`: {e}", m.path);
        let mut data = map_of(shared, namespace, secret, name).map_err(at)?;
        if !m.items.is_empty() {
            let item = |(key, file): (&String, &String)| {
                let content = data.get(key).ok_or(at(format!("{name} has no key `{key}`")))?;
                Ok((file.clone(), content.clone()))
            };
            data = m.items.iter().map(item).collect::<Result<_, String>>()?;
        }
        // (Checked when applied: three octal digits, or four that start with 0.)
        let mode = m.mode.as_deref().map_or(Ok(0o444), |mode| u32::from_str_radix(mode, 8));
        let mode = mode.map_err(|e| at(format!("mode: {e}")))?;
        files.push(Files {
            mount,
            secret,
            data,
            mode,
        });
    }
    Ok(files)
}

/// Where the files of the mount `mount` of the unit `id` are written: in memory for a
/// Secret, on the state disk for a ConfigMap, under its replica's directory either way.
fn files_dir(state: &Path, id: &str, slot: &Slot, files: &Files) -> Result<PathBuf, String> {
    let base = match files.secret {
        true => crate::memory::made(state)?,
        false => state.to_path_buf(),
    };
    let replica = crate::files::of(&base, &pod_of(&slot.owner, slot.replica)).map_err(|e| e.to_string())?;
    let unit = id.rsplit('_').next().unwrap_or(id);
    Ok(replica.join("files").join(unit).join(files.mount.to_string()))
}

/// Write each of `files` where the unit `id` mounts it.
fn write_files(state: &Path, id: &str, slot: &Slot, files: &[Files]) -> Result<(), String> {
    for files in files {
        let dir = files_dir(state, id, slot, files)?;
        crate::files::write(&dir, &files.data, files.mode).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Whether a resource of `kind` that `mounts` Volumes may run on this node (`placed`: the scheduler
/// has given it its Volumes' directories; `named`: this node has a name in a cluster), and what to
/// say if the reason is that it never will: a NodeWorkload runs on every node and a Volume is on one,
/// and a node alone has no Volume's node to be.
fn volume_gate(kind: &str, mounts: bool, placed: bool, named: bool) -> (bool, Option<&'static str>) {
    let said = match (mounts, kind == "NodeWorkload", named) {
        (false, ..) => None,
        (true, true, _) => Some("a NodeWorkload cannot mount volumes: it runs nothing (use a Workload)"),
        (true, false, false) => Some("volumes need a node with a name in a cluster: this one runs nothing"),
        _ => None,
    };
    (!mounts || (kind != "NodeWorkload" && placed), said)
}

const RESOLV: &str = "/etc/resolv.conf";

/// Why `mounts` may not be given to a container: one over a directory that holds its resolver file
/// (`/etc`) would hide the host's `/etc/resolv.conf` that the runtime binds in, and the container
/// would have no DNS and no word of why. A mount of the file itself is its own resolver: that goes.
fn hides_resolv(mounts: &[kith_runtime::Mount]) -> Option<String> {
    let own = |m: &kith_runtime::Mount| Path::new(&m.container) == Path::new(RESOLV);
    let over = |m: &kith_runtime::Mount| {
        let at = Path::new(&m.container);
        Path::new(RESOLV).starts_with(at) && at != Path::new(RESOLV) && at != Path::new("/")
    };
    // (The runtime binds mounts in the order `bind_order` gives: its own file's mount must come
    // after the one over it.)
    let at = mounts.iter().position(over)?;
    let hiding = &mounts[at];
    (!mounts[at..].iter().any(own)).then(|| {
        format!(
            "a mount at `{}` would hide the container's {RESOLV}: mount under it (`{}/app`) or add a mount at {RESOLV} itself",
            hiding.container,
            hiding.container.trim_end_matches('/')
        )
    })
}

/// Puts `mounts` in the order the runtime binds them: parents first, so a mount over a directory
/// never hides a mount made under it. Stable, so mounts at one depth keep the order they came in.
fn bind_order(mounts: &mut [kith_runtime::Mount]) {
    kith_sort::by_key(mounts, |m| Path::new(&m.container).components().count());
}

/// What a unit of replica `replica` mounts, from the Volumes its workload's mounts come to: only a
/// container mounts. (A mount that is `perReplica` is of the replica's own claim, `NAME-REPLICA`.)
fn mounts_of(
    unit: &Run,
    volumes: &BTreeMap<String, crate::volumes::Dir>,
    replica: u32,
) -> Vec<(crate::volumes::Dir, String, bool)> {
    let Run::Container(c) = unit else { return Vec::new() };
    let mounts = c.volume_mounts.iter();
    let found = mounts.filter_map(|m| {
        let name = m.volume.as_ref()?;
        let name = if m.per_replica == Some(true) {
            format!("{name}-{replica}")
        } else {
            name.clone()
        };
        Some((volumes.get(&name)?.clone(), m.path.clone(), m.read_only == Some(true)))
    });
    found.collect()
}

/// The subPath of the volume a container mounts at `at`, if it names one.
fn part_of(run: &Run, at: &str) -> Option<String> {
    let Run::Container(c) = run else { return None };
    let mount = c.volume_mounts.iter().find(|m| m.path == at && m.volume.is_some())?;
    mount.sub_path.clone()
}

/// What `mount`, which is of no Volume, is of a container: `host`, what kithd made for it.
fn made_mount(mount: &kith_api::kinds::VolumeMount, host: PathBuf) -> kith_runtime::Mount {
    let private = mount.scratch.is_some() && mount.private == Some(true);
    kith_runtime::Mount {
        host,
        held: None,
        container: mount.path.clone(),
        // (A map's files are kithd's to write, never the container's.)
        read_only: mount.read_only == Some(true) || mount.scratch.is_none(),
        // A scratch is anyone's as it is made, unless it is private; a map's files are made the
        // container's user's, who may be the only one its mode lets read them.
        give: mount.scratch.is_none() || private,
        private,
        // (A map's one file is kithd's, found above; a scratch's part is the runtime's
        // to open beneath it.)
        part: mount.scratch.as_ref().and(mount.sub_path.clone()),
    }
}

/// What a unit says while it runs: how its handle runs differently from what it asked, then why it
/// was replaced for what it wrote, each said once.
fn running_said(note: Option<&str>, replaced: Option<String>) -> Option<String> {
    note.map(str::to_string)
        .into_iter()
        .chain(replaced)
        .reduce(|said, more| format!("{said}; {more}"))
}

/// A refusal of a node's root container, said with the policy that allows it: the runtime says what
/// the container would be; here whose word refused it.
fn node_root_refusal(said: String) -> String {
    match said.contains(kith_runtime::NODE_ROOT) {
        true => format!(
            "this node's policy refuses containers that are the node's root (rootContainers is off: `--node-policy root-containers` where the node's kithd is started allows them): {said}"
        ),
        false => said,
    }
}

/// A volume directory as the runtime is given it: the path it was taken at (what names it in a
/// message) and the descriptor it is held by, which the runtime's mount, give and bind all go
/// through, and the path never again.
pub(crate) fn held_volume(volume: crate::volumes::VolumeDir) -> (PathBuf, Option<kith_runtime::Held>) {
    let (fd, real) = volume.into_parts();
    (real, Some(kith_runtime::Held::new(fd)))
}

/// A container's create on the blocking pool: it chowns the volumes it is given, a walk as long
/// as they are big, and waits on the root part's helper for up to a minute; on kithd's one async
/// thread either would stop the API and every other unit (T-1274). A panic in `create` is an
/// error, as for `Direct::create` a failure is.
///
/// A stop drops the start's future while the create runs, and the create goes on to its end: a
/// task of its own takes the result, and when no one is left to take it hands it to `undo`
/// (a delete of the container, which the root part's book holds as made) instead of dropping it.
async fn blocking_create<T: Send + 'static>(
    create: impl FnOnce() -> Result<T, String> + Send + 'static,
    undo: impl FnOnce(T) + Send + 'static,
) -> Result<T, String> {
    let (send, receive) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let made = tokio::task::spawn_blocking(create)
            .await
            .map_err(|e| format!("making the container failed: {e}"))
            .and_then(|made| made);
        if let Err(Ok(orphan)) = send.send(made) {
            // (Off this thread too: a delete waits on the helper as a create does.)
            let _ = tokio::task::spawn_blocking(move || undo(orphan)).await;
        }
    });
    receive
        .await
        .map_err(|_| "making the container was cut short".to_string())?
}

/// Record and start on the blocking pool. A failed start has to finish
/// deleting there too. The controller keeps any handle still in use.
async fn start_or_delete<T: Send + 'static, E: Send + 'static>(
    made: T,
    start: impl FnOnce(T) -> Result<T, Box<(T, String)>> + Send + 'static,
    delete: impl FnOnce(T) -> Result<(), Box<E>> + Send + 'static,
) -> Result<T, (String, Result<(), E>)> {
    tokio::task::spawn_blocking(move || {
        start(made).map_err(|failed| {
            let (handle, error) = *failed;
            (error, delete(handle).map_err(|left| *left))
        })
    })
    .await
    .expect("the root part panicked starting a unit")
}

/// Only the event devices this container was given. Rolling generations may overlap.
fn mount_input(state: &Path, sys: &Path, id: &str, slot: &mut Slot, unit: &mut Unit) -> Result<(), String> {
    if slot.devices.is_empty()
        || !matches!(slot.run, Run::Container(_))
        || unit
            .mounts
            .iter()
            .any(|m| Path::new(&m.container).starts_with("/run/udev"))
    {
        return Ok(());
    }
    let files = crate::udev::files(sys, &slot.devices).map_err(|e| format!("input capabilities: {e}"))?;
    if files.is_empty() {
        return Ok(());
    }
    let (pod, container) = id.rsplit_once('_').ok_or("missing input container name")?;
    let replica = crate::files::of(state, &pod_of(&slot.owner, slot.replica)).map_err(|e| e.to_string())?;
    let host = replica
        .join("files")
        .join(container)
        .join(if pod.ends_with('b') { "udev-b" } else { "udev" });
    crate::files::write(&host, &files, 0o444).map_err(|e| format!("input database: {e}"))?;
    slot.input_db = Some(host.clone().into_boxed_path());
    unit.mounts.push(kith_runtime::Mount {
        host,
        container: "/run/udev".into(),
        read_only: true,
        give: false,
        private: false,
        held: None,
        part: None,
    });
    Ok(())
}

/// Writes again the input database `mount_input` made for a unit, for the input devices it has now:
/// a plug or an unplug changes what a container sees of `/dev/input` at once, and so its database.
/// A unit with none of its own (it mounts its own `/run/udev`, or has no input devices) is left alone.
fn refresh_input(sys: &Path, slot: &Slot) -> Result<(), String> {
    let Some(host) = slot.input_db.as_deref() else {
        return Ok(());
    };
    let files = crate::udev::files(sys, &slot.devices).map_err(|e| format!("input capabilities: {e}"))?;
    crate::files::write(host, &files, 0o444).map_err(|e| format!("input database: {e}"))
}

/// Whether a slot's input database is written again at this pass: its last write failed, its unit runs
/// (it has a handle), it is not stopping, and no update replaces it. Asked before the plug step, which
/// skips a slot whose devices did not change: so the retry does not wait for the devices to change.
fn needs_input_retry(slot: &Slot, replaced: bool) -> bool {
    slot.input_stale && slot.handle.is_some() && !slot.leaving && !replaced
}

/// Writes again the input database of a slot whose last write failed (`input_stale`), for the devices
/// it has now; a failure is said and kept for the next pass.
fn retry_input(sys: &Path, id: &str, slot: &mut Slot) {
    match refresh_input(sys, slot) {
        Ok(()) => slot.input_stale = false,
        Err(e) => {
            eprintln!("kithd: {id}: {e}: tried again at the next pass");
            slot.input_stale = true;
        }
    }
}

/// A new pod and one taken back after a restart start with the same rules. Release
/// the store before taking the pods lock.
fn pod_egress(shared: &Shared, owner: &str) -> Option<Vec<kith_mesh::pod::Egress>> {
    let held = shared.store.lock().expect("a handler panicked holding the store");
    crate::services::egress_of(&held.store, owner, crate::services::mesh_prefix(shared))
}

/// Who of the store has `port` of this node (`me`, or none: alone) beside the replica `replica` of `owner`:
/// what a machine whose port is taken says. A namespace learns nothing of another's.
fn port_holder(store: &kith_api::store::Store, me: Option<&str>, owner: &str, replica: u32, port: NodePort) -> String {
    let namespace = |key: &str| key.split('/').nth(1).map(str::to_string);
    let kinds = ["Workload", "Job", "NodeWorkload"].into_iter();
    let holds = |resource: &Resource| {
        let key = resource.key();
        let all = if me.is_some() {
            bound(resource)
        } else {
            (0..count_of(resource)).collect()
        };
        NodePort::clash(&[port], &template_of(resource).ok()?.0.node_ports())?;
        let here = |number: &u32| {
            let node = resource
                .status
                .as_ref()
                .map(|status| &status["nodes"][number.to_string()]);
            (key != owner || *number != replica) && me.is_none_or(|me| node.is_some_and(|node| *node == me))
        };
        let number = all.into_iter().find(here)?;
        let mine = namespace(&key) == namespace(owner);
        Some(if mine {
            format!("{key}#{number}")
        } else {
            "another namespace".into()
        })
    };
    let found = kinds.flat_map(|kind| store.list(Some(kind))).find_map(holds);
    found.unwrap_or_else(|| "something else that runs on it".into())
}

/// `mesh`: the cluster's mesh and this node's name, for a volume another node serves.
async fn prepare(
    shared: &std::sync::Arc<Shared>,
    runtime: &std::sync::Arc<Engine>,
    logs: &Path,
    mesh: Option<(std::net::Ipv6Addr, &str)>,
    id: &str,
    slot: &mut Slot,
    project: Option<u32>,
) -> Result<Handle, String> {
    let resources = match &slot.run {
        Run::Container(c) => &c.resources,
        Run::Exec(e) => &e.resources,
    };
    let mut unit = Unit {
        env: slot.env.clone()?,
        // (An exec unit is given none: it sees all of `/dev`. A PCI device held for a VM is
        // no device node: a container gets nothing of it.)
        devices: slot
            .devices
            .iter()
            .filter(|path| !path.starts_with(crate::vm::PCI))
            .cloned()
            .collect(),
        dmem: slot.dmem.clone(),
        // A NodeWorkload is the node's own: it keeps the node's users.
        host_users: slot.owner.starts_with("NodeWorkload/"),
        project,
        // ("Kind/namespace/name": the share of the root part's descriptors a give is held to.)
        namespace: slot.owner.split('/').nth(1).unwrap_or_default().into(),
        ..Unit::default()
    };
    // The volumes' directories are made here, on the node, under the state directory (the
    // logs', parent), now and not when planned: a directory made for a replica that never starts
    // would be left behind.
    let state = logs.parent().unwrap_or(logs);
    // (A VM's disk images the same: made where its Volume is, once, at the start that needs them.)
    if !slot.images.is_empty() {
        if crate::split::serving() {
            return Err(crate::split::lacks("a VM"));
        }
        let (state, images) = (state.to_path_buf(), slot.images.clone());
        tokio::task::spawn_blocking(move || crate::vm::make_images(&state, &images))
            .await
            .map_err(|e| e.to_string())
            .and_then(|made| made)?;
    }
    for (dir, at, read_only) in &slot.volumes {
        // (Only a shared volume of another node ever gets here: `volumes::mounts`.)
        let taken = match mesh.filter(|(_, me)| *me != dir.node) {
            // (Another node's is a mount of this one's own making, a path no tenant writes.)
            Some(_) if crate::split::serving() => Err(crate::split::lacks("a Volume another node shares")),
            Some((prefix, me)) => crate::share::mount(state, dir, prefix, me)
                .await
                .map(|host| (host, None)),
            // The descriptor goes with the path it was taken at: the runtime mounts, gives and
            // binds from it, and never opens that path again (T-1113). (It makes the directory,
            // and may ask the root part: blocking file I/O, not on the runtime.)
            None => {
                let (state, dir) = (state.to_path_buf(), dir.clone());
                tokio::task::spawn_blocking(move || crate::root_part::mounted(&state, &dir))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|made| made)
            }
        };
        let (host, held) = taken.map_err(|e| format!("volume {}: {e}", dir.name))?;
        unit.mounts.push(kith_runtime::Mount {
            host,
            held,
            container: at.clone(),
            read_only: *read_only,
            // (Not a directory of the host's that an admin named: that one is theirs. Nor
            // what it only reads: another workload's user may be who writes it.)
            give: dir.namespace != crate::volumes::SYSTEM && !*read_only,
            private: false,
            part: part_of(&slot.run, at),
        });
    }
    // What it mounts that is no Volume: its maps' files, and directories of the replica's own.
    if let Run::Container(c) = &slot.run {
        let files = slot.files.clone()?;
        write_files(state, id, slot, &files)?;
        for (at, mount) in c.volume_mounts.iter().enumerate() {
            let why = |e: std::io::Error| format!("mount at `{}`: {e}", mount.path);
            let host = if let Some(files) = files.iter().find(|files| files.mount == at) {
                let dir = files_dir(state, id, slot, files)?;
                match &mount.sub_path {
                    Some(one) => crate::files::one(&dir, one)
                        .map_err(|e| why(std::io::Error::other(format!("subPath `{one}`: {e}"))))?,
                    None => dir,
                }
            } else if let Some(name) = &mount.scratch {
                let base = match mount.memory {
                    Some(true) => crate::memory::made(state)?,
                    _ => state.to_path_buf(),
                };
                let private = mount.private == Some(true);
                crate::files::scratch(&base, &pod_of(&slot.owner, slot.replica), name, private).map_err(why)?
            } else {
                continue;
            };
            unit.mounts.push(made_mount(mount, host));
        }
    }
    // A Workload that runs as an Identity: its pod's certificate and key, in memory, the files
    // of each container its own.
    if let Run::Container(_) = &slot.run
        && slot.owner.starts_with("Workload/")
    {
        let identity = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            let workload = state.store.get(&slot.owner);
            workload.and_then(|workload| workload.spec["identity"].as_str().map(str::to_string))
        };
        if let Some(identity) = identity {
            if crate::split::serving() {
                return Err(crate::split::lacks("a Workload's Identity"));
            }
            let (pod, container) = (pod_of(&slot.owner, slot.replica), id.rsplit('_').next().unwrap_or(id));
            let host = crate::workload_identity::files(shared, &pod, container, &identity).await?;
            unit.mounts.push(kith_runtime::Mount {
                host,
                held: None,
                container: crate::workload_identity::MOUNTED_AT.into(),
                read_only: true,
                // (Made the container's user's: its mode lets nobody else read them.)
                give: true,
                private: false,
                part: None,
            });
        }
    }
    if let Some((seat, client)) = &slot.seat {
        if crate::split::serving() {
            return Err(crate::split::lacks("a seat"));
        }
        // The seat's own directory: its session puts its sockets there, and its apps find
        // them. It is the session's user's alone, so an app is that user or has nothing.
        let host = state.join("seats").join(seat);
        let made = std::fs::create_dir_all(&host)
            .and_then(|()| std::fs::set_permissions(&host, std::os::unix::fs::PermissionsExt::from_mode(0o700)));
        made.map_err(|e| format!("seat {seat}: {e}"))?;
        unit.mounts.push(kith_runtime::Mount {
            host,
            held: None,
            container: "/run/seat".into(),
            read_only: *client,
            give: !*client,
            private: false,
            part: None,
        });
    }
    // Its address, for a variable that asks: its pod's on the mesh, or else its node's.
    let mut address = mesh.map(|(prefix, me)| std::net::IpAddr::from(kith_mesh::node_address(prefix, me)));
    if let Some((pod, hostname)) = &slot.pod {
        unit.as_image = true;
        let namespace = slot.owner.split('/').nth(1).unwrap_or_default();
        // An exit's pod: asked again here, as it starts (`ready` refuses all but root).
        let exit = slot
            .exit
            .as_deref()
            .map(|name| crate::exits::ready(shared, name, namespace))
            .transpose()?;
        // (Only root can make a network: elsewhere the pod shares the node's.)
        if crate::split::root() {
            let net = mesh.map(|(prefix, me)| kith_mesh::node_net(prefix, me));
            // What its policies let it reach, asked of the store before the pods' lock (the
            // pod is made with it: held from its first moment).
            let egress = pod_egress(shared, &slot.owner);
            let ask = crate::root_part::Request::Pod {
                id: pod.clone(),
                namespace: namespace.into(),
                hostname: hostname.clone(),
                net,
                exit,
                owner: slot.owner.clone(),
                egress,
            };
            let (shared, runtime) = (shared.clone(), runtime.clone());
            let given = tokio::task::spawn_blocking(move || {
                let root = Direct::today(&shared.pods, runtime.here.as_ref());
                crate::root_part::pod(&root, &shared.pods, ask)
            })
            .await
            .map_err(|e| format!("making the pod: {e}"))??;
            unit.netns = Some(given.netns);
            unit.hostname = Some(given.hostname);
            address = Some(given.address).or(address);
            for (file, at) in given.files.into_iter().zip(["/etc/resolv.conf", "/etc/hosts"]) {
                unit.mounts.push(kith_runtime::Mount {
                    host: file,
                    held: None,
                    container: at.into(),
                    read_only: true,
                    give: false,
                    private: false,
                    part: None,
                });
            }
        }
    }
    if let Some(Resources { cpu, memory, .. }) = resources {
        unit.memory_bytes = memory.as_ref().map(|q| q.value() as u64);
        unit.cpu_millis = cpu.as_ref().map(|q| (q.value() * 1000.0).round() as u64);
    }
    mount_input(state, Path::new("/sys"), id, slot, &mut unit)?;
    // (Last, once every mount is in: the runtime binds them in this order, and `hides_resolv`
    // reads it as the runtime will.)
    bind_order(&mut unit.mounts);
    if matches!(slot.run, Run::Container(_))
        && let Some(why) = hides_resolv(&unit.mounts)
    {
        return Err(why);
    }
    let log = |ext: &str| {
        let path = logs.join(format!("{id}.{ext}"));
        let open = || File::options().create(true).append(true).open(&path);
        let opened = open().or_else(|e| match e.kind() {
            // (Its container's user, whose file it is, took the serving part's leave to write it away. The
            // directory is this part's: the file goes, and the next run begins another.)
            std::io::ErrorKind::PermissionDenied if crate::split::serving() => {
                eprintln!(
                    "kithd: {}: {e}: begun anew, without what earlier runs wrote",
                    path.display()
                );
                std::fs::remove_file(&path).and_then(|()| open())
            }
            _ => Err(e),
        });
        opened.map_err(|e| format!("opening {}: {e}", path.display()))
    };
    match &slot.run {
        Run::Container(c) => {
            (unit.command, unit.args, unit.working_dir) = (c.command.clone(), c.args.clone(), c.working_dir.clone());
            unit.user = c.run_as_user;
            // (Root in a container that keeps the node's users is the node's root: a node
            // whose policy has none of them starts no such container. Root of a range of
            // its own, a pod's, is not the node's.)
            unit.no_node_root = !crate::policy::get().allows("rootContainers");
            (unit.non_root, unit.drop) = (c.run_as_non_root == Some(true), c.drop_capabilities.clone());
            let address = address.unwrap_or(std::net::Ipv4Addr::LOCALHOST.into()).to_string();
            for var in c.env.iter().filter(|var| var.field == Some(Field::Address)) {
                unit.env.retain(|(name, _)| *name != var.name);
                unit.env.push((var.name.clone(), address.clone()));
            }
            unit.writable = !c.read_only_root.unwrap_or(slot.pod.is_none());
            if let Some(seccomp) = &c.seccomp {
                (unit.unconfined, unit.allow) = (seccomp.unconfined == Some(true), seccomp.allow.clone());
            }
            unit.nested = c.user_namespaces == Some(true);
            unit.delegated_cgroup = c.cgroup_delegation == Some(true);
            let policy = match c.pull_policy {
                None | Some(PullPolicy::IfNotPresent) => kith_runtime::PullPolicy::IfNotPresent,
                Some(PullPolicy::Always) => kith_runtime::PullPolicy::Always,
                Some(PullPolicy::Never) => kith_runtime::PullPolicy::Never,
            };
            if let Some(why) = not_its_image(runtime.images.local.as_ref(), &slot.owner, &c.image) {
                return Err(why);
            }
            // (An Image of the cluster is made on a node from a Volume, by whoever may apply an
            // Image in its namespace: no one signs it, and no rule has it.)
            let own = |local: &kith_runtime::Local| local.namespace(&c.image).is_some();
            let named: Vec<String> = c.signed_by.iter().map(kith_api::kinds::Signer::text).collect();
            let signed_by = match runtime.images.local.as_ref().is_some_and(own) {
                true => named,
                false => {
                    let rules = image_rules(&shared.store.lock().expect("a handler panicked holding the store").store);
                    signers(&rules, &c.image, &named)?
                }
            };
            // The layers are unpacked by the root part, which is asked for an image that is not
            // here, with the layers as files; off this thread, which it would block.
            let unpack = |digest: String, manifest: String, files: Vec<std::fs::File>| -> kith_runtime::Unpacking {
                Box::pin(async move {
                    tokio::task::spawn_blocking(move || crate::root_part::unpack(digest, manifest, files))
                        .await
                        .map_err(|e| e.to_string())?
                })
            };
            kith_runtime::timeline::mark("pull");
            let image = runtime
                .images
                .pull_with(&c.image, policy, &signed_by, &unpack)
                .await
                .map_err(|e| e.to_string())?;
            kith_runtime::timeline::mark("image");
            let (out, err) = (log("out")?, log("err")?);
            let (shared, runtime, id, unit) = (shared.clone(), runtime.clone(), id.to_string(), unit.clone());
            let (undo_shared, undo_runtime, undo_id) = (shared.clone(), runtime.clone(), id.clone());
            let created = blocking_create(
                move || {
                    let root = crate::root_part::Direct::today(&shared.pods, runtime.here.as_ref());
                    root.create(crate::root_part::Create {
                        id: &id,
                        image: &image,
                        unit: &unit,
                        out,
                        err,
                    })
                },
                // Made, and no start left to take it (a stop dropped it): deleted, as a start
                // that fails is, so no container is left that no slot knows.
                move |handle| {
                    let root = crate::root_part::Direct::today(&undo_shared.pods, undo_runtime.here.as_ref());
                    if let Err((_, e)) = root.delete(handle, &undo_id) {
                        eprintln!("kithd: {undo_id}: made as kithd stopped, and not deleted: {e}");
                    }
                },
            )
            .await;
            // The runtime says what the container would be; here whose word refused it.
            created.map_err(node_root_refusal)
        }
        Run::Exec(e) => {
            unit.command = e.command.clone();
            if let Some(port) = crate::vm::port_taken(&unit.command) {
                let me = shared.cluster.as_ref().map(|cluster| cluster.me.name.as_str());
                let state = shared.store.lock().expect("a handler panicked holding the store");
                let whose = port_holder(&state.store, me, &slot.owner, slot.replica, port);
                return Err(format!("{port} of this node is taken by {whose}"));
            }
            // (T-1270: a VM that a migration streams in starts paused, and is told where from by its control
            // socket. The flags are added here, not in the command the mark is made of. A QEMU that is not
            // streamed into has the socket as well, for a migration out of it; where the socket cannot be made
            // it runs without, and is not migrated.)
            let incoming = slot.moving == Some(Part::Asked);
            if incoming || crate::vm::is_qemu(&unit.command) {
                match crate::vm_migrate::incoming_dir(state, &slot.owner, slot.replica) {
                    Ok(dir) => {
                        crate::vm::tells(&mut unit.command, &dir, &e.name)?;
                        crate::vm::control(&mut unit.command, &dir.join(crate::vm::CONTROL), incoming)?;
                        // (Waiting to be started once it is the replica's own: a start that is not incoming ends that.)
                        crate::vm_migrate::wait_for_cutover(&dir, incoming)?;
                    }
                    Err(e) if incoming => return Err(e),
                    Err(e) => eprintln!("kithd: {id}: no control socket: {e}"),
                }
            }
            let (out, err) = (log("out")?, log("err")?);
            let (shared, runtime, name) = (shared.clone(), runtime.clone(), id.to_owned());
            let (state, images) = (state.to_path_buf(), slot.images.clone());
            let undo = name.clone();
            blocking_create(
                move || {
                    // (A machine's files are the ones judged here, not what has their names once it runs.)
                    crate::vm::hold(&mut unit, &images, &state)?;
                    Direct::today(&shared.pods, runtime.here.as_ref()).exec(&name, &unit, out, err)
                },
                move |handle| {
                    if let Err((_, e)) = Direct::units().delete(handle, &undo) {
                        eprintln!("kithd: {undo}: made as kithd stopped, and not deleted: {e}");
                    }
                },
            )
            .await
        }
    }
}

/// Why a unit of `owner` (`Kind/namespace/name`) is not given `image`: it names an Image
/// of the cluster that is another namespace's. An Image is a packed Volume, and the node
/// keeps what it has pulled by its reference, whoever it was pulled for: so this is asked
/// before every pull, and before the node looks at what it holds.
fn not_its_image(local: Option<&kith_runtime::Local>, owner: &str, image: &str) -> Option<String> {
    let theirs = local?.namespace(image)?;
    // (`Kind/namespace/name`: what has no namespace has no Images.)
    let mine = match owner.split('/').collect::<Vec<_>>()[..] {
        [_, mine, _] => mine,
        _ => "",
    };
    (theirs != mine).then(|| {
        format!(
            "image `{image}` is the Image of namespace `{theirs}`: what runs in `{mine}` runs the Images of `{mine}`"
        )
    })
}

/// The Cluster's rules for whose signatures images are taken by (`spec.images` of every
/// Cluster there is): each a prefix and the keys that sign what is under it.
fn image_rules(store: &kith_api::store::Store) -> Vec<(String, Vec<String>)> {
    let rules = store
        .list(Some("Cluster"))
        .filter_map(|cluster| cluster.spec["images"].as_array());
    let rule = |rule: &Value| {
        // (Keys and identities alike, as a node is handed them: what is neither is left out,
        // and a rule left with none runs nothing under it.)
        let keys = rule["signedBy"].as_array().into_iter().flatten();
        let signer = |said: &Value| kith_yaml::from_value::<kith_api::kinds::Signer>(said).ok();
        let keys = keys.filter_map(signer).map(|signer| signer.text()).collect();
        // (A rule's registry by its one name, as an image's is read: `ghcr.io:443/acme` is `ghcr.io/acme`.)
        let prefix = rule["prefix"].as_str().unwrap_or_default();
        let prefix = match prefix.split_once('/') {
            _ if prefix.is_empty() => String::new(),
            Some((registry, path)) => format!("{}/{path}", kith_runtime::registry(registry)),
            None => kith_runtime::registry(prefix),
        };
        (prefix, keys)
    };
    rules.flatten().map(rule).collect()
}

/// The keys one of which must have signed `image` for a unit to run it: those of the rule
/// with the longest prefix the image is under (by whole parts: `ghcr.io/acme` has
/// `ghcr.io/acme/tool` and not `ghcr.io/acmex`), narrowed to the ones its template's `signedBy`
/// names too where it names any; the template's alone where no rule has the image. A template
/// cannot widen a rule or leave it: where the lists have no key in common nothing is run. (Two
/// Clusters' rules for one prefix narrow each other the same way.)
fn signers(rules: &[(String, Vec<String>)], image: &str, template: &[String]) -> Result<Vec<String>, String> {
    // (What is no reference is under no rule: the pull refuses it.)
    let Some(name) = kith_runtime::repository(image) else {
        return Ok(template.to_vec());
    };
    let under = |prefix: &str| {
        let rest = name.strip_prefix(prefix);
        prefix.is_empty() || rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let held = rules.iter().filter(|(prefix, _)| under(prefix));
    let Some(longest) = held.clone().map(|(prefix, _)| prefix.len()).max() else {
        return Ok(template.to_vec());
    };
    // (A key is the same key as its PEM file's text and as the base64 in it.)
    let id = |key: &String| kith_runtime::signed::key(key).ok().map(|key| key.id);
    let lists = held
        .filter(|(prefix, _)| prefix.len() == longest)
        .map(|(_, keys)| keys.as_slice());
    let mut lists = lists.chain((!template.is_empty()).then_some(template));
    let mut keys = lists.next().unwrap_or_default().to_vec();
    for list in lists {
        keys.retain(|key| id(key).is_some_and(|key| list.iter().any(|other| id(other).as_ref() == Some(&key))));
    }
    if keys.is_empty() {
        let prefix = rules
            .iter()
            .find(|(prefix, _)| under(prefix) && prefix.len() == longest);
        let rule = match prefix {
            Some((prefix, _)) if !prefix.is_empty() => format!("rule for `{prefix}`"),
            _ => "rule for every image".to_string(),
        };
        return Err(format!(
            "image `{image}` is under the Cluster's {rule} (spec.images), and no key that rule names is among its \
             template's signedBy: a template's keys narrow a rule's, they do not replace them"
        ));
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Job of a delete hook that was deleted and made again, seen by a node that never saw it gone:
    /// same name, same revision, another run. What the first came to is not taken for the second, in
    /// memory or in a status that was said of the first. (A Job that is no delete hook is as it was.)
    #[test]
    fn a_hooks_job_made_again_under_its_name_is_not_the_one_that_ran() {
        let job = |run: Option<&str>, status: Value| -> Resource {
            let notes = run.map_or(json!({}), |run| json!({ crate::releases::HOOK_RUN: run }));
            serde_json::from_value(json!({
                "apiVersion": kith_api::API_VERSION, "kind": "Job", "status": status,
                "metadata": { "name": "x", "namespace": "shop", "revision": 1, "annotations": notes },
                "spec": { "template": { "exec": [{ "name": "a", "command": ["true"] }] } },
            }))
            .unwrap()
        };
        let ended = |run: Option<&str>| json!({ "state": "succeeded", "succeeded": 1, "failed": 0, "observedRevision": 1, "hookRun": run });
        let first = Progress::found(&job(Some("9-100"), ended(Some("9-100"))));
        assert_eq!((first.outcome, first.succeeded.len()), (Some("succeeded"), 1));
        assert!(first.is_of(&job(Some("9-100"), Value::Null)));
        assert!(!first.is_of(&job(Some("9-200"), Value::Null)));
        // The status of the first, on the second: it runs.
        assert_eq!(Progress::found(&job(Some("9-200"), ended(Some("9-100")))).outcome, None);
        assert_eq!(Progress::found(&job(Some("9-200"), ended(None))).outcome, None);
        let plain = Progress::found(&job(None, ended(None)));
        assert!(plain.outcome == Some("succeeded") && plain.is_of(&job(None, Value::Null)));
    }

    /// A controller with no unit, of `shared`, whose images are under `dir`. It starts no container: it has
    /// no runtime, as a serving part has none (`--split`), so it needs no cgroup and runs in a kith Job too.
    fn controller_of(shared: &Shared, dir: &Path) -> Controller {
        Controller {
            adopted: BTreeMap::new(),
            policy: crate::policy::Policy::default(),
            before: None,
            refused: BTreeSet::new(),
            stuck: BTreeMap::new(),
            left: BTreeMap::new(),
            runtime: std::sync::Arc::new(crate::root_part::Engine {
                images: kith_runtime::ImageStore::new(dir).unwrap(),
                here: None,
            }),
            logs: shared.logs.clone(),
            log_cap: 1 << 20,
            slots: BTreeMap::new(),
            jobs: BTreeMap::new(),
            owners: None,
            report: None,
            wiping: None,
            reserve: Some(0),
            count: None,
            counted: None,
            leftovers: None,
            gone: None,
            gone_retry: None,
            low: false,
            replacing: BTreeMap::new(),
            missed: BTreeSet::new(),
            stop: std::sync::Arc::new(AtomicBool::new(false)),
            image_grace: Duration::ZERO,
            pruning: None,
            pruned: None,
            clocks: None,
            floor: SystemTime::now(),
            look_failed: None,
            projects: None,
            scanned: None,
            alone: std::sync::Arc::new(AtomicBool::new(false)),
            gens: BTreeMap::new(),
            surging: BTreeMap::new(),
            stopped_first: BTreeMap::new(),
        }
    }

    /// Put `field` in the live template of `key`, as a node of a newer kithd wrote it: this one takes
    /// the store whole (a snapshot, a worker's view) and cannot read that template.
    fn newer_field(store: &mut kith_api::store::Store, key: &str, field: &str) {
        let mut raw = serde_json::to_value(&*store).unwrap();
        let live = raw["resources"][key].as_array_mut().unwrap().last_mut().unwrap();
        live["resource"]["spec"]["template"][field] = json!({ "seconds": 5 });
        *store = serde_json::from_value(raw).unwrap();
        assert!(template_of(store.get(key).unwrap()).is_err());
    }

    /// A Workload (and a Job, a NodeWorkload) that gains a field this kithd does not know goes on running
    /// here as it was started, its units say why nothing more is done with it, and a replica that is no
    /// longer this node's is stopped as ever. Another node's word on it is left alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_template_that_cannot_be_read_stops_nothing_and_says_why() {
        use crate::cluster::pinned_peer::{node, shared_with};
        use kith_store::openraft::BasicNode;
        let ca = crate::pki::Ca::create().unwrap();
        let shared = shared_with("controller-unread", node(&ca, "a"), &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .initialize(BTreeMap::from([(id, BasicNode::new(""))]))
            .await
            .unwrap();
        let leads = shared.raft.wait(Some(Duration::from_secs(20)));
        leads.current_leader(id, "leads").await.unwrap();
        let (web, job, each) = ("Workload/default/web", "Job/default/once", "NodeWorkload/default/each");
        let nodes = |key: &str, nodes: Value| {
            let mut state = shared.store.lock().unwrap();
            let mut status = state.store.get(key).unwrap().status.clone().unwrap_or(json!({}));
            status["nodes"] = nodes;
            state.store.set_status(key, Some(status)).unwrap();
        };
        {
            let mut state = shared.store.lock().unwrap();
            for (kind, name, spec) in [
                ("Workload", "web", "replicas: 3, "),
                ("Job", "once", ""),
                ("NodeWorkload", "each", ""),
            ] {
                let source = format!(
                    "apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{ name: {name} }}\n\
                     spec: {{ {spec}template: {{ containers: [{{ name: app, image: example.org/app }}] }} }}"
                );
                let resource = Resource::from_source(&source).unwrap().remove(0).unwrap();
                state.store.apply(resource).unwrap();
            }
            for key in [web, job, each] {
                newer_field(&mut state.store, key, "graceful");
            }
        }
        nodes(web, json!({ "0": "a", "1": "b", "2": "a" }));
        nodes(job, json!({ "0": "a" }));
        nodes(each, json!({ "4": "a" }));
        let dir = crate::scratch::Scratch::new("kithd-controller-unread");
        let mut controller = controller_of(&shared, &dir);
        let run = |owner: &str, replica: u32| {
            let mut slot = slot_of(owner, &[], "app");
            (slot.replica, slot.state) = (replica, "running");
            (format!("{}_app", pod_of(owner, replica)), slot)
        };
        // (Replica 1 is the other node's: it moved there.)
        controller
            .slots
            .extend([run(web, 0), run(web, 1), run(job, 0), run(each, 4)]);
        let (_stop, stopping) = watch::channel(false);
        controller.reconcile(&shared, &stopping).await;
        let left: Vec<(&str, u32)> = controller
            .slots
            .values()
            .map(|s| (s.owner.as_str(), s.replica))
            .collect();
        assert_eq!(left, [(job, 0), (each, 4), (web, 0)], "what is this node's runs on");
        controller.report.take().expect("a report").await.unwrap();
        let status = |key: &str| {
            shared
                .store
                .lock()
                .unwrap()
                .store
                .get(key)
                .unwrap()
                .status
                .clone()
                .unwrap()
        };
        let said = status(web);
        let units = said["containers"].as_array().unwrap();
        let states: Vec<(&Value, &Value)> = units.iter().map(|u| (&u["replica"], &u["state"])).collect();
        assert_eq!(states, [(&json!(0), &json!("running")), (&json!(2), &json!("waiting"))]);
        for unit in units {
            assert!(unit["message"].as_str().unwrap().contains("graceful"), "{unit}");
        }
        // (No note: the nodes that can read it would take it out again, and this one write it.)
        assert_eq!((&said["notes"], &said["replicas"]), (&Value::Null, &json!(3)));
        let said = status(job);
        assert_eq!(said["state"], "running");
        assert!(said["notes"][0].as_str().unwrap().contains("graceful"), "{said}");
        assert_eq!(status(each)["containers"][0]["state"], "running");
        // The next pass says nothing new: no status is written over and over.
        controller.reconcile(&shared, &stopping).await;
        assert!(controller.report.is_none());
        // What leaves the node, or is scaled away, is stopped.
        nodes(web, json!({ "0": "b", "1": "b", "2": "b" }));
        nodes(each, json!({}));
        controller.reconcile(&shared, &stopping).await;
        let left: Vec<&str> = controller.slots.values().map(|s| s.owner.as_str()).collect();
        assert_eq!(left, [job]);
    }

    /// The controller of node a, whose store has `source` and which leads its cluster.
    async fn leading(tag: &str, source: &str) -> (std::sync::Arc<Shared>, crate::scratch::Scratch, Controller) {
        use crate::cluster::pinned_peer::{node, shared_with};
        use kith_store::openraft::BasicNode;
        let ca = crate::pki::Ca::create().unwrap();
        let shared = shared_with(&format!("controller-{tag}"), node(&ca, "a"), &[]).await;
        let id = shared.raft.metrics().borrow().id;
        let one = BTreeMap::from([(id, BasicNode::new(""))]);
        shared.raft.initialize(one).await.unwrap();
        let leads = shared.raft.wait(Some(Duration::from_secs(20)));
        leads.current_leader(id, "leads").await.unwrap();
        {
            let mut state = shared.store.lock().unwrap();
            state.store.mark_fields();
            for resource in Resource::from_source(source).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let dir = crate::scratch::Scratch::new(&format!("kithd-controller-{tag}"));
        let controller = controller_of(&shared, &dir);
        (shared, dir, controller)
    }

    fn status_of(shared: &Shared, key: &str) -> Value {
        let state = shared.store.lock().unwrap();
        state.store.get(key).unwrap().status.clone().unwrap()
    }

    fn says_of(shared: &Shared, key: &str, status: Value) {
        shared
            .store
            .lock()
            .unwrap()
            .store
            .set_status(key, Some(status))
            .unwrap();
    }

    /// A machine of `name` whose disk is nowhere (one that is started ends in a failure, and says so).
    fn vm(name: &str, policy: &str, more: &str) -> String {
        format!(
            "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: {name} }}\nspec: {{ template: {{ restartPolicy: \
             {policy}, vms: [{{ name: m, memory: 16Mi, disks: [{{ path: /no/such/disk.img, readOnly: true }}]{more} }}] }} }}\n"
        )
    }

    /// The only slot there is.
    fn slot(controller: &Controller) -> &Slot {
        assert_eq!(controller.slots.len(), 1);
        controller.slots.values().next().unwrap()
    }

    /// A kithd that starts again, or another node, finds in the store that the guest switched itself off, and
    /// leaves it so. A new spec starts it, and so does one that is always to run.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_machine_that_switched_itself_off_stays_off_under_another_kithd() {
        let key = "Workload/default/vm";
        for (tag, policy, kept, stays) in [
            ("off-own", "onFailure", false, true),
            ("off-kept", "onFailure", true, true),
            ("off-always", "always", true, false),
        ] {
            let (shared, _dir, mut controller) = leading(tag, &vm("vm", policy, "")).await;
            let revision = shared.store.lock().unwrap().store.get(key).unwrap().metadata.revision;
            // (Said by this node before its kithd ended, or by another that is gone: the leader's word is left.)
            let unit = json!({ "name": "m", "replica": 0, "node": "a", "state": "exited", "exitCode": 0,
                               "revision": revision, "message": OFF, "ready": false, "restarts": 2 });
            says_of(
                &shared,
                key,
                match kept {
                    false => json!({ "nodes": { "0": "a" }, "containers": [unit] }),
                    true => json!({ "nodes": { "0": "a" }, "containers": [], "off": { "0/m": revision } }),
                },
            );
            let (_stop, stopping) = watch::channel(false);
            controller.reconcile(&shared, &stopping).await;
            let state = slot(&controller).state;
            assert_eq!(state == "exited", stays, "{tag}: {state}");
            controller.report.take().expect("a report").await.unwrap();
            let said = status_of(&shared, key);
            assert_eq!(said["containers"][0]["message"] == OFF, stays, "{tag}: {said}");
            if kept {
                assert_eq!(said["off"], json!({ "0/m": revision }), "a report leaves it: {said}");
            }
            // Applied anew it is started (and fails: it has no disk).
            let mut anew = shared.store.lock().unwrap().store.get(key).unwrap().clone();
            anew.spec["template"]["vms"][0]["memory"] = "32Mi".into();
            shared.store.lock().unwrap().store.apply(anew).unwrap();
            controller.reconcile(&shared, &stopping).await;
            assert_eq!(slot(&controller).state, "failed", "{tag}");
        }
    }

    /// A machine whose replica moves is started by nobody but for the stream to come: neither the source's that
    /// ended, nor the target's that has all of it, also by a kithd that starts in the middle. Once the move is
    /// over, it is started where its replica is.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_machine_that_moves_is_not_started_until_the_move_is_over() {
        let key = "Workload/default/vm";
        let record = |to: &str, from: Option<&str>, phase: &str| {
            let mut record = json!({ "to": to, "phase": phase, "at": 1, "spec": 1 });
            if let Some(from) = from {
                record["from"] = from.into();
            }
            json!({ "0": record })
        };
        for (n, (here, record)) in [
            ("a", record("b", None, "streaming")),
            ("a", record("b", None, "completed")),
            ("b", record("b", Some("a"), "starting")),
            ("a", record("a", Some("b"), "starting")),
            ("b", record("a", None, "streaming")),
        ]
        .into_iter()
        .enumerate()
        {
            // (A cluster each: what a node says of one move may come late, and is not to be said of the next.)
            let (shared, _dir, mut controller) = leading(&format!("moving-{here}{n}"), &vm("vm", "always", "")).await;
            let (_stop, stopping) = watch::channel(false);
            says_of(&shared, key, json!({ "nodes": { "0": here }, "migrations": record }));
            for _ in 0..2 {
                controller.reconcile(&shared, &stopping).await;
                let slot = slot(&controller);
                assert!(slot.handle.is_none() && slot.start_at.is_none(), "{here}, {record}");
                assert_eq!((slot.state, slot.failures), ("pending", 0), "{here}, {record}");
                if let Some(report) = controller.report.take() {
                    report.abort();
                }
            }
            // The move is over, and the replica is this node's.
            let over = json!({ "nodes": { "0": "a" }, "migrations": {} });
            says_of(&shared, key, over);
            controller.reconcile(&shared, &stopping).await;
            assert_eq!(slot(&controller).state, "failed", "it was started: {here}, {record}");
        }
        // Another's, or a move that failed before it came: nothing of it is here.
        let (shared, _dir, mut controller) = leading("moving-not", &vm("vm", "always", "")).await;
        let (_stop, stopping) = watch::channel(false);
        says_of(
            &shared,
            key,
            json!({ "nodes": { "0": "b" }, "migrations": record("a", None, "failed") }),
        );
        controller.reconcile(&shared, &stopping).await;
        assert!(controller.slots.is_empty());
    }

    /// A target that has no machine for the move says so, for it would hold the replica with nothing running: the
    /// template is a container's by now, or this node's policy refuses it, or it cannot be read here.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_target_that_has_no_machine_for_the_move_says_that_it_failed() {
        let key = "Workload/default/vm";
        for case in ["container", "policy", "unread"] {
            let (shared, _dir, mut controller) = leading(&format!("no-{case}"), &vm("vm", "always", "")).await;
            match case {
                "container" => {
                    let mut state = shared.store.lock().unwrap();
                    let mut other = state.store.get(key).unwrap().clone();
                    other.spec["template"] = json!({ "containers": [{ "name": "c", "image": "example.org/c" }] });
                    state.store.apply(other).unwrap();
                }
                "policy" => controller.policy = "no-vms".parse().unwrap(),
                _ => newer_field(&mut shared.store.lock().unwrap().store, key, "graceful"),
            }
            let record = json!({ "to": "a", "from": "b", "phase": "starting", "at": 1, "spec": 1 });
            says_of(
                &shared,
                key,
                json!({ "nodes": { "0": "a" }, "migrations": { "0": record } }),
            );
            let (_stop, stopping) = watch::channel(false);
            let mut said = Value::Null;
            for _ in 0..50 {
                controller.reconcile(&shared, &stopping).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                said = status_of(&shared, key)["migrations"]["0"].clone();
                if said["phase"] != "starting" {
                    break;
                }
            }
            assert_eq!(
                (&said["phase"], &said["from"]),
                (&json!("failed"), &json!("b")),
                "{case}: {said}"
            );
            assert!(
                said["reason"].as_str().unwrap().contains("node a does not run it"),
                "{case}: {said}"
            );
        }
    }

    /// A node of two processes runs no VM: one that ran there before is not taken back. (Its scheduler says why.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_of_two_processes_runs_no_machine() {
        let key = "Workload/default/vm";
        let (shared, _dir, mut controller) = leading("apart", &vm("vm", "always", "")).await;
        controller.policy = crate::policy::Policy::default().apart();
        says_of(&shared, key, json!({ "nodes": { "0": "a" } }));
        let me = std::process::id() as i32;
        let started = kith_runtime::started(nix::unistd::Pid::from_raw(me)).unwrap();
        let id = format!("{}_m", pod_of(key, 0));
        let ran = (kith_runtime::adopted_for_test(me, started).into(), "a mark".to_string());
        controller.adopted = BTreeMap::from([(id.clone(), ran)]);
        // (Tried a moment ago: this test's own process is not to be stopped.)
        controller.stuck = BTreeMap::from([(id, Instant::now())]);
        let (_stop, stopping) = watch::channel(false);
        controller.reconcile(&shared, &stopping).await;
        assert!(
            controller.slots.is_empty() && controller.adopted.len() == 1,
            "not taken back"
        );
        let why = controller.policy.refusal("vms").unwrap();
        assert!(why.starts_with("a VM: not on a node started with --split"), "{why}");
        // (Under the same node's plain policy it is the node's to run: it waits for the one that is still there.)
        controller.policy = crate::policy::Policy::default();
        controller.reconcile(&shared, &stopping).await;
        assert!(
            slot(&controller)
                .message
                .as_ref()
                .is_some_and(|why| why.starts_with("stopping"))
        );
    }

    /// A port of the node that something has: the machine is not started into it, and says whose it is.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_machine_whose_port_is_taken_says_by_whom() {
        let had = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = had.local_addr().unwrap().port();
        let ports = format!(", ports: [{{ port: {port}, guest: 22 }}]");
        let source = format!("{}---\n{}", vm("vm", "always", &ports), vm("other", "always", &ports));
        let (shared, _dir, mut controller) = leading("ports", &source).await;
        let (key, other) = ("Workload/default/vm", "Workload/default/other");
        says_of(&shared, key, json!({ "nodes": { "0": "a" } }));
        let (_stop, stopping) = watch::channel(false);
        for (node, whose) in [
            ("b", "something else that runs on it"),
            ("a", "Workload/default/other#0"),
        ] {
            says_of(&shared, other, json!({ "nodes": { "0": node } }));
            controller.slots.clear();
            controller.reconcile(&shared, &stopping).await;
            let slot = controller.slots.values().find(|slot| slot.owner == key).unwrap();
            let said = slot.message.clone().unwrap_or_default();
            assert_eq!(
                said,
                format!("TCP port {port} of this node is taken by {whose}"),
                "{node}"
            );
            assert_eq!(slot.state, "failed");
        }
    }

    /// What an earlier kithd started of a template this one cannot read goes on over the restart, for as long
    /// as this node's policy allows what it allowed then. A stricter one stops it, and the status says so; what
    /// runs says so before.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unread_unit_goes_on_until_the_policy_is_stricter_and_says_so_before() {
        use crate::policy::Policy;
        let web = "Workload/default/web";
        let source = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: web }\n\
                      spec: { template: { containers: [{ name: app, image: example.org/app }] } }\n";
        let (shared, dir, mut controller) = leading("unread-policy", source).await;
        newer_field(&mut shared.store.lock().unwrap().store, web, "graceful");
        says_of(&shared, web, json!({ "nodes": { "0": "a" } }));
        let me = std::process::id() as i32;
        let started = kith_runtime::started(nix::unistd::Pid::from_raw(me)).unwrap();
        let id = format!("{}_app", pod_of(web, 0));
        let record = dir.join("policy");
        let (_stop, stopping) = watch::channel(false);
        let policy = |text: &str| text.parse::<Policy>().unwrap();
        for (was, now, goes_on) in [
            (Some("hardened"), "hardened", true),
            (Some("hardened"), "", true),
            (None, "", true),
            (None, "low-ports=53", true),
            (Some("low-ports=53"), "low-ports=53+443", true),
            (Some("low-ports=53"), "", false),
            (Some(""), "hardened", false),
            (None, "hardened", false),
        ] {
            let said = format!("{was:?}, then {now:?}");
            let _ = std::fs::remove_file(&record);
            let was = was.map_or(Value::Null, |was| policy(was).record());
            controller.before = Some((record.to_path_buf(), was));
            controller.policy = policy(now);
            controller.refused.clear();
            controller.adopted = BTreeMap::from([(
                id.clone(),
                (kith_runtime::adopted_for_test(me, started).into(), "a mark".to_string()),
            )]);
            // (Tried a moment ago: this test's own process is not to be stopped.)
            controller.stuck = BTreeMap::from([(id.clone(), Instant::now())]);
            controller.report = None;
            controller.reconcile(&shared, &stopping).await;
            assert!(controller.adopted.contains_key(&id));
            // (None where the status says it already.)
            if let Some(report) = controller.report.take() {
                report.await.unwrap();
            }
            let status = status_of(&shared, web);
            let unit = &status["containers"][0];
            let why = unit["message"].as_str().unwrap();
            assert!(
                why.contains("graceful") && why.contains("started or changed until"),
                "{why}"
            );
            assert_eq!(unit["state"] == "running", goes_on, "{said}: {status}");
            assert_eq!(why.contains("goes on"), goes_on, "{said}: {why}");
            assert_eq!(why.contains("a restart of this node's kithd"), goes_on, "{said}: {why}");
            assert_eq!(why.contains("this node's policy changed"), !goes_on, "{said}: {why}");
            // Judged, this node's policy is what the next kithd compares with; not while one is still there.
            assert_eq!(controller.before.is_none(), goes_on, "{said}");
            let next = std::fs::read_to_string(&record).ok();
            assert_eq!(next, goes_on.then(|| policy(now).record().to_string()), "{said}");
            controller.adopted.clear();
        }
    }

    /// A Job that is over is not started over by a kithd taken back to a version that cannot read it,
    /// nor its word that it ended lost.
    #[test]
    fn a_job_that_cannot_be_read_keeps_what_it_came_to() {
        let mut job: Resource = serde_json::from_value(json!({
            "apiVersion": kith_api::API_VERSION, "kind": "Job", "metadata": { "name": "x", "namespace": "shop", "revision": 1 },
            "spec": { "completions": 2, "template": { "graceful": 1, "exec": [{ "name": "a", "command": ["true"] }] } },
            "status": { "state": "succeeded", "succeeded": 2, "failed": 0, "observedRevision": 1, "nodes": { "0": "a" } },
        }))
        .unwrap();
        assert!(template_of(&job).is_err());
        assert_eq!(Progress::found(&job).outcome, Some("succeeded"));
        let unread = |job: &Resource, me| Unread::of(job, me, "why", &BTreeMap::new()).here;
        assert_eq!(unread(&job, Some("a")), [0, 1], "all of its runs are one node's");
        assert!(unread(&job, Some("b")).is_empty());
        job.kind = "Workload".into();
        job.status = Some(json!({ "asleep": true, "nodes": { "0": "a" } }));
        assert!(unread(&job, Some("a")).is_empty(), "asleep, it runs none");
    }

    /// Units an earlier kithd left running, whose template this one cannot read: known by their ids, and
    /// of two generations the one that ran first answers. One that holds a device that is another's now
    /// is not kept.
    #[test]
    fn units_of_an_unread_template_are_known_by_their_ids() {
        let web: Resource = serde_json::from_value(json!({
            "apiVersion": kith_api::API_VERSION, "kind": "Workload", "metadata": { "name": "a", "namespace": "x" },
            "spec": { "replicas": 12, "template": { "pod": true, "graceful": 1 } },
            "status": { "nodes": { "1": "me", "11": "me", "2": "other" } },
        }))
        .unwrap();
        let pad = PathBuf::from("/dev/input/event3");
        let theirs = crate::claims::Granted {
            devices: vec![pad.clone()],
            ..Default::default()
        };
        let granted = BTreeMap::from([("Workload/x/b".to_string(), theirs)]);
        let found = Unread::of(&web, Some("me"), "why", &granted);
        assert_eq!((found.here.as_slice(), found.pod), (&[1, 11][..], true));
        let mut slot = slot_of("Workload/x/a", &["/dev/dri/renderD128"], "app");
        slot.replica = 11;
        assert!(found.keeps(&slot));
        slot.devices.push(pad);
        assert!(!found.keeps(&slot), "the other workload has that device now");
        let unread = BTreeMap::from([(web.key(), found)]);
        let ids = [
            "w_x_a_1_app",
            "w_x_a_1b_app",
            "w_x_a_11_app",
            "w_x_a_2_app",
            "w_x_ab_1_app",
        ]
        .map(String::from);
        let kept = kept_of(&ids, &unread);
        let found: Vec<_> = kept.iter().map(|k| (k.id.as_str(), k.replica, k.second)).collect();
        assert_eq!(
            found,
            [
                ("w_x_a_1_app", 1, false),
                ("w_x_a_1b_app", 1, true),
                ("w_x_a_11_app", 11, false)
            ]
        );
        let answers = |old: &str| {
            let answers = answers_of(&kept, |id| Some(if id == old { 10 } else { 20 }));
            (
                answers[&("Workload/x/a".to_string(), 1)],
                answers[&("Workload/x/a".to_string(), 11)],
            )
        };
        assert_eq!(answers("w_x_a_1_app"), (false, false));
        assert_eq!(answers("w_x_a_1b_app"), (true, false));
    }

    #[tokio::test]
    async fn controller_egress_uses_the_pod_owner_and_the_current_mesh() {
        use crate::cluster::pinned_peer::{node, shared_with};
        let ca = crate::pki::Ca::create().unwrap();
        let me = node(&ca, "a");
        let prefix = crate::mesh::prefix(&me.ca);
        let shared = shared_with("controller-egress", me, &[]).await;
        let web = "Workload/default/web";
        let apply = |source: &str| {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(source).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        };
        for name in ["web", "db"] {
            apply(&format!(
                "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: {name}, labels: {{ app: {name} }} }}\n\
                 spec: {{ template: {{ pod: true, containers: [{{ name: main, image: example.org/web }}] }} }}"
            ));
        }
        assert!(pod_egress(&shared, web).is_none());
        apply(
            "apiVersion: kith.dev/v1\nkind: NetworkPolicy\nmetadata: { name: web }\n\
             spec:\n  selector: { app: web }\n  egress: [{ action: allow, peers: [{ node: b }], ports: [443] }]",
        );
        assert!(pod_egress(&shared, "Workload/default/db").is_none());
        let rules = pod_egress(&shared, web).unwrap();
        assert_eq!(rules.len(), 1);
        assert!(rules[0].allow);
        assert_eq!(rules[0].ports, [443]);
        assert_eq!(rules[0].to, [(kith_mesh::node_address(prefix, "b").into(), 128)]);
    }

    #[test]
    fn claims_seat_env_sets_wayland_and_pipewire_unless_the_workload_does() {
        let sockets = [
            ("WAYLAND_DISPLAY", "wayland-2".into()),
            ("PIPEWIRE_REMOTE", "pw_1".into()),
        ];
        let mut env = Vec::new();
        seat_env(&mut env, &sockets);
        assert_eq!(
            env,
            [
                ("WAYLAND_DISPLAY".into(), "/run/seat/wayland-2".into()),
                ("PIPEWIRE_REMOTE".into(), "/run/seat/pw_1".into())
            ]
        );
        let mut custom = vec![
            ("WAYLAND_DISPLAY".into(), String::new()),
            ("XDG_RUNTIME_DIR".into(), "/custom".into()),
        ];
        seat_env(&mut custom, &sockets);
        seat_env(&mut custom, &sockets);
        assert_eq!(custom.len(), 3);
        assert_eq!(custom[0].1, "");
        assert_eq!(custom[1].1, "/custom");
        assert_eq!(custom[2], env[1]);
    }

    fn rolling_owner(status: &Value) -> Resource {
        serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Workload",
            "metadata": {"name":"app", "revision":8}, "spec": {}, "status": status,
        }))
        .unwrap()
    }

    #[test]
    fn rolling_update_waits_for_a_replica_on_another_node() {
        let mut status = json!({
            "nodes":{"0":"a","1":"b","2":"c"},
            "containers":[
                {"node":"a","replica":0,"ready":true,"revision":7},
                {"node":"b","replica":1,"ready":true,"revision":7},
                {"node":"c","replica":2,"ready":true,"revision":7}
            ]
        });
        let allowed =
            |pick, me, status: &Value| may_roll(true, true, pick, Some(&rolling_owner(status)), me, Some(8), |_| false);
        assert!(allowed(0, "a", &status));
        assert!(!allowed(1, "b", &status));
        assert!(!allowed(2, "c", &status));
        status["containers"][0]["revision"] = json!(8);
        status["containers"][0]["ready"] = json!(false);
        assert!(!allowed(1, "b", &status));
        status["containers"][0]["ready"] = json!(true);
        assert!(allowed(1, "b", &status));
        assert!(!allowed(2, "c", &status));
        let current = Some(&rolling_owner(&status));
        assert!(!may_roll(true, true, 1, current, "b", Some(8), |n| n == "c"));
        assert!(!may_roll(true, false, 1, current, "b", Some(8), |_| false));
        // Every unit must agree, even on a higher numbered replica.
        status["containers"].as_array_mut().unwrap().push(json!({
            "node":"c","replica":2,"ready":false,"revision":7
        }));
        assert!(!allowed(1, "b", &status));
        // A placement with no report yet blocks. Old reports stop mattering once rebound.
        status["nodes"]["2"] = json!("d");
        assert!(!allowed(1, "b", &status));
        status["containers"].as_array_mut().unwrap().push(json!({
            "node":"d","replica":2,"ready":true,"revision":7
        }));
        let current = Some(&rolling_owner(&status));
        assert!(may_roll(true, true, 1, current, "b", Some(8), |n| n == "c"));
    }

    #[test]
    fn a_replica_that_is_down_anyway_goes_at_once_across_nodes() {
        let status = json!({"nodes":{"0":"a","1":"b"},"containers":[]});
        let current = Some(&rolling_owner(&status));
        assert!(may_roll(false, false, 1, current, "b", Some(8), |_| true));
        assert!(!may_roll(true, true, 1, current, "b", Some(8), |_| true));
    }

    #[test]
    fn rolling_update_does_not_report_a_draining_generation_as_waiting_to_start() {
        let waiting = roll_step(None, true, |_| false);
        let draining = roll_step(Some(Some(Instant::now())), true, |_| panic!("already draining"));
        let pending = roll_step(Some(None), false, |_| false);
        assert_ne!(
            draining, waiting,
            "a draining replica has already started its replacement"
        );
        assert_eq!(pending, draining, "neither in-flight replacement waits to start");
    }

    #[test]
    fn rolling_update_dispatch_checks_failed_and_pending_replacements() {
        use RollStep::*;
        let mut owner = rolling_owner(&json!({"nodes":{"0":"a","1":"b"},"containers":[]}));
        let step = |owner: &Resource, surge, ready| {
            roll_step(surge, ready, |serving| {
                may_roll(serving, false, 1, Some(owner), "b", Some(8), |_| true)
            })
        };
        // A failed replica or a pending replacement can be retried without stopping
        // a serving replica. A draining one has to finish first.
        assert_eq!(step(&owner, None, false), Replace);
        assert_eq!(step(&owner, Some(None), true), Replace);
        assert_eq!(step(&owner, Some(Some(Instant::now())), true), InProgress);
        assert_eq!(step(&owner, None, true), Wait);
        assert_eq!(roll_step(None, true, |serving| serving), Start);

        // The old generation may still answer here after the scheduler has moved
        // the new one away. Neither retry may go through on this node then.
        owner.status.as_mut().unwrap()["nodes"]["1"] = json!("c");
        assert_eq!(step(&owner, Some(None), true), InProgress);
        assert_eq!(step(&owner, None, false), Wait);
    }

    #[test]
    fn rolling_update_rechecks_placement_before_replacing_a_down_replica() {
        // The scheduler can rebind the replica after the controller built its wanted slots.
        let mut owner = rolling_owner(&json!({"nodes":{"0":"a","1":"b"},"containers":[]}));
        let allowed = |r: Option<&Resource>| may_roll(false, false, 1, r, "b", Some(8), |_| true);
        assert!(allowed(Some(&owner)));
        owner.metadata.revision = Some(9);
        assert!(!allowed(Some(&owner)), "revision was superseded");
        owner.metadata.revision = Some(8);
        owner.status.as_mut().unwrap()["nodes"]["1"] = json!("c");
        assert!(!allowed(Some(&owner)), "replica was rebound");
        owner.status.as_mut().unwrap()["nodes"] = json!({"0":"a"});
        assert!(!allowed(Some(&owner)), "replica was removed");
        assert!(!allowed(None), "workload was deleted");
    }

    /// The timeline's shape (`ci/budgets.py --phases` reads it), and a mark off by default.
    #[test]
    fn timeline_line_names_the_mark_and_its_monotonic_nanos() {
        assert_eq!(kith_runtime::timeline::line("api", 5), "kith-timeline api 5\n");
        // Off (KITH_TIMELINE unset in the tests), a mark writes nothing and does not panic.
        kith_runtime::timeline::mark("api");
    }

    /// While a pull goes on the status carries its layers and bytes on the unit that pulls, keeps
    /// the other units of this node, and leaves those of other nodes alone.
    #[test]
    fn pull_progress_goes_in_the_status_of_the_unit_that_pulls() {
        let unit = json!({ "name": "web", "replica": 1, "state": "starting", "ready": false, "restarts": 0 });
        let live = json!({ "replicas": 3, "containers": [
            { "name": "web", "replica": 0, "ready": true, "node": "a" },
            { "name": "web", "replica": 1, "ready": false, "node": "a", "state": "pending" },
            { "name": "side", "replica": 1, "ready": true, "node": "a" },
            { "name": "web", "replica": 2, "ready": true, "node": "b" },
        ]});
        let pull = kith_runtime::Progress {
            layers: 3,
            layers_total: 7,
            bytes: 12_000_000,
            bytes_total: 40_000_000,
        };
        let status = pulling(Some(&live), "a", false, &unit, Some(pull)).unwrap();
        let said: Vec<&Value> = status["containers"].as_array().unwrap().iter().collect();
        assert_eq!(said.len(), 3, "{status}");
        assert!(
            said.iter().all(|u| u["node"] != "b"),
            "another node's unit was taken: {status}"
        );
        let mine = said.iter().find(|u| u["name"] == "web" && u["replica"] == 1).unwrap();
        assert_eq!(
            mine["pull"],
            json!({ "layers": 3, "layersTotal": 7, "bytes": 12_000_000, "bytesTotal": 40_000_000 })
        );
        assert!(said.iter().filter(|u| u.get("pull").is_some()).count() == 1);
        assert_eq!(status["replicas"], 3);
        // Nothing said yet: the unit is all there is.
        let first = pulling(None, "a", false, &unit, Some(pull)).unwrap();
        assert_eq!(first["containers"].as_array().unwrap().len(), 1);
        // And once the store merges it, the other node's units are still there, with this one's pull.
        let merged = kith_store::reported(Some(live), "a", Some(status));
        assert_eq!(merged["containers"].as_array().unwrap().len(), 4, "{merged}");
    }

    /// A rolling update pulls the new image while the old unit serves: that unit stays ready, with
    /// its `gen`, and gets the `pull`; no unit is added or taken away; and the report holds only
    /// what a worker may send (no `ready`, `nodes`), a Job's `state` kept.
    #[test]
    fn a_pull_leaves_the_serving_unit_serving() {
        let unit = json!({ "name": "web", "replica": 0, "gen": 1, "state": "starting", "ready": false });
        let live = json!({
            "replicas": 1, "ready": 1, "nodes": ["a"], "unschedulable": 0, "state": "running",
            "containers": [{ "name": "web", "replica": 0, "gen": 0, "ready": true, "state": "running", "node": "a" }],
        });
        let pull = kith_runtime::Progress {
            layers: 1,
            layers_total: 2,
            bytes: 5,
            bytes_total: 10,
        };
        let status = pulling(Some(&live), "a", false, &unit, Some(pull)).unwrap();
        let said = status["containers"].as_array().unwrap();
        assert_eq!(said.len(), 1, "{status}");
        assert_eq!(said[0]["ready"], true, "{status}");
        assert_eq!(said[0]["gen"], 0, "{status}");
        assert_eq!(said[0]["pull"]["layersTotal"], 2);
        for field in ["ready", "nodes", "unschedulable", "state"] {
            assert!(status.get(field).is_none(), "`{field}` in a worker's report: {status}");
        }
        let job = pulling(Some(&live), "a", true, &unit, Some(pull)).unwrap();
        assert_eq!(job["state"], "running");
        // The merge keeps it serving.
        let merged = kith_store::reported(Some(live), "a", Some(status));
        assert_eq!(merged["containers"][0]["ready"], true, "{merged}");
    }

    /// When a pull ends the status says so: the unit's last count is taken off (or Workload B's pull would
    /// leave Workload A reading "3 of 7 layers"), no other unit keeps one, and a status with nothing to
    /// take off is not made. The counts a report holds stay within what the leader takes.
    #[test]
    fn pull_progress_is_taken_off_when_the_pull_ends() {
        let pull = kith_runtime::Progress {
            layers: 3,
            layers_total: 7,
            bytes: 1,
            bytes_total: 2,
        };
        let unit = json!({ "name": "web", "replica": 0, "state": "starting", "ready": false });
        let live = json!({ "replicas": 2, "containers": [
            { "name": "web", "replica": 0, "ready": false, "node": "a", "pull": { "layers": 3 } },
            { "name": "web", "replica": 1, "ready": false, "node": "a", "pull": { "layers": 1 } },
            { "name": "web", "replica": 2, "ready": true, "node": "b", "pull": { "layers": 9 } },
        ]});
        let cleared = pulling(Some(&live), "a", false, &unit, None).unwrap();
        let said = cleared["containers"].as_array().unwrap();
        assert_eq!(said.len(), 2, "{cleared}");
        assert!(said.iter().all(|u| u.get("pull").is_none()), "{cleared}");
        // Another unit's stale count goes too when a pull is told.
        let told = pulling(Some(&live), "a", false, &unit, Some(pull)).unwrap();
        let told = told["containers"].as_array().unwrap();
        assert_eq!(told.iter().filter(|u| u.get("pull").is_some()).count(), 1, "{told:?}");
        // Nothing to take off: nothing to say (an empty report would say this node runs none).
        let clean = json!({ "replicas": 1, "containers": [{ "name": "web", "replica": 0, "node": "a" }] });
        assert!(pulling(Some(&clean), "a", false, &unit, None).is_none());
        assert!(pulling(None, "a", false, &unit, None).is_none());
        // A report cut off may still land: the clear is made though the store shows no count yet,
        // with the unit in it where the store has none of this node's (never a report of no units).
        let sure = pulling_from(Some(&clean), "a", false, &unit, None, true).unwrap();
        assert_eq!(sure["containers"].as_array().unwrap().len(), 1, "{sure}");
        assert!(sure["containers"][0].get("pull").is_none(), "{sure}");
        let bare = pulling_from(None, "a", false, &unit, None, true).unwrap();
        assert_eq!(bare["containers"][0]["name"], "web", "{bare}");
        // A count past what a report may hold is held there, not refused every tick.
        let vast = kith_runtime::Progress {
            layers: usize::MAX,
            layers_total: usize::MAX,
            bytes: u64::MAX,
            bytes_total: u64::MAX,
        };
        let held = pulling(None, "a", false, &unit, Some(vast)).unwrap();
        assert_eq!(held["containers"][0]["pull"]["bytesTotal"], 1u64 << 50, "{held}");
        assert_eq!(held["containers"][0]["pull"]["layers"], 1u64 << 16, "{held}");
    }

    /// A held unit that is alive and whose pod is taken back is kept; one whose process ended is
    /// stopped even though its pod could be taken back; a failed stop waits for `STOP_RETRY` before it
    /// is tried again; and a unit not held is stopped.
    #[test]
    fn held_step_stops_an_ended_held_unit_and_keeps_a_live_one() {
        assert_eq!(held_step(true, false, true, false), HeldStep::Keep);
        assert_eq!(
            held_step(true, true, true, true),
            HeldStep::Stop,
            "an ended unit is kept"
        );
        assert_eq!(held_step(true, true, true, false), HeldStep::Wait);
        assert_eq!(
            held_step(true, false, false, false),
            HeldStep::Wait,
            "a stop that failed is retried at once"
        );
        assert_eq!(held_step(true, false, false, true), HeldStep::Stop);
        assert_eq!(held_step(false, false, false, true), HeldStep::Stop);
        // (A stop that failed a moment ago waits for STOP_RETRY; one never tried is due.)
        assert!(!retry_due(Some(Instant::now())));
        assert!(retry_due(None));
    }

    /// A removal that left directories behind is not started again at once: the next one waits a tick
    /// (the pass would otherwise run back to back), and one with nothing waiting is not started.
    #[test]
    fn a_gone_removal_that_left_directories_waits_a_tick() {
        let now = Instant::now();
        assert!(gone_due(true, None, now));
        assert!(!gone_due(false, None, now), "nothing waits, nothing is started");
        assert!(!gone_due(true, Some(now + TICK), now), "started again at once");
        assert!(gone_due(true, Some(now + TICK), now + TICK));
    }

    /// A database whose write failed is written again with the devices unchanged: the plug step skips a
    /// slot whose devices did not change, so `retry_input` (asked first, at each pass) is what writes it.
    #[test]
    fn a_failed_input_database_write_is_tried_again_with_the_devices_unchanged() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            return; // root writes in a read-only directory
        }
        let root = crate::scratch::Scratch::new("udev-retry");
        let sys = root.join("sys");
        for (event, minor, key) in [("event3", "67", "fffffffe"), ("event4", "68", "10000 0 0 0 0")] {
            let node = sys.join("class/input").join(event);
            let caps = node.join("device/capabilities");
            std::fs::create_dir_all(&caps).unwrap();
            std::fs::write(node.join("dev"), format!("13:{minor}\n")).unwrap();
            std::fs::write(caps.join("key"), key).unwrap();
            std::fs::write(caps.join("ev"), "7\n").unwrap();
            std::fs::write(caps.join("rel"), "3\n").unwrap();
        }
        let id = "kith-w_default_desk_0_gui";
        let mut slot = slot_of("Workload/default/desk", &["/dev/input/event3"], "gui");
        let mut unit = Unit::default();
        mount_input(&root, &sys, id, &mut slot, &mut unit).unwrap();
        let host = unit.mounts[0].host.clone();
        let data = host.join("data");
        // The devices change, and the database cannot be written (its directory is read-only): the
        // write fails, is kept as stale, and the database is left as it was.
        slot.devices.push("/dev/input/event4".into());
        std::fs::set_permissions(&host, PermissionsExt::from_mode(0o500)).unwrap();
        retry_input(&sys, id, &mut slot);
        assert!(slot.input_stale, "a failed write is not kept for the next pass");
        assert!(!data.join("c13:68").exists());
        // The devices are as they are now: the next pass writes the database, though nothing changed.
        std::fs::set_permissions(&host, PermissionsExt::from_mode(0o755)).unwrap();
        retry_input(&sys, id, &mut slot);
        assert!(!slot.input_stale, "the write is not made at the next pass");
        assert!(data.join("c13:68").exists());
    }

    /// The retry's condition, asked by the loop before the plug step: a stale database of a running unit
    /// that is not stopping or replaced is written again, whether or not its devices changed.
    #[test]
    fn a_stale_input_database_is_retried_unless_its_unit_is_stopping_or_replaced() {
        let pid = std::process::id() as i32;
        let start = kith_runtime::started(nix::unistd::Pid::from_raw(pid)).expect("this process runs");
        let mut slot = slot_of("Workload/default/desk", &["/dev/input/event3"], "gui");
        assert!(!needs_input_retry(&slot, false), "not stale");
        slot.input_stale = true;
        assert!(!needs_input_retry(&slot, false), "no unit runs");
        slot.handle = Some(kith_runtime::adopted_for_test(pid, start).into());
        assert!(
            needs_input_retry(&slot, false),
            "the devices did not change: the retry is still due"
        );
        slot.leaving = true;
        assert!(!needs_input_retry(&slot, false), "a unit stopping is not written");
        slot.leaving = false;
        assert!(!needs_input_retry(&slot, true), "a replaced unit is not written");
    }

    /// The held loop's decision, read from the unit's handle: a live unit whose pod can be taken back is
    /// kept; one whose process has ended is not kept (its pod is not taken back) and is stopped once its
    /// retry is due; a unit no update holds is stopped.
    #[test]
    fn held_decision_reads_from_the_handle_whether_the_held_unit_ended() {
        let pid = std::process::id() as i32;
        let start = kith_runtime::started(nix::unistd::Pid::from_raw(pid)).expect("this process runs");
        let mut live: Handle = kith_runtime::adopted_for_test(pid, start).into();
        assert_eq!(held_decision(&mut live, Some("web"), |_| true, false), HeldStep::Keep);
        assert_eq!(
            held_decision(&mut live, None, |_| panic!("not held: no pod taken back"), true),
            HeldStep::Stop
        );
        // A process that has exited (the child, waited for) and is not running any more.
        let mut child = std::process::Command::new("true").spawn().expect("a child process");
        let ended_pid = child.id() as i32;
        child.wait().unwrap();
        let mut ended: Handle = kith_runtime::adopted_for_test(ended_pid, 1).into();
        assert_eq!(
            held_decision(
                &mut ended,
                Some("web"),
                |_| panic!("an ended unit's pod is taken back"),
                false
            ),
            HeldStep::Wait
        );
        assert_eq!(
            held_decision(
                &mut ended,
                Some("web"),
                |_| panic!("an ended unit's pod is taken back"),
                true
            ),
            HeldStep::Stop
        );
    }

    /// The status a pull writes is sent as a report of this node (`own_writes`), which `worker::report`
    /// checks: a unit the store kept with its `node` and the leader's `restarted` is refused whole, so
    /// the pull's report, telling it and clearing it, must be accepted. Through the store, as it is.
    #[test]
    fn a_pull_report_of_a_stored_unit_is_accepted_by_worker_report() {
        let source = "\
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: web }
spec: { replicas: 1, template: { containers: [{ name: run, image: img }] } }
";
        let mut store = kith_api::store::Store::default();
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let key = "Workload/default/web";
        let stored = json!({ "replicas": 1, "containers": [
            { "name": "web", "replica": 0, "state": "running", "ready": true, "restarts": 0, "restarted": 7 },
        ]});
        let said = kith_store::reported(Some(json!({ "nodes": { "0": "a" } })), "a", Some(stored));
        store.set_status(key, Some(said)).unwrap();
        let live = store.get(key).and_then(|live| live.status.clone());
        let unit = json!({ "name": "web", "replica": 0, "state": "starting", "ready": false, "restarts": 0 });
        let pull = kith_runtime::Progress {
            layers: 1,
            layers_total: 2,
            bytes: 3,
            bytes_total: 4,
        };
        let nothing = |_: &str| false;
        let who = crate::worker::Worker {
            name: "a",
            prefix: None,
            held: &nothing,
        };
        let told = pulling_from(live.as_ref(), "a", false, &unit, Some(pull), false).unwrap();
        let accepted = crate::worker::report(&store, &who, key, Some(told));
        assert!(accepted.is_ok(), "the pull's report was refused: {accepted:?}");
        let cleared = pulling_from(live.as_ref(), "a", false, &unit, None, true).unwrap();
        let accepted = crate::worker::report(&store, &who, key, Some(cleared));
        assert!(accepted.is_ok(), "the clear of the pull was refused: {accepted:?}");
    }

    /// A pull is said when another layer is done, when the bytes moved by a twentieth, or after five seconds.
    #[test]
    fn pull_progress_is_said_when_it_moved_enough() {
        let at = |layers, bytes| kith_runtime::Progress {
            layers,
            layers_total: 4,
            bytes,
            bytes_total: 1000,
        };
        let sec = Duration::from_secs(1);
        assert!(pull_worth_saying(None, at(0, 0), sec), "the first look");
        assert!(!pull_worth_saying(Some(at(1, 100)), at(1, 100), sec), "the same");
        assert!(!pull_worth_saying(Some(at(1, 100)), at(1, 149), sec), "a little");
        assert!(
            pull_worth_saying(Some(at(1, 100)), at(1, 150), sec),
            "a twentieth of the whole"
        );
        assert!(pull_worth_saying(Some(at(1, 100)), at(2, 101), sec), "a layer");
        assert!(
            pull_worth_saying(Some(at(1, 100)), at(1, 101), Duration::from_secs(5)),
            "five seconds"
        );
        assert!(
            !pull_worth_saying(Some(at(1, 100)), at(1, 100), Duration::from_secs(60)),
            "nothing new"
        );
        // A total of nothing (a registry's word) does not make every look worth saying.
        let empty = kith_runtime::Progress {
            layers: 1,
            layers_total: 1,
            bytes: 0,
            bytes_total: 0,
        };
        assert!(!pull_worth_saying(Some(empty), empty, sec));
    }

    #[test]
    fn a_look_is_kept_for_its_time_and_made_again_after() {
        let (mut slot, mut made) = (None, 0);
        let mut look = |kept| {
            *fresh(&mut slot, kept, || {
                made += 1;
                made
            })
        };
        let hour = Duration::from_secs(3600);
        assert_eq!((look(hour), look(hour)), (1, 1));
        assert_eq!((look(Duration::ZERO), look(hour)), (2, 2));
    }

    /// A running unit's status says how its handle runs differently (its note: its root read-only,
    /// where the kernel refuses an overlay) and why it was replaced for what it wrote: both, in that
    /// order, and each alone where the other is not there. (A `Handle` is made only by the runtime,
    /// so this tests what the start says from the two; the note itself is the runtime's.)
    #[test]
    fn a_running_unit_says_its_handles_note_and_why_it_was_replaced() {
        let note = "root is read-only: this kernel does not mount overlay in a user namespace (kithd is not root)";
        let replaced = storage::REPLACED.to_string();
        assert_eq!(
            running_said(Some(note), Some(replaced.clone())),
            Some(format!("{note}; {replaced}"))
        );
        assert_eq!(running_said(Some(note), None), Some(note.to_string()));
        assert_eq!(running_said(None, Some(replaced.clone())), Some(replaced));
        assert_eq!(running_said(None, None), None);
    }

    /// A refusal the runtime made of a node's root container is said with the policy that allows
    /// it, around the runtime's own text; any other refusal comes back as it was.
    #[test]
    fn node_root_refusal_names_the_policy() {
        let root = format!("this container {}: its user is root's", kith_runtime::NODE_ROOT);
        let said = node_root_refusal(root.clone());
        assert!(said.contains("rootContainers is off"), "{said}");
        assert!(said.contains("--node-policy root-containers"), "{said}");
        assert!(said.ends_with(&root), "{said}");
        assert_eq!(
            node_root_refusal("an unrelated failure".to_string()),
            "an unrelated failure"
        );
    }

    /// A public key's text, as `signedBy` takes it: Ed25519, each `n` another.
    fn signing_key(n: u8) -> String {
        format!("MCowBQYDK2VwAyEA{}{}=", (b'B' + n) as char, "A".repeat(42))
    }

    /// An image is held to the Cluster's rule with the longest prefix it is under, by whole
    /// parts and as a pull reads its reference; one under no rule is its template's alone.
    #[test]
    fn image_rules_hold_an_image_to_the_longest_prefix_it_is_under() {
        let [every, registry, acme, other] = [0, 1, 2, 3].map(signing_key);
        let rule =
            |prefix: &str, keys: &[&String]| (prefix.to_string(), keys.iter().map(|key| key.to_string()).collect());
        let rules: Vec<(String, Vec<String>)> = vec![
            rule("", &[&every]),
            rule("ghcr.io", &[&registry]),
            rule("ghcr.io/acme", &[&acme, &every]),
            rule("docker.io/library", &[&other]),
        ];
        let keys = |image: &str| signers(&rules, image, &[]).unwrap();
        assert_eq!(keys("ghcr.io/acme/tool:1"), [acme.clone(), every.clone()]);
        assert_eq!(keys("ghcr.io/acme"), [acme.clone(), every.clone()]);
        // (What is no reference is held to nothing here: the pull, which reads it the same way, refuses it.)
        assert_eq!(keys("ghcr.io/acme/tool@sha256:"), Vec::<String>::new());
        // (By whole parts, and whatever the case of the registry or the tag.)
        assert_eq!(keys("ghcr.io/acmex/tool"), vec![registry.clone()]);
        assert_eq!(keys("GHCR.IO/acme/tool:latest"), [acme.clone(), every.clone()]);
        // (And by the port a pull uses anyway, and Docker Hub by any of its names; another port
        // is another registry.)
        assert_eq!(keys("ghcr.io:443/acme/tool"), [acme.clone(), every.clone()]);
        assert_eq!(keys("ghcr.io:8443/acme/tool"), vec![every.clone()]);
        assert_eq!(keys("ghcr.io:80/acme/tool"), vec![every.clone()]);
        for image in [
            "index.docker.io/library/nginx",
            "registry-1.docker.io/library/nginx:1",
            "docker.io:443/library/nginx",
        ] {
            assert_eq!(keys(image), vec![other.clone()], "{image}");
        }
        // (As a pull reads it: a bare name is docker.io's library.)
        for image in [
            "nginx",
            "nginx:1.27",
            "library/nginx",
            "docker.io/nginx",
            "docker.io/library/nginx",
        ] {
            assert_eq!(keys(image), vec![other.clone()], "{image}");
        }
        assert_eq!(keys("docker.io/acme/tool"), vec![every.clone()]);
        assert_eq!(keys("quay.io/acme/tool"), vec![every.clone()]);
        // With no rule for every image, what is under none is its template's alone, as before.
        let some = &rules[1..];
        assert_eq!(signers(some, "quay.io/acme/tool", &[]), Ok(vec![]));
        assert_eq!(
            signers(some, "quay.io/acme/tool", std::slice::from_ref(&other)),
            Ok(vec![other.clone()])
        );
        assert_eq!(signers(&[], "ghcr.io/acme/tool", &[]), Ok(vec![]));
    }

    /// An identity (signed without a kept key) in a rule is narrowed by a template's as a key
    /// is: the same identity written out otherwise is the same one, and another is not.
    #[test]
    fn image_rules_hold_identities_as_they_hold_keys() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = params.self_signed(&key).unwrap().pem();
        let log = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .public_key_pem();
        let identity = |subject: &str, root: &str| {
            json!({ "issuer": "https://issuer.test", "subject": subject, "authority": [root], "log": log }).to_string()
        };
        let ours = identity("dev@example.test", &root);
        let rules = vec![("ghcr.io".to_string(), vec![ours.clone()])];
        let same = identity("dev@example.test", &root.replace('\n', "\r\n"));
        assert_eq!(signers(&rules, "ghcr.io/acme/tool", &[same]), Ok(vec![ours.clone()]));
        assert!(signers(&rules, "ghcr.io/acme/tool", &[identity("them@example.test", &root)]).is_err());
        assert_eq!(signers(&rules, "ghcr.io/acme/tool", &[]), Ok(vec![ours]));
        // An older kithd keeps a rule's strings only: a rule of identities alone is then a rule
        // of no key, and runs nothing under it.
        let older = vec![("ghcr.io".to_string(), Vec::new())];
        assert!(signers(&older, "ghcr.io/acme/tool", &[]).is_err());
    }

    /// A template's own keys narrow a rule's and cannot replace or widen them; a key is the
    /// same key as its PEM text; two Clusters' rules for one prefix narrow each other.
    #[test]
    fn image_rules_are_narrowed_by_a_template_and_never_replaced() {
        let [a, b, c] = [0, 1, 2].map(signing_key);
        let rules = vec![("ghcr.io/acme".to_string(), vec![a.clone(), b.clone()])];
        let with = |template: &[String]| signers(&rules, "ghcr.io/acme/tool:1", template);
        assert_eq!(with(&[]), Ok(vec![a.clone(), b.clone()]));
        assert_eq!(with(std::slice::from_ref(&b)), Ok(vec![b.clone()]));
        assert_eq!(with(&[c.clone(), a.clone()]), Ok(vec![a.clone()]));
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{b}\n-----END PUBLIC KEY-----\n");
        assert_eq!(with(&[pem]), Ok(vec![b.clone()]));
        let refused = with(std::slice::from_ref(&c)).unwrap_err();
        assert!(
            refused.contains("rule for `ghcr.io/acme`") && refused.contains("narrow a rule's"),
            "{refused}"
        );
        // A second Cluster's rule for the same prefix: a key both name.
        let mut two = rules.clone();
        two.push(("ghcr.io/acme".to_string(), vec![b.clone(), c.clone()]));
        assert_eq!(signers(&two, "ghcr.io/acme/tool", &[]), Ok(vec![b.clone()]));
        assert!(signers(&two, "ghcr.io/acme/tool", std::slice::from_ref(&a)).is_err());
        // A rule with no key (none can be applied) runs nothing, and says it is every image's.
        let none = vec![(String::new(), vec![])];
        let refused = signers(&none, "nginx", std::slice::from_ref(&a)).unwrap_err();
        assert!(refused.contains("rule for every image"), "{refused}");
    }

    /// The rules are those of every Cluster in the store.
    #[test]
    fn image_rules_are_read_from_the_store() {
        let [a, b] = [0, 1].map(signing_key);
        let cluster = |name: &str, images: Value| -> Resource {
            let cluster = json!({
                "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": name },
                "spec": { "images": images },
            });
            serde_json::from_value(cluster).unwrap()
        };
        let mut store = kith_api::store::Store::default();
        assert!(image_rules(&store).is_empty());
        store
            .apply(cluster(
                "home",
                json!([{ "signedBy": [a] }, { "prefix": "ghcr.io", "signedBy": [a, b] }]),
            ))
            .unwrap();
        store
            .apply(cluster("more", json!([{ "prefix": "quay.io:443", "signedBy": [b] }])))
            .unwrap();
        let hub = json!([{ "prefix": "index.docker.io/library", "signedBy": [b] }]);
        store.apply(cluster("hub", hub)).unwrap();
        store.apply(cluster("none", json!([]))).unwrap();
        let mut rules = image_rules(&store);
        rules.sort();
        // (Each registry by its one name.)
        let expected = [
            ("", vec![&a]),
            ("docker.io/library", vec![&b]),
            ("ghcr.io", vec![&a, &b]),
            ("quay.io", vec![&b]),
        ];
        let expected: Vec<(String, Vec<String>)> = expected
            .into_iter()
            .map(|(prefix, keys)| (prefix.to_string(), keys.into_iter().cloned().collect()))
            .collect();
        assert_eq!(rules, expected);
    }

    /// A store change wakes the controller's loop before its tick: a pass does not wait the
    /// 10 s TICK for a change it is told of (the wait stops at the change, and not at the tick).
    #[tokio::test]
    async fn the_loop_wakes_on_a_change_before_its_tick() {
        let changed = Notify::new();
        let mut exited = signal(SignalKind::child()).expect("installing a signal handler");
        // The sender stays alive: a dropped one would count as stopping.
        let (_stop, mut stopping) = watch::channel(false);
        let poke = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            changed.notify_one();
        };
        let (woken, ()) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(5),
                until_woken(&changed, &mut exited, TICK, &mut stopping)
            ),
            poke
        );
        assert_eq!(
            woken.ok(),
            Some(false),
            "a change did not wake the loop before its {TICK:?} tick"
        );
    }

    /// A unit runs the cluster Images of its own namespace and no other's, by either name
    /// of the node's registry; what is not that registry's is nothing to this.
    #[test]
    fn an_image_of_another_namespace_is_not_run() {
        let local = kith_runtime::Local {
            port: 5000,
            password: String::new(),
            certificate: std::sync::Arc::new(|| Ok(Vec::new())),
        };
        let refused = |owner: &str, image: &str| not_its_image(Some(&local), owner, image);
        let by_digest = format!("127.0.0.1:5000/team/hello@sha256:{}", "a".repeat(64));
        for own in ["localhost:5000/team/hello:1", &by_digest] {
            assert_eq!(refused("Workload/team/web", own), None, "{own}");
            for other in ["Workload/default/web", "Job/team2/build", "NodeWorkload/tea/agent"] {
                let why = refused(other, own).unwrap_or_else(|| panic!("{other} was given {own}"));
                assert!(why.contains("namespace `team`") && why.contains(own), "{why}");
            }
        }
        for elsewhere in [
            "docker.io/team/hello:1",
            "localhost:5001/team/hello:1",
            "registry.example:5000/team/hello:1",
            "busybox",
        ] {
            assert_eq!(refused("Workload/default/web", elsewhere), None, "{elsewhere}");
        }
        // What has no namespace is given no namespace's Image, whatever it is called.
        for none in ["Workload/team", "team", "", "Workload/team/web/more"] {
            assert!(refused(none, "localhost:5000/team/hello:1").is_some(), "{none:?}");
        }
        // A node that serves no registry has no Images to keep apart.
        assert_eq!(
            not_its_image(None, "Workload/default/web", "localhost:5000/team/hello:1"),
            None
        );
    }

    /// The names a template may allow back are the names the runtime's filter knows.
    #[test]
    fn seccomp_names_in_the_api_are_the_filters() {
        let filters: Vec<&str> = kith_runtime::REFUSED.iter().map(|(name, _)| *name).collect();
        assert_eq!(kith_api::kinds::REFUSED_CALLS, filters);
    }

    #[test]
    fn input_devices_alone_come_and_go_as_a_container_runs() {
        let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
        let fits = |was: &[&str], now: &[&str], gone: &[&str]| {
            let (was, now, gone) = (paths(was), paths(now), paths(gone));
            in_place(
                &was.iter().collect(),
                &now.iter().collect(),
                &gone.iter().collect::<Vec<_>>(),
            )
        };
        let (key, pad, card) = ("/dev/input/event0", "/dev/input/event5", "/dev/dri/card0");
        assert!(fits(&[key, card], &[key, pad, card], &[]), "one plugged in");
        assert!(fits(&[key, pad], &[key], &[pad]), "one pulled");
        // Still on the node, and no longer this container's: only a new start takes it away.
        assert!(!fits(&[key, pad], &[key], &[]));
        // Nothing changed; no /dev/input to make one in; another kind of device.
        assert!(!fits(&[key], &[key], &[]));
        assert!(!fits(&[card], &[card, pad], &[]));
        assert!(!fits(&[key], &[key, card], &[]));
    }

    /// Every unit with a slot keeps its image, leaving or not; an image named twice is one.
    #[test]
    fn image_removal_keeps_the_image_of_every_slot() {
        let mut slots = BTreeMap::new();
        slots.insert("a".to_string(), slot_of("Workload/x/a", &[], "a"));
        let mut leaving = slot_of("Workload/x/b", &[], "b");
        leaving.leaving = true;
        slots.insert("b".to_string(), leaving);
        let mut other = slot_of("Job/x/c", &[], "c");
        let Run::Container(c) = &mut other.run else {
            unreachable!()
        };
        c.image = "registry.example/c:1".into();
        slots.insert("c".to_string(), other);
        assert_eq!(images_in_use(&slots), ["img", "registry.example/c:1"]);
        assert!(images_in_use(&BTreeMap::new()).is_empty());
    }

    /// A restart a `kubectl delete pod` asked for stops that replica's slot and sets it to start
    /// at once, whatever its restart policy says; the replica beside it is not touched, and the
    /// mark is taken once.
    #[tokio::test]
    async fn udev_mount_lists_input_nodes_and_is_removed_with_the_slot() {
        let root = crate::scratch::Scratch::new("udev");
        let sys = root.join("sys");
        for (event, minor, key) in [
            ("event3", "67", "fffffffe"),
            ("event4", "68", "10000 0 0 0 0"),
            ("event5", "69", "0"),
        ] {
            let node = sys.join("class/input").join(event);
            let caps = node.join("device/capabilities");
            std::fs::create_dir_all(&caps).unwrap();
            std::fs::write(node.join("dev"), format!("13:{minor}\n")).unwrap();
            std::fs::write(caps.join("key"), key).unwrap();
            std::fs::write(caps.join("ev"), "7\n").unwrap();
            std::fs::write(caps.join("rel"), "3\n").unwrap();
        }
        let id = "kith-w_default_desk_0_gui";
        let mut slot = slot_of(
            "Workload/default/desk",
            &["/dev/input/event3", "/dev/input/event4", "/dev/dri/card0"],
            "gui",
        );
        let mut unit = Unit::default();
        mount_input(&root, &sys, id, &mut slot, &mut unit).unwrap();
        let [mount] = &unit.mounts[..] else {
            panic!("expected one database")
        };
        assert_eq!(mount.container, "/run/udev");
        assert!(mount.read_only && !mount.give);
        let data = mount.host.join("data");
        assert_eq!(std::fs::read_dir(&data).unwrap().count(), 2);
        let read = |file: &str| std::fs::read_to_string(data.join(file)).unwrap();
        assert!(read("c13:67").contains("ID_INPUT_KEYBOARD=1"));
        assert!(read("c13:68").contains("ID_INPUT_MOUSE=1"));
        assert!(!data.join("c13:69").exists());
        let next_id = "kith-w_default_desk_0b_gui";
        let mut next = slot_of(
            "Workload/default/desk",
            &["/dev/input/event4", "/dev/input/event999"],
            "gui",
        );
        let mut beside = Unit::default();
        mount_input(&root, &sys, next_id, &mut next, &mut beside).unwrap();
        let new = &beside.mounts[0].host;
        assert!(!new.join("data/c13:67").exists());
        assert!(data.join("c13:67").exists());
        let mut slots = BTreeMap::from([(id.to_string(), slot), (next_id.to_string(), next)]);
        stop_unit(&mut slots, id, true).await;
        assert!(!mount.host.exists());
        assert!(new.join("data/c13:68").exists());
        stop_unit(&mut slots, next_id, true).await;
        assert!(!new.exists());

        let mut unit = Unit::default();
        let mut slot = slot_of(
            "Workload/default/desk",
            &["/dev/dri/card0", "/dev/input/../event3"],
            "gui",
        );
        mount_input(&root, &sys, id, &mut slot, &mut unit).unwrap();
        assert!(unit.mounts.is_empty());

        slot.devices.push("/dev/input/event3".into());
        mount_input(&root, &sys, id, &mut slot, &mut beside).unwrap();
        assert_eq!(beside.mounts.len(), 1, "preserve an explicit database");
        assert!(slot.input_db.is_none());
    }

    /// Two kithds of one user, each of a cluster of its own with a Workload of the same name (T-1842): a
    /// Secret's files are never those of the other's, and what one of them has no use for it does not
    /// take from under the other's container.
    #[test]
    fn two_kithds_of_one_user_never_share_a_secrets_files() {
        let (one, other) = (
            crate::scratch::Scratch::new("memory-one"),
            crate::scratch::Scratch::new("memory-other"),
        );
        /// Takes back what the test made in this machine's memory, however it ends.
        struct Ends<'a>(&'a Path);
        impl Drop for Ends<'_> {
            fn drop(&mut self) {
                crate::memory::end(self.0);
            }
        }
        let _ends = (Ends(&one), Ends(&other));
        let (id, slot) = (
            "kith-w_default_t1842_0_web",
            slot_of("Workload/default/t1842", &[], "web"),
        );
        let secret = |value: &str| Files {
            mount: 0,
            secret: true,
            data: [("key".to_string(), value.to_string())].into(),
            mode: 0o444,
        };
        let (mine, theirs) = (secret("mine"), secret("theirs"));
        let Ok(dir) = files_dir(&one, id, &slot, &mine) else {
            return eprintln!("no directory in memory on this machine: not checked here");
        };
        write_files(&one, id, &slot, std::slice::from_ref(&mine)).unwrap();
        write_files(&other, id, &slot, std::slice::from_ref(&theirs)).unwrap();
        let read = |state: &Path, files: &Files| {
            std::fs::read_to_string(files_dir(state, id, &slot, files).unwrap().join("key")).unwrap()
        };
        assert_eq!(std::fs::read_to_string(dir.join("key")).unwrap(), "mine");
        assert_eq!(
            (read(&one, &mine), read(&other, &theirs)),
            ("mine".into(), "theirs".into())
        );
        // The other has nothing running any more, and clears up: its own.
        let base = files_dir(&other, id, &slot, &theirs).unwrap();
        let base = base
            .ancestors()
            .find(|at| at.ends_with("replicas"))
            .unwrap()
            .parent()
            .unwrap();
        crate::files::sweep(&[base], &BTreeSet::new());
        assert_eq!(std::fs::read_to_string(dir.join("key")).unwrap(), "mine");
    }

    /// The database follows the input devices a unit has as they are plugged and taken: a device
    /// plugged in is listed at once and one taken out goes; a unit with no database of its own
    /// (`input_db` None) is written nothing.
    #[test]
    fn refresh_input_follows_the_devices_plugged_and_taken() {
        let root = crate::scratch::Scratch::new("udev-refresh");
        let sys = root.join("sys");
        for (event, minor, key) in [("event3", "67", "fffffffe"), ("event4", "68", "10000 0 0 0 0")] {
            let node = sys.join("class/input").join(event);
            let caps = node.join("device/capabilities");
            std::fs::create_dir_all(&caps).unwrap();
            std::fs::write(node.join("dev"), format!("13:{minor}\n")).unwrap();
            std::fs::write(caps.join("key"), key).unwrap();
            std::fs::write(caps.join("ev"), "7\n").unwrap();
            std::fs::write(caps.join("rel"), "3\n").unwrap();
        }
        let id = "kith-w_default_desk_0_gui";
        let mut slot = slot_of("Workload/default/desk", &["/dev/input/event3"], "gui");
        let mut unit = Unit::default();
        mount_input(&root, &sys, id, &mut slot, &mut unit).unwrap();
        let data = unit.mounts[0].host.join("data");
        let listed = || {
            let mut names: Vec<String> = std::fs::read_dir(&data)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        assert_eq!(listed(), ["c13:67"]);
        slot.devices.push("/dev/input/event4".into());
        refresh_input(&sys, &slot).unwrap();
        assert_eq!(listed(), ["c13:67", "c13:68"]);
        assert!(
            std::fs::read_to_string(data.join("c13:68"))
                .unwrap()
                .contains("ID_INPUT_MOUSE=1")
        );
        slot.devices
            .retain(|device| device.as_path() != Path::new("/dev/input/event3"));
        refresh_input(&sys, &slot).unwrap();
        assert_eq!(listed(), ["c13:68"]);
        // (A unit with no database of its own is not written.)
        let bare = slot_of("Workload/default/desk", &["/dev/input/event4"], "gui");
        refresh_input(&sys, &bare).unwrap();
        assert_eq!(listed(), ["c13:68"]);
    }

    #[tokio::test]
    async fn delete_pod_stops_the_replica_and_starts_it_again_ignoring_policy() {
        let mut slots = BTreeMap::new();
        slots.insert("a".to_string(), slot_of("Workload/default/x", &[], "main"));
        let mut beside = slot_of("Workload/default/x", &[], "main");
        beside.replica = 1;
        slots.insert("b".to_string(), beside);
        let mut marked = BTreeSet::from([("Workload/default/x".to_string(), 0u32)]);
        apply_restarts(&mut slots, &mut marked, Instant::now()).await;
        assert!(marked.is_empty(), "the mark is taken once");
        assert!(slots["a"].start_at.is_some(), "the replica is to start again");
        assert!(slots["b"].start_at.is_none(), "the replica beside it is not touched");
    }

    /// T-1270: the incoming flags are not in a unit's mark, so the switch that makes a streamed-in replica
    /// the replica's own leaves the unit running as it was started, and a kithd that starts again keeps it.
    #[test]
    fn migrate_adopt_the_incoming_flags_are_not_in_the_mark() {
        let mut slot = slot_of("Workload/default/vm", &[], "machine");
        let own = mark(&slot);
        slot.moving = Some(Part::Asked);
        assert_eq!(mark(&slot), own);
        slot.moving = None;
        assert_eq!(mark(&slot), own);
    }

    /// T-1270: the switch makes the incoming slot the replica's own: the pass that sees the replica here refreshes the
    /// slot in place (it is not replaced: its unit keeps its pid), and the slot is no longer incoming, so a later
    /// start of it is a plain one. A slot that was never incoming stays so.
    #[test]
    fn migrate_adopt_the_switch_ends_the_slots_incoming_state_in_place() {
        let mut slot = slot_of("Workload/default/vm", &[], "machine");
        slot.moving = Some(Part::Target);
        let own = mark(&slot);
        let mut wanted = slot_of("Workload/default/vm", &[], "machine");
        (wanted.revision, wanted.after) = (Some(7), 2);
        refreshed(&mut slot, &wanted);
        assert!(slot.moving.is_none(), "the replica is the node's own now");
        assert_eq!((slot.revision, slot.after), (Some(7), 2));
        assert_eq!(
            mark(&slot),
            own,
            "its unit is the one it was started as: adopted, not restarted"
        );
        refreshed(&mut slot, &wanted);
        assert!(slot.moving.is_none());
    }

    /// A slot of `owner`, with the device nodes `devices`, that runs the container `name`.
    fn slot_of(owner: &str, devices: &[&str], name: &str) -> Slot {
        let container: Container = serde_json::from_value(json!({ "name": name, "image": "img" })).unwrap();
        Slot {
            owner: owner.into(),
            revision: None,
            replica: 0,
            run: Run::Container(container),
            policy: RestartPolicy::Always,
            env: Ok(Vec::new()),
            rolling: false,
            probes: None,
            pod: None,
            exit: None,
            notes: BTreeMap::new(),
            devices: devices.iter().map(PathBuf::from).collect(),
            input_db: None,
            input_stale: false,
            dmem: Vec::new(),
            seat: None,
            volumes: Vec::new(),
            images: Vec::new(),
            files: Ok(Vec::new()),
            init: false,
            after: 0,
            held: false,
            leaving: false,
            drop: false,
            tried: None,
            accounted: false,
            tuned: None,
            ending: None,
            idle: false,
            moving: None,
            handle: None,
            state: "pending",
            restarts: 0,
            failures: 0,
            exit_code: None,
            message: None,
            started: Instant::now(),
            start_at: None,
            replaced: false,
            restarted: None,
        }
    }

    /// A unit of replica 0 of the pod `Workload/x/a`, of generation `b` (false: the first, true: the second).
    fn surge_unit(b: bool, state: &'static str) -> (String, Slot) {
        let mut slot = slot_of("Workload/x/a", &[], "app");
        slot.pod = Some((pod_id("Workload/x/a", 0, b), "a-0".into()));
        slot.state = state;
        (unit_id("w_x_a_", 0, b, "app").unwrap(), slot)
    }

    /// The two generations of a replica are told apart by their ids and their pods, so both can
    /// run at once; the first has the ids it always had (a kithd started again takes its units back).
    #[test]
    fn surge_gives_each_generation_its_own_ids() {
        assert_eq!(unit_id("w_x_a_", 0, false, "app").unwrap(), "w_x_a_0_app");
        assert_eq!(unit_id("w_x_a_", 0, true, "app").unwrap(), "w_x_a_0b_app");
        assert_eq!(pod_id("Workload/x/a", 0, false), pod_of("Workload/x/a", 0));
        assert_ne!(pod_id("Workload/x/a", 0, true), pod_of("Workload/x/a", 0));
        let (_, old) = surge_unit(false, "running");
        let (_, new) = surge_unit(true, "running");
        assert!(!is_second(&old) && is_second(&new));
        // (One that is of no pod has one generation.)
        assert!(!is_second(&slot_of("Workload/x/a", &[], "app")));
    }

    /// The new generation is started beside the old, and the old stays what answers (what is
    /// reported, what a Service goes to) until every unit of the new is ready: at no step is there
    /// no generation ready.
    #[test]
    fn surge_keeps_the_old_until_the_new_is_ready() {
        let mut slots = BTreeMap::new();
        let (old_id, old) = surge_unit(false, "running");
        slots.insert(old_id, old);
        let (new_id, new) = surge_unit(true, "pending");
        slots.insert(new_id.clone(), new);
        let ready =
            |slots: &BTreeMap<String, Slot>, b: bool| slots.values().filter(|s| is_second(s) == b).all(Slot::ready);
        // Starting: the old answers.
        assert!(!second_is_live(&slots, "Workload/x/a", 0, true));
        assert!(ready(&slots, false) && !ready(&slots, true));
        // The new one runs: it answers, and the old one still runs, for the drain.
        slots.get_mut(&new_id).unwrap().state = "running";
        assert!(second_is_live(&slots, "Workload/x/a", 0, true));
        assert!(ready(&slots, false) && ready(&slots, true));
        // The old is let go only once the drain is over, and not before it began.
        assert!(!drained(None));
        assert!(!drained(Some(Instant::now())));
        assert!(drained(Some(Instant::now() - DRAIN)));
        // A new unit that failed to start does not take over.
        slots.get_mut(&new_id).unwrap().state = "failed";
        assert!(!second_is_live(&slots, "Workload/x/a", 0, true));
    }

    /// A rollout whose container has only an exec readiness probe: until the command has passed, the
    /// status (and the Deployment kubectl reads off it) keeps the old copy's revision and counts, so
    /// `kubectl rollout status` and `helm --wait` wait for the probe, not for the container to run.
    #[tokio::test]
    async fn rollout_waits_for_exec_readiness() {
        let owner = "Workload/x/a";
        let exec: Container = serde_json::from_value(json!({
            "name": "app", "image": "img", "readiness": { "exec": ["test", "-f", "/tmp/ready"] },
        }))
        .unwrap();
        assert!(crate::probe::problems(&exec).is_empty());
        let (mut slots, mut gens, mut surging) = (BTreeMap::new(), BTreeMap::new(), Surging::new());
        let (old_id, mut old) = surge_unit(false, "running");
        old.revision = Some(1);
        slots.insert(old_id, old);
        let (new_id, mut new) = surge_unit(true, "running");
        new.revision = Some(2);
        // (Started with the probe running and not yet passed: what `probe::start` gives a container with one.)
        let (probes, passed) = crate::probe::held(crate::probe::Health {
            live: true,
            ready: false,
        });
        new.probes = Some(probes);
        slots.insert(new_id, new);
        gens.insert((owner.to_string(), 0), true);
        surging.insert((owner.to_string(), 0), (Instant::now(), None));

        // The Deployment kubectl reads, over what the controller reports.
        let read = |slots: &BTreeMap<String, Slot>| -> Value {
            let units: Vec<Value> = slots
                .values()
                .filter(|slot| answers(&gens, &surging, slots, slot))
                .map(unit_status)
                .collect();
            let resource: Resource = serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Workload",
                "metadata": { "name": "a", "namespace": "x", "revision": 2 },
                "spec": {}, "status": { "containers": units },
            }))
            .unwrap();
            crate::kube::status_of("Deployment", &json!({ "spec": { "replicas": 1 } }), &resource).unwrap()
        };
        let counts = |status: &Value| {
            ["replicas", "updatedReplicas", "readyReplicas", "availableReplicas"].map(|n| status[n].as_u64().unwrap())
        };
        // Running, the probe not passed: the old copy answers, at its own revision.
        let before = read(&slots);
        assert_eq!(counts(&before), [1, 0, 1, 1], "{before}");
        assert_eq!(before["conditions"][1]["reason"], "ReplicaSetUpdated");
        // The probe passes: the new copy answers.
        passed.send_modify(|health| health.ready = true);
        let after = read(&slots);
        assert_eq!(counts(&after), [1, 1, 1, 1], "{after}");
        assert_eq!(after["conditions"][1]["reason"], "NewReplicaSetAvailable");
    }

    /// What is held once (a volume, a device, the node's network) is not held by two replicas
    /// at once: its replica is stopped first, and the note says why.
    #[test]
    fn surge_stops_first_what_holds_one_of_something() {
        let (_, plain) = surge_unit(true, "pending");
        assert_eq!(no_surge(&[&plain], true), None);
        let host = slot_of("Workload/x/a", &[], "app");
        assert!(no_surge(&[&host], true).unwrap().contains("network"));
        assert!(no_surge(&[&plain], false).unwrap().contains("network"));
        let mut device = surge_unit(true, "pending").1;
        device.devices = vec!["/dev/dri/card0".into()];
        assert!(no_surge(&[&device], true).unwrap().contains("device"));
        let mut seat = surge_unit(true, "pending").1;
        seat.seat = Some(("s".into(), false));
        assert!(no_surge(&[&seat], true).unwrap().contains("device"));
        let mut volume = surge_unit(true, "pending").1;
        let dir = crate::volumes::Dir {
            namespace: "x".into(),
            name: "v".into(),
            path: "/v".into(),
            node: "n".into(),
            encrypted: false,
        };
        volume.volumes = vec![(dir, "/data".into(), false)];
        assert!(no_surge(&[&volume], true).unwrap().contains("volume"));
        // A scratch is the replica's, shared by the generations of it.
        let mut scratch = surge_unit(true, "pending").1;
        let Run::Container(c) = &mut scratch.run else {
            unreachable!()
        };
        c.volume_mounts = serde_json::from_value(json!([{ "scratch": "work", "path": "/work" }])).unwrap();
        assert!(no_surge(&[&scratch], true).unwrap().contains("scratch"));
        let mut exec = surge_unit(true, "pending").1;
        exec.run = Run::Exec(serde_json::from_value(json!({ "name": "x", "command": ["true"] })).unwrap());
        assert!(no_surge(&[&exec], true).unwrap().contains("container"));
    }

    /// A node with no room for the new replica beside the old stops the old first.
    #[test]
    fn surge_needs_room_on_the_node() {
        let asking = |cpu: f64, memory: f64| {
            let mut slot = surge_unit(false, "running").1;
            let Run::Container(c) = &mut slot.run else {
                unreachable!()
            };
            c.resources = serde_json::from_value(json!({ "cpu": cpu.to_string(), "memory": memory.to_string() })).ok();
            assert!(c.resources.is_some());
            slot
        };
        let mut slots = BTreeMap::new();
        slots.insert("a".to_string(), asking(1.0, 4e9));
        // 2 CPUs and 8 GB: another replica like it fits; with 6 GB it does not, nor with 1 CPU.
        let new = asking(1.0, 4e9);
        assert_eq!(no_room((2.0, 8e9), &slots, &[&new]), None);
        assert!(no_room((2.0, 6e9), &slots, &[&new]).unwrap().contains("memory"));
        assert!(no_room((1.0, 8e9), &slots, &[&new]).unwrap().contains("CPU"));
        // A replica that asks for nothing is never held back for room.
        assert_eq!(no_room((0.5, 1e6), &slots, &[&surge_unit(true, "pending").1]), None);
    }

    /// A kithd started again in the middle of an update finds both generations of a replica running
    /// and does not know which began the update: the one that is wanted as it runs is the new one
    /// (or the second, where neither is), and the other is held until that answers: it is the
    /// replica's only answer meanwhile. (The reconcile pass takes these two as given.)
    #[test]
    fn surge_after_a_restart_holds_the_old_generation() {
        let owner = "Workload/x/a";
        let mut wanted = BTreeMap::new();
        let (id_a, a) = surge_unit(false, "pending");
        let (id_b, b) = surge_unit(true, "pending");
        let (mark_a, mark_b) = (mark(&a), mark(&b));
        wanted.insert(id_a.clone(), a);
        wanted.insert(id_b.clone(), b);
        let adopted = |a: &str, b: &str| BTreeMap::from([(id_a.clone(), a.to_string()), (id_b.clone(), b.to_string())]);
        // The first update: the original is the old one, the second generation what is wanted.
        let no = BTreeMap::new();
        assert!(adopted_gen(&adopted("v1", &mark_b), &no, &wanted, owner, 0));
        // The second: the second generation is the old one, the first what is wanted.
        assert!(!adopted_gen(&adopted(&mark_a, "v2"), &no, &wanted, owner, 0));
        // Neither is what is wanted, and no start is known: the second.
        assert!(adopted_gen(&adopted("v3", "v2"), &no, &wanted, owner, 0));
        // (Another replica is none of these: neither is wanted.)
        assert!(adopted_gen(&adopted(&mark_a, "v2"), &no, &wanted, owner, 1));
        // What is held: the units nothing wants, of a replica whose update is not over.
        let began = Instant::now();
        let surging = BTreeMap::from([((owner.to_string(), 0), (began, None))]);
        wanted.remove(&id_a);
        assert!(held(&surging, &wanted, &id_a));
        assert!(!held(&surging, &wanted, &id_b), "what is wanted is not held");
        assert!(!held(&surging, &wanted, "w_x_a_1_app") && !held(&surging, &wanted, "w_x_a_10_app"));
        assert!(!held(&BTreeMap::new(), &wanted, &id_a));
        let drained_since = BTreeMap::from([((owner.to_string(), 0), (began, Some(Instant::now() - DRAIN)))]);
        assert!(
            !held(&drained_since, &wanted, &id_a),
            "once the new one has answered a while"
        );
        let ready_now = BTreeMap::from([((owner.to_string(), 0), (began, Some(Instant::now())))]);
        assert!(held(&ready_now, &wanted, &id_a), "and while the drain goes on");
    }

    /// A held old generation is still a pod that answers: its pod is taken back (its network and
    /// rules) and kept while it is held, though no slot of it is made. (Its units are named
    /// `{pod}_{unit}`, and a unit name has no `_`.)
    #[test]
    fn surge_after_a_restart_adopts_and_keeps_the_pod_it_holds() {
        let owner = "Workload/x/a";
        let (id_a, _) = surge_unit(false, "pending");
        let (id_b, b) = surge_unit(true, "pending");
        assert_eq!(pod_of_unit(&id_a), pod_of(owner, 0));
        assert_eq!(pod_of_unit(&id_b), pod_id(owner, 0, true));
        let wanted = BTreeMap::from([(id_b.clone(), b)]);
        let ids = [id_a.as_str(), id_b.as_str(), "w_x_a_1_app"];
        let began = Instant::now();
        let surging = BTreeMap::from([((owner.to_string(), 0), (began, None))]);
        assert_eq!(held_pods(ids, &surging, &wanted), BTreeSet::from([pod_of(owner, 0)]));
        let drained_since = BTreeMap::from([((owner.to_string(), 0), (began, Some(Instant::now() - DRAIN)))]);
        assert!(
            held_pods(ids, &drained_since, &wanted).is_empty(),
            "let go once drained"
        );
        assert!(
            held_pods(ids, &BTreeMap::new(), &wanted).is_empty(),
            "none held with no update"
        );
    }

    /// An adopted unit is taken by its slot only as it ran; one with another mark that could not be
    /// stopped (it is still in `adopted`) holds its slot, so the same unit id is not started over its
    /// cgroup; and a stop that failed is tried again only after STOP_RETRY.
    #[test]
    fn a_stuck_adopted_unit_holds_its_slot_and_is_retried_in_time() {
        assert_eq!(taken_back(None, "m"), Taken::Free);
        assert_eq!(taken_back(Some("m"), "m"), Taken::Take);
        assert_eq!(taken_back(Some("old"), "m"), Taken::Stuck);
        assert!(!retry_due(Some(Instant::now())));
        assert!(retry_due(Some(Instant::now() - STOP_RETRY)));
        assert!(retry_due(None));
    }

    /// A kithd started again that finds one generation of a replica running as it is no longer
    /// wanted starts the other beside it (the old keeps answering) where a rolling update could; and
    /// finds one that is as wanted left alone.
    #[test]
    fn surge_after_a_restart_with_one_generation_changed_starts_the_other_beside_it() {
        let owner = "Workload/x/a";
        let rolled = |b: bool| {
            let (id, mut slot) = surge_unit(b, "pending");
            slot.rolling = true;
            (id, slot)
        };
        let (id_a, a) = rolled(false);
        let (id_b, b) = rolled(true);
        let (mark_a, mark_b) = (mark(&a), mark(&b));
        let mut wanted = BTreeMap::from([(id_a.clone(), a), (id_b.clone(), b)]);
        let no = BTreeMap::new();
        let after = |wanted: &BTreeMap<String, Slot>, ran: &str, was: &str, root: bool| {
            after_restart(
                &BTreeMap::from([(ran.to_string(), was.to_string())]),
                &no,
                wanted,
                owner,
                0,
                root,
            )
        };
        // As wanted: left alone, whichever generation it is.
        assert_eq!(after(&wanted, &id_a, &mark_a, true), (false, false));
        assert_eq!(after(&wanted, &id_b, &mark_b, true), (true, false));
        // Not as wanted: the other generation is wanted, the one running held.
        assert_eq!(after(&wanted, &id_a, "v1", true), (true, true));
        assert_eq!(after(&wanted, &id_b, "v1", true), (false, true));
        // Where it could not run twice (not root: no pod of its own), it is stopped first as ever.
        assert_eq!(after(&wanted, &id_a, "v1", false), (false, false));
        // A Recreate Workload is not surged.
        for slot in wanted.values_mut() {
            slot.rolling = false;
        }
        assert_eq!(after(&wanted, &id_a, "v1", true), (false, false));
    }

    /// With neither generation as wanted, the older process is the old generation: the second is not
    /// always the new one (on every even update the first is).
    #[test]
    fn surge_after_a_restart_tells_the_old_generation_by_when_it_started() {
        let owner = "Workload/x/a";
        let (id_a, a) = surge_unit(false, "pending");
        let (id_b, b) = surge_unit(true, "pending");
        let wanted = BTreeMap::from([(id_a.clone(), a), (id_b.clone(), b)]);
        let marks = BTreeMap::from([(id_a.clone(), "v2".to_string()), (id_b.clone(), "v3".to_string())]);
        let starts = |a: u64, b: u64| BTreeMap::from([(id_a.clone(), a), (id_b.clone(), b)]);
        assert!(
            adopted_gen(&marks, &starts(100, 200), &wanted, owner, 0),
            "the second is newer"
        );
        assert!(
            !adopted_gen(&marks, &starts(300, 200), &wanted, owner, 0),
            "the first is newer"
        );
        assert!(
            adopted_gen(&marks, &starts(100, 100), &wanted, owner, 0),
            "no telling: the second"
        );
        // The time is the 22nd field of /proc/PID/stat, after a name that may hold spaces and parentheses.
        let stat = "42 (a b) c) S 1 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 100 18446744073709551615";
        assert_eq!(starttime_of(stat), Some(987654));
        assert_eq!(starttime_of("garbage"), None);
        let own = std::fs::read_to_string("/proc/self/stat").unwrap();
        assert!(starttime_of(&own).is_some_and(|t| t > 0));
    }

    /// What the status says of a replica mid-update: why it was stopped first, and, once its
    /// replacement has not answered for a while, the replacement's own words (the old keeps answering).
    #[test]
    fn surge_says_why_it_stopped_first_and_what_the_new_one_lacks() {
        let owner = "Workload/x/a";
        let (id_old, old) = surge_unit(false, "running");
        let (id_new, mut new) = surge_unit(true, "pending");
        new.message = Some("pulling img: no route to host".into());
        let slots = BTreeMap::from([(id_old, old), (id_new, new)]);
        let (gens, long_ago) = (
            BTreeMap::from([((owner.to_string(), 0), true)]),
            Instant::now() - SLOW * 2,
        );
        let says = |surging: &BTreeMap<(String, u32), (Instant, Option<Instant>)>, stopped: Option<&(u32, String)>| {
            update_says(&gens, surging, &slots, owner, stopped)
        };
        // Just begun: nothing to say yet.
        let fresh = BTreeMap::from([((owner.to_string(), 0), (Instant::now(), None))]);
        assert!(says(&fresh, None).is_empty());
        // Not ready after a while: what it is, in its own words.
        let slow = BTreeMap::from([((owner.to_string(), 0), (long_ago, None))]);
        let said = says(&slow, None);
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].0, 0);
        assert!(
            said[0].1.contains("no route to host") && said[0].1.contains("still answers"),
            "{said:?}"
        );
        // Ready (and draining): all is well.
        let ready = BTreeMap::from([((owner.to_string(), 0), (long_ago, Some(Instant::now())))]);
        assert!(says(&ready, None).is_empty());
        // A replica stopped first says why.
        let first = (
            0,
            "rolling update: replica 0 is stopped first: it mounts a volume".to_string(),
        );
        assert_eq!(says(&BTreeMap::new(), Some(&first)), vec![first.clone()]);
    }

    /// Each generation of a pod has its own storage: its limit is its own, as it is its project, and
    /// what one writes past it does not replace the other.
    #[test]
    fn surge_counts_the_storage_of_each_generation_apart() {
        let stored = |b: bool, bytes: &str| {
            let (id, mut slot) = surge_unit(b, "running");
            let Run::Container(c) = &mut slot.run else {
                unreachable!()
            };
            c.resources = serde_json::from_value(json!({ "storage": bytes })).ok();
            assert!(c.resources.is_some());
            (id, slot)
        };
        let slots = BTreeMap::from([stored(false, "1000"), stored(true, "1000")]);
        let limits = pod_limits(&slots);
        assert_eq!(limits.len(), 2, "{limits:?}");
        assert!(limits.values().all(|limit| *limit == Some(1000)), "{limits:?}");
        assert_eq!(storage_pod(&slots["w_x_a_0_app"]), pod_of("Workload/x/a", 0));
        assert_ne!(storage_pod(&slots["w_x_a_0b_app"]), pod_of("Workload/x/a", 0));
    }

    /// A unit is taken back by the slot that would start it only when its mark is the slot's:
    /// the same for what a unit's life changes (its state, restarts, when it started), another
    /// for what it was started as (what it runs, its devices, its environment).
    #[test]
    fn adopt_by_a_mark_of_what_a_unit_was_started_as() {
        let slot = slot_of("w", &["/dev/a"], "c");
        let mut lived = slot_of("w", &["/dev/a"], "c");
        (lived.state, lived.restarts, lived.failures, lived.held) = ("running", 3, 2, true);
        assert_eq!(mark(&slot), mark(&lived));
        assert_eq!(mark(&slot).len(), 64);
        let others = [
            slot_of("w", &["/dev/a"], "d"),
            slot_of("w", &["/dev/b"], "c"),
            Slot {
                env: Ok(vec![("A".into(), "1".into())]),
                ..slot_of("w", &["/dev/a"], "c")
            },
            Slot {
                dmem: vec![("drm/0000:04:00.0/vram".into(), 1 << 28)],
                ..slot_of("w", &["/dev/a"], "c")
            },
            Slot {
                policy: RestartPolicy::Never,
                ..slot_of("w", &["/dev/a"], "c")
            },
        ];
        for other in &others {
            assert_ne!(mark(&slot), mark(other), "{:?}", other.run);
        }
    }

    /// A unit whose stop failed while processes remain is leaving: nothing with its id, or with a
    /// device node it holds, starts until it is gone. A device it does not hold is no hold. Units of
    /// one owner share its devices, so a sibling's hold is no hold for the others.
    #[test]
    fn leaving_units_hold_back_their_id_and_their_device_nodes() {
        let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
        let leaving = vec![(
            "w_a_b_0_x".to_string(),
            "Workload/a/b".to_string(),
            paths(&["/dev/dri/card0"]),
        )];
        let same_id = held_by_leaving("w_a_b_0_x", "Workload/a/b", &[], &leaving).expect("the same id is held");
        assert!(same_id.contains("still stopping"), "{same_id}");
        let same_device = held_by_leaving("w_a_b_0_y", "Workload/c/d", &paths(&["/dev/dri/card0"]), &leaving)
            .expect("a device it holds is held");
        assert!(same_device.contains("/dev/dri/card0"), "{same_device}");
        assert_eq!(
            held_by_leaving("w_a_b_0_y", "Workload/c/d", &paths(&["/dev/input/event0"]), &leaving),
            None
        );
        assert_eq!(
            held_by_leaving("w_a_b_0_y", "Workload/c/d", &paths(&["/dev/dri/card0"]), &[]),
            None
        );
        assert_eq!(
            held_by_leaving("w_a_b_1_x", "Workload/a/b", &paths(&["/dev/dri/card0"]), &leaving),
            None,
            "a sibling of the same owner shares the devices"
        );
    }

    /// A unit an earlier kithd left running has no slot and no owner: it is leaving all the same,
    /// beside the slots that are, so its id is refused to every unit, and its devices to every owner
    /// (an owner of the same name is none). One that is gone from the list holds nothing.
    #[test]
    fn left_running_units_hold_their_id_and_devices_from_every_owner() {
        let card = vec![PathBuf::from("/dev/dri/card0")];
        let left = [("w_a_b_0_x".to_string(), card.clone())];
        let mut slots = BTreeMap::from([(
            "w_c_d_0_y".to_string(),
            slot_of("Workload/c/d", &["/dev/input/event0"], "y"),
        )]);
        slots.get_mut("w_c_d_0_y").unwrap().leaving = true;
        let leaving = leaving_of(&slots, left.iter().map(|(id, devices)| (id, &devices[..])));
        assert_eq!(leaving.len(), 2, "the slot that leaves and the unit left running");
        let same_id = held_by_leaving("w_a_b_0_x", "Workload/a/b", &[], &leaving).expect("its id is held");
        assert!(same_id.contains("still stopping"), "{same_id}");
        for owner in ["Workload/a/b", "Workload/e/f"] {
            assert!(
                held_by_leaving("w_e_f_0_z", owner, &card, &leaving).is_some_and(|why| why.contains("/dev/dri/card0")),
                "its devices are held from {owner:?}"
            );
        }
        let elsewhere = [PathBuf::from("/dev/dri/card1")];
        assert_eq!(held_by_leaving("w_e_f_0_z", "Workload/e/f", &elsewhere, &leaving), None);
        let gone = leaving_of(&BTreeMap::new(), std::iter::empty());
        assert_eq!(held_by_leaving("w_a_b_0_x", "Workload/a/b", &card, &gone), None);
    }

    /// A delete retried keeps the handle while processes of the unit remain (and when it failed, so
    /// the next try waits), and drops it once they are gone, whether the cleanup then went well or not.
    #[test]
    fn a_retried_delete_keeps_the_unit_while_it_has_processes_and_drops_it_once_empty() {
        let mut stuck = BTreeMap::new();
        let busy = || Err((Some(7u8), "busy".to_string()));
        assert_eq!(kept_if_stuck("a", busy(), &mut stuck), Some(7));
        assert!(stuck.contains_key("a"), "when it failed is written down");
        assert_eq!(
            kept_if_stuck("a", busy(), &mut stuck),
            Some(7),
            "still there on the next try"
        );
        assert_eq!(
            kept_if_stuck::<u8>("a", Err((None, "cleanup".to_string())), &mut stuck),
            None
        );
        assert!(stuck.is_empty(), "empty: nothing is held, nothing waits");
        stuck.insert("a".into(), Instant::now());
        assert_eq!(kept_if_stuck::<u8>("a", Ok(()), &mut stuck), None);
        assert!(stuck.is_empty());
    }

    /// A unit that ended on its own, with processes left, is kept once they are gone: its state, exit
    /// code and restarts stay, and it is not run again. One stopped to be replaced is removed.
    #[tokio::test]
    async fn leaving_exit_is_not_run_again() {
        let id = "w_a_b_0_app";
        let mut ended = slot_of("Workload/a/b", &[], "app");
        (ended.leaving, ended.state, ended.exit_code) = (true, "exited", Some(0));
        let mut slots = BTreeMap::from([(id.to_string(), ended)]);
        stop_unit(&mut slots, id, false).await;
        let kept = slots.get(id).expect("an exit is kept");
        assert_eq!(
            (kept.state, kept.exit_code, kept.leaving, kept.start_at.is_none()),
            ("exited", Some(0), false, true),
            "kept as it ended, with nothing to start"
        );
        stop_unit(&mut slots, id, true).await;
        assert!(
            !slots.contains_key(id),
            "a replaced unit goes, and what is wanted starts afresh"
        );
    }

    /// The stop at kithd's end stops every unit, but not on a hand-over to the next kithd. (A slot
    /// that is `leaving` with no handle is the unit stand-in: a stop clears the mark, a hand-over does not.)
    #[tokio::test]
    async fn a_hand_over_stops_no_unit() {
        let mut ended = slot_of("Workload/a/b", &[], "app");
        ended.leaving = true;
        let mut slots = BTreeMap::from([("w_a_b_0_app".to_string(), ended)]);
        stop_all(&mut slots, true).await;
        assert!(slots["w_a_b_0_app"].leaving, "a hand-over leaves the unit as it is");
        stop_all(&mut slots, false).await;
        assert!(!slots["w_a_b_0_app"].leaving, "any other end stops it");
    }

    /// An input device plugged into a running container is no reason to start it over, so the device
    /// alone does not make the slot differ. Only a container that runs takes them so; a DRI node, or
    /// an input device the unit did not start with, still restarts it.
    #[test]
    fn input_devices_alone_do_not_replace_a_running_container() {
        let slot = slot_of("Workload/a/b", &["/dev/input/event0"], "app");
        let plugged = slot_of("Workload/a/b", &["/dev/input/event0", "/dev/input/event1"], "app");
        let card = slot_of("Workload/a/b", &["/dev/dri/card0"], "app");
        assert!(devices_in_place(&slot, &plugged), "a plug is taken in place");
        // One pulled and another plugged in one pass: in place while the slot still has the one it
        // started with, which is why it is kept until the new one is in (a refused plug is tried
        // again, the unit is not replaced).
        let (lost, came) = ("/dev/input/event-no-such", "/dev/input/event1");
        let swapped = slot_of("Workload/a/b", &[came], "app");
        assert!(devices_in_place(&slot_of("Workload/a/b", &[lost], "app"), &swapped));
        assert!(!devices_in_place(&slot_of("Workload/a/b", &[], "app"), &swapped));
        assert!(!devices_in_place(&slot, &card), "a DRI node is not");
        // Without a handle nothing runs: the unit is replaced, not plugged.
        assert!(
            !plugs_in_place(&slot, &plugged),
            "a unit that is not running is replaced"
        );
    }

    #[test]
    fn ids_and_backoff() {
        let prefix = id_prefix("Workload", "default", "web.v2");
        assert_eq!(unit_id(&prefix, 1, false, "app").unwrap(), "w_default_web.v2_1_app");
        assert_eq!(id_prefix("Job", "default", "web.v2"), "j_default_web.v2_");
        // (`a..b` is no name to the root part, which would never be asked to kill what it holds
        // under it: so no unit of that name is made at all.)
        for bad in ["", "a/b", "..\\x", "a_b", "a b", "a..b", "a..."] {
            let id = unit_id(&prefix, 0, false, bad);
            assert!(id.is_err(), "{bad:?}");
        }
        // And whatever is made is a name to the root part.
        for ok in ["app", "a.b", "a-b", "9"] {
            let id = unit_id(&prefix, 3, true, ok).unwrap();
            assert!(crate::root_part::label("unit id", &id).is_ok(), "{id}");
        }
        // What runs first is run until it ends well, whatever the others are; a Job's never again.
        use RestartPolicy::{Always, Never, OnFailure};
        let started_again = [(Always, false), (Always, true), (OnFailure, true), (Never, true)]
            .map(|(policy, init)| (again(&policy, init, 0, false), again(&policy, init, 1, false)));
        assert_eq!(
            started_again,
            [(true, true), (false, true), (false, true), (false, false)]
        );
        // A machine whose guest asked for a restart, though its QEMU ended well.
        let reset = [Always, OnFailure, Never].map(|policy| again(&policy, false, 0, true));
        assert_eq!(reset, [true, true, false]);
        assert!(unit_id("w_a_b_", 0, false, "..").is_err() && unit_id("w_a_b_", 0, false, "a.b").is_ok());
        assert_eq!(backoff(0), Duration::from_secs(1));
        assert_eq!(backoff(3), Duration::from_secs(8));
        assert_eq!(backoff(40), Duration::from_secs(60));
    }

    /// A container that ends is started again at once the first time, and one that keeps
    /// ending waits longer each time, up to a minute.
    #[test]
    fn the_first_restart_has_no_backoff_and_the_wait_grows() {
        let waits: Vec<u64> = [0, 1, 2, 3, 4, 40]
            .map(|failures| restart_wait(failures).as_secs())
            .into();
        assert_eq!(waits, [0, 0, 1, 2, 4, 60]);
    }

    /// A NodeWorkload that mounts a Volume, and any workload on a node alone, runs nothing and says
    /// why; one with no Volume mount is not asked; a Workload placed with its Volumes runs.
    #[test]
    fn a_node_workload_or_a_node_alone_runs_no_volumes_mount_and_says_why() {
        let node_workload = volume_gate("NodeWorkload", true, true, true);
        assert!(!node_workload.0);
        assert!(node_workload.1.unwrap().contains("NodeWorkload cannot mount volumes"));
        // (Alone: no name in a cluster, and the scheduler has put nothing anywhere.)
        let alone = volume_gate("Workload", true, false, false);
        assert!(!alone.0);
        assert!(alone.1.unwrap().contains("need a node with a name in a cluster"));
        // Not placed yet: waits, with nothing to say (the scheduler says why).
        assert_eq!(volume_gate("Workload", true, false, true), (false, None));
        assert_eq!(volume_gate("Workload", true, true, true), (true, None));
        assert_eq!(volume_gate("NodeWorkload", false, false, false), (true, None));
        assert_eq!(volume_gate("Job", false, false, true), (true, None));
    }

    /// A mount at `/etc` would hide the resolver file the runtime binds in: refused, with its own
    /// resolver file or a path under `/etc` it is not.
    #[test]
    fn a_mount_over_etc_is_refused_and_one_under_it_or_at_the_resolver_file_is_not() {
        let at = |container: &str| kith_runtime::Mount {
            host: "/h".into(),
            container: container.into(),
            read_only: false,
            give: false,
            private: false,
            part: None,
            held: None,
        };
        for over in ["/etc", "/etc/", "//etc"] {
            let why = hides_resolv(&[at("/data"), at(over)]).unwrap_or_else(|| panic!("{over}"));
            assert!(why.contains("/etc/resolv.conf"), "{why}");
        }
        assert_eq!(
            hides_resolv(&[at("/etc/app"), at("/etc/resolv.confd"), at("/data")]),
            None
        );
        // Its own resolver file, mounted after or before: the runtime binds no other there.
        assert_eq!(hides_resolv(&[at("/etc"), at("/etc/resolv.conf")]), None);
        // Before it, the file is hidden by the mount over it.
        assert!(hides_resolv(&[at("/etc/resolv.conf"), at("/etc")]).is_some());
        assert_eq!(hides_resolv(&[]), None);
    }

    /// A private scratch is given to its container's user, and any other is not; a map's files are, as
    /// they were.
    #[test]
    fn a_private_scratch_is_mounted_to_be_given_to_its_containers_user() {
        let of = |mount: Value| {
            let made = made_mount(&serde_json::from_value(mount).unwrap(), "/h".into());
            (made.container, made.read_only, made.give, made.private)
        };
        assert_eq!(
            of(json!({ "scratch": "home", "path": "/home/w", "private": true })),
            ("/home/w".into(), false, true, true)
        );
        for open in [
            json!({ "scratch": "work", "path": "/work" }),
            json!({ "scratch": "work", "path": "/work", "private": false }),
        ] {
            assert_eq!(of(open), ("/work".into(), false, false, false));
        }
        assert_eq!(
            of(json!({ "secret": "tls", "path": "/etc/tls" })),
            ("/etc/tls".into(), true, true, false)
        );
    }

    /// A mount over a directory hides the mounts made under it that come before it: the runtime
    /// binds parents first, whatever order a template lists its mounts in.
    #[test]
    fn mounts_are_bound_parents_first() {
        let at = |container: &str| kith_runtime::Mount {
            host: "/h".into(),
            container: container.into(),
            read_only: false,
            give: false,
            private: false,
            part: None,
            held: None,
        };
        let names = |mounts: &[kith_runtime::Mount]| mounts.iter().map(|m| m.container.clone()).collect::<Vec<_>>();
        // A Volume at /data/db listed before the scratch at /data.
        let mut mounts = vec![at("/data/db"), at("/data")];
        bind_order(&mut mounts);
        assert_eq!(names(&mounts), ["/data", "/data/db"]);
        // Two nested Volumes listed child first.
        let mut mounts = vec![at("/data/cache"), at("/data")];
        bind_order(&mut mounts);
        assert_eq!(names(&mounts), ["/data", "/data/cache"]);
        // Mounts at one depth keep their order, and a deeper one comes after its parent.
        let mut mounts = vec![at("/b/deep/x"), at("/b"), at("/a")];
        bind_order(&mut mounts);
        assert_eq!(names(&mounts), ["/b", "/a", "/b/deep/x"]);
        // Once sorted, a mount at the resolver file is bound after the one over its directory,
        // so nothing hides it.
        let mut mounts = vec![at("/etc/resolv.conf"), at("/etc")];
        bind_order(&mut mounts);
        assert_eq!(hides_resolv(&mounts), None);
    }

    #[test]
    fn a_node_workload_log_names_the_copies_it_has() {
        let mut resource: Resource = serde_json::from_value(serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "NodeWorkload",
            "metadata": { "name": "x", "namespace": "default" },
            "spec": { "template": { "containers": [{ "name": "run", "image": "img" }] } },
        }))
        .unwrap();
        // No scheduler (a node alone): no `nodes`, and copy 0 is the one.
        assert!(log_of(&resource, None, 0).is_ok());
        // What ran first is asked for by its name, and is not the unit meant without one.
        let mut first = resource.clone();
        first.spec["template"]["initContainers"] = serde_json::json!([{ "name": "first", "image": "img" }]);
        assert_eq!(log_of(&first, Some("first"), 0).unwrap().0, "n_default_x_0_first");
        assert_eq!(log_of(&first, None, 0).unwrap().0, "n_default_x_0_run");
        assert!(log_of(&resource, None, 1).is_err());
        // Sparse numbers: the error says which exist.
        resource.status = Some(serde_json::json!({ "nodes": { "2": "b", "1": "a" } }));
        assert!(log_of(&resource, None, 1).is_ok());
        let Err(Error::NotFound(said)) = log_of(&resource, None, 0) else {
            panic!("copy 0 found")
        };
        assert!(
            said.ends_with("has no replica 0: its copies are 1, 2; pick one with --replica"),
            "{said}"
        );
    }

    #[tokio::test]
    async fn storage_stop_waits_for_the_jobs_and_names_the_ones_left() {
        let (done, finishing) = tokio::sync::oneshot::channel::<()>();
        let (_held, hung) = tokio::sync::oneshot::channel::<()>();
        let jobs = vec![
            ("the count".to_string(), finishing.map(drop).boxed()),
            ("the removal of pod b".to_string(), hung.map(drop).boxed()),
        ];
        done.send(()).unwrap();
        let left = wait_for_storage(jobs, Duration::from_millis(50)).await;
        assert_eq!(left, ["the removal of pod b"]);
        assert!(wait_for_storage(Vec::new(), Duration::from_millis(50)).await.is_empty());
    }

    #[test]
    fn split_controller_socket_wait_leaves_the_event_loop_and_blocking_pool_free() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut unit, mut peer) = UnixStream::pair().unwrap();
            unit.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (waiting, ready) = tokio::sync::oneshot::channel();
            let (stopped, mut done) = tokio::sync::oneshot::channel();
            let controller = drive(true, move || async move {
                waiting.send(()).unwrap();
                let mut reply = [0];
                unit.read_exact(&mut reply).expect("the event loop must still answer");
                assert_eq!(reply, [1]);
                tokio::time::sleep(Duration::from_millis(1)).await;
                stopped.send(()).unwrap();
            });
            let server = async move {
                ready.await.unwrap();
                tokio::task::spawn_blocking(move || peer.write_all(&[1]))
                    .await
                    .unwrap()
                    .unwrap();
            };
            tokio::join!(controller, server);
            done.try_recv().expect("the controller must finish before shutdown");
        });
    }

    #[tokio::test]
    async fn unsplit_controller_stays_on_the_runtime_thread() {
        let here = std::thread::current().id();
        drive(false, move || async move {
            assert_eq!(std::thread::current().id(), here);
        })
        .await;
    }

    #[tokio::test]
    async fn a_root_call_in_start_runs_off_the_async_thread() {
        let here = std::thread::current().id();
        let start = move |handle| {
            assert_ne!(here, std::thread::current().id());
            Ok(handle)
        };
        let made = start_or_delete(7, start, |_| -> Result<(), Box<()>> {
            panic!("deleted a started unit")
        })
        .await;
        assert_eq!(made, Ok(7));
        let refused = start_or_delete(
            9,
            move |handle| {
                assert_ne!(here, std::thread::current().id());
                Err(Box::new((handle, "start refused".to_string())))
            },
            move |handle| {
                assert_ne!(here, std::thread::current().id());
                Err(Box::new(handle))
            },
        )
        .await;
        assert_eq!(refused, Err(("start refused".to_string(), Err(9))));
    }

    /// A container's create (a chown walk over a big volume) goes through `blocking_create`: the
    /// thread kithd's tasks run on, a current-thread runtime's only one, keeps ticking meanwhile
    /// (T-1274).
    #[test]
    fn a_create_off_the_async_thread_leaves_it_running() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ticks = rt.block_on(async {
            let ticks = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let ticking = ticks.clone();
            let ticker = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    ticking.fetch_add(1, Ordering::SeqCst);
                }
            });
            // (It goes on until the other thread has ticked ten times, or could have a thousand times over.)
            let seen = ticks.clone();
            let made = blocking_create(
                move || {
                    let began = std::time::Instant::now();
                    while seen.load(Ordering::SeqCst) < 10 && began.elapsed() < Duration::from_secs(50) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok::<_, String>(7)
                },
                |_| {},
            )
            .await;
            ticker.abort();
            assert_eq!(made, Ok(7));
            ticks.load(Ordering::SeqCst)
        });
        assert!(
            ticks >= 10,
            "the async thread ticked {ticks} times while the create waited for ten"
        );
    }

    /// A create that panics is an error the start returns, not a panic of kithd's.
    #[tokio::test]
    async fn a_create_that_panics_is_an_error() {
        let made: Result<(), String> = blocking_create(|| panic!("the chown walk broke"), |_| {}).await;
        let why = made.unwrap_err();
        assert!(
            why.contains("panicked") && why.contains("the chown walk broke"),
            "{why}"
        );
    }

    /// A stop drops the start while the create runs: what the create makes is deleted, not left
    /// made with no slot to know it (T-1274).
    #[tokio::test]
    async fn a_create_whose_start_was_dropped_is_deleted() {
        let (made, deleted) = (
            std::sync::Arc::new(AtomicBool::new(false)),
            std::sync::Arc::new(AtomicBool::new(false)),
        );
        let (made_in, deleted_in) = (made.clone(), deleted.clone());
        // (It says that it has begun, and ends once it is told to: after the start was dropped.)
        let (begins, begun) = tokio::sync::oneshot::channel();
        let (go_on, waits) = std::sync::mpsc::channel::<()>();
        let start = tokio::spawn(blocking_create(
            move || {
                begins.send(()).unwrap();
                waits.recv().unwrap();
                made_in.store(true, Ordering::SeqCst);
                Ok::<_, String>(7)
            },
            move |handle| {
                assert_eq!(handle, 7);
                deleted_in.store(true, Ordering::SeqCst);
            },
        ));
        // (Mid-create: the closure is running, its result not yet made.)
        begun.await.unwrap();
        assert!(!made.load(Ordering::SeqCst));
        start.abort();
        let _ = start.await;
        go_on.send(()).unwrap();
        for _ in 0..100 {
            if deleted.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(made.load(Ordering::SeqCst), "the create ran to its end");
        assert!(deleted.load(Ordering::SeqCst), "what it made was deleted");
    }

    /// The runtime is handed the descriptor a volume directory is held by, and the path it was
    /// taken at only as a name: the held directory is the one the path named when it was taken,
    /// whatever the path names after (T-1113).
    #[test]
    fn a_volume_dir_goes_to_the_runtime_as_its_held_descriptor() {
        use std::os::unix::fs::MetadataExt;
        let root = crate::scratch::Scratch::new("kith-held-volume");
        let (dir, away) = (root.join("data"), root.join("away"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&away).unwrap();
        let fd = std::os::fd::OwnedFd::from(std::fs::File::open(&dir).unwrap());
        let (host, held) = held_volume(crate::volumes::VolumeDir::from_parts(fd, dir.clone()));
        assert_eq!(host, dir);
        let held = held.expect("a volume dir is held by its descriptor");
        // The path is swapped for a link to somewhere else: the descriptor is still the directory.
        let before = std::fs::metadata(&dir).unwrap();
        std::fs::rename(&dir, root.join("moved")).unwrap();
        std::os::unix::fs::symlink(&away, &dir).unwrap();
        let got = std::fs::metadata(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&held.fd()))).unwrap();
        assert_eq!((got.dev(), got.ino()), (before.dev(), before.ino()));
        assert_ne!(got.ino(), std::fs::metadata(&dir).unwrap().ino());
    }

    /// A Volume made for a claim that is gone has its directory removed by its own node once no
    /// unit mounts it, and only then is the Volume deleted; one a unit mounts waits.
    #[test]
    fn a_made_volume_is_wiped_then_deleted_by_its_node() {
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: db, annotations: { kith.dev/made-for-claim: \"true\" } }
spec: { node: a, path: data, size: 1Gi }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: app }
spec: { template: { containers: [{ name: run, image: img, volumeMounts: [{ volume: db, path: /mnt }] }] } }
";
        let mut store = kith_api::store::Store::default();
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let state = crate::scratch::Scratch::new("kith-controller-wipe");
        let state = state.canonicalize().unwrap();
        let dir = crate::volumes::dir(&store, "default", "db").unwrap();
        let root = crate::volumes::host_dir(&state, &dir).unwrap();
        std::fs::write(root.held().join("file"), "x").unwrap();
        let data = state.join("volumes/default/db");
        // Not on another node, and not while a unit mounts it.
        let held = |store: &kith_api::store::Store| mounting(&crate::volumes::mounts(store, "a"));
        assert!(due(&store, "b", &held(&store)).is_empty());
        assert_eq!(held(&store), BTreeSet::from(["Volume/default/db".to_string()]));
        assert!(due(&store, "a", &held(&store)).is_empty());
        assert!(data.join("data/file").exists());
        // The unit is gone: the data goes, then the Volume.
        store.delete("Workload/default/app").unwrap();
        let dirs = due(&store, "a", &held(&store));
        assert_eq!(dirs.len(), 1);
        let keys = wipe_all(&state, dirs);
        assert!(!data.exists(), "the data is removed");
        assert_eq!(keys, ["Volume/default/db"]);
        assert!(state.join("volumes/default").exists());
        for key in keys {
            kith_store::run(&mut store, kith_store::Command::Delete { key }).unwrap();
        }
        assert!(store.get("Volume/default/db").is_none());
    }

    /// A node set to run alone goes on from its copy once no write has come back for `ALONE_AFTER`.
    #[tokio::test(start_paused = true)]
    async fn alone_start_goes_on_from_the_copy_after_thirty_seconds() {
        let began = tokio::time::Instant::now();
        let never = || async { Err::<(), String>("no leader".into()) };
        assert!(matches!(started(true, ALONE_AFTER, never).await, Start::Alone(_)));
        assert_eq!(began.elapsed(), ALONE_AFTER);
    }

    /// A leader that answers before the wait is up wins: the start is the cluster's, not alone.
    #[tokio::test(start_paused = true)]
    async fn alone_a_leader_that_answers_first_wins() {
        let began = tokio::time::Instant::now();
        let answers = || async move {
            match began.elapsed() < Duration::from_secs(10) {
                true => Err("no leader".to_string()),
                false => Ok(()),
            }
        };
        assert_eq!(started(true, ALONE_AFTER, answers).await, Start::Leader);
        assert!(began.elapsed() < ALONE_AFTER, "{:?}", began.elapsed());
    }

    /// A node that is not set to run alone waits for a write for as long as it takes.
    #[tokio::test(start_paused = true)]
    async fn alone_wait_keeps_waiting_however_long() {
        let never = || async { Err::<(), String>("no leader".into()) };
        let waited = tokio::time::timeout(Duration::from_secs(600), started(false, ALONE_AFTER, never)).await;
        assert!(waited.is_err());
    }

    /// A leader that answers ends alone even when the status write is refused every time (an old leader
    /// may not know the field): the status is tried a few times, not forever, and the node starts its Jobs.
    #[tokio::test(start_paused = true)]
    async fn alone_a_refused_status_still_ends_alone() {
        let alone = std::sync::atomic::AtomicBool::new(true);
        let tries = std::sync::atomic::AtomicUsize::new(0);
        let answers = || async { Ok::<(), String>(()) };
        let refused = || async {
            tries.fetch_add(1, Ordering::Relaxed);
            Err::<(), String>("`alone` is not a field this leader knows".into())
        };
        end_alone(&alone, answers, refused).await;
        assert!(!alone.load(Ordering::Relaxed));
        assert_eq!(tries.load(Ordering::Relaxed), ALONE_STATUS_TRIES);
    }

    /// While no leader answers, the node stays alone and writes no status.
    #[tokio::test(start_paused = true)]
    async fn alone_stays_alone_while_no_leader_answers() {
        let alone = std::sync::atomic::AtomicBool::new(true);
        let wrote = std::sync::atomic::AtomicUsize::new(0);
        let never = || async { Err::<(), String>("no leader".into()) };
        let written = || async {
            wrote.fetch_add(1, Ordering::Relaxed);
            Ok::<(), String>(())
        };
        let waited = tokio::time::timeout(Duration::from_secs(600), end_alone(&alone, never, written)).await;
        assert!(waited.is_err());
        assert!(alone.load(Ordering::Relaxed));
        assert_eq!(wrote.load(Ordering::Relaxed), 0);
    }

    /// Jobs are held while alone; Workloads and NodeWorkloads are started from the copy as before.
    #[test]
    fn alone_jobs_are_not_started_and_workloads_are() {
        assert!(held_alone("Job", true));
        assert!(!held_alone("Job", false));
        assert!(!held_alone("Workload", true));
        assert!(!held_alone("NodeWorkload", true));
    }

    /// The Node's status says the risks and since when the node ran alone, and until when.
    #[test]
    fn alone_status_says_the_risks_and_since_when() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let until = since + Duration::from_secs(90);
        let status = alone_status(since, until);
        assert_eq!(status["alone"]["since"], 1_700_000_000u64);
        assert_eq!(status["alone"]["until"], 1_700_000_090u64);
        let risks = status["alone"]["risks"].as_str().expect("the risks are said");
        for said in ["runs twice", "the old one", "Job"] {
            assert!(risks.contains(said), "{said} is not in {risks}");
        }
    }

    #[test]
    fn per_replica_mount_is_the_replicas_own_claim_and_no_other() {
        let source = "
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: db }
spec: { replicas: 2, template: { containers: [{ name: run, image: img, volumeMounts: [{ volume: data, perReplica: true, path: /d }, { volume: log, path: /l }] }] } }
";
        let resource = Resource::from_source(source).unwrap().remove(0).unwrap();
        let (template, _) = template_of(&resource).unwrap();
        let unit = Run::Container(template.containers().next().unwrap().clone());
        let dir = |name: &str| crate::volumes::Dir {
            namespace: "default".into(),
            name: name.into(),
            path: name.into(),
            node: "a".into(),
            encrypted: false,
        };
        let dirs: BTreeMap<String, _> = ["data-0", "data-1", "log"]
            .map(|name| (name.to_string(), dir(name)))
            .into();
        let names = |replica| -> Vec<(String, String)> {
            mounts_of(&unit, &dirs, replica)
                .into_iter()
                .map(|(dir, at, _)| (dir.name, at))
                .collect()
        };
        assert_eq!(names(1), [("data-1".into(), "/d".into()), ("log".into(), "/l".into())]);
        // One that has no Volume here is left out (and `lacking` keeps the replica from starting).
        assert_eq!(names(2), [("log".into(), "/l".into())]);
    }
}
