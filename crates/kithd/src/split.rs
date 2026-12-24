//! `--split`: kithd as two processes (docs/adr-privilege.md, "What is built"). The one that is
//! started is the root part: it boots, opens the state, holds the runtime, the units, the pods'
//! networks and the keys of the disk and the mesh, and does nothing but the typed requests of
//! `root_part`. The other, the serving part, is this same file started by it: it is everything that
//! reads the network, as a user of its own, confined before it reads an argument.
//!
//! What the two have between them is six socket pairs. One is the serving part's standard input:
//! by it the root part says what the node is ([`Told`]), with the other descriptors beside it, and
//! afterwards what happens ([`Event`]). The other five carry requests (`root_part::serving`).
//!
//! The root part's end kills the serving part (`PR_SET_PDEATHSIG`, set before the filter that refuses to
//! take it off); the serving part is the first process of a PID namespace and may make threads only, so
//! nothing it made is left when it ends. One that ends by itself is followed by another, and what runs goes
//! on under the root part ([`attend`]); where that cannot be, the root part ends too, and what starts kithd
//! (the keeper, systemd) starts both again.
//!
//! Nothing of the state directory moves: the serving part's files are given to its user where they
//! are ([`settle`]), at each start, once the serving part of before has ended for certain, and given
//! back when kithd is started without `--split`. That is the only way back: a node a serving part has
//! run on ([`ran`]) does not go on as one process by itself, whatever fails, for what fails may be what
//! a serving part that was taken left there to that end.

use crate::by_fd;
use crate::confine::SERVING_ID;
use crate::root_part::more::{self, More, Said};
use crate::root_part::{Holding, Proto};
use nix::sys::signal::Signal;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The hidden argument the serving part is started with.
const SERVING: &str = "serving-part";
/// How long the serving part has to say that it is confined.
const READY: Duration = Duration::from_secs(60);
/// The most a message of the first socket is.
const MOST: usize = 256 * 1024;
/// How long the serving part has to take one event before it is ended for not reading.
const TAKEN: Duration = Duration::from_secs(10);
/// How long the serving part has to stop once it is told to; past it, it is killed. (Whether the
/// machine goes off is not for the part that is not trusted to say.)
const STOPPED: Duration = Duration::from_secs(120);
/// How often the units are asked whether they ended, besides when a child of this process did.
const LOOK: Duration = Duration::from_secs(1);
/// How often the tables of the pods are looked at.
const GUARD: Duration = Duration::from_secs(60);

/// What this kithd does not do with `--split`: each needs root in the part that reads the network
/// still. Said at the start and where one of them is asked for.
pub const NOT_YET: &str = "--mdns, netboot, the house's address, exits, seats, Volumes that are shared, encrypted, backed up, copied, or read and written through the API, second disks, VMs, git Sources, a Workload's Identity, `kith run`, joining with --roaming, encrypting a node that runs, and adding a FIDO2 key";

/// What a serving part says of a thing the root part does not do for it.
pub fn lacks(what: &str) -> String {
    format!("{what}: not on a node started with --split (take the flag away to have it here)")
}

/// What the root part tells the serving part of the node, once.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Told {
    /// kithd's arguments, as they came to be (a node's config is among them).
    pub words: Vec<String>,
    pub state: PathBuf,
    /// kithd is the machine's first process.
    pub first: bool,
    /// The node's address is its DHCP lease's (`leases`), and none it was told.
    pub follows_lease: bool,
    /// This node's range of IPv4 Service addresses, as chosen, if it has one.
    pub services: Option<String>,
    /// The bounding set the root part cut itself to, if it did.
    pub cut: Option<u64>,
    /// The cgroups of the containers have the dmem controller.
    pub dmem: bool,
    /// The pods' storage limits are held as they write.
    pub held: bool,
    /// Why no container can run, where none can.
    pub no_runtime: Option<String>,
    /// What the kernel's modules came to at boot, for the Node's status.
    pub modules: serde_json::Value,
    /// The system this kithd is of is on trial (`os::on_trial`), until [`Event::Good`].
    pub trial: bool,
    /// The version of kith OS this node runs and the slot it runs from (`update::system`).
    pub system: Option<(String, char)>,
    /// The id of the encrypted state's lock record, whose keeper is in the root part.
    pub lock: Option<String>,
}

/// What the root part tells of as it happens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// The main process of a unit ended.
    Ended { id: String, pid: i32, code: i32 },
    /// A program entered with ended.
    Left { token: u64, code: Result<i32, String> },
    /// kithd is told to stop; `off`: the machine is to power off.
    Stop { off: bool },
    /// The system is on trial no more.
    Good,
    /// Where the time may be asked: what the network and the node's config say of it now.
    Times(crate::clock::Sources),
    /// The DHCP leases of the node's cards now.
    Leases(Vec<crate::init::Lease>),
}

// ---- What both parts ask ----

static TOLD: OnceLock<Told> = OnceLock::new();

/// What the root part told, in the serving part; none in every other kithd.
pub fn told() -> Option<&'static Told> {
    TOLD.get()
}

/// Whether this process is the serving part.
pub fn serving() -> bool {
    told().is_some()
}

/// Whether the node is run as root: by this process, or by the root part of this one.
pub fn root() -> bool {
    serving() || nix::unistd::getuid().is_root()
}

/// The file `/proc/NAME` of the node, as this process sees it: the serving part's `/proc` has
/// processes alone, and it is shown these few files beside it.
pub fn proc(name: &str) -> PathBuf {
    // (What `/proc/net` has is of a process's network, which both parts share, and is in its own
    // directory: the kernel makes no mount of one of these files.)
    let of = match (serving(), name.starts_with("net/")) {
        (false, _) => "/proc",
        (true, true) => "/proc/self",
        (true, false) => NODE_PROC,
    };
    Path::new(of).join(name)
}

const NODE_PROC: &str = "/node/proc";
/// The files of the node's `/proc` the serving part is shown: what the node has and does (its
/// status), and two settings of its network.
const SHOWN: [&str; 7] = [
    "stat",
    "meminfo",
    "diskstats",
    "loadavg",
    "sys/kernel/hostname",
    "sys/net/ipv6/bindv6only",
    "sys/net/ipv6/conf/all/forwarding",
];

/// The address the network gave this machine.
pub fn address() -> Option<std::net::Ipv4Addr> {
    match serving() {
        false => crate::init::address(),
        true => match more::ask(More::Address, Vec::new()) {
            Ok((Said::Address(address), _)) => address,
            _ => None,
        },
    }
}

type Leases = tokio::sync::watch::Sender<Vec<crate::init::Lease>>;
/// The leases as the root part last told them.
static LEASES: std::sync::LazyLock<Leases> = std::sync::LazyLock::new(|| tokio::sync::watch::channel(Vec::new()).0);

fn heard_leases(live: Vec<crate::init::Lease>) {
    LEASES.send_if_modified(|last| std::mem::replace(last, live.clone()) != live);
}

/// The DHCP leases of the node's cards (`init::leases`), and each change of them.
pub fn leases() -> tokio::sync::watch::Receiver<Vec<crate::init::Lease>> {
    leases_of(serving())
}

fn leases_of(serving: bool) -> tokio::sync::watch::Receiver<Vec<crate::init::Lease>> {
    match serving {
        false => crate::init::leases(),
        true => LEASES.subscribe(),
    }
}

/// The leases told to the serving part, now and at each change, for as long as it hears them.
async fn pass_leases(
    mut leases: tokio::sync::watch::Receiver<Vec<crate::init::Lease>>,
    tell: std::sync::mpsc::Sender<Event>,
) {
    loop {
        let live = leases.borrow_and_update().clone();
        if tell.send(Event::Leases(live)).is_err() || leases.changed().await.is_err() {
            return;
        }
    }
}

/// `init::awaiting_boot_lease` of the node. With a root part of its own the leases it had when it said so are
/// in [`leases`] when this returns: a card that is waited for no more is not one without a lease. (Asked off
/// the thread that serves: the root part may have another request in hand.)
pub async fn awaiting_boot_lease() -> bool {
    if !serving() {
        return crate::init::awaiting_boot_lease();
    }
    match tokio::task::spawn_blocking(|| more::ask(More::Leases, Vec::new())).await {
        Ok(Ok((Said::Leases { asking, live }, _))) => {
            heard_leases(live);
            asking
        }
        // (Not known: asked again in a second.)
        _ => true,
    }
}

/// A listener on `at` taken from the root part, where this process may not have the port itself.
pub fn low(at: std::net::SocketAddr, proto: Proto) -> Option<std::io::Result<OwnedFd>> {
    (serving() && (1..1024).contains(&at.port())).then(|| more::open(at, proto))
}

/// A tcp listener on `at`, not blocking, from the root part where only root may have the port.
pub fn tcp(at: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    if let Some(listener) = low(at, Proto::Tcp) {
        return tokio::net::TcpListener::from_std(listener?.into());
    }
    // (As tokio's own `bind` makes one, with its line of 1024 waiting connections.)
    let socket = match at.is_ipv4() {
        true => tokio::net::TcpSocket::new_v4()?,
        false => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(at)?;
    socket.listen(1024)
}

/// A tcp listener on `at` made by this process, not blocking, to hand on.
pub fn tcp_here(at: std::net::SocketAddr) -> std::io::Result<OwnedFd> {
    use nix::sys::socket::{Backlog, listen};
    let listener = std::net::TcpListener::bind(at)?;
    // (std's line is 128. A number over the C library's own most is refused here, and musl's is 128: then
    // as long as the kernel lets it be.)
    listen(&listener, Backlog::new(1024).unwrap_or(Backlog::MAXALLOWABLE))?;
    listener.set_nonblocking(true)?;
    Ok(listener.into())
}

// ---- The serving part that was before ----

/// The file that says a serving part has run on this state directory, and which processes the last two
/// parts were. In `os/`, which is root's alone: the serving part can neither write it nor take it away.
const RAN: &str = "os/serving-part";

/// Whether a serving part has run on this state: its files are then what a process that reads the
/// network left there, and are not for root to serve from until an operator says so, by taking
/// `--split` away. ([`RAN`] says it, and so does the mark on `pki`: one of the first kithds that split
/// left that alone.)
///
/// A sixth word, `back`, says that root began to take the files back: until that is done, what is root's
/// among the serving part's files may be one of them.
pub fn ran(state: &Path) -> bool {
    match std::fs::read_to_string(state.join(RAN)) {
        Err(e) => e.kind() != std::io::ErrorKind::NotFound || marked(state),
        // (Written before the first one is started: with none yet.)
        Ok(text) => text.split_whitespace().nth(3) != Some("0"),
    }
}

/// The mark [`settle`] leaves for a serving part, taken off last when the files are root's again: the
/// sticky bit of `pki`. (Every start of kithd sets the mode of the state directory itself.)
fn marked(state: &Path) -> bool {
    std::fs::symlink_metadata(state.join("pki")).is_ok_and(|pki| pki.is_dir() && pki.mode() & 0o1000 != 0)
}

/// Whether root began to take a serving part's files back and did not finish.
fn taking_back(state: &Path) -> bool {
    std::fs::read_to_string(state.join(RAN)).is_ok_and(|text| text.split_whitespace().nth(5) == Some("back"))
}

/// Before the first start of a serving part on this state: written down that its files may be given,
/// so that they are taken back however far that comes.
pub fn begins(state: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(state.join(RAN)).is_ok() {
        return Ok(());
    }
    let top = Place {
        dir: by_fd::open(state).map_err(|e| format!("{}: {e}", state.display()))?,
        path: state.to_path_buf(),
    };
    let os = directory(&top, &top, "os", &Real, &|owner| owner != SERVING_ID)?;
    by_fd::mode(&os, 0o700).map_err(top.failed("os"))?;
    write_ran(state, None)
}

/// Writes down that a serving part is about to run here, and once it does, which process it is.
fn write_ran(state: &Path, serving: Option<u32>) -> Result<(), String> {
    // (One that ended already is written too: that there was one is what is read.)
    let of = |pid: u32| format!("{pid} {}", process(pid as i32).unwrap_or(0));
    let text = format!(
        "{} {} {}\n",
        boot(),
        of(std::process::id()),
        serving.map_or_else(|| "0 0".into(), of)
    );
    let at = state.join(RAN);
    crate::pki::write_whole(&at, text.as_bytes()).map_err(|e| format!("{}: {e}", at.display()))
}

/// This run of the machine: a process id written in another is nobody's.
pub(crate) fn boot() -> String {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_else(|_| "-".into());
    id.trim().to_string()
}

/// When the process `pid` started, while anything of it runs. (A process whose first thread ended is
/// a zombie to look at while its others go on.)
fn process(pid: i32) -> Option<u64> {
    let start = kith_runtime::started(nix::unistd::Pid::from_raw(pid))?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let over = stat
        .rsplit_once(") ")
        .is_some_and(|(_, rest)| rest.starts_with(['Z', 'X']));
    let threads = || std::fs::read_dir(format!("/proc/{pid}/task")).map_or(0, |tasks| tasks.count());
    (!over || threads() > 1).then_some(start)
}

/// The processes [`RAN`] tells of that are of this run of the machine: the root part and its serving
/// part, each with when it started.
fn parts(state: &Path) -> [Option<(i32, u64)>; 2] {
    let text = std::fs::read_to_string(state.join(RAN)).unwrap_or_default();
    let words: Vec<&str> = text.split_whitespace().collect();
    let [of, root, root_start, serving, serving_start] = words[..] else {
        return [None; 2];
    };
    let part = |pid: &str, start: &str| {
        let (pid, start) = (pid.parse().ok()?, start.parse().ok()?);
        (of == boot() && pid > 1).then_some((pid, start))
    };
    [part(root, root_start), part(serving, serving_start)]
}

/// An error while another root part runs on this state: one started beside it by mistake must not take
/// the files of its serving part back, nor end it. Asked before anything of the directory is changed.
pub fn alone(state: &Path) -> Result<(), String> {
    match parts(state)[0] {
        Some((pid, start)) if pid as u32 != std::process::id() && process(pid) == Some(start) => {
            Err(format!("kithd runs on {} already, as process {pid}", state.display()))
        }
        _ => Ok(()),
    }
}

/// The serving part of before ended, if any of it still runs: nothing of its files is looked at while
/// it can still change them. It is the first process of a PID namespace, so with it ends whatever it made.
fn end_last(state: &Path) -> Result<(), String> {
    let Some((pid, start)) = parts(state)[1] else {
        return Ok(());
    };
    let until = Instant::now() + Duration::from_secs(10);
    while process(pid) == Some(start) {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), Signal::SIGKILL);
        if Instant::now() > until {
            return Err(format!("the serving part of before (process {pid}) does not end"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

// ---- Whose files are whose ----

/// Whether `name`, right under the state directory, is the serving part's: the store and Raft, what
/// a worker has in their place, the audit log, the units' output, and what the node serves to others.
fn serving_owns(name: &str) -> bool {
    let whole = ["raft", "logs", "blobs", "sources", "pki"];
    let begins = [
        "audit.log",
        "store.json",
        "view.json",
        "published.",
        "published-lease.",
        "policy.",
        "continuity.",
        "clock.json",
    ];
    whole.contains(&name) || begins.iter().any(|begin| name.starts_with(begin))
}

/// The files of `pki` that stay root's: the private keys of the mesh and of the people's device,
/// and what they are replaced through.
fn root_keeps(name: &str) -> bool {
    let begins = ["mesh.key", "mesh.next", "mesh.new", "people.key", "people.new"];
    begins.contains(&name)
}

/// The directories of root's under the state directory: made before the serving part runs, so that
/// none of the names is free for it, and for root alone.
const ROOTS: [&str; 12] = [
    "volumes",
    "pods",
    "replicas",
    "gone",
    "encrypted",
    "volume-keys",
    "volume-copies",
    "vm-images",
    "disks",
    "seats",
    "remote",
    "os",
];

/// Whether `name`, right under the state directory, is one kithd keeps something of its own by.
pub fn kithds(name: &str) -> bool {
    let whole = ["runtime", "image-keys", "backup-pieces", "os-update.json"];
    let begins = ["os-release-", "volume-gone", "volume-keys", "store.", "view."];
    serving_owns(name) || ROOTS.contains(&name) || whole.contains(&name) || begins.iter().any(|b| name.starts_with(b))
}

/// The files right under the state directory that root's part reads and trusts, and may have none of
/// (`update.rs`, `os.rs`): each with what says as much as none. They are made too, so that the names are taken,
/// and stay taken for as long as a serving part runs ([`let_go`]): whose a file is says nothing there of who put
/// it at its name, for a container that is the node's root writes its log, which the serving part may move.
const SAY_NOTHING: [(&str, &str); 7] = [
    ("os-release-keys", "# none kept yet\n"),
    ("os-release-keys.next", "# none waits\n"),
    ("os-release-keys.before", "# none before\n"),
    ("os-release-floor", "0\n"),
    ("os-release-signed-a", "none kept yet\n"),
    ("os-release-signed-b", "none kept yet\n"),
    ("os-update.json", "{}\n"),
];

/// What root's own file at `path` says is over: it is removed; or, where the serving part could take its name
/// then, it stays and says as much as none does.
pub fn let_go(path: &Path) -> std::io::Result<()> {
    let nothing = SAY_NOTHING
        .iter()
        .find(|(name, _)| path.file_name().and_then(|its| its.to_str()) == Some(*name));
    match nothing {
        Some((_, nothing)) if beside_others(path) => write_own(path, nothing.as_bytes()),
        _ => std::fs::remove_file(path),
    }
}

/// `bytes` into root's own file at `path`, right under the state directory, whole or not at all
/// (`pki::write_whole`). Where the serving part makes files beside it, what is written first is in a directory
/// of root's: a directory at that name beside it would keep the floor from rising, or a key that was handed
/// over from being let go.
pub fn write_own(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    match beside_others(path) {
        true => write_by_roots(path, bytes),
        false => crate::pki::write_whole(path, bytes),
    }
}

/// [`write_own`], by way of `os`, whoever may make files beside `path`.
fn write_by_roots(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let (Some(state), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(std::io::Error::other("no file of the state directory"));
    };
    let mut new = name.to_os_string();
    new.push(".new");
    // (`os` is one of [`ROOTS`].)
    let new = state.join("os").join(new);
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&new, path)?;
    kith_api::sync_parent(path)
}

/// Whether a file is root's own (kithd's, where it is not root): nobody else can have written what is in
/// it. Who made it is not enough to ask: the serving part may move or link into a directory of its own what
/// it did not make and may write, a container's log or the images' lock.
fn roots_own(meta: &std::fs::Metadata) -> bool {
    meta.is_file() && meta.uid() == nix::unistd::geteuid().as_raw() && meta.mode() & 0o022 == 0
}

/// Whether somebody else may make files beside `path`, as the serving part may in the state directory and
/// in `pki`. Where nobody may, whoever put a file there may put any.
fn beside_others(path: &Path) -> bool {
    let dir = path.parent().and_then(|dir| std::fs::metadata(dir).ok());
    dir.is_some_and(|dir| dir.mode() & 0o022 != 0)
}

/// Whether what is at `path` may have been put there or written by a serving part, so that the root part
/// does not take it for a file of its own.
pub fn planted(path: &Path) -> bool {
    beside_others(path) && std::fs::symlink_metadata(path).is_ok_and(|meta| !roots_own(&meta))
}

/// The text of root's own file at `path`: [`open_own`].
pub fn read_own(path: &Path) -> std::io::Result<String> {
    open_own(path).and_then(std::io::read_to_string)
}

/// Root's own file at `path`, to read: an error for one that is [`planted`], or that has another name. What is
/// asked is the file that is read, and no link is followed to it.
pub fn open_own(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    if !beside_others(path) {
        return File::open(path);
    }
    let flags = nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits())
        .open(path)?;
    let meta = file.metadata()?;
    match roots_own(&meta) && meta.nlink() == 1 {
        true => Ok(file),
        false => Err(std::io::Error::other(format!(
            "{} is not root's alone (root's own, for nobody else to write, with no other name): kithd's serving part may have put it there. `find {} -samefile {}` lists its names. If it is this node's, put a copy that root made in its place; else take it away",
            path.display(),
            path.ancestors().nth(2).unwrap_or(path).display(),
            path.display()
        ))),
    }
}

/// The state directory made ready for a serving part with the user and group `to`, or for a kithd
/// that is one process again (`None`). The serving part of before is ended first. What is given is a
/// file of one name or a directory, and no link is followed: each directory is gone into by the
/// descriptor of the one above it, and given by its own. What a serving part that was taken left under
/// a name of root's, or in the place of a directory of its own, is moved aside, and a link it made is
/// removed: nothing it leaves keeps the next start from its work. A link of root's own is the operator's,
/// and an error where a directory has to be ([`directory`]).
///
/// Only root may; elsewhere, and on a state directory no serving part ever had, it does nothing.
pub fn settle(state: &Path, to: Option<u32>) -> Result<(), String> {
    end_last(state)?;
    settle_with(state, to, &Real)
}

/// Who may own what, as [`settle`] asks it (a test is not root, and gives nothing away). Of what is
/// open, never by its name: a link's own, where it is one.
trait Owners {
    fn of(&self, at: &File) -> std::io::Result<u32>;
    fn give(&self, at: &File, user: u32) -> std::io::Result<()>;
    /// What is at `at` stays whose it is, and is of the group `group` too.
    fn share(&self, at: &File, group: u32) -> std::io::Result<()>;
    /// What is at `at` made root's, with `group` as its group.
    fn keep(&self, at: &File, group: u32) -> std::io::Result<()>;
    /// Whose what is right now not given: root's.
    fn root(&self) -> u32 {
        0
    }
}

struct Real;

impl Owners for Real {
    fn of(&self, at: &File) -> std::io::Result<u32> {
        Ok(at.metadata()?.uid())
    }
    fn give(&self, at: &File, user: u32) -> std::io::Result<()> {
        by_fd::own(at, Some(user), Some(user))
    }
    fn share(&self, at: &File, group: u32) -> std::io::Result<()> {
        by_fd::own(at, None, Some(group))
    }
    fn keep(&self, at: &File, group: u32) -> std::io::Result<()> {
        by_fd::own(at, Some(0), Some(group))
    }
}

/// A directory that is open, and the path it is told of by (which nothing is looked up with).
struct Place {
    dir: File,
    path: PathBuf,
}

impl Place {
    fn failed(&self, name: impl AsRef<Path>) -> impl Fn(std::io::Error) -> String {
        let path = self.path.join(name);
        move |e| format!("{}: {e}", path.display())
    }

    /// What has the name in it now, if anything has.
    fn at(&self, name: impl AsRef<std::ffi::OsStr>) -> Result<Option<File>, String> {
        match by_fd::at(&self.dir, name.as_ref()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(self.failed(name.as_ref())(e)),
            Ok(there) => Ok(Some(there)),
        }
    }
}

/// What a settle of the files knows before it begins.
#[derive(Clone, Copy)]
struct Now {
    /// Whose the serving part's files are to be.
    user: u32,
    /// A serving part has run here.
    ran: bool,
    /// They are being taken back by root, or that was begun: root's files among them are not strange.
    back: bool,
}

fn settle_with(state: &Path, to: Option<u32>, owners: &dyn Owners) -> Result<(), String> {
    let top = Place {
        dir: by_fd::open(state).map_err(|e| format!("{}: {e}", state.display()))?,
        path: state.to_path_buf(),
    };
    if to.is_none() && !marked(state) && std::fs::symlink_metadata(state.join(RAN)).is_err() {
        return Ok(());
    }
    let now = Now {
        user: to.unwrap_or(owners.root()),
        // (Before there was any, nothing here is a serving part's doing.)
        ran: ran(state),
        back: to.is_none() || taking_back(state),
    };
    let (user, ran) = (now.user, now.ran);
    if to.is_none()
        && ran
        && !taking_back(state)
        && let Ok(text) = std::fs::read_to_string(state.join(RAN))
        && text.split_whitespace().count() == 5
    {
        crate::pki::write_whole(&state.join(RAN), format!("{} back\n", text.trim_end()).as_bytes())
            .map_err(top.failed(RAN))?;
    }
    if to.is_some() {
        for name in ROOTS.into_iter().chain(["runtime"]) {
            // (One of root's, or not one yet: a name the serving part of before planted.)
            let dir = directory(&top, &top, name, owners, &|owner| owner != SERVING_ID)?;
            if name != "runtime" {
                by_fd::mode(&dir, 0o700).map_err(top.failed(name))?;
            }
        }
        for name in ["pki", "logs", "blobs"] {
            directory(&top, &top, name, owners, &|_| true)?;
        }
        // (Not made where there is none: one that is there, empty too, says that this node had a store, and
        // it is not let into a cluster as a new one. The serving part makes its own.)
        if top.at("raft")?.is_some() {
            directory(&top, &top, "raft", owners, &|_| true)?;
        }
    }
    for name in by_fd::names(&top.dir).map_err(top.failed(""))? {
        let told = name.to_string_lossy();
        // (What the last serving part says it ran under is not believed by a kithd that is root: with no record,
        // what a policy may refuse is stopped, `controller::before`.)
        if to.is_none()
            && told.starts_with("policy.")
            && by_fd::within(&top.dir, &name).and_then(std::fs::remove_file).is_ok()
        {
            continue;
        }
        if serving_owns(&told) {
            give(&top, &top, &name, now, owners, &|within| {
                told == "pki" && root_keeps(within)
            })?;
        } else if let Some(there) = top.at(&name)? {
            keep_or_aside(&top, &top, &name, &there, owners, ran)?;
        }
    }
    // (A container's log is its user's, who may open it by name: the serving part, which opens it for
    // the next run and cuts it, has it by its group, as the runtime gives those made from now on.)
    if let Some(user) = to {
        let logs = Place {
            dir: by_fd::dir(&top.dir, "logs").map_err(top.failed("logs"))?,
            path: state.join("logs"),
        };
        for name in by_fd::names(&logs.dir).map_err(logs.failed(""))? {
            let Some(log) = logs.at(&name)? else { continue };
            let meta = log.metadata().map_err(logs.failed(&name))?;
            let owner = owners.of(&log).map_err(logs.failed(&name))?;
            if meta.is_file() && meta.nlink() == 1 && owner != user && !stays_roots(&meta, owner, true, now, owners) {
                owners.share(&log, user).map_err(logs.failed(&name))?;
                by_fd::mode(&log, (meta.mode() & 0o777) | 0o060).map_err(logs.failed(&name))?;
            }
        }
    }
    for (name, nothing) in SAY_NOTHING {
        let path = state.join(name);
        let there = std::fs::symlink_metadata(&path).is_ok();
        if to.is_some() && !there {
            // (What a serving part left beside it keeps nothing from being written, before it may too.)
            write_by_roots(&path, nothing.as_bytes()).map_err(top.failed(name))?;
        }
        // (A kithd that is one process has the file, or none, as before.)
        if to.is_none() && std::fs::read_to_string(&path).is_ok_and(|text| text == nothing) {
            std::fs::remove_file(&path).map_err(top.failed(name))?;
        }
    }
    let runtime = top.at("runtime")?.map(|dir| Place {
        dir,
        path: state.join("runtime"),
    });
    if let Some(runtime) = &runtime {
        for name in ["blobs", "refs", "images"] {
            if to.is_some() {
                directory(&top, runtime, name, owners, &|owner| {
                    name != "images" || owner != SERVING_ID
                })?;
            }
            if name != "images" {
                if to.is_some() && name == "blobs" {
                    let blobs = Place {
                        dir: by_fd::dir(&runtime.dir, name).map_err(runtime.failed(name))?,
                        path: runtime.path.join(name),
                    };
                    directory(&top, &blobs, "sha256", owners, &|_| true)?;
                }
                give(&top, runtime, name.as_ref(), now, owners, &|_| false)?;
            }
        }
    }
    let keep = |place: &Place, name: &str, bits: u32| -> Result<(), String> {
        let Some(there) = place.at(name)? else { return Ok(()) };
        owners
            .keep(&there, user)
            .and_then(|()| by_fd::mode(&there, bits))
            .map_err(place.failed(name))
    };
    let state_itself = |bits: u32| -> Result<(), String> {
        owners
            .keep(&top.dir, user)
            .and_then(|()| by_fd::mode(&top.dir, bits))
            .map_err(top.failed(""))
    };
    let images = match &runtime {
        None => None,
        Some(runtime) => runtime.at("images")?.map(|dir| Place {
            dir,
            path: state.join("runtime/images"),
        }),
    };
    // (One the serving part may write, and gave another name, stays the one it may write: this is another
    // from here, so that none is taken for root's own once this one's mode is root's alone.)
    if let Some(images) = &images
        && let Some(lock) = images.at(".lock")?
        && lock.metadata().map_err(images.failed(".lock"))?.nlink() != 1
    {
        by_fd::within(&images.dir, ".lock")
            .and_then(std::fs::remove_file)
            .and_then(|()| by_fd::new(&images.dir, ".lock", 0o600))
            .map_err(images.failed(".lock"))?;
    }
    match to {
        // (Group: the serving part's, which so passes and makes files of its own. Sticky: and
        // takes no other's away.)
        Some(_) => {
            keep(&top, "pki", 0o1770)?;
            state_itself(0o1770)?;
            keep(&top, "runtime", 0o710)?;
            if let (Some(runtime), Some(images)) = (&runtime, &images) {
                keep(runtime, "images", 0o750)?;
                // (Each pull holds it shared, which takes the file opened to write.)
                match by_fd::new(&images.dir, ".lock", 0o660) {
                    Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(images.failed(".lock")(e)),
                    _ => {}
                }
                keep(images, ".lock", 0o660)?;
            }
            Ok(())
        }
        None => {
            keep(&top, "runtime", 0o700)?;
            state_itself(0o700)?;
            if let (Some(runtime), Some(images)) = (&runtime, &images) {
                keep(runtime, "images", 0o755)?;
                keep(images, ".lock", 0o644)?;
            }
            keep(&top, "pki", 0o700)?;
            match std::fs::remove_file(state.join(RAN)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(top.failed(RAN)(e)),
                _ => Ok(()),
            }
        }
    }
}

/// The directory `name` in `place`, made where there is none. What is there and is no directory, or one of
/// an owner that is not `fit`, is moved aside first, whoever's it is: a serving part may put a container's
/// log there. But a link of root's own is the operator's (a serving part makes none that is), and says
/// where the node's data is: that is an error, and it stays.
fn directory(
    top: &Place,
    place: &Place,
    name: &str,
    owners: &dyn Owners,
    fit: &dyn Fn(u32) -> bool,
) -> Result<File, String> {
    if let Some(there) = place.at(name)? {
        let meta = there.metadata().map_err(place.failed(name))?;
        let owner = owners.of(&there).map_err(place.failed(name))?;
        if meta.is_dir() && fit(owner) {
            return Ok(there);
        }
        if meta.is_symlink() && owner == owners.root() {
            return Err(format!(
                "{} is a link, and with --split it has to be a directory: mount what it leads to there (a bind mount), or take --split away",
                place.path.join(name).display()
            ));
        }
        aside(top, place, name.as_ref())?;
    }
    by_fd::made(&place.dir, name).map_err(place.failed(name))
}

/// `there`, which has the name `name` in `place` that is not the serving part's to have, stays if it is
/// root's own and is moved aside if not: one a serving part made, or one it moved or linked there and may
/// write ([`roots_own`]). A file nobody but root can have written stays with a second name too: taken away
/// for it, a second name would be all it takes to have the node forget what the file says. `ran`: a serving
/// part has run here; before that nothing is its doing, and a file is made what it has to be from then on
/// ([`made_roots`]).
fn keep_or_aside(
    top: &Place,
    place: &Place,
    name: &std::ffi::OsStr,
    there: &File,
    owners: &dyn Owners,
    ran: bool,
) -> Result<(), String> {
    let meta = there.metadata().map_err(place.failed(name))?;
    let owner = owners.of(there).map_err(place.failed(name))?;
    let loose = meta.is_file() && meta.mode() & 0o022 != 0;
    // (Keys, and the word that takes the TPM's lockout away: for nobody else to read either. Until the first
    // split their directory hid them, whatever their mode.)
    let secret = place.path != top.path || name == "tpm-lockout";
    match owner {
        SERVING_ID => aside(top, place, name),
        _ if !ran && meta.is_file() => made_roots(place, name, there, owners, place.path != top.path)
            .and_then(|()| if secret { hidden(place, name) } else { Ok(()) })
            .map_err(place.failed(name)),
        owner if owner != owners.root() && ran && !meta.is_dir() => aside(top, place, name),
        _ if loose && ran => aside(top, place, name),
        _ if meta.is_file() && secret => hidden(place, name).map_err(place.failed(name)),
        _ => Ok(()),
    }
}

/// The file `name` in `place` is for its owner alone to read and write.
fn hidden(place: &Place, name: &std::ffi::OsStr) -> std::io::Result<()> {
    let there = by_fd::at(&place.dir, name)?;
    let mode = there.metadata()?.mode();
    match mode & 0o077 {
        0 => Ok(()),
        _ => by_fd::mode(&there, mode & 0o700),
    }
}

/// The file `there`, of the name `name`, made one [`read_own`] takes: a key that somebody restored as another
/// user, or whose directory is kept by hard links, is still this node's. `alone`: it has to have no other name.
fn made_roots(
    place: &Place,
    name: &std::ffi::OsStr,
    there: &File,
    owners: &dyn Owners,
    alone: bool,
) -> std::io::Result<()> {
    let meta = there.metadata()?;
    if alone && meta.nlink() != 1 {
        let old = by_fd::within(&place.dir, name)?;
        let mut from = File::open(&old)?;
        // (A name of root's there that nothing reads, `mesh::write_key` begins with it too. It may be `name`.)
        let copy = by_fd::within(&place.dir, "mesh.new")?;
        match std::fs::remove_file(&copy) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut file = by_fd::new(&place.dir, "mesh.new", 0o600)?;
        std::io::copy(&mut from, &mut file)?;
        file.sync_all()?;
        return std::fs::rename(copy, old);
    }
    if owners.of(there)? != owners.root() {
        owners.keep(there, owners.root())?;
    }
    match meta.mode() & 0o022 {
        0 => Ok(()),
        _ => by_fd::mode(there, meta.mode() & 0o755),
    }
}

/// How deep a serving part's files go: past it is nothing kithd made, and each step holds a descriptor.
const DEEP: usize = 200;

/// Whether the file `meta`, of `owner`, stays root's alone though it is in one of the serving part's
/// directories. Once such a part ran root makes none there, and it may be a name kept of one that is root's
/// alone. A log (`in_logs`) that others may read is that of a container that runs as root.
fn stays_roots(meta: &std::fs::Metadata, owner: u32, in_logs: bool, now: Now, owners: &dyn Owners) -> bool {
    let log = in_logs && meta.mode() & 0o044 != 0;
    now.ran && !now.back && meta.is_file() && owner == owners.root() && !log
}

/// `name` in `place`, and all under it but what `keeps` names, made `user`'s: what is root's or a serving
/// part's now, and of nobody else. A link made by a serving part is removed (kithd makes none there),
/// and what has a second name stays whose it is: the other may be of root's. So does what [`stays_roots`].
fn give(
    top: &Place,
    place: &Place,
    name: &std::ffi::OsStr,
    now: Now,
    owners: &dyn Owners,
    keeps: &dyn Fn(&str) -> bool,
) -> Result<(), String> {
    let Now { user, ran, .. } = now;
    let logs = top.path.join("logs");
    let begin = Place {
        dir: place.dir.try_clone().map_err(place.failed(""))?,
        path: place.path.clone(),
    };
    // (A stack of its own, not calls: each directory gone into, and the names in it still to be looked at.)
    let mut into = vec![(begin, vec![name.to_owned()])];
    while let Some((place, left)) = into.last_mut() {
        let Some(name) = left.pop() else {
            into.pop();
            continue;
        };
        let Some(there) = place.at(&name)? else { continue };
        let meta = there.metadata().map_err(place.failed(&name))?;
        let owner = owners.of(&there).map_err(place.failed(&name))?;
        let theirs = owner == SERVING_ID;
        let said = |what: &str| eprintln!("kithd: {}: {what}", place.path.join(&name).display());
        let depth = into_depth(&place.path, &top.path);
        if depth == 1 && keeps(&name.to_string_lossy()) {
            keep_or_aside(top, place, &name, &there, owners, ran)?;
            continue;
        }
        if !(meta.is_dir() || meta.is_file()) {
            if theirs {
                said("a link or a node the serving part made: removed");
                by_fd::within(&place.dir, &name)
                    .and_then(std::fs::remove_file)
                    .map_err(place.failed(&name))?;
            }
            continue;
        }
        if meta.is_dir() && depth > DEEP {
            match theirs {
                true => aside(top, place, &name)?,
                false => said("deeper than anything of kithd's: left as it is"),
            }
            continue;
        }
        if meta.is_file() && meta.nlink() != 1 {
            continue;
        }
        if depth > 0 && stays_roots(&meta, owner, place.path == logs, now, owners) {
            said(
                "root's, among the serving part's files: it stays root's. If kithd does not serve for it (the store was restored, or an older kithd ran in between), start kithd once without --split, and then with it",
            );
            continue;
        }
        if (owner == owners.root() || theirs) && owner != user {
            owners.give(&there, user).map_err(place.failed(&name))?;
        }
        if meta.is_dir() {
            let below = Place {
                path: place.path.join(&name),
                dir: there,
            };
            let names = by_fd::names(&below.dir).map_err(below.failed(""))?;
            into.push((below, names));
        }
    }
    Ok(())
}

/// How many steps `path` is below `top`.
fn into_depth(path: &Path, top: &Path) -> usize {
    path.strip_prefix(top).map_or(0, |below| below.components().count())
}

/// What has the name `name` in `place` moved out of the way: to the state directory, `top`, under a name
/// nothing reads.
fn aside(top: &Place, place: &Place, name: &std::ffi::OsStr) -> Result<(), String> {
    let told = name.to_string_lossy();
    if told.contains(".not-roots-") && place.path == top.path {
        return Ok(());
    }
    // (How long a name is, and which are taken, is the serving part's to say too: the new one is short
    // enough to be one, and when a thousand are taken it is one that nobody could know.)
    let told: String = told.chars().take(50).collect();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let late = format!("{told}.not-roots-{}", now.unwrap_or_default().as_nanos());
    let free = (0..1000)
        .map(|n| format!("{told}.not-roots-{n}"))
        .find(|to| matches!(top.at(to), Ok(None)));
    let to = free.unwrap_or(late);
    let from = by_fd::within(&place.dir, name).map_err(place.failed(name))?;
    eprintln!(
        "kithd: {}: made by the serving part under a name that is not its own, or in the place of a directory: moved to {}",
        place.path.join(name).display(),
        top.path.join(&to).display()
    );
    std::fs::rename(from, by_fd::within(&top.dir, &to).map_err(top.failed(&to))?).map_err(place.failed(name))
}

// ---- The root part ----

/// What a kithd told `--split` does where it cannot be two processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Back {
    /// Goes on as one, with root.
    OneProcess,
    /// Ends, and says why to the one who started it.
    Ends,
    /// Waits, and tries again.
    Waits,
}

/// Which it is: `ran`, a serving part has run on this state ([`ran`]); `first`, kithd is the machine's
/// first process.
pub fn way_on(ran: bool, first: bool) -> Back {
    match (ran, first) {
        (true, true) => Back::Waits,
        (false, true) => Back::OneProcess,
        (_, false) => Back::Ends,
    }
}

/// Whether there is anything but directories in `dir`, a few deep.
fn a_file_in(dir: &Path) -> bool {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries.into_iter().any(|entry| match entry.file_type() {
        Ok(kind) if kind.is_dir() => a_file_in(&entry.path()),
        _ => true,
    })
}

/// Why a node with these arguments, or with this state, is not split: what it would then no
/// longer do ([`NOT_YET`]).
pub fn unsplittable(flags: &[(&str, bool)], state: &Path) -> Option<String> {
    let given: Vec<&str> = flags
        .iter()
        .filter(|(_, given)| *given)
        .map(|(flag, _)| *flag)
        .collect();
    if !given.is_empty() {
        return Some(format!("{} is not done with --split yet", given.join(", ")));
    }
    let held = |dir: &str| std::fs::read_dir(state.join(dir)).is_ok_and(|mut entries| entries.next().is_some());
    let kept = [
        ("encrypted", "encrypted Volumes"),
        ("volume-copies", "copies of other nodes' Volumes"),
        ("volume-keys", "keys of other nodes' encrypted Volumes"),
        ("vm-images", "VMs' disks"),
        ("disks", "a second disk"),
    ];
    // (Keys are files: one that was given up leaves the directories it was in.)
    let holds = |dir: &str| match dir {
        "volume-keys" => a_file_in(&state.join(dir)),
        dir => held(dir),
    };
    let kept: Vec<&str> = kept
        .iter()
        .filter(|(dir, _)| holds(dir))
        .map(|(_, what)| *what)
        .collect();
    (!kept.is_empty()).then(|| {
        format!(
            "this node holds {}, which is not served with --split yet",
            kept.join(" and ")
        )
    })
}

/// Why a node whose kernel lets any user give root's files names of their own (`setting`, which is not 1) is
/// not split: the serving part could put one of them where a key is read, or keep one that root took away.
pub fn names_unguarded(setting: &Path) -> Option<String> {
    let is = match std::fs::read_to_string(setting) {
        Ok(is) if is.trim() == "1" => return None,
        Ok(is) => format!("is {}", is.trim()),
        Err(e) => format!("cannot be read ({}: {e})", setting.display()),
    };
    Some(format!(
        "fs.protected_hardlinks {is}, and has to be 1: else the second process may give root's files other names. Set it with `sysctl -w fs.protected_hardlinks=1`, and for the next start of the machine in a file of /etc/sysctl.d"
    ))
}

/// What starts the serving part and is told to it.
pub struct Start {
    pub told: Told,
    /// The admin socket, bound.
    pub admin: OwnedFd,
}

/// A serving part that is confined and served.
pub struct Running {
    child: Child,
    _awaited: kith_runtime::Awaited,
    events: UnixDatagram,
    lanes: [OwnedFd; 5],
}

/// Start the serving part, give it what it is to have, and wait until it says it is confined. Called
/// on the thread that then waits for it: the kernel ends the serving part with the thread that made it.
pub fn start(start: Start) -> Result<Running, String> {
    let failed = |what: &'static str| move |e: std::io::Error| format!("{what}: {e}");
    let pair = || kith_dm_sys::socketpair().map_err(failed("a socket pair"));
    let (events, input) = pair()?;
    let (ours, theirs): (Vec<OwnedFd>, Vec<OwnedFd>) =
        [pair()?, pair()?, pair()?, pair()?, pair()?].into_iter().unzip();
    let mut command = std::process::Command::new("/proc/self/exe");
    command
        .arg(SERVING)
        .env_remove("KITH_KEPT")
        .env_remove("KITH_END")
        .current_dir("/")
        .stdin(std::process::Stdio::from(input));
    // (In a PID namespace of its own: with its end all of it ends, whatever it managed to make.)
    let spawned = kith_runtime::spawn_awaited(
        || kith_dm_sys::in_new_pids(|| command.spawn()),
        |child: &Child| Some(child.id()),
    );
    // (The command holds the serving part's end: gone with it, so that its end is heard here.)
    drop(command);
    let (mut child, awaited) = spawned.map_err(failed("starting it"))?;
    // (Written down before it is told anything: it waits for that, and has nothing yet.)
    let written = write_ran(&start.told.state, Some(child.id()));
    let ready = (|| {
        written?;
        let text = serde_json::to_vec(&start.told).map_err(|e| e.to_string())?;
        if text.len() > MOST {
            return Err(format!("kithd's arguments are {} bytes: at most {MOST}", text.len()));
        }
        let fds: Vec<_> = theirs.iter().chain([&start.admin]).map(AsFd::as_fd).collect();
        let events = UnixDatagram::from(events);
        events.set_write_timeout(Some(TAKEN)).map_err(|e| e.to_string())?;
        events.set_read_timeout(Some(READY)).map_err(|e| e.to_string())?;
        kith_dm_sys::send_fds(events.as_fd(), &text, &fds).map_err(|e| format!("telling it what it serves: {e}"))?;
        let mut said = vec![0; 4096];
        match kith_dm_sys::recv_fds(events.as_fd(), &mut said, 0) {
            Ok((0, _)) => Err("it ended before it was confined (it says why above)".into()),
            Ok((n, _)) => serde_json::from_slice::<Result<(), String>>(&said[..n])
                .map_err(|e| format!("what it said of itself: {e}"))
                .and_then(|said| said),
            Err(e) => Err(format!(
                "it did not say in {} s that it is confined: {e}",
                READY.as_secs()
            )),
        }
        .map(|()| events)
    })();
    match ready {
        Ok(events) => Ok(Running {
            child,
            _awaited: awaited,
            events,
            lanes: ours.try_into().map_err(|_| "five sockets were made")?,
        }),
        Err(why) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(why)
        }
    }
}

/// How the serving part ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Over {
    /// As it was told to, or by its own decision with nothing wrong.
    Well,
    /// Told to stop, it was killed or fell before it had: what it did not stop runs on.
    Cut(String),
    /// Any other way, in words.
    Failed(String),
}

/// Whether kithd is over with `over`: nothing is started again for it, and no stop waits to be heard.
fn is_over(over: &Result<Over, String>) -> bool {
    matches!(over, Ok(Over::Well | Over::Cut(_)))
}

/// What ended a wait of [`life`].
enum Woke {
    Stop { off: bool },
    Child,
    Closed,
}

/// How long the lanes of a serving part that ended have to finish what they do: longer than a program is waited
/// for that will not enter a container. Past it both parts end: the files it had are not looked through while a
/// request of its is still being done.
const JOINED: Duration = Duration::from_secs(90);
/// Where the ends of serving parts are counted ([`rest`]).
pub const COUNTED: &str = "/run/kith/serving-ends";

/// The serving part that hears what happens now, if there is one, and what is woken where it does not.
type Hearing = Arc<Mutex<Option<(UnixDatagram, Arc<tokio::sync::Notify>)>>>;

/// What stops kithd, and that a child of it ended: heard from before the first serving part to after the last.
struct Signals {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
    children: tokio::signal::unix::Signal,
}

/// The root part's life from here: does the requests, tells what happens, and passes on that kithd is to
/// stop. A serving part that ends by itself is followed by another, made by `again` (T-0568): the units, the
/// pods and the mesh are held here and go on. Returns once one has ended that no other follows: it was told to
/// stop, or ended well, or the next cannot be made. Call it on the thread that started the first: the kernel
/// ends a serving part with the thread that made it.
///
/// This heals a crash and not a break-in: what a serving part that was taken made here runs on.
pub fn attend(
    first: Running,
    again: &mut dyn FnMut() -> Result<Running, String>,
    holding: &Arc<Holding>,
    told: std::sync::mpsc::Receiver<Event>,
    tell: std::sync::mpsc::Sender<Event>,
    rt: &tokio::runtime::Runtime,
    early: Option<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>,
) -> Result<Over, String> {
    let over = lives(first, again, holding, told, tell, rt, early);
    // (However it ended, an error too, and before any wait: nobody says now who was put out meanwhile. The next
    // start lets in who still may.)
    holding.rest.stopping.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(people) = &holding.rest.people {
        let people = people.lock().unwrap_or_else(|e| e.into_inner());
        crate::people::take_away();
        drop(people);
        if !is_over(&over) {
            eprintln!("kithd: people: nobody is let in until both parts run again");
        }
    }
    over
}

/// The serving parts of [`attend`], and what is heard for as long as there are any.
fn lives(
    first: Running,
    again: &mut dyn FnMut() -> Result<Running, String>,
    holding: &Arc<Holding>,
    told: std::sync::mpsc::Receiver<Event>,
    tell: std::sync::mpsc::Sender<Event>,
    rt: &tokio::runtime::Runtime,
    early: Option<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>,
) -> Result<Over, String> {
    let no_thread = |e: std::io::Error| format!("no thread for the root part: {e}");
    let thread = |name: &str| std::thread::Builder::new().name(name.into());
    let hearing: Hearing = Arc::default();
    {
        let hearing = hearing.clone();
        thread("root-events")
            .spawn(move || {
                for event in told {
                    let text = serde_json::to_vec(&event).expect("an event is JSON");
                    // (With no serving part it is told to nobody: the next asks how things are.)
                    let to = hearing.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some((events, closed)) = &*to
                        && kith_dm_sys::send_fds(events.as_fd(), &text, &[]).is_err()
                    {
                        closed.notify_one();
                    }
                }
            })
            .map_err(no_thread)?;
    }
    let ended = Arc::new((Mutex::new(false), Condvar::new()));
    {
        let (holding, ended, tell) = (holding.clone(), ended.clone(), tell.clone());
        thread("root-units-end")
            .spawn(move || watch(&holding, &ended, &tell))
            .map_err(no_thread)?;
    }
    let mut signals = rt
        .block_on(async {
            use tokio::signal::unix::{SignalKind, signal};
            let (term, int) = early.map_or_else(crate::stops, Ok)?;
            let children = signal(SignalKind::child())?;
            Ok::<_, std::io::Error>(Signals { term, int, children })
        })
        .map_err(|e| e.to_string())?;
    let mut next = |running, signals: &mut Signals| life(running, holding, &hearing, &ended, &tell, rt, signals);
    let over = one_by_one(first, again, holding, &mut next, rt, &mut signals);
    // (Told to stop while the next was being started, or in any other moment nobody looked: whoever waits
    // after this hears of it no more.)
    if !is_over(&over) && rt.block_on(stopped_meanwhile(&mut signals, Duration::ZERO)) {
        holding.end_all();
        return Ok(Over::Well);
    }
    over
}

/// How a serving part ended, and the threads that did what it asked.
type Ended = Result<(Over, Vec<std::thread::JoinHandle<()>>), String>;

/// One serving part after the other, each lived by `life`.
fn one_by_one(
    first: Running,
    again: &mut dyn FnMut() -> Result<Running, String>,
    holding: &Holding,
    life: &mut dyn FnMut(Running, &mut Signals) -> Ended,
    rt: &tokio::runtime::Runtime,
    signals: &mut Signals,
) -> Result<Over, String> {
    let mut running = first;
    loop {
        let (over, lanes) = life(running, signals)?;
        let Over::Failed(why) = over else { return Ok(over) };
        // (Nobody says now who was put out: nobody is let in until the next one does.)
        if let Some(people) = &holding.rest.people {
            people.lock().unwrap_or_else(|e| e.into_inner()).let_nobody("ended");
        }
        // (A system on trial is not to be found good for its root part's long life: it ends, as it did.)
        if crate::os::on_trial() {
            return Ok(Over::Failed(format!("{why}, before this system was found good")));
        }
        // What no other serving part is started beside. (Asked again once the lanes are done: the last call
        // of one may be what panics.)
        let unfit = || {
            if PANICKED.load(std::sync::atomic::Ordering::Relaxed) {
                return Some(why.clone());
            }
            let odds = holding.rest.at_odds.load(std::sync::atomic::Ordering::Relaxed);
            odds.then(|| format!("{why}: it told other facts of this node than the first did"))
        };
        if let Some(why) = unfit() {
            return Ok(Over::Failed(why));
        }
        let mut stop = || rt.block_on(stopped_meanwhile(signals, Duration::from_millis(5)));
        match joined(&lanes, JOINED, &mut stop) {
            Joined::All => {}
            Joined::Stopped => {
                // (A moment for a unit that is just being made: it is ended with the others.)
                let mut moment = || {
                    std::thread::sleep(Duration::from_millis(5));
                    false
                };
                joined(&lanes, Duration::from_secs(5), &mut moment);
                holding.end_all();
                return Ok(Over::Well);
            }
            Joined::Late => {
                return Ok(Over::Failed(format!(
                    "{why}, and what it asked is not done after {} s",
                    JOINED.as_secs()
                )));
            }
        }
        if let Some(why) = unfit() {
            return Ok(Over::Failed(why));
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let wait = rest(Path::new(COUNTED), now.unwrap_or_default());
        eprintln!(
            "kithd: {why}: what runs goes on, and it is started again in {} s",
            wait.as_secs()
        );
        if rt.block_on(stopped_meanwhile(signals, wait)) {
            holding.end_all();
            return Ok(Over::Well);
        }
        holding.rest.again();
        running = match again() {
            Ok(running) => {
                eprintln!("kithd: the serving part runs again, confined");
                running
            }
            Err(e) => return Ok(Over::Failed(format!("{why}, and no other could be started: {e}"))),
        };
    }
}

/// What a wait for lanes came to ([`joined`]).
#[derive(Debug, PartialEq, Eq)]
enum Joined {
    All,
    Late,
    Stopped,
}

/// Waits until all `lanes` have ended, at most `limit`, or `stop`, which takes a moment and says whether kithd
/// is told to.
fn joined(lanes: &[std::thread::JoinHandle<()>], limit: Duration, stop: &mut dyn FnMut() -> bool) -> Joined {
    let until = Instant::now() + limit;
    while lanes.iter().any(|lane| !lane.is_finished()) {
        if stop() {
            return Joined::Stopped;
        }
        if Instant::now() > until {
            return Joined::Late;
        }
    }
    Joined::All
}

/// This part's own ends of a serving part's lanes, shut when this goes: `serve_split` else reads on for as
/// long as anybody has the other end, and a serving part that was taken can have given it to a unit.
struct Ends(Vec<UnixDatagram>);

impl Ends {
    fn of(lanes: &[OwnedFd]) -> std::io::Result<Ends> {
        let ends = lanes.iter().map(|lane| lane.try_clone().map(UnixDatagram::from));
        ends.collect::<std::io::Result<_>>().map(Ends)
    }
}

impl Drop for Ends {
    fn drop(&mut self) {
        for end in &self.0 {
            let _ = end.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Whether kithd is told to stop within `wait`.
async fn stopped_meanwhile(signals: &mut Signals, wait: Duration) -> bool {
    tokio::select! {
        biased;
        _ = signals.term.recv() => crate::init::POWER_OFF.store(true, std::sync::atomic::Ordering::Relaxed),
        _ = signals.int.recv() => {}
        () = crate::init::BUTTON.notified() => {}
        () = tokio::time::sleep(wait) => return false,
    }
    true
}

/// The life of one serving part, from its start to its end: how it ended, and the threads that did what it
/// asked, which end by themselves.
fn life(
    running: Running,
    holding: &Arc<Holding>,
    hearing: &Hearing,
    ended: &(Mutex<bool>, Condvar),
    tell: &std::sync::mpsc::Sender<Event>,
    rt: &tokio::runtime::Runtime,
    signals: &mut Signals,
) -> Ended {
    let Running {
        mut child,
        _awaited,
        events,
        lanes,
    } = running;
    let closed = Arc::new(tokio::sync::Notify::new());
    let ends = Ends::of(&lanes).map_err(|e| format!("a second handle of a serving part's sockets: {e}"))?;
    let mut served = Vec::new();
    for (lane, name) in lanes
        .into_iter()
        .zip(["root-quick", "root-units", "root-enter", "root-give", "root-bulk"])
    {
        let (holding, closed) = (holding.clone(), closed.clone());
        let serve = move || {
            // (A panic ends it as a closed socket does: a part that answers no more is no root part.)
            let served = std::panic::AssertUnwindSafe(|| crate::root_part::serve_split(&holding, lane));
            let panicked = std::panic::catch_unwind(served).is_err();
            if panicked {
                eprintln!("kithd: the root part ended in a panic: ending, to start both parts again");
                PANICKED.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            closed.notify_one();
        };
        let thread = std::thread::Builder::new().name(name.into()).spawn(serve);
        served.push(thread.map_err(|e| format!("no thread for the root part: {e}"))?);
    }
    *hearing.lock().unwrap_or_else(|e| e.into_inner()) = Some((events, closed.clone()));
    crate::clock::pass_on(tell.clone());
    let leases = rt.spawn(pass_leases(crate::init::leases(), tell.clone()));
    let mut asked: Option<Instant> = None;
    let begun = Instant::now();
    let mut hung = false;
    let status = rt.block_on(async {
        loop {
            let woke = tokio::select! {
                _ = signals.term.recv() => Woke::Stop { off: true },
                _ = signals.int.recv() => Woke::Stop { off: false },
                () = crate::init::BUTTON.notified() => {
                    Woke::Stop { off: crate::init::POWER_OFF.load(std::sync::atomic::Ordering::Relaxed) }
                }
                _ = signals.children.recv() => Woke::Child,
                () = tokio::time::sleep(LOOK) => Woke::Child,
                () = closed.notified() => Woke::Closed,
            };
            match woke {
                Woke::Stop { off } => {
                    if off {
                        crate::init::POWER_OFF.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    asked.get_or_insert_with(Instant::now);
                    holding.rest.stopping.store(true, std::sync::atomic::Ordering::Relaxed);
                    let _ = tell.send(Event::Stop { off });
                }
                Woke::Child => {
                    *ended.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
                    ended.1.notify_one();
                }
                // (It has gone, or was closed on: a moment to end by itself, and then it is ended.)
                Woke::Closed => {
                    let since = Instant::now();
                    while matches!(child.try_wait(), Ok(None)) && since.elapsed() < Duration::from_secs(5) {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    let _ = child.kill();
                }
            }
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                return Ok::<_, String>(status);
            }
            // (The watchdog of kith OS hears this part, which goes on: it is this one that tells a
            // serving part whose threads all wait from one that serves. One that stops has its own time.)
            let beat = *holding.rest.beat.lock().unwrap_or_else(|e| e.into_inner());
            let lives = crate::init::alive(begun.elapsed(), beat.map(|beat| beat.elapsed()));
            if asked.is_none() && !lives && !hung {
                hung = true;
                eprintln!(
                    "kithd: the serving part has not said for {} s that it runs: killed",
                    beat.unwrap_or(begun).elapsed().as_secs()
                );
                let _ = child.kill();
            }
            if holding.rest.at_odds.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = child.kill();
            }
            // (Looked at each `LOOK` at the latest.)
            if asked.is_some_and(|since| since.elapsed() > STOPPED) {
                eprintln!(
                    "kithd: the serving part has not stopped in {} s: killed",
                    STOPPED.as_secs()
                );
                let _ = child.kill();
            }
        }
    });
    // (First of all: whoever it gave a socket to asks nothing more by it.)
    drop(ends);
    leases.abort();
    // (Its end of the events' socket with it: what happens now is told to nobody.)
    *hearing.lock().unwrap_or_else(|e| e.into_inner()) = None;
    // (What goes through a tree on the state disk ends where it is, and is waited for a moment, as one
    // process does: the disk may be unmounted next.)
    holding.rest.stopping.store(true, std::sync::atomic::Ordering::Relaxed);
    let until = Instant::now() + Duration::from_secs(2);
    while matches!(
        holding.rest.walking.try_write(),
        Err(std::sync::TryLockError::WouldBlock)
    ) && Instant::now() < until
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok((over(asked.is_some(), &status?), served))
}

/// A lane of the root part ended in a panic: what it held may be half done, and no other serving part is
/// given it.
static PANICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// What an end of the serving part is. Told to stop, it is over however it went.
fn over(asked: bool, status: &std::process::ExitStatus) -> Over {
    let said = || format!("the serving part ended ({status})");
    match (status.success(), asked) {
        (true, _) => Over::Well,
        (false, true) => Over::Cut(said()),
        (false, false) => Over::Failed(said()),
    }
}

/// Tells of each unit's end, once, and collects the processes units left behind.
fn watch(holding: &Holding, ended: &(Mutex<bool>, Condvar), tell: &std::sync::mpsc::Sender<Event>) {
    let mut guarded = Instant::now();
    let mut trial = crate::os::on_trial();
    loop {
        {
            let held = ended.0.lock().unwrap_or_else(|e| e.into_inner());
            let (mut held, _) = ended
                .1
                .wait_timeout_while(held, LOOK, |ended| !*ended)
                .unwrap_or_else(|e| e.into_inner());
            *held = false;
        }
        // (Before the units are asked: a lane that has one in hand, or makes one, has a process that is
        // in no list, and its end would be collected as nobody's.)
        let still = holding.units.still();
        let mut mains = Vec::new();
        let mut gone = false;
        holding.units.each(|id, made| {
            if made.is_reaped() {
                return;
            }
            let pid = made.pid();
            match made.try_wait() {
                Ok(None) => mains.push(pid),
                Ok(Some(code)) => {
                    holding.units.over(id, code);
                    let id = id.to_string();
                    gone |= tell.send(Event::Ended { id, pid, code }).is_err();
                }
                // (As the controller has it of its own: an end that cannot be read is one.)
                Err(why) => {
                    eprintln!("kithd: {id}: {why}");
                    let id = id.to_string();
                    gone |= tell.send(Event::Ended { id, pid, code: -1 }).is_err();
                }
            }
        });
        if trial && !crate::os::on_trial() {
            trial = false;
            gone |= tell.send(Event::Good).is_err();
        }
        if gone {
            return;
        }
        // (What was left behind while one is in hand is collected at the next look.)
        if still.is_some() {
            kith_runtime::reap_orphans(&mains);
        }
        drop(still);
        // (Found by this part itself, whatever is asked of it: the floor of the releases it takes.)
        if let Some(Ok(mut system)) = holding.rest.system.as_ref().map(Mutex::try_lock) {
            system.settled();
        }
        // (Not waited for: a part whose pass is being made has not lapsed.)
        if let Some(Ok(mut people)) = holding.rest.people.as_ref().map(Mutex::try_lock) {
            people.lapse();
        }
        if guarded.elapsed() >= GUARD {
            guarded = Instant::now();
            holding.pods.lock().expect("nothing panics holding the pods").guard();
        }
    }
}

/// How long the root part waits before it ends after a serving part that failed: nothing the first
/// time, then a second, doubled each time to ten minutes, and begun again after ten minutes without.
/// The count is a file of root's own in memory. (So a serving part that ends itself at will does not
/// have the keeper see ten ends in a minute, which it counts against the running system: that count
/// is what chooses the system that is started.)
pub fn rest(count: &Path, now: Duration) -> Duration {
    const LONGEST: Duration = Duration::from_secs(600);
    let read = std::fs::read_to_string(count).ok();
    let had = read.as_deref().and_then(|text| {
        let (n, at) = text.trim().split_once(' ')?;
        Some((n.parse::<u32>().ok()?, Duration::from_secs(at.parse().ok()?)))
    });
    let n = had
        .filter(|(_, at)| now.saturating_sub(*at) < LONGEST * 2)
        .map_or(0, |(n, _)| n.saturating_add(1));
    let wait = match n {
        0 => Duration::ZERO,
        n => Duration::from_secs(1 << (n - 1).min(10)).min(LONGEST),
    };
    let until = now + wait;
    // (The directory is the default socket's: with `--socket` elsewhere nothing made it.)
    let _ = count.parent().map(std::fs::create_dir_all);
    if let Err(e) = std::fs::write(count, format!("{n} {}", until.as_secs())) {
        eprintln!("kithd: {}: {e}", count.display());
    }
    wait
}

/// Whether kithd is told to stop within `wait`, as [`attend`] is told.
pub async fn stopped_within(wait: Duration) -> Result<bool, String> {
    let (mut term, mut int) = crate::stops().map_err(|e| e.to_string())?;
    tokio::select! {
        _ = term.recv() => crate::init::POWER_OFF.store(true, std::sync::atomic::Ordering::Relaxed),
        _ = int.recv() => {}
        () = crate::init::BUTTON.notified() => {}
        () = tokio::time::sleep(wait) => return Ok(false),
    }
    Ok(true)
}

// ---- The serving part ----

/// Tells the root part that the runtime this is spawned on runs, for as long as it does: what ends one
/// whose threads all wait for each other (`init::alive`).
pub async fn beats() {
    let mut tick = tokio::time::interval(crate::init::PET_EVERY);
    // (After a while in which it did not run, one is enough.)
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        // (One that is not answered is followed by the next.)
        let _ = tokio::task::spawn_blocking(|| more::done(More::Beat)).await;
    }
}

/// What the serving part begins with.
pub struct Begun {
    pub lanes: [OwnedFd; 5],
    pub admin: std::os::unix::net::UnixListener,
}

/// Started as the serving part (`kithd serving-part`)? Then it is confined here, before anything
/// else, and what it was given comes back. It ends here where a step fails: half confined it serves
/// nothing.
pub fn take() -> Option<Begun> {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(SERVING)) {
        return None;
    }
    let stop = |why: String| -> ! {
        eprintln!("kithd: serving part: {why}");
        std::process::exit(1)
    };
    // (All but the standard three: whatever the root part had open that was not said to close.)
    let input = kith_dm_sys::close_inherited().and_then(|()| std::io::stdin().as_fd().try_clone_to_owned());
    let begun = input
        .map_err(|e| format!("its input: {e}"))
        .and_then(|input| begin(UnixDatagram::from(input)));
    match begun {
        Ok(begun) => Some(begun),
        Err(why) => stop(why),
    }
}

/// What the serving part is shown of the node beside its state directory, read only.
fn shows(first: bool) -> Vec<(PathBuf, PathBuf)> {
    let same = |path: &str| (PathBuf::from(path), PathBuf::from(path));
    // The certificates it trusts, the names it looks up, the system's own words of itself; what
    // hardware the node has, and what its cgroups count.
    let mut shows: Vec<(PathBuf, PathBuf)> = ["/etc", "/usr", "/nix", "/dev", "/sys", "/sys/fs/cgroup"]
        .into_iter()
        .map(same)
        .collect();
    // Where `/etc/resolv.conf` really is: the directory, for the file is replaced whole. (On kith OS
    // that is `/run`, where all else is root's alone.)
    let real = std::fs::read_link("/etc/resolv.conf")
        .map(|to| Path::new("/etc").join(to))
        .ok()
        .and_then(|to| to.parent().and_then(|dir| dir.canonicalize().ok()));
    if let Some(dir) = real.filter(|dir| !dir.starts_with("/etc") && !dir.starts_with("/usr"))
        && (first || dir != Path::new("/run"))
    {
        shows.push((dir.clone(), dir));
    }
    let node = SHOWN.map(|name| (Path::new("/proc").join(name), Path::new(NODE_PROC).join(name)));
    shows.extend(node);
    shows
}

fn begin(input: UnixDatagram) -> Result<Begun, String> {
    let text = |what: &'static str| move |e: std::io::Error| format!("{what}: {e}");
    input.set_read_timeout(Some(READY)).map_err(text("its input"))?;
    let mut said = vec![0; MOST];
    let (n, fds) = kith_dm_sys::recv_fds(input.as_fd(), &mut said, 8).map_err(text(
        "what the root part says (it is started by kithd --split, never by hand)",
    ))?;
    let told: Told = serde_json::from_slice(&said[..n]).map_err(|e| format!("what the root part says: {e}"))?;
    let [quick, units, enter, give, bulk, admin] =
        <[OwnedFd; 6]>::try_from(fds).map_err(|fds| format!("{} descriptors came, not 6", fds.len()))?;
    // (What stops kithd is told to the root part, which tells this one: not heard twice.)
    crate::keeper::leave_signals();
    let _ = nix::sys::prctl::set_name(c"kithd-serving");
    let plan = crate::confine::Plan {
        state: told.state.clone(),
        uid: SERVING_ID,
        gid: SERVING_ID,
        filter: true,
    };
    let mut steps = crate::confine::System {
        shows: shows(told.first),
        tied: true,
    };
    let confined = crate::confine::serving(&mut steps, &plan, || Ok(()), || Ok(())).map(drop);
    let answer = serde_json::to_vec(&confined).expect("words are JSON");
    // (A root part that ended before this one was tied to it hears nothing: its end of this is closed.)
    kith_dm_sys::send_fds(input.as_fd(), &answer, &[]).map_err(text("telling the root part"))?;
    confined?;
    input.set_read_timeout(None).map_err(text("its input"))?;
    let admin = std::os::unix::net::UnixListener::from(admin);
    // (Of a trial that is over nothing is heard: this process is then on none.)
    crate::os::ON_SLOT.store(told.trial, std::sync::atomic::Ordering::Relaxed);
    let _ = TOLD.set(told);
    std::thread::Builder::new()
        .name("root-said".into())
        .spawn(move || hear(&input))
        .map_err(text("hearing the root part"))?;
    Ok(Begun {
        lanes: [quick, units, enter, give, bulk],
        admin,
    })
}

/// The units that ended and were not asked of yet: each with the process it was and how that ended.
static ENDED: Mutex<BTreeMap<String, (i32, i32)>> = Mutex::new(BTreeMap::new());
/// Told when a unit ended.
pub static ENDS: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// The programs entered with, by token: how each ended once it has, and those nobody asks of any more.
#[derive(Default)]
struct Entries {
    ended: BTreeMap<u64, Result<i32, String>>,
    forgotten: BTreeSet<u64>,
    /// The root part is gone: none of them is heard of again.
    over: bool,
}

static ENTRIES: (Mutex<Option<Entries>>, Condvar) = (Mutex::new(None), Condvar::new());

fn entries<T>(with: impl FnOnce(&mut Entries) -> T) -> T {
    let mut held = ENTRIES.0.lock().unwrap_or_else(|e| e.into_inner());
    with(held.get_or_insert_default())
}

/// Reads what the root part tells for as long as it lives, and ends the serving part with it.
fn hear(input: &UnixDatagram) {
    let mut stopping = false;
    let mut said = vec![0; 64 * 1024];
    while let Ok((n, _)) = kith_dm_sys::recv_fds(input.as_fd(), &mut said, 0) {
        if n == 0 {
            break;
        }
        match serde_json::from_slice(&said[..n]) {
            // Told again while it stops: it ends now, and what still runs is for the next start. (Not
            // where kithd is the machine's first process: its end unmounts the disks.)
            Ok(Event::Stop { .. }) if twice(stopping, told().is_some_and(|told| told.first)) => {
                eprintln!("kithd: told to stop twice: ending now, with what it had not stopped left to the next start");
                std::process::exit(1);
            }
            Ok(event) => {
                stopping |= matches!(event, Event::Stop { .. });
                heard(event);
            }
            Err(e) => eprintln!("kithd: what the root part tells: {e}"),
        }
    }
    eprintln!("kithd: the root part is gone: ending");
    entries(|entries| entries.over = true);
    ENTRIES.1.notify_all();
    std::process::exit(1);
}

/// Whether being told to stop ends this part at once: `stopping`, it was told before.
fn twice(stopping: bool, first: bool) -> bool {
    stopping && !first
}

fn heard(event: Event) {
    match event {
        Event::Ended { id, pid, code } => {
            let mut ended = ENDED.lock().unwrap_or_else(|e| e.into_inner());
            ended.insert(id, (pid, code));
            ENDS.notify_one();
        }
        Event::Left { token, code } => {
            entries(|entries| {
                if !entries.forgotten.remove(&token) {
                    entries.ended.insert(token, code);
                }
            });
            ENTRIES.1.notify_all();
        }
        Event::Good => crate::os::GOOD.store(true, std::sync::atomic::Ordering::Relaxed),
        Event::Times(sources) => crate::clock::heard_sources(sources),
        Event::Leases(live) => heard_leases(live),
        Event::Stop { off } => {
            if off {
                crate::init::POWER_OFF.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            // (Taken as the power button is: `serve` waits for one way to be told.)
            crate::init::BUTTON.notify_one();
        }
    }
}

/// How the unit `id` ended, if it did: as the process `pid`, for the id is used again.
pub fn ended(id: &str, pid: i32) -> Option<i32> {
    let mut ended = ENDED.lock().unwrap_or_else(|e| e.into_inner());
    let (of, code) = *ended.get(id)?;
    (of == pid).then(|| {
        ended.remove(id);
        code
    })
}

/// The unit `id` was deleted: how it ended is nobody's to ask.
pub fn deleted(id: &str, gone: bool) {
    if gone {
        ENDED.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }
}

/// Blocks until the program entered with as `token` ended: how.
pub fn left(token: u64) -> Result<i32, String> {
    let mut held = ENTRIES.0.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        let entries = held.get_or_insert_default();
        if let Some(code) = entries.ended.remove(&token) {
            return code;
        }
        if entries.over {
            return Err("the root part is gone".into());
        }
        held = ENTRIES.1.wait(held).unwrap_or_else(|e| e.into_inner());
    }
}

/// Nobody asks of the program `token` again: if its end was not heard or not taken, it is dropped.
/// `ended`: its end was taken already, and no more is to come of it.
pub fn forget(token: u64, ended: bool) {
    entries(|entries| {
        if entries.ended.remove(&token).is_none() && !ended {
            entries.forgotten.insert(token);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt;

    /// Owners kept in a list, for a test that is not root: who a file is given to, and what was
    /// given; what is not in it is root's (`77`). By the file and when it was made, for a name or a
    /// number alone may be another's later.
    #[derive(Default)]
    struct Kept {
        users: RefCell<BTreeMap<Which, u32>>,
        groups: RefCell<BTreeMap<Which, u32>>,
    }

    type Which = (u64, Option<std::time::SystemTime>);

    const ROOT: u32 = 77;

    impl Kept {
        fn which(meta: &std::fs::Metadata) -> Which {
            (meta.ino(), meta.created().ok())
        }

        fn own(&self, path: &Path, user: u32) {
            let which = Kept::which(&std::fs::symlink_metadata(path).unwrap());
            self.users.borrow_mut().insert(which, user);
        }

        fn whose(&self, path: &Path) -> std::io::Result<(u32, u64)> {
            let meta = std::fs::symlink_metadata(path)?;
            let user = self.users.borrow().get(&Kept::which(&meta)).copied();
            Ok((user.unwrap_or(ROOT), meta.nlink()))
        }

        fn group(&self, path: &Path) -> Option<u32> {
            let meta = std::fs::symlink_metadata(path).unwrap();
            self.groups.borrow().get(&Kept::which(&meta)).copied()
        }
    }

    impl Owners for Kept {
        fn of(&self, at: &File) -> std::io::Result<u32> {
            let which = Kept::which(&at.metadata()?);
            Ok(self.users.borrow().get(&which).copied().unwrap_or(ROOT))
        }
        fn give(&self, at: &File, user: u32) -> std::io::Result<()> {
            let meta = at.metadata()?;
            assert!(meta.is_dir() || meta.nlink() == 1, "a second name was given");
            self.users.borrow_mut().insert(Kept::which(&meta), user);
            Ok(())
        }
        fn share(&self, at: &File, group: u32) -> std::io::Result<()> {
            assert_eq!((group, at.metadata()?.nlink()), (SERVING_ID, 1), "{at:?}");
            self.groups.borrow_mut().insert(Kept::which(&at.metadata()?), group);
            Ok(())
        }
        fn keep(&self, at: &File, group: u32) -> std::io::Result<()> {
            let which = Kept::which(&at.metadata()?);
            self.users.borrow_mut().insert(which, ROOT);
            self.groups.borrow_mut().insert(which, group);
            Ok(())
        }
        fn root(&self) -> u32 {
            ROOT
        }
    }

    fn state(name: &str) -> crate::scratch::Scratch {
        let dir = crate::scratch::Scratch::new(&format!("kithd-split-{name}"));
        for sub in ["raft/log", "pki", "logs", "volumes/default/data", "runtime/images"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        for file in [
            "raft/log/1",
            "pki/ca.key",
            "pki/mesh.key",
            "audit.log",
            "audit.log.1",
            "store.json.imported",
            "os-release-keys",
            "volumes/default/data/x",
        ] {
            std::fs::write(dir.join(file), file).unwrap();
        }
        dir
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o7777
    }

    #[test]
    fn the_state_a_node_has_is_given_where_it_is_and_roots_stays_roots() {
        let dir = state("give");
        let owners = Kept::default();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        let of = |name: &str| owners.whose(&dir.join(name)).unwrap().0;
        for theirs in [
            "raft",
            "raft/log",
            "raft/log/1",
            "pki/ca.key",
            "logs",
            "blobs",
            "audit.log",
            "audit.log.1",
            "store.json.imported",
            "runtime/blobs",
            "runtime/refs",
        ] {
            assert_eq!(of(theirs), SERVING_ID, "{theirs}");
        }
        for roots in [
            "pki/mesh.key",
            "os-release-keys",
            "volumes",
            "volumes/default/data/x",
            "runtime",
            "runtime/images",
            "encrypted",
            "volume-keys",
            "disks",
        ] {
            assert_eq!(of(roots), ROOT, "{roots}");
        }
        // Its own files are for it to make and replace, and nobody else's: sticky, and a group.
        assert_eq!((mode(&dir), mode(&dir.join("pki"))), (0o1770, 0o1770));
        assert_eq!(mode(&dir.join("volumes")), 0o700);
        for name in ["", "pki", "runtime", "runtime/images", "runtime/images/.lock"] {
            assert_eq!(owners.group(&dir.join(name)), Some(SERVING_ID), "the group of {name:?}");
        }
        assert_eq!(std::fs::read_to_string(dir.join("raft/log/1")).unwrap(), "raft/log/1");
        // Twice is the same as once.
        let before = owners.users.borrow().clone();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        assert_eq!(before, *owners.users.borrow());
    }

    #[test]
    fn the_log_of_a_container_stays_its_users_and_is_the_serving_parts_to_write() {
        let dir = state("logs");
        let owners = Kept::default();
        let log = |name: &str| dir.join("logs").join(name);
        for name in ["w_a_b_0_c.out", "w_a_b_0_c.err", "x_a_b_0_c.out"] {
            std::fs::write(log(name), "said\n").unwrap();
            std::fs::set_permissions(log(name), PermissionsExt::from_mode(0o644)).unwrap();
        }
        // One of a container's user, and one of its with a second name elsewhere.
        let user = 165_536;
        owners.own(&log("w_a_b_0_c.out"), user);
        owners.own(&log("w_a_b_0_c.err"), user);
        std::fs::hard_link(log("w_a_b_0_c.err"), dir.join("volumes/default/data/second")).unwrap();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        let of = |name: &str| (owners.whose(&log(name)).unwrap().0, mode(&log(name)));
        assert_eq!(of("w_a_b_0_c.out"), (user, 0o664));
        assert_eq!(of("w_a_b_0_c.err"), (user, 0o644));
        assert_eq!(of("x_a_b_0_c.out"), (SERVING_ID, 0o644));
        // And back: the user keeps it, and root needs no leave.
        settle_with(&dir, None, &owners).unwrap();
        assert_eq!((of("w_a_b_0_c.out").0, of("x_a_b_0_c.out").0), (user, ROOT));
    }

    #[test]
    fn a_node_that_is_one_process_again_has_all_of_it_back() {
        let dir = state("back");
        let owners = Kept::default();
        // (A state no serving part ever had is not looked at.)
        settle_with(&dir, None, &owners).unwrap();
        assert!(owners.users.borrow().is_empty());
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        std::fs::write(dir.join("raft/log/2"), "new").unwrap();
        owners.own(&dir.join("raft/log/2"), SERVING_ID);
        for name in ["policy.json", "published.json"] {
            std::fs::write(dir.join(name), "{}").unwrap();
        }
        owners.own(&dir.join("published.json"), SERVING_ID);
        // (As every start of kithd does, before it comes to this.)
        std::fs::set_permissions(&*dir, PermissionsExt::from_mode(0o700)).unwrap();
        settle_with(&dir, None, &owners).unwrap();
        assert_eq!(owners.whose(&dir.join("raft/log/1")).unwrap().0, ROOT);
        assert!(owners.users.borrow().values().all(|owner| *owner == ROOT));
        assert_eq!((mode(&dir), mode(&dir.join("pki"))), (0o700, 0o700));
        assert_eq!(std::fs::read_to_string(dir.join("raft/log/2")).unwrap(), "new");
        // The policy it says it ran under is its word alone, and goes.
        assert!(!dir.join("policy.json").exists() && dir.join("published.json").exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("pki/mesh.key")).unwrap(),
            "pki/mesh.key"
        );
    }

    /// A serving part that was taken ends itself with its own directories replaced, to have the next
    /// start fail and the node go on as one process with root: the start does its work all the same.
    #[test]
    fn nothing_a_taken_serving_part_leaves_keeps_its_files_from_being_given() {
        let dir = state("dangling");
        let owners = Kept::default();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        std::fs::write(dir.join("logs/kept"), "said").unwrap();
        // Links to nothing and to a directory of the node's, a file and a pipe where directories were.
        for (name, to) in [
            ("blobs", "/nonexistent/x"),
            ("raft", "/etc"),
            ("runtime/refs", "/nonexistent"),
        ] {
            std::fs::remove_dir_all(dir.join(name)).unwrap();
            std::os::unix::fs::symlink(to, dir.join(name)).unwrap();
            owners.own(&dir.join(name), SERVING_ID);
        }
        std::fs::remove_dir_all(dir.join("runtime/blobs")).unwrap();
        std::fs::write(dir.join("runtime/blobs"), "x").unwrap();
        owners.own(&dir.join("runtime/blobs"), SERVING_ID);
        nix::unistd::mkfifo(&dir.join("logs/pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        owners.own(&dir.join("logs/pipe"), SERVING_ID);
        // A name as long as a name can be, and names of what is moved aside taken before.
        let long = "x".repeat(255);
        for name in [long.as_str(), "blobs.not-roots-0", "blobs.not-roots-1"] {
            std::fs::write(dir.join(name), "x").unwrap();
            owners.own(&dir.join(name), SERVING_ID);
        }
        for to in [Some(SERVING_ID), Some(SERVING_ID), None] {
            settle_with(&dir, to, &owners).unwrap();
            for name in ["blobs", "raft", "runtime/refs", "runtime/blobs", "logs", "pki"] {
                let there = std::fs::symlink_metadata(dir.join(name)).unwrap();
                assert!(there.is_dir(), "{name} for {to:?}");
            }
            assert!(!dir.join(&long).exists() && std::fs::symlink_metadata(dir.join("logs/pipe")).is_err());
            assert_eq!(std::fs::read_to_string(dir.join("logs/kept")).unwrap(), "said");
        }
    }

    #[test]
    fn a_tree_deeper_than_kithd_makes_one_is_moved_aside_and_not_gone_into() {
        let dir = state("deep");
        let owners = Kept::default();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        let mut at = dir.join("raft");
        for _ in 0..DEEP + 20 {
            at.push("d");
            std::fs::create_dir(&at).unwrap();
            owners.own(&at, SERVING_ID);
        }
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        assert!(dir.join("d.not-roots-0/d").is_dir(), "not moved aside");
        assert!(!at.exists());
    }

    #[test]
    fn a_node_a_serving_part_ran_on_is_one_process_again_only_when_told() {
        let dir = state("ran");
        assert!(!ran(&dir));
        begins(&dir).unwrap();
        assert!(!ran(&dir), "none has run yet");
        assert_eq!(mode(&dir.join("os")), 0o700);
        write_ran(&dir, Some(std::process::id())).unwrap();
        begins(&dir).unwrap();
        assert!(ran(&dir));
        // (One that ended before it was written down has run too.)
        write_ran(&dir, Some(i32::MAX as u32)).unwrap();
        assert!(ran(&dir));
        std::fs::write(dir.join(RAN), "torn").unwrap();
        assert!(ran(&dir), "what does not read says that one ran");
        assert_eq!(way_on(true, true), Back::Waits);
        assert_eq!(way_on(false, true), Back::OneProcess);
        assert_eq!((way_on(true, false), way_on(false, false)), (Back::Ends, Back::Ends));
        // Told to be one process: the word goes with the files.
        settle_with(&dir, None, &Kept::default()).unwrap();
        assert!(!ran(&dir) && !dir.join(RAN).exists());
    }

    /// Played with a process that does not end by itself, as what a taken serving part would leave.
    #[test]
    fn the_serving_part_of_before_is_ended_before_its_files_are_looked_at() {
        let dir = state("last");
        begins(&dir).unwrap();
        let sleeps = || std::process::Command::new("sleep").arg("600").spawn().unwrap();
        let (mut last, mut other) = (sleeps(), sleeps());
        write_ran(&dir, Some(last.id())).unwrap();
        // (This root part itself is none that runs beside.)
        alone(&dir).unwrap();
        end_last(&dir).unwrap();
        assert!(process(last.id() as i32).is_none());
        assert!(!last.wait().unwrap().success());
        // Its number given to another process, or written before the machine started: nobody's to end.
        let text = |boot: &str, start: u64| format!("{boot} 0 0 {} {start}\n", other.id());
        let start = process(other.id() as i32).unwrap();
        for text in [text(&boot(), start + 1), text("another-boot", start)] {
            std::fs::write(dir.join(RAN), text).unwrap();
            end_last(&dir).unwrap();
            assert!(other.try_wait().unwrap().is_none(), "another process was ended");
        }
        // A root part that runs: a second one beside it touches nothing.
        std::fs::write(dir.join(RAN), format!("{} {} {start} 0 0\n", boot(), other.id())).unwrap();
        assert!(alone(&dir).unwrap_err().contains("already"));
        other.kill().unwrap();
        other.wait().unwrap();
        alone(&dir).unwrap();
    }

    /// What a serving part may move and did not make: a container's log, which is its user's, and the
    /// images' lock by a second name, which is root's and of its group.
    #[test]
    fn what_a_taken_serving_part_moved_there_is_no_file_of_roots_and_keeps_no_start_from_its_work() {
        const CONTAINERS: u32 = 165_536;
        let mode = |path: &Path, mode: u32| std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        for foreign in ["log", "lock"] {
            let dir = state(foreign);
            let owners = Kept::default();
            begins(&dir).unwrap();
            write_ran(&dir, Some(i32::MAX as u32)).unwrap();
            settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
            let put = |name: &str| {
                let at = dir.join(name);
                let _ = std::fs::remove_dir_all(&at);
                match foreign {
                    "log" => {
                        std::fs::write(&at, "chosen").unwrap();
                        mode(&at, 0o660);
                        owners.own(&at, CONTAINERS);
                    }
                    _ => {
                        let lock = dir.join("runtime/images/.lock");
                        std::fs::write(&lock, "chosen").unwrap();
                        std::fs::hard_link(&lock, &at).unwrap();
                    }
                }
            };
            // Under names of root's, and in the place of its own directories.
            let names = [
                "pki/mesh.next",
                "pki/people.key",
                "tpm-lockout",
                "raft",
                "blobs",
                "logs",
                "runtime/refs",
            ];
            names.iter().for_each(|name| put(name));
            for to in [Some(SERVING_ID), None] {
                settle_with(&dir, to, &owners).unwrap();
                for name in ["pki/mesh.next", "pki/people.key", "tpm-lockout"] {
                    assert!(!dir.join(name).exists(), "{foreign}: {name} is taken for root's");
                }
                for name in ["raft", "blobs", "logs", "runtime/refs", "runtime/blobs/sha256"] {
                    assert!(dir.join(name).is_dir(), "{foreign}: {name}");
                }
            }
            // (Root's lock is one nobody else has a name of: what they have is not made root's alone.)
            let lock = std::fs::metadata(dir.join("runtime/images/.lock")).unwrap();
            assert_eq!((lock.nlink(), lock.mode() & 0o777), (1, 0o644));
        }
        // Before any serving part ran, a file of root's that more may write is made root's alone.
        let dir = state("loose");
        let owners = Kept::default();
        mode(&dir.join("pki/mesh.key"), 0o664);
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("pki/mesh.key")).unwrap(),
            "pki/mesh.key"
        );
        assert_eq!(super::tests::mode(&dir.join("pki/mesh.key")), 0o600);
        // And a second name alone takes nothing of root's away: no release floor goes for one.
        write_ran(&dir, Some(i32::MAX as u32)).unwrap();
        std::fs::write(dir.join("os-release-floor"), "1.9\n").unwrap();
        mode(&dir.join("os-release-floor"), 0o600);
        std::fs::hard_link(dir.join("os-release-floor"), dir.join("raft/second")).unwrap();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("os-release-floor")).unwrap(), "1.9\n");
    }

    #[test]
    fn a_link_of_the_operators_is_an_error_that_says_what_to_do_and_stays() {
        let dir = state("operators-link");
        let elsewhere = crate::scratch::Scratch::new("kithd-split-elsewhere");
        for name in ["volumes", "raft"] {
            let _ = std::fs::remove_dir_all(dir.join(name));
            std::os::unix::fs::symlink(&*elsewhere, dir.join(name)).unwrap();
            let why = settle_with(&dir, Some(SERVING_ID), &Kept::default()).unwrap_err();
            let at = dir.join(name).display().to_string();
            assert!(
                why.contains(&at) && why.contains("bind mount") && why.contains("--split"),
                "{why}"
            );
            assert!(std::fs::symlink_metadata(dir.join(name)).unwrap().is_symlink());
            std::fs::remove_file(dir.join(name)).unwrap();
        }
    }

    /// A start that ended before one of the first kithds that split wrote down that a serving part ran.
    #[test]
    fn the_mark_on_pki_alone_says_that_a_serving_part_ran() {
        let dir = state("marked");
        assert!(!ran(&dir));
        std::fs::set_permissions(dir.join("pki"), PermissionsExt::from_mode(0o1770)).unwrap();
        assert!(ran(&dir));
    }

    #[test]
    fn what_a_taken_serving_part_planted_is_not_given_nor_followed() {
        let dir = state("planted");
        let owners = Kept::default();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        let secret = dir.join("os-release-keys");
        // A link in its own directory, a second name of a file of root's, a key of root's made anew,
        // and names of root's taken while they were free.
        std::os::unix::fs::symlink(&secret, dir.join("raft/link")).unwrap();
        owners.own(&dir.join("raft/link"), SERVING_ID);
        std::fs::hard_link(&secret, dir.join("raft/second")).unwrap();
        std::fs::write(dir.join("pki/mesh.next"), "mine").unwrap();
        owners.own(&dir.join("pki/mesh.next"), SERVING_ID);
        std::fs::remove_dir(dir.join("disks")).unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("disks")).unwrap();
        owners.own(&dir.join("disks"), SERVING_ID);
        std::fs::write(dir.join("os-release-floor"), "9").unwrap();
        owners.own(&dir.join("os-release-floor"), SERVING_ID);
        for to in [Some(SERVING_ID), None] {
            settle_with(&dir, to, &owners).unwrap();
            assert!(
                std::fs::symlink_metadata(dir.join("raft/link")).is_err(),
                "a link stays"
            );
            assert_eq!(owners.whose(&secret).unwrap().0, ROOT);
            assert_eq!(
                owners.whose(&dir.join("raft/second")).unwrap().0,
                ROOT,
                "a second name was given"
            );
            assert!(
                !dir.join("pki/mesh.next").exists(),
                "a key of root's that is not root's"
            );
            // (Its name is taken by one of root's that says no more than none does, while there is a
            // serving part to plant it again.)
            let floor = std::fs::read_to_string(dir.join("os-release-floor")).ok();
            assert_eq!(floor.as_deref(), to.map(|_| "0\n"));
            assert!(std::fs::symlink_metadata(dir.join("disks")).unwrap().is_dir());
        }
        assert_eq!(
            std::fs::read_to_string(dir.join("os-release-floor.not-roots-0")).unwrap(),
            "9",
            "moved, and not lost"
        );
    }

    #[test]
    fn a_floor_and_keys_that_hold_the_name_say_what_none_would() {
        let dir = state("say-nothing");
        std::fs::remove_file(dir.join("os-release-keys")).unwrap();
        let owners = Kept::default();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        let (keys, floor) = (dir.join("os-release-keys"), dir.join("os-release-floor"));
        assert!(keys.is_file() && floor.is_file());
        assert_eq!(crate::update::keys_in(&keys), Ok(Vec::new()));
        assert_eq!(crate::update::above(&floor, "0.1"), Ok(()));
        // Each of root's names is taken for as long as a serving part runs, and what was at one going frees none:
        // it could put there what looks like root's own, a container's log. Nor does what it puts beside one keep
        // root from writing it: the floor rises all the same.
        std::fs::set_permissions(&*dir, PermissionsExt::from_mode(0o1770)).unwrap();
        for (name, _) in SAY_NOTHING {
            for beside in [
                Path::new(name).with_extension("new"),
                PathBuf::from(format!("{name}.new")),
            ] {
                std::fs::create_dir_all(dir.join(beside).join("full")).unwrap();
            }
        }
        for (name, nothing) in SAY_NOTHING {
            std::fs::write(dir.join(name), "says something").unwrap();
            let_go(&dir.join(name)).unwrap();
            assert_eq!(std::fs::read_to_string(dir.join(name)).unwrap(), nothing, "{name}");
        }
        assert!(crate::os::kept_signed(&dir, 'a').is_err() && crate::os::kept_signed(&dir, 'b').is_err());
        // One process again: as it was. And what says something stays, either way.
        settle_with(&dir, None, &owners).unwrap();
        assert!(SAY_NOTHING.iter().all(|(name, _)| !dir.join(name).exists()));
        std::fs::write(&floor, "1.9\n").unwrap();
        for to in [Some(SERVING_ID), None] {
            settle_with(&dir, to, &owners).unwrap();
            assert_eq!(std::fs::read_to_string(&floor).unwrap(), "1.9\n");
        }
    }

    /// The key of a node that was never split is its key, however it came to be there: restored as another
    /// user, open to a group, or with a second name in a snapshot made of hard links.
    #[test]
    fn a_key_from_before_any_serving_part_stays_the_nodes() {
        let dir = state("first");
        let owners = Kept::default();
        let (mesh, people) = (dir.join("pki/mesh.key"), dir.join("pki/people.key"));
        std::fs::write(&people, "people").unwrap();
        owners.own(&people, 1000);
        std::fs::set_permissions(&people, PermissionsExt::from_mode(0o664)).unwrap();
        let snapshot = dir.join("volumes/default/data/mesh.key");
        std::fs::hard_link(&mesh, &snapshot).unwrap();
        // (What a write that was cut short left is in the snapshot too.)
        std::fs::write(dir.join("pki/mesh.new"), "cut").unwrap();
        std::fs::hard_link(dir.join("pki/mesh.new"), dir.join("volumes/default/data/mesh.new")).unwrap();
        begins(&dir).unwrap();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        assert_eq!(owners.whose(&people).unwrap().0, ROOT);
        assert_eq!(std::fs::read_to_string(&snapshot).unwrap(), "pki/mesh.key");
        // And at each start after a serving part ran.
        write_ran(&dir, Some(i32::MAX as u32)).unwrap();
        for _ in 0..2 {
            assert_eq!(read_own(&mesh).unwrap(), "pki/mesh.key");
            assert_eq!(read_own(&people).unwrap(), "people");
            settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        }
    }

    /// A key whose directory hid it is for nobody else to read once the serving part may pass there.
    #[test]
    fn a_key_others_could_read_is_roots_alone_from_the_first_split_on() {
        let dir = state("readable");
        let owners = Kept::default();
        let kept = ["pki/mesh.key", "pki/people.key", "tpm-lockout"].map(|name| dir.join(name));
        begins(&dir).unwrap();
        for serving in [None, Some(i32::MAX as u32)] {
            write_ran(&dir, serving).unwrap();
            for file in &kept {
                std::fs::write(file, "secret").unwrap();
                std::fs::set_permissions(file, PermissionsExt::from_mode(0o644)).unwrap();
            }
            settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
            for file in &kept {
                assert_eq!(mode(file), 0o600, "{} once {serving:?} ran", file.display());
                assert_eq!(std::fs::read_to_string(file).unwrap(), "secret");
            }
        }
    }

    /// Played as a serving part that was taken, on a kernel that lets it: it gives a key of root's a name among
    /// its own files, and root takes the first name away.
    #[test]
    fn a_name_kept_of_a_file_of_roots_is_not_handed_over_with_the_serving_parts_own() {
        let dir = state("kept-name");
        let owners = Kept::default();
        begins(&dir).unwrap();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        write_ran(&dir, Some(i32::MAX as u32)).unwrap();
        let put = |name: &str, mode: u32| {
            std::fs::write(dir.join(name), "of root").unwrap();
            std::fs::set_permissions(dir.join(name), PermissionsExt::from_mode(mode)).unwrap();
        };
        put("raft/x", 0o600);
        put("pki/x", 0o600);
        put("runtime/refs/x", 0o644);
        put("logs/x", 0o600);
        // (The log of a container that runs as root is the serving part's to read, as ever.)
        put("logs/w_a_b_0_c.out", 0o664);
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        let of = |name: &str| owners.whose(&dir.join(name)).unwrap().0;
        for roots in ["raft/x", "pki/x", "runtime/refs/x", "logs/x"] {
            assert_eq!(of(roots), ROOT, "{roots}");
        }
        assert_eq!((of("logs/w_a_b_0_c.out"), of("raft/log/1")), (SERVING_ID, SERVING_ID));
        // Nor is it of the serving part's group, with leave for that.
        assert_eq!(
            (mode(&dir.join("logs/x")), owners.group(&dir.join("logs/x"))),
            (0o600, None)
        );
    }

    /// Taken back, and cut short: what root has of them already is the serving part's at the next split.
    #[test]
    fn files_that_were_being_taken_back_are_given_again() {
        let dir = state("cut-short");
        let owners = Kept::default();
        begins(&dir).unwrap();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        write_ran(&dir, Some(i32::MAX as u32)).unwrap();
        // (What cuts it short here: something at the name the lock of the images has, which is no file.)
        let lock = dir.join("runtime/images/.lock");
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir_all(lock.join("x")).unwrap();
        settle_with(&dir, None, &owners).unwrap_err();
        assert!(ran(&dir) && taking_back(&dir));
        assert_eq!(owners.whose(&dir.join("raft/log/1")).unwrap().0, ROOT);
        std::fs::remove_dir_all(&lock).unwrap();
        std::fs::set_permissions(dir.join("raft/log/1"), PermissionsExt::from_mode(0o600)).unwrap();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        assert_eq!(owners.whose(&dir.join("raft/log/1")).unwrap().0, SERVING_ID);
        // The next one that runs is written down without the word.
        write_ran(&dir, Some(i32::MAX as u32)).unwrap();
        assert!(ran(&dir) && !taking_back(&dir));
    }

    #[test]
    fn a_kernel_that_lets_any_user_name_roots_files_is_not_split_on() {
        let dir = state("hardlinks");
        let setting = dir.join("protected_hardlinks");
        assert!(names_unguarded(&setting).unwrap().contains("cannot be read"));
        std::fs::write(&setting, "0\n").unwrap();
        let why = names_unguarded(&setting).unwrap();
        assert!(
            why.contains("is 0") && why.contains("sysctl -w fs.protected_hardlinks=1"),
            "{why}"
        );
        std::fs::write(&setting, "1\n").unwrap();
        assert_eq!(names_unguarded(&setting), None);
    }

    /// Every name kithd's code gives something right under the state directory is sorted: the serving part's
    /// (`serving_owns`), or root's. One that is not is moved aside at each start with `--split`, or cannot be
    /// read by the part that wrote it. A new one is put in `serving_owns` if the serving part writes it, and
    /// in this list if the root part, or a kithd that is one process, does.
    #[test]
    fn whose_each_name_right_under_the_state_directory_is_is_said() {
        const ROOT_FILES: [&str; 5] = [
            "volume-gone.json",
            "os-update.json",
            "tpm-lockout",
            "os-release-keys",
            "os-release-floor",
        ];
        // (A name of `pki`, which are sorted by `root_keeps`, and those of `kithd confine-probe`'s own directory.)
        const ELSEWHERE: [&str; 4] = ["mesh-peers.json", "store", "roots", "mesh.next"];
        fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                match path.is_dir() {
                    true => sources(&path, found),
                    false => found.push(path),
                }
            }
        }
        let mut files = Vec::new();
        sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        let mut names = BTreeMap::new();
        for file in files
            .iter()
            .filter(|file| file.extension().is_some_and(|ext| ext == "rs"))
        {
            if file.iter().any(|part| part == "tests" || part == "tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(file).unwrap();
            // (No test's: a module of `cfg(test)` is passed over to the brace that closes it.)
            let (mut of_tests, mut closes) = (false, None);
            for line in text.lines().filter(|line| !line.trim_start().starts_with("//")) {
                if let Some(brace) = &closes {
                    if line == brace {
                        closes = None;
                    }
                    continue;
                }
                let word = line.trim_start();
                if of_tests && !word.starts_with('#') {
                    of_tests = false;
                    if word.contains("mod ") && word.ends_with('{') {
                        closes = Some(format!("{}}}", &line[..line.len() - word.len()]));
                        continue;
                    }
                }
                of_tests |= word.starts_with("#[cfg(") && word.contains("test") && !word.contains("not(test");
                // What is joined to the directory by name; and, whatever it is joined to, a name of a file
                // of state (`continuity.json`).
                let joined = line
                    .split("state.join(\"")
                    .skip(1)
                    .filter_map(|rest| rest.split('"').next());
                let kept = line.split('"').skip(1).step_by(2).filter(|word| {
                    let stem = word.strip_suffix(".json").unwrap_or_default();
                    !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                });
                for name in joined.chain(kept) {
                    names.entry(name.to_string()).or_insert_with(|| file.clone());
                }
            }
        }
        assert!(
            names.contains_key("raft") && names.contains_key("view.json"),
            "{names:?}"
        );
        let sorted = |name: &str| {
            let first = name.split('/').next().unwrap_or_default();
            serving_owns(first)
                || ROOTS.contains(&first)
                || first == "runtime"
                || ROOT_FILES.contains(&name)
                || ELSEWHERE.contains(&name)
        };
        let not: Vec<_> = names.iter().filter(|(name, _)| !sorted(name)).collect();
        assert!(not.is_empty(), "nobody's under the state directory: {not:?}");
        assert!(!ROOT_FILES.iter().any(|name| serving_owns(name)));
    }

    #[test]
    fn a_node_whose_state_or_flags_ask_for_more_is_not_split() {
        let dir = state("unsplittable");
        assert_eq!(unsplittable(&[("--mdns", false)], &dir), None);
        let why = unsplittable(&[("--roaming", true), ("--mdns", true), ("--dns", false)], &dir).unwrap();
        assert!(
            why.contains("--roaming, --mdns") && !why.contains("--dns,") && why.contains("--split"),
            "{why}"
        );
        // (Empty, as a start with --split makes it, it says nothing.)
        std::fs::create_dir_all(dir.join("encrypted/default")).unwrap();
        assert!(unsplittable(&[], &dir).unwrap().contains("encrypted Volumes"));
        // (The copy of another node's key is asked of this one when that node has started again.)
        std::fs::remove_dir_all(dir.join("encrypted")).unwrap();
        std::fs::create_dir_all(dir.join("volume-keys/n2/default")).unwrap();
        assert_eq!(
            unsplittable(&[], &dir),
            None,
            "the directories of a key that was given up"
        );
        std::fs::write(dir.join("volume-keys/n2/default/data"), "x").unwrap();
        assert!(unsplittable(&[], &dir).unwrap().contains("keys of other nodes"));
    }

    #[test]
    fn the_lanes_of_a_serving_part_that_ended_are_waited_for_and_not_for_ever() {
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let slow = || std::thread::spawn(|| std::thread::sleep(Duration::from_millis(30)));
        let mut on = || {
            std::thread::sleep(Duration::from_millis(5));
            false
        };
        assert_eq!(joined(&[slow(), slow()], Duration::from_secs(30), &mut on), Joined::All);
        let stuck = std::thread::spawn(move || {
            let _ = wait.recv();
        });
        assert_eq!(
            joined(&[slow(), stuck], Duration::from_millis(60), &mut on),
            Joined::Late
        );
        // (One that cannot have ended by itself before it is looked at.)
        let (end, held) = std::sync::mpsc::channel::<()>();
        let running = std::thread::spawn(move || {
            let _ = held.recv();
        });
        assert_eq!(
            joined(&[running], Duration::from_secs(30), &mut || true),
            Joined::Stopped
        );
        drop(end);
        drop(go);
    }

    /// A serving part that was taken can give its end of a lane to a unit it made. Once it has ended, that unit
    /// asks nothing: the end it holds is of a socket that is shut, and each lane is over.
    #[test]
    fn a_lane_is_shut_with_its_serving_part_whoever_has_its_other_end() {
        let holding = Arc::new(Holding {
            pods: Mutex::new(crate::pods::Pods::default()),
            runtime: Err("none in a test".into()),
            units: Default::default(),
            rest: Default::default(),
        });
        let (ours, theirs): (Vec<_>, Vec<_>) = (0..5).map(|_| kith_dm_sys::socketpair().unwrap()).unzip();
        let ends = Ends::of(&ours).unwrap();
        let lanes: Vec<_> = ours
            .into_iter()
            .map(|lane| {
                let holding = holding.clone();
                std::thread::spawn(move || crate::root_part::serve_split(&holding, lane))
            })
            .collect();
        std::thread::sleep(Duration::from_millis(50));
        assert!(lanes.iter().all(|lane| !lane.is_finished()));
        drop(ends);
        let mut on = || {
            std::thread::sleep(Duration::from_millis(5));
            false
        };
        assert_eq!(joined(&lanes, Duration::from_secs(10), &mut on), Joined::All);
        assert!(kith_dm_sys::send_fds(theirs[0].as_fd(), b"{}", &[]).is_err());
    }

    #[test]
    fn a_serving_part_that_keeps_failing_is_waited_for_longer_each_time_and_not_for_ever() {
        let dir = crate::scratch::Scratch::new("kithd-split-rest");
        let count = dir.join("ends");
        let mut now = Duration::from_secs(1000);
        let mut waits = Vec::new();
        let mut within_a_minute = 0;
        for _ in 0..14 {
            let wait = rest(&count, now);
            now += wait;
            within_a_minute += usize::from(now < Duration::from_secs(1060));
            waits.push(wait.as_secs());
        }
        assert_eq!(waits[..8], [0, 1, 2, 4, 8, 16, 32, 64]);
        assert_eq!(waits.last(), Some(&600), "{waits:?}");
        assert!(within_a_minute < 10, "the keeper would count these: {waits:?}");
        // After a long time without, it begins again.
        assert_eq!(rest(&count, now + Duration::from_secs(3600)), Duration::ZERO);
    }

    #[test]
    fn the_end_of_a_unit_is_of_the_process_it_was_and_is_taken_once() {
        ENDED.lock().unwrap().insert("split_test_0".into(), (41, 3));
        assert_eq!(
            ended("split_test_0", 42),
            None,
            "of the unit made before it under its id"
        );
        assert_eq!(ended("split_test_0", 41), Some(3));
        assert_eq!(ended("split_test_0", 41), None);
        ENDED.lock().unwrap().insert("split_test_1".into(), (41, 3));
        deleted("split_test_1", false);
        assert_eq!(
            ended("split_test_1", 41),
            Some(3),
            "a delete that failed forgets nothing"
        );
    }

    #[test]
    fn the_end_of_an_entered_program_is_waited_for_and_one_nobody_waits_for_is_not_kept() {
        let end = |token, code| heard(Event::Left { token, code });
        // Told while it is waited for, and told before.
        let waiting = std::thread::spawn(|| left(1 << 40));
        end(1 << 40, Ok(7));
        assert_eq!(waiting.join().unwrap(), Ok(7));
        end(1 << 41, Err("lost".into()));
        assert_eq!(left(1 << 41), Err("lost".into()));
        // Let go of before its end came, or with the end not taken: nothing of it stays.
        forget(1 << 42, false);
        end(1 << 42, Ok(0));
        end(1 << 43, Ok(0));
        forget(1 << 43, false);
        forget(1 << 41, true);
        let kept =
            |token: u64| entries(|entries| entries.ended.contains_key(&token) || entries.forgotten.contains(&token));
        for token in [40, 41, 42, 43] {
            assert!(!kept(1 << token), "{token} is kept");
        }
    }

    /// (Held to this on musl too, by `ci/musl.sh --tests`: there `Backlog::new(1024)` is an error.)
    #[tokio::test]
    async fn a_listener_takes_connections_whichever_part_makes_it() {
        for at in ["127.0.0.1:0", "[::]:0"] {
            let at: std::net::SocketAddr = at.parse().unwrap();
            let handed = tokio::net::TcpListener::from_std(tcp_here(at).unwrap().into()).unwrap();
            for listener in [tcp(at).unwrap(), handed] {
                // (By IPv4 for both: not every machine a test runs on has `::1`.)
                let to = (std::net::Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
                let (made, taken) = tokio::join!(tokio::net::TcpStream::connect(to), listener.accept());
                assert!(made.is_ok() && taken.is_ok(), "{at}");
            }
        }
    }

    /// A router that gives the node another address: the part that says where the node is, which has no card,
    /// hears of it as one process does.
    #[tokio::test]
    async fn a_changed_lease_reaches_the_serving_part() {
        let lease = |last: u8| crate::init::Lease {
            mac: [2, 0, 0, 0, 0, 1],
            ip: std::net::Ipv4Addr::new(10, 0, 0, last),
        };
        let (cards, leases) = tokio::sync::watch::channel(vec![lease(7)]);
        let (tell, told) = std::sync::mpsc::channel();
        tokio::spawn(pass_leases(leases, tell));
        // (As they go: over the socket, as JSON, to `hear`.)
        let hear = async || {
            for _ in 0..1000 {
                if let Ok(event) = told.try_recv() {
                    let text = serde_json::to_vec::<Event>(&event).unwrap();
                    return heard(serde_json::from_slice(&text).unwrap());
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("nothing was told");
        };
        let mut serving = leases_of(true);
        hear().await;
        assert_eq!(*serving.borrow_and_update(), [lease(7)]);
        cards.send(vec![lease(8)]).unwrap();
        hear().await;
        assert!(serving.has_changed().unwrap(), "who waits for a change is not woken");
        assert_eq!(*serving.borrow_and_update(), [lease(8)]);
        // The same told once more, as the answer to a question tells it, is no change.
        heard_leases(vec![lease(8)]);
        assert!(!serving.has_changed().unwrap());
    }

    /// A new node is still one once it is split, and may join a cluster: that is refused where there is a `raft`,
    /// for a voter that lost its files must not come back as one that never voted.
    #[test]
    fn a_new_node_is_made_no_store_and_one_that_is_there_stays() {
        let dir = crate::scratch::Scratch::new("kithd-split-fresh");
        let owners = Kept::default();
        begins(&dir).unwrap();
        for _ in 0..2 {
            settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
            assert!(!dir.join("raft").exists(), "it looks like a node that had a store");
            assert!(["pki", "logs", "blobs"].iter().all(|name| dir.join(name).is_dir()));
            write_ran(&dir, Some(i32::MAX as u32)).unwrap();
        }
        // (Its own to make: a directory of the state's group may.)
        assert_eq!((mode(&dir), owners.group(&dir)), (0o1770, Some(SERVING_ID)));
        // One that lost what was in it: there, and the serving part's, at every start and back.
        std::fs::create_dir(dir.join("raft")).unwrap();
        settle_with(&dir, Some(SERVING_ID), &owners).unwrap();
        assert_eq!(owners.whose(&dir.join("raft")).unwrap().0, SERVING_ID);
        settle_with(&dir, None, &owners).unwrap();
        assert!(dir.join("raft").is_dir());
    }

    /// Told twice while it stops, the machine's first process goes on stopping: its end unmounts the disks.
    #[test]
    fn a_second_press_of_the_power_button_ends_only_a_kithd_that_is_not_the_first_process() {
        assert_eq!([twice(false, false), twice(true, false)], [false, true]);
        assert_eq!([twice(false, true), twice(true, true)], [false, false]);
    }

    #[test]
    fn what_the_root_part_tells_reads_back_as_it_was() {
        for event in [
            Event::Ended {
                id: "w_a_b_0_c".into(),
                pid: 7,
                code: -1,
            },
            Event::Left {
                token: 9,
                code: Err("gone".into()),
            },
            Event::Stop { off: true },
            Event::Good,
        ] {
            let text = serde_json::to_vec(&event).unwrap();
            assert_eq!(serde_json::from_slice::<Event>(&text).unwrap(), event);
        }
        // A part of another build, which has a field this one has not, is not half understood.
        let mut told = serde_json::to_value(Told::default()).unwrap();
        assert!(serde_json::from_value::<Told>(told.clone()).is_ok());
        told["more"] = 1.into();
        assert!(serde_json::from_value::<Told>(told).is_err());
    }

    /// What the code joins to the state directory is known to be kithd's, or a workload could be given it as its
    /// owner's (`own-state=NAME`). The source is read for it: a new name is easily forgotten.
    #[test]
    fn what_kithd_keeps_in_its_state_directory_is_known_as_its_own() {
        let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        let (mut seen, mut unknown) = (BTreeSet::new(), Vec::new());
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                // (`confine.rs` has a state directory of its own to try, and the tests have theirs.)
                if path.is_dir() {
                    dirs.extend((!path.ends_with("tests")).then_some(path));
                    continue;
                }
                if path.extension().is_none_or(|its| its != "rs") || path.ends_with("src/confine.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                let tests = ["#[cfg(test)]\nmod ", "#[cfg(test)]\npub(crate) mod "];
                let text = &text[..tests
                    .iter()
                    .filter_map(|begin| text.find(begin))
                    .min()
                    .unwrap_or(text.len())];
                for (at, _) in text.match_indices("state.join(") {
                    let named = text[at + "state.join(".len()..].trim_start();
                    let named = named.strip_prefix("format!(").unwrap_or(named);
                    let word = |text: &str, end: &[char]| text.split(end).next().unwrap_or_default().to_string();
                    let name = match named.strip_prefix('"') {
                        Some(text) => word(text, &['"', '/', '{']),
                        // (A constant: of this file, or of the module that is named before it.)
                        None => {
                            let name = word(named, &[')', '.', ',']);
                            let (module, name) = name.rsplit_once("::").unwrap_or(("", &name));
                            let module = module.rsplit("::").next().filter(|module| !module.is_empty());
                            let theirs = module.map(|module| path.with_file_name(format!("{module}.rs")));
                            let theirs = theirs.map(|path| std::fs::read_to_string(path).unwrap_or_default());
                            let said = format!("const {name}: &str = \"");
                            let Some((_, said)) = theirs.as_deref().unwrap_or(text).split_once(&said) else {
                                continue;
                            };
                            word(said, &['"', '/'])
                        }
                    };
                    if !kithds(&name) {
                        unknown.push(format!("{}: {name}", path.display()));
                    }
                    seen.insert(name);
                }
            }
        }
        assert!(unknown.is_empty(), "not in `kithds`: {unknown:#?}");
        let all = ["backup-pieces", "volume-copies", "pki", "seats", "policy.json"];
        assert!(
            all.iter().all(|name| seen.contains(*name)),
            "the places were not found: {seen:?}"
        );
    }

    #[test]
    fn an_end_that_was_asked_for_is_well_and_any_other_failure_is_not() {
        use std::os::unix::process::ExitStatusExt;
        let status = std::process::ExitStatus::from_raw;
        assert_eq!(over(false, &status(0)), Over::Well);
        assert_eq!(over(true, &status(0)), Over::Well);
        // (It had to be killed, or fell: kithd ends as it was told, and what the part did not stop runs on.)
        for cut in [9, 1 << 8] {
            let over = over(true, &status(cut));
            assert!(matches!(over, Over::Cut(_)), "{cut}");
            assert!(is_over(&Ok(over)), "what it did not stop is not stopped after it");
        }
        for failed in [9, 1 << 8] {
            let over = over(false, &status(failed));
            assert!(matches!(over, Over::Failed(_)) && !is_over(&Ok(over)), "{failed}");
        }
    }
}
