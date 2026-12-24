//! What the serving part asks of the root part only where it is a process of its own
//! (docs/adr-privilege.md, "What is built"): in one process each of these is a call of the code
//! that does it, and `kithd --split` sends it here. One list, [`More`], checked as [`Request`]s are:
//! for what is asked and never for who asks. Everything of it names things (a unit, a pod, a
//! replica, an image, an address), and the root part finds the path.

use super::*;
use kith_mesh::pod::Egress;
use nix::sys::memfd::{MemFdCreateFlag, memfd_create};
use std::io::{Read, Write};
use std::time::SystemTime;

/// The most a map's files are, all together, as the JSON that crosses (a Secret or a ConfigMap is
/// at most 1 MiB in the store; its text may take six bytes a character here).
const MOST_FILES: u64 = 8 << 20;
/// The most pods one count is of, and names one list has.
const MOST_NAMES: usize = 8192;
/// The most a job to render is (a package and its values), as JSON.
const MOST_JOB: u64 = 64 << 20;
/// The most the people of a node are, as JSON: as many as its range has addresses, and their levels.
const MOST_PEOPLE: u64 = 64 << 20;
/// The most programs entered with at once (each a process and a thread of root's): far more than a node's
/// probes and shells come to.
const MOST_ENTERED: usize = 1024;

/// See the top of this file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum More {
    /// What the root part is told once, or when it changes.
    Tell(Tell),
    /// A socket bound to a port a process that is not root may not have. An address the node does
    /// not have yet is taken (`IP_FREEBIND`), as the DNS of the pods is before the first pod.
    Open { address: IpAddr, port: u16, proto: Proto },
    /// The pod of the unit `unit`, one taken back from a kithd before this: its network with it.
    PodBack {
        unit: String,
        pod: String,
        owner: String,
        egress: Option<Vec<Egress>>,
    },
    /// The pods that stay: every other is let go.
    PodsKeep { pods: BTreeSet<String> },
    /// What the pods of each owner may reach now (an owner it does not name keeps its own).
    PodRules {
        wanted: BTreeMap<String, Option<Vec<Egress>>>,
    },
    /// The Services' addresses and ports: the only ones of the node's own a pod reaches by TCP.
    PodServices { services: Vec<(IpAddr, u16)> },
    /// A datagram socket made inside the pod's namespace, for what is sent on to it.
    PodDatagrams { pod: String },
    /// The directory of a Volume a unit mounts, made if it is not there: its path. (The root part
    /// opens it itself where the unit is made; no descriptor of it crosses.)
    Volume(Place),
    /// The files of a map a container mounts, written whole (their text comes beside the request).
    Files { at: Replica, mode: u32 },
    /// The one file `path` of a map written before, to be mounted alone.
    File { at: Replica, path: String },
    /// A scratch directory of a replica.
    Scratch {
        replica: String,
        name: String,
        memory: bool,
        private: bool,
    },
    /// The replicas that stay: the directory of every other is set aside. Says whether any waits to
    /// be removed.
    ReplicasKeep { replicas: BTreeSet<String> },
    /// What was set aside is removed. Says whether anything could not be.
    RemoveGone,
    /// The scratch of a replaced pod set aside, or (`sweep`) what is set aside of it removed.
    Aside { pod: String, sweep: bool },
    /// The project the pod's files are in, held to `limit` bytes.
    Project { pod: String, limit: Option<u64> },
    /// What each pod's units wrote outside its volumes.
    Count { pods: Vec<Counting> },
    /// The images nothing uses: `keep` are the references in use, `floor` the caller's start, and
    /// what a removal cut short left goes, with the layers no image names written before `tidy`.
    Unused {
        keep: Vec<String>,
        floor: SystemTime,
        tidy: Option<SystemTime>,
    },
    /// The minor NVIDIA's driver gives its card at this place on the PCI bus: its files are in no /proc but
    /// the node's.
    Nvidia { address: String },
    /// The DHCP leases of the node's cards (`split::awaiting_boot_lease`).
    Leases,
    /// The serving part runs (`split::beats`).
    Beat,
    /// The address the network gave this machine, where kithd asked for one.
    Address,
    /// The clock set to `us` microseconds since 1970 (`rtc`: the hardware one).
    Clock { us: i64, rtc: bool },
    /// A program run in the container of the unit `id`: its ends come back beside the answer.
    Enter {
        id: String,
        argv: Vec<String>,
        options: kith_runtime::Options,
    },
    /// What is asked of a program entered with.
    Entered { token: u64, how: Leave },
    /// A package's templates rendered: the job comes beside the request with where to write the answer.
    Render,
    /// The people's device up, for the cluster whose mesh is `mesh` and whose people are `people`; this node is
    /// `name` in it. The port, the key, the table and the rules are the root part's own.
    PeopleUp {
        mesh: Ipv6Addr,
        people: Ipv6Addr,
        name: String,
    },
    /// The people on that device and what each reaches (`levels::Asked`, which comes beside the request).
    People,
    /// The people's device, its table and its rules taken away.
    PeopleGone,
    /// What the lock record of the encrypted state is asked (`crypt::Keeper`): the state's key and the
    /// record's secret are the root part's, and in no answer.
    Lock(crate::crypt::Lock),
    /// What an update of kith OS asks of the slots, the release keys and the floor (`update::system`): one that
    /// is taken comes beside the request.
    System(crate::update::system::Ask),
}

/// What the root part is told of the cluster and the store. (A second telling that differs is
/// refused where [`Book`] refuses it.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Tell {
    /// The cluster's range and this node's name in it, once: its pods' network is what follows.
    Node { prefix: Ipv6Addr, name: String },
    /// The mesh's port and this node's name. (The interface and the key's file are the root part's.)
    Mesh { port: u16, name: String },
    /// The cluster's range.
    Prefix(Ipv6Addr),
    /// The Services' range of the cluster, and this node's IPv4 one if it has one.
    Services(Ipv6Addr, bool),
    /// The device nodes the claims came to: each is looked at again here.
    Claim(BTreeSet<PathBuf>),
}

/// Whose files: `<base>/replicas/<replica>/files/<container>/<name>`, on the state disk or in memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replica {
    pub replica: String,
    pub container: String,
    pub name: String,
    pub memory: bool,
}

/// One pod to count: its units, whose roots and cgroups are the root part's to know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counting {
    pub pod: String,
    pub limit: Option<u64>,
    pub held: bool,
    pub units: Vec<String>,
}

/// How a program entered with is left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Leave {
    /// Its terminal went away.
    Hangup,
    /// It and all it started end.
    End,
    /// Nobody holds it any more: ended, and forgotten.
    Gone,
}

/// What a [`More`] comes to.
#[derive(Debug, Serialize, Deserialize)]
pub enum Said {
    Done,
    Yes(bool),
    Path(PathBuf),
    Number(u32),
    Pod(Given),
    Address(Option<Ipv4Addr>),
    /// The leases, and whether a card of the boot is still waited for.
    Leases {
        asking: bool,
        live: Vec<crate::init::Lease>,
    },
    Minor(Option<u32>),
    Counted(Vec<Counted>),
    Unused {
        tidied: u64,
        unused: Vec<(String, SystemTime)>,
    },
    /// An entered program: by what it is asked of from now on, and which of its input, output, error
    /// and terminal come beside the answer.
    Entered {
        token: u64,
        ends: [bool; 4],
    },
    /// How the renderer ended, as its wait status; none: it was ended for the time it took.
    Rendered {
        ended: Option<i32>,
    },
    /// The people's device's public key.
    Key(kith_mesh::Key),
    /// What could not be done of what was asked.
    Notes(Vec<String>),
    /// What the keeper of the lock record says.
    Locked(crate::crypt::Locked),
    System(crate::update::system::Told),
}

/// One pod as it was counted (`storage::Pod`'s numbers).
#[derive(Debug, Serialize, Deserialize)]
pub struct Counted {
    pub pod: String,
    pub bytes: u64,
    pub finished: bool,
    /// Its numbers are its project's, which holds it to its limit as it writes.
    pub held: bool,
    pub files: u64,
    pub most: u64,
}

/// Why a [`More`] is refused by what it says, or `Ok`.
pub fn check(more: &More, own: &BTreeSet<u16>) -> Result<(), String> {
    let few = |what: &str, n: usize| match n <= MOST_NAMES {
        true => Ok(()),
        false => Err(format!("{n} {what}: at most {MOST_NAMES}")),
    };
    match more {
        More::Tell(Tell::Mesh { name, .. } | Tell::Node { name, .. }) | More::PeopleUp { name, .. } => {
            kith_api::check_name(name)
        }
        More::People | More::PeopleGone => Ok(()),
        More::Tell(Tell::Claim(devices)) => few("devices", devices.len()),
        More::Tell(_) | More::RemoveGone | More::Address | More::Leases | More::Beat | More::Render | More::Lock(_) => {
            Ok(())
        }
        More::Open { address, port, .. } => {
            if own.contains(port) || OWN_PORTS.contains(port) {
                return Err(format!("port {port} is one kithd serves on itself"));
            }
            match address.is_multicast() || *port == 0 {
                true => Err(format!("{address} port {port}: not an address to listen on")),
                false => Ok(()),
            }
        }
        More::PodBack { unit, pod, .. } => label("unit id", unit).and_then(|()| label("pod id", pod)),
        More::PodsKeep { pods } => few("pods", pods.len()),
        More::PodRules { wanted } => few("owners", wanted.len()),
        More::PodServices { services } => few("Services", services.len()),
        More::PodDatagrams { pod } => label("pod id", pod),
        More::Volume(volume) => {
            names(&volume.namespace, &volume.name)?;
            crate::volumes::check_path(&volume.namespace, &volume.path)
        }
        More::Files { at, mode } => {
            at.check()?;
            match mode & !0o777 {
                0 => Ok(()),
                _ => Err(format!("mode {mode:o}: at most 777")),
            }
        }
        More::File { at, path } => at
            .check()
            .and_then(|()| kith_api::kinds::inside("subPath", path).map_err(|e| e.to_string())),
        More::Scratch { replica, name, .. } => label("pod id", replica).and_then(|()| label("a scratch's name", name)),
        More::ReplicasKeep { replicas } => few("replicas", replicas.len()),
        More::Aside { pod, .. } | More::Project { pod, .. } => label("pod id", pod),
        More::Count { pods } => {
            few("pods", pods.iter().map(|pod| pod.units.len() + 1).sum())?;
            pods.iter().try_for_each(|pod| {
                label("pod id", &pod.pod)?;
                pod.units.iter().try_for_each(|unit| label("unit id", unit))
            })
        }
        More::Unused { keep, .. } => few("references", keep.len()),
        More::Nvidia { address } => match crate::devices::is_pci_place(address) {
            true => Ok(()),
            false => Err("no place on the PCI bus".into()),
        },
        More::Clock { us, .. } => match *us > 0 {
            true => Ok(()),
            false => Err("a time before 1970".into()),
        },
        More::Enter { id, argv, .. } => {
            label("unit id", id)?;
            let whole = argv.iter().map(String::len).sum::<usize>() <= MOST_ARGV_BYTES && argv.len() <= MOST_ARGS;
            match whole && !argv.is_empty() && !argv.iter().any(|word| word.contains('\0')) {
                true => Ok(()),
                false => Err("a program and at most 1024 arguments of 64 KiB, no NUL".into()),
            }
        }
        More::Entered { .. } => Ok(()),
        More::System(ask) => crate::update::system::check(ask),
    }
}

/// How many files come beside a [`More`].
pub fn files_of(more: &More) -> usize {
    match more {
        More::Files { .. } | More::People | More::System(crate::update::system::Ask::Take { .. }) => 1,
        More::Render => 2,
        _ => 0,
    }
}

impl Replica {
    fn check(&self) -> Result<(), String> {
        label("pod id", &self.replica)?;
        label("container", &self.container)?;
        label("a map's name", &self.name)
    }

    /// The directory, its replica's made with it.
    fn dir(&self, state: &Path) -> Result<PathBuf, String> {
        let base = base(state, self.memory)?;
        let replica = crate::files::of(&base, &self.replica).map_err(|e| e.to_string())?;
        Ok(replica.join("files").join(&self.container).join(&self.name))
    }
}

/// Where the replicas' directories are: the state directory, or this machine's memory.
fn base(state: &Path, memory: bool) -> Result<PathBuf, String> {
    match memory {
        true => crate::memory::made(state),
        false => Ok(state.to_path_buf()),
    }
}

/// What the root part holds for the serving part beside its pods, its runtime and its units.
#[derive(Default)]
pub struct Rest {
    /// The programs entered with, by their token.
    pub entered: Mutex<BTreeMap<u64, std::sync::Arc<kith_runtime::Entered>>>,
    next: std::sync::atomic::AtomicU64,
    /// The projects of the pods, once one was asked for.
    projects: Mutex<Option<crate::controller::storage::Projects>>,
    /// The ports of this node kithd serves on itself, by its own arguments.
    pub own: BTreeSet<u16>,
    /// The mesh's interface, by its own arguments.
    pub interface: String,
    /// Where what happens is told: a unit or a program that ended.
    pub events: Option<std::sync::mpsc::Sender<crate::split::Event>>,
    /// The cluster's range and this node's name in it, as told.
    node: Mutex<Option<(Ipv6Addr, String)>>,
    /// The lock record and the key of an encrypted state.
    pub lock: Option<Mutex<crate::crypt::Keeper>>,
    /// The system of kith OS this node runs, and the slot for the next.
    pub system: Option<Mutex<crate::update::system::System>>,
    /// The people's device, on a node started with `--people`.
    pub people: Option<Mutex<crate::levels::Part>>,
    /// How many serving parts there were before this one.
    pub before: std::sync::atomic::AtomicUsize,
    /// This serving part tells the node's own facts otherwise than the first did, which are told once: one of
    /// them lied, and which is not known. Both parts end ([`crate::split::attend`]).
    pub at_odds: std::sync::atomic::AtomicBool,
    /// When the serving part last said that it runs.
    pub beat: Mutex<Option<std::time::Instant>>,
    /// kithd stops: what takes as long as a tree is big ends where it is.
    pub stopping: std::sync::atomic::AtomicBool,
    /// Held (to read) by what goes through a tree on the state disk, for as long as it does: the disk is
    /// not unmounted under it.
    pub walking: std::sync::RwLock<()>,
}

impl Rest {
    /// For a node whose own ports are `own` and whose mesh is on `interface`, by its arguments.
    pub fn new(own: BTreeSet<u16>, interface: String, events: std::sync::mpsc::Sender<crate::split::Event>) -> Rest {
        Rest {
            own,
            interface,
            events: Some(events),
            ..Rest::default()
        }
    }

    /// What was the serving part's that ended is let go, for the next to begin as the first did. What runs, the
    /// pods, the mesh and what was told once stay.
    pub fn again(&self) {
        self.before.fetch_add(1, Ordering::Relaxed);
        self.stopping.store(false, Ordering::Relaxed);
        // (What it took an update for, a restart or a hand-over, it did not come to.)
        if let Some(system) = &self.system {
            system.lock().unwrap_or_else(|e| e.into_inner()).asker_ended();
        }
        *self.beat.lock().unwrap_or_else(|e| e.into_inner()) = None;
        // (Programs run for somebody who was on the other end: nobody is.)
        let entered = std::mem::take(&mut *self.entered.lock().unwrap_or_else(|e| e.into_inner()));
        entered.into_values().for_each(|held| held.kill());
    }

    /// An error once the serving part ended, or is told to: what it asked before that and is done only now is not
    /// to undo what was taken away with it. (Asked with the lock held of what it is about.)
    fn serves(&self) -> Result<(), String> {
        match self.stopping.load(Ordering::Relaxed) {
            true => Err("kithd stops, or the part that asked has ended".into()),
            false => Ok(()),
        }
    }

    /// `told`, which is refused where it differs from what was told before: by a later serving part that is
    /// for both parts to end over.
    fn once(&self, told: Result<(), String>) -> Result<(), String> {
        if told.is_err() && self.before.load(Ordering::Relaxed) > 0 {
            self.at_odds.store(true, Ordering::Relaxed);
        }
        told
    }

    /// Why a pod is not made as asked, or `Ok`: its network on the mesh is this node's own, worked out
    /// here, or none; and none leaves by an exit, which no node with a root part of its own holds.
    pub fn own_pod(&self, net: Option<Ipv6Addr>, exit: bool) -> Result<(), String> {
        if exit {
            return Err(crate::split::lacks("an exit"));
        }
        let node = self.node.lock().unwrap_or_else(|e| e.into_inner());
        match (net, node.as_ref()) {
            (None, _) => Ok(()),
            (Some(net), Some((prefix, name))) if net == kith_mesh::node_net(*prefix, name) => Ok(()),
            (Some(net), _) => Err(format!("{net}: not this node's network for its pods")),
        }
    }

    /// This node told, once: another name or range after it is refused.
    fn told(&self, prefix: Ipv6Addr, name: String) -> Result<(), String> {
        let mut node = self.node.lock().unwrap_or_else(|e| e.into_inner());
        let had = node.get_or_insert_with(|| (prefix, name.clone()));
        match *had == (prefix, name) {
            true => Ok(()),
            false => Err(format!("this node was told as {}: not told again as another", had.1)),
        }
    }
}

/// `more` done by the root part, for `today` (its pods, runtime and units).
pub fn act(today: &Today, book: &Book, more: More, mut files: Vec<File>) -> Result<(Said, Vec<OwnedFd>), String> {
    let rest = today.rest.ok_or("this root part is no process of its own")?;
    let state = book.state().ok_or("this root part has no state directory")?;
    check(&more, &rest.own)?;
    if files.len() != files_of(&more) {
        return Err(format!("it comes with {} files, not {}", files_of(&more), files.len()));
    }
    let done = |done: Result<(), String>| done.map(|()| (Said::Done, Vec::new()));
    let text = |e: std::io::Error| e.to_string();
    let units = || today.units.ok_or("this root part holds no units");
    let pods = || -> Result<std::sync::MutexGuard<'_, Pods>, String> {
        Ok(today.pods()?.lock().expect("nothing panics holding the pods"))
    };
    match more {
        More::Tell(claim @ Tell::Claim(_)) => done(claim.tell(book, rest, &state)),
        More::Tell(tell) => done(rest.once(tell.tell(book, rest, &state))),
        More::Open { address, port, proto } => {
            let at = SocketAddr::new(address, port);
            let made = match proto {
                Proto::Tcp => crate::split::tcp_here(at),
                Proto::Udp => crate::dns::udp_socket(at).map(OwnedFd::from),
            };
            let made = made.map_err(|e| format!("binding {address} port {port}: {e}"))?;
            Ok((Said::Done, vec![made]))
        }
        More::PodBack {
            unit,
            pod,
            owner,
            egress,
        } => {
            let of = unit.rsplit_once('_').map(|(of, _)| of);
            if of != Some(pod.as_str()) {
                return Err(format!("`{unit}` is no unit of the pod `{pod}`"));
            }
            // (Asked after its network is open: what is open is then the unit's, and not of a process that
            // was given the number of one that ended.)
            let network = |made: &Made| {
                let network = crate::pods::network_of(&pod, made.pid())?;
                made.runs()
                    .then_some(network)
                    .ok_or_else(|| format!("`{unit}` runs no more: its pod's network is not taken from it"))
            };
            let network = units()?.with(&unit, network);
            let network = network.ok_or_else(|| format!("no unit `{unit}` is held here"))??;
            let mut pods = pods()?;
            pods.adopt(&state, &pod, network, &owner, egress)?;
            let given = pods.given_back(&pod).ok_or("the pod was not taken back")?;
            Ok((Said::Pod(given), Vec::new()))
        }
        More::PodsKeep { pods: wanted } => {
            pods()?.keep(|pod| wanted.contains(pod));
            done(Ok(()))
        }
        More::PodRules { wanted } => done(pods()?.rules(&wanted)),
        More::PodServices { services } => done(pods()?.open(services)),
        More::PodDatagrams { pod } => {
            let made = pods()?.datagrams(&pod)?;
            Ok((Said::Done, vec![made]))
        }
        More::Volume(volume) => {
            if volume.encrypted {
                return Err(crate::split::lacks("an encrypted Volume"));
            }
            let dir = volume.dir();
            let made = crate::volumes::host_dir_under(&state, &dir, &crate::policy::get())?;
            Ok((Said::Path(made.into_parts().1), Vec::new()))
        }
        More::Files { at, mode } => {
            let map: BTreeMap<String, String> = read_whole(files.remove(0), MOST_FILES)?;
            let dir = at.dir(&state)?;
            crate::files::write(&dir, &map, mode).map_err(|e| format!("{}: {e}", dir.display()))?;
            Ok((Said::Path(dir), Vec::new()))
        }
        More::File { at, path } => {
            let one = crate::files::one(&at.dir(&state)?, &path).map_err(text)?;
            Ok((Said::Path(one), Vec::new()))
        }
        More::Scratch {
            replica,
            name,
            memory,
            private,
        } => {
            let made = crate::files::scratch(&base(&state, memory)?, &replica, &name, private).map_err(text)?;
            Ok((Said::Path(made), Vec::new()))
        }
        More::ReplicasKeep { replicas } => {
            let memory = crate::memory::held(&state);
            let bases: Vec<&Path> = [Some(state.as_path()), memory.as_deref()]
                .into_iter()
                .flatten()
                .collect();
            crate::files::sweep(&bases, &replicas);
            Ok((Said::Yes(crate::files::gone_pending(&bases)), Vec::new()))
        }
        More::RemoveGone => {
            let _walking = rest.walking.read();
            let memory = crate::memory::held(&state);
            let bases = [Some(state), memory];
            // (What a stop leaves is for the next kithd.)
            let failed = bases.iter().flatten().fold(false, |failed, base| {
                crate::files::remove_gone(base, &|| rest.stopping.load(Ordering::Relaxed)) | failed
            });
            Ok((Said::Yes(failed), Vec::new()))
        }
        More::Aside { pod, sweep } => {
            let _walking = rest.walking.read();
            let replica = state.join(crate::files::REPLICAS).join(pod);
            match sweep {
                true => crate::controller::storage::sweep(&replica, &rest.stopping),
                false => drop(crate::controller::storage::aside(&replica.join("scratch"))),
            }
            done(Ok(()))
        }
        More::Project { pod, limit } => {
            let mut projects = rest.projects.lock().unwrap_or_else(|e| e.into_inner());
            let projects = projects.get_or_insert_with(|| crate::controller::storage::Projects::read(&state));
            let id = projects.give(&pod, limit).map_err(text)?;
            Ok((Said::Number(id), Vec::new()))
        }
        More::Count { pods } => {
            let _walking = rest.walking.read();
            let units = units()?;
            let counted = pods
                .into_iter()
                .map(|pod| count(units, book, &state, pod, &rest.stopping))
                .collect();
            Ok((Said::Counted(counted), Vec::new()))
        }
        More::Unused { keep, floor, tidy } => {
            let store = ImageStore::at(state.join("runtime"));
            let tidied = store.tidy(tidy);
            let unused = store.unused(&keep, floor).map_err(|e| e.to_string())?;
            Ok((Said::Unused { tidied, unused }, Vec::new()))
        }
        More::Address => Ok((Said::Address(crate::init::address()), Vec::new())),
        More::Leases => {
            // (In this order: a card is waited for no more once its lease is there.)
            let asking = crate::init::awaiting_boot_lease();
            let live = crate::init::leases().borrow().clone();
            Ok((Said::Leases { asking, live }, Vec::new()))
        }
        More::Beat => {
            *rest.beat.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::time::Instant::now());
            done(Ok(()))
        }
        More::Nvidia { address } => {
            let minor = crate::devices::minor(Path::new("/proc"), &address);
            Ok((Said::Minor(minor), Vec::new()))
        }
        More::Clock { us, rtc } => done(crate::clock::set_here(us, rtc).map_err(text)),
        More::Enter { id, argv, options } => {
            let events = rest.events.clone().ok_or("this root part tells nothing")?;
            let running = rest.entered.lock().unwrap_or_else(|e| e.into_inner()).len();
            if running >= MOST_ENTERED {
                return Err(format!(
                    "{running} programs are run in this node's containers already: no more at once"
                ));
            }
            let mut entered = enter_here(&id, &argv, options)?;
            let ends = [
                entered.stdin.take(),
                entered.stdout.take(),
                entered.stderr.take(),
                entered.tty.take(),
            ];
            let token = rest.next.fetch_add(1, Ordering::Relaxed);
            let held = std::sync::Arc::new(entered);
            let waits = held.clone();
            let waiter = std::thread::Builder::new().name("entered".into()).spawn(move || {
                let code = waits.wait().map_err(|e| e.to_string());
                let _ = events.send(crate::split::Event::Left { token, code });
            });
            // (Dropped with no one to wait for it, it is ended.)
            waiter.map_err(|e| format!("no thread to wait for it: {e}"))?;
            rest.entered
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(token, held);
            let has = [0, 1, 2, 3].map(|n: usize| ends[n].is_some());
            let fds = ends.into_iter().flatten().map(OwnedFd::from).collect();
            Ok((Said::Entered { token, ends: has }, fds))
        }
        More::Entered { token, how } => {
            let mut entered = rest.entered.lock().unwrap_or_else(|e| e.into_inner());
            let held = entered.get(&token).cloned();
            // (Gone already is what was asked for.)
            if let Some(held) = held {
                match how {
                    Leave::Hangup => held.hangup(),
                    Leave::End => held.disconnect(),
                    Leave::Gone => {
                        held.kill();
                        entered.remove(&token);
                    }
                }
            }
            done(Ok(()))
        }
        More::Render => {
            let to = files.pop().ok_or("no file for the answer")?;
            let job = files.pop().ok_or("no job")?;
            for (file, what) in [(&job, "the job"), (&to, "the answer's file")] {
                if !file
                    .metadata()
                    .is_ok_and(|meta| meta.is_file() && meta.len() <= MOST_JOB)
                {
                    return Err(format!("{what} is no regular file of at most {} MiB", MOST_JOB >> 20));
                }
            }
            let ended = crate::releases::render_here(job, to)?;
            Ok((Said::Rendered { ended }, Vec::new()))
        }
        More::PeopleUp { mesh, people, name } => {
            let part = rest.people.as_ref().ok_or("this node was started without --people")?;
            rest.once(rest.told(mesh, name))?;
            let mut part = part.lock().unwrap_or_else(|e| e.into_inner());
            rest.serves()?;
            // (With no pod here too: the guard and the forwarding are the people's as well.)
            let forward = || pods().map_err(std::io::Error::other)?.pass_on();
            let key = part.up(&state, (mesh, people), forward);
            drop(part);
            // (Up or not: the tables of the pods are of a node with the people's table, or without.)
            pods()?.served_again();
            Ok((Said::Key(key?), Vec::new()))
        }
        More::People => {
            let part = rest.people.as_ref().ok_or("this node was started without --people")?;
            let asked: crate::levels::Asked = read_whole(files.remove(0), MOST_PEOPLE)?;
            let mut part = part.lock().unwrap_or_else(|e| e.into_inner());
            rest.serves()?;
            let notes = part.pass(asked)?;
            Ok((Said::Notes(notes), Vec::new()))
        }
        More::PeopleGone => {
            let part = rest.people.as_ref().ok_or("this node was started without --people")?;
            let part = part.lock().unwrap_or_else(|e| e.into_inner());
            crate::people::take_away();
            drop(part);
            pods()?.served_again();
            done(Ok(()))
        }
        More::System(ask) => {
            let system = rest.system.as_ref().ok_or("this node does not run kith OS")?;
            // (One asks at a time: the lane of what is done at once does not wait for an update that is written,
            // but a moment for this part's own look at it.)
            let long = super::socket::Lane::is_long(&ask);
            let until = std::time::Instant::now() + std::time::Duration::from_secs(1);
            let mut system = loop {
                match system.try_lock() {
                    Ok(system) => break system,
                    Err(std::sync::TryLockError::Poisoned(e)) => break e.into_inner(),
                    Err(std::sync::TryLockError::WouldBlock) if long || std::time::Instant::now() < until => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(std::sync::TryLockError::WouldBlock) => return Err("an update is being written".into()),
                }
            };
            let (release, back) = match ask {
                crate::update::system::Ask::Take { release, back } => (release, back),
                ask => return Ok((Said::System(system.act(ask)?), Vec::new())),
            };
            let mut file = files.remove(0);
            if !file.metadata().is_ok_and(|meta| meta.is_file()) {
                return Err("an update is not a regular file".into());
            }
            std::io::Seek::rewind(&mut file).map_err(text)?;
            let _walks = rest.walking.read().unwrap_or_else(|e| e.into_inner());
            let (told, boots) = system.take(&mut file, &release, back)?;
            if let Some(boots) = boots {
                let ahead = |boots| match &rest.lock {
                    Some(keeper) => keeper.lock().unwrap_or_else(|e| e.into_inner()).ahead(boots),
                    None => Ok(None),
                };
                let version = release["version"].as_str().unwrap_or_default();
                crate::update::system::sealed(version, boots.and_then(ahead));
            }
            Ok((Said::System(told), Vec::new()))
        }
        More::Lock(lock) => {
            let keeper = rest.lock.as_ref().ok_or("the state of this node is not encrypted")?;
            let locked = keeper.lock().unwrap_or_else(|e| e.into_inner()).act(lock);
            // (Not left to the part that asks: what the keeper ends for, ends. Taken as the power button
            // is, which `split::attend` waits for.)
            if matches!(locked, crate::crypt::Locked::Stop) {
                crate::init::BUTTON.notify_one();
            }
            Ok((Said::Locked(locked), Vec::new()))
        }
    }
}

/// `pod` counted: the roots and cgroups are those of its units held here (`storage::measure`).
fn count(
    units: &socket::Units<Made>,
    book: &Book,
    state: &Path,
    pod: Counting,
    stopping: &std::sync::atomic::AtomicBool,
) -> Counted {
    use crate::controller::storage;
    let place = |made: &Made| (made.upper(), made.cgroup().to_path_buf());
    // (One another lane has in hand for a moment, to tune it say, is waited for: left out, its pod
    // would be counted as less than it is.)
    let found = |unit: &String| {
        for _ in 0..100 {
            let there = units.with(unit, place);
            let made = book
                .units
                .lock()
                .expect("nothing panics holding the book")
                .contains(unit);
            if there.is_some() || !made {
                return there;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        None
    };
    let ours = |unit: &&String| unit.rsplit_once('_').is_some_and(|(of, _)| of == pod.pod);
    let found: Vec<(Option<PathBuf>, PathBuf)> = pod.units.iter().filter(ours).filter_map(found).collect();
    let (roots, cgroups): (Vec<_>, Vec<_>) = found.into_iter().unzip();
    let scratch = state.join(crate::files::REPLICAS).join(&pod.pod).join("scratch");
    let roots: Vec<PathBuf> = roots.into_iter().flatten().chain([scratch]).collect();
    let asked = storage::Pod {
        id: pod.pod,
        limit: pod.limit,
        bytes: 0,
        finished: true,
        again: false,
        unasked: false,
        held: pod.held,
        files: 0,
        most: 0,
    };
    let counted = storage::measure(asked, &roots, &cgroups, stopping);
    Counted {
        pod: counted.id,
        bytes: counted.bytes,
        finished: counted.finished,
        held: counted.held,
        files: counted.files,
        most: counted.most,
    }
}

impl Tell {
    fn tell(self, book: &Book, rest: &Rest, state: &Path) -> Result<(), String> {
        match self {
            Tell::Node { prefix, name } => rest.told(prefix, name),
            // (The interface is this node's own argument, and the key is where it always is.)
            Tell::Mesh { port, name } => {
                let key = state.join("pki").join("mesh.key");
                book.set_mesh(rest.interface.clone(), port, key, name)
            }
            Tell::Prefix(prefix) => book.set_prefix(prefix),
            Tell::Services(prefix, four) => book.set_services(prefix, crate::pods::service_range().filter(|_| four)),
            Tell::Claim(devices) => {
                let refused: Vec<String> = devices.iter().filter_map(|path| not_given(path)).collect();
                book.claim(devices.into_iter().filter(|path| not_given(path).is_none()));
                match refused.is_empty() {
                    true => Ok(()),
                    false => Err(refused.join("; ")),
                }
            }
        }
    }
}

/// Why a claim is not given the node at `path`, by what this process finds in `/sys` and `/dev` and
/// by the node's policy: not by the word of who asks.
fn not_given(path: &Path) -> Option<String> {
    let sys = Path::new("/sys");
    let policy = crate::policy::get();
    if path.starts_with(crate::vm::PCI) {
        // (No device node: a VM's, and none is run with `--split`.)
        return Some(format!("{}: no device node", path.display()));
    }
    if let Err(why) = crate::claims::char_node(path, sys) {
        return Some(format!("{} {why}", path.display()));
    }
    if !policy.names_devices() {
        return None;
    }
    let named = path.to_string_lossy();
    let handed = crate::devices::scan(sys, "here").iter().any(|device| {
        let spec = kith_yaml::from_value::<kith_api::kinds::DeviceSpec>(&device.spec);
        spec.is_ok_and(|spec| {
            let own = || spec.path.iter().chain(&spec.nodes).any(|node| *node == *named);
            let render = spec.class == kith_api::kinds::DeviceClass::Gpu && named.starts_with("/dev/dri/renderD");
            policy.device(&spec.class) && (own() || render)
        })
    });
    (!handed).then(|| {
        format!("{named}: this node's policy names the classes of Device it hands out, and this is in none of them")
    })
}

/// The JSON in `file`, a regular file of at most `most` bytes.
pub(super) fn read_whole<T: serde::de::DeserializeOwned>(file: File, most: u64) -> Result<T, String> {
    use std::os::unix::fs::FileExt;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > most {
        return Err(format!(
            "what comes beside it is no regular file of at most {most} bytes"
        ));
    }
    // (From its beginning, wherever the other end left it; and no more than it was.)
    let mut text = vec![0; meta.len() as usize];
    file.read_exact_at(&mut text, 0).map_err(|e| e.to_string())?;
    serde_json::from_slice(&text).map_err(|e| format!("what comes beside it: {e}"))
}

/// `what` as a file that is on no disk, to send beside a request.
pub fn carried(what: &impl Serialize) -> Result<File, String> {
    let made = memfd_create(c"kith", MemFdCreateFlag::MFD_CLOEXEC).map_err(|e| format!("no memory file: {e}"))?;
    let mut file = File::from(made);
    let text = serde_json::to_vec(what).map_err(|e| e.to_string())?;
    file.write_all(&text).map_err(|e| format!("no memory file: {e}"))?;
    Ok(file)
}

/// `more` asked of the root part, which is a process of its own.
pub fn ask(more: More, files: Vec<File>) -> Result<(Said, Vec<OwnedFd>), String> {
    let socket = SPLIT.get().ok_or("this kithd has no root part of its own")?;
    match socket.request_with(Request::More(Box::new(more)), files)? {
        Reply::More(said, fds) => Ok((said, fds)),
        _ => Err(ODD.into()),
    }
}

const ODD: &str = "the root part answered with another reply";

fn said<T>(more: More, files: Vec<File>, take: impl FnOnce(Said) -> Option<T>) -> Result<T, String> {
    ask(more, files).and_then(|(said, _)| take(said).ok_or_else(|| ODD.into()))
}

/// Asked, where done is all there is to hear.
pub fn done(more: More) -> Result<(), String> {
    said(more, Vec::new(), |said| matches!(said, Said::Done).then_some(()))
}

pub fn yes(more: More) -> Result<bool, String> {
    said(more, Vec::new(), |said| match said {
        Said::Yes(yes) => Some(yes),
        _ => None,
    })
}

pub fn path(more: More) -> Result<PathBuf, String> {
    said(more, Vec::new(), |said| match said {
        Said::Path(path) => Some(path),
        _ => None,
    })
}

/// The minor of NVIDIA's card at `address` on the PCI bus.
pub fn nvidia(address: &str) -> Result<Option<u32>, String> {
    let address = address.into();
    said(More::Nvidia { address }, Vec::new(), |said| match said {
        Said::Minor(minor) => Some(minor),
        _ => None,
    })
}

/// The people's device up, as the root part makes it: its public key.
pub fn people_up(mesh: Ipv6Addr, people: Ipv6Addr, name: String) -> Result<kith_mesh::Key, String> {
    said(More::PeopleUp { mesh, people, name }, Vec::new(), |said| match said {
        Said::Key(key) => Some(key),
        _ => None,
    })
}

/// The people `asked` for put on the device: what could not be done.
pub fn people(asked: &crate::levels::Asked) -> Result<Vec<String>, String> {
    said(More::People, vec![carried(asked)?], |said| match said {
        Said::Notes(notes) => Some(notes),
        _ => None,
    })
}

/// `lock` asked of the keeper of the lock record.
pub fn lock(lock: crate::crypt::Lock) -> Result<crate::crypt::Locked, String> {
    said(More::Lock(lock), Vec::new(), |said| match said {
        Said::Locked(locked) => Some(locked),
        _ => None,
    })
}

/// `ask` of this node's system, by the root part: an update to take is in `file`.
pub fn system(ask: crate::update::system::Ask, file: Option<File>) -> Result<crate::update::system::Told, String> {
    said(More::System(ask), file.into_iter().collect(), |said| match said {
        Said::System(told) => Some(told),
        _ => None,
    })
}

/// `files` written at `at` by the root part: the directory they are in.
pub fn write(at: Replica, files: &BTreeMap<String, String>, mode: u32) -> Result<PathBuf, String> {
    said(More::Files { at, mode }, vec![carried(files)?], |said| match said {
        Said::Path(path) => Some(path),
        _ => None,
    })
}

/// A socket bound by the root part, for a port only root may have.
pub fn open(at: SocketAddr, proto: Proto) -> std::io::Result<OwnedFd> {
    let (address, port) = (at.ip(), at.port());
    match ask(More::Open { address, port, proto }, Vec::new()) {
        Ok((_, mut fds)) if fds.len() == 1 => Ok(fds.remove(0)),
        Ok(_) => Err(std::io::Error::other(ODD)),
        // (Its kind is what a caller tries again by.)
        Err(why) if why.contains("in use") => Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, why)),
        Err(why) => Err(std::io::Error::other(why)),
    }
}

/// The pod asked for, as its containers are given it.
pub fn pod(more: More) -> Result<Given, String> {
    said(more, Vec::new(), |said| match said {
        Said::Pod(given) => Some(given),
        _ => None,
    })
}

/// The pod `pod` in a project of its own, held to `limit`: the project's id.
pub fn project(pod: &str, limit: Option<u64>) -> std::io::Result<u32> {
    let ask = More::Project { pod: pod.into(), limit };
    let id = said(ask, Vec::new(), |said| match said {
        Said::Number(id) => Some(id),
        _ => None,
    });
    id.map_err(std::io::Error::other)
}

/// The scratch of the replica whose directory is `replica` set aside, or (`sweep`) what was set aside
/// of it removed. Whether that was done.
pub fn aside(replica: Option<&Path>, sweep: bool) -> bool {
    let pod = replica.and_then(Path::file_name).unwrap_or_default();
    let pod = pod.to_string_lossy().into_owned();
    let done = done(More::Aside { pod, sweep });
    done.inspect_err(|e| eprintln!("kithd: what a pod wrote: {e}")).is_ok()
}

/// `pod` counted by the root part, by its units, which its `cgroups` are named by; or `unasked`, where the
/// root part could not be reached.
pub fn measured(mut pod: crate::controller::storage::Pod, cgroups: &[PathBuf]) -> crate::controller::storage::Pod {
    let unit = |cgroup: &PathBuf| Some(cgroup.file_name()?.to_str()?.strip_prefix("kith-")?.to_string());
    let counting = Counting {
        pod: pod.id.clone(),
        limit: pod.limit,
        held: pod.held,
        units: cgroups.iter().filter_map(unit).collect(),
    };
    let counted = said(More::Count { pods: vec![counting] }, Vec::new(), |said| match said {
        Said::Counted(counted) => counted.into_iter().next(),
        _ => None,
    });
    match counted {
        Ok(counted) => {
            (pod.bytes, pod.finished, pod.held) = (counted.bytes, counted.finished, counted.held);
            (pod.files, pod.most) = (counted.files, counted.most);
        }
        Err(e) => {
            eprintln!("kithd: {}: counting what it wrote: {e}", pod.id);
            (pod.finished, pod.held, pod.unasked) = (false, false, true);
        }
    }
    pod
}

/// The images nothing uses, each with when it was last used, and the bytes that went with what was
/// left over ([`More::Unused`]).
pub fn unused(
    keep: Vec<String>,
    floor: SystemTime,
    tidy: Option<SystemTime>,
) -> Result<(u64, Vec<(String, SystemTime)>), String> {
    said(More::Unused { keep, floor, tidy }, Vec::new(), |said| match said {
        Said::Unused { tidied, unused } => Some((tidied, unused)),
        _ => None,
    })
}

/// The clock set by the root part.
pub fn clock(us: i64, rtc: bool) -> std::io::Result<()> {
    done(More::Clock { us, rtc }).map_err(std::io::Error::other)
}

/// `job` ([`carried`]) rendered: the answer, `most` bytes of it and one more at most, and how the
/// renderer ended (none: it took too long).
pub fn render(job: File, most: u64) -> Result<(Vec<u8>, Option<std::process::ExitStatus>), String> {
    use std::os::unix::process::ExitStatusExt;
    let failed = |e: std::io::Error| format!("rendering: {e}");
    let made = memfd_create(c"kith", MemFdCreateFlag::MFD_CLOEXEC).map_err(|e| failed(e.into()))?;
    let mut answer = File::from(made);
    let to = answer.try_clone().map_err(failed)?;
    let ended = said(More::Render, vec![job, to], |said| match said {
        Said::Rendered { ended } => Some(ended),
        _ => None,
    })?;
    std::io::Seek::rewind(&mut answer).map_err(failed)?;
    let mut text = Vec::new();
    answer.take(most + 1).read_to_end(&mut text).map_err(failed)?;
    Ok((text, ended.map(std::process::ExitStatus::from_raw)))
}

/// A datagram socket in the namespace of the pod `id`, made by the root part.
pub fn datagrams(id: &str) -> std::io::Result<std::net::UdpSocket> {
    match ask(More::PodDatagrams { pod: id.into() }, Vec::new()) {
        Ok((_, mut fds)) if fds.len() == 1 => Ok(fds.remove(0).into()),
        Ok(_) => Err(std::io::Error::other(ODD)),
        Err(why) => Err(std::io::Error::other(why)),
    }
}

/// A program the root part entered a container with ([`kith_runtime::Far`]): how it ended is told
/// by an event.
struct Away {
    token: u64,
    ended: std::sync::atomic::AtomicBool,
}

impl kith_runtime::Far for Away {
    fn end(&self) {
        self.ask(Leave::End);
    }
    fn hangup(&self) {
        self.ask(Leave::Hangup);
    }
    fn wait(&self) -> Result<i32, String> {
        let code = crate::split::left(self.token);
        self.ended.store(true, Ordering::Relaxed);
        code
    }
}

impl Away {
    fn ask(&self, how: Leave) {
        let asked = done(More::Entered { token: self.token, how });
        if let Err(why) = asked {
            eprintln!("kithd: a program in a container is not told to end: {why}");
        }
    }
}

impl Drop for Away {
    fn drop(&mut self) {
        self.ask(Leave::Gone);
        crate::split::forget(self.token, self.ended.load(Ordering::Relaxed));
    }
}

/// [`enter`] where the root part is a process of its own.
pub fn enter_far(id: &str, argv: &[String], options: kith_runtime::Options) -> Result<kith_runtime::Entered, String> {
    let (id, argv) = (id.into(), argv.to_vec());
    let (said, fds) = ask(More::Enter { id, argv, options }, Vec::new())?;
    let Said::Entered { token, ends } = said else {
        return Err(ODD.into());
    };
    let away = Box::new(Away {
        token,
        ended: Default::default(),
    });
    if fds.len() != ends.iter().filter(|there| **there).count() {
        return Err(ODD.into());
    }
    let mut fds = fds.into_iter().map(File::from);
    let ends = ends.map(|there| if there { fds.next() } else { None });
    Ok(kith_runtime::Entered::far(ends, away))
}
