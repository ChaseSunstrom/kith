//! Pods: a replica whose template says `pod: true` runs as Kubernetes runs one. Its
//! containers share a network namespace of their own (kith-mesh's `pod`: an address on
//! the mesh, in its node's /80, and one only the node knows for what goes elsewhere), are
//! told where to ask for names (this node's DNS, with the search list Kubernetes gives),
//! and a connection of a Service or a probe is made inside the namespace, to the pod's
//! own loopback.
//!
//! Only where kithd is root. Elsewhere a pod shares the node's network like any replica.
//
// ponytail: a pod's numbers are kept in memory: kithd starts with no containers (it
// removes what an earlier one left), so with no pods.

use crate::Shared;
use kith_api::kinds::NodePort;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{Notify, watch};

struct Pod {
    number: u16,
    /// The tunnel it leaves by, if it is one of an exit's.
    exit: Option<u16>,
    /// Held by the process that made it: not by a serving part of its own (`--split`), which asks
    /// the root part for what is made in it.
    namespace: Option<OwnedFd>,
    address: IpAddr,
    dir: PathBuf,
    /// Which making of the pod this is (`Pods::births`): a pod made again under its id is another.
    born: u64,
    /// The key of the resource it is a replica of: its NetworkPolicies are that one's (the
    /// pod's id is a hash of it, and cannot be turned back).
    owner: String,
    /// What it may reach (a NetworkPolicy holds it), see [`crate::services::egress_of`]; `None`: all.
    egress: Option<Vec<kith_mesh::pod::Egress>>,
}

/// What a container of a pod is given.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Given {
    /// The pod's network namespace, by a path any process of this machine can open.
    pub netns: PathBuf,
    pub hostname: String,
    /// The pod's `resolv.conf` and `hosts`, for the container's `/etc`.
    pub files: [PathBuf; 2],
    /// The pod's address, for a variable that asks.
    pub address: IpAddr,
    /// Which of the node's pods it is, which its IPv4 address follows from.
    pub number: u16,
}

/// What the serving part was told when it asked for a pod, so that a pod's second container
/// asks the root part nothing (`root_part::pod`).
struct Told {
    exit: Option<u16>,
    hostname: String,
    given: Given,
}

/// Sockets made ahead inside one pod's namespace, for the connections of its Services and
/// probes: a connection takes one instead of a thread and a `setns` of its own.
#[derive(Default)]
struct Spare {
    v4: Vec<OwnedFd>,
    v6: Vec<OwnedFd>,
    /// Which family last reached something: the one tried first.
    v6_first: bool,
    used: Option<std::time::Instant>,
}

impl Spare {
    fn pool(&mut self, v6: bool) -> &mut Vec<OwnedFd> {
        if v6 { &mut self.v6 } else { &mut self.v4 }
    }
}

/// A connection takes a spare socket while more than this many are left; at this many it asks
/// for [`BATCH`] more first. So N connections cost at most N/8 + 1 requests.
const LOW: usize = 8;
/// What one request for sockets asks for (the root part takes at most this many at once).
pub const BATCH: usize = 16;
/// The most spare sockets of one family a pod keeps.
const MOST: usize = 32;
/// Spare sockets of a pod nothing connected to for this long are closed.
const SPARE_IDLE: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Default)]
pub struct Pods {
    pub(crate) docker_clients: DockerClients,
    made: BTreeMap<String, Pod>,
    told: BTreeMap<String, Told>,
    spares: BTreeMap<String, Spare>,
    /// How many pods this has made, each given its number as its `born`.
    births: u64,
    /// Told once the node is ready for pods: its DNS for them starts then.
    up: Arc<Notify>,
    /// Told when a pod is made or let go (its address may be given to the next): the
    /// Services' round, which keeps the kernel from passing to a pod gone, wakes.
    pub moved: Arc<Notify>,
    /// Where a replica's pod id (`controller::pod_of`) is answered by another's: the second
    /// generation of a rolling update, once it is the one that is ready. Only what Services
    /// and published ports look up goes through it; a probe asks the pod it is of.
    live: BTreeMap<String, String>,
    /// The mesh's link: an exit's pods pass on to the mesh by it, and by no other link of the node's.
    pub mesh: String,
    /// Set when the tables could not be made again for a change of egress rules: tried again.
    unsent: bool,
    /// The (address, port) pairs of the Services, the only ones of the node's own a pod reaches by TCP.
    services: Vec<(IpAddr, u16)>,
    /// Where the records are kept (`None`: [`RECORDS`], the node's). Only a test sets it.
    #[cfg(test)]
    records: Option<crate::scratch::Scratch>,
    /// Whether the people's table was there when the tables were last made (the guard passes kwg0
    /// then): [`guard_again`] makes them again when that changes.
    people: std::sync::atomic::AtomicBool,
    /// This node passes on what its people send ([`pass_on`]): its tables are kept with no pod made too.
    passes: bool,
    /// What the tables were made for, each time, in place of the kernel's: how many pods, and whether
    /// kwg0 passes. Only a test sets it.
    #[cfg(test)]
    laid: Option<std::sync::Mutex<Vec<(usize, bool)>>>,
}

/// A `Pods` of a test, whose records are in a directory of its own: a sweep of another test's, or of
/// the node's records, would take them.
#[cfg(test)]
pub(crate) fn test_pods() -> Pods {
    Pods {
        records: Some(crate::scratch::Scratch::new("kith-records")),
        ..Pods::default()
    }
}

/// The same, whose tables are made in no kernel: [`Pods::laid`] says how often they were asked for.
#[cfg(test)]
pub(crate) fn laid_pods() -> Pods {
    Pods {
        laid: Some(Default::default()),
        ..test_pods()
    }
}

#[cfg(test)]
impl Pods {
    pub(crate) fn laid(&self) -> usize {
        self.laid.as_ref().unwrap().lock().unwrap().len()
    }
}

/// Where each pod made is written down (its number, its exit's tunnel, its address) for a
/// kithd started again ([`Pods::adopt`]); gone when the machine restarts, as the pods are.
const RECORDS: &str = "/run/kith/pods";

/// Where the node keeps that it guards what it passes on, until it restarts.
const GUARDED: &str = "/run/kith-pods";

/// The range this node's pods get their addresses from (`--pod-range`), set once at start.
static RANGE: std::sync::OnceLock<kith_mesh::pod::Range> = std::sync::OnceLock::new();

/// Whether the node was told that it passed packets on already (once per kithd, see `given`).
static TOLD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// What kithd says when a machine that already passed packets on makes its first pod: no guard,
/// only the pods' own rules. `None` when the guard is installed (`guarded`).
fn guard_said(guarded: bool) -> Option<String> {
    (!guarded).then(|| {
        "kithd: pods: this machine already passed packets on, so it keeps doing that for everyone: only the pods' own rules are installed (set net.ipv6.conf.all.forwarding=0 before kithd to have the guard)".into()
    })
}

pub fn set_range(range: kith_mesh::pod::Range) {
    let _ = RANGE.set(range);
}

pub fn range() -> kith_mesh::pod::Range {
    RANGE.get().copied().unwrap_or_default()
}

/// The range the Services' IPv4 addresses come from on this node (`--service-range`), set once at
/// start; none when IPv4 for Services is off for the node.
static SERVICE_RANGE: std::sync::OnceLock<Option<kith_mesh::pod::Range>> = std::sync::OnceLock::new();

pub fn set_service_range(range: Option<kith_mesh::pod::Range>) {
    let _ = SERVICE_RANGE.set(range);
}

pub fn service_range() -> Option<kith_mesh::pod::Range> {
    SERVICE_RANGE.get().copied().flatten()
}

/// Removes a gone pod's directory. Not `remove_dir_all`, which holds a descriptor per level
/// and fails on a tree thousands deep (a container may have made one).
fn forget(dir: &Path) {
    // (Set aside, a rename: the removal of a pod's directory is a job of its own, as a replica's
    // is, so the pods' lock is not held for a tree. A pod's `scratch.*` levels are set aside too.)
    let said = |path: &Path, e: std::io::Error| {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("kithd: setting aside {}: {e}", path.display());
        }
    };
    if let Err(e) = crate::files::set_aside(dir) {
        said(dir, e);
    }
    for entry in dir
        .parent()
        .and_then(|pods| std::fs::read_dir(pods).ok())
        .into_iter()
        .flatten()
        .flatten()
    {
        if entry.file_name().to_string_lossy().starts_with("scratch.")
            && let Err(e) = crate::files::set_aside(&entry.path())
        {
            said(&entry.path(), e);
        }
    }
}

impl Pods {
    /// The directory the records of the pods are kept in (see [`RECORDS`]).
    fn records_dir(&self) -> PathBuf {
        #[cfg(test)]
        if let Some(dir) = &self.records {
            return dir.to_path_buf();
        }
        PathBuf::from(RECORDS)
    }

    /// The node begins to pass packets on: its guard, then its forwarding (`kith_mesh::pod::node`), and
    /// that it guards is written down, for the next to say so (which finds a node that passes packets on).
    fn begin(&self) -> std::io::Result<()> {
        let guarded = self.serve()?;
        if guarded {
            let _ = std::fs::write(GUARDED, "");
        } else if let Some(said) = guard_said(guarded)
            && !TOLD.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            eprintln!("{said}");
        }
        Ok(())
    }

    /// The first step of `--people` ([`pass_on`]), by whichever process makes the tables.
    pub fn pass_on(&mut self) -> std::io::Result<()> {
        if !self.awaited() {
            self.begin()?;
        }
        self.passes = true;
        Ok(())
    }

    /// Whether pods of a kithd before this one are still to be taken back ([`Pods::adopt`]) and none is
    /// yet. Their tables stand, and tables made now would shut their links until each is.
    fn awaited(&self) -> bool {
        self.made.is_empty() && std::fs::read_dir(self.records_dir()).is_ok_and(|mut records| records.next().is_some())
    }

    /// Whether this node has tables to keep: for the pods made here, or for its people.
    fn kept(&self) -> bool {
        !self.made.is_empty() || (self.passes && !self.awaited())
    }

    /// The pod `id` (of `namespace`, called `hostname`), made if it is not there yet.
    /// `net`: this node's /80 of the mesh, where there is a cluster. `exit`: the tunnel it
    /// leaves by, and where it asks for names (through it), for one of an exit's. `owner`
    /// and `egress`: the resource it is a replica of, and what its policies let it reach, which
    /// the tables of a pod made are made with (it starts held: not for a moment unheld).
    #[allow(clippy::too_many_arguments)]
    pub fn given(
        &mut self,
        state: &Path,
        id: &str,
        namespace: &str,
        hostname: &str,
        net: Option<Ipv6Addr>,
        exit: Option<(u16, &[Ipv4Addr])>,
        owner: &str,
        egress: Option<Vec<kith_mesh::pod::Egress>>,
    ) -> Result<Given, String> {
        let failed = |e: std::io::Error| format!("the pod's network: {e}");
        let range = range();
        if self.made.is_empty() {
            self.begin().map_err(failed)?;
            self.up.notify_one();
        }
        if let Some(pod) = self.made.get(id)
            && pod.exit != exit.map(|(tunnel, _)| tunnel)
        {
            return Err("the pod was made to leave another way: it is made again once its containers stop".into());
        }
        if !self.made.contains_key(id) {
            let taken: Vec<u16> = self.made.values().map(|pod| pod.number).collect();
            let number = range.numbers().find(|number| !taken.contains(number));
            let number = number.ok_or("this node has no number left for another pod")?;
            let (v4, v6) = kith_mesh::pod::addresses(range, net, number);
            let address = v6.map_or(IpAddr::V4(v4), IpAddr::V6);
            let dir = state.join("pods").join(id);
            let gateway = range.gateway();
            let resolv = match exit {
                // (Asked through the tunnel, of its own DNS: never this node's, nor its cache.)
                Some((_, dns)) => dns.iter().map(|server| format!("nameserver {server}\n")).collect(),
                None => format!(
                    "nameserver {gateway}\nsearch {namespace}.svc.cluster.local svc.cluster.local cluster.local\noptions ndots:5\n"
                ),
            };
            let hosts = format!("127.0.0.1 localhost\n::1 localhost\n{address} {hostname}\n");
            let written = std::fs::create_dir_all(&dir)
                .and_then(|()| std::fs::write(dir.join("resolv.conf"), resolv))
                .and_then(|()| std::fs::write(dir.join("hosts"), hosts));
            written.map_err(|e| format!("{}: {e}", dir.display()))?;
            let tunnel = exit.map(|(tunnel, _)| tunnel);
            let namespace = kith_mesh::pod::make(range, number, v6, tunnel).map_err(failed)?;
            let born = self.birth();
            let pod = Pod {
                number,
                exit: tunnel,
                namespace: Some(namespace),
                address,
                dir,
                born,
                owner: owner.into(),
                egress,
            };
            // (For a kithd started again: what it needs to take the pod back, its network held by its processes.)
            let record = format!("{number} {} {address}\n", tunnel.map_or("-".into(), |t| t.to_string()));
            let records = self.records_dir();
            let _ = std::fs::create_dir_all(&records).and_then(|()| std::fs::write(records.join(id), record));
            self.made.insert(id.into(), pod);
            if let Err(e) = self.serve() {
                if let Some(pod) = self.made.remove(id) {
                    forget(&pod.dir);
                }
                return Err(failed(e));
            }
            self.docker_clients.update(number, owner, true);
            self.moved.notify_one();
        }
        let given = self.given_back(id).ok_or("the pod's network is not held here")?;
        Ok(Given {
            hostname: hostname.into(),
            ..given
        })
    }

    /// What a container of the pod `id`, one made here, is given. (Not what it is called: that is
    /// asked with it.)
    pub fn given_back(&self, id: &str) -> Option<Given> {
        let pod = self.made.get(id)?;
        let netns = way_to(pod.namespace.as_ref()?);
        Some(Given {
            netns,
            hostname: String::new(),
            files: [pod.dir.join("resolv.conf"), pod.dir.join("hosts")],
            address: pod.address,
            number: pod.number,
        })
    }

    /// The pod `id` as the root part made it (or took it back): known here from now, with no
    /// namespace of its held. For a serving part that is a process of its own.
    pub fn known(
        &mut self,
        id: &str,
        given: &Given,
        exit: Option<u16>,
        owner: &str,
        egress: Option<Vec<kith_mesh::pod::Egress>>,
    ) {
        if self.made.contains_key(id) {
            return;
        }
        let first = self.made.is_empty();
        let born = self.birth();
        let dir = given.files[0].parent().map(Path::to_path_buf).unwrap_or_default();
        let pod = Pod {
            number: given.number,
            exit,
            namespace: None,
            address: given.address,
            dir,
            born,
            owner: owner.into(),
            egress,
        };
        self.made.insert(id.into(), pod);
        self.docker_clients.update(given.number, owner, true);
        if first {
            self.up.notify_one();
        }
        self.moved.notify_one();
    }

    /// A pod is gone for this serving part: what the root part lets go of is its own to clear.
    fn unknown(&mut self, wanted: &BTreeSet<String>) {
        let before = self.made.len();
        let idle = |spare: &Spare| spare.used.is_some_and(|at| at.elapsed() > SPARE_IDLE);
        self.told.retain(|id, _| wanted.contains(id));
        self.spares.retain(|id, spare| wanted.contains(id) && !idle(spare));
        self.made.retain(|id, pod| {
            let kept = wanted.contains(id);
            if !kept {
                self.docker_clients.update(pod.number, &pod.owner, false);
            }
            kept
        });
        if self.made.len() < before {
            self.moved.notify_one();
        }
    }

    /// What was told of pod `id` when its first container asked, if the exit and hostname are
    /// the ones asked for now: a pod asked for another way goes to the root part, which says no.
    pub fn told(&self, id: &str, hostname: &str, exit: Option<u16>) -> Option<Given> {
        let told = self.told.get(id)?;
        let alive = self.made.contains_key(id);
        (alive && told.exit == exit && told.hostname == hostname).then(|| told.given.clone())
    }

    fn birth(&mut self) -> u64 {
        self.births += 1;
        self.births
    }

    pub fn remember(&mut self, id: &str, exit: Option<u16>, given: &Given) {
        let hostname = given.hostname.clone();
        let given = given.clone();
        self.told.insert(id.into(), Told { exit, hostname, given });
    }

    /// A pod `id` that is made, for a test that has no network to make one with.
    #[cfg(test)]
    pub fn pretend(&mut self, id: &str, state: &Path) {
        let namespace = std::fs::File::open("/dev/null").expect("/dev/null opens").into();
        let (address, dir) = (Ipv4Addr::LOCALHOST.into(), state.join("pods").join(id));
        let born = self.birth();
        let pod = Pod {
            number: 1,
            exit: None,
            namespace: Some(namespace),
            address,
            dir,
            born,
            owner: String::new(),
            egress: None,
        };
        self.made.insert(id.into(), pod);
    }

    /// Whether `path` is the way to the namespace of a pod this node made (`Given::netns`):
    /// the only network namespace a container is started in, other than the node's.
    pub fn owns_netns(&self, path: &Path) -> bool {
        let ours = |pod: &Pod| {
            pod.namespace
                .as_ref()
                .is_some_and(|namespace| way_to(namespace) == path)
        };
        self.made.values().any(ours)
    }

    /// `count` stream sockets made inside pod `id`'s namespace, on one thread: a pod gone is
    /// an error, and never the node's.
    pub fn sockets(&self, id: &str, v6: bool, count: usize) -> Result<Vec<OwnedFd>, String> {
        let pod = self.made.get(id).ok_or("the pod is not on this node")?;
        let namespace = pod.namespace.as_ref().ok_or("the pod's network is not held here")?;
        let make = || (0..count).map(|_| crate::root_part::stream_socket(v6)).collect();
        let made: std::io::Result<Vec<OwnedFd>> = kith_mesh::pod::within(namespace, make).and_then(|made| made);
        made.map_err(|e| format!("sockets in the pod {id}: {e}"))
    }

    /// One IPv4 datagram socket made inside pod `id`'s namespace, for a root part's serving part.
    pub fn datagrams(&self, id: &str) -> Result<OwnedFd, String> {
        use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
        let pod = self.made.get(id).ok_or("the pod is not on this node")?;
        let namespace = pod.namespace.as_ref().ok_or("the pod's network is not held here")?;
        let make = || {
            let flags = SockFlag::SOCK_CLOEXEC;
            socket(AddressFamily::Inet, SockType::Datagram, flags, None).map_err(std::io::Error::from)
        };
        let made = kith_mesh::pod::within(namespace, make).and_then(|made| made);
        made.map_err(|e| format!("a socket in the pod {id}: {e}"))
    }

    /// Let go of every pod `wanted` does not name: its namespace goes with its last process.
    pub fn keep(&mut self, wanted: impl Fn(&str) -> bool) {
        let before = self.made.len();
        // (What was told of a pod gone, and the sockets made ahead in it, go with it; spares
        // nothing connected to for a while are closed.)
        self.told.retain(|id, _| wanted(id));
        let idle = |spare: &Spare| spare.used.is_some_and(|at| at.elapsed() > SPARE_IDLE);
        self.spares.retain(|id, spare| wanted(id) && !idle(spare));
        // (A record of a pod this node never took back is not in `made`: it goes with the others.)
        let records = self.records_dir();
        sweep_records(&records, &wanted);
        self.made.retain(|id, pod| {
            let kept = wanted(id);
            if !kept {
                self.docker_clients.update(pod.number, &pod.owner, false);
                forget(&pod.dir);
                let _ = std::fs::remove_file(records.join(id));
                // (What of it lingers still goes nowhere: `release` leaves that rule.)
                if pod.exit.is_some()
                    && let Err(e) = kith_mesh::exit::release(&kith_mesh::exit::link(pod.number))
                {
                    eprintln!("kithd: pod {id}: taking its exit's rules away: {e}");
                }
            }
            kept
        });
        if self.made.len() < before {
            // (Rebuilt without the pods gone, so their links' rules go with them.)
            // (Whole again, with every rule now wanted: nothing is left unsent when it went through.)
            match self.serve() {
                Ok(_) => self.unsent = false,
                Err(e) => eprintln!("kithd: making the tables of this node's pods again: {e}"),
            }
            self.moved.notify_one();
        }
    }

    /// The pod `id` made by a kithd before this one, taken back with its network from
    /// process `pid`, one of its containers' that still runs ([`network_of`]). `owner` and `egress` as
    /// for [`Pods::given`].
    pub fn adopt(
        &mut self,
        state: &Path,
        id: &str,
        namespace: OwnedFd,
        owner: &str,
        egress: Option<Vec<kith_mesh::pod::Egress>>,
    ) -> Result<(), String> {
        if self.made.contains_key(id) {
            return Ok(());
        }
        let failed = |e: &dyn std::fmt::Display| format!("taking back the pod {id}'s network: {e}");
        let record = std::fs::read_to_string(self.records_dir().join(id)).map_err(|e| failed(&e))?;
        let words: Vec<&str> = record.split_whitespace().collect();
        let [number, exit, address] = words[..] else {
            return Err(failed(&"its record is not whole"));
        };
        let number = number.parse().map_err(|e| failed(&e))?;
        let exit = (exit != "-")
            .then(|| exit.parse())
            .transpose()
            .map_err(|e| failed(&e))?;
        let address = address.parse().map_err(|e| failed(&e))?;
        let first = self.made.is_empty();
        let dir = state.join("pods").join(id);
        let born = self.birth();
        let pod = Pod {
            number,
            exit,
            namespace: Some(namespace),
            address,
            dir,
            born,
            owner: owner.into(),
            egress,
        };
        self.made.insert(id.into(), pod);
        self.serve().map_err(|e| failed(&e))?;
        self.docker_clients.update(number, owner, true);
        if first {
            self.up.notify_one();
        }
        self.moved.notify_one();
        Ok(())
    }

    /// The pod that answers for `canonical` (a replica's `pod_of`): itself, or its second generation.
    pub fn live_id<'a>(&'a self, canonical: &'a str) -> &'a str {
        self.live.get(canonical).map_or(canonical, String::as_str)
    }

    /// Say which pods answer for which (`live_id`); the Services' round wakes where that changed.
    pub fn set_live(&mut self, live: BTreeMap<String, String>) {
        if self.live != live {
            self.live = live;
            self.moved.notify_one();
        }
    }

    pub fn address(&self, id: &str) -> Option<IpAddr> {
        self.made.get(id).map(|pod| pod.address)
    }

    /// The pod's addresses: on the mesh where there is one, and its IPv4 one.
    pub fn addresses(&self, id: &str) -> Vec<IpAddr> {
        let Some(pod) = self.made.get(id) else {
            return Vec::new();
        };
        let v4 = IpAddr::V4(kith_mesh::pod::addresses(range(), None, pod.number).0);
        if pod.address == v4 {
            vec![v4]
        } else {
            vec![pod.address, v4]
        }
    }

    /// Whether `ip` is the IPv4 address of a pod made here (not just any address of the pods' range).
    pub fn serves4(&self, ip: Ipv4Addr) -> bool {
        self.made
            .values()
            .any(|pod| kith_mesh::pod::addresses(range(), None, pod.number).0 == ip)
    }

    /// Whether the tables could not be made again for a change of egress rules (tried again).
    pub fn unsent(&self) -> bool {
        self.unsent
    }

    /// The keys of the resources the pods made are replicas of.
    pub fn owners(&self) -> BTreeSet<String> {
        self.made.values().map(|pod| pod.owner.clone()).collect()
    }

    /// Take `wanted` (what each owner's pods may reach now, by its key) for the pods of those
    /// owners; one `wanted` does not name keeps its own. Whether any pod's rules changed (the
    /// tables are then made again: [`hold_again`]).
    fn follow(&mut self, wanted: &BTreeMap<String, Option<Vec<kith_mesh::pod::Egress>>>) -> bool {
        let mut changed = false;
        for pod in self.made.values_mut() {
            if let Some(egress) = wanted.get(&pod.owner)
                && pod.egress != *egress
            {
                pod.egress = egress.clone();
                changed = true;
            }
        }
        changed
    }

    /// What each owner's pods may reach now, told by a serving part: the tables made again where
    /// that changed.
    pub fn rules(&mut self, wanted: &BTreeMap<String, Option<Vec<kith_mesh::pod::Egress>>>) -> Result<(), String> {
        if (self.follow(wanted) || self.unsent) && !self.made.is_empty() {
            self.remake();
        }
        self.sent()
    }

    /// The Services' addresses and ports, told by a serving part, as [`open_to`] has them.
    pub fn open(&mut self, services: Vec<(IpAddr, u16)>) -> Result<(), String> {
        if self.services != services {
            self.services = services;
            if !self.made.is_empty() {
                self.remake();
            }
        }
        self.sent()
    }

    fn sent(&self) -> Result<(), String> {
        match self.unsent {
            true => Err("the tables of the pods could not be made again".into()),
            false => Ok(()),
        }
    }

    /// Makes the tables again where they are gone, or the people's table with them ([`guard_again`]).
    pub fn guard(&self) {
        if !self.kept() {
            return;
        }
        let served = self.people.load(std::sync::atomic::Ordering::Relaxed);
        let people = kith_mesh::people::table_present().ok();
        if kith_mesh::pod::tables().unwrap_or(true) && !people_changed(served, people) {
            return;
        }
        eprintln!("kithd: the tables of this node's pods are gone, or the people's table with them: made again");
        if let Err(e) = self.serve() {
            eprintln!("kithd: making the tables of this node's pods again: {e}");
        }
    }

    /// The node's tables, made again for the pods now made: each pod's link passes its own
    /// addresses and nothing else (`kith_mesh::pod::node`). Fails closed: a link with no rule
    /// is dropped.
    fn serve(&self) -> std::io::Result<bool> {
        // (The root part makes them, of what it was told: by `rules`, `open` and each pod made.)
        if crate::split::serving() {
            return Ok(true);
        }
        #[cfg(test)]
        if let Some(laid) = &self.laid {
            let people = self.people.load(std::sync::atomic::Ordering::Relaxed);
            laid.lock().unwrap().push((self.made.len(), people));
            return Ok(true);
        }
        let served: Vec<kith_mesh::pod::Served> = self
            .made
            .values()
            .map(|pod| kith_mesh::pod::Served {
                number: pod.number,
                exit: pod.exit.is_some(),
                v6: match pod.address {
                    IpAddr::V6(v6) => Some(v6),
                    IpAddr::V4(_) => None,
                },
                egress: pod.egress.clone(),
            })
            .collect();
        let people = kith_mesh::people::table_present().unwrap_or(false);
        self.people.store(people, std::sync::atomic::Ordering::Relaxed);
        kith_mesh::pod::node(
            range(),
            &self.services,
            Path::new(GUARDED).exists(),
            &self.mesh,
            &served,
            people,
        )
    }
}

/// The network namespace the process `pid` of the pod `id` is in: never the node's own, which the
/// process of an ended container may be in once its number is another's.
pub fn network_of(id: &str, pid: i32) -> Result<OwnedFd, String> {
    use std::os::unix::fs::MetadataExt;
    let failed = |e: &dyn std::fmt::Display| format!("taking back the pod {id}'s network: {e}");
    let open = |of: &str| std::fs::File::open(format!("/proc/{of}/ns/net")).map_err(|e| failed(&e));
    let (theirs, own) = (open(&pid.to_string())?, open("self")?);
    let which = |file: &std::fs::File| {
        file.metadata()
            .map(|meta| (meta.dev(), meta.ino()))
            .map_err(|e| failed(&e))
    };
    match which(&theirs)? == which(&own)? {
        true => Err(failed(&format!("process {pid} is on the node's own"))),
        false => Ok(theirs.into()),
    }
}

/// The way to a namespace this process holds, for any process of this machine.
fn way_to(namespace: &OwnedFd) -> PathBuf {
    format!("/proc/{}/fd/{}", std::process::id(), namespace.as_raw_fd()).into()
}

/// Every pod but `wanted` let go of ([`Pods::keep`]): by the root part, where that is a process of its
/// own, which is asked when they are others than it was told last.
pub fn keep_only(shared: &Shared, wanted: BTreeSet<String>) {
    static TOLD: std::sync::Mutex<Option<BTreeSet<String>>> = std::sync::Mutex::new(None);
    let pods = || shared.pods.lock().expect("nothing panics holding the pods");
    if !crate::split::serving() {
        return pods().keep(|pod| wanted.contains(pod));
    }
    let mut told = TOLD.lock().unwrap_or_else(|e| e.into_inner());
    if told.as_ref() != Some(&wanted) {
        let ask = crate::root_part::more::More::PodsKeep { pods: wanted.clone() };
        match crate::root_part::more::done(ask) {
            Ok(()) => {
                *told = Some(wanted.clone());
                // (Their directories were set aside.)
                crate::files::pend();
            }
            // (They stay known here as well: asked again at the next pass.)
            Err(e) => return eprintln!("kithd: letting go of pods: {e}"),
        }
    }
    pods().unknown(&wanted);
}

/// The pod `pod` of the unit `unit`, which a kithd before this one started and which runs as `pid`,
/// taken back with its network ([`Pods::adopt`]).
pub fn take_back(
    shared: &Shared,
    state: &Path,
    (unit, pid): (&str, i32),
    pod: &str,
    owner: &str,
    egress: Option<Vec<kith_mesh::pod::Egress>>,
) -> Result<(), String> {
    let pods = || shared.pods.lock().expect("nothing panics holding the pods");
    if !crate::split::serving() {
        let namespace = network_of(pod, pid)?;
        return pods().adopt(state, pod, namespace, owner, egress);
    }
    let ask = crate::root_part::more::More::PodBack {
        unit: unit.into(),
        pod: pod.into(),
        owner: owner.into(),
        egress: egress.clone(),
    };
    let given = crate::root_part::more::pod(ask)?;
    pods().known(pod, &given, None, owner, egress);
    Ok(())
}

/// A connection to `port` of a pod, or of this machine (`None`: on the loopback). A pod made here is
/// reached through its own namespace. A pod not made is refused where kithd is root, since its
/// network is the pod's own; where kithd is not root, pods share the node's network and it is the
/// loopback that reaches its replica (see [`connect_with`]).
//
// A socket made inside a pod's namespace takes a thread and a `setns`: so they are made
// ahead, [`BATCH`] to a request of the root part (`root_part::Request::Sockets`), and a
// connection takes one. (The kernel passing the connection on, services.rs's own note, when
// a node's Services are busier than that.)
pub async fn connect(pod: Option<(&Shared, &str)>, port: u16) -> std::io::Result<TcpStream> {
    connect_with(pod, port, !crate::split::root()).await
}

/// [`connect`] with whether pods share the node's network given (`shared_network`, which is so
/// where kithd is not root). Where they do, a pod that is not made is the node's own loopback, as
/// its replica is there; where kithd is root, a pod with no network of its own yet (or between two
/// makings) is an error, never this machine's loopback.
async fn connect_with(pod: Option<(&Shared, &str)>, port: u16, shared_network: bool) -> std::io::Result<TcpStream> {
    let made = |shared: &Shared, id: &str| {
        let pods = shared.pods.lock().expect("nothing panics holding the pods");
        pods.made.contains_key(id)
    };
    match pod {
        Some((shared, id)) if made(shared, id) => {
            let root = crate::root_part::Direct::today(&shared.pods, None);
            through(&root, &shared.pods, id, port).await
        }
        Some(_) if !shared_network => Err(std::io::Error::other(
            "the pod has no network on this node (not started, or starting again)",
        )),
        _ => match TcpSocket::new_v4()?.connect((Ipv4Addr::LOCALHOST, port).into()).await {
            Ok(stream) => Ok(stream),
            Err(_) => TcpSocket::new_v6()?.connect((Ipv6Addr::LOCALHOST, port).into()).await,
        },
    }
}

/// A connection to `port` of pod `id` through the pod's own namespace and no other way: a pod this node has not
/// made (pending, or between two makings) is an error, whether or not kithd is root. (Where kithd is not root,
/// [`connect`] reaches the loopback for such a pod, as its replica shares the node's network.)
pub async fn connect_made(pods: &std::sync::Mutex<Pods>, id: &str, port: u16) -> std::io::Result<TcpStream> {
    if !pods
        .lock()
        .expect("nothing panics holding the pods")
        .made
        .contains_key(id)
    {
        return Err(std::io::Error::other(
            "the pod has no network on this node (not started, or starting again)",
        ));
    }
    through(&crate::root_part::Direct::today(pods, None), pods, id, port).await
}

/// A connection to `port` on the loopback of pod `id`, from a socket made ahead there. The
/// family that last reached something goes first.
pub async fn through<R: crate::root_part::Root>(
    root: &R,
    pods: &std::sync::Mutex<Pods>,
    id: &str,
    port: u16,
) -> std::io::Result<TcpStream> {
    let first = pods
        .lock()
        .expect("nothing panics holding the pods")
        .spares
        .entry(id.into())
        .or_default()
        .v6_first;
    let mut last = None;
    for v6 in [first, !first] {
        let fd = take(root, pods, id, v6).map_err(std::io::Error::other)?;
        let socket = TcpSocket::from_std_stream(std::net::TcpStream::from(fd));
        let to: std::net::SocketAddr = match v6 {
            true => (Ipv6Addr::LOCALHOST, port).into(),
            false => (Ipv4Addr::LOCALHOST, port).into(),
        };
        match socket.connect(to).await {
            Ok(stream) => {
                pods.lock()
                    .expect("nothing panics holding the pods")
                    .spares
                    .entry(id.into())
                    .or_default()
                    .v6_first = v6;
                return Ok(stream);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("both families were tried"))
}

/// A spare socket of pod `id`: one of those made ahead while more than [`LOW`] are left,
/// else [`BATCH`] more are asked for first (with no lock held: the root part takes the pods').
fn take<R: crate::root_part::Root>(
    root: &R,
    pods: &std::sync::Mutex<Pods>,
    id: &str,
    v6: bool,
) -> Result<OwnedFd, String> {
    let held = || pods.lock().expect("nothing panics holding the pods");
    let born = {
        let mut pods = held();
        let born = pods.made.get(id).map(|pod| pod.born);
        let spare = pods.spares.entry(id.into()).or_default();
        spare.used = Some(std::time::Instant::now());
        if spare.pool(v6).len() > LOW {
            return Ok(spare.pool(v6).pop().expect("more than LOW are spare"));
        }
        born
    };
    let count = u8::try_from(BATCH).expect("a batch is under 256");
    let asked = root.request(crate::root_part::Request::Sockets {
        pod: id.into(),
        v6,
        count,
    });
    let mut pods = held();
    // (The lock was let go meanwhile: a pod let go and made again under its id has another
    // namespace, and what was made in the old one is closed here, not kept for the new.)
    if pods.made.get(id).map(|pod| pod.born) != born {
        return Err("the pod was made again while sockets were made for it".into());
    }
    let pool = pods.spares.entry(id.into()).or_default().pool(v6);
    match asked {
        Ok(crate::root_part::Reply::Sockets(more)) => pool.extend(more),
        Ok(_) => return Err("the root part answered a request for sockets with something else".into()),
        // (A refused refill is no loss while sockets are still spare.)
        Err(e) if pool.is_empty() => return Err(e),
        Err(_) => {}
    }
    pool.truncate(MOST);
    pool.pop().ok_or_else(|| "no socket was made".into())
}

/// Keep what each pod may reach in step with its policies: `wanted` is the rules of each
/// owner's pods now (`services::egress_of`). The tables are made again, whole, when it differs and
/// there are pods (a change that could not be sent is tried again on the next call).
pub fn hold_again(shared: &Shared, wanted: &BTreeMap<String, Option<Vec<kith_mesh::pod::Egress>>>) {
    let mut pods = shared.pods.lock().expect("nothing panics holding the pods");
    let changed = pods.follow(wanted);
    // (A node with no pods has no tables to keep: the first pod's own make them.)
    if !(changed || pods.unsent) || pods.made.is_empty() {
        return;
    }
    if !crate::split::serving() {
        return pods.remake();
    }
    let wanted = pods
        .made
        .values()
        .map(|pod| (pod.owner.clone(), pod.egress.clone()))
        .collect();
    pods.unsent = !asked(crate::root_part::more::More::PodRules { wanted });
}

/// What the pods may reach of the Services now: the last set given to [`open_to`].
#[cfg(test)]
pub fn open_services(shared: &Shared) -> Vec<(IpAddr, u16)> {
    shared
        .pods
        .lock()
        .expect("nothing panics holding the pods")
        .services
        .clone()
}

/// The (address, port) pairs the Services' round listens on now (`services::open_keys`), the only
/// ones of the node's own a pod reaches by TCP: the tables are made again when they differ.
pub fn open_to(shared: &Shared, services: Vec<(IpAddr, u16)>) {
    let mut pods = shared.pods.lock().expect("nothing panics holding the pods");
    if pods.services == services {
        return;
    }
    pods.services = services;
    if crate::split::serving() {
        let services = pods.services.clone();
        // (Not taken: asked again at the next round, for it is not what is held here.)
        if !asked(crate::root_part::more::More::PodServices { services }) {
            pods.services = Vec::new();
        }
        return;
    }
    if !pods.made.is_empty() {
        pods.remake();
    }
}

/// Whether the root part of its own did `more`; why not is said.
fn asked(more: crate::root_part::more::More) -> bool {
    let done = crate::root_part::more::done(more);
    done.inspect_err(|e| eprintln!("kithd: the tables of this node's pods: {e}"))
        .is_ok()
}

impl Pods {
    /// Make the tables again; one that could not be sent is tried again by `hold_again`.
    fn remake(&mut self) {
        self.unsent = match self.serve() {
            Ok(_) => false,
            Err(e) => {
                eprintln!("kithd: making the tables of this node's pods again: {e}");
                true
            }
        };
    }

    /// Made again, where there are any to keep, for the people's table, which was made or taken away.
    pub fn served_again(&mut self) {
        if self.kept() {
            self.remake();
        }
    }
}

/// Keeps every pod here in step with its policies until stopped, on a node in a cluster or
/// alone (a node alone runs pods too): each time the store changes, and every few seconds
/// (a change that could not be sent is tried again). A pod is made with its rules, so this
/// is only for the rules that change after it.
pub async fn keep_held(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    let mut generation = shared.generation.subscribe();
    loop {
        // The owners asked of the pods, the rules of the store, then the pods told: never both locks at once.
        let owners = shared.pods.lock().expect("nothing panics holding the pods").owners();
        let prefix = crate::services::mesh_prefix(&shared);
        let held = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            // (One no longer in the store keeps its rules until its pods go: not let loose.)
            let present = owners.iter().filter(|owner| state.store.get(owner).is_some());
            crate::resource_index(
                present.map(|owner| (owner.clone(), crate::services::egress_of(&state.store, owner, prefix))),
            )
        };
        hold_again(&shared, &held);
        tokio::select! {
            _ = generation.changed() => {}
            () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            _ = stopping.changed() => return,
        }
    }
}

/// Make the node's tables for its pods again where they are gone while pods run (`nft flush
/// ruleset`, say): else an exit's pods would reach the node itself, kithd's API among it. And on a
/// node of `--people` with no pod: it passes packets on, and never without its guard.
///
/// Also when the people's table is there and the tables were made without it, or the other way
/// (`flush ruleset` and the levels making it again, or someone deleting it): else kwg0 stays
/// dropped, or passed with nothing filtering it.
pub fn guard_again(shared: &Shared) {
    shared.pods.lock().expect("nothing panics holding the pods").guard();
}

/// Whether the people's table (`present`, `None` if unread) is not as it was when the tables were
/// made (`served`): they are made again.
fn people_changed(served: bool, present: Option<bool>) -> bool {
    present.is_some_and(|present| present != served)
}

/// Make the node's tables for its pods again, for the people's table made or taken away (the guard
/// passes kwg0 only while it is there: T-0987).
pub fn serve_again(shared: &Shared) {
    shared
        .pods
        .lock()
        .expect("nothing panics holding the pods")
        .served_again();
}

/// What `--people` needs of the node before its table and its device (docs/adr-people.md, "Between
/// start and the rules, nothing passes"): the guard, then forwarding, whether a pod is made here or
/// not. Until a node had a pod it passed nothing on, and a person's way out ended at it.
pub fn pass_on(shared: &Shared) -> std::io::Result<()> {
    shared.pods.lock().expect("nothing panics holding the pods").pass_on()
}

/// DNS sees assignments and releases immediately, even before the next
/// status reaches the store. No lock on the whole pod table during a query.
#[derive(Clone, Debug, Default)]
pub(crate) struct DockerClients(Arc<std::sync::RwLock<BTreeMap<Ipv4Addr, String>>>);

impl DockerClients {
    pub(crate) fn update(&self, number: u16, owner: &str, present: bool) {
        if !owner.starts_with("Job/docker/") && !owner.starts_with("Workload/docker/") {
            return;
        }
        let ip = range().address(number);
        let mut clients = self.0.write().expect("updating pod addresses");
        if present {
            clients.insert(ip, owner.to_owned());
        } else {
            clients.remove(&ip);
        }
    }

    pub(crate) fn read(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<Ipv4Addr, String>> {
        self.0.read().expect("reading pod addresses")
    }
}

/// A socket made in pod `id`'s namespace, and never the node's: a pod gone is an error.
fn inside<T: Send>(shared: &Shared, id: &str, make: impl FnOnce() -> std::io::Result<T> + Send) -> std::io::Result<T> {
    let pods = shared.pods.lock().expect("nothing panics holding the pods");
    let pod = pods
        .made
        .get(id)
        .ok_or_else(|| std::io::Error::other("the pod is not on this node"))?;
    let namespace = pod.namespace.as_ref();
    let namespace = namespace.ok_or_else(|| std::io::Error::other("the pod's network is not held here"))?;
    kith_mesh::pod::within(namespace, make)?
}

/// A socket in pod `id`'s namespace to connect with, IPv4: made there, or one of those the root part
/// made ahead, where it is a process of its own.
fn stream_inside(shared: &Shared, id: &str) -> std::io::Result<TcpSocket> {
    if !crate::split::serving() {
        return inside(shared, id, TcpSocket::new_v4);
    }
    if !shared
        .pods
        .lock()
        .expect("nothing panics holding the pods")
        .made
        .contains_key(id)
    {
        return Err(std::io::Error::other("the pod is not on this node"));
    }
    let root = crate::root_part::Direct::today(&shared.pods, None);
    let fd = take(&root, &shared.pods, id, false).map_err(std::io::Error::other)?;
    Ok(TcpSocket::from_std_stream(std::net::TcpStream::from(fd)))
}

/// The ports pods publish (`publish: true`), each at the same port of every IPv4 address
/// of this node: kithd listens there, and passes each connection, or each datagram, on to
/// the pod's own IPv4 address (the app sees it, not the LAN client's), until the pod goes or
/// stops publishing it. No rule of the kernel's is made for it (nothing is passed on that
/// kithd did not take). Never one of kithd's own ports here (`own`), nor one below 1024 that the
/// node's policy does not list (`low-ports=`).
/// Which namespace has each port is kept in this node's own file (`published.json` in its
/// state), so that it is the same namespace's after kithd starts again ([`keep_for`]).
//
// ponytail: a pod of this node that asks for a port another has waits for that one to go,
// and says nothing of it but kithd's log.
pub async fn publish(shared: Arc<Shared>, own: Vec<(u16, &'static str)>, mut stopping: watch::Receiver<bool>) {
    let mut generation = shared.generation.subscribe();
    let mut mesh_port = shared.mesh_port.subscribe();
    // (Each port's pod, with the live id it is relayed to, and its relay.)
    type Relay = ((Asker, String), tokio::task::JoinHandle<()>);
    let mut open: BTreeMap<(bool, u16), Relay> = BTreeMap::new();
    let mut said = BTreeSet::new();
    let record = shared.logs.with_file_name("published.json");
    let mut kept = kept_in(&record);
    let mut written = kept.clone();
    // (Set once at start, before the ports are published: the ports below 1024 it lists.)
    let policy = crate::policy::get();
    loop {
        // (Asked before the store is read: it only gets newer.)
        let current = current(&shared);
        let (asking, mut asked, lives) = published(&shared);
        // (The mesh's port may come with the Cluster's switch, after the flags were read.)
        let mesh = (*shared.mesh_port.borrow()).map(|port| (port, "mesh"));
        let own: Vec<_> = own.iter().copied().chain(mesh).collect();
        let mut refused = refuse_own(&mut asked, &own, policy.low_ports());
        refused.extend(keep_for(&mut kept, current.then_some(&asking), &mut asked));
        let held = crate::resource_index(open.iter().map(|(port, ((pod, _), _))| (*port, pod.clone())));
        let wanted = chosen(asked, &held, &mut refused);
        for refused in refused {
            if said.insert(refused.clone()) {
                eprintln!("{refused}");
            }
        }
        // (A pod made again with another number is another address, and a second generation of
        // a replica another pod: its relay is made again.)
        open.retain(|port, ((pod, live), task)| {
            let kept = wanted.get(port) == Some(pod) && lives.get(&pod.0) == Some(live);
            if !kept {
                task.abort();
            }
            kept
        });
        for (port, pod) in wanted {
            kept.insert(port, pod.2.clone());
            open.entry(port).or_insert_with(|| {
                let live = lives.get(&pod.0).cloned().unwrap_or_else(|| pod.0.clone());
                let number = pod.1;
                let workload = pod.3.clone();
                let task = tokio::spawn(relay(shared.clone(), (live.clone(), number, workload), port));
                ((pod, live), task)
            });
        }
        if kept != written {
            match keep(&record, &kept) {
                Ok(()) => written.clone_from(&kept),
                // (Said once; tried again each time round, the ports published all the while.)
                Err(e) => {
                    let why = format!("kithd: keeping who has this node's published ports: {e}");
                    if said.insert(why.clone()) {
                        eprintln!("{why}");
                    }
                }
            }
        }
        tokio::select! {
            _ = generation.changed() => {}
            // (The Cluster's switch moves the mesh's port: a port a pod asked for is free of it, or refused for it, at once.)
            _ = mesh_port.changed() => {}
            // (A pod is made, or goes, with nothing written: looked at again soon.)
            () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
            _ = stopping.changed() => break,
        }
    }
    open.values().for_each(|(_, task)| task.abort());
}

/// Take out of `wanted` the ports below 1024 this node's policy does not list (`low`) and those
/// kithd serves on itself here (`own`: either protocol), each with why, for the log. (The apply
/// does not refuse the ports below 1024: a node's policy is its own to say, and a Workload
/// stored by an older kithd was not asked.)
fn refuse_own(wanted: &mut PortAskers, own: &[(u16, &str)], low: &BTreeSet<u16>) -> Vec<String> {
    let mut refused = Vec::new();
    wanted.retain(|&(_, port), pods| {
        let why = match own.iter().find(|(served, _)| *served == port) {
            Some((_, what)) => format!("kithd serves its {what} on it at this node"),
            None if port < 1024 && !low.contains(&port) => {
                "those below 1024 are the node's, unless its --node-policy lists them (low-ports=)".to_string()
            }
            None => return true,
        };
        for (id, _, _, _) in pods.iter() {
            refused.push(format!("kithd: pod {id}: port {port} is not published: {why}"));
        }
        false
    });
    refused
}

/// This node's own record of which namespace has each published port (UDP, and the number):
/// a file of kithd's in the node's state, never the store's. One that is not there, or
/// cannot be read, is nothing kept.
fn kept_in(record: &Path) -> BTreeMap<(bool, u16), String> {
    let kept: Option<Vec<((bool, u16), String)>> = std::fs::read(record)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    crate::resource_index(kept.unwrap_or_default().into_iter())
}

/// Write that record, whole or not at all.
fn keep(record: &Path, kept: &BTreeMap<(bool, u16), String>) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(&kept.iter().collect::<Vec<_>>()).expect("ports and names are JSON");
    crate::pki::write_whole(record, &bytes)
}

/// Whether this node's store is as new as it was when kithd last ran here: one that keeps
/// the store starts from its last snapshot, and has the rest once all it has logged
/// (`logged`) is applied (`applied`); a worker's view (`view`) is read whole from its file
/// (0: it has none yet).
fn as_new(view: Option<u64>, logged: Option<u64>, applied: Option<u64>) -> bool {
    view.map_or(logged.is_some() && applied >= logged, |at| at > 0)
}

/// [`as_new`] of this node now.
fn current(shared: &Shared) -> bool {
    let metrics = shared.raft.metrics();
    let metrics = metrics.borrow();
    let applied = metrics.last_applied.map(|log| log.index);
    as_new(*shared.view.borrow(), metrics.last_log_index, applied)
}

/// Hold each port this node keeps for a namespace (`kept`: the one whose pod had it last
/// here) to that namespace: a pod of another that asks for it is taken out of `asked`, with
/// why. So with kithd started again, or the pod that had it made again, another namespace
/// neither takes the port nor stops it. A port is kept until no Workload or Job of the
/// namespace asks for it in the store (`asking`; `None` while the store is not yet as new
/// as it was, see [`as_new`]: nothing is let go then).
fn keep_for(kept: &mut BTreeMap<(bool, u16), String>, asking: Option<&Asking>, asked: &mut PortAskers) -> Vec<String> {
    if let Some(asking) = asking {
        kept.retain(|port, namespace| asking.contains(&(*port, namespace.clone())));
    }
    let mut refused = Vec::new();
    for (port, namespace) in kept.iter() {
        let Some(pods) = asked.get_mut(port) else { continue };
        pods.retain(|(id, _, of, _)| {
            if of != namespace {
                let why = "it is another namespace's on this node";
                refused.push(format!("kithd: pod {id}: port {} is not published: {why}", port.1));
            }
            of == namespace
        });
    }
    asked.retain(|_, pods| !pods.is_empty());
    refused
}

/// At most this many ports of a node published at once: each is a listener of kithd's.
const PORTS: usize = 64;

/// A pod asking for a published port: its id, its number, its namespace, and the store key of
/// the Workload or Job it is of (the policies its connections are let in by: `services::admits`).
type Asker = (String, u16, String, String);

/// A replica's canonical id, namespace and published ports (UDP flag and port number).
type PortRequest = (String, String, String, Vec<(bool, u16)>);
type PortAskers = BTreeMap<(bool, u16), Vec<Asker>>;
/// The live pod id for each canonical replica id.
type LivePods = BTreeMap<String, String>;

/// The published ports (UDP, and the number) asked for in the store, each with the namespace asking.
type Asking = BTreeSet<((bool, u16), String)>;

/// Which of the pods asking for each port (`asked`, in the store's order) has it: the one
/// that had it (`held`) while it asks still, else the first of the namespace that had it,
/// else the first where all that ask are of one namespace; and at most [`PORTS`] ports,
/// those held first. Why each other is not published goes to `refused`. (A pod that came
/// later, or of a namespace whose name sorts first, takes no port; and where pods of two
/// namespaces ask for a port none had, none has it: the apply refuses that, but not a
/// Release's or a Source's writing. After a restart [`keep_for`] has left one namespace's.)
fn chosen(
    asked: PortAskers,
    held: &BTreeMap<(bool, u16), Asker>,
    refused: &mut Vec<String>,
) -> BTreeMap<(bool, u16), Asker> {
    let (old, new): (Vec<_>, Vec<_>) = asked.into_iter().partition(|(port, _)| held.contains_key(port));
    let mut wanted = BTreeMap::new();
    for ((udp, port), pods) in old.into_iter().chain(new) {
        let had = held.get(&(udp, port));
        let namespace = match (had, pods.first()) {
            (Some(had), _) if pods.iter().any(|pod| pod.2 == had.2) => Some(&had.2),
            (_, Some(first)) if pods.iter().all(|pod| pod.2 == first.2) => Some(&first.2),
            _ => None,
        };
        let Some(namespace) = namespace else {
            for (id, _, _, _) in &pods {
                let why = "pods of more than one namespace ask for it";
                refused.push(format!("kithd: pod {id}: port {port} is not published: {why}"));
            }
            continue;
        };
        let ours = pods.iter().filter(|pod| pod.2 == *namespace);
        let still = ours.clone().find(|pod| had.is_some_and(|had| had.0 == pod.0));
        let Some(has) = still.or_else(|| ours.clone().next()).cloned() else {
            continue;
        };
        for (id, _, _, _) in pods.iter().filter(|pod| pod.0 != has.0) {
            refused.push(format!(
                "kithd: pod {id}: port {port} is not published: pod {} of this node has it",
                has.0
            ));
        }
        if wanted.len() == PORTS {
            let at_most = format!("this node publishes {PORTS} ports at most");
            refused.push(format!("kithd: pod {}: port {port} is not published: {at_most}", has.0));
            continue;
        }
        wanted.insert((udp, port), has);
    }
    wanted
}

/// The ports of a node that a Workload's or Job's pods publish, or that its machines have (a
/// NodeWorkload's machines too).
fn ports_of(resource: &kith_api::Resource) -> Vec<NodePort> {
    let Ok((template, _)) = crate::controller::template_of(resource) else {
        return Vec::new();
    };
    let mut ports = template.node_ports();
    ports.retain(|port| port.vm || resource.kind != "NodeWorkload");
    ports
}

/// Refuse a Workload, Job or NodeWorkload of `resources` that asks for a port of the node another
/// namespace's does: on whichever node they meet, one namespace never has another's port. (Within
/// one, the node's pod that has it keeps it, and the scheduler keeps machines apart: refused is
/// what meets on every node.)
pub fn unshared(store: &kith_api::store::Store, resources: &[kith_api::Resource]) -> Result<(), String> {
    const KINDS: [&str; 3] = ["Workload", "Job", "NodeWorkload"];
    let asking = |r: &&kith_api::Resource| KINDS.contains(&r.kind.as_str());
    let mut asked = Vec::new();
    for resource in resources.iter().filter(asking) {
        // (A template that cannot be read may ask for any port, of a container or a machine.)
        crate::controller::template_of(resource).map_err(|why| format!("{}: {why}", resource.key()))?;
        asked.push((resource, ports_of(resource)));
    }
    if asked.iter().all(|(_, ports)| ports.is_empty()) {
        return Ok(());
    }
    let keys: Vec<String> = resources.iter().map(kith_api::Resource::key).collect();
    let stored = KINDS.into_iter().flat_map(|kind| store.list(Some(kind)));
    let others: Vec<_> = stored
        .filter(|other| !keys.contains(&other.key()))
        .chain(resources.iter().filter(asking))
        .map(|other| (other, ports_of(other)))
        .collect();
    let everywhere = |r: &kith_api::Resource| {
        r.kind == "NodeWorkload" && r.spec["selector"].as_object().is_none_or(|labels| labels.is_empty())
    };
    for (resource, ports) in &asked {
        for (other, theirs) in &others {
            if other.metadata.namespace != resource.metadata.namespace {
                // (Not said whose: a namespace learns nothing of another's by it.)
                let same = |port: &&NodePort| theirs.iter().any(|had| (had.udp, had.port) == (port.udp, port.port));
                if let Some(port) = ports.iter().find(same) {
                    return Err(format!("{}: {port} is not available", resource.key()));
                }
            } else if other.key() != resource.key()
                && (everywhere(resource) || everywhere(other))
                && let Some(port) = NodePort::clash(ports, theirs)
            {
                return Err(format!("{}: {port} is {}'s on every node", resource.key(), other.key()));
            }
        }
    }
    Ok(())
}

/// Each published port (UDP, and the number) with the namespace of a Workload or Job of
/// pods that asks for it in the store, on whichever node and however many of them; the
/// pods of this node that ask for each, in the store's order; and the live pod of each
/// (see [`answering`]).
fn published(shared: &Shared) -> (Asking, PortAskers, LivePods) {
    let mut asked = Vec::new();
    let mut asking = BTreeSet::new();
    {
        let state = shared.store.lock().expect("nothing panics holding the store");
        for resource in ["Workload", "Job"]
            .into_iter()
            .flat_map(|kind| state.store.list(Some(kind)))
        {
            // (Read as it is stored: a field of a newer kithd elsewhere in a template takes no port
            // from a pod that runs. One in the port itself does: it may narrow who reaches it.)
            let template = &resource.spec["template"];
            let ports: Vec<(bool, u16)> = ["initContainers", "containers"]
                .into_iter()
                .flat_map(|list| template[list].as_array().into_iter().flatten())
                .flat_map(|container| container["ports"].as_array().into_iter().flatten())
                .filter_map(|port| kith_yaml::from_value::<kith_api::kinds::Port>(port).ok())
                .filter(|port| port.publish == Some(true))
                .map(|port| (port.protocol == Some(kith_api::kinds::Protocol::Udp), port.port))
                .collect();
            let replicas = crate::controller::count_of(resource);
            if template["pod"] == true && !ports.is_empty() {
                let key = resource.key();
                let namespace = resource.metadata.namespace.clone().unwrap_or_default();
                asking.extend(ports.iter().map(|port| (*port, namespace.clone())));
                let ids = (0..replicas).map(|replica| crate::controller::pod_of(&key, replica));
                asked.extend(ids.map(|id| (id, namespace.clone(), key.clone(), ports.clone())));
            }
        }
    }
    let pods = shared.pods.lock().expect("nothing panics holding the pods");
    let (wanted, lives) = answering(&pods, asked);
    (asking, wanted, lives)
}

/// The pods of this node that answer for the replicas `asked` (each its canonical id, its
/// namespace, its ports), as [`published`] gives them. A replica answers with its live pod (a
/// second generation, while a rolling update has started one beside the old): that pod's number
/// is the one its port is relayed to, so the live id is given with it, read under the same lock.
/// The canonical id is what asks, and what keeps a port with its replica (`chosen`).
fn answering(pods: &Pods, asked: Vec<PortRequest>) -> (PortAskers, LivePods) {
    let mut wanted: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut lives = BTreeMap::new();
    for (id, namespace, key, ports) in asked {
        let live = pods.live_id(&id);
        let Some(pod) = pods.made.get(live) else {
            continue;
        };
        lives.insert(id.clone(), live.to_string());
        for port in ports {
            wanted
                .entry(port)
                .or_default()
                .push((id.clone(), pod.number, namespace.clone(), key.clone()));
        }
    }
    (wanted, lives)
}

/// Pass what comes to `port` of this node on to the pod `id` (of `number`, of the Workload or Job
/// `workload`), until told to stop. A connection, or a sender, its policies do not admit is passed
/// on to nothing.
async fn relay(shared: Arc<Shared>, (id, number, workload): (String, u16, String), (udp, port): (bool, u16)) {
    let at = std::net::SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    // To the pod's own address, never its loopback: what it lets in from 127.0.0.1 alone
    // (as only its own) is not let in from the LAN. (From inside the pod, by its
    // loopback link: no rule of an exit's is passed.)
    let own = kith_mesh::pod::addresses(range(), None, number).0;
    let mut said = false;
    loop {
        let admit = {
            let (shared, workload) = (shared.clone(), workload.clone());
            move |from: IpAddr| admitted(&shared, &workload, port, from)
        };
        let done = match udp {
            true => {
                let changed = shared.generation.subscribe();
                let (shared, id) = (shared.clone(), id.clone());
                let to_pod = move || {
                    let connected = |socket: std::net::UdpSocket| {
                        socket.connect((own, port))?;
                        Ok(socket)
                    };
                    match crate::split::serving() {
                        // (Bound by its connect, to the address the pod's own network gives it.)
                        true => crate::root_part::more::datagrams(&id).and_then(connected),
                        false => inside(&shared, &id, || std::net::UdpSocket::bind((own, 0)).and_then(connected)),
                    }
                };
                datagrams(at, &RELAYED, to_pod, admit, changed).await
            }
            false => {
                let changed = shared.generation.subscribe();
                let (shared, id) = (shared.clone(), id.clone());
                let to_pod = move || stream_inside(&shared, &id);
                connections(at, (own, port).into(), (FIRST, IDLE), &RELAYED, to_pod, admit, changed).await
            }
        };
        if let Err(e) = done
            && !std::mem::replace(&mut said, true)
        {
            eprintln!("kithd: pod {id}: publishing port {port}: {e}; tried again every two seconds");
        }
        // (The port's last relay, stopped a moment ago, may hold it yet; or something not
        // kithd's does.)
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// The connections, or senders, each published port has of its own: however many another
/// port's clients hold, these are its.
const OWN: usize = 2;

/// How many refused senders (or peers) a port remembers until the policies change: each is asked of
/// the policies once, so a flood of them costs a lookup each, up to this many at a time.
const REFUSED: usize = 256;

/// The connections and senders all of a node's published ports share, past their own: a
/// connection holds two files, a sender one, so with [`PORTS`] listeners and their own the
/// relays hold 448 files at most. kithd raises its RLIMIT_NOFILE soft limit to the
/// hard one, 65536 at most (`raise_nofile`), and its listeners, these relays, its API
/// and ingress (1024 connections, two files each) all take of it, and so do the API's
/// handshakes: 64 slots and 256 in line for the others, 16 and 64 for the people (about 400
/// sockets, `cluster::LINE`), and the Service proxy's splice pipes, 4096 files at most
/// (`services::PIPES_MAX`).
static RELAYED: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);

/// A connection's or a sender's room: of its port's own, or of the node's.
type Room = Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::SemaphorePermit<'static>>;

/// Room of the port's `own` first, else of the `node`'s; none, if neither has any.
fn room_of(own: &Arc<tokio::sync::Semaphore>, node: &'static tokio::sync::Semaphore) -> Option<Room> {
    let own = own.clone().try_acquire_owned().map(Ok);
    own.or_else(|_| node.try_acquire().map(Err)).ok()
}

/// How long a connection of a published port is given to reach the pod, and then for the
/// first bytes either way, before [`IDLE`] applies: one that says nothing holds no room long.
const FIRST: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a connection of a published port is kept with nothing passed either way.
const IDLE: std::time::Duration = std::time::Duration::from_secs(600);

/// Whether the policies of the Workload or Job `workload` let a connection, or a datagram sender,
/// from `from` reach its published `port`: as a Service's ingress is let in (`services::admits`),
/// with no node, a LAN client being none of the cluster's. Nothing it is let in by is refused.
fn admitted(shared: &Shared, workload: &str, port: u16, from: IpAddr) -> bool {
    let state = shared.store.lock().expect("nothing panics holding the store");
    crate::services::admits(&state.store, workload, None, from, port)
}

/// Removes each record in `dir` whose pod `wanted` does not name (a record is the pod's word, as
/// the node took it, for a kithd that starts again: one of a pod let go is not wanted).
fn sweep_records(dir: &Path, wanted: &dyn Fn(&str) -> bool) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if !wanted(&entry.file_name().to_string_lossy()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Pass each connection to `at` on to `to` through a socket `to_pod` makes, each given
/// `first`, then `idle` (see [`FIRST`]), and room of `node`'s past the port's own. A connection
/// `admit` refuses is closed at once, as one no pod has.
async fn connections(
    at: std::net::SocketAddr,
    to: std::net::SocketAddr,
    (first, idle): (std::time::Duration, std::time::Duration),
    node: &'static tokio::sync::Semaphore,
    to_pod: impl Fn() -> std::io::Result<TcpSocket> + Clone + Send + 'static,
    admit: impl Fn(IpAddr) -> bool + Send + 'static,
    mut changed: watch::Receiver<u64>,
) -> std::io::Result<()> {
    let listener = crate::split::tcp(at)?;
    let own = Arc::new(tokio::sync::Semaphore::new(OWN));
    // (Each connection's task is this one's: ended with it, as the port is unpublished.)
    let mut passing = tokio::task::JoinSet::new();
    // The peers the policies refused: refused again without asking them, until they change.
    let mut refused: BTreeSet<IpAddr> = BTreeSet::new();
    loop {
        while passing.try_join_next().is_some() {}
        let Ok((from, peer)) = listener.accept().await else {
            // (Out of files for now, say: a moment later.)
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        if changed.has_changed().unwrap_or(false) {
            changed.borrow_and_update();
            refused.clear();
        }
        // (No room, of the port's own or the node's: this one is ended at once, and none
        // waits on another port's clients. The room comes first, so a peer that finds none is
        // not looked up.)
        let Some(room) = room_of(&own, node) else { continue };
        if refused.contains(&peer.ip()) || !admit(peer.ip()) {
            // (Bounded: a flood of refused peers starts the list again, which asks once more.)
            if refused.len() >= REFUSED {
                refused.clear();
            }
            refused.insert(peer.ip());
            continue;
        }
        let to_pod = to_pod.clone();
        passing.spawn(async move {
            let _room = room;
            // (Made in the pod's namespace, by a thread of its own: not this task's.)
            let socket = tokio::task::spawn_blocking(to_pod).await;
            if let Ok(Ok(socket)) = socket
                && let Ok(Ok(to)) = tokio::time::timeout(first, socket.connect(to)).await
            {
                pass(from, to, first, idle).await;
            }
        });
    }
}

/// Pass bytes both ways between `a` and `b`, and each one's end to the other, until both
/// have ended, one fails, or nothing has passed for `first` (before any byte has), then `idle`.
/// Each way runs on its own, so a way whose receiver is slow (or waits on the other way) does not
/// hold the other back; the idle time is counted from the last byte that moved either way.
async fn pass(a: TcpStream, b: TcpStream, first: std::time::Duration, idle: std::time::Duration) {
    let begun = tokio::time::Instant::now();
    let (a_read, a_write) = a.into_split();
    let (b_read, b_write) = b.into_split();
    // (When a byte last moved, either way, `None` until one has. Each move is sent to the idle watch
    // below, which must hear of it: one that slept to the deadline of an earlier move would end a
    // connection that is still moving.)
    let (moved, _) = tokio::sync::watch::channel(None::<tokio::time::Instant>);
    let both = async { tokio::try_join!(way(a_read, b_write, &moved, idle), way(b_read, a_write, &moved, idle),) };
    let quiet = async {
        let mut moves = moved.subscribe();
        loop {
            let last = *moves.borrow_and_update();
            let until = match last {
                Some(at) => at + idle,
                None => begun + first,
            };
            if tokio::time::Instant::now() >= until {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(until) => {}
                _ = moves.changed() => {}
            }
        }
    };
    tokio::select! {
        _ = both => {}
        _ = quiet => {}
    }
}

/// One way of [`pass`]: what `from` reads goes to `to`, until `from` ends (then `to` is shut for
/// writing), noting in `moved` each time a byte moves.
async fn way(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    moved: &tokio::sync::watch::Sender<Option<tokio::time::Instant>>,
    idle: std::time::Duration,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buffer = vec![0; 16 << 10];
    loop {
        let length = from.read(&mut buffer).await?;
        if length == 0 {
            return to.shutdown().await;
        }
        moved.send_replace(Some(tokio::time::Instant::now()));
        tokio::time::timeout(idle, to.write_all(&buffer[..length]))
            .await
            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))?;
        moved.send_replace(Some(tokio::time::Instant::now()));
    }
}

/// Pass each datagram to `at` on through a socket `to_pod` makes, one per sender (as many
/// as the port has room for, of its own and of `node`'s), and its answers back.
async fn datagrams(
    at: std::net::SocketAddr,
    node: &'static tokio::sync::Semaphore,
    to_pod: impl Fn() -> std::io::Result<std::net::UdpSocket> + Clone + Send + 'static,
    admit: impl Fn(IpAddr) -> bool + Send + 'static,
    mut changed: watch::Receiver<u64>,
) -> std::io::Result<()> {
    let outside = match crate::split::low(at, crate::root_part::Proto::Udp) {
        Some(socket) => tokio::net::UdpSocket::from_std(socket?.into())?,
        None => tokio::net::UdpSocket::bind(at).await?,
    };
    let outside = Arc::new(outside);
    set_pktinfo(&outside)?;
    let own = Arc::new(tokio::sync::Semaphore::new(OWN));
    // Per sender, a socket of the pod's own, which takes the answers back to it, when it was
    // last heard from, and its room. (Its task is this one's: stopped with it, which lets
    // go of the port at once.)
    type Sender = (Arc<tokio::net::UdpSocket>, tokio::task::AbortHandle, u64, Room);
    // (Keyed by the sender and the address it sent to: a reply leaves from that address, so one
    // sender that reached two of the node's addresses has an answer from each.)
    let mut senders: BTreeMap<(std::net::SocketAddr, IpAddr), Sender> = BTreeMap::new();
    // The senders the policies refused, until they change.
    let mut refused: BTreeSet<(std::net::SocketAddr, IpAddr)> = BTreeSet::new();
    let mut answering = tokio::task::JoinSet::new();
    let mut buffer = vec![0; 65_536];
    for heard in 0_u64..=u64::MAX {
        let (length, from, local) = tokio::select! {
            received = recv_from_local(&outside, &mut buffer) => match received {
                Ok(received) => received,
                Err(_) => {
                    // (The socket's error: not asked again at once.)
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    continue;
                }
            },
            // (The policies changed: a sender they no longer admit is forgotten, and its answers stop.)
            Ok(()) = changed.changed() => {
                senders.retain(|(from, _), (_, answers, _, _)| {
                    let kept = admit(from.ip());
                    if !kept {
                        answers.abort();
                    }
                    kept
                });
                refused.clear();
                continue;
            }
        };
        while answering.try_join_next().is_some() {}
        senders.retain(|_, (_, answers, _, _)| !answers.is_finished());
        let inner = match senders.get_mut(&(from, local)) {
            Some((inner, _, last, _)) => {
                *last = heard;
                inner.clone()
            }
            None => {
                // (A sender the policies refuse is passed on to nothing, and refused again without
                // asking them until they change.)
                if refused.contains(&(from, local)) {
                    continue;
                }
                // (The room first: where there is none to give and none to take from, the policies
                // are not asked.)
                let mut free = room_of(&own, node);
                if free.is_none() && senders.is_empty() {
                    continue;
                }
                if !admit(from.ip()) {
                    if refused.len() >= REFUSED {
                        refused.clear();
                    }
                    refused.insert((from, local));
                    continue;
                }
                // (No room, of the port's own or the node's: the sender of this port heard
                // from longest ago is forgotten, not this one.)
                let room = loop {
                    if let Some(room) = free.take().or_else(|| room_of(&own, node)) {
                        break Some(room);
                    }
                    let oldest = senders.iter().min_by_key(|(_, sender)| sender.2).map(|(at, _)| *at);
                    match oldest.and_then(|oldest| senders.remove(&oldest)) {
                        Some((_, answers, _, _)) => answers.abort(),
                        None => break None,
                    }
                };
                let Some(room) = room else { continue };
                // (Made in the pod's namespace, by a thread of its own: not this task's.)
                let made = tokio::task::spawn_blocking(to_pod.clone()).await;
                let made = made.map_err(std::io::Error::other).and_then(|made| made);
                let made = made.and_then(|socket| socket.set_nonblocking(true).map(|()| socket));
                let Ok(inner) = made.and_then(tokio::net::UdpSocket::from_std) else {
                    continue;
                };
                let inner = Arc::new(inner);
                let (back, outside) = (inner.clone(), outside.clone());
                // (A sender heard nothing from for a minute is forgotten.)
                let answers = answering.spawn(async move {
                    let mut buffer = vec![0; 65_536];
                    let quiet = std::time::Duration::from_secs(60);
                    while let Ok(Ok(length)) = tokio::time::timeout(quiet, back.recv(&mut buffer)).await {
                        let _ = send_from(&outside, &buffer[..length], from, local).await;
                    }
                });
                senders.insert((from, local), (inner.clone(), answers, heard, room));
                inner
            }
        };
        let _ = inner.send(&buffer[..length]).await;
    }
    Ok(())
}

/// Have each datagram `socket` gets told the address it was sent to (`IP_PKTINFO`), so that its
/// answer leaves from that address and not whichever the route picks ([`recv_from_local`]).
fn set_pktinfo(socket: &tokio::net::UdpSocket) -> std::io::Result<()> {
    use std::os::fd::AsFd;
    nix::sys::socket::setsockopt(&socket.as_fd(), nix::sys::socket::sockopt::Ipv4PacketInfo, &true)
        .map_err(std::io::Error::from)
}

/// The next datagram of `socket` (see [`set_pktinfo`]): its length in `buffer`, who sent it, and
/// the address it was sent to.
async fn recv_from_local(
    socket: &tokio::net::UdpSocket,
    buffer: &mut [u8],
) -> std::io::Result<(usize, std::net::SocketAddr, IpAddr)> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn, recvmsg};
    loop {
        socket.readable().await?;
        let got = socket.try_io(tokio::io::Interest::READABLE, || {
            let mut space = nix::cmsg_space!(nix::libc::in_pktinfo);
            let mut iov = [std::io::IoSliceMut::new(&mut *buffer)];
            let msg = recvmsg::<SockaddrIn>(socket.as_raw_fd(), &mut iov, Some(&mut space), MsgFlags::empty())?;
            let info = msg.cmsgs()?.find_map(|one| match one {
                ControlMessageOwned::Ipv4PacketInfo(info) => Some(info),
                _ => None,
            });
            let (Some(from), Some(info)) = (msg.address, info) else {
                return Err(std::io::Error::other("a datagram without the address it was sent to"));
            };
            // (The local address the kernel routed it to, not the header's destination: a datagram to a
            // broadcast address is answered from this node's own address, which a broadcast source is not.)
            let to = IpAddr::V4(Ipv4Addr::from(u32::from_be(info.ipi_spec_dst.s_addr)));
            Ok((msg.bytes, std::net::SocketAddrV4::from(from).into(), to))
        });
        match got {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            done => return done,
        }
    }
}

/// Send `bytes` to `to` from `from`, the address a datagram was sent to ([`recv_from_local`]), so
/// the sender takes the answer as its own.
async fn send_from(
    socket: &tokio::net::UdpSocket,
    bytes: &[u8],
    to: std::net::SocketAddr,
    from: IpAddr,
) -> std::io::Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrIn, sendmsg};
    let (std::net::SocketAddr::V4(to), IpAddr::V4(from)) = (to, from) else {
        return Err(std::io::Error::other("the relay is IPv4"));
    };
    // (No interface named: the route is the kernel's, only the source is this address.)
    let info = nix::libc::in_pktinfo {
        ipi_ifindex: 0,
        ipi_spec_dst: nix::libc::in_addr {
            s_addr: u32::from(from).to_be(),
        },
        ipi_addr: nix::libc::in_addr { s_addr: 0 },
    };
    loop {
        socket.writable().await?;
        let sent = socket.try_io(tokio::io::Interest::WRITABLE, || {
            sendmsg(
                socket.as_raw_fd(),
                &[std::io::IoSlice::new(bytes)],
                &[ControlMessage::Ipv4PacketInfo(&info)],
                MsgFlags::empty(),
                Some(&SockaddrIn::from(to)),
            )
            .map_err(std::io::Error::from)
        });
        match sent {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            done => return done.map(drop),
        }
    }
}

/// This node's DNS for its pods, from the first pod on: at the address every pod is told.
pub async fn names(
    shared: Arc<Shared>,
    upstreams: watch::Receiver<Vec<std::net::SocketAddr>>,
    mut stopping: watch::Receiver<bool>,
) {
    let up = shared.pods.lock().expect("nothing panics holding the pods").up.clone();
    tokio::select! {
        () = up.notified() => {}
        _ = stopping.changed() => return,
    }
    // (A `--dns` on every address has this one too. Tried again every ten seconds, said once: a
    // bind that fails now, say while another process holds the address, must not leave every pod
    // of the node without its DNS for good.)
    let mut said = false;
    loop {
        match crate::dns::bind((range().gateway(), 53).into()).await {
            Ok(sockets) => return crate::dns::run(shared, sockets, upstreams, stopping).await,
            Err(e) => {
                if !std::mem::replace(&mut said, true) {
                    eprintln!("kithd: no DNS of the pods' own: {e}; tried again every ten seconds");
                }
                tokio::select! {
                    () = tokio::time::sleep(std::time::Duration::from_secs(10)) => {}
                    _ = stopping.changed() => return,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pod_records_go_with_their_owner() {
        let other = test_pods();
        let dir = {
            let pods = test_pods();
            let dir = pods.records_dir();
            assert_ne!(dir, other.records_dir());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("record"), b"one").unwrap();
            dir
        };
        assert!(!dir.exists());
        assert!(other.records_dir().is_dir());
    }

    /// A gone pod's directory with a chain 2,000 directories deep in it is freed whole.
    #[test]
    fn a_deep_chain_in_a_gone_pods_directory_is_freed() {
        crate::controller::storage::tests::few_files(
            concat!(module_path!(), "::a_deep_chain_in_a_gone_pods_directory_is_freed"),
            || {
                let state = crate::scratch::Scratch::new("kith-pod-deep");
                let (pods, dir) = (state.join("pods"), state.join("pods/w_default_web_0"));
                std::fs::create_dir_all(&dir).unwrap();
                crate::controller::storage::tests::chain(&dir, 2000);
                forget(&dir);
                // Forget moves the tree out of pods. Run the same deferred
                // cleanup as the controller under this small descriptor limit.
                assert!(!crate::files::remove_gone(&state, &|| false));
                assert_eq!(std::fs::read_dir(state.join(crate::files::GONE)).unwrap().count(), 0);
                let left: Vec<_> = std::fs::read_dir(&pods)
                    .unwrap()
                    .flatten()
                    .map(|e| e.file_name())
                    .collect();
                assert!(left.is_empty(), "{left:?}");
            },
        );
    }

    /// The levels a failed removal left beside a pod's directory go with the next one, and no
    /// other pod's directory does.
    #[test]
    fn a_pods_forgetting_removes_the_scratch_levels_left_in_pods() {
        let state = crate::scratch::Scratch::new("kith-pod-scratch");
        let pods = state.join("pods");
        for dir in ["w_default_web_0", "w_default_web_1", "scratch.1/a"] {
            std::fs::create_dir_all(pods.join(dir)).unwrap();
        }
        std::fs::write(pods.join("scratch.1/a/f"), "x").unwrap();
        forget(&pods.join("w_default_web_0"));
        let mut left: Vec<_> = std::fs::read_dir(&pods)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["w_default_web_1"]);
    }

    #[test]
    fn an_unguarded_machine_is_told_so_once() {
        let said = guard_said(false).expect("a machine that passed packets on is told so");
        assert!(said.contains("already passed packets on"), "{said}");
        assert!(said.contains("net.ipv6.conf.all.forwarding=0"), "{said}");
        assert_eq!(guard_said(true), None);
    }

    fn pod(owner: &str, number: u16, egress: Option<Vec<kith_mesh::pod::Egress>>) -> Pod {
        Pod {
            number,
            exit: None,
            namespace: Some(std::fs::File::open("/dev/null").unwrap().into()),
            address: Ipv4Addr::LOCALHOST.into(),
            dir: PathBuf::new(),
            born: 0,
            owner: owner.into(),
            egress,
        }
    }

    /// `--people` makes the guard and the forwarding (one call, in that order) with no pod on the node,
    /// and makes them again with none; without it a node with no pod has none, as before.
    #[test]
    fn people_pass_on_a_node_with_no_pod() {
        let laid = |pods: &Pods| pods.laid.as_ref().unwrap().lock().unwrap().len();
        let mut pods = Pods {
            laid: Some(Default::default()),
            ..test_pods()
        };
        pods.served_again();
        assert!(
            !pods.kept() && laid(&pods) == 0,
            "no people and no pod: no tables, no forwarding"
        );
        pods.pass_on().unwrap();
        assert_eq!(laid(&pods), 1, "the guard and forwarding, before any pod");
        pods.served_again();
        assert_eq!(laid(&pods), 2, "and again once the people's table is there, or is gone");
        assert!(pods.kept(), "looked after now and then (`guard`)");
    }

    /// A kithd started again beside running pods leaves their tables until the first is taken back, which
    /// makes them: made now, for no pod, they would shut every link.
    #[test]
    fn people_leave_the_tables_of_pods_still_to_be_taken_back() {
        let mut pods = Pods {
            laid: Some(Default::default()),
            ..test_pods()
        };
        let record = pods.records_dir().join("p_default_web_0");
        std::fs::write(&record, "1 - 100.88.0.2\n").unwrap();
        pods.pass_on().unwrap();
        pods.served_again();
        assert!(pods.laid.as_ref().unwrap().lock().unwrap().is_empty() && !pods.kept());
        std::fs::remove_file(record).unwrap();
        assert!(pods.kept(), "the pod went instead: the tables are kept for the people");
    }

    /// The pods' tables are made again when the people's table is not as it was at the last make
    /// (`flush ruleset` then the levels' own, or a delete by hand), and not when it is unread.
    #[test]
    fn the_tables_are_made_again_when_the_people_table_changed_since() {
        assert!(people_changed(false, Some(true)));
        assert!(people_changed(true, Some(false)));
        assert!(!people_changed(true, Some(true)));
        assert!(!people_changed(false, Some(false)));
        assert!(!people_changed(true, None) && !people_changed(false, None));
    }

    /// Only the IPv4 address of a pod made here is a pod's: another address of the range is not.
    #[test]
    fn serves4_is_the_made_pods_addresses_only() {
        let mut pods = test_pods();
        pods.made.insert("a".into(), pod("Workload/default/web", 2, None));
        let (served, other) = (range().address(2), range().address(3));
        assert!(pods.serves4(served));
        assert!(!pods.serves4(other));
        assert!(!pods.serves4(Ipv4Addr::LOCALHOST));
    }

    /// The egress rules of each pod follow its Workload's policies: a pod's rules are wanted
    /// again when a policy changes, a pod of an owner nobody asked about keeps its own, and
    /// the tables are made again (by the caller) only when something differs.
    #[test]
    fn egress_follows_the_policies_of_each_pods_workload() {
        use kith_mesh::pod::Egress;
        let rule = |port| Egress {
            allow: true,
            to: vec![],
            ports: vec![port],
        };
        let mut pods = test_pods();
        pods.made.insert("a".into(), pod("Workload/default/web", 2, None));
        pods.made.insert("b".into(), pod("Workload/default/web", 3, None));
        pods.made
            .insert("c".into(), pod("Workload/default/other", 4, Some(vec![rule(1)])));
        assert_eq!(
            pods.owners(),
            BTreeSet::from(["Workload/default/web".to_string(), "Workload/default/other".to_string()])
        );
        let web = |egress| BTreeMap::from([("Workload/default/web".to_string(), egress)]);
        assert!(!pods.follow(&web(None)), "nothing differs: no new tables");
        assert!(pods.follow(&web(Some(vec![rule(80)]))), "a policy came");
        assert_eq!(pods.made["a"].egress, Some(vec![rule(80)]));
        assert_eq!(pods.made["b"].egress, Some(vec![rule(80)]));
        assert_eq!(pods.made["c"].egress, Some(vec![rule(1)]), "not asked: kept");
        assert!(!pods.follow(&web(Some(vec![rule(80)]))), "the same again: nothing");
        assert!(pods.follow(&web(Some(vec![rule(80), rule(81)]))), "a rule was added");
        assert!(pods.follow(&web(None)), "the policy went");
        assert_eq!(pods.made["a"].egress, None);
    }

    /// A port kithd serves on itself on this node is not published, whichever pod asks, and
    /// the log says which and why. A port below 1024 is published only where the node's policy
    /// lists it (`low-ports=`), and kithd's own port is refused even where it is listed.
    #[test]
    fn a_port_kithd_serves_on_is_not_published() {
        let pod = |id: &str, number| (id.to_string(), number, "n".to_string(), "Workload/n/web".to_string());
        let mut wanted = BTreeMap::from([
            ((false, 8443), vec![pod("a", 2)]),
            ((true, 6881), vec![pod("b", 3)]),
            ((true, 1023), vec![pod("c", 4)]),
            ((false, 53), vec![pod("d", 5)]),
            ((true, 25), vec![pod("e", 6)]),
        ]);
        let listed = BTreeSet::from([25, 53]);
        let refused = refuse_own(&mut wanted, &[(8443, "API"), (5353, "DNS")], &listed);
        assert_eq!(
            wanted.into_keys().collect::<Vec<_>>(),
            [(false, 53), (true, 25), (true, 6881)]
        );
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(
            refused[0].contains("pod a: port 8443") && refused[0].contains("API"),
            "{}",
            refused[0]
        );
        assert!(
            refused[1].contains("pod c: port 1023") && refused[1].contains("low-ports="),
            "{}",
            refused[1]
        );
        let mut own_listed = BTreeMap::from([((false, 53), vec![pod("f", 7)])]);
        let refused = refuse_own(&mut own_listed, &[(53, "DNS")], &listed);
        assert!(own_listed.is_empty() && refused[0].contains("DNS"), "{refused:?}");
    }

    /// Moving the LAN DNS listener leaves the pods' resolver on 53. Publishing either
    /// protocol on the wildcard address would take that port from the resolver.
    #[test]
    fn a_port_below_1024_is_published_unless_kithd_has_it() {
        use clap::Parser;
        let args =
            crate::Args::try_parse_from(["kithd", "--dns=0.0.0.0:5353", "--node-policy=low-ports=25+53"]).unwrap();
        let policy = crate::policy::read(args.node_policy.as_deref(), false).unwrap();
        for udp in [false, true] {
            let pod = vec![("a".to_string(), 2, "n".to_string(), "Workload/n/web".to_string())];
            let mut wanted = BTreeMap::from([((udp, 25), pod.clone()), ((udp, 53), pod)]);
            // With only a listener on 5353 both listed ports would be available.
            assert!(refuse_own(&mut wanted, &[(5353, "DNS")], policy.low_ports()).is_empty());
            assert_eq!(wanted.len(), 2);
            let refused = refuse_own(&mut wanted, &crate::own_ports(&args), policy.low_ports());
            assert_eq!(wanted.into_keys().collect::<Vec<_>>(), [(udp, 25)]);
            assert_eq!(refused.len(), 1);
            assert!(refused[0].contains("the pods' DNS"), "{refused:?}");
        }
    }

    /// A replica rolled to a second generation answers through its live pod, `<id>b` here: the
    /// port is relayed to that pod's id and number, never to the canonical id, which this node
    /// has no pod for once the old one goes (a relay that enters it is refused, and drops all).
    #[test]
    fn a_rolled_replicas_port_is_relayed_to_its_live_pod() {
        let mut pods = test_pods();
        pods.pretend("web-0b", Path::new("/nonexistent"));
        pods.set_live(BTreeMap::from([("web-0".to_string(), "web-0b".to_string())]));
        let asked = vec![(
            "web-0".to_string(),
            "default".to_string(),
            "Workload/default/web".to_string(),
            vec![(false, 8080)],
        )];
        let (wanted, lives) = answering(&pods, asked);
        let live = &lives["web-0"];
        assert!(pods.made.contains_key(live), "{live} is not a pod of this node");
        let number = pods.made[live].number;
        // (The canonical id still asks, so the port stays with its replica in `chosen`.)
        assert_eq!(
            wanted[&(false, 8080)],
            vec![(
                "web-0".to_string(),
                number,
                "default".to_string(),
                "Workload/default/web".to_string()
            )]
        );
    }

    /// A port a pod has stays its own while it asks, whichever pod comes to ask for it too
    /// (another namespace's, sorted first, among them); one made again with another number
    /// keeps it, at its new address; and a node publishes [`PORTS`] at most, those it has first.
    #[test]
    fn a_published_port_stays_with_the_pod_that_has_it() {
        let pod = |id: &str, number| {
            (
                id.to_string(),
                number,
                id[..1].to_string(),
                "Workload/default/web".to_string(),
            )
        };
        let mut refused = Vec::new();
        let asked = BTreeMap::from([((false, 8080), vec![pod("a/x-0", 2), pod("b/y-0", 3)])]);
        let held = BTreeMap::from([((false, 8080), pod("b/y-0", 3))]);
        let wanted = chosen(asked, &held, &mut refused);
        assert_eq!(wanted[&(false, 8080)], pod("b/y-0", 3));
        assert!(refused[0].contains("pod a/x-0: port 8080") && refused[0].contains("pod b/y-0"));
        // (Made again, as number 5: the same pod, at its new address.)
        let asked = BTreeMap::from([((false, 8080), vec![pod("a/x-0", 2), pod("b/y-0", 5)])]);
        assert_eq!(chosen(asked, &held, &mut refused)[&(false, 8080)], pod("b/y-0", 5));
        // (Gone: the next asks for it has it.)
        let asked = BTreeMap::from([((false, 8080), vec![pod("a/x-0", 2)])]);
        assert_eq!(chosen(asked, &held, &mut refused)[&(false, 8080)], pod("a/x-0", 2));
        // At most PORTS: the one held is kept over one before it.
        let mut asked: BTreeMap<_, _> = (0..=PORTS as u16)
            .map(|n| ((false, 2000 + n), vec![pod("p", 2)]))
            .collect();
        asked.insert((true, 9000), vec![pod("q", 3)]);
        let held = BTreeMap::from([((true, 9000), pod("q", 3))]);
        refused.clear();
        let wanted = chosen(asked, &held, &mut refused);
        assert_eq!(wanted.len(), PORTS);
        assert!(wanted.contains_key(&(true, 9000)));
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(refused.iter().all(|why| why.contains("ports at most")), "{refused:?}");
    }

    /// A port no pod has (kithd started again, say) is published for none where pods of two
    /// namespaces ask for it, whatever wrote them; a namespace whose pod had it keeps it for
    /// another pod of its own, over another namespace's.
    #[test]
    fn a_port_two_namespaces_ask_for_is_kept_or_none_has_it() {
        let pod = |id: &str, number| {
            (
                id.to_string(),
                number,
                id[..1].to_string(),
                "Workload/default/web".to_string(),
            )
        };
        let mut refused = Vec::new();
        let asked = || BTreeMap::from([((false, 8080), vec![pod("a/x-0", 2), pod("b/y-0", 3)])]);
        assert!(chosen(asked(), &BTreeMap::new(), &mut refused).is_empty());
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(
            refused.iter().all(|why| why.contains("more than one namespace")),
            "{refused:?}"
        );
        // (Its pod gone, another of its namespace has it.)
        let held = BTreeMap::from([((false, 8080), pod("b/z-0", 4))]);
        assert_eq!(chosen(asked(), &held, &mut refused)[&(false, 8080)], pod("b/y-0", 3));
    }

    /// The node's record of who had a port holds it to that namespace across a restart of
    /// kithd: of pods of two namespaces asking for it, the recorded one's has it and the
    /// other's is refused, with why; and so while the recorded one's pod is not made yet and
    /// the store is not yet as new as it was.
    #[test]
    fn published_port_kept_by_its_namespace_across_a_restart() {
        let pod = |id: &str, number| {
            (
                id.to_string(),
                number,
                id[..1].to_string(),
                "Workload/default/web".to_string(),
            )
        };
        let asks = |namespace: &str| ((false, 8080), namespace.to_string());
        let record = std::env::temp_dir().join(format!("kith-published-kept-{}.json", std::process::id()));
        // (What the kithd before this one wrote: b had TCP 8080.)
        keep(&record, &BTreeMap::from([asks("b")])).unwrap();
        let mut kept = kept_in(&record);
        std::fs::remove_file(&record).unwrap();
        let asking = BTreeSet::from([asks("a"), asks("b")]);
        let mut asked = BTreeMap::from([((false, 8080), vec![pod("a/x-0", 2), pod("b/y-0", 3)])]);
        let mut refused = keep_for(&mut kept, Some(&asking), &mut asked);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].contains("pod a/x-0: port 8080") && refused[0].contains("another namespace's"),
            "{refused:?}"
        );
        assert_eq!(
            chosen(asked, &BTreeMap::new(), &mut refused)[&(false, 8080)],
            pod("b/y-0", 3)
        );
        // (b's pod not made yet, and the store not yet read as far as b's Workload: a's has
        // no port still, and the record stands.)
        let mut asked = BTreeMap::from([((false, 8080), vec![pod("a/x-0", 2)])]);
        assert_eq!(keep_for(&mut kept, None, &mut asked).len(), 1);
        assert!(asked.is_empty() && kept == BTreeMap::from([asks("b")]));
        // The store is as new as it was once all this node has logged is applied; a worker's
        // view, once it has one.
        assert!(!as_new(None, None, None) && !as_new(None, Some(9), Some(4)) && !as_new(None, Some(9), None));
        assert!(as_new(None, Some(9), Some(9)) && as_new(Some(3), None, None) && !as_new(Some(0), Some(9), Some(9)));
    }

    /// A node that keeps the store, started alone, has a store as new as it was once what
    /// it has logged is applied (else no port it keeps for a namespace would be let go).
    #[tokio::test]
    async fn published_port_is_let_go_once_the_store_is_as_new_as_it_was() {
        let dir = crate::scratch::Scratch::new("kith-published-current");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300)).await;
        let shared = shared.unwrap();
        let patience = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !current(&shared) {
            assert!(std::time::Instant::now() < patience, "never as new as it was");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// A template with a field this kithd does not know keeps the ports its pods publish, by name to a
    /// Service too: they run on. A port that itself has one is not opened: it may say who for.
    #[tokio::test]
    async fn an_unread_template_keeps_the_ports_it_publishes() {
        let dir = crate::scratch::Scratch::new("kith-published-unread");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300)).await;
        let shared = shared.unwrap();
        let mut state = shared.store.lock().unwrap();
        let web = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: web }\n\
                   spec: { template: { pod: true, containers: [{ name: app, image: example.org/app, ports: [\
                   { name: http, port: 8080, publish: true }, { port: 5353, protocol: udp, publish: true }, { port: 9000, publish: true }] }] } }";
        let web = kith_api::Resource::from_source(web).unwrap().remove(0).unwrap();
        state.store.apply(web).unwrap();
        let mut raw = serde_json::to_value(&state.store).unwrap();
        let template = &mut raw["resources"]["Workload/default/web"][0]["resource"]["spec"]["template"];
        template["graceful"] = 1.into();
        template["containers"][0]["ports"][2]["only"] = "10.0.0.0/8".into();
        state.store = serde_json::from_value(raw).unwrap();
        let web = state.store.get("Workload/default/web").unwrap();
        assert!(crate::controller::template_of(web).is_err());
        assert_eq!(crate::services::port_named(web, "http"), Some(8080));
        assert_eq!(crate::services::port_named(web, "metrics"), None);
        drop(state);
        let ports: Vec<_> = published(&shared).0.into_iter().map(|(port, _)| port).collect();
        assert_eq!(ports, [(false, 8080), (true, 5353)]);
    }

    /// With no record (a first start, or a file that cannot be read) it is as before: a port
    /// pods of two namespaces ask for goes to neither. A record of a namespace that asks for
    /// the port no more gives it nothing, and the port goes to who asks.
    #[test]
    fn published_port_with_no_record() {
        let pod = |id: &str, number| {
            (
                id.to_string(),
                number,
                id[..1].to_string(),
                "Workload/default/web".to_string(),
            )
        };
        let asks = |namespace: &str| ((false, 8080), namespace.to_string());
        let record = std::env::temp_dir().join(format!("kith-published-none-{}.json", std::process::id()));
        assert!(kept_in(&record).is_empty());
        std::fs::write(&record, b"[[[false, 8080], ").unwrap();
        let mut kept = kept_in(&record);
        std::fs::remove_file(&record).unwrap();
        assert!(kept.is_empty());
        let asking = BTreeSet::from([asks("a"), asks("b")]);
        let mut asked = BTreeMap::from([((false, 8080), vec![pod("a/x-0", 2), pod("b/y-0", 3)])]);
        let mut refused = keep_for(&mut kept, Some(&asking), &mut asked);
        assert!(refused.is_empty() && chosen(asked, &BTreeMap::new(), &mut refused).is_empty());
        assert!(
            refused.len() == 2 && refused.iter().all(|why| why.contains("more than one namespace")),
            "{refused:?}"
        );
        let mut kept = BTreeMap::from([asks("g")]);
        let mut asked = BTreeMap::from([((false, 8080), vec![pod("a/x-0", 2)])]);
        assert!(keep_for(&mut kept, Some(&BTreeSet::from([asks("a")])), &mut asked).is_empty() && kept.is_empty());
        assert_eq!(
            chosen(asked, &BTreeMap::new(), &mut refused)[&(false, 8080)],
            pod("a/x-0", 2)
        );
    }

    /// A port another namespace's Workload or Job publishes is refused at apply; one of the
    /// same namespace, or the other protocol's, is not.
    #[test]
    fn a_port_of_another_namespace_is_refused() {
        let workload = |namespace: &str, name: &str, port: serde_json::Value| -> kith_api::Resource {
            serde_json::from_value(serde_json::json!({
                "apiVersion": "kith.dev/v1", "kind": "Workload", "metadata": {"name": name, "namespace": namespace},
                "spec": {"template": {"pod": true, "containers": [{"name": "c", "image": "x", "ports": [port]}]}},
            }))
            .unwrap()
        };
        let tcp = serde_json::json!({"port": 8080, "publish": true});
        let udp = serde_json::json!({"port": 8080, "protocol": "udp", "publish": true});
        let mut store = kith_api::store::Store::default();
        store.apply(workload("media", "web", tcp.clone())).unwrap();
        let refused = unshared(&store, &[workload("other", "web", tcp.clone())]).unwrap_err();
        assert!(refused.ends_with("TCP port 8080 is not available"), "{refused}");
        unshared(&store, &[workload("media", "second", tcp.clone())]).unwrap();
        unshared(&store, &[workload("other", "web", udp)]).unwrap();
        // (In one apply too; and the stored one changed by it is not counted.)
        let both = [workload("a", "x", tcp.clone()), workload("b", "x", tcp.clone())];
        assert!(unshared(&kith_api::store::Store::default(), &both).is_err());
        let moved = serde_json::json!({"port": 8081, "publish": true});
        unshared(
            &store,
            &[workload("media", "web", moved), workload("other", "web", tcp)],
        )
        .unwrap();
    }

    /// A machine's port is its node's, published or not: another namespace's is refused as a pod's is, and one
    /// that a NodeWorkload has on every node is refused to all beside it. Within a namespace the rest is the
    /// scheduler's to keep apart; a template that has one twice runs nowhere.
    #[test]
    fn a_machines_port_is_refused_where_it_is_certain_to_be_had() {
        let of = |kind: &str, namespace: &str, name: &str, spec: serde_json::Value| -> kith_api::Resource {
            let head = serde_json::json!({ "name": name, "namespace": namespace });
            serde_json::from_value(serde_json::json!({
                "apiVersion": "kith.dev/v1", "kind": kind, "metadata": head, "spec": spec,
            }))
            .unwrap()
        };
        let vm = |name: &str| {
            serde_json::json!({ "name": name, "memory": "1Gi", "disks": [{ "path": "/d.img" }],
                                "ports": [{ "port": 8080, "guest": 80 }] })
        };
        let machine = |kind: &str, namespace: &str, name: &str| {
            of(
                kind,
                namespace,
                name,
                serde_json::json!({ "template": { "vms": [vm("m")] } }),
            )
        };
        let container = serde_json::json!({ "name": "c", "image": "x", "ports": [{ "port": 8080, "publish": true }] });
        let pod = |namespace: &str| {
            let template = serde_json::json!({ "pod": true, "containers": [container] });
            of(
                "Workload",
                namespace,
                "pod",
                serde_json::json!({ "template": template }),
            )
        };
        let mut store = kith_api::store::Store::default();
        store.apply(machine("Workload", "media", "vm")).unwrap();
        for theirs in [
            pod("other"),
            machine("Job", "other", "vm"),
            machine("NodeWorkload", "other", "vm"),
        ] {
            let refused = unshared(&store, &[theirs]).unwrap_err();
            assert!(refused.ends_with("TCP port 8080 is not available"), "{refused}");
        }
        unshared(&store, &[pod("media"), machine("Workload", "media", "second")]).unwrap();
        let refused = unshared(&store, &[machine("NodeWorkload", "media", "each")]).unwrap_err();
        assert!(
            refused.ends_with("TCP port 8080 is Workload/media/vm's on every node"),
            "{refused}"
        );
        let mut some = machine("NodeWorkload", "media", "each");
        some.spec["selector"] = serde_json::json!({ "disk": "ssd" });
        unshared(&store, &[some]).unwrap();
        let both = serde_json::json!({ "template": { "vms": [vm("a"), vm("b")] } });
        let twice = store
            .apply(of("Workload", "media", "two", both))
            .unwrap_err()
            .to_string();
        assert!(twice.contains("TCP port 8080 of the node is there twice"), "{twice}");
    }

    /// A node's room of its own for its tests' relays, of `room` connections or senders.
    fn node(room: usize) -> &'static tokio::sync::Semaphore {
        Box::leak(Box::new(tokio::sync::Semaphore::new(room)))
    }

    /// An echo server standing for a pod's UDP port, and a relay of it at a free port, with
    /// room of `node`'s past its own.
    fn udp_relay(
        node: &'static tokio::sync::Semaphore,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>) {
        // (A sender of no policy's: none is refused, and no policy changes.)
        udp_relay_with(node, |_| true, watch::channel(0).1)
    }

    /// [`udp_relay`], with the policies `admit` lets senders in by, and `changed` told when they change.
    fn udp_relay_with(
        node: &'static tokio::sync::Semaphore,
        admit: impl Fn(IpAddr) -> bool + Send + 'static,
        changed: watch::Receiver<u64>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>) {
        let pod = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let pod_at = pod.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0; 64];
            while let Ok((length, from)) = pod.recv_from(&mut buffer) {
                let _ = pod.send_to(&buffer[..length], from);
            }
        });
        let at = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let to_pod = move || {
            let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            socket.connect(pod_at).map(|()| socket)
        };
        (at, tokio::spawn(datagrams(at, node, to_pod, admit, changed)))
    }

    /// Whether `sender`'s datagrams to `at` are answered, asked again for up to two seconds. (Those of this call:
    /// what comes late of one before is no answer to it.)
    async fn answered(sender: &tokio::net::UdpSocket, at: std::net::SocketAddr) -> bool {
        static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let hello = format!("hello {call}");
        let mut buffer = [0; 64];
        let asking = async {
            loop {
                sender.send_to(hello.as_bytes(), at).await.unwrap();
                let wait = std::time::Duration::from_millis(200);
                let answer = async {
                    while sender.recv(&mut buffer).await.unwrap_or_default() != hello.len()
                        || !buffer.starts_with(hello.as_bytes())
                    {}
                };
                if tokio::time::timeout(wait, answer).await.is_ok() {
                    return;
                }
            }
        };
        let asking = tokio::time::timeout(std::time::Duration::from_secs(2), asking);
        asking.await.is_ok()
    }

    /// With the table of senders full, a new one is answered: the one heard from longest ago
    /// is forgotten for it (else a few spoofed senders would shut the port to everyone).
    #[tokio::test]
    async fn a_new_udp_sender_takes_the_place_of_the_oldest() {
        let (at, relay) = udp_relay(node(0));
        let mut senders = Vec::new();
        for _ in 0..=OWN {
            let sender = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            assert!(answered(&sender, at).await, "sender {} is answered", senders.len());
            senders.push(sender);
        }
        relay.abort();
    }

    /// The policies change, and the relay has heard it: what is sent next is judged by the new ones. (What arrives in
    /// the same moment as the word of a change may still be judged by the old. The relay is a task of this very
    /// thread: it runs before what gave way to it goes on.)
    async fn change(changes: &watch::Sender<u64>) {
        changes.send_modify(|policies| *policies += 1);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    /// Is `asked` `times`, soon?
    async fn comes_to(asked: &std::sync::atomic::AtomicUsize, times: usize) -> bool {
        for _ in 0..200 {
            if asked.load(std::sync::atomic::Ordering::SeqCst) >= times {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        asked.load(std::sync::atomic::Ordering::SeqCst) == times
    }

    /// A refused sender, or a refused peer of TCP, is not asked of the policies again until they
    /// change: each datagram or connection after the first is refused with no store read.
    #[tokio::test]
    async fn a_refused_sender_is_not_looked_up_again_until_the_policies_change() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let asked = Arc::new(AtomicUsize::new(0));
        let (changes, changed) = watch::channel(0u64);
        let admit = {
            let asked = asked.clone();
            move |_: IpAddr| {
                asked.fetch_add(1, Ordering::SeqCst);
                false
            }
        };
        let (at, relay) = udp_relay_with(node(0), admit, changed);
        let sender = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        for _ in 0..5 {
            sender.send_to(b"hello", at).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(comes_to(&asked, 1).await, "the sender is asked of the policies once");
        change(&changes).await;
        sender.send_to(b"hello", at).await.unwrap();
        assert!(comes_to(&asked, 2).await, "asked again once the policies changed");
        relay.abort();

        let asked = Arc::new(AtomicUsize::new(0));
        let (changes, changed) = watch::channel(0u64);
        let admit = {
            let asked = asked.clone();
            move |_: IpAddr| {
                asked.fetch_add(1, Ordering::SeqCst);
                false
            }
        };
        let (at, relay) = tcp_relay_with(FIRST, IDLE, node(1), admit, changed).await;
        for _ in 0..3 {
            let mut stream = connected(at).await;
            assert!(ended(&mut stream).await, "refused: closed by this node");
        }
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "the peer is asked of the policies once"
        );
        change(&changes).await;
        let mut stream = connected(at).await;
        assert!(ended(&mut stream).await);
        assert_eq!(asked.load(Ordering::SeqCst), 2, "asked again once the policies changed");
        relay.abort();
    }

    /// A sender the policies of its Workload refuse is answered by nothing; and when they change,
    /// a live sender they no longer admit is answered by nothing from then on (the next datagram
    /// of the same socket, which the relay still held).
    #[tokio::test]
    async fn a_udp_sender_the_policies_refuse_is_answered_by_nothing() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let allowed = Arc::new(AtomicBool::new(false));
        let (changes, changed) = watch::channel(0u64);
        let admit = {
            let allowed = allowed.clone();
            move |_: IpAddr| allowed.load(Ordering::SeqCst)
        };
        let (at, relay) = udp_relay_with(node(0), admit, changed);
        let sender = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        assert!(!answered(&sender, at).await, "refused: nothing answers");
        allowed.store(true, Ordering::SeqCst);
        changes.send_modify(|policies| *policies += 1);
        assert!(answered(&sender, at).await, "admitted once the policies let it in");
        allowed.store(false, Ordering::SeqCst);
        change(&changes).await;
        assert!(
            !answered(&sender, at).await,
            "a live sender the policies no longer admit is answered by nothing"
        );
        relay.abort();
    }

    /// A connection the policies of its Workload refuse is closed at once, and one they admit
    /// is passed on to the pod.
    #[tokio::test]
    async fn a_connection_the_policies_refuse_is_closed_and_an_admitted_one_is_passed() {
        let (at, relay) = tcp_relay_with(FIRST, IDLE, node(1), |_| false, watch::channel(0).1).await;
        let mut stream = connected(at).await;
        assert!(ended(&mut stream).await, "refused: closed by this node");
        relay.abort();
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (at, relay) = tcp_relay_with(FIRST, IDLE, node(1), move |from| from == local, watch::channel(0).1).await;
        let _kept = echoed(at).await;
        relay.abort();
    }

    /// A reply leaves from the address a datagram was sent to: a client that sent to another
    /// address of the node (here 127.0.0.2, the port on the wildcard) gets its answer from that
    /// address, which its connected socket takes; from the route's (127.0.0.1) it would not.
    #[test]
    fn a_udp_reply_leaves_from_the_address_it_was_sent_to() {
        let port = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let pod = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let pod_at = pod.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0; 64];
            while let Ok((length, from)) = pod.recv_from(&mut buffer) {
                let _ = pod.send_to(&buffer[..length], from);
            }
        });
        let to_pod = move || {
            let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            socket.connect(pod_at).map(|()| socket)
        };
        let at = std::net::SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
        let relay = std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(datagrams(
                at,
                node(0),
                to_pod,
                |_| true,
                watch::channel(0).1,
            ))
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!relay.is_finished(), "the relay ended: {:?}", relay.join());
        let second = Ipv4Addr::new(127, 0, 0, 2);
        let client = std::net::UdpSocket::bind((second, 0)).unwrap();
        client.connect((second, port)).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_millis(300)))
            .unwrap();
        let mut buffer = [0; 16];
        let mut answer = None;
        // (Asked again while the relay binds: a connected socket hears a refused port at once.)
        for _ in 0..20 {
            client.send(b"hello").unwrap();
            match client.recv(&mut buffer) {
                Ok(length) => {
                    answer = Some(length);
                    break;
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
            }
        }
        assert_eq!(
            answer.map(|length| &buffer[..length]),
            Some(&b"hello"[..]),
            "the answer comes from {second}"
        );
        drop(relay);
    }

    /// A TCP echo server standing for a pod's port, and a relay of it at a free port whose
    /// connections end after `first`, then `idle`, with nothing passed, with room of `node`'s.
    async fn tcp_relay(
        first: std::time::Duration,
        idle: std::time::Duration,
        node: &'static tokio::sync::Semaphore,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>) {
        tcp_relay_with(first, idle, node, |_| true, watch::channel(0).1).await
    }

    /// [`tcp_relay`], with the connections `admit` lets in, and `changed` told when the policies change.
    async fn tcp_relay_with(
        first: std::time::Duration,
        idle: std::time::Duration,
        node: &'static tokio::sync::Semaphore,
        admit: impl Fn(IpAddr) -> bool + Send + 'static,
        changed: watch::Receiver<u64>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>) {
        let pod = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let pod_at = pod.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = pod.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let at = listener.local_addr().unwrap();
        drop(listener);
        let times = (first, idle);
        (
            at,
            tokio::spawn(connections(at, pod_at, times, node, TcpSocket::new_v4, admit, changed)),
        )
    }

    /// Connect to `at`, tried again while the relay starts.
    async fn connected(at: std::net::SocketAddr) -> TcpStream {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match TcpStream::connect(at).await {
                Ok(stream) => return stream,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                Err(e) => panic!("{at}: {e}"),
            }
        }
    }

    /// Connect to `at` and see one line echoed.
    async fn echoed(at: std::net::SocketAddr) -> TcpStream {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = connected(at).await;
        stream.write_all(b"hello").await.unwrap();
        let mut buffer = [0; 5];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"hello");
        stream
    }

    /// Whether `stream` is ended by the other side within two seconds.
    async fn ended(stream: &mut TcpStream) -> bool {
        use tokio::io::AsyncReadExt;
        let mut buffer = [0; 8];
        let read = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buffer)).await;
        matches!(read, Ok(Ok(0) | Err(_)))
    }

    /// A port unpublished (its relay stopped) ends the connections it passed on, too.
    #[tokio::test]
    async fn a_connection_ends_when_its_port_is_unpublished() {
        let (at, relay) = tcp_relay(FIRST, IDLE, node(1)).await;
        let mut stream = echoed(at).await;
        relay.abort();
        let _ = relay.await;
        assert!(ended(&mut stream).await, "the connection outlived its relay");
    }

    /// A connection nothing passes on for its idle time is ended (and its room given back).
    #[tokio::test]
    async fn an_idle_connection_ends() {
        let (at, relay) = tcp_relay(FIRST, std::time::Duration::from_millis(300), node(1)).await;
        let mut stream = echoed(at).await;
        assert!(ended(&mut stream).await, "the idle connection was kept");
        relay.abort();
    }

    /// A connection that says nothing, nor its pod, is ended after the short time it is
    /// given, not the long one of one that has.
    #[tokio::test]
    async fn a_silent_connection_ends_soon() {
        let (at, relay) = tcp_relay(std::time::Duration::from_millis(300), IDLE, node(1)).await;
        let mut stream = connected(at).await;
        assert!(ended(&mut stream).await, "the silent connection was kept");
        // (One that has said something is kept past it.)
        let mut stream = echoed(at).await;
        assert!(
            !ended(&mut stream).await,
            "a connection was ended as silent after its first bytes"
        );
        relay.abort();
    }

    /// Clients that fill one published port, its own room and all the node's, leave another
    /// port its own: it still answers, and the next client of the full one is ended at once.
    #[tokio::test]
    async fn a_full_port_leaves_another_its_own() {
        let node = node(1);
        let (full, full_relay) = tcp_relay(FIRST, IDLE, node).await;
        let (other, other_relay) = tcp_relay(FIRST, IDLE, node).await;
        let mut held = Vec::new();
        for _ in 0..=OWN {
            held.push(echoed(full).await);
        }
        let mut turned_away = connected(full).await;
        assert!(ended(&mut turned_away).await, "a connection past all the room was kept");
        echoed(other).await;
        full_relay.abort();
        other_relay.abort();
    }

    /// A pod that answers each buffer it reads with two copies, and blocks on writing them, while the
    /// client keeps sending: the replies pile up on the pod's side until the pod stops reading, so a
    /// relay that waits on its write to the pod before it reads the pod's side never gets to read
    /// it. Both ways must go at once, so all of it comes back.
    #[tokio::test]
    async fn a_busy_connection_passes_both_ways_at_once() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const TOTAL: usize = 64 << 20;
        let pod = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let pod_at = pod.local_addr().unwrap();
        let answering = tokio::spawn(async move {
            while let Ok((mut stream, _)) = pod.accept().await {
                tokio::spawn(async move {
                    let mut buffer = vec![0; 16 << 10];
                    while let Ok(length) = stream.read(&mut buffer).await {
                        if length == 0 || stream.write_all(&buffer[..length]).await.is_err() {
                            break;
                        }
                        if stream.write_all(&buffer[..length]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let at = listener.local_addr().unwrap();
        drop(listener);
        let relay = tokio::spawn(connections(
            at,
            pod_at,
            (FIRST, IDLE),
            node(1),
            TcpSocket::new_v4,
            |_| true,
            watch::channel(0).1,
        ));
        let (mut read, mut write) = connected(at).await.into_split();
        let sending = tokio::spawn(async move {
            let chunk = vec![7; 64 << 10];
            for _ in 0..TOTAL / chunk.len() {
                write.write_all(&chunk).await.unwrap();
            }
            write
        });
        let reading = async {
            let mut got = 0;
            let mut buffer = vec![0; 64 << 10];
            while got < 2 * TOTAL {
                match read.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(length) => got += length,
                }
            }
            got
        };
        let got = tokio::time::timeout(std::time::Duration::from_secs(20), reading).await;
        relay.abort();
        answering.abort();
        sending.abort();
        assert_eq!(
            got.expect("the relay stalled: the pod's replies and the client's send wait on each other"),
            2 * TOTAL
        );
    }

    /// A client that has finished sending is ended for writing only: what the pod answers still comes back.
    #[tokio::test]
    async fn a_half_closed_connection_still_gets_its_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (at, relay) = tcp_relay(FIRST, IDLE, node(1)).await;
        let mut stream = connected(at).await;
        stream.write_all(b"last words").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut answer = Vec::new();
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut answer)).await;
        relay.abort();
        read.expect("the half-closed connection hung").unwrap();
        assert_eq!(answer, b"last words");
    }

    /// The record sweep removes the records of the pods not wanted (one never taken back too), and
    /// no other file: a record of a wanted pod stays for a kithd that starts again.
    #[test]
    fn sweep_records_removes_only_the_records_of_unwanted_pods() {
        let dir = crate::scratch::Scratch::new("kith-records");
        for id in ["kept", "let-go", "never-taken"] {
            std::fs::write(dir.join(id), "1 - 10.0.0.1").unwrap();
        }
        std::fs::create_dir(dir.join("a-directory")).unwrap();
        sweep_records(&dir, &|id| id == "kept" || id == "a-directory");
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["a-directory", "kept"]);
    }

    /// A root part that, while it makes sockets in the pod's namespace, has the pod let go
    /// and made again under the same id (a new namespace): what a request in flight meets.
    struct Remakes<'a>(&'a std::sync::Mutex<Pods>, &'a Path);

    impl crate::root_part::Root for Remakes<'_> {
        type Made = ();

        fn request(&self, request: crate::root_part::Request) -> Result<crate::root_part::Reply, String> {
            let crate::root_part::Request::Sockets { pod, v6, count } = request else {
                return Err("not asked".into());
            };
            let old: Vec<OwnedFd> = (0..count)
                .map(|_| crate::root_part::stream_socket(v6).map_err(|e| e.to_string()))
                .collect::<Result<_, _>>()?;
            let mut pods = self.0.lock().unwrap();
            pods.keep(|_| false);
            pods.pretend(&pod, self.1);
            Ok(crate::root_part::Reply::Sockets(old))
        }

        fn create(&self, _: crate::root_part::Create) -> Result<(), String> {
            Err("not asked".into())
        }

        fn start(&self, made: (), _: &str, _: &str) -> Result<(), ((), String)> {
            Err((made, "not asked".into()))
        }

        fn exec(&self, _: &str, _: &kith_runtime::Unit, _: std::fs::File, _: std::fs::File) -> Result<(), String> {
            Err("not asked".into())
        }

        fn adopt(&self) -> std::collections::BTreeMap<String, ((), String)> {
            Default::default()
        }

        fn kill(&self, _: &mut (), _: &str) -> Result<(), String> {
            Err("not asked".into())
        }

        fn delete(&self, made: (), _: &str) -> Result<(), (Option<()>, String)> {
            Err((Some(made), "not asked".into()))
        }

        fn tune(
            &self,
            _: &(),
            _: &str,
            _: Option<u64>,
            _: Option<u64>,
            _: Option<kith_runtime::Idle>,
        ) -> Result<Vec<String>, String> {
            Err("not asked".into())
        }

        fn plug(&self, _: &(), _: &str, _: &Path) -> Result<(), String> {
            Err("not asked".into())
        }

        fn unplug(&self, _: &(), _: &str, _: &Path) -> Result<(), String> {
            Err("not asked".into())
        }
    }

    /// Sockets made in a pod's namespace go to that pod only: where the pod was let go and
    /// made again while they were asked for, they are closed, not given to the new pod.
    #[test]
    fn sockets_made_for_a_pod_let_go_meanwhile_are_not_the_new_pods() {
        let state = crate::scratch::Scratch::new("kith-pods-remade");
        let pods = std::sync::Mutex::new(test_pods());
        pods.lock().unwrap().pretend("w_a_b_0", &state);
        let root = Remakes(&pods, &state);
        let taken = take(&root, &pods, "w_a_b_0", false);
        assert!(taken.is_err(), "a socket of the old namespace was handed out");
        let pods = pods.lock().unwrap();
        assert!(pods.made.contains_key("w_a_b_0"), "the new pod is there");
        let spare = pods
            .spares
            .get("w_a_b_0")
            .map_or(0, |spare| spare.v4.len() + spare.v6.len());
        assert_eq!(spare, 0, "the new pod's pool holds the old one's sockets");
    }

    /// Where kithd is root a pod that is not made is refused, not this machine's loopback; where pods
    /// share the node's network the loopback is their replica's, so it is reached (T-1422).
    #[tokio::test]
    async fn connect_to_a_pod_not_made_is_refused_where_kithd_is_root_and_the_loopback_where_pods_share() {
        let ca = crate::pki::Ca::create().unwrap();
        let shared = crate::cluster::pinned_peer::shared_with(
            "connect-unmade",
            crate::cluster::pinned_peer::node(&ca, "a"),
            &[],
        )
        .await;
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let pod = Some((&*shared, "w_a_b_0"));
        assert!(
            connect_with(pod, port, false).await.is_err(),
            "where kithd is root, a pod not made is not this machine's loopback"
        );
        assert!(
            connect_with(pod, port, true).await.is_ok(),
            "where pods share the node's network, the loopback is their replica's"
        );
        assert!(connect_with(None, port, false).await.is_ok(), "no pod: the loopback");
    }

    /// A pod that is not made has no way to its port: not the host's loopback, where something listens.
    #[tokio::test]
    async fn connect_made_refuses_a_pod_that_is_not_made_and_does_not_fall_back_to_the_loopback() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let pods = std::sync::Mutex::new(test_pods());
        let refused = connect_made(&pods, "w_a_b_0", port).await.unwrap_err();
        assert!(refused.to_string().contains("no network"), "{refused}");
        assert!(
            connect(None, port).await.is_ok(),
            "the port is reachable on the loopback, which is the point"
        );
    }

    /// A published UDP port stopped (its pod gone) is free at once for the pod made again,
    /// though a sender's answers were still awaited.
    #[tokio::test]
    async fn a_udp_port_stopped_is_free_at_once() {
        let (at, relay) = udp_relay(node(1));
        let sender = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        assert!(answered(&sender, at).await);
        relay.abort();
        let _ = relay.await;
        tokio::net::UdpSocket::bind(at)
            .await
            .expect("the port is free once its relay is stopped");
    }

    /// A pod is not taken back into the network its container's number leads to when that is the node's.
    #[test]
    fn the_network_of_a_process_on_the_nodes_own_is_no_pods() {
        let why = network_of("w_a_b_0", std::process::id() as i32).unwrap_err();
        assert!(why.contains("w_a_b_0") && why.contains("node's own"), "{why}");
        assert!(network_of("w_a_b_0", i32::MAX).is_err());
    }
}
