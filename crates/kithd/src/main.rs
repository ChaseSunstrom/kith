//! `kithd`, in agent mode (PLAN.md §4.1): a service on an existing distro that
//! owns the store, serves the API and runs workloads on this one node.
//!
//! The API is HTTP/JSON on a unix socket only its owner can open. With
//! `--listen` it is also served to other nodes over TLS, and `--join` makes
//! this node a member of another node's cluster (see `cluster.rs`). The store is
//! a Raft replica either way (`raft.rs`): alone, this node is all of its voters.

mod access;
mod access_sign;
mod acme;
mod age;
mod api;
mod audit;
mod backups;
mod blobs;
mod blocklist;
mod by_fd;
mod claims;
mod clock;
mod cluster;
mod commits;
mod confine;
mod continuity;
mod controller;
mod controllers;
mod cron;
mod crypt;
mod data_disk;
mod delta;
mod devices;
mod dhcp;
mod dns;
mod encrypted;
mod exits;
#[allow(
    dead_code,
    reason = "the CTAP2 client's wire half (T-0966): crypt.rs calls get_assertion; the rest of the client that nothing calls yet waits for the rest of docs/adr-fido2.md section 6"
)]
mod fido2;
// A software security key: in unit tests and in the `fido2-test` build, in no release
// (docs/adr-fido2.md section 2, T-0970).
#[cfg(any(test, feature = "fido2-test"))]
mod fido2_test;
mod files;
#[cfg(feature = "forge")]
mod forge;
mod gpt;
mod home;
mod images;
mod in_place;
mod ingress;
mod init;
mod install;
mod keeper;
mod kube;
mod kubeproto;
#[cfg(test)]
mod lagging;
mod levels;
mod mdns;
mod members;
mod memory;
mod mesh;
mod metrics;
mod modules;
mod netboot;
mod os;
mod own_state;
mod own_writes;
mod people;
mod pki;
mod pod_exec;
mod pods;
mod policy;
mod predict;
mod probe;
mod qmp;
mod raft;
mod registry;
mod releases;
mod renew;
mod replicas;
mod resolver;
mod root_part;
mod scan;
mod sched;
#[cfg(test)]
mod scratch;
mod seats;
mod services;
mod share;
mod sources;
mod spdy;
mod split;
mod store_copy;
mod terms;
mod tpm;
mod udev;
mod ui;
mod unserved;
mod update;
mod view;
mod vm;
mod vm_migrate;
mod volume_files;
mod volumes;
mod wasm;
mod websocket;
mod worker;
mod workload_identity;

use clap::Parser;
// (Linked for its symbols: see the crate.)
use kith_unwind_sys as _;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, watch};

/// Build a small index directly from the store's entries. BTreeMap's
/// collect buffers the entire input and links a stable sort for each value
/// type. Inserting as we go avoids both costs for these snapshots.
fn resource_index<K: Ord, V>(entries: impl Iterator<Item = (K, V)>) -> std::collections::BTreeMap<K, V> {
    let mut index = std::collections::BTreeMap::new();
    index.extend(entries);
    index
}

/// A release key as an argument: an Ed25519 public key, 64 hex digits.
fn release_key(key: &str) -> Result<String, String> {
    let hex = key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit());
    hex.then(|| key.to_string())
        .ok_or("not a key: 64 hex digits, as `kith package keygen` prints".into())
}

#[derive(Parser)]
#[command(name = "kithd", version, about = "The kith node daemon")]
struct Args {
    /// Where the store, images and logs live [default: $XDG_STATE_HOME/kith, or /var/lib/kith as root]
    #[arg(long, env = "KITH_STATE", value_name = "DIR")]
    state: Option<PathBuf>,
    /// Socket to serve the API on [default: /run/kith/kithd.sock as root, else $XDG_RUNTIME_DIR/kith/kithd.sock]
    #[arg(long, env = "KITH_SOCKET", value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Bytes of output kept per unit and stream before the file is moved aside (one old copy is kept)
    #[arg(long, env = "KITH_LOG_CAP", value_name = "BYTES", default_value_t = 10 << 20)]
    log_cap: u64,
    /// Bytes the state disk keeps free: under them the pod that wrote the most outside its volumes
    /// is replaced, one each count. 0 for none [default: 5% of the disk, at most 1 GiB, as root; 0 otherwise]
    #[arg(long, env = "KITH_STORAGE_RESERVE", value_name = "BYTES")]
    storage_reserve: Option<u64>,
    /// Seconds an image no unit on this node uses is kept before it is removed (sooner, oldest
    /// first, while the state disk is under its reserve); pulled again when a unit needs it. 0 keeps every image
    #[arg(long, env = "KITH_IMAGE_GRACE", value_name = "SECONDS", default_value_t = 86400)]
    image_grace: u64,
    /// The IPv4 network this node's pods get their addresses from (/8 to /24; refused if an address of this node, a LAN or a tailnet, is in it)
    #[arg(long, env = "KITH_POD_RANGE", value_name = "ADDR/BITS", default_value_t = kith_mesh::pod::Range::default())]
    pod_range: kith_mesh::pod::Range,
    /// The IPv4 network the Services' addresses come from (the same on every node; refused if it overlaps --pod-range, the people's 100.89.0.0/16 or a network this node has; the default, if it overlaps one, turns Service IPv4 off for this node) [default: 100.87.0.0/16]
    #[arg(long, env = "KITH_SERVICE_RANGE", value_name = "ADDR/BITS")]
    service_range: Option<kith_mesh::pod::Range>,
    /// Serve the API to other nodes on this address (TLS); the first start makes this node a cluster of one
    #[arg(long, env = "KITH_LISTEN", value_name = "ADDR:PORT")]
    listen: Option<std::net::SocketAddr>,
    /// Join the cluster of the node at this address (needs --token; listens on 0.0.0.0:7443, or [::]:7443 for a roaming or mesh-joined node, unless --listen says otherwise)
    #[arg(long, env = "KITH_JOIN", value_name = "ADDR:PORT", requires = "token")]
    join: Option<String>,
    /// A join token, from `kith node token` on a node of that cluster
    #[arg(long, env = "KITH_TOKEN", value_name = "TOKEN")]
    token: Option<String>,
    /// This node's name in the cluster [default: the hostname]
    #[arg(long, env = "KITH_NAME", value_name = "NAME")]
    name: Option<String>,
    /// The address other nodes reach this one at, when it is not the one it listens on (an IP address: a name is not looked up)
    #[arg(long, env = "KITH_ADVERTISE", value_name = "ADDR:PORT")]
    advertise: Option<std::net::SocketAddr>,
    /// While the cluster has no Identity, print a one-time token at start: whoever sends it to /v1/claim on --listen becomes its admin (for a node nobody can log in to)
    #[arg(long, env = "KITH_CLAIM")]
    claim: bool,
    /// Serve DNS here, on UDP and TCP: node names, DNSZone and DNSRecord resources, and the rest from upstream
    #[arg(long, env = "KITH_DNS", value_name = "ADDR:PORT")]
    dns: Option<std::net::SocketAddr>,
    /// Resolvers for names that are not ours, in the order tried [default: those in /etc/resolv.conf]
    #[arg(long, env = "KITH_DNS_UPSTREAM", value_name = "ADDR[:PORT]", value_delimiter = ',')]
    dns_upstream: Vec<String>,
    /// Take any node certificate of this cluster's CA, even one whose Node was deleted (for a cluster locked out of itself)
    #[arg(long, env = "KITH_ADMIT_DELETED_NODES")]
    admit_deleted_nodes: bool,
    /// Seconds a node may be out of contact before what it runs is started on other nodes
    #[arg(long, env = "KITH_LOST_AFTER", value_name = "SECONDS", default_value_t = 300)]
    lost_after: u64,
    /// Seconds between asking registries for newer packages (for Releases that name a Repository)
    #[arg(long, env = "KITH_REPOSITORY_POLL", value_name = "SECONDS", default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..))]
    repository_poll: u64,
    /// The port on 127.0.0.1 where this node serves the cluster's Images to itself, as a
    /// registry to pull from (0: not served)
    #[arg(long, env = "KITH_REGISTRY_PORT", value_name = "PORT", default_value_t = 5000)]
    registry_port: u16,
    /// A key (hex) this node takes kith OS releases from; repeat for more. Without one, those
    /// it keeps, or else those its system was built with (/etc/kith/release-keys); with none
    /// of those, the key of the first release it updates to is kept (said at every start)
    #[arg(long, env = "KITH_RELEASE_KEY", value_name = "KEY", value_delimiter = ',', value_parser = release_key)]
    release_key: Vec<String>,
    /// Fetch kith OS updates from the private ranges of this node's networks too (a release
    /// server on the LAN); never from this node, its loopback or link-local addresses
    #[arg(long, env = "KITH_LAN_RELEASES")]
    lan_releases: bool,
    /// Let a Source name a git repository on this machine (`file://`): for tests
    #[arg(long, hide = true)]
    local_sources: bool,
    /// Join the cluster's WireGuard mesh, on this UDP port (needs CAP_NET_ADMIN)
    #[arg(long, env = "KITH_MESH", value_name = "PORT", num_args = 0..=1, default_missing_value = "51820")]
    mesh: Option<u16>,
    /// The name of the mesh's network interface
    #[arg(long, env = "KITH_MESH_INTERFACE", value_name = "NAME", default_value = "kith0")]
    mesh_interface: String,
    /// Give this machine's own programs the cluster's .kith names: serve DNS at 127.0.0.87:53 and, while the mesh is up, have systemd-resolved send .kith (and nothing else) there. Answers this machine only; needs the mesh (--mesh, or the Cluster's mesh switch) and systemd-resolved
    #[arg(long, env = "KITH_RESOLVER")]
    resolver: bool,
    /// Run the people's WireGuard device on this UDP port (docs/adr-people.md): kwg0, beside the
    /// mesh's interface. Needs --mesh, and root
    #[arg(long, env = "KITH_PEOPLE", value_name = "PORT", num_args = 0..=1, default_missing_value = "51821", requires = "mesh", value_parser = clap::value_parser!(u16).range(1..))]
    people: Option<u16>,
    /// Where other nodes reach this node's people's device, as NAME:PORT or ADDRESS:PORT (with --people)
    #[arg(long, env = "KITH_PEOPLE_ENDPOINT", value_name = "NAME:PORT", requires = "people", value_parser = people_endpoint)]
    people_endpoint: Option<String>,
    /// The networks a level of the people may reach (with --people): each AccessLevel's `networks`
    /// are held only where they lie in one of these, so the cluster cannot widen what this node's
    /// links are open to. None: Services only
    #[arg(long, env = "KITH_PEOPLE_NETWORKS", value_name = "CIDR,...", requires = "people", value_delimiter = ',', value_parser = levels::network)]
    people_networks: Vec<(std::net::IpAddr, u8)>,
    /// With --join: this node comes and goes (a laptop). It is reached on the mesh wherever it is,
    /// never votes, and what it runs is not started elsewhere while it is away
    #[arg(long, env = "KITH_ROAMING", requires_all = ["join", "mesh"])]
    roaming: bool,
    /// What the cluster may not have this node do as its root, whoever asks: `hardened`
    /// (none of it, and no NodeWorkloads: add host-users to run them), or words with commas between, `no-` before one to turn it off:
    /// exec-units, root-containers, unconfined, host-users, node-network, vms, vm-paths,
    /// passthrough, host-paths, run, wipe; and devices=gpu+input for the classes of Device handed out
    #[arg(long, env = "KITH_NODE_POLICY", value_name = "WORDS")]
    node_policy: Option<String>,
    /// Serve HTTPS (port 443, and 80) for Services with `expose`; for edge nodes
    #[arg(long, env = "KITH_INGRESS", requires = "mesh")]
    ingress: bool,
    /// Answer mDNS queries on the LAN (UDP 5353) for NAME.kith.local, for each Service with `lan`, with
    /// this node's address on the interface the query came in on (off by default)
    #[arg(long, env = "KITH_MDNS", requires = "ingress")]
    mdns: bool,
    /// Answer mDNS only on these interfaces (comma-separated names, e.g. enp3s0); default: every
    /// up, multicast, non-tunnel interface with an IPv4 address
    #[arg(
        long,
        env = "KITH_MDNS_INTERFACE",
        requires = "mdns",
        value_delimiter = ',',
        value_name = "NAMES"
    )]
    mdns_interface: Vec<String>,
    /// Get the certificates for exposed hosts from this ACME directory (Let's Encrypt
    /// if none is named); giving this agrees to that authority's terms. On control nodes:
    /// one that serves ingress orders for itself, and the leader for the workers that do
    #[arg(
        long,
        env = "KITH_ACME",
        value_name = "URL",
        num_args = 0..=1,
        default_missing_value = "https://acme-v02.api.letsencrypt.org/directory"
    )]
    acme: Option<String>,
    /// Run what reads the network as a process of its own with no root (docs/adr-privilege.md):
    /// it asks this one, the root part, for what needs root, by a typed list. Some of what a node
    /// does is not done so yet, and is refused by name. `--split=false` after it takes it back
    #[arg(long, env = "KITH_SPLIT", num_args = 0..=1, require_equals = true, default_value_t = false,
        default_missing_value = "true", value_name = "BOOL", action = clap::ArgAction::Set, overrides_with = "split")]
    split: bool,
}

/// The ports kithd serves on at this node, and what for: none of them is published for a pod.
fn own_ports(args: &Args) -> Vec<(u16, &'static str)> {
    let mut own = vec![(args.listen.map_or(7443, |at| at.port()), "API")];
    // (The pods' resolver is bound on the gateway's port 53 by `pods::names` whenever pods run: a
    // pod's published 53 on 0.0.0.0 would collide with it, so it is refused here, always.)
    own.push((53, "the pods' DNS"));
    own.extend(args.dns.map(|at| (at.port(), "DNS")));
    own.extend((args.registry_port != 0).then_some((args.registry_port, "registry")));
    own.extend(args.mesh.map(|port| (port, "mesh")));
    own.extend(args.people.map(|port| (port, "people")));
    if args.ingress {
        own.extend([(80, "ingress"), (443, "ingress")]);
    }
    own
}

/// A `--people-endpoint`: a name or an address, then `:PORT` (the port not 0). An IPv6 address is
/// in brackets. A name is labels of letters, digits and '-' (not at either end of a label); the
/// unspecified address (0.0.0.0, ::) is not one a peer can reach.
fn people_endpoint(at: &str) -> Result<String, String> {
    let bad = || format!("{at}: wants NAME:PORT or ADDRESS:PORT, the port from 1 to 65535, a real address");
    let (host, port) = at.rsplit_once(':').ok_or_else(bad)?;
    if !matches!(port.parse::<u16>(), Ok(port) if port != 0) {
        return Err(bad());
    }
    let fine = match host.strip_prefix('[').and_then(|host| host.strip_suffix(']')) {
        Some(six) => six.parse::<std::net::Ipv6Addr>().is_ok_and(|six| !six.is_unspecified()),
        None => match host.parse::<std::net::Ipv4Addr>() {
            Ok(four) => !four.is_unspecified(),
            Err(_) => host.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            }),
        },
    };
    if fine { Ok(at.to_string()) } else { Err(bad()) }
}

/// Why this start is refused, if it is: `--people` sets the people's device and table up as root.
fn people_refusal(args: &Args, root: bool) -> Option<String> {
    (args.people.is_some() && !root).then(|| {
        "--people sets up the people's WireGuard device and table: run kithd as root (or drop --people)".to_string()
    })
}

fn mesh_options(args: &Args, state: &std::path::Path, port: u16) -> mesh::Options {
    mesh::Options {
        interface: args.mesh_interface.clone(),
        port,
        key: state.join("pki").join("mesh.key"),
        resolver: args.resolver,
    }
}

/// What the API handlers and the controller share.
pub struct Shared {
    /// This node's copy of the store, to read. Changes go through [`Shared::submit`].
    pub store: Arc<Mutex<kith_store::State>>,
    pub raft: kith_store::Raft,
    /// Use the apply verifier before giving a membership change to Raft.
    pub entry_check: kith_store::Check,
    pub local_log: kith_store::Log,
    pub recovery: continuity::Recovery,
    /// Serialize snapshot installation with batches that need a store preview.
    pub replication: Arc<tokio::sync::Mutex<()>>,
    /// Serialize all appends, including heartbeats. Take after replication
    /// so a batch queued for a snapshot cannot block a heartbeat.
    pub append_turn: Arc<tokio::sync::Mutex<()>>,
    pub receiving: tokio::sync::Mutex<
        Option<kith_store::openraft::network::snapshot_transport::Streaming<kith_store::TypeConfig>>,
    >,
    /// Poked after every change to the store, so the controller reconciles at once.
    pub changed: Arc<Notify>,
    /// Where the output of every unit goes: `<unit id>.out` and `.err`.
    pub logs: PathBuf,
    /// Who changed what, and who was refused.
    pub audit: Arc<audit::Audit>,
    /// The WASM modules of `KindDefinition`s, compiled.
    pub wasm: Arc<wasm::Modules>,
    /// Counts changes to the store, for `GET /v1/watch`. Bumped while the store is
    /// locked, so a reader under the lock sees the generation that matches what it reads.
    /// Starts at the clock (ms) so a restarted kithd never repeats a number a client holds.
    pub generation: watch::Sender<u64>,
    /// What each generation changed, for `watch?delta=1`. Bumped through [`api::Moves::bump`] only.
    pub moves: Arc<Mutex<api::Moves>>,
    /// `None` in agent mode: one node, nothing on the network.
    pub cluster: Option<cluster::Cluster>,
    /// Which nodes were heard from, and when.
    pub members: members::Members,
    /// The mesh's peers as last looked at, for `kith node status`; null without a mesh.
    pub mesh: Mutex<serde_json::Value>,
    /// The UDP port of the mesh this node is to be on, none without one: from `--mesh`, or from
    /// the Cluster's `spec.mesh` (`mesh::follow`). What listens by it (Services, the published ports) follows.
    pub mesh_port: watch::Sender<Option<u16>>,
    /// kithd was started with `--mesh` (not told by the Cluster's switch): what a netbooted
    /// machine is started with, for it is a flag that stays.
    pub mesh_flag: std::sync::atomic::AtomicBool,
    /// Set once kithd is told to stop: long-polls answer at once instead of holding it up.
    pub stop: watch::Sender<bool>,
    /// The pods of this node, and their networks.
    pub pods: Mutex<pods::Pods>,
    /// The replicas a `kubectl delete pod` asked to restart here: (owner key, replica). The
    /// controller takes them at its next pass; a restart is not kept over a restart of kithd.
    pub restarts: Mutex<std::collections::BTreeSet<(String, u32)>>,
    /// Tests only: `raft::current` answers as for a control node that has lost its majority, which a
    /// one-node test store cannot be put into by its Raft.
    #[cfg(test)]
    pub lost_majority: std::sync::atomic::AtomicBool,
    /// The tunnels of the Exits this node holds.
    pub exits: Mutex<exits::Exits>,
    /// The exec sessions open on this node, by caller: the caps are this node's.
    pub sessions: Arc<pod_exec::Sessions>,
    /// The port-forward sessions open on this node, by caller: the caps are this node's too.
    pub forwards: Arc<kube::portforward::Forwards>,
    /// The Releases' and Sources' steps the store refused, by owner (`releases::carry_out`).
    pub refused: Mutex<std::collections::BTreeMap<String, releases::Refusal>>,
    /// Dry runs (`/v1/diff`, `apply?dryRun`) at once, from asking admission to the answer:
    /// the page asks on every edit, and each asks the kinds' WASM. The rest wait their turn.
    pub dry_runs: tokio::sync::Semaphore,
    /// The order access is decided in, where a change is put in the log: a change to access
    /// holds it alone until applied, an Identity's write shared once decided again (`raft.rs`).
    pub order: tokio::sync::RwLock<()>,
    /// The nonces of the signed requests this node has taken (`access_sign.rs`).
    pub nonces: access_sign::Nonces,
    /// On a worker that runs from a view (`view`): the index of the store its view is at.
    /// `None` on every other node, which keeps the store.
    pub view: watch::Sender<Option<u64>>,
    /// Whether a control node has sent this worker a line of its view since this start. A worker that
    /// runs from a view has no Raft to hold a barrier, so this is what confirms its trust (`encrypted`).
    pub view_confirmed: std::sync::atomic::AtomicBool,
    /// When the last line of that view came.
    pub view_heard: Mutex<Option<std::time::Instant>>,
    /// On such a worker: where the control node it follows is, and the client that calls it
    /// and no other.
    pub upstream: Mutex<Option<(String, reqwest::Client)>>,
    /// How long a node may be out of contact before its replicas move (`--lost-after`).
    pub lost_after: std::time::Duration,
    /// A test's data directory, removed with the last hold of this state.
    #[cfg(test)]
    pub scratch: std::sync::OnceLock<scratch::Scratch>,
}

/// How many dry runs at once.
const DRY_RUNS: usize = 4;

/// The most open files kithd asks for: ingress's 1024 connections hold two each, and the
/// relays, the API and the listeners come on top (SECURITY.md); the API's handshakes and the
/// line waiting for a slot are about 400 sockets (64 + 256 the others', 16 + 64 the people's);
/// the Service proxy's splice pipes are two files each, 2048 at most, 4096 files
/// (`services::PIPES_MAX`: a connection past it goes by the copy, one a pipe fails for too).
const NOFILE_WANTED: u64 = 65536;

/// The soft limit of open files to set: the hard limit, but no more than [`NOFILE_WANTED`],
/// and never below what it has now (a limit kithd lowered would be worse than none).
fn nofile_soft(soft: u64, hard: u64) -> u64 {
    hard.min(NOFILE_WANTED).max(soft).min(hard)
}

/// The hard limit of open files kithd asks for as root, which every container it starts
/// gets as its own hard limit (as containerd's 524288), so an app can raise its soft one.
const NOFILE_HARD_WANTED: u64 = 524288;

/// The hard limit to set: [`NOFILE_HARD_WANTED`], but no more than the kernel's `fs.nr_open`
/// (it refuses a higher one), and never less than now.
fn nofile_hard(hard: u64, nr_open: u64) -> u64 {
    hard.max(NOFILE_HARD_WANTED.min(nr_open))
}

/// Raise the hard limit of open files as root ([`nofile_hard`]) and the soft one
/// ([`nofile_soft`]). A failure leaves the limit as it was and is only said.
fn raise_nofile() {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let said = |e: &dyn std::fmt::Display| {
        // (Not `eprintln!`: it panics when stderr cannot be written, and PID 1 may not.)
        let _ = std::io::Write::write_fmt(
            &mut std::io::stderr(),
            format_args!("kithd: could not raise its limit of open files: {e}\n"),
        );
    };
    match getrlimit(Resource::RLIMIT_NOFILE) {
        Ok((soft, hard)) => {
            // (Only root may raise the hard limit; the kernel's cap is fs.nr_open.)
            let nr_open = std::fs::read_to_string("/proc/sys/fs/nr_open")
                .ok()
                .and_then(|text| text.trim().parse().ok())
                .unwrap_or(0);
            let top = if nix::unistd::getuid().is_root() {
                nofile_hard(hard, nr_open)
            } else {
                hard
            };
            if nr_open == 0 && nix::unistd::getuid().is_root() {
                said(&"/proc/sys/fs/nr_open is not readable, so the hard limit is not raised");
            }
            let want = nofile_soft(soft, top);
            if (want, top) != (soft, hard)
                && let Err(e) = setrlimit(Resource::RLIMIT_NOFILE, want, top)
            {
                said(&e);
                // (A root without CAP_SYS_RESOURCE may not raise the hard limit, but may the soft one.)
                let soft_only = nofile_soft(soft, hard);
                if top != hard && soft_only != soft {
                    let _ = setrlimit(Resource::RLIMIT_NOFILE, soft_only, hard);
                }
            }
        }
        Err(e) => said(&e),
    }
}

fn main() -> ExitCode {
    // First of all, before a thread or an argument (and before the shim below, which is
    // this same program started again): what musl's start code left writable is shut. A node
    // that cannot shut it still has to boot, so a failure is only said.
    if let Err(e) = kith_dm_sys::seal_relro() {
        // (Not `eprintln!`: it panics when stderr cannot be written, and PID 1 may not.)
        let _ = std::io::Write::write_fmt(
            &mut std::io::stderr(),
            format_args!("kithd: could not make its tables of functions read-only: {e}\n"),
        );
    }
    // Started again by the runtime as an exec unit's helper? Then this never returns.
    kith_runtime::exec_shim();
    // Started again to render a package's templates? Then this never returns either.
    releases::render_shim();
    // Started again to hold the serving part's confinement to what it says? Never returns either.
    #[cfg(feature = "confine-probe")]
    confine::probe_shim();
    // Started by a root part, to be what serves (`--split`)? Then it is confined already, here.
    if let Some(begun) = split::take() {
        return serving(begun);
    }
    // Then, before the runtime and its listeners, the limit of open files they share.
    raise_nofile();
    // A test build says so, loudly, each time it starts (ci/vm/access.sh looks for the line).
    #[cfg(feature = "forge")]
    let _ = std::io::Write::write_all(
        &mut std::io::stderr(),
        b"kithd: built with forge: POST /v1/forge appends unchecked entries; never ship this\n",
    );
    // The same for the software security key (the VM test, T-0973, looks for the line).
    #[cfg(feature = "fido2-test")]
    let _ = std::io::Write::write_all(&mut std::io::stderr(), fido2_test::STARTUP_LINE);
    if std::process::id() != 1
        && let Some(exit) = store_copy::offline(&std::env::args().collect::<Vec<_>>())
    {
        return exit;
    }
    // `kithd config-image IMAGE ANSWERS` (os/config.sh): the node's config written into a built
    // image on the build host, by the installer's own code. Nothing else of kithd starts.
    if let [_, verb, image, answers] = std::env::args().collect::<Vec<_>>().as_slice()
        && verb == "config-image"
    {
        let done = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(image)
            .map_err(|e| format!("{image}: {e}"))
            .and_then(|image| {
                let yaml = std::fs::read_to_string(answers).map_err(|e| format!("{answers}: {e}"))?;
                install::config_image(&image, &yaml)
            });
        return match done {
            Ok(config) => {
                println!("{}", install::wrote(image, &config));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("kithd: config-image: {e}");
                ExitCode::FAILURE
            }
        };
    }
    // Process 1 keeps kithd (keeper.rs) and is nothing else; kithd it keeps is the node's first.
    if std::process::id() == 1 {
        keeper::keep();
    }
    let kept = keeper::kept();
    let first = kept.is_some();
    if let Some((start, end)) = kept {
        init::FIRST.store(true, std::sync::atomic::Ordering::Relaxed);
        // (What `pod kill` and a reader of ps find it by: it was started as /proc/self/exe.)
        let _ = nix::sys::prctl::set_name(c"kithd");
        if end {
            // (Armed here too: the wait of `end` is petted by this process, not the one before it.)
            init::arm_watchdog();
            eprintln!("kithd: init: kithd failed 10 times in a minute");
            init::end(true);
        }
        if start > 1 {
            eprintln!("kithd: init: started again ({start}): what runs is taken back");
        }
    }
    let mut boot = kept.map(|(start, _)| init::early(start > 1));
    // The VM test of the client against the stand-in (ci/vm/fido2.sh): `fido2-test` among the
    // kernel's bare words, handed to the first process, in a fido2-test build alone. It ends in a
    // power off.
    #[cfg(feature = "fido2-test")]
    if first && std::env::args().skip(1).any(|a| a == "fido2-test") {
        fido2_test::vm_test();
    }
    if let Some(source) = boot.as_mut().and_then(|boot| boot.install.take()) {
        installer(boot.expect("there is one"), source);
    }
    let config = boot.as_mut().map(|boot| std::mem::take(&mut boot.args));
    // (As the first process, a mistake in its arguments is clap's to say, and then a restart.)
    let read = move || {
        if first {
            use clap::{CommandFactory, FromArgMatches};
            // What the node's config says, then the command line's own, which is the last word.
            let mut given = init::arguments(std::env::args());
            given.splice(1..1, config.unwrap_or_default());
            let _ = GIVEN.set(given.clone());
            let matched = Args::command().args_override_self(true).try_get_matches_from(given);
            matched
                .and_then(|matched| Args::from_arg_matches(&matched))
                .map_err(|e| e.to_string())
        } else {
            // (As text: one that is not is clap's to refuse, below.)
            let _ = GIVEN.set(
                std::env::args_os()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect(),
            );
            Ok(Args::parse())
        }
    };
    // On a thread of their own: clap builds its command on the stack (70 kB of it), and that
    // thread's stack goes back when it ends; this one's stays for as long as the daemon runs.
    // (A thread that cannot be made is a start that failed, like a mistake in the arguments.)
    let args = std::thread::Builder::new()
        .spawn(read)
        .map_err(|e| format!("reading the arguments: {e}"))
        .and_then(|read| {
            read.join()
                .map_err(|_| "reading the arguments: it panicked".to_string())
        })
        .and_then(|args| args);
    let done = args.and_then(|args| run(args, boot));
    if let Err(msg) = &done {
        eprintln!("kithd: {msg}");
    }
    if first {
        // ponytail: a run that fails after a hand-over was begun takes the failure restart with the units
        // unstopped (`end(true)` is no hand-over): the restart's boot ends them; no special case until seen.
        init::end(done.is_err());
    }
    if done.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// kithd's arguments as they were read, a node's config among them: what a serving part is told.
static GIVEN: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// The serving part's life (`split.rs`): confined already, it reads the arguments the root part had and
/// serves with what it was given.
fn serving(begun: split::Begun) -> ExitCode {
    use clap::{CommandFactory, FromArgMatches};
    let told = split::told().expect("what it was told is kept before this");
    init::FIRST.store(told.first, std::sync::atomic::Ordering::Relaxed);
    // (On a thread of its own, as `main` reads them.)
    let read = || {
        let matched = Args::command()
            .args_override_self(told.first)
            .try_get_matches_from(&told.words);
        matched
            .and_then(|matched| Args::from_arg_matches(&matched))
            .map_err(|e| e.to_string())
    };
    let args = std::thread::spawn(read).join();
    let done = args
        .map_err(|_| "reading the arguments: it panicked".to_string())
        .and_then(|args| args)
        .and_then(|args| serve_apart(args, told, begun));
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("kithd: {why}");
            ExitCode::FAILURE
        }
    }
}

fn serve_apart(mut args: Args, told: &'static split::Told, begun: split::Begun) -> Result<(), String> {
    policy::set(policy::read(args.node_policy.as_deref(), told.first)?.apart());
    policy::told_cut(told.cut);
    root_part::serving(begun.lanes)?;
    root_part::set_state(told.state.clone());
    pods::set_range(args.pod_range);
    let services = told.services.as_deref().map(str::parse).transpose();
    pods::set_service_range(services.map_err(|e| format!("the Services' range: {e}"))?);
    // (The file `membership` asks is not in this process's `/proc`. Only a node that has no name yet
    // takes it: one that has is asked whether it is another's.)
    if args.name.is_none() && !told.state.join("pki").join("name").exists() {
        let hostname = std::fs::read_to_string(split::proc("sys/kernel/hostname")).unwrap_or_default();
        args.name = Some(hostname.trim().to_ascii_lowercase());
    }
    // (A client of TLS, as the image store made on the root part's side has it.)
    let _ = rustls::crypto::ring::default_provider().install_default();
    let runtime = match &told.no_runtime {
        Some(why) => Err(why.clone()),
        None => Ok(root_part::Engine {
            images: kith_runtime::ImageStore::at(told.state.join("runtime")),
            here: None,
        }),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("starting: {e}"))?;
    let opened = Opened {
        socket: std::path::PathBuf::new(),
        state: told.state.clone(),
        runtime,
        dmem: told.dmem,
        sealed: None,
        early: None,
        first_process: told.first,
        follows_lease: told.follows_lease,
        admin: Some(begun.admin),
    };
    serve(args, rt, opened)
}

/// Whether a range that clashes with an address of this node ends the start: one an operator
/// named (not the default), when kithd is not the first process. There a refusal restarts the
/// machine, and a lease that lands in the range one day would make a reboot loop nobody
/// can reach: it is said and the start goes on.
fn clash_refuses(range: kith_mesh::pod::Range, first_process: bool) -> bool {
    range != kith_mesh::pod::Range::default() && !first_process
}

/// The installer (kith OS started with `kith.install`): nothing is served, a disk is
/// written, and the machine is powered off.
fn installer(boot: init::Boot, source: String) -> ! {
    let made = tokio::runtime::Builder::new_current_thread().enable_all().build();
    match made {
        Ok(runtime) => runtime.block_on(async {
            // As a node does: Ctrl-Alt-Del starts the machine again, SIGTERM and the power button power it off.
            // (Registered here, not in the task: heard from now on, whenever the task runs.)
            if let Ok((mut off, mut again)) = stops() {
                tokio::spawn(async move {
                    tokio::select! {
                        _ = off.recv() => init::POWER_OFF.store(true, std::sync::atomic::Ordering::Relaxed),
                        _ = again.recv() => {}
                        () = init::BUTTON.notified() => {}
                    }
                    // (A disk being written is finished first, then the machine stops.)
                    install::stopped().await;
                    init::end(false)
                });
            }
            boot.network();
            install::run(source).await
        }),
        Err(e) => {
            eprintln!("kithd: install: {e}");
            init::end(true)
        }
    }
}

/// How long a server goes on with what it is answering, once kithd is stopping.
const LAST_ANSWERS: std::time::Duration = std::time::Duration::from_secs(3);

/// `served` until it ends, or [`LAST_ANSWERS`] after the stop. It ends by itself once every
/// connection has, and a request left half sent, or an answer nobody reads, would hold it
/// (and the stop, and a node's power-off) for as long as its client stays.
async fn within(
    served: impl IntoFuture<Output = std::io::Result<()>>,
    mut stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let late = async {
        let _ = stop.wait_for(|stopping| *stopping).await;
        tokio::time::sleep(LAST_ANSWERS).await;
    };
    tokio::select! {
        ended = served.into_future() => ended,
        () = late => Ok(()),
    }
}

/// SIGTERM and SIGINT, heard from here on (one that comes before it is read is kept).
/// Call inside the runtime.
fn stops() -> std::io::Result<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)> {
    use tokio::signal::unix::{SignalKind, signal};
    let heard = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    // (A kept kithd inherits the keeper's blocked mask: unblocked once these handlers are set.)
    keeper::unblock_heard();
    Ok(heard)
}

fn default_state() -> Option<PathBuf> {
    let env = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    match (env("XDG_STATE_HOME"), env("HOME")) {
        (Some(dir), _) => Some(dir.join("kith")),
        // No per-user state directory: a system service.
        (None, Some(home)) if home != std::path::Path::new("/root") => Some(home.join(".local/state/kith")),
        _ => Some("/var/lib/kith".into()),
    }
}

/// Why a node that makes or holds a cluster's CA cannot be reached, when it listens on every
/// address and was not told where it is.
fn unreachable_listen(listen: std::net::SocketAddr, advertised: bool, holds_ca: bool) -> Option<String> {
    (listen.ip().is_unspecified() && !advertised && holds_ca)
        .then(|| format!("other nodes cannot reach {listen}: say where this node is with --advertise ADDR:PORT"))
}

/// This node's place in a cluster, and the port it serves other nodes on: made on the
/// first start with `--listen` or `--join`, read back from the state directory after that.
async fn membership(
    args: &Args,
    state: &std::path::Path,
) -> Result<(Option<cluster::Cluster>, Option<tokio::net::TcpListener>), String> {
    let dir = state.join("pki");
    let known = pki::load(&dir)?;
    if known.is_none() && args.listen.is_none() && args.join.is_none() {
        return Ok((None, None));
    }
    // (A node that roams is called at its mesh address, which is an IPv6 one.)
    // It joined as one if it was told whom to call first; that file stays.
    // So is one with a mesh that joined over the LAN: it is called there once the mesh is up, and
    // still on the LAN (an IPv6 socket takes both, unless the machine's `bindv6only` says not).
    let roams = args.roaming || mesh::first_peers(&dir.join("mesh.key")).exists();
    let takes_both =
        || std::fs::read_to_string(split::proc("sys/net/ipv6/bindv6only")).is_ok_and(|on| on.trim() == "0");
    let anywhere: std::net::IpAddr = if roams || args.mesh.is_some() && takes_both() {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    };
    let listen = args.listen.unwrap_or((anywhere, 7443).into());
    // As the first process the address is waited for from the network, and said below.
    let holds_ca = known.as_ref().map_or(args.join.is_none(), |(_, ca)| ca.is_some());
    if !init::is_init()
        && let Some(why) = unreachable_listen(listen, args.advertise.is_some(), holds_ca)
    {
        return Err(why);
    }
    let tcp = split::tcp(listen);
    let tcp = tcp.map_err(|e| format!("listening on {listen}: {e}"))?;
    if let Some((me, ca)) = known {
        if args.join.is_some() {
            eprintln!(
                "kithd: already a member as node {}: --join is not needed again",
                me.name
            );
        }
        if args.name.as_ref().is_some_and(|name| *name != me.name) {
            return Err(format!(
                "this node joined as `{}`: it cannot be renamed with --name",
                me.name
            ));
        }
        return Ok((Some(cluster::Cluster::new(me, ca)?), Some(tcp)));
    }
    let name = match &args.name {
        Some(name) => name.clone(),
        None => {
            let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
            hostname.trim().to_ascii_lowercase()
        }
    };
    pki::valid_name(&name).map_err(|e| format!("{e} (set --name)"))?;
    // The first view, mesh peers and identity must all survive a restart
    // before the joiner can hand the interface to the controller.
    let options;
    let mut joining = None;
    let (me, ca) = match &args.join {
        Some(address) => {
            // Its store would be another cluster's: nothing of it could be kept.
            let held = [state.join("raft"), state.join("store.json"), view::path(state)];
            if held.iter().any(|held| held.exists()) {
                return Err(format!(
                    "{} already holds a store or a view of one, which joining would discard: join with an empty --state",
                    state.display()
                ));
            }
            let port = tcp.local_addr().map_err(|e| e.to_string())?.port();
            let token = args.token.as_deref().expect("clap requires --token with --join");
            options = args
                .mesh
                .filter(|_| args.roaming)
                .map(|port| mesh_options(args, state, port));
            let mesh = match &options {
                Some(options) => {
                    let made = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir);
                    made.map_err(|e| format!("creating {}: {e}", dir.display()))?;
                    let (key, link) = mesh::join_interface(options, token, &name)?;
                    joining = Some(link);
                    Some(cluster::OnMesh {
                        key,
                        port: options.port,
                    })
                }
                None => None,
            };
            // (A worker runs from a view; one that serves ingress says so, as its token must.)
            let joined = cluster::request_join(address, token, &name, port, mesh, args.ingress).await?;
            if let Some((through, certificate)) = joined.view.clone() {
                let first = view::Upstream {
                    name: through,
                    address: address.clone(),
                    certificate,
                };
                view::begin(state, &first)?;
            }
            if let Some(options) = &options {
                let peers = serde_json::to_vec(&joined.peers).expect("JSON values");
                let path = mesh::first_peers(&options.key);
                pki::write_whole(&path, &peers).map_err(|e| format!("writing {}: {e}", path.display()))?;
            }
            eprintln!("kithd: joined the cluster of {address} as node {name}");
            let me = pki::Identity {
                name,
                ca: joined.ca,
                cert: joined.cert,
                key: joined.key,
            };
            (me, None)
        }
        None => {
            let ca = pki::Ca::create()?.keep_in(&dir);
            let (cert, key) = ca.issue(&name)?;
            eprintln!("kithd: new cluster; `kith node token` lets another node join");
            let me = pki::Identity {
                name,
                ca: ca.cert.clone(),
                cert,
                key,
            };
            (me, Some(ca))
        }
    };
    pki::save(&dir, &me, ca.as_ref())?;
    let cluster = cluster::Cluster::new(me, ca)?;
    if let Some(link) = joining {
        link.keep();
    }
    Ok((Some(cluster), Some(tcp)))
}

/// Open this node's replica of the store and start Raft on it.
async fn replica(
    cluster: Option<cluster::Cluster>,
    state: &std::path::Path,
    lost_after: std::time::Duration,
) -> Result<Arc<Shared>, String> {
    // One kept by an earlier version holds the NodeKeys of its day, and so does one a crash left
    // between the rename and the cut: every start cuts, on any node.
    cut_or_say(&state.join("store.json.imported"));
    let changed = Arc::new(Notify::new());
    let clock = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let generation = watch::channel(clock.map_or(0, |d| d.as_millis() as u64)).0;
    let moves = Arc::new(Mutex::new(api::Moves::default()));
    let poke = {
        let (changed, generation, moves) = (changed.clone(), generation.clone(), moves.clone());
        Arc::new(move |keys: Option<Vec<String>>| {
            moves
                .lock()
                .expect("a handler panicked holding the change log")
                .bump(&generation, keys);
            changed.notify_one();
        })
    };
    let name = cluster.as_ref().map_or("local", |cluster| &cluster.me.name);
    let network = raft::Network::default();
    let reach = network.0.clone();
    // A worker that runs from a view keeps no store: what Raft kept here before is erased
    // (a kithd that stopped between its first view and the erasing left it).
    let view = view::load(state)?;
    if view.is_some() {
        let raft = state.join("raft");
        match std::fs::remove_dir_all(&raft) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("erasing {}: {e}", raft.display()));
            }
            _ => {}
        }
    }
    // What each entry is asked once the store is in format 3: a signed one is applied only
    // where its signature, command, signer's rights and nonce hold by the store
    // (`access_sign::admit`; under the store's lock, and deterministic). A CA whose fingerprint
    // cannot be read stops the start: without it every signed entry would be refused here
    // alone, and this store would part from the others'.
    let audit = Arc::new(audit::Audit::new(state.join("audit.log")));
    let id = cluster
        .as_ref()
        .map(|cluster| pki::fingerprint(&cluster.me.ca))
        .transpose()
        .map_err(|e| format!("the cluster CA's fingerprint: {e}"))?;
    let check = access_sign::hook(id.clone(), audit.clone());
    let replica = kith_store::open(&state.join("raft"), kith_store::node_id(name), network, poke, check).await?;
    let recovery = continuity::Recovery::open(
        state,
        replica.id,
        &replica.state.lock().expect("nothing panics holding the store"),
    );
    let shared = Arc::new(Shared {
        recovery,
        store: replica.state,
        entry_check: access_sign::verifier(id, None),
        local_log: replica.log,
        replication: Arc::default(),
        append_turn: Arc::default(),
        receiving: tokio::sync::Mutex::new(None),
        raft: replica.raft,
        changed,
        logs: state.join("logs"),
        audit,
        wasm: Arc::default(),
        generation,
        moves,
        members: members::Members::new(name),
        mesh: Mutex::default(),
        mesh_port: watch::channel(None).0,
        mesh_flag: false.into(),
        cluster,
        stop: watch::channel(false).0,
        pods: Mutex::default(),
        restarts: Mutex::default(),
        #[cfg(test)]
        lost_majority: Default::default(),
        exits: Mutex::default(),
        sessions: Arc::default(),
        forwards: Arc::default(),
        refused: Mutex::default(),
        dry_runs: tokio::sync::Semaphore::new(DRY_RUNS),
        order: tokio::sync::RwLock::default(),
        nonces: access_sign::Nonces::default(),
        view: watch::channel(None).0,
        view_confirmed: false.into(),
        view_heard: Mutex::default(),
        upstream: Mutex::default(),
        lost_after,
        #[cfg(test)]
        scratch: std::sync::OnceLock::new(),
    });
    let term = shared
        .raft
        .with_raft_state(|raft| raft.vote_ref().leader_id().term)
        .await;
    if let Some(why) = term.ok().and_then(terms::stored) {
        eprintln!("kithd: {why}");
    }
    // (Raft's links look a voter's Node up in the store; the state holds Raft, so by a weak hold.)
    let _ = reach.set(Arc::downgrade(&shared));
    // An older version logged a KindDefinition named as a pseudo-right, and replay keeps it: say so,
    // since it grants nothing by its name now and a role on that name is no longer the right.
    for key in api::reserved_definitions(&shared.store.lock().expect("nothing panics holding the store").store) {
        eprintln!(
            "kithd: {key}: a KindDefinition named as a pseudo-right is stored (an older version logged it): \
             a role's grant on that name no longer gives the right, and the containers that asked for it are \
             refused. Rename it (delete it, then apply it again under another kind) to use the kind again"
        );
    }
    // ponytail: an empty Raft is opened and ended again, so that what reads `shared.raft`
    // (who leads, who votes) needs no second path on a worker: it leads nothing and has no members.
    if let Some((mut store, at, _)) = view {
        let _ = shared.raft.shutdown().await;
        let mut state = shared.store.lock().expect("nothing panics holding the store");
        store.continue_changes(&state.store);
        state.store = store;
        drop(state);
        shared.view.send_replace(Some(at));
        return Ok(shared);
    }
    // A node that joined waits to be sent the store; any other is where a cluster starts.
    if shared.cluster.as_ref().is_some_and(|cluster| cluster.ca.is_none()) {
        return Ok(shared);
    }
    let failed = |e: &dyn std::fmt::Display| format!("starting the store: {e}");
    if !shared.raft.is_initialized().await.map_err(|e| failed(&e))? {
        // Its address is filled in from its Node, once it has one.
        let alone = std::collections::BTreeMap::from([(replica.id, kith_store::openraft::BasicNode::new(""))]);
        shared.raft.initialize(alone).await.map_err(|e| failed(&e))?;
    }
    // The store of a kithd from before replication comes in once, into an empty store.
    let (old, kept) = (state.join("store.json"), state.join("store.json.imported"));
    if old.exists() {
        let empty = shared.store.lock().expect("nothing panics holding the store").store == Default::default();
        if empty {
            let store = kith_api::store::FileStore::read(&old).map_err(|e| e.to_string())?.store;
            let imported = shared.submit(kith_store::Command::Import { store }).await;
            imported.map_err(|e| format!("bringing in {}: {e}", old.display()))?;
            // Left in place it would come in again, should the store ever be empty.
            keep_imported(&old, &kept).map_err(|e| {
                format!(
                    "{} was brought in but cannot be moved aside ({e}): remove it",
                    old.display()
                )
            })?;
            eprintln!("kithd: brought in {} (kept as store.json.imported)", old.display());
        } else {
            eprintln!(
                "kithd: {} is not used: the store is in {}",
                old.display(),
                state.join("raft").display()
            );
        }
    }
    Ok(shared)
}

/// Keep the store from before replication aside, as `kept`, with no NodeKey in it: the
/// replicated store holds them, and forgets or wipes them, which a copy here would outlive.
fn keep_imported(old: &std::path::Path, kept: &std::path::Path) -> std::io::Result<()> {
    std::fs::rename(old, kept)?;
    // (A cut that fails is said, not an error: it is tried again at each start.)
    cut_or_say(kept);
    Ok(())
}

fn cut_or_say(kept: &std::path::Path) {
    if let Err(e) = strip_node_keys(kept) {
        eprintln!(
            "kithd: {} may hold NodeKeys and could not be cut ({e}); it is left as it is",
            kept.display()
        );
    }
}

/// Rewrite the kept file without its NodeKeys (and their history), if it has any: a temporary
/// file beside it, synced, renamed over it. A file that is not a store is left as it is.
fn strip_node_keys(kept: &std::path::Path) -> Result<(), String> {
    if !kept.exists() {
        return Ok(());
    }
    let mut file = kith_api::store::FileStore::read(kept).map_err(|e| e.to_string())?;
    if file.store.drop_node_keys() {
        file.save().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Tied lives: one part has ended, and `serve`, what was still to be said or done, ends (it returns, or
/// panics): kithd ends, by `exit(1)`, for the keeper to start both parts again; the containers go on
/// and are adopted.
fn tied(serve: impl FnOnce(), exit: impl FnOnce(i32)) {
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(serve));
    eprintln!(
        "kithd: ending{}, to start both parts again",
        if ended.is_err() { " in a panic" } else { "" }
    );
    exit(1);
}

/// A lock record and where it is, and the key it was opened with and by whom.
type Sealed = ((crypt::Record, PathBuf), (Vec<u8>, crypt::By));

/// What the first half of a start (`run`: as root, before anything is served) leaves to the second
/// ([`serve`]), which may be another process ([`split`]).
struct Opened {
    socket: PathBuf,
    state: PathBuf,
    runtime: Result<root_part::Engine, String>,
    dmem: bool,
    /// An encrypted state's.
    sealed: Option<Sealed>,
    /// The signals that stop kithd, where they were heard from the start.
    early: Option<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>,
    first_process: bool,
    /// The node's address is its DHCP lease's, and none it was told.
    follows_lease: bool,
    /// The admin socket, where it was bound already.
    admin: Option<std::os::unix::net::UnixListener>,
}

fn run(args: Args, mut boot: Option<init::Boot>) -> Result<(), String> {
    let first_process = boot.is_some();
    let follows_lease = boot.as_ref().is_some_and(init::Boot::uses_dhcp) && args.advertise.is_none();
    if let Some(why) = people_refusal(&args, nix::unistd::getuid().is_root()) {
        return Err(why);
    }
    // Before anything is run or served: what this node's owner has it refuse.
    let node_policy = policy::read(args.node_policy.as_deref(), first_process)?;
    // And, where it refuses every way to be root with all the kernel's capabilities, before
    // the runtime or any other thread: a thread keeps the bounding set it was made with.
    // (Only the threads of `init::early`, which read and write and start nothing, are older.)
    policy::cut(&node_policy)?;
    policy::set(node_policy);
    // One thread for everything that is awaited: kithd forks containers, and a small idle
    // footprint is the point (§3.2). (What blocks goes to a thread of its own for as long as it does.)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("starting: {e}"))?;
    let sealed = boot.as_mut().and_then(|boot| boot.sealed.take());
    // (Before anything is served: the key copies this node keeps are wrapped under its lock secret from the first one.)
    // (A kithd started by hand has no `early` to read the record: it is read here, the same way.)
    let held = match boot.as_mut() {
        Some(boot) => boot.held.take(),
        None => args
            .state
            .clone()
            .or_else(default_state)
            .as_deref()
            .and_then(init::held_by_hand),
    };
    if let Some(record) = held {
        crypt::hold(&record);
    }
    // As the first process, SIGTERM and Ctrl-Alt-Del are heard from the start: the kernel
    // drops what process 1 does not handle. (Anywhere else the default, which ends kithd, stays until serving.)
    let mut early = None;
    if let Some(boot) = boot {
        let _in = rt.enter();
        early = stops().ok();
        // (Also on a thread of its own: a stop heard from here on is kept for a failed start's `end`.)
        init::hear_term();
        boot.network();
    }
    // Pods are made as root only; elsewhere the range is never used, so a clash is no matter.
    pods::set_range(args.pod_range);
    if nix::unistd::getuid().is_root()
        && let Err(clash) = args.pod_range.refuse_if_in_use()
    {
        if clash_refuses(args.pod_range, first_process) {
            return Err(clash);
        }
        // (Not `eprintln!`: PID 1 must not panic on a stderr it cannot write.)
        let _ = std::io::Write::write_fmt(
            &mut std::io::stderr(),
            format_args!("kithd: WARNING: {clash} (going on: pods may not reach, or be reached from, that network)\n"),
        );
    }
    // The Services' IPv4 range: an explicit one that clashes refuses; the default that clashes is
    // left off for this node (said once), and kithd starts without Service IPv4 here.
    let (service_range, off) =
        services::v4::choose(args.service_range, |range| range.service_clash_in_use(&args.pod_range))?;
    if let Some(off) = off {
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("kithd: WARNING: {off}\n"));
    }
    pods::set_service_range(service_range);
    // --people: neither the pods' range nor a network of this node may overlap 100.89.0.0/16
    // (docs/adr-people.md, Review 4). The range is a flag, so it refuses; a lease that lands in
    // the people's range is only said where a refusal would restart the machine (as above).
    if args.people.is_some() {
        args.pod_range.refuse_people()?;
        if let Err(clash) = kith_mesh::pod::Range::refuse_people_in_use() {
            if !first_process {
                return Err(clash);
            }
            let _ = std::io::Write::write_fmt(
                &mut std::io::stderr(),
                format_args!(
                    "kithd: WARNING: {clash} (going on: people may not reach, or be reached from, that network)\n"
                ),
            );
        }
    }
    // An encrypted state is opened with a key the cluster holds: nothing below can be
    // done before that, and it takes as long as it takes. A stop that comes meanwhile ends it.
    //
    // ponytail: past this, a stop waits for the serving below (the membership and the replica
    // open in moments, not as long as a key); it is kept until then.
    let mut opened = None;
    if let Some((record, config)) = &sealed {
        let key = crypt::open(record, config, args.join.as_ref());
        opened = Some(match &mut early {
            Some((term, int)) => rt.block_on(async {
                tokio::select! {
                    key = key => key,
                    _ = term.recv() => {
                        init::POWER_OFF.store(true, std::sync::atomic::Ordering::Relaxed);
                        init::end(false)
                    }
                    _ = int.recv() => init::end(false),
                    () = init::BUTTON.notified() => init::end(false),
                }
            })?,
            None => rt.block_on(key)?,
        });
    }
    // (From here the node has its state: a slot on trial may be marked good.)
    init::STATE_OPEN.notify_one();
    let state = args
        .state
        .clone()
        .or_else(|| init::is_init().then(|| init::STATE.into()))
        .or_else(default_state)
        .ok_or("no state directory: set --state")?;
    let socket = args
        .socket
        .clone()
        .or_else(|| kith_api::default_socket(nix::unistd::getuid().is_root()))
        .ok_or("no socket path: set --socket")?;
    let fail = |what: &str, e: &dyn std::fmt::Display| format!("{what}: {e}");

    // An overlong path can fail to connect yet still unlink a live socket during stale socket cleanup.
    let bytes = socket.as_os_str().len();
    if bytes > 107 {
        return Err(format!(
            "socket path {} is {bytes} bytes long (Linux accepts 107 at most). \
             Use a shorter path or start in its directory with a relative path such as --socket ./kithd.sock",
            socket.display()
        ));
    }
    if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
        return Err(format!("another kithd is already serving {}", socket.display()));
    }
    // A kithd started before root's socket moved may still serve the old path (review 5): do not run beside it.
    // Only when --socket is not given: a path that is asked for is the user's own choice (second review).
    if args.socket.is_none()
        && let Some(old) = kith_api::previous_root_socket(nix::unistd::getuid().is_root())
        && older_kithd_serves(&old, &socket)
    {
        return Err(format!(
            "another kithd is already serving {} (root's socket moved to {}): restart that kithd, then start this one",
            old.display(),
            socket.display()
        ));
    }
    if let Some(dir) = socket.parent() {
        // Owner-only: until RBAC exists, reaching the socket is the permission check.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| fail("creating the socket directory", &e))?;
    }
    // (Before its mode is set: one started beside a kithd that runs split takes nothing from it.)
    split::alone(&state)?;
    // Owner-only: container logs and bundles under it carry Secret values.
    std::fs::create_dir_all(&state)
        .and_then(|()| std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)))
        .map_err(|e| fail("creating the state directory", &e))?;
    // The runtime hands this path to containers, whose working directory is not ours.
    let state = state
        .canonicalize()
        .map_err(|e| fail("resolving the state directory", &e))?;
    // The root part's own word for where a mount may be (`root_part::check_create`).
    root_part::set_state(state.clone());
    own_state::keep_socket(socket.clone());
    // What a serving part of before left is looked through before anything here is read or made: a link
    // it put where a directory was is not one of the node's. Where that cannot be done, nothing here goes
    // on: the machine's first process says why, waits and tries again, and any other ends.
    if nix::unistd::getuid().is_root()
        && split::ran(&state)
        && let Err(e) = split::settle(&state, args.split.then_some(confine::SERVING_ID))
    {
        let why = format!("the files of the serving part that ran on this node: {e}");
        return match first_process {
            true => again_later(&why, &rt, None),
            false => Err(why),
        };
    }
    // Nobody answered and the state is ours: a socket here is a dead kithd's. Anything else is not ours to remove.
    use std::os::unix::fs::FileTypeExt;
    if std::fs::symlink_metadata(&socket).is_ok_and(|meta| meta.file_type().is_socket()) {
        let _ = std::fs::remove_file(&socket);
    }
    // (Where it cannot have a folder in memory, what asks for one says why, and the rest runs.)
    if let Err(e) = memory::begin(&state) {
        eprintln!("kithd: {e}");
    }
    // Nested in a container with `cgroupDelegation`, it leaves the namespace's root cgroup first, so
    // the controllers can be enabled below it (T-1352). Nothing else is done where it is not that root.
    match std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| e.to_string())
        .and_then(|own| {
            kith_runtime::leave_delegated_root(std::path::Path::new("/sys/fs/cgroup"), &own).map_err(|e| e.to_string())
        }) {
        Ok(true) => eprintln!("kithd: moved into a child of its delegated cgroup, and enabled its controllers"),
        Ok(false) => {}
        Err(e) => eprintln!("kithd: leaving the delegated cgroup root: {e}"),
    }
    let runtime = kith_runtime::Runtime::new(state.join("runtime"));
    let dmem = runtime.as_ref().is_ok_and(|runtime| runtime.gives_dmem());
    if let Some(said) = runtime.as_ref().ok().and_then(|runtime| runtime.cgroup_problem()) {
        eprintln!("kithd: {said}");
    }
    // What a kithd before left of `kith run` (before any run is made here).
    api::run::sweep_stale(&state);
    // Started again by process 1: a container the kithd before made and did not start holds
    // its sockets (this one's address among them) until it is gone.
    if let (Ok(runtime), Some((2.., _))) = (&runtime, keeper::kept()) {
        let stopped = runtime.stop_unstarted(std::path::Path::new(controller::UNITS));
        if stopped > 0 {
            eprintln!(
                "kithd: {stopped} container(s) an earlier kithd made and never started: stopped, to be started again"
            );
        }
    }
    let opened = Opened {
        socket,
        state,
        runtime: runtime.map(Into::into).map_err(|e| e.to_string()),
        dmem,
        sealed: sealed.zip(opened),
        early,
        first_process,
        follows_lease,
        admin: None,
    };
    if args.split {
        return split_or_serve(args, rt, opened);
    }
    // (A state a serving part had is root's again; one that never had is left alone.)
    if nix::unistd::getuid().is_root() {
        split::settle(&opened.state, None).map_err(|e| format!("taking the serving part's files back: {e}"))?;
    }
    serve(args, rt, opened)
}

/// What the arguments say of the people's levels on this node.
fn people_config(args: &Args) -> levels::Config {
    levels::Config {
        interface: args.mesh_interface.clone(),
        networks: args.people_networks.clone(),
        api: args.listen.map_or(7443, |at| at.port()),
        pods: args.pod_range.network(),
        own: None,
    }
}

/// `--split`: the rest of kithd is a process of its own, and this one the root part, until that ends.
/// Where the node cannot be split, or the serving part does not get as far as being confined, kithd
/// ends and says why.
///
/// Only the machine's first process, which nobody could tell otherwise, goes on as one process, and
/// says so; and only where no serving part ever ran on this state (`split::ran`). After one did, what
/// fails may be what it left there to have the network served by root again: then it waits, says why at
/// the console, and tries again for as long as it takes. One process again is for the operator to say,
/// by taking `--split` away.
fn split_or_serve(args: Args, rt: tokio::runtime::Runtime, opened: Opened) -> Result<(), String> {
    let first_process = opened.first_process;
    let root = nix::unistd::getuid().is_root();
    let ran = root && split::ran(&opened.state);
    let whole = |why: String, opened: Opened, rt: &tokio::runtime::Runtime| -> Result<Option<Opened>, String> {
        if root && !ran {
            split::settle(&opened.state, None).map_err(|e| format!("taking the serving part's files back: {e}"))?;
        }
        match split::way_on(ran, first_process) {
            split::Back::OneProcess => {
                eprintln!("kithd: WARNING: --split: {why}: going on as ONE process, with root, and nothing confined");
                Ok(Some(opened))
            }
            split::Back::Ends => Err(format!(
                "--split: {why} (start it without --split to go on as one process)"
            )),
            split::Back::Waits => {
                let why = format!(
                    "--split: {why}. A serving part has run on this node, and what is in the way may be its doing: nothing is served until both parts start. Taking --split out of the node's config is what makes it one process again"
                );
                eprintln!("kithd: WARNING: {why}");
                again_later(&why, rt, None).map(|()| None)
            }
        }
    };
    let flags = [
        ("--mdns", args.mdns),
        // (The interface is taken over from the root part before the node is a member.)
        (
            "joining with --roaming",
            args.roaming && !opened.state.join("pki").join("name").exists(),
        ),
    ];
    let refused = match root {
        true => split::unsplittable(&flags, &opened.state)
            .or_else(|| split::names_unguarded(std::path::Path::new("/proc/sys/fs/protected_hardlinks"))),
        false => Some("only a kithd that runs as root has a root part to split off".into()),
    };
    if let Some(why) = refused {
        return match whole(why, opened, &rt)? {
            Some(opened) => serve(args, rt, opened),
            None => Ok(()),
        };
    }
    let failed = |what: &str, e: &dyn std::fmt::Display| format!("{what}: {e}");
    if first_process {
        init::reserve_for(confine::SERVING_ID);
    }
    let (state, socket, follows_lease, dmem) = (
        opened.state.clone(),
        opened.socket.clone(),
        opened.follows_lease,
        opened.dmem,
    );
    let no_runtime = opened.runtime.as_ref().err().cloned();
    let lock = opened.sealed.as_ref().map(|((record, _), _)| record.id());
    // (Asked again for each serving part: all it is given is made or read anew.)
    let mut start = move || {
        split::begins(&state)
            .and_then(|()| split::settle(&state, Some(confine::SERVING_ID)))
            .map_err(|e| failed("giving it its files", &e))?;
        // (One that a serving part before had is not handed on: it goes, and with it who waits there.)
        let _ = std::fs::remove_file(&socket);
        let admin = std::os::unix::net::UnixListener::bind(&socket).map_err(|e| failed("binding the socket", &e))?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .and_then(|()| admin.set_nonblocking(true))
            .map_err(|e| failed("securing the socket", &e))?;
        let told = split::Told {
            words: GIVEN.get().cloned().unwrap_or_default(),
            state: state.clone(),
            first: first_process,
            follows_lease,
            services: pods::service_range().map(|range| range.to_string()),
            cut: policy::was_cut(),
            dmem,
            held: controller::storage::held_at_write(&state),
            no_runtime: no_runtime.clone(),
            modules: modules::status(),
            trial: os::on_trial(),
            lock: lock.clone(),
            system: update::system(),
        };
        split::start(split::Start {
            told,
            admin: admin.into(),
        })
    };
    let running = match start() {
        Ok(running) => running,
        Err(why) => {
            let _ = std::fs::remove_file(&opened.socket);
            return match whole(format!("the serving part did not start: {why}"), opened, &rt)? {
                Some(opened) => serve(args, rt, opened),
                None => Ok(()),
            };
        }
    };
    eprintln!(
        "kithd: two processes (--split): the serving part is confined, as user {}; not done on this node: {}",
        confine::SERVING_ID,
        split::NOT_YET
    );
    let (tell, told) = std::sync::mpsc::channel();
    let runtime = opened.runtime.and_then(|engine| {
        let mut runtime = engine.here.ok_or("this kithd has no runtime")?;
        runtime.records = first_process.then(|| controller::UNITS.into());
        // (The serving part opens a unit's log again for its next run, and cuts it: it is its container's user's by then.)
        runtime.output_group = Some(confine::SERVING_ID);
        Ok(runtime)
    });
    let mut pods = pods::Pods::default();
    pods.mesh = args.mesh_interface.clone();
    let mut rest = root_part::more::Rest::new(
        own_ports(&args)
            .into_iter()
            // (One under 1024 is asked of this part by the server it is for.)
            .filter(|(port, what)| ["API", "registry", "mesh", "people"].contains(what) && *port >= 1024)
            .map(|(port, _)| port)
            .collect(),
        args.mesh_interface.clone(),
        tell.clone(),
    );
    rest.lock = opened.sealed.map(|((record, config), key)| {
        let keys = update::keys(args.release_key.clone(), &opened.state);
        Mutex::new(crypt::Keeper::new(record, config, key, keys))
    });
    rest.system = update::system::System::new(args.release_key.clone(), &opened.state, true).map(Mutex::new);
    // (The device and what it may reach are of this node's own arguments, never of what is asked.)
    match args.people {
        Some(port) => rest.people = Some(Mutex::new(levels::Part::new(people_config(&args), port))),
        None => people::left_over(),
    }
    let holding = Arc::new(root_part::Holding {
        pods: Mutex::new(pods),
        runtime,
        units: Default::default(),
        rest,
    });
    let over = split::attend(running, &mut start, &holding, told, tell, &rt, opened.early);
    let _ = std::fs::remove_file(&opened.socket);
    match over? {
        // (It stopped its units: no Secret stays behind in memory.)
        split::Over::Well => {
            memory::end(&opened.state);
            Ok(())
        }
        // (It was to stop its units, and may not have: they run on with the Secrets they have mounted, and
        // the next start clears up.)
        split::Over::Cut(why) => {
            eprintln!("kithd: {why} before it had stopped: what it left running goes on");
            Ok(())
        }
        split::Over::Failed(why) => again_later(&why, &rt, Some((holding.as_ref(), &opened.state))),
    }
}

/// There is no serving part, for `why`: kithd ends as after a crash of the one process, for both parts
/// to be started again. What runs goes on for the next kithd to take back, and the machine is not
/// started again for it. Before that it waits, longer each time, by this part's own count; it comes back
/// from here only where kithd is told to stop meanwhile, and then what it is `holding` on its state directory is
/// ended first.
fn again_later(
    why: &str,
    rt: &tokio::runtime::Runtime,
    holding: Option<(&root_part::Holding, &std::path::Path)>,
) -> Result<(), String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let count = std::path::Path::new(split::COUNTED);
    // (On trial, none: a system whose serving part cannot run is not to be found good for the
    // time its root part waits.)
    let wait = match os::on_trial() {
        true => std::time::Duration::ZERO,
        false => split::rest(count, now.unwrap_or_default()),
    };
    if !wait.is_zero() {
        eprintln!(
            "kithd: {why}, and did before: both parts start again in {} s",
            wait.as_secs()
        );
        // (A stop that comes meanwhile is a stop: the serving part is gone already.)
        if rt.block_on(split::stopped_within(wait))? {
            if let Some((holding, state)) = holding {
                holding.end_all();
                memory::end(state);
            }
            return Ok(());
        }
    }
    tied(|| eprintln!("kithd: {why}"), |code| std::process::exit(code));
    Err(why.to_string())
}

/// The second half of a start: the store is opened and all of the node is served, until it stops.
fn serve(mut args: Args, rt: tokio::runtime::Runtime, opened: Opened) -> Result<(), String> {
    let Opened {
        socket,
        state,
        mut runtime,
        dmem,
        sealed,
        mut early,
        first_process,
        follows_lease,
        admin,
    } = opened;
    let fail = |what: &str, e: &dyn std::fmt::Display| format!("{what}: {e}");
    let serving = split::serving();
    // The registry's door, and the one copy of what opens it: the runtime's, for its pulls.
    // (No door is no kithd: without one a pull of `localhost:PORT/…` would ask whatever
    // else took the port, in the clear.)
    let door = match args.registry_port {
        0 => None,
        port => Some(Arc::new(
            images::Door::new(port).map_err(|e| fail("making the registry's door", &e))?,
        )),
    };
    if let (Ok(runtime), Some(door)) = (&mut runtime, &door) {
        runtime.images.local = Some(door.local.clone());
    }
    // Its port is taken now: the controller's first pass may ask it before it is served.
    let door = door.map(|door| {
        let tcp = door.bind();
        (door, tcp)
    });

    let upstream = |address: &String| {
        let with_port = address.parse().ok();
        let bare = || address.parse().ok().map(|ip| std::net::SocketAddr::new(ip, 53));
        with_port
            .or_else(bare)
            .ok_or(format!("--dns-upstream: `{address}` is not an address"))
    };
    let upstreams = args.dns_upstream.iter().map(upstream).collect::<Result<Vec<_>, _>>()?;
    let (membership, tcp) = rt.block_on(membership(&args, &state))?;
    let names = rt.block_on(async {
        match args.dns {
            Some(listen) => dns::bind(listen).await.map(Some),
            None => Ok(None),
        }
    })?;
    // (Not fatal: a desktop's kithd is not to be lost to someone else's DNS on 127.0.0.87:53.)
    // (And then nothing is registered with systemd-resolved: it would send names to no one.)
    let resolving = match args.resolver {
        true => rt
            .block_on(dns::bind(resolver::SERVER))
            .map_err(|e| eprintln!("kithd: --resolver: {e}: this machine's programs do not get .kith names"))
            .ok(),
        false => None,
    };
    args.resolver = resolving.is_some();
    let shared = rt.block_on(replica(
        membership,
        &state,
        std::time::Duration::from_secs(args.lost_after),
    ))?;
    if let (true, Some(cluster)) = (serving, &shared.cluster) {
        root_part::more::done(root_part::more::More::Tell(root_part::more::Tell::Node {
            prefix: mesh::prefix(&cluster.me.ca),
            name: cluster.me.name.clone(),
        }))
        .map_err(|e| fail("telling the root part which node this is", &e))?;
    }
    // (An exit's pods pass on to the mesh by its link alone.)
    shared.pods.lock().expect("nothing panics holding the pods").mesh = args.mesh_interface.clone();
    // (With the flag the mesh is there from the first moment; without, the Cluster's switch says: `mesh::follow`.)
    shared.mesh_port.send_replace(args.mesh);
    shared
        .mesh_flag
        .store(args.mesh.is_some(), std::sync::atomic::Ordering::Relaxed);
    // A viewed worker serves ingress only where its Node says so (as the join of a token for
    // an ingress worker wrote it): only then is its view sent the hosts' certificates. (Its
    // Node not in the view yet: its first view is still to come, and says.)
    let unsaid = args.ingress && shared.view.borrow().is_some() && {
        let me = shared.members.me();
        let state = shared.store.lock().expect("nothing panics holding the store");
        let node = state.store.get(&format!("Node/{me}"));
        node.is_some_and(|node| node.spec["ingress"] != true)
    };
    if unsaid {
        return Err(
            "--ingress: this node is a worker that joined without a token for an ingress worker, so it is sent no \
             host's certificate: delete this node and join it again with a token from \
             `kith node token --worker --ingress`, or serve ingress on a control node"
                .into(),
        );
    }

    let served = rt.block_on(async {
        // ponytail: bound, then made owner-only. The directory kithd creates for it is
        // already 0700; in a shared directory there is a moment in between (umask needs libc).
        // (A serving part of its own is given it bound: it is in a directory that part does not see.)
        let listener = match admin {
            Some(bound) => tokio::net::UnixListener::from_std(bound).map_err(|e| fail("the socket", &e))?,
            None => {
                let bound = tokio::net::UnixListener::bind(&socket).map_err(|e| fail("binding the socket", &e))?;
                std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| fail("securing the socket", &e))?;
                bound
            }
        };
        // (Heard before it says it serves: a first process is not sent what it does not handle.)
        let (mut term, mut int) = early.take().map_or_else(stops, Ok).unwrap();
        match serving {
            true => eprintln!("kithd: serving (state in {})", state.display()),
            false => eprintln!("kithd: serving {} (state in {})", socket.display(), state.display()),
        }

        let stopping = shared.stop.subscribe();
        let watched = shared.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = term.recv() => init::POWER_OFF.store(true, std::sync::atomic::Ordering::Relaxed),
                _ = int.recv() => {}
                () = init::BUTTON.notified() => {}
            }
            if first_process && let Some((all, files)) = init::resident() {
                eprintln!("kithd: init: told to stop: {all} kB resident, {files} kB of it files");
            }
            watched.stop.send_replace(true);
            // Told again while it stops: it ends now, as a kill would end it, and what still
            // runs is found by the next start. (Not the first process: its end unmounts the disks.)
            if !first_process {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
                eprintln!("kithd: told to stop twice: ending now, with what it had not stopped left to the next start");
                std::process::exit(1);
            }
        });
        let mut server_stop = stopping.clone();
        // Whoever can open the socket is the machine's admin: under `spec.signing: required`,
        // with the admin's signature (`access_sign::local`).
        let local = api::router(shared.clone())
            .merge(cluster::admin_router(shared.clone()))
            .merge(ui::pages())
            .layer(axum::middleware::from_fn_with_state(shared.clone(), access_sign::local));
        let local = api::with_date(local, std::time::SystemTime::now);
        let server =
            axum::serve(listener, local).with_graceful_shutdown(async move { drop(server_stop.changed().await) });
        let server = within(server, stopping.clone());
        // The same API for other nodes, over TLS.
        let nodes = async {
            let (Some(cluster), Some(tcp)) = (&shared.cluster, tcp) else {
                return Ok(());
            };
            let address = tcp.local_addr().map_err(|e| fail("listening", &e))?;
            // A machine that asked its network for an address says the one it was given.
            let mut advertise = args.advertise.map(|at| at.to_string());
            if first_process && advertise.is_none() && address.ip().is_unspecified() && cluster.ca.is_some() {
                for attempt in 0..=600 {
                    if let Some(ip) = split::address() {
                        advertise = Some(format!("{ip}:{}", address.port()));
                        break;
                    }
                    if *stopping.borrow() || attempt == 600 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
            if let Some(why) = unreachable_listen(address, advertise.is_some(), cluster.ca.is_some()) {
                // (As the first process it stops now: the rest would run for a node nobody can reach.)
                shared.stop.send_replace(true);
                return Err(why);
            }
            if args.claim {
                cluster::offer_claim(&shared);
            }
            eprintln!("kithd: node {} serving other nodes on {address}", cluster.me.name);
            let on_mesh = address.is_ipv6() && address.ip().is_unspecified();
            cluster::SERVES_MESH.store(on_mesh, std::sync::atomic::Ordering::Relaxed);
            let _ = netboot::PORT.set(address.port());
            let _ = netboot::RELEASES.set((args.release_key.clone(), state.clone(), args.lan_releases));
            if args.admit_deleted_nodes {
                eprintln!("kithd: --admit-deleted-nodes: a deleted node's certificate is still taken here");
                cluster::ADMIT_DELETED.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            let people64 = args.people.map(|_| people::prefix(&cluster.me.ca));
            let mesh_me = kith_mesh::node_address(mesh::prefix(&cluster.me.ca), &cluster.me.name);
            // (A certificate this node knows is revoked is refused in the handshake: it weakly holds the node.)
            let knows = Arc::downgrade(&shared);
            let revoked: pki::Revoked =
                Arc::new(move |cert| knows.upgrade().is_some_and(|shared| cluster::revoked(&shared, cert)));
            // (And a node's that is out of its time is let in only where its Node stands with that key, or this
            // node may not have heard of it.)
            let knows = Arc::downgrade(&shared);
            let stands: pki::Revoked =
                Arc::new(move |cert| knows.upgrade().is_some_and(|shared| cluster::known(&shared, cert)));
            let serving = pki::served_late(&cluster.me.ca, cluster.live.clone(), Some(revoked), Some(stands))?;
            let listener =
                cluster::listen_on(tcp, serving, Some(mesh_me), people64).map_err(|e| fail("listening", &e))?;
            let app = api::with_date(cluster::node_router(shared.clone()), std::time::SystemTime::now)
                .into_make_service_with_connect_info::<cluster::Peer>();
            let mut stop = stopping.clone();
            let served = axum::serve(listener, app).with_graceful_shutdown(async move { drop(stop.changed().await) });
            let served = within(served, stopping.clone());
            let members = raft::tend_members(shared.clone(), stopping.clone());
            // The founding node registers itself. A joined node starts at
            // the address seen by the issuer. Both can publish an explicit
            // override or follow the lease of the card recorded on disk.
            let follow = (follows_lease && address.ip().is_unspecified() || args.advertise.is_some())
                && shared.view.borrow().is_none();
            let registered = async {
                if cluster.ca.is_some() {
                    let reachable = advertise.clone().unwrap_or(address.to_string());
                    let id = shared.raft.metrics().borrow().id;
                    // Not fatal: the address the cluster has for this node is the one from last time.
                    let registered = match pki::print_of(&cluster.me.cert) {
                        Ok(print) => {
                            let more = serde_json::json!({ "ca": true });
                            let registered = cluster::register_first(
                                &shared,
                                &cluster.me.name,
                                &reachable,
                                id,
                                &print,
                                more,
                                follow,
                            );
                            // (It waits for a leader, for longer than a shutdown may take.)
                            let mut stopping = stopping.clone();
                            tokio::select! {
                                registered = registered => registered.map(drop).map_err(|e| e.to_string()),
                                _ = stopping.wait_for(|stop| *stop) => return,
                            }
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = registered {
                        eprintln!("kithd: telling the cluster this node is at {reachable}: {e}");
                    }
                }
                if follow {
                    cluster::follow_lease(
                        &shared,
                        &cluster.me.name,
                        address.port(),
                        args.advertise,
                        &state,
                        split::leases(),
                        stopping.clone(),
                    )
                    .await;
                }
            };
            let pings = members::run(shared.clone(), stopping.clone());
            let lost_after = std::time::Duration::from_secs(args.lost_after);
            let scheduler = sched::run(shared.clone(), lost_after, stopping.clone());
            let view = view::follow(shared.clone(), state.clone(), args.ingress, stopping.clone());
            let (served, (), (), (), (), ()) = tokio::join!(
                served,
                apart(members),
                apart(registered),
                apart(pings),
                apart(scheduler),
                apart(view)
            );
            served.map_err(|e| fail("serving other nodes", &e))
        };
        let work = async {
            let releases = releases::run(shared.clone(), stopping.clone());
            let poll = std::time::Duration::from_secs(args.repository_poll);
            let repositories = registry::run(shared.clone(), poll, stopping.clone());
            let units = controller::run(
                shared.clone(),
                runtime,
                args.log_cap,
                args.storage_reserve,
                std::time::Duration::from_secs(args.image_grace),
                stopping.clone(),
            );
            // (With a root part of its own, what it is not asked for yet is not begun: `split::NOT_YET`.)
            let sources = async {
                if !serving {
                    sources::run(shared.clone(), state.clone(), args.local_sources, stopping.clone()).await;
                }
            };
            let controllers = controllers::run(shared.clone(), stopping.clone());
            let plans = update::run(shared.clone(), stopping.clone());
            let keys = args.release_key.clone();
            let system = update::node(shared.clone(), state.clone(), keys, args.lan_releases, stopping.clone());
            let key = async {
                let keeper = match split::told() {
                    Some(told) => told.lock.clone().map(|id| (crypt::Side::There, id)),
                    None => sealed.map(|((record, config), opened)| {
                        let keys = update::keys(args.release_key.clone(), &state);
                        let keeper = crypt::Keeper::new(record, config, opened, keys);
                        let id = keeper.id();
                        (crypt::Side::Here(Arc::new(Mutex::new(keeper))), id)
                    }),
                };
                if let Some((side, id)) = keeper {
                    crypt::keep(shared.clone(), side, id, stopping.clone()).await;
                }
            };
            let hardware = devices::run(shared.clone(), stopping.clone(), dmem);
            let seating = async {
                if !serving {
                    seats::watch(shared.clone(), stopping.clone()).await;
                }
            };
            let crons = cron::run(shared.clone(), stopping.clone());
            let exits = exits::run(shared.clone(), stopping.clone());
            let people = people::run(shared.clone(), stopping.clone());
            let published = pods::publish(shared.clone(), own_ports(&args), stopping.clone());
            tokio::join!(
                apart(exits),
                apart(people),
                apart(published),
                apart(units),
                apart(releases),
                apart(repositories),
                apart(sources),
                apart(controllers),
                apart(plans),
                apart(system),
                apart(key),
                apart(hardware),
                apart(seating),
                apart(crons)
            );
        };
        let names = async {
            let upstreams = dns::upstreams(upstreams);
            let pods = pods::names(shared.clone(), upstreams.clone(), stopping.clone());
            let asked = async {
                if let Some(sockets) = names {
                    dns::run(shared.clone(), sockets, upstreams.clone(), stopping.clone()).await;
                }
            };
            let resolver = async {
                if let Some(sockets) = resolving {
                    dns::run(shared.clone(), sockets, upstreams.clone(), stopping.clone()).await;
                }
            };
            tokio::join!(pods, asked, resolver);
        };
        let mesh = mesh::follow(shared.clone(), args.mesh, stopping.clone(), |port, ended| {
            let shared = shared.clone();
            let options = port.map(|port| mesh_options(&args, &state, port));
            async move {
                match options {
                    Some(options) => mesh::run(shared, options, ended).await,
                    None => mesh::left(shared, "mesh", ended).await,
                }
            }
        });
        // (Its own leftovers too, with no --people: see `people::device`.)
        let device = async {
            let held = args.people.map(|_| people_config(&args));
            let device = people::device(
                shared.clone(),
                state.clone(),
                args.people,
                args.people_endpoint.clone(),
                args.mesh_interface.clone(),
                stopping.clone(),
            );
            tokio::join!(device, levels::run(shared.clone(), held, stopping.clone()));
        };
        let (strays, taken) = tokio::sync::mpsc::unbounded_channel();
        // (Ports 443 and 80 are the ingress's or the proxy's: the two agree in `ports` on which.)
        let ports = Arc::new(ingress::Ports::new(args.ingress));
        let taken = args.ingress.then(|| (taken, ports.clone()));
        // (Without a mesh too: a node's Services answer its pods there as well, T-0723.)
        let services = services::run(shared.clone(), args.people.is_some(), taken, stopping.clone());
        // (What each pod may reach, kept in step with its policies: on a node alone too.)
        let held = pods::keep_held(shared.clone(), stopping.clone());
        let proxy = async {
            tokio::join!(services, held);
        };
        let ingress = async {
            // (A control node with --acme alone orders for the workers that serve ingress.)
            // (The node that holds the CA and serves no ingress still makes the certificates of the LAN
            // names, T-1213: its own loop, `keep_lan_only`.)
            let holds_ca = shared.cluster.as_ref().is_some_and(|cluster| cluster.ca.is_some());
            let ingress = async {
                if args.ingress || args.acme.is_some() {
                    let strays = args.ingress.then(|| (strays, ports.clone()));
                    ingress::run(shared.clone(), args.acme.clone(), strays, stopping.clone()).await;
                } else if holds_ca {
                    ingress::keep_lan_only(shared.clone(), stopping.clone()).await;
                }
            };
            let lan = async {
                if args.mdns {
                    mdns::run(shared.clone(), args.mdns_interface.clone(), stopping.clone()).await;
                }
            };
            tokio::join!(ingress, lan);
        };
        let blobs = blobs::run(shared.clone(), stopping.clone());
        let images = images::run(shared.clone(), state.clone(), stopping.clone());
        // What is made of the Volumes and disks of this node, by its root.
        let disks = async {
            if serving {
                return;
            }
            let shares = share::run(shared.clone(), state.clone(), stopping.clone());
            let backups = backups::run(shared.clone(), state.clone(), stopping.clone());
            let replicas = replicas::run(shared.clone(), state.clone(), stopping.clone());
            let encrypted = encrypted::run(shared.clone(), state.clone(), stopping.clone());
            // The second disk's known disks, mounted once, now that the state is open.
            let data = data_disk::boot::run(state.clone());
            let identities = workload_identity::run(shared.clone(), stopping.clone());
            tokio::join!(
                apart(shares),
                apart(backups),
                apart(replicas),
                apart(encrypted),
                apart(data),
                apart(identities)
            );
        };
        let renewing = renew::run(shared.clone(), state.join("pki"), stopping.clone());
        let registry = images::serve(shared.clone(), door, stopping.clone());
        let storage = async {
            tokio::join!(
                apart(disks),
                apart(blobs),
                apart(images),
                apart(registry),
                apart(renewing)
            )
        };
        // (Asked once: a QEMU put in later is said from the next start. The program is run off this thread. A
        // serving part runs no program, and its node no machine: it says that it has none to be moved to.)
        let vms = tokio::task::spawn_blocking(|| {
            if split::serving() {
                return serde_json::json!({});
            }
            let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
            vm::says(std::path::Path::new("/sys"), &cpuinfo, vm::qemu_version())
        });
        let saying = async {
            let says = vec![
                ("serves", serves(args.dns, args.ingress)),
                ("policy", policy::get().status()),
                ("vms", vms.await.unwrap_or_else(|_| serde_json::json!({}))),
            ];
            let format = raft::tend_format(shared.clone(), stopping.clone());
            let state = shared.logs.parent().unwrap_or(&shared.logs).to_path_buf();
            // (In `pki`, whose files are the serving part's: `split::serving_owns`.)
            let told = state.join("pki/ca-copies.told");
            let sampler = metrics::run(state, stopping.clone());
            // (Only a machine's first process keeps its clock: on another system something else does.)
            let clock = async {
                if init::is_init() {
                    clock::run(shared.clone(), stopping.clone()).await;
                }
            };
            tokio::join!(
                say_serves(shared.clone(), says, ports.waiting(), stopping.clone()),
                format,
                continuity::tend(shared.clone(), stopping.clone()),
                store_copy::ca::tend(shared.clone(), told, stopping.clone()),
                sampler,
                clock
            );
        };
        let house = async {
            let home = async {
                if !serving {
                    home::run(shared.clone(), stopping.clone()).await;
                }
            };
            // (What the store asks of this node and is not begun above with a root part of its own.)
            let unserved = unserved::run(shared.clone(), serving, stopping.clone());
            tokio::join!(apart(home), apart(unserved));
        };
        if serving {
            tokio::spawn(split::beats());
        }
        let (served, nodes, (), (), (), (), (), (), (), (), _) = tokio::join!(
            server,
            apart(nodes),
            apart(work),
            apart(names),
            apart(mesh),
            apart(device),
            apart(proxy),
            apart(ingress),
            apart(saying),
            apart(house),
            apart(storage)
        );
        let _ = shared.raft.shutdown().await;
        served.map_err(|e| fail("serving", &e)).and(nodes)
    });
    if !serving {
        let _ = std::fs::remove_file(&socket);
    }
    // (Not a plain drop: that waits for every thread `spawn_blocking` made, and a data disk that
    // never answers has one stuck in the kernel for good.)
    rt.shutdown_timeout(std::time::Duration::from_secs(5));
    // (Its units are stopped, or it stays: no Secret is left behind in memory, and none taken from one that runs.)
    memory::end(&state);
    served
}

/// `loops`, kept by itself and polled through a pointer. Every loop of the daemon is joined
/// into one future; polled in line, each loop's working room was a part of that one future's
/// stack frame (87 kB of it, touched at every poll, so held for as long as the daemon runs).
/// Apart, a loop's frame is there while it is polled and the next one's takes its place.
fn apart<'a, T>(loops: impl Future<Output = T> + 'a) -> std::pin::Pin<Box<dyn Future<Output = T> + 'a>> {
    Box::pin(loops)
}

/// What this node serves, as its own Node says it (`status.serves`): the DNS port and ingress, or
/// null when it serves neither, so a start without the flags takes off what the last start said.
fn serves(dns: Option<std::net::SocketAddr>, ingress: bool) -> serde_json::Value {
    let mut said = serde_json::Map::new();
    // (Port 0 is "any port": not one to tell anyone.)
    if let Some(dns) = dns.filter(|dns| dns.port() != 0) {
        said.insert("dns".into(), dns.port().into());
    }
    if ingress {
        said.insert("ingress".into(), true.into());
    }
    if said.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::Object(said)
    }
}

/// Keep what this node says of itself in its own Node's status as its flags say (what it
/// `serves`, and its own `policy` where it has one), for as long as the node runs. With the ingress it
/// says as well why that has not got its ports (`serves.waiting`), while it has not.
async fn say_serves(
    shared: Arc<Shared>,
    mine: Vec<(&str, serde_json::Value)>,
    mut waiting: watch::Receiver<Option<String>>,
    mut stopping: watch::Receiver<bool>,
) {
    let Some(cluster) = &shared.cluster else { return };
    let node = format!("Node/{}", cluster.me.name);
    let mut generation = shared.generation.subscribe();
    loop {
        // (What the clock found is said too, and it changes by itself: `clock::CHANGED` wakes this.)
        let mut mine = mine.clone();
        // (In `serves`, which a worker may write of itself, and a control node of before this one takes too.)
        if let Some(why) = waiting.borrow_and_update().clone() {
            let serves = mine
                .iter_mut()
                .filter(|(field, said)| *field == "serves" && said.is_object());
            serves.for_each(|(_, said)| said["waiting"] = why.clone().into());
        }
        mine.push(("clock", clock::status()));
        mine.push(("modules", modules::status()));
        // (Not known until the store has this node: asked again when the store changes.)
        let says = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            // (What machines it runs: said once every member takes it, with format 11.)
            if !state.store.fields() {
                mine.retain(|(field, _)| *field != "vms");
            }
            let said = |own: &kith_api::Resource, field: &str| {
                own.status
                    .as_ref()
                    .map_or(serde_json::Value::Null, |s| s[field].clone())
            };
            let same = |own: &kith_api::Resource| mine.iter().all(|(field, value)| said(own, field) == *value);
            state.store.get(&node).map(same)
        };
        // Looked at whenever the store changes, not once: a whole-status write to this Node
        // would take it off.
        let wrote = says == Some(false);
        if wrote {
            let fields = mine
                .iter()
                .map(|(field, value)| (field.to_string(), value.clone()))
                .collect();
            let statuses = vec![(node.clone(), fields)];
            if let Err(e) = shared.submit(kith_store::Command::Patch { statuses }).await {
                eprintln!("kithd: serves: saying what this node serves: {e}");
            }
        }
        // No tick: the store's change wakes this. After a write, a rest first, so one that was
        // refused (or a view that has not caught up) is not sent again at every change.
        let rest = async {
            if wrote {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            } else {
                tokio::select! {
                    _ = generation.changed() => {}
                    () = clock::CHANGED.notified() => {}
                    // (Its sender is kept by the ingress's `Ports`, which outlives this.)
                    _ = waiting.changed() => {}
                }
            }
        };
        tokio::select! {
            () = rest => {}
            _ = stopping.changed() => return,
        }
    }
}

/// Whether a kithd started at `new` must not start because a kithd still serves `old`, the socket root had
/// before the move (review, K-06): only a listener that answers there counts. A socket file that nothing
/// listens on is no kithd, and a missing file is none either.
fn older_kithd_serves(old: &std::path::Path, new: &std::path::Path) -> bool {
    old != new && std::os::unix::net::UnixStream::connect(old).is_ok()
}

#[cfg(test)]
mod older_socket_tests {
    use super::older_kithd_serves;
    use std::os::unix::net::UnixListener;

    fn dir(tag: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::new(&format!("kithd-older-{tag}"))
    }

    #[test]
    fn older_socket_with_a_live_listener_refuses() {
        let dir = dir("live");
        let (old, new) = (dir.join("old.sock"), dir.join("new.sock"));
        let _listener = UnixListener::bind(&old).unwrap();
        assert!(
            older_kithd_serves(&old, &new),
            "a live listener at the old path did not refuse"
        );
    }

    #[test]
    fn older_socket_file_with_no_listener_starts() {
        let dir = dir("stale");
        let (old, new) = (dir.join("old.sock"), dir.join("new.sock"));
        // Bound and dropped: the file stays, and nothing listens on it.
        drop(UnixListener::bind(&old).unwrap());
        assert!(old.exists());
        assert!(
            !older_kithd_serves(&old, &new),
            "a socket file with no listener refused the start"
        );
    }

    #[test]
    fn older_socket_missing_file_starts() {
        let dir = dir("missing");
        let (old, new) = (dir.join("old.sock"), dir.join("new.sock"));
        assert!(!old.exists());
        assert!(
            !older_kithd_serves(&old, &new),
            "a missing old socket refused the start"
        );
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn resource_index_preserves_order_and_the_last_value() {
        let entries = [("gamma", 1), ("alpha", 2), ("beta", 3), ("alpha", 4)];
        let index = super::resource_index(entries.into_iter());
        assert_eq!(index.get("absent"), None);
        assert_eq!(
            index.into_iter().collect::<Vec<_>>(),
            [("alpha", 4), ("beta", 3), ("gamma", 1)]
        );
        assert!(super::resource_index(std::iter::empty::<(&str, usize)>()).is_empty());
    }

    #[test]
    fn the_root_part_ending_ends_kithd_with_1_returning_or_panicking() {
        for panics in [false, true] {
            let mut exited = None;
            super::tied(
                || {
                    if panics {
                        panic!("the root part's own fault (a test)");
                    }
                },
                |code| exited = Some(code),
            );
            assert_eq!(exited, Some(1), "panics: {panics}");
        }
    }

    #[test]
    fn nofile_soft_is_the_hard_limit_up_to_65536_and_never_less_than_now() {
        use super::nofile_soft;
        assert_eq!(nofile_soft(1024, 4096), 4096);
        assert_eq!(nofile_soft(1024, 524288), 65536);
        assert_eq!(nofile_soft(1024, 1024), 1024);
        assert_eq!(nofile_soft(100_000, 524288), 100_000);
        assert_eq!(nofile_soft(1024, u64::MAX), 65536);
        assert_eq!(nofile_soft(u64::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn nofile_hard_is_524288_capped_at_nr_open_and_never_lowered() {
        use super::nofile_hard;
        assert_eq!(nofile_hard(1024, 1048576), 524288);
        assert_eq!(nofile_hard(4096, 1048576), 524288);
        assert_eq!(nofile_hard(1024, 100_000), 100_000);
        assert_eq!(nofile_hard(1024, 512), 1024);
        assert_eq!(nofile_hard(1_000_000, 1048576), 1_000_000);
        assert_eq!(nofile_hard(u64::MAX, 1048576), u64::MAX);
        // the soft one kithd keeps, with that hard limit: 65536
        assert_eq!(super::nofile_soft(1024, nofile_hard(1024, 1048576)), 65536);
    }

    #[test]
    fn nofile_container_gets_soft_1024_and_hard_of_kithd_never_soft_above_hard() {
        use kith_runtime::container_nofile;
        assert_eq!(container_nofile(524288), (1024, 524288));
        assert_eq!(container_nofile(1024), (1024, 1024));
        assert_eq!(container_nofile(512), (512, 512));
        assert_eq!(container_nofile(u64::MAX), (1024, u64::MAX));
    }

    #[test]
    fn advertise_is_an_address_not_a_name() {
        use clap::Parser;
        let parse = |at: &str| super::Args::try_parse_from(["kithd", "--advertise", at]);
        assert_eq!(parse("[fd00::1]:7443").unwrap().advertise.unwrap().port(), 7443);
        assert!(parse("10.0.0.5:7443").is_ok());
        assert!(parse("node-b.example.org:7443").is_err() && parse("10.0.0.5").is_err());
    }

    /// The root part is a socket of its own only when asked (T-0812 flips the default).
    #[test]
    fn the_split_flag_is_off_unless_asked() {
        use clap::Parser;
        assert!(!super::Args::try_parse_from(["kithd"]).unwrap().split);
        assert!(super::Args::try_parse_from(["kithd", "--split"]).unwrap().split);
        // Off again by what is written after it: a node's arguments are its config's, and then those given.
        let said = |words: &[&str]| super::Args::try_parse_from(["kithd"].iter().chain(words)).map(|args| args.split);
        assert_eq!(said(&["--split=false"]).ok(), Some(false));
        assert_eq!(said(&["--split", "--mesh", "--split=false"]).ok(), Some(false));
        assert_eq!(said(&["--split=true"]).ok(), Some(true));
        assert!(
            said(&["--split", "false"]).is_err(),
            "a word after it is no value of its own"
        );
    }

    /// The ports this node serves on are the ones a pod may not publish here.
    #[test]
    fn the_ports_kithd_serves_on_are_its_own() {
        use clap::Parser;
        let own = |extra: &[&str]| {
            let args = ["kithd"].iter().chain(extra).copied();
            super::own_ports(&super::Args::try_parse_from(args).unwrap())
        };
        // (The pods' resolver is on the gateway's port 53 whenever pods run: a published 53 collides.)
        assert_eq!(own(&[]), [(7443, "API"), (53, "the pods' DNS"), (5000, "registry")]);
        let said = own(&[
            "--listen=0.0.0.0:8443",
            "--dns=0.0.0.0:5353",
            "--registry-port=0",
            "--mesh=51999",
            "--people=51998",
            "--ingress",
        ]);
        let ports: Vec<u16> = said.iter().map(|(port, _)| *port).collect();
        assert_eq!(ports, [8443, 53, 5353, 51999, 51998, 80, 443]);
    }

    /// mDNS for LAN names is off unless `--mdns` is given, and it needs `--ingress`.
    #[test]
    fn mdns_flag_is_off_by_default_and_needs_ingress() {
        use clap::Parser;
        let parse = |args: &[&str]| super::Args::try_parse_from(["kithd"].into_iter().chain(args.iter().copied()));
        assert!(!parse(&["--mesh", "--ingress"]).unwrap().mdns);
        assert!(!parse(&[]).unwrap().mdns);
        assert!(parse(&["--mesh", "--ingress", "--mdns"]).unwrap().mdns);
        let alone = parse(&["--mesh", "--mdns"])
            .err()
            .expect("--mdns needs --ingress")
            .to_string();
        assert!(alone.contains("--ingress"), "{alone}");
        // Interfaces to answer on: none named is all; it needs `--mdns`.
        assert!(
            parse(&["--mesh", "--ingress", "--mdns"])
                .unwrap()
                .mdns_interface
                .is_empty()
        );
        let named = parse(&["--mesh", "--ingress", "--mdns", "--mdns-interface", "enp3s0,wlan0"]).unwrap();
        assert_eq!(named.mdns_interface, ["enp3s0", "wlan0"]);
        let alone = parse(&["--mesh", "--ingress", "--mdns-interface", "enp3s0"])
            .err()
            .expect("--mdns-interface needs --mdns")
            .to_string();
        assert!(alone.contains("--mdns"), "{alone}");
    }

    /// `--people` needs `--mesh`; its endpoint is a name or an address, with a port; and a kithd
    /// not run as root refuses it by name.
    #[test]
    fn people_flag() {
        use clap::Parser;
        let parse = |args: &[&str]| super::Args::try_parse_from(["kithd"].into_iter().chain(args.iter().copied()));
        let without_mesh = parse(&["--people"]).err().expect("--people needs --mesh").to_string();
        assert!(without_mesh.contains("--mesh"), "{without_mesh}");
        assert_eq!(parse(&["--mesh", "--people"]).unwrap().people, Some(51821));
        assert_eq!(parse(&["--mesh", "--people=40000"]).unwrap().people, Some(40000));
        assert_eq!(parse(&["--mesh"]).unwrap().people, None);
        assert!(parse(&["--mesh", "--people=0"]).is_err(), "the port is from 1 to 65535");
        assert!(parse(&["--mesh", "--people=65535"]).is_ok());
        for bad in [
            "node-a.:51821",
            ".node-a:51821",
            "node..a:51821",
            "-node-a:51821",
            "node-a-:51821",
            "0.0.0.0:51821",
            "[::]:51821",
        ] {
            let endpoint = format!("--people-endpoint={bad}");
            assert!(parse(&["--mesh", "--people", endpoint.as_str()]).is_err(), "{bad}");
        }
        for ok in [
            "node-a.example.org:51821",
            "10.0.0.5:51821",
            "[fd00::1]:51821",
            "a-b.c1:51821",
        ] {
            let endpoint = format!("--people-endpoint={ok}");
            assert!(parse(&["--mesh", "--people", endpoint.as_str()]).is_ok(), "{ok}");
        }
        for bad in ["node-a", ":51821", "node-a:0", "node-a:http"] {
            let endpoint = format!("--people-endpoint={bad}");
            assert!(parse(&["--mesh", "--people", endpoint.as_str()]).is_err(), "{bad}");
        }
        assert!(
            parse(&["--mesh", "--people-endpoint=node-a:51821"]).is_err(),
            "needs --people"
        );
        let refused = super::people_refusal(&parse(&["--mesh", "--people"]).unwrap(), false);
        assert!(refused.is_some_and(|why| why.contains("--people")));
        assert!(super::people_refusal(&parse(&["--mesh", "--people"]).unwrap(), true).is_none());
        assert!(super::people_refusal(&parse(&["--mesh"]).unwrap(), false).is_none());
        // The networks a level may name: CIDRs, comma between, with --people only.
        let nets = parse(&["--mesh", "--people", "--people-networks=192.168.0.0/16,fd00::/8"]).unwrap();
        assert_eq!(nets.people_networks.len(), 2);
        assert!(parse(&["--mesh", "--people"]).unwrap().people_networks.is_empty());
        for bad in [
            "--people-networks=0.0.0.0/0",
            "--people-networks=10.0.0.0",
            "--people-networks=10.0.0.0/33",
        ] {
            assert!(parse(&["--mesh", "--people", bad]).is_err(), "{bad}");
        }
        assert!(
            parse(&["--mesh", "--people-networks=10.0.0.0/8"]).is_err(),
            "needs --people"
        );
    }

    #[test]
    fn a_clash_of_the_pods_range_ends_the_start_only_for_one_named_outside_init() {
        let (default, named) = (kith_mesh::pod::Range::default(), "10.77.0.0/20".parse().unwrap());
        assert!(super::clash_refuses(named, false));
        assert!(!super::clash_refuses(named, true), "as init it would loop the reboot");
        assert!(!super::clash_refuses(default, false) && !super::clash_refuses(default, true));
    }

    #[test]
    fn service_range_is_the_default_or_a_network_the_node_names() {
        use clap::Parser;
        let parse = |args: &[&str]| super::Args::try_parse_from(["kithd"].into_iter().chain(args.iter().copied()));
        assert!(
            parse(&[]).unwrap().service_range.is_none(),
            "the default is chosen at start"
        );
        assert_eq!(
            parse(&["--service-range", "10.99.0.0/16"])
                .unwrap()
                .service_range
                .unwrap()
                .to_string(),
            "10.99.0.0/16"
        );
        assert!(parse(&["--service-range", "127.0.0.0/16"]).is_err(), "loopback");
    }

    #[test]
    fn the_pods_range_is_the_default_or_a_network_the_node_names() {
        use clap::Parser;
        let parse = |args: &[&str]| super::Args::try_parse_from(["kithd"].into_iter().chain(args.iter().copied()));
        assert_eq!(parse(&[]).unwrap().pod_range.to_string(), "100.88.0.0/16");
        assert_eq!(
            parse(&["--pod-range", "10.77.0.0/20"])
                .unwrap()
                .pod_range
                .gateway()
                .to_string(),
            "10.77.0.1"
        );
        let refused = parse(&["--pod-range", "127.0.0.0/16"])
            .err()
            .expect("loopback")
            .to_string();
        assert!(
            refused.contains("--pod-range") && refused.contains("loopback"),
            "{refused}"
        );
        assert!(parse(&["--pod-range", "10.77.0.0/25"]).is_err() && parse(&["--pod-range", "10.77.0.0"]).is_err());
    }

    use super::*;
    use clap::{CommandFactory, FromArgMatches};

    #[test]
    fn unreachable_listen_is_refused_for_a_cluster_maker_on_an_unspecified_address_without_advertise() {
        let any: std::net::SocketAddr = "0.0.0.0:7443".parse().unwrap();
        let some: std::net::SocketAddr = "10.0.0.5:7443".parse().unwrap();
        let why = unreachable_listen(any, false, true).expect("refused");
        assert!(
            why.contains("cannot reach 0.0.0.0:7443") && why.contains("--advertise"),
            "{why}"
        );
        assert!(unreachable_listen("[::]:7443".parse().unwrap(), false, true).is_some());
        // Said where it is, a specific address, or a node that joined (it said where it is by joining).
        assert!(unreachable_listen(any, true, true).is_none());
        assert!(unreachable_listen(some, false, true).is_none());
        assert!(unreachable_listen(any, false, false).is_none());
    }

    /// The `--join` help names both addresses the node may listen on: 0.0.0.0 for a LAN node, and
    /// [::] for a roaming or mesh-joined one (see `listen` in `membership`).
    #[test]
    fn join_help_names_both_binds() {
        let cmd = Args::command();
        let join = cmd.get_arguments().find(|arg| arg.get_id() == "join").expect("--join");
        let help = join.get_help().expect("--join has help").to_string();
        assert!(help.contains("0.0.0.0:7443") && help.contains("[::]:7443"), "{help}");
    }

    #[test]
    fn unreachable_listen_ends_the_start_before_a_cluster_is_made_or_a_port_is_bound() {
        let dir = scratch::Scratch::new("kith-unreachable-listen");
        let state = dir.join("state");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let args = |more: &[&str]| {
            let mut all = vec!["kithd", "--state", state.to_str().unwrap(), "--listen"];
            all.extend(more);
            Args::try_parse_from(all)
        };
        let refused = rt.block_on(membership(&args(&["0.0.0.0:0"]).unwrap(), &state)).err();
        assert!(refused.is_some_and(|e| e.contains("--advertise")));
        assert!(!state.join("pki").exists(), "no cluster was made");
        let said = args(&["0.0.0.0:0", "--advertise", "10.0.0.5:7443"]).unwrap();
        assert!(rt.block_on(membership(&said, &state)).is_ok());
    }

    #[test]
    fn serves_says_the_dns_port_and_ingress_and_is_null_when_neither_flag_is_given() {
        let dns: std::net::SocketAddr = "192.0.2.1:5353".parse().unwrap();
        assert_eq!(
            serves(Some(dns), true),
            serde_json::json!({ "dns": 5353, "ingress": true })
        );
        assert_eq!(serves(None, true), serde_json::json!({ "ingress": true }));
        assert_eq!(serves(Some(dns), false), serde_json::json!({ "dns": 5353 }));
        // A restart without the flags takes what the last start said off.
        assert_eq!(serves(None, false), serde_json::Value::Null);
    }

    /// A node whose ingress has not got its ports says why in its own Node, beside what it serves, and
    /// takes it off once it has them; a node with no ingress says nothing of them.
    #[tokio::test]
    async fn a_node_whose_ingress_waits_for_its_ports_says_why_in_its_status() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("serves-waiting", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        let leads = shared.raft.wait(Some(std::time::Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let node = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: a }\nspec: {}\n";
        let apply = kith_store::Command::Apply {
            resources: vec![kith_api::Resource::from_source(node).unwrap().remove(0).unwrap()],
            at: kith_api::store::now(),
        };
        shared.submit(apply).await.unwrap();
        let (why, waiting) = tokio::sync::watch::channel(Some("port 443: in use".to_string()));
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let mine = vec![("serves", serves(None, true)), ("policy", serde_json::Value::Null)];
        let saying = tokio::spawn(say_serves(shared.clone(), mine, waiting, stopping));
        let said = async |want: serde_json::Value| {
            let there = async {
                loop {
                    let status = shared.store.lock().unwrap().store.get("Node/a").unwrap().status.clone();
                    if status.is_some_and(|status| status["serves"] == want) {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            };
            // (After a write it rests for ten seconds.)
            tokio::time::timeout(std::time::Duration::from_secs(40), there)
                .await
                .is_ok()
        };
        assert!(said(serde_json::json!({ "ingress": true, "waiting": "port 443: in use" })).await);
        why.send(None).unwrap();
        assert!(
            said(serde_json::json!({ "ingress": true })).await,
            "taken off once it has them"
        );
        stop.send(true).unwrap();
        saying.await.unwrap();
    }

    #[test]
    fn serving_lists_the_nodes_that_answer_dns_or_ingress_and_leaves_out_the_unreachable_and_the_unaddressed() {
        use kith_api::{Resource, store::Store};
        let nodes = "\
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
apiVersion: kith.dev/v1
kind: Node
metadata: { name: c }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: d }
spec: { roaming: true }
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: e }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: f }
spec: {}
";
        let mut store = Store::default();
        for resource in Resource::from_source(nodes).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let mut set = |key: &str, status: serde_json::Value| store.set_status(key, Some(status)).unwrap();
        set(
            "Node/a",
            serde_json::json!({ "address": "192.0.2.1:7443", "serves": { "dns": 53, "ingress": true } }),
        );
        set(
            "Node/b",
            serde_json::json!({ "address": "192.0.2.2:7443", "serves": { "ingress": true }, "state": "unreachable" }),
        );
        set(
            "Node/c",
            serde_json::json!({ "address": "[::ffff:198.51.100.3]:7443", "serves": { "dns": 5353 } }),
        );
        set(
            "Node/d",
            serde_json::json!({ "address": "10.8.0.4:7443", "serves": { "dns": 53 } }),
        );
        // An empty `serves` is nothing served; this machine's own address is no place on a LAN.
        set(
            "Node/e",
            serde_json::json!({ "address": "198.51.100.5:7443", "serves": {} }),
        );
        set(
            "Node/f",
            serde_json::json!({ "address": "127.0.0.1:7443", "serves": { "ingress": true } }),
        );
        let serving = store.serving();
        let names: Vec<&str> = serving.iter().map(|node| node.metadata.name.as_str()).collect();
        assert_eq!(names, ["a", "c"]);
        // An IPv4 address seen in IPv6's clothes is the IPv4 one.
        assert_eq!(
            serving[1].lan_address().map(|at| at.to_string()).as_deref(),
            Some("198.51.100.3")
        );
        // A port of 0 is any port: not said.
        let any: std::net::SocketAddr = "192.0.2.1:0".parse().unwrap();
        assert_eq!(serves(Some(any), false), serde_json::Value::Null);
    }

    /// A store with a NodeKey that has an earlier revision (as one written before the limit of one
    /// holds), and a Workload beside it, as text.
    fn old_store_text(wrapped: &str) -> String {
        let key = |wrapped: &str| {
            let id = "ab".repeat(32);
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata:\n  name: n1\nspec:\n  id: \"{id}\"\n  wrapped: \"{wrapped}\"\n"
            );
            kith_api::Resource::from_source(&text).unwrap().pop().unwrap().unwrap()
        };
        let mut store = kith_api::store::Store::default();
        store.apply(key(wrapped)).unwrap();
        let web = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata:\n  name: web\nspec:\n  template:\n    containers:\n      - name: web\n        image: nginx:1.27\n";
        store
            .apply(kith_api::Resource::from_source(web).unwrap().pop().unwrap().unwrap())
            .unwrap();
        let mut old = serde_json::to_value(&store).unwrap();
        let first = old["resources"]["NodeKey/n1"][0].clone();
        old["resources"]["NodeKey/n1"].as_array_mut().unwrap().insert(0, first);
        old["resources"]["NodeKey/n1"][0]["resource"]["spec"]["wrapped"] = "deadbeef".repeat(8).into();
        old.to_string()
    }

    fn scratch(name: &str) -> scratch::Scratch {
        scratch::Scratch::new(&format!("kithd-imported-{name}"))
    }

    /// The imported test's directory is the guard's: dropping it removes the directory from TMPDIR.
    #[test]
    fn scratch_guard_imported_dir_is_removed_with_the_test() {
        let dir = scratch("guard");
        let path = dir.to_path_buf();
        assert!(path.is_dir());
        drop(dir);
        assert!(!path.exists(), "{path:?} was left behind");
    }

    /// What the kept file holds is the store as it was, less every NodeKey and its history.
    fn assert_kept_without_node_keys(kept: &std::path::Path, wrapped: &str) {
        let text = std::fs::read_to_string(kept).unwrap();
        for leaked in ["NodeKey", wrapped, "deadbeef"] {
            assert!(!text.contains(leaked), "{leaked} is still in the kept file");
        }
        let store = kith_api::store::FileStore::read(kept).unwrap().store;
        assert_eq!(
            store.history("Workload/default/web").unwrap().len(),
            1,
            "the rest is as it was"
        );
    }

    #[test]
    fn imported_store_holds_no_node_key() {
        let dir = scratch("import");
        let (old, kept) = (dir.join("store.json"), dir.join("store.json.imported"));
        let wrapped = "c0ffee".repeat(10); // pragma: allowlist secret
        std::fs::write(&old, old_store_text(&wrapped)).unwrap();
        keep_imported(&old, &kept).unwrap();
        assert!(!old.exists());
        assert_kept_without_node_keys(&kept, &wrapped);
    }

    #[test]
    fn imported_store_from_an_earlier_version_is_rewritten_at_start_and_a_bad_one_left_alone() {
        let dir = scratch("start");
        let kept = dir.join("store.json.imported");
        let wrapped = "c0ffee".repeat(10); // pragma: allowlist secret
        std::fs::write(&kept, old_store_text(&wrapped)).unwrap();
        strip_node_keys(&kept).unwrap();
        assert_kept_without_node_keys(&kept, &wrapped);
        assert!(!dir.join("store.json.imported.tmp").exists());
        // A second start finds nothing to cut, and does not write.
        let before = std::fs::metadata(&kept).unwrap().modified().unwrap();
        strip_node_keys(&kept).unwrap();
        assert_eq!(std::fs::metadata(&kept).unwrap().modified().unwrap(), before);
        // A file that is not a store stays as it is; a missing one is nothing.
        std::fs::write(&kept, "not json, a NodeKey wrapped").unwrap();
        assert!(strip_node_keys(&kept).is_err());
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "not json, a NodeKey wrapped");
        assert!(strip_node_keys(&dir.join("absent")).is_ok());
    }

    #[test]
    fn args_from_the_config_give_way_to_the_command_lines_and_lists_stay_lists() {
        let given = "kithd --listen 0.0.0.0:7443 --dns-upstream 9.9.9.9 --listen 127.0.0.1:1 --dns-upstream 1.1.1.1";
        let matched = Args::command()
            .args_override_self(true)
            .try_get_matches_from(given.split(' '))
            .unwrap();
        let args = Args::from_arg_matches(&matched).unwrap();
        assert_eq!(args.dns_upstream, ["9.9.9.9", "1.1.1.1"]);
        assert_eq!(args.listen.map(|at| at.to_string()).as_deref(), Some("127.0.0.1:1"));
    }

    /// `--resolver` is a switch (off unless given) that `KITH_RESOLVER` also sets.
    #[test]
    fn resolver_flag_is_off_unless_given_and_reads_its_variable() {
        let parse =
            |given: &[&str]| Args::from_arg_matches(&Args::command().try_get_matches_from(given).unwrap()).unwrap();
        assert!(!parse(&["kithd"]).resolver);
        assert!(parse(&["kithd", "--resolver"]).resolver);
        assert!(
            Args::command()
                .try_get_matches_from(["kithd", "--resolver=yes"])
                .is_err()
        );
        let command = Args::command();
        let flag = command.get_arguments().find(|arg| arg.get_id() == "resolver").unwrap();
        assert_eq!(flag.get_env().and_then(|env| env.to_str()), Some("KITH_RESOLVER"));
    }
}
