//! `kith`: the command line for kith.
//!
//! Commands talk to kithd over its unix socket, or with `--server` over TLS to a node
//! (cargo feature `remote`), or with `--store` work on a store file directly (no daemon,
//! nothing runs).

use clap::{Args, Parser, Subcommand, ValueEnum};
use kith_api::store::{self, Action, Change, FileStore, Revision, Store, rfc3339};
use kith_api::{DEFAULT_NAMESPACE, KINDS, Resource};
// (Linked for its symbols: see the crate.)
use kith_unwind_sys as _;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// Diagnostics are best effort. A closed stderr must not turn an ordinary
// error into a panic (or abort a release build) and change the exit code.
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

mod context;
#[cfg(feature = "docker")]
mod docker_store;
mod import;
mod launch;
mod logins;
mod machine;
mod remote;
mod share;
mod signing;
mod store_copy;
mod ui;
mod wire;

use wire::{Route, Wire};

#[derive(Parser)]
#[command(
    name = "kith",
    version,
    about = "Configure a kith cluster through declarative resources"
)]
struct Cli {
    /// kithd's socket [default: /run/kith/kithd.sock as root, else $XDG_RUNTIME_DIR/kith/kithd.sock]
    #[arg(long, env = "KITH_SOCKET", global = true, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Give up when kithd has not answered for this many seconds
    #[arg(
        long,
        env = "KITH_TIMEOUT",
        global = true,
        value_name = "SECONDS",
        default_value_t = 30,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    timeout: u64,
    /// Work on a store file directly instead of talking to kithd (wins over --server and --socket)
    #[arg(long, env = "KITH_STORE", global = true, value_name = "FILE")]
    store: Option<PathBuf>,
    /// kithd on a node, over TLS: the node's --listen address (wins over --socket; needs --identity)
    #[arg(long, env = "KITH_SERVER", global = true, value_name = "HOST:PORT")]
    server: Option<String>,
    /// The identity directory to show the node: its ca.crt, and NAME.crt with NAME.key
    #[arg(long, env = "KITH_IDENTITY", global = true, value_name = "DIR")]
    identity: Option<PathBuf>,
    /// Take --server and --identity from this entry of `kith context ls` (a flag still wins)
    #[arg(long, env = "KITH_CONTEXT", global = true, value_name = "NAME")]
    context: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum StoreCommand {
    /// Save an encrypted copy of a named voter's committed store
    Backup {
        /// Ask this voter directly
        #[arg(long)]
        node: String,
        /// Public key from kithd store-key
        #[arg(long)]
        recipient: String,
        /// New file for the encrypted copy
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Back up a running voter
    Store {
        #[command(subcommand)]
        command: StoreCommand,
    },
    /// Create or update resources from files
    Apply {
        #[command(flatten)]
        files: Files,
        /// Show what would happen without changing anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Show what `apply` would change; exits 1 if there are changes
    Diff {
        #[command(flatten)]
        files: Files,
    },
    /// Check files without touching the store
    Lint {
        #[command(flatten)]
        files: Files,
    },
    /// Print what a `.kith` file gives, as YAML
    Eval {
        /// A file in kith's own language
        file: PathBuf,
    },
    /// List resources, or show one
    Get {
        /// KIND or KIND/NAME; everything when omitted
        target: Option<String>,
        name: Option<String>,
        #[arg(short, long)]
        namespace: Option<String>,
        #[arg(short, long, value_enum, default_value = "table")]
        output: Output,
        /// After the table, print each row that changes, until interrupted (needs kithd)
        #[arg(short, long)]
        watch: bool,
    },
    /// Hand the exact legacy certificate named by kith get to ACME for renewal
    RenewTls {
        /// The Service whose TLS owner is unknown
        service: String,
        #[arg(short, long)]
        namespace: String,
        /// The current Secret revision
        #[arg(long)]
        revision: u64,
        /// SHA-256 of the certificate chain shown by the warning
        #[arg(long)]
        certificate: String,
    },
    /// Delete a resource and its history
    Delete {
        #[command(flatten)]
        target: Target,
        /// A Release at once, without its delete hooks (what they would have saved is lost)
        #[arg(long)]
        now: bool,
    },
    /// List the revisions of a resource
    History {
        #[command(flatten)]
        target: Target,
    },
    /// Re-apply an earlier revision
    Rollback {
        #[command(flatten)]
        target: Target,
        /// Revision to go back to, from `kith history`
        #[arg(long, value_name = "REVISION")]
        to: u64,
        /// Go back only if the head is still this revision (from `kith get`): a change made since is
        /// refused, not undone. It is sent as an apply, which is signed like any other apply.
        #[arg(long, value_name = "REVISION")]
        base: Option<u64>,
    },
    /// Give an exclusive DeviceClaim to a workload: its current holder is stopped and this one started
    Switch {
        /// The DeviceClaim, by name
        claim: String,
        /// `NAME` for a Workload, or `KIND/NAME` (`Job/NAME`)
        workload: String,
        #[arg(short, long)]
        namespace: Option<String>,
    },
    /// Print the output of a Workload's, NodeWorkload's or Job's container or exec unit
    Logs {
        #[command(flatten)]
        target: Target,
        /// Which container or exec unit [default: the first]
        #[arg(short, long, value_name = "NAME")]
        unit: Option<String>,
        /// Which replica, or which run of a Job
        #[arg(long, default_value_t = 0)]
        replica: u32,
        /// Its error output instead
        #[arg(long)]
        stderr: bool,
        /// The output moved aside when the log reached its size cap
        #[arg(long)]
        previous: bool,
        /// Only the last LINES lines
        #[arg(long, value_name = "LINES")]
        tail: Option<u64>,
        /// Keep printing as output arrives, until the unit is done
        #[arg(short, long)]
        follow: bool,
    },
    /// Run one container without a file: a Job whose output and exit code are this command's, or with -d a Workload (`run` is for apps' windows)
    Launch(launch::Launch),
    /// List what runs: each unit of the Workloads, NodeWorkloads and Jobs, with its node, state, exit code and age
    Ps(launch::Ps),
    /// Make a link that opens one Service to who has it, for a while, through an ingress node of the cluster
    Share(share::Share),
    /// Run an app on a node and show its window here, through waypipe (installed on both ends)
    Run {
        /// The node's name, or labels (KEY=VALUE[,KEY=VALUE]) for the first ready node that has them
        #[arg(long, value_name = "NODE|SELECTOR")]
        on: String,
        /// The program that carries the window [default: waypipe]
        #[arg(long, value_name = "PROGRAM")]
        via: Option<String>,
        /// The app and its arguments, as written after `--`
        #[arg(last = true, required = true, value_name = "APP")]
        argv: Vec<String>,
    },
    /// Print the JSON Schema of a kind, or list the kinds
    Schema { kind: Option<String> },
    /// Report the activity of a seat
    Seat {
        #[command(subcommand)]
        command: SeatCommand,
    },
    /// Manage the nodes of the cluster
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Remote peers: a phone or a laptop that joins the mesh over WireGuard
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
    /// Contexts: names for a remote kithd and the identity that calls it
    Context {
        #[command(subcommand)]
        command: ContextCommand,
    },
    /// Identities: who may call the API over the network, as their Roles allow
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// The cluster's certificate authority: its public certificate, for a phone or laptop to trust
    Ca {
        #[command(subcommand)]
        command: CaCommand,
    },
    /// The admin's key: what signs the cluster's writes under `spec.signing: required`
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Show who changed what through this node, and who was refused
    Audit {
        /// How many of the last entries to show (1000 at most)
        #[arg(long, default_value_t = 100)]
        tail: u64,
    },
    /// Open kithd's web UI to a browser on this machine (prints the address)
    Ui {
        /// The loopback port to listen on; any free one when left out
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
    /// Controllers: WebAssembly modules kithd runs for a kind of your own
    Controller {
        #[command(subcommand)]
        command: ControllerCommand,
    },
    /// Blobs: bytes the cluster keeps under their hash, on several nodes
    Blob {
        #[command(subcommand)]
        command: BlobCommand,
    },
    /// A volume's files: copy a directory into it, or what it holds out of it
    Volume {
        #[command(subcommand)]
        command: VolumeCommand,
    },
    /// Backups: put one of a Backup's archives back into its volume
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Images: what a node holds, checked on request
    Image {
        #[command(subcommand)]
        command: ImageCommand,
    },
    /// Work on a package: a directory of resource templates and default values
    Package {
        #[command(subcommand)]
        command: PackageCommand,
    },
    /// Sources: what a cluster keeps synced from git or a registry
    Source {
        #[command(subcommand)]
        command: SourceCommand,
    },
    /// Run a command in a running pod (`NAME-N`: replica N of a Workload; `NAME-nN`: copy N of a
    /// NodeWorkload): its input, output, error output and exit code are kith's, and a terminal at both
    /// ends gives it one.
    /// `rsync -e 'kith exec' DIR/ POD:/work/` copies a tree in (the image needs rsync)
    Exec {
        pod: String,
        #[arg(short, long, default_value = DEFAULT_NAMESPACE)]
        namespace: String,
        /// Which container [default: the first]
        #[arg(short, long)]
        container: Option<String>,
        /// The command and its arguments, after `--` or as they come (`rsync -e` sends them so)
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            required = true,
            value_name = "COMMAND"
        )]
        argv: Vec<String>,
    },
    /// Dev machines: a Workload that runs as you, its home on a replicated Volume
    Machine {
        #[command(subcommand)]
        command: machine::Machine,
    },
    /// Translate Kubernetes manifests or a Helm chart into kith resources
    Import {
        #[command(subcommand)]
        command: import::Import,
    },
    /// The Docker Engine API on a socket, so the `docker` command works against kith (cargo feature `docker`)
    #[cfg(feature = "docker")]
    Docker {
        #[command(subcommand)]
        command: DockerCommand,
    },
}

#[cfg(feature = "docker")]
#[derive(Subcommand)]
enum DockerCommand {
    /// Listen until interrupted; then `DOCKER_HOST=unix://PATH docker version`
    Serve {
        /// The socket to make, readable by you alone [default: docker.sock beside kithd's socket]
        #[arg(long, value_name = "PATH")]
        listen: Option<PathBuf>,
        /// The node a volume made by `docker volume create` (or a `-v NAME:PATH`) is kept on
        #[arg(long, value_name = "NAME")]
        node: Option<String>,
    },
}

#[derive(Subcommand)]
enum ControllerCommand {
    /// Put WebAssembly modules in a kind's KindDefinition: its controller, its admission hook
    Set {
        /// The kind, as its KindDefinition names it
        kind: String,
        /// The module kithd runs for each resource of the kind (`kith_reconcile`)
        #[arg(long, value_name = "FILE")]
        controller: Option<PathBuf>,
        /// The module kithd asks before a resource of the kind is written (`kith_admit`)
        #[arg(long, value_name = "FILE")]
        admission: Option<PathBuf>,
    },
}

/// Bytes as base64, the way a KindDefinition carries a module.
fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for three in bytes.chunks(3) {
        let bits = three.iter().fold(0u32, |bits, byte| bits << 8 | u32::from(*byte)) << (8 * (3 - three.len()));
        for place in 0..4 {
            let letter = LETTERS[(bits >> (18 - 6 * place) & 63) as usize] as char;
            text.push(if place <= three.len() { letter } else { '=' });
        }
    }
    text
}

/// The SubjectPublicKeyInfo prefix of a P-256 public key, as kithd's `pki.rs` checks it.
const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// A P-256 key the person keeps, made here: its private half (PKCS#8, PEM) and its public half
/// (SubjectPublicKeyInfo, PEM), which is what kithd signs.
fn person_key() -> Result<(String, String), String> {
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "error: no key could be made here".to_string())?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| "error: the key made here is not a P-256 key".to_string())?;
    let mut spki = P256_SPKI.to_vec();
    spki.extend_from_slice(pair.public_key().as_ref());
    Ok((pem("PRIVATE KEY", pkcs8.as_ref()), pem("PUBLIC KEY", &spki)))
}

/// `der` as PEM under `label`: its base64 in lines of 64.
fn pem(label: &str, der: &[u8]) -> String {
    let text = base64(der);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap_or_default())
        .collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Set the Cluster's spec.adminKey from a passphrase typed now (kept nowhere): the key
    /// that signs writes under `spec.signing: required`, the same one each time it is typed
    Key,
}

#[derive(Subcommand)]
enum ContextCommand {
    /// Keep NAME as a kithd's address and an identity directory; a second add of a name replaces it
    Add {
        name: String,
        /// The node's --listen address
        #[arg(long, value_name = "HOST:PORT")]
        server: String,
        /// The directory `kith identity cert` wrote: ca.crt, NAME.crt and NAME.key
        #[arg(long, value_name = "DIR")]
        identity: PathBuf,
    },
    /// Make NAME the context kith uses when none is named
    Use { name: String },
    /// List the contexts, the current one starred
    Ls,
    /// Forget NAME
    Rm { name: String },
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Write a certificate and key for an Identity (made if it is not there) as NAME.crt,
    /// NAME.key and ca.crt; a certificate it had before stops working
    Cert {
        name: String,
        /// The directory to write them in
        #[arg(long, default_value = ".")]
        out: PathBuf,
        /// Make the key on the node that holds the CA, as before (a cluster below store format 6
        /// refuses the key made here: this is the way to make the certificate until it is raised)
        #[arg(long)]
        node_key: bool,
    },
}

#[derive(Subcommand)]
enum CaCommand {
    /// Write the LAN CA's certificate (public: never a key) to FILE, or print it; run it on the
    /// node that holds the CA. It vouches only for the cluster's LAN names (`spec.lanDomains`), so
    /// trust it once on a device and the hosts that say `expose.issuer: cluster` open there
    /// without a warning, and no other name does
    Export {
        /// Export the separate root for NAME.kith.local services
        #[arg(long)]
        mdns: bool,
        file: Option<PathBuf>,
    },
    /// Keep a sealed copy of the cluster CA's own key, for the day its node is lost: the node that
    /// holds the CA encrypts it to the public KEY, on the admin's signature, always, and the
    /// cluster keeps a record of it. Whoever has the file and the private key is this cluster's CA
    Backup {
        /// Public key from kithd store-key, made for this alone
        #[arg(long, value_name = "KEY")]
        recipient: String,
        /// The file to write: it must not be there yet
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
        /// The node that holds the CA, where the Nodes cannot be listed
        #[arg(long, value_name = "NAME")]
        node: Option<String>,
    },
}

#[derive(Subcommand)]
enum BlobCommand {
    /// Keep FILE's bytes in the cluster; prints the name they are kept under
    Put {
        file: PathBuf,
        #[arg(short, long, default_value = DEFAULT_NAMESPACE)]
        namespace: String,
        /// On how many nodes [default: 2]
        #[arg(long)]
        copies: Option<u32>,
    },
    /// The bytes kept under NAME, to standard output or into a file
    Get {
        name: String,
        #[arg(short, long, default_value = DEFAULT_NAMESPACE)]
        namespace: String,
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum VolumeCommand {
    /// Hand a replicated volume to an existing copy after a final sync
    Move {
        name: String,
        #[arg(long, value_name = "NODE")]
        to: String,
        #[arg(short, long, default_value = DEFAULT_NAMESPACE)]
        namespace: String,
    },
    /// Copy what is in the directory PATH (or the file PATH) into the Volume NAME, beside
    /// what is there; with - as PATH, a tar from standard input
    Put {
        name: String,
        path: PathBuf,
        #[arg(short, long, default_value = DEFAULT_NAMESPACE)]
        namespace: String,
    },
    /// Copy what is in the Volume NAME into the directory PATH; with - as PATH, as a tar
    /// to standard output
    Get {
        name: String,
        path: PathBuf,
        #[arg(short, long, default_value = DEFAULT_NAMESPACE)]
        namespace: String,
    },
}

#[derive(Subcommand)]
enum BackupCommand {
    /// Request a backup and wait up to --timeout seconds for the archive
    Now {
        name: String,
        #[arg(short, long, default_value = DEFAULT_NAMESPACE)]
        namespace: String,
    },
    /// Unpack a backup into an empty volume, or replace its files with --replace
    Restore {
        name: String,
        #[arg(short, long, default_value = DEFAULT_NAMESPACE)]
        namespace: String,
        /// Which one: the `at` of one in the Backup's status [default: the last]
        #[arg(long, value_name = "SECONDS")]
        at: Option<u64>,
        /// Use another Volume in the same namespace
        #[arg(long, value_name = "VOLUME")]
        into: Option<String>,
        /// Replace the destination's current files after unpacking succeeds
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Subcommand)]
enum ImageCommand {
    /// Check the packages of an image NODE has against OSV (osv.dev), and print the advisories
    /// that name them. Only an image the node already has is looked at (nothing is pulled), and what
    /// OSV is sent is the release's ecosystem and each package's name and version: see the
    /// workloads guide, "Is an image known to be vulnerable"
    Scan {
        /// The image, as a unit names it (`docker.io/library/debian:12`)
        image: String,
        /// The node that has it
        #[arg(long)]
        node: String,
    },
}

#[derive(Subcommand)]
enum SourceCommand {
    /// Let a Source with `approval: manual` apply the revision that waits in its status
    Approve {
        name: String,
        #[arg(short, long)]
        namespace: Option<String>,
    },
    /// Put a directory's YAML and JSON files in a registry, for a Source to sync (`oci:`)
    Push {
        dir: PathBuf,
        /// Where: `oci://HOST/PATH/NAME[:TAG]`
        #[arg(long, value_name = "URL")]
        to: String,
    },
}

#[derive(Subcommand)]
enum PackageCommand {
    /// Print the resources a package renders to (and its notes, on stderr); nothing is applied
    Render {
        /// The package's directory
        dir: PathBuf,
        /// The release's name: what the resources are named for [default: the package's name]
        #[arg(long)]
        name: Option<String>,
        /// The namespace of resources that name none
        #[arg(short, long, default_value = "default")]
        namespace: String,
        /// A YAML file of values over the package's defaults; later ones win
        #[arg(short = 'f', long = "values", value_name = "FILE")]
        values: Vec<PathBuf>,
        /// One value over those: `replicas=3`, `expose.host=example.org`. Read as YAML,
        /// so quote text that looks like a number: `'tag="1.10"'`
        #[arg(long = "set", value_name = "KEY=VALUE")]
        set: Vec<String>,
        /// Let `lookup` see the resources that are in the namespace now, as kithd (or --store)
        /// gives them to you [default: it finds nothing]
        #[arg(long)]
        live: bool,
    },
    /// Check a package: its files, its schema, and what it renders to with its default values
    Lint {
        /// The package's directory
        dir: PathBuf,
    },
    /// Put a package in the cluster, as the Package `NAME-VERSION`, for Releases to
    /// install; or, with --to, in a registry
    Push {
        /// The package's directory
        dir: PathBuf,
        /// The repository to put it in instead: `oci://HOST/PATH`
        #[arg(long, value_name = "URL")]
        to: Option<String>,
        /// Sign it with this key (from `kith package keygen`)
        #[arg(long, value_name = "FILE", requires = "to")]
        key: Option<PathBuf>,
    },
    /// Fetch a package from a registry into a directory
    Pull {
        /// The repository: `oci://HOST/PATH`
        from: String,
        name: String,
        version: String,
        /// The public key it must be signed with [default: taken unsigned or signed by anyone]
        #[arg(long, value_name = "HEX")]
        public_key: Option<String>,
        /// Where to put it [default: NAME-VERSION]
        #[arg(short, long, value_name = "DIR")]
        output: Option<PathBuf>,
    },
    /// Make a key to sign packages with: the secret into FILE, the public key printed
    Keygen { file: PathBuf },
}

/// `a.b=1` as values: `{a: {b: 1}}`. The value is read as YAML, and is text if it is none.
fn set_value(assignment: &str) -> Result<serde_json::Value, String> {
    let Some((path, value)) = assignment.split_once('=') else {
        return fail(format!("--set {assignment}: write KEY=VALUE"));
    };
    // (kith_yaml reads no null document, so the null spellings are read here: `key=null` clears a
    // default, and an empty value is empty text.)
    let value = match value {
        "null" | "Null" | "NULL" | "~" => serde_json::Value::Null,
        _ => kith_yaml::from_str(value).unwrap_or_else(|_| serde_json::Value::String(value.into())),
    };
    let nest = |inside, key: &str| serde_json::json!({ key: inside });
    Ok(path.rsplit('.').fold(value, nest))
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Make a key for a new peer, let it in at a level, and print its WireGuard configuration, once
    Add {
        /// The peer's name
        name: String,
        /// The node (started with --people and --people-endpoint) it connects to
        #[arg(long)]
        node: String,
        /// The AccessLevel it gets: what it may reach
        #[arg(long)]
        level: String,
        /// The name already has a key: give it a new one, which ends the old (its phone stops)
        #[arg(long)]
        replace: bool,
    },
}

/// What `kith peer add` prints from kithd's answer: the configuration, which holds the peer's
/// private key, with the word that it is shown this once.
fn peer_text(answer: &serde_json::Value) -> Result<String, String> {
    let Some(config) = answer["config"].as_str().filter(|config| !config.is_empty()) else {
        return fail("kithd's answer holds no configuration: update kithd");
    };
    let name = answer["name"].as_str().unwrap_or("the peer");
    let node = answer["node"].as_str().unwrap_or("its node");
    Ok(format!(
        "{name}'s WireGuard configuration for {node}, shown this once and kept nowhere: put it in the WireGuard app (scan the QR code of the web UI's Add a peer instead, or paste this) before you lose it. It holds {name}'s private key: whoever has it is this peer. Take the peer away with `kith delete RemotePeer {name}`.\n\n{config}"
    ))
}

#[derive(Subcommand)]
enum SeatCommand {
    /// Tell kithd what the session is doing
    Activity {
        name: String,
        #[arg(value_parser = ["active", "idle", "fullscreen"])]
        state: String,
    },
}

#[derive(Subcommand)]
enum NodeCommand {
    /// Print a token that lets one more node join, within the hour: `kithd --join ADDR:PORT --token TOKEN`
    Token {
        /// The node it lets in is a worker (`spec.trust: worker`): it never votes on the
        /// store, and nothing that asks for control nodes is placed on it
        #[arg(long)]
        worker: bool,
        /// That worker serves ingress (`kithd --ingress`): besides what is placed on it, it is
        /// sent the certificate (and key) of every exposed host and the ACME account's
        /// thumbprint, never the account key; a control node with `--acme` orders its certificates
        #[arg(long, requires = "worker")]
        ingress: bool,
    },
    /// Say which node leads the store, which nodes vote, and how far this one has got
    Status,
    /// Print the `--spec` file of the features NAME's hardware wants, from its PCI cards:
    /// `kith node features NAME > NAME.yaml`, then `sh os/build.sh --spec NAME.yaml --out DIR`
    Features {
        /// The node, as `kith get Node` names it
        name: String,
    },
    /// Move what runs on NAME to other nodes, and keep new replicas off it: each replica that
    /// cannot move is said first. A running Job and a replica pinned to NAME stay where they are
    Drain {
        name: String,
        /// Say what would happen, and change nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Let NAME take replicas again: takes off what `kith node drain` put on it
    Undrain { name: String },
    /// Have this node install machines that start from the network (PXE): each erases its disk and joins
    ///
    /// For half an hour at most, and only the machines whose network cards are named. Without
    /// arguments: whether it is on, and which machines have fetched the installer.
    Netboot {
        /// The network boot file (os/build.sh writes target/os/kith-netboot.efi): turns it on
        #[arg(long, value_name = "FILE", requires = "mac")]
        image: Option<PathBuf>,
        /// A machine to install, by its network card's address (52:54:00:12:34:56); may repeat
        #[arg(long, value_name = "ADDRESS", requires = "image")]
        mac: Vec<String>,
        /// Only this network card answers (its name, as `ip link` shows it); without it, every card does
        #[arg(long, value_name = "NAME", requires = "image")]
        card: Option<String>,
        /// Turn it off after this many minutes (at most 30: a token lasts an hour, the install the rest)
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=30))]
        minutes: u64,
        /// The disk each machine installs on: a name, or `only` for machines with one disk
        #[arg(long, default_value = "only", value_name = "NAME")]
        disk: String,
        /// The machines keep their state encrypted, its key held by the cluster (`kith node lock`)
        #[arg(long, requires = "image")]
        encrypt: bool,
        /// The machines join by themselves, with nobody to read a code at them: whoever else is on that
        /// network can then read how to join, for an hour
        #[arg(long, requires = "image")]
        unattended: bool,
        /// Let an installed machine join: its card's address, and the code it shows on its own console
        #[arg(long, value_name = "ADDRESS=CODE", conflicts_with = "image")]
        approve: Option<String>,
        /// Turn it off now
        #[arg(long, conflicts_with_all = ["image", "approve"])]
        off: bool,
    },
    /// Have the cluster stop handing out the key of NAME's encrypted state: it restarts, and waits
    Lock { name: String },
    /// Hand the key of NAME's encrypted state out again
    Unlock { name: String },
    /// Let NAME's own TPM keep the key of its encrypted state, sealed to the system it runs: it then
    /// starts with no node asked (a laptop away from home), and so does whoever takes it whole
    Seal {
        name: String,
        /// Take that back: the node drops its seal when it hears of it
        #[arg(long)]
        off: bool,
    },
    /// Give NAME a passphrase that opens its encrypted state where no node is in reach, typed at its
    /// console when it starts (a laptop away from home): its key then lies on its disk, behind the passphrase
    Passphrase {
        name: String,
        /// Take it away: the node asks the cluster again, and nothing else
        #[arg(long)]
        off: bool,
    },
    /// Have NAME's state open with its TPM and a PIN, typed at its console when it starts: its TPM
    /// alone opens it no more, and the TPM refuses every PIN for a while after a few wrong ones
    Pin {
        name: String,
        /// Say that this machine's TPM has not been tried as docs/adr-unlock.md's "On hardware: the
        /// owner's checklist" says: no PIN is set without it, as none has yet run on a real TPM. It is
        /// the owner's word, not a lock: whoever may apply a NodeKey at NAME can send it. With it,
        /// kithd takes the TPM's lockout authorization where it is empty and keeps it only in NAME's
        /// encrypted state: if that state is lost, only clearing the TPM gives it back. Each setting
        /// tries one wrong PIN, which the TPM counts. Use random digits (a date is among the first
        /// guesses)
        #[arg(long, conflicts_with = "off")]
        untried_tpm: bool,
        /// Take it away: the node asks the cluster again (its TPM alone opens it only if sealed)
        #[arg(long)]
        off: bool,
    },
    /// Manage the FIDO2 keys that unlock NAME at its console
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Forget the key of NAME's encrypted state for good: what its disk holds can no longer be read
    Wipe {
        name: String,
        /// The node's name once more: there is no way back
        #[arg(long, value_name = "NAME")]
        erase: String,
    },
    /// Have NAME, running, make a new recovery key for its encrypted state and show it, once: the
    /// one it had opens it no more (an install nobody watched printed a key nobody saw)
    Recovery { name: String },
    /// Encrypt NAME's state in place, with no reinstall: NAME, drained, makes the key and the
    /// recovery key as the installer does, shows the recovery key once, and restarts to encrypt the
    /// state as it starts. `--cancel` takes away an encryption that has not started
    Encrypt {
        name: String,
        /// Take the encryption away, if it has not started, instead of starting it
        #[arg(long)]
        cancel: bool,
    },
    /// A second disk for NAME's data: add one, take one away, or list what it holds (docs/adr-second-disk.md)
    Disk {
        #[command(subcommand)]
        command: DiskCommand,
    },
    /// Make a duress code for NAME and show it, once: typed at NAME's waiting console in place of
    /// the recovery key, it erases what that disk opens with and has the cluster forget its key,
    /// and the console answers as it does a wrong key. There is no way back
    Duress {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        name: Option<String>,
        /// One code for the whole cluster: typed at any encrypted node's waiting console, it erases
        /// that node as above and has the cluster forget the key of every other, which then opens
        /// with its own recovery key alone (so each must have one somebody was shown)
        #[arg(long)]
        all: bool,
        /// Take the code away: it does nothing from when the node hears of it
        #[arg(long)]
        off: bool,
    },
}

#[derive(Subcommand)]
enum DiskCommand {
    /// Make the disk of this serial NODE's data disk: it is overwritten, so what is on it is gone, and
    /// its key is kept in NODE's encrypted state (a node whose state is not encrypted adds none). Run
    /// where kithd runs (kithd's own socket): NODE is the node that kithd is
    Add {
        node: String,
        /// The disk's serial, as `kith node disk list` or the installer shows it; nothing else names a disk
        #[arg(long)]
        serial: String,
        /// Overwrite a disk that holds a partition table, a filesystem or any data. Never the disk the
        /// system runs from, a stick or a card reader
        #[arg(long)]
        wipe: bool,
        /// Discard the disk's blocks instead of writing zeros through the encryption: fast on a large
        /// virtual or flash disk, and not a wipe of what a disk without discard held before
        #[arg(long)]
        quick: bool,
    },
    /// Take a data disk away from NODE: its header is zeroed, its key forgotten here, and what it holds
    /// can no more be read (the disk is not erased)
    Remove {
        node: String,
        /// The disk's id, as `kith node disk list` shows it (32 hex digits)
        id: String,
    },
    /// List the disks NODE has, mounted or not, and the ones it left alone
    List { node: String },
}

/// A character of Unicode's format category (Cf), or a line or paragraph separator, which a terminal
/// can use to reorder or hide text (right-to-left overrides, zero-width marks, tag characters).
fn is_format(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}'
        // (Not of that category, and seen no better: fillers, a blank of Braille, and what picks a variant.)
        | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}' | '\u{2800}'
        | '\u{180b}'..='\u{180f}' | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

/// `text` as a terminal shows it: a control or format character (a newline, an escape, a bidi
/// override, all of which a caller may send) is a `?`. Every table and line a node's text reaches
/// goes through this, so that a refused caller's text cannot forge a row or change the screen.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() || is_format(c) { '?' } else { c })
        .collect()
}

/// What `kith image scan` says of the answer: how many packages were looked at, and a row for each
/// advisory id of each package OSV has any for, with the id's osv.dev link. (Package names and ids
/// come out of an image: what is not printable is a `?`, whatever a node sent.)
fn scan_said(said: &serde_json::Value) -> String {
    let text = |value: &serde_json::Value| shown(value.as_str().unwrap_or("?"));
    let hits = said["vulnerable"].as_array().cloned().unwrap_or_default();
    let mut out = format!(
        "{} on {}: {} packages ({}), {} with advisories in OSV\n",
        text(&said["image"]),
        text(&said["node"]),
        said["packages"].as_u64().unwrap_or(0),
        text(&said["ecosystem"]),
        hits.len()
    );
    // (A scan that read less than all of it is not a clean one: it says what it left out.)
    let (skipped, incomplete) = (
        said["skipped"].as_u64().unwrap_or(0),
        said["incomplete"].as_u64().unwrap_or(0),
    );
    if skipped > 0 {
        out.push_str(&format!(
            "note: {skipped} records of the package list were not looked at (not a package name and version)\n"
        ));
    }
    if incomplete > 0 {
        out.push_str(&format!(
            "note: {incomplete} package{} had more advisories than were read (OSV gave more pages than a scan follows)\n",
            if incomplete == 1 { "" } else { "s" }
        ));
    }
    let mut rows = vec![];
    for hit in &hits {
        let ids = hit["ids"].as_array().cloned().unwrap_or_default();
        for (n, id) in ids.iter().enumerate() {
            let (name, version) = if n == 0 {
                (text(&hit["name"]), text(&hit["version"]))
            } else {
                (String::new(), String::new())
            };
            let id = text(id);
            rows.push((name, version, format!("{id}  https://osv.dev/vulnerability/{id}")));
        }
    }
    if rows.is_empty() {
        return out;
    }
    rows.insert(0, ("PACKAGE".into(), "VERSION".into(), "ADVISORY".into()));
    let width = |pick: fn(&(String, String, String)) -> &String| {
        rows.iter().map(|r| pick(r).chars().count()).max().unwrap_or(0)
    };
    let (a, b) = (width(|r| &r.0), width(|r| &r.1));
    for (name, version, id) in &rows {
        out.push_str(format!("{name:a$}  {version:b$}  {id}").trim_end());
        out.push('\n');
    }
    out
}

/// What `kith node disk list` says of the answer's `known` and `unknown`.
fn disks_said(said: &serde_json::Value) -> String {
    let text = |one: &serde_json::Value, key: &str| shown(one[key].as_str().unwrap_or(""));
    let mut out = String::new();
    for (title, none, key) in [
        ("data disks:", "no data disks", "known"),
        ("left alone:", "no other disks", "unknown"),
    ] {
        let all = said[key].as_array().cloned().unwrap_or_default();
        if all.is_empty() {
            out.push_str(&format!("{none}\n"));
            continue;
        }
        out.push_str(&format!("{title}\n"));
        for one in all {
            let who = match (one["disk"].as_str(), one["serial"].as_str()) {
                (Some(disk), _) => shown(disk),
                (None, serial) => format!("serial {}", shown(serial.unwrap_or("?"))),
            };
            let id = one["id"]
                .as_str()
                .map(|id| format!("  id {}", shown(id)))
                .unwrap_or_default();
            let why = one["why"]
                .as_str()
                .map(|why| format!(": {}", shown(why)))
                .unwrap_or_default();
            out.push_str(&format!("  {who}  {}{why}{id}\n", text(&one, "state")));
        }
    }
    out
}

#[derive(Subcommand)]
enum KeyCommand {
    /// Enrol two different keys at NAME, both or neither. Follow the console prompts
    /// to plug in each key and touch it twice
    Add { name: String },
    /// Remove both keys. The state key stays the same, so a lost key can still
    /// open a copy of the disk made before removal
    Remove { name: String },
}

#[derive(Args)]
struct Files {
    /// YAML, JSON or `.kith` file, a directory of them, or `-` for stdin
    #[arg(short, long = "file", value_name = "PATH", required = true)]
    files: Vec<PathBuf>,
}

#[derive(Args)]
struct Target {
    /// KIND/NAME, or KIND followed by NAME
    target: String,
    name: Option<String>,
    #[arg(short, long)]
    namespace: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Output {
    Table,
    Yaml,
    Json,
}

/// `println!` panics when stdout is closed (`kith get | head`); stop there instead.
macro_rules! println {
    ($($arg:tt)*) => {{
        use std::io::Write;
        if let Err(e) = writeln!(std::io::stdout(), $($arg)*) {
            crate::stdout_failed(e);
        }
    }};
}

/// The end of a command whose stdout took no more: quietly where the reader has gone (`kith get |
/// head`), and otherwise with the error and a failed status, so that `kith get -o yaml > backup`
/// on a full disk is not recorded as a backup that was made.
fn stdout_failed(e: std::io::Error) -> ! {
    if e.kind() == std::io::ErrorKind::BrokenPipe {
        std::process::exit(0);
    }
    eprintln!("kith: writing to stdout: {e}");
    std::process::exit(1);
}

fn main() -> ExitCode {
    // First, before the arguments are read: what musl's start code left writable is shut.
    if let Err(e) = kith_dm_sys::seal_relro() {
        eprintln!("kith: could not make its tables of functions read-only: {e}");
    }
    let code = match run(Cli::parse()) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
    };
    // For ci/budgets.py: a parent can't measure this from outside, because the
    // rusage it gets back includes its own pre-exec memory.
    if std::env::var_os("KITH_PRINT_PEAK_RSS").is_some() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        if let Some(line) = status.lines().find(|l| l.starts_with("VmHWM:")) {
            eprintln!("{line}");
        }
    }
    code
}

fn fail<T>(e: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("error: {e}"))
}

/// Load the package in `dir`; say, and go on, when its `kithVersion` is not this kith's
/// (the cluster's kithd is what refuses to install it, T-0990).
fn load_package(dir: &Path) -> Result<kith_packages::Package, String> {
    let package = kith_packages::Package::load(dir).or_else(fail)?;
    if let Some(why) = package.meta.kith_mismatch(env!("CARGO_PKG_VERSION")) {
        eprintln!("warning: {why}");
    }
    Ok(package)
}

/// Say what a KindDefinition's controller may do where that is everything: it acts as whoever applied
/// the definition, and that was the admin.
fn warn_of_admin_controller(change: &Change) {
    let (kind, written) = (&change.after, &change.after.metadata.annotations);
    let runs = kind.kind == "KindDefinition" && !kind.spec["controller"].is_null();
    if runs
        && written
            .get("kith.dev/written-by")
            .is_some_and(|who| who == "local socket")
    {
        eprintln!(
            "warning: {}: its controller acts as the admin, who applied it: it may make and delete anything that is in \
             a namespace. An Identity with fewer rights can apply the definition instead",
            shown(&kind.key())
        );
    }
}

/// Where the resources live: kithd behind its socket, or a store file used directly.
enum Backend {
    Daemon(Kithd),
    Local(PathBuf),
}

fn access_kind(kind: &str) -> bool {
    matches!(kind, "Role" | "RoleBinding" | "Identity" | "KindDefinition" | "Cluster")
}

/// A readback is advisory. Returning a write error here would invite a
/// retry of a command the leader has already committed.
fn readback(socket: &Kithd, expected: std::collections::BTreeMap<String, Option<Resource>>) {
    if expected.is_empty() {
        return;
    }
    let answer = serde_json::to_vec(&expected)
        .map_err(|e| e.to_string())
        .and_then(|body| request::<Vec<String>>(socket, "POST", "/v1/access-readback", &body));
    eprintln!("kith: this daemon reports the confirmations. Check independently if you do not trust it.");
    match answer {
        Ok(missing) if missing.is_empty() => {}
        Ok(missing) if missing.iter().all(|n| kith_api::check_name(n).is_ok()) => {
            eprintln!("kith: write succeeded, not yet confirmed by {}", missing.join(", "));
        }
        _ => eprintln!(
            "kith: write succeeded, could not confirm it on every machine. Check access and live Nodes independently."
        ),
    }
}

fn confirm_changes(socket: &Kithd, changes: &[Change]) {
    let expected = changes
        .iter()
        .filter(|change| change.action == Action::Updated && access_kind(&change.after.kind))
        .map(|change| {
            let mut after = change.after.clone();
            after.status = None;
            (after.key(), Some(after))
        })
        .collect();
    readback(socket, expected);
}

impl Backend {
    /// This cluster, for a change that is all the user's own words: what is typed, or in a file they gave.
    /// Over `--server` such a change alone is signed with no more asked. One made of what the node
    /// answered is not (a taken node answers what it likes, and every node takes what is signed): it is
    /// shown whole first, and signed once the user has said so ([`agree`]).
    fn typed(mut self) -> Backend {
        if let Backend::Daemon(kithd) = &mut self {
            kithd.typed = true;
        }
        self
    }

    /// Was anything signed yet, in this run, and sent to a node over TLS?
    fn has_signed_over_tls(&self) -> bool {
        matches!(self, Backend::Daemon(kithd) if matches!(kithd.route, Route::Node { .. })) && KEY.get().is_some()
    }

    /// For changes that go one by one, to be signed over `--server`: shows them all (`what`) and asks once,
    /// and then each is signed with no more asked. Where the node says now that nothing is signed they
    /// are left as they are: one that says otherwise a moment later has each of them shown.
    fn agreed(self, what: impl FnOnce() -> String) -> Result<Backend, String> {
        if let Backend::Daemon(kithd) = &self
            && let Route::Node { server, .. } = &kithd.route
        {
            let status = signing_status(kithd)?;
            if status["signing"] == "required" || (status["unsure"] == true && at_a_terminal()) {
                let what = Shown {
                    text: what(),
                    secrets: 0,
                };
                agree(server, &what, || fail("there is no Secret in it"))?;
                return Ok(self.typed());
            }
        }
        Ok(self)
    }

    /// Local changes go through here: nothing is saved unless `change` succeeds.
    fn local<T>(
        path: &Path,
        write: bool,
        change: impl FnOnce(&mut Store) -> Result<T, store::Error>,
    ) -> Result<T, String> {
        // Commands that only look never create, lock or wait for the store.
        let mut file_store = if write {
            FileStore::open(path)
        } else {
            FileStore::read(path)
        }
        .or_else(fail)?;
        let value = change(&mut file_store.store).or_else(fail)?;
        if write {
            file_store.save().or_else(fail)?;
        }
        Ok(value)
    }

    /// All or nothing. A dry run reports the same changes and keeps none of them.
    fn apply(&self, resources: Vec<Resource>, dry_run: bool) -> Result<Vec<Change>, String> {
        // (Refused here as kithd refuses it, so a local store takes no dotted name either.)
        resources.iter().try_for_each(Resource::submitted)?;
        match self {
            Backend::Local(path) => Self::local(path, !dry_run, |store| store.apply_all(resources)),
            Backend::Daemon(socket) => {
                let body = serde_json::to_vec(&resources).or_else(fail)?;
                let query = if dry_run { "?dryRun=true" } else { "" };
                let changes: Vec<Change> = request(socket, "POST", &format!("/v1/apply{query}"), &body)?;
                if !dry_run {
                    confirm_changes(socket, &changes);
                }
                Ok(changes)
            }
        }
    }

    /// Applies one resource, and only if it creates it: `None` when the object is there already
    /// (the resource's revision says what it is based on: 0 is none).
    fn create(&self, resource: Resource) -> Result<Option<Change>, String> {
        resource.submitted()?;
        match self {
            Backend::Local(path) => {
                let mut file_store = FileStore::open(path).or_else(fail)?;
                let changes = match file_store.store.apply_all(vec![resource]) {
                    Ok(changes) => changes,
                    Err(store::Error::Conflict(_)) => return Ok(None),
                    Err(e) => return fail(e),
                };
                file_store.save().or_else(fail)?;
                Ok(changes.into_iter().next())
            }
            Backend::Daemon(socket) => {
                let body = serde_json::to_vec(&[resource]).or_else(fail)?;
                match raw_status(socket, "POST", "/v1/apply", &body) {
                    Ok((_, reply)) => {
                        let changes: Vec<Change> = serde_json::from_slice(&reply).or_else(fail)?;
                        Ok(changes.into_iter().next())
                    }
                    Err((409, _)) => Ok(None),
                    Err((_, why)) => Err(why),
                }
            }
        }
    }

    /// Have kithd do something with the registry `url` is in: `kith` itself speaks to none. With the
    /// login a container tool keeps for it here, if one does.
    fn registry<T: serde::de::DeserializeOwned>(
        &self,
        verb: &str,
        url: &str,
        mut asked: serde_json::Value,
    ) -> Result<T, String> {
        if let Backend::Daemon(kithd) = self {
            // (This machine's own registry is another one on the node that is asked.)
            let there = matches!(kithd.route, Route::Node { .. }) && logins::on_this_machine(url);
            if let Some(login) = (!there).then(|| logins::login(url)).flatten() {
                asked["login"] = serde_json::json!(login);
            }
        }
        match self {
            Backend::Local(_) => fail("a registry is reached through kithd: not with --store"),
            Backend::Daemon(socket) => request(
                socket,
                "POST",
                &format!("/v1/packages/{verb}"),
                asked.to_string().as_bytes(),
            ),
        }
    }

    fn list(&self, kind: Option<&str>) -> Result<Vec<Resource>, String> {
        match self {
            Backend::Local(path) => Self::local(path, false, |store| Ok(store.list(kind).cloned().collect())),
            Backend::Daemon(socket) => {
                let query = kind.map(|k| format!("?kind={k}")).unwrap_or_default();
                let found: Vec<Resource> = request(socket, "GET", &format!("/v1/resources{query}"), b"")?;
                let another = |r: &&Resource| kind.is_some_and(|kind| !r.kind.eq_ignore_ascii_case(kind));
                match found.iter().find(another) {
                    Some(r) => fail(format!(
                        "kithd was asked for each {} and answered {}: that is not taken",
                        kind.unwrap_or_default(),
                        shown(&r.key())
                    )),
                    None => Ok(found),
                }
            }
        }
    }

    fn get(&self, key: &str) -> Result<Resource, String> {
        match self {
            Backend::Local(path) => {
                let found = |store: &mut Store| store.get(key).cloned().ok_or(store::Error::NotFound(key.into()));
                Self::local(path, false, found)
            }
            Backend::Daemon(socket) => {
                let found: Resource = request(socket, "GET", &format!("/v1/resources/{}", escape(key)), b"")?;
                is_the_one_asked(&found, key)?;
                Ok(found)
            }
        }
    }

    fn delete(&self, key: &str) -> Result<Resource, String> {
        self.delete_with(key, false)
    }

    /// `delete`, with `now` skipping a Release's delete hooks.
    fn delete_with(&self, key: &str, now: bool) -> Result<Resource, String> {
        match self {
            Backend::Local(path) => Self::local(path, true, |store| store.delete(key)),
            Backend::Daemon(socket) => {
                let query = if now { "?now=true" } else { "" };
                let deleted: Resource =
                    request(socket, "DELETE", &format!("/v1/resources/{}{query}", escape(key)), b"")?;
                if deleted.kind == "Node" || access_kind(&deleted.kind) {
                    readback(socket, [(key.to_owned(), None)].into());
                }
                Ok(deleted)
            }
        }
    }

    fn history(&self, key: &str) -> Result<Vec<Revision>, String> {
        match self {
            Backend::Local(path) => Self::local(path, false, |store| store.history(key).map(<[Revision]>::to_vec)),
            Backend::Daemon(socket) => request(socket, "GET", &format!("/v1/history/{}", escape(key)), b""),
        }
    }

    fn rollback(&self, key: &str, to: u64) -> Result<Change, String> {
        match self {
            Backend::Local(path) => Self::local(path, true, |store| store.rollback(key, to)),
            Backend::Daemon(socket) => {
                let change = request(socket, "POST", &format!("/v1/rollback/{}?to={to}", escape(key)), b"")?;
                confirm_changes(socket, std::slice::from_ref(&change));
                Ok(change)
            }
        }
    }
}

/// kithd answers for the resource it was asked for: one of another kind, namespace or name is not taken
/// for it (what is read is written back, by the key it says).
fn is_the_one_asked(found: &Resource, key: &str) -> Result<(), String> {
    match found.key() == key {
        true => Ok(()),
        false => fail(format!(
            "kithd was asked for {key} and answered {}: that is not taken",
            shown(&found.key())
        )),
    }
}

struct Kithd {
    route: Route,
    /// How long it may stay silent.
    timeout: std::time::Duration,
    /// What is changed is the user's own words ([`Backend::typed`]).
    typed: bool,
}

/// The node name occupies one segment, even for the lock operations that use a query.
fn lock_path(name: &str, what: &str) -> String {
    format!("/v1/lock/{}?do={what}", encode_path(name, false))
}

fn lock_verb_path(name: &str, verb: &str) -> String {
    format!("/v1/lock/{}/{verb}", encode_path(name, false))
}

/// A resource key includes slashes between its parts. The slashes in a single
/// name, in contrast, must be escaped along with the other reserved bytes.
fn escape(key: &str) -> String {
    encode_path(key, true)
}

fn encode_path(text: &str, keep_slashes: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut path = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._".contains(&b) || (keep_slashes && b == b'/') {
            path.push(char::from(b));
        } else {
            path.push('%');
            path.push(char::from(HEX[usize::from(b >> 4)]));
            path.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    path
}

/// What is typed at the terminal after `prompt`, unseen (and, when `twice`, again to be the
/// same); from a pipe, its first line.
fn secret(prompt: &str, twice: bool) -> Result<String, String> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    use std::io::IsTerminal;
    let stdin = std::io::stdin();
    let line = || {
        let mut line = String::new();
        let read = stdin.read_line(&mut line).or_else(|e| fail(format!("stdin: {e}")));
        read.map(|_| line.trim().to_string())
    };
    let shown = stdin.is_terminal().then(|| tcgetattr(&stdin).ok()).flatten();
    let Some(shown) = shown else {
        return line();
    };
    // ponytail: an interrupt while it is typed leaves the terminal unseen (`stty echo`
    // brings it back); a signal handler, if anyone trips on it.
    let mut unseen = shown.clone();
    unseen.local_flags.remove(LocalFlags::ECHO);
    let typed = |prompt: &str| {
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{prompt}"));
        let _ = tcsetattr(&stdin, SetArg::TCSANOW, &unseen);
        let typed = line();
        let _ = tcsetattr(&stdin, SetArg::TCSANOW, &shown);
        eprintln!();
        typed
    };
    let first = typed(prompt)?;
    if !twice {
        return Ok(first);
    }
    let again = typed("Once more: ")?;
    if first != again {
        return fail("the two are not the same: nothing was done");
    }
    Ok(first)
}

/// Where the admin's passphrase comes from: the terminal, else one line of stdin, which no
/// line can give when stdin carries the input (`apply -f -`): then the manifest goes as a file.
#[derive(Debug, PartialEq)]
enum Source {
    Tty,
    Stdin,
    Refuse,
}

fn passphrase_source(tty_opens: bool, stdin_is_input: bool) -> Source {
    match (tty_opens, stdin_is_input) {
        (true, _) => Source::Tty,
        (false, false) => Source::Stdin,
        (false, true) => Source::Refuse,
    }
}

/// Set once a command reads its input from stdin (`apply -f -`, `volume put -`).
static STDIN_WAS_INPUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The admin's passphrase: typed at /dev/tty with echo off (twice, when `twice`), else one line
/// of stdin.
fn admin_passphrase(prompt: &str, twice: bool) -> Result<String, String> {
    use std::sync::atomic::Ordering;
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty");
    let source = passphrase_source(tty.is_ok(), STDIN_WAS_INPUT.load(Ordering::SeqCst));
    match source {
        Source::Tty => typed_on(&tty.expect("chosen only when /dev/tty opened"), prompt, twice),
        Source::Stdin => one_line(&mut std::io::stdin().lock()),
        Source::Refuse => fail(
            "the admin's passphrase is typed at a terminal, and stdin holds the manifest: give the manifest as a file (kith apply -f FILE)",
        ),
    }
}

/// What is typed on `tty` after `prompt`, unseen (and, when `twice`, again to be the same).
fn typed_on(tty: &std::fs::File, prompt: &str, twice: bool) -> Result<String, String> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    use std::io::{BufReader, Write};
    let shown = tcgetattr(tty).or_else(|e| fail(format!("/dev/tty: {e}")))?;
    let mut unseen = shown.clone();
    unseen.local_flags.remove(LocalFlags::ECHO);
    let mut out = tty;
    let mut input = BufReader::new(tty);
    let mut typed = |prompt: &str| {
        let _ = out.write_all(prompt.as_bytes()).and_then(|()| out.flush());
        let _ = tcsetattr(tty, SetArg::TCSANOW, &unseen);
        let typed = one_line(&mut input);
        let _ = tcsetattr(tty, SetArg::TCSANOW, &shown);
        let _ = out.write_all(b"\n");
        typed
    };
    let first = typed(prompt)?;
    if !twice {
        return Ok(first);
    }
    let again = typed("Once more: ")?;
    if first != again {
        return fail("the two are not the same: nothing was done");
    }
    Ok(first)
}

/// The next line of `input`, without its line end. Nothing to read (the end of input) is no
/// passphrase at all: it is refused, not taken for an empty one that would sign with a key anyone
/// can derive from the cluster id.
fn one_line(input: &mut impl std::io::BufRead) -> Result<String, String> {
    let mut line = String::new();
    let read = input
        .read_line(&mut line)
        .or_else(|e| fail(format!("reading the passphrase: {e}")))?;
    if read == 0 {
        return fail(NO_PASSPHRASE);
    }
    Ok(line.trim().to_string())
}

/// What is said when no passphrase was typed or read, or it was left empty. (A cluster whose key an
/// empty passphrase made takes an empty line, which is a line, not the end of the input.)
const NO_PASSPHRASE: &str = "no passphrase was given: type one, or give one line on stdin (an empty line, on a cluster whose key an empty passphrase made)";

/// kithd, open: its socket, or a node over TLS.
fn connect(kithd: &Kithd) -> Result<Wire, String> {
    // A kithd that accepts and then says nothing must not hang a script forever.
    Wire::connect(&kithd.route, Some(kithd.timeout)).map_err(|e| {
        let name = kithd.route.name();
        let older = match kithd.route {
            // Starting a daemon cannot fix an invalid socket path.
            Route::Socket(_) if e.kind() == std::io::ErrorKind::InvalidInput => {
                return format!("error: cannot reach kithd at {name}: {e}");
            }
            Route::Socket(_) => older_socket_hint(),
            _ => String::new(),
        };
        format!(
            "error: cannot reach kithd at {name}: {e}{older}\nStart kithd, or work on a store file with --store FILE."
        )
    })
}

/// Review 5: root's socket moved from `$XDG_RUNTIME_DIR/kith/kithd.sock` to `/run/kith/kithd.sock`, so a kithd
/// started before the move may still serve the old path. Named when it is there, with the way out.
fn older_socket_hint() -> String {
    let root = nix::unistd::getuid().is_root();
    match kith_api::previous_root_socket(root).filter(|old| old.exists()) {
        Some(old) => format!(
            "\nAn older kithd may still serve {}: restart it (root's socket moved), or give --socket {}",
            old.display(),
            old.display()
        ),
        None => String::new(),
    }
}

/// What a reply that is not a yes says: API errors are `{"error": "..."}`; anything else
/// (a malformed request) is plain text. It is a node's text, and goes to a terminal: as [`shown`], and a
/// line of it after the first is set in, so that none passes for one of kith's own.
fn refusal(body: &[u8]) -> String {
    let said = said_in(body);
    let lines: Vec<String> = said.trim_end().lines().map(shown).collect();
    lines.join("\n  ")
}

fn said_in(body: &[u8]) -> String {
    let message = serde_json::from_slice::<serde_json::Value>(body).ok();
    let message = message.as_ref().and_then(|m| m["error"].as_str()).map(String::from);
    message.unwrap_or_else(|| String::from_utf8_lossy(body).into_owned())
}

/// A chunked body from `from` into `to`: an error if it ends before it says it has.
fn unchunk(from: &mut impl std::io::BufRead, to: &mut dyn std::io::Write) -> std::io::Result<()> {
    loop {
        let mut line = String::new();
        from.read_line(&mut line)?;
        let size = line.trim().split(';').next().unwrap_or_default();
        let size = u64::from_str_radix(size, 16).map_err(|_| std::io::ErrorKind::UnexpectedEof)?;
        if size == 0 {
            return Ok(());
        }
        if std::io::copy(&mut (&mut *from).take(size), to)? != size {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        from.read_line(&mut line)?;
    }
}

/// Why a body sent as a stream (a volume's files put from stdin or a tar) cannot be sent to a
/// cluster that says `signing: required`: the digest the signature covers is not known until the
/// body is all sent, so it goes unsigned, and kithd refuses an unsigned change there. Stays so.
fn streamed_refusal(status: &serde_json::Value) -> Option<&'static str> {
    (status["signing"] == "required").then_some(
        "this cluster requires the admin's signature (spec.signing: required), and a volume's files \
         sent as a stream cannot be signed yet, so the put is refused: nothing was sent",
    )
}

/// Stage regular files beside the destination so a refused or short reply
/// leaves the previous file untouched. Pipes and devices take a stream directly.
fn blob_file(kithd: &Kithd, path: &str, output: &Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    let writing = |e| format!("error: writing {}: {e}", output.display());
    if let Ok(meta) = output.symlink_metadata() {
        let kind = meta.file_type();
        if kind.is_fifo() || kind.is_char_device() {
            let mut file = std::fs::File::options().write(true).open(output).map_err(writing)?;
            return carry(kithd, "GET", path, None, Some(&mut file)).map(drop);
        }
        if !kind.is_file() || meta.permissions().readonly() {
            return fail(format!("{} is not a writable regular file", output.display()));
        }
    }
    let draft = output.with_file_name(format!(".kith-blob-{}", std::process::id()));
    let mut file = std::fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&draft)
        .map_err(writing)?;
    let result =
        carry(kithd, "GET", path, None, Some(&mut file)).and_then(|_| std::fs::rename(&draft, output).map_err(writing));
    if result.is_err() {
        let _ = std::fs::remove_file(draft);
    }
    result
}

enum Upload<'a> {
    Blob(&'a mut std::fs::File),
    Volume(&'a mut dyn Read),
}

/// One request to kithd whose body (`from`, sent in chunks as it is read) or whose reply
/// (written to `to` as it comes) is too long to hold: a blob or a volume's files. The reply's body,
/// when it did not go to `to`. An error reading `from` ends the request unfinished, which
/// kithd takes as no request at all.
fn carry(
    kithd: &Kithd,
    method: &str,
    path: &str,
    upload: Option<Upload<'_>>,
    to: Option<&mut dyn std::io::Write>,
) -> Result<Vec<u8>, String> {
    use std::io::{BufRead, Write};
    // A streamed body cannot be signed before its digest is known. On a
    // signing cluster keep the existing signed upload for bounded blobs.
    let mut from: Option<&mut dyn Read> = None;
    if let Some(source) = upload {
        if matches!(kithd.route, Route::Socket(_)) {
            let status: serde_json::Value = request(kithd, "GET", "/v1/cluster", b"")?;
            if let Some(why) = streamed_refusal(&status) {
                let Upload::Blob(file) = source else {
                    return fail(why);
                };
                const LIMIT: u64 = 64 << 20;
                let large = "this cluster requires a signature. A signed blob put is limited to 64 MiB";
                let size = file.metadata().map_err(|e| e.to_string())?.len();
                if size > LIMIT {
                    return fail(large);
                }
                let mut bytes = Vec::with_capacity(size as usize);
                // A growing file or a pipe can give more than its reported size.
                file.take(LIMIT).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
                if file.read(&mut [0]).map_err(|e| e.to_string())? != 0 {
                    return fail(large);
                }
                return raw(kithd, method, path, &bytes);
            }
        }
        from = Some(match source {
            Upload::Volume(reader) => reader,
            Upload::Blob(file) => file,
        });
    }
    let asked = if from.is_none() {
        signed(kithd, method, path, b"")?
    } else {
        None
    };
    let signed = match asked {
        Some(header) => format!("{}: {header}\r\n", signing::SIGNED),
        None => String::new(),
    };
    let mut stream = connect(kithd)?;
    let framing = if from.is_some() {
        "Transfer-Encoding: chunked\r\n"
    } else {
        ""
    };
    let head = format!("{method} {path} HTTP/1.1\r\nHost: kithd\r\nConnection: close\r\n{framing}{signed}\r\n");
    let mut sent = stream.write_all(head.as_bytes());
    if let Some(from) = from {
        let mut chunk = vec![0; 64 << 10];
        // (Until the chunk of no bytes, which says that was all. kithd may refuse before
        // it has read everything: its reply still says why.)
        while sent.is_ok() {
            let n = from
                .read(&mut chunk)
                .or_else(|e| fail(format!("reading what to send: {e}")))?;
            sent = write!(stream, "{n:x}\r\n").and_then(|()| stream.write_all(&chunk[..n]));
            sent = sent.and_then(|()| stream.write_all(b"\r\n"));
            if n == 0 {
                break;
            }
        }
    }
    let mut reply = std::io::BufReader::new(stream);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reply.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line.to_ascii_lowercase());
    }
    if head.is_empty() {
        let why = sent
            .err()
            .map_or("kithd sent no reply".to_string(), |e| format!("talking to kithd: {e}"));
        return fail(why);
    }
    let ok = head.split(' ').nth(1).is_some_and(|status| status.starts_with('2'));
    let length = head.lines().find_map(|line| line.strip_prefix("content-length:"));
    let length = length.and_then(|length| length.trim().parse::<u64>().ok());
    let mut body = Vec::new();
    let out: &mut dyn Write = match to {
        Some(to) if ok => to,
        _ => &mut body,
    };
    let read = match length {
        _ if head.contains("transfer-encoding: chunked") => unchunk(&mut reply, out),
        Some(length) => std::io::copy(&mut (&mut reply).take(length), out).and_then(|read| {
            let all = read == length;
            all.then_some(()).ok_or(std::io::ErrorKind::UnexpectedEof.into())
        }),
        None => std::io::copy(&mut reply, out).map(drop),
    };
    match read {
        _ if !ok => fail(refusal(&body)),
        Err(e) => fail(format!("kithd's reply was cut short: {e}")),
        Ok(()) => Ok(body),
    }
}

/// The machine's own tar, at work in `dir` on a tar it reads or writes as `mode` says.
// ponytail: kith has no tar of its own (its size); a machine with none gives - as PATH
// and pipes one.
fn tar(mode: &str, dir: &Path) -> std::process::Command {
    let mut tar = std::process::Command::new("tar");
    tar.arg(mode).arg("-").arg("-C").arg(dir);
    tar
}

/// What a program writes, which ends in an error if the program does.
struct Piped(std::process::Child, std::process::ChildStdout);

impl Read for Piped {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.1.read(buf)?;
        if n == 0 && !self.0.wait()?.success() {
            return Err(std::io::Error::other("tar did not read all of it (it says why above)"));
        }
        Ok(n)
    }
}

/// What `kith node drain` says before it changes anything: one line per copy kithd's plan
/// (`GET /v1/drain/NAME`) puts on the node, and what happens to it.
fn drain_text(name: &str, plan: &[serde_json::Value]) -> Vec<String> {
    if plan.is_empty() {
        return vec![format!("nothing runs on {name}: nothing moves")];
    }
    plan.iter()
        .map(|line| {
            let key = line["key"].as_str().unwrap_or_default();
            let who = match line["replica"].as_str() {
                Some(replica) => format!("{key}#{replica}"),
                None => key.to_string(),
            };
            let why = line["why"].as_str().unwrap_or_default();
            let if_lost = line["if_lost"].as_str().unwrap_or_default();
            match line["outcome"].as_str().unwrap_or_default() {
                "moves" => format!("  {who} moves to {}", line["to"].as_str().unwrap_or_default()),
                "stays" => format!("  {who} stays on {name}: {why}; if {name} is lost, {if_lost}"),
                "removed" => format!("  {who} comes off {name}: {why}; {if_lost}"),
                "unplaced" => format!("  {who} cannot be placed on any node: {why}"),
                // A word a newer kithd says: shown as it is, not as one of the above.
                other => format!("  {who}: {other}: {why}"),
            }
        })
        .collect()
}

/// Only the operation and Node the user named can be signed. The two
/// numbers from the plan are preconditions, never a spec to write back.
fn drain_change(kithd: &Kithd, name: &str, step: &str, dry_run: bool) -> Result<(), String> {
    use kith_api::DrainPlan;
    kith_api::check_name(name).or_else(fail)?;
    let route = format!("/v1/drain/{name}");
    let status = if dry_run {
        serde_json::Value::Null
    } else {
        signing_status(kithd)?
    };
    let guarded = status["signing"] == "required" || status["unsure"] == true;
    let mut path = format!("{route}?do={step}");
    // An open cluster can allow an undrain to someone without Get.
    if guarded || step == "drain" {
        let get = if guarded { format!("{route}?for={step}") } else { route };
        let plan = match request(kithd, "GET", &get, b"")? {
            DrainPlan::At { plan, version } if guarded => {
                let kith_api::DrainVersion { revision, born } = version;
                path.push_str(&format!("&revision={revision}&born={born}"));
                if kith_api::drain_request(&path).is_none() {
                    return fail("kithd gave an invalid Node version");
                }
                println!("{step} Node/{name} at revision {revision}, creation entry {born}");
                plan
            }
            DrainPlan::Lines(plan) if !guarded => plan,
            _ => return fail("a signed drain needs a Node version from kithd. Update every member to store format 10"),
        };
        if step == "drain" {
            for line in drain_text(name, &plan) {
                println!("{line}");
            }
        }
    }
    if dry_run {
        println!("dry run: nothing changed");
        return Ok(());
    }
    let signature = if guarded {
        signature_for(kithd, "POST", &path, b"", &status, false)?
    } else {
        None
    };
    let (_, reply) = exchange(kithd, "POST", &path, b"", signature, None).map_err(|(_, why)| why)?;
    serde_json::from_slice::<serde_json::Value>(&reply)
        .map(drop)
        .or_else(|e| fail(format!("reading kithd's reply: {e}")))
}

/// One HTTP request to kithd over its unix socket.
// ponytail: HTTP/1.1 by hand keeps an HTTP client and an async runtime out of the CLI
// (the size and RSS budgets). It relies on `Connection: close` and kithd never
// chunking these replies; swap in a client library when the API goes over the network.
fn request<T: serde::de::DeserializeOwned>(kithd: &Kithd, method: &str, path: &str, body: &[u8]) -> Result<T, String> {
    let reply = raw(kithd, method, path, body)?;
    serde_json::from_slice(&reply).or_else(|e| fail(format!("reading kithd's reply: {e}")))
}

/// The passphrase typed for this run's signed writes: asked for once, when the first is signed.
static PASSPHRASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Set by a long-running verb (`docker serve`) once it serves: a request thread never prompts.
static NO_PROMPT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// For a verb that serves: where kithd needs the admin's signature, ask for the passphrase now,
/// once, before the first request (never in a request thread), and derive the key. A passphrase
/// that comes out empty (no terminal, nothing on stdin) is refused here with a clear message. Whether
/// what it serves is signed. Over `--server` nothing is: a Docker client's start, stop or removal
/// writes back what the node said was there, and there is nobody to show that to ([`agree`]).
#[cfg(feature = "docker")]
fn sign_before_serving(backend: &Backend) -> Result<bool, String> {
    let mut signs = false;
    if let Backend::Daemon(kithd) = backend {
        // (A kithd that is not up yet is no reason not to serve: its calls fail as they come.)
        match signing_status(kithd) {
            Err(e) => eprintln!("kith: kithd does not answer yet ({e}): serving; calls fail until it does"),
            Ok(status) if matches!(kithd.route, Route::Node { .. }) => {
                if status["signing"] == "required" {
                    eprintln!("kith: only reads are served: {SERVES_READS}");
                }
            }
            Ok(status) => {
                signs = status["signing"] == "required";
                if let Err(e) = signed(kithd, "POST", "/v1/apply", b"") {
                    // (`fail` puts its `error: ` in front of what it is given: the same text, as `signed` says it.)
                    return fail(if e == format!("error: {NO_PASSPHRASE}") {
                        "this cluster requires the admin's signature (spec.signing: required): give the passphrase at a terminal or as one line on stdin, as kith docker serve asks for it once, before it serves".to_string()
                    } else {
                        e
                    });
                }
            }
        }
    }
    NO_PROMPT.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(signs)
}

/// Why `kith docker serve --server` changes nothing under `signing: required`.
#[cfg(feature = "docker")]
const SERVES_READS: &str = "this cluster requires the admin's signature on a change (spec.signing: required), and kith docker serve \
     signs none over --server. Run it on a node for that";

/// The Cluster's `spec.adminKey` as kithd holds it, if it holds one.
fn stored_admin_key(kithd: &Kithd) -> Result<Option<String>, String> {
    let clusters: Vec<serde_json::Value> = request(kithd, "GET", "/v1/resources?kind=Cluster", b"")?;
    Ok(clusters
        .iter()
        .find_map(|one| one["spec"]["adminKey"].as_str().map(String::from)))
}

/// Says, on stderr, that the cluster's admin key was made of an empty passphrase: anyone can derive
/// that key from the cluster id, so its owner should replace it (`kith admin key`). Shown wherever the
/// cluster's status is, whether or not its writes are signed.
fn warn_if_empty_admin_key(kithd: &Kithd, cluster: &str) {
    let stored = stored_admin_key(kithd).ok().flatten();
    if made_of_empty(stored.as_deref(), cluster) {
        eprintln!(
            "kith: this cluster's admin key was made from an empty passphrase: anyone can derive it from the \
             cluster id. Its owner should set a real one (kith admin key)"
        );
    }
}

/// Whether `stored` is the admin key an empty passphrase makes for `cluster`: what `kith admin key`
/// could set before it refused an empty passphrase.
fn made_of_empty(stored: Option<&str>, cluster: &str) -> bool {
    stored == Some(signing::public(&signing::key("", cluster)).as_str())
}

/// The admin's key from it, for the cluster kithd named: one cluster per run.
static KEY: std::sync::OnceLock<ring::signature::Ed25519KeyPair> = std::sync::OnceLock::new();

/// Whether a request to a node over TLS is signed where the cluster says `signing: required`: what kithd
/// takes the admin's signature with there ([`kith_api::signed_over_tls`]), but for a dry run, and for a
/// restore only once kithd refused it unsigned ([`raw_status`]). All else is asked by the Roles of the
/// Identity whose certificate this is:
/// - a read, a dry run and `kith run` write no spec, and the certificate says who asks;
/// - a volume's files, a blob, a disk, netboot, a token and `backup now` are the node's to write;
/// - drain and undrain sign the typed name and operation, never the plan the node returned;
/// - a peer, a lock and duress write a spec that no entry carries a person's signature for:
///   signed or not, at the socket too, the cluster refuses them under `required`;
/// - an Identity's certificate, the CA's, the node's status and a volume's move are the socket's alone.
fn signed_over_tls(method: &str, path: &str) -> bool {
    kith_api::signed_over_tls(method, path) && path != "/v1/apply?dryRun=true"
}

fn is_restore(path: &str) -> bool {
    path.starts_with("/v1/backups/") && kith_api::signed_over_tls("POST", path)
}

/// Set where a node over TLS was asked whether to sign, and is of a kithd that does not know.
static OLDER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// What kithd says of its cluster's id (`clusterId`) and of whether changes are signed (`signing`). A
/// node over TLS says those alone, and `required` only once a change that is not signed is refused. Its
/// id is not taken from it: the passphrase is stretched with the id, so a taken node is not to choose
/// one. It is that of the CA the node's certificate was just checked against, and a node that says
/// another is refused. `unsure`: the node says it is not `current` (it came back, and has not caught
/// up), so that it knows of no signing may be old.
fn signing_status(kithd: &Kithd) -> Result<serde_json::Value, String> {
    let Route::Node { server, identity } = &kithd.route else {
        return request(kithd, "GET", "/v1/cluster", b"");
    };
    let status: serde_json::Value = match raw_status(kithd, "GET", "/v1/signing", b"") {
        Ok((_, said)) => serde_json::from_slice(&said).or_else(|e| fail(format!("reading kithd's reply: {e}")))?,
        // (A kithd from before this route checks no signature here: it is asked as it always was.)
        Err((403 | 404, _)) => {
            OLDER.store(true, std::sync::atomic::Ordering::SeqCst);
            return Ok(serde_json::json!({}));
        }
        Err((_, why)) => return Err(why),
    };
    let own = wire::cluster_id(identity).or_else(fail)?;
    if status["clusterId"].as_str().is_some_and(|said| said != own) {
        return fail(format!(
            "{server} says it is of another cluster than {}: nothing is signed for it. Ask another node, and look at that one",
            identity.join("ca.crt").display()
        ));
    }
    let required = status["signing"] == "required" && status["bareRefused"] != false;
    let signing = if required { "required" } else { "open" };
    let unsure = !required && status["current"] == false;
    Ok(serde_json::json!({ "clusterId": own, "signing": signing, "unsure": unsure }))
}

/// Is there a terminal to show something at, and to be answered at?
fn at_a_terminal() -> bool {
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty");
    tty.is_ok()
}

/// Shows `what`, a change made of what the node `server` answered, whole, and has the user say yes at the
/// terminal before it is signed as the admin's. A Secret's values are not in it, and it says so: `show`
/// has them printed (`whole`), and asks again. With no terminal nobody has seen it: refused.
fn agree(server: &str, what: &Shown, whole: impl Fn() -> Result<Shown, String>) -> Result<(), String> {
    use std::io::Write;
    #[cfg(feature = "docker")]
    if NO_PROMPT.load(std::sync::atomic::Ordering::SeqCst) {
        return fail(SERVES_READS);
    }
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty");
    let Ok(mut tty) = tty else {
        return fail(format!(
            "this change is made of what {server} answered, and a node that was taken answers what it likes: it is \
             signed only once you have seen it, at a terminal. Nothing was sent. Run this at a terminal, or on a \
             node; in a script, write the change to a file and `kith apply -f` it"
        ));
    };
    let mut say = |text: &str| {
        let said = tty.write_all(text.as_bytes());
        said.or_else(|e| fail(format!("/dev/tty: {e}")))
    };
    let ask = |what: &Shown| match what.secrets {
        0 => format!(
            "\n{}\nSign it, all {} lines above? (yes or no) ",
            what.text,
            what.text.lines().count()
        ),
        n => format!(
            "\n{}\n{n} values of this Secret came from node {server} and are not shown. Type show to print them, or yes \
             to sign them as they are. ",
            what.text
        ),
    };
    say(&format!(
        "This is what will be signed as the admin's. It is made of what {server} answered: read it.\n"
    ))?;
    say(&ask(what))?;
    let answers = std::fs::File::open("/dev/tty").or_else(|e| fail(format!("/dev/tty: {e}")))?;
    let mut answers = std::io::BufReader::new(answers);
    let mut answer = one_line(&mut answers);
    if what.secrets > 0 && answer.as_deref() == Ok("show") {
        say(&ask(&whole()?))?;
        answer = one_line(&mut answers);
    }
    match answer.as_deref() {
        Ok("yes") => Ok(()),
        _ => fail("not signed: nothing was sent"),
    }
}

/// The values of this command that no node had a word in, each with where it is from: `your FILE` (a
/// module's bytes), or that kith made it. [`change_text`] says so of them, and shortens no others.
static OWN_VALUES: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

/// Says that `value`, about to be sent, is from `whence` (as [`OWN_VALUES`] has it) and not from a node.
fn own_value(value: &str, whence: String) {
    let mut own = OWN_VALUES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    own.push((value.to_string(), whence));
}

/// The most text a person is asked to read before a yes: past it a node could hide what it likes in the
/// middle of it.
const READABLE: usize = 64 << 10;

/// A change as [`agree`] shows it.
struct Shown {
    text: String,
    /// How many values of a Secret in it came from the node, and are said by their length and SHA-256.
    secrets: usize,
}

/// `method path` with `body` as [`agree`] shows it: each resource whole, as it is sent, and nothing of
/// the node's left out. A string over 4 KiB is where it stands only as its length, and whole after the
/// rest, by its path. The values of a Secret alone are not put on a terminal unasked: each is said by its
/// name, length and SHA-256, and that it came from the node, unless `bare`. `was` is the Secret as the
/// node's history has it last. More than [`READABLE`] of it all is not shown to be agreed to, but refused.
fn change_text(
    method: &str,
    path: &str,
    body: &[u8],
    bare: bool,
    was: impl Fn(&str) -> Option<Resource>,
) -> Result<Shown, String> {
    use serde_json::Value;
    let print = |text: &str| format!("{} bytes, SHA-256 {}", text.len(), signing::sha256(text.as_bytes()));
    /// Takes the long strings out of `value`, which is at `at`, into `long`.
    fn part(value: &mut Value, at: &str, short: &dyn Fn(&str) -> Option<String>, long: &mut Vec<(String, String)>) {
        match value {
            Value::String(text) if text.len() > 4096 => match short(text) {
                Some(said) => *text = said,
                None => {
                    let said = format!("({} bytes: whole below, as {at})", text.len());
                    long.push((at.to_string(), std::mem::replace(text, said)));
                }
            },
            Value::Array(all) => {
                for (n, value) in all.iter_mut().enumerate() {
                    part(value, &format!("{at}[{n}]"), short, long);
                }
            }
            Value::Object(all) => {
                for (name, value) in all {
                    part(value, &format!("{at}.{name}"), short, long);
                }
            }
            _ => {}
        }
    }
    let own = OWN_VALUES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let short = |text: &str| {
        let (_, whence) = own.iter().find(|(own, _)| own == text)?;
        Some(format!("({}, from {whence})", print(text)))
    };
    let (mut long, mut keys, mut secrets) = (Vec::new(), Vec::new(), 0);
    let mut texts = vec![format!("{method} {path}")];
    // (A body that is not read is not shown, and so not agreed to.)
    let resources: Vec<Resource> = match body {
        b"" => Vec::new(),
        body => serde_json::from_slice(body).or_else(fail)?,
    };
    for resource in resources {
        let key = resource.key();
        let mut value = serde_json::to_value(&resource).or_else(fail)?;
        if resource.kind == "Secret" && !bare {
            let was = was(&key);
            for part in ["data", "stringData"] {
                let Some(entries) = value["spec"][part].as_object_mut() else {
                    continue;
                };
                for (name, entry) in entries {
                    let text = entry.as_str().map_or_else(|| entry.to_string(), String::from);
                    if let Some(said) = short(&text) {
                        *entry = said.into();
                        continue;
                    }
                    secrets += 1;
                    let known = was.as_ref().and_then(|was| {
                        let then = &was.spec[part][name];
                        let revision = was.metadata.revision?;
                        let how = match then {
                            Value::Null => "is not in",
                            then if then == &*entry => "is the same in",
                            _ => "differs from",
                        };
                        Some(format!("; it {how} revision {revision}, as the node tells it"))
                    });
                    *entry = format!("({}, from the node{})", print(&text), known.unwrap_or_default()).into();
                }
            }
        }
        part(&mut value, &key, &short, &mut long);
        texts.push(serde_json::to_string_pretty(&value).or_else(fail)?);
        keys.push(key);
    }
    for (at, whole) in &long {
        texts.push(format!("\n{at}, {} bytes:", whole.len()));
        texts.push(serde_json::to_string(whole).or_else(fail)?);
    }
    // (JSON writes a line break in a value as two characters: each line here is one of its own.)
    let lines = texts.iter().flat_map(|text| text.lines()).map(escaped);
    let text: String = lines.map(|line| line + "\n").collect();
    if text.len() > READABLE {
        let key = keys.first().map_or(String::new(), |key| escaped(key));
        return fail(format!(
            "what this would sign was read from the node, and is {} KiB: too much to be read before a yes, so it is not \
             signed. Nothing was sent. Save it (kith get {key} -o yaml > FILE), read and change it there, and \
             kith apply -f FILE",
            text.len().div_ceil(1024)
        ));
    }
    Ok(Shown { text, secrets })
}

/// `text` for a terminal with nothing left out: a character that would move or hide text (see [`shown`])
/// is written as its number.
fn escaped(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for c in text.chars() {
        match c.is_control() || is_format(c) {
            true => line.extend(c.escape_unicode()),
            false => line.push(c),
        }
    }
    line
}

/// In kithd's refusal of a change of who signs that the admin's key did not sign (`access_sign::guard`).
const ADMINS_ALONE: &str = "changed only by a write the admin signed";

/// What a refusal of a signature, or for want of one, leaves the user to look at.
/// `there`: the read carried a signature for the node the unit runs on ([`output`]).
fn refusal_hint(kithd: &Kithd, signed: bool, there: bool, why: &str) -> String {
    if there && refused_there(why) {
        let called = match &kithd.route {
            Route::Node { server, .. } => server.to_string(),
            Route::Socket(_) => "this node".into(),
        };
        return format!(
            "\nThe admin's signature for that node went with it, and {called} did not say it was wrong: its kithd may \
             be older than that signature, and passed the read on without it. Update it, or call the node the unit runs on"
        );
    }
    let signed = signed || there;
    let Route::Node { server, .. } = &kithd.route else {
        return signature_hint(why).into();
    };
    match signed {
        true => signature_hint(why).into(),
        // (Refused as unsigned, here or by the leader it was passed to, or for want of a Role where the
        // admin's signature would have done.)
        false
            if why.contains("is refused under spec.signing: required")
                || why.contains("an unsigned caller passed on by node")
                || (OLDER.load(std::sync::atomic::Ordering::SeqCst)
                    && (why.contains("no Role bound to it") || why.contains(ADMINS_ALONE))) =>
        {
            format!(
                "\n{server} did not ask for the admin's signature, which this needs. It may only be behind: ask another \
                 control node. If {server} goes on so, its kithd is older than signing over --server: update it"
            )
        }
        false => String::new(),
    }
}

fn signature_hint(why: &str) -> &'static str {
    if why.contains("the signature is not local socket's over this request") {
        "\nIs the passphrase right? It is not the one this cluster's admin key was made of"
    } else if why.contains("the signature expired") || why.contains("the signature lasts past this node's clock") {
        "\nCheck this machine's clock: a signature says when it was made, and holds for five minutes"
    } else if why.contains(ADMINS_ALONE) {
        "\nIt was signed, and an open cluster takes a signature that does not hold as none. Is the passphrase right? \
         A cluster with no admin's key yet gets one with `kith admin key`"
    } else {
        ""
    }
}

/// What a rollback of a Cluster (`path`) goes back to, as kithd's history has it: its name, and its spec
/// then (none: the history does not show that revision). None: it is no such request.
fn rolled_back_to(kithd: &Kithd, path: &str) -> Option<(String, Option<serde_json::Value>)> {
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let (kind, name) = route.strip_prefix("/v1/rollback/")?.split_once('/')?;
    if !kind.eq_ignore_ascii_case("Cluster") {
        return None;
    }
    let history: Vec<Revision> = request(kithd, "GET", &format!("/v1/history/Cluster/{name}"), b"").unwrap_or_default();
    let to = query.strip_prefix("to=").and_then(|to| to.parse().ok());
    let was = history.into_iter().find(|was| was.resource.metadata.revision == to);
    Some((name.to_string(), was.map(|was| was.resource.spec)))
}

/// What a rollback of a Cluster (`path`) does to who signs, to be said before it is signed: the user
/// typed a number, and what it stands for is the word of the node asked.
fn rollback_says(kithd: &Kithd, path: &str) -> Option<String> {
    let (name, was) = rolled_back_to(kithd, path)?;
    let teller = match &kithd.route {
        Route::Node { server, .. } => server.to_string(),
        Route::Socket(_) => "kithd".into(),
    };
    let now = request::<Resource>(kithd, "GET", &format!("/v1/resources/Cluster/{name}"), b"");
    let (Some(was), Ok(now)) = (was, now) else {
        return Some(format!(
            "{teller} does not show what this rollback of Cluster/{name} does to its adminKey and its signing"
        ));
    };
    let part = |field: &str, none: &str| {
        let [was, now] = [&was, &now.spec].map(|spec| shown(spec[field].as_str().unwrap_or(none)));
        match was == now {
            true => format!("spec.{field} stays {now}"),
            false => format!("spec.{field} becomes {was} (now {now})"),
        }
    };
    let (key, signing) = (part("adminKey", "unset"), part("signing", "open"));
    Some(format!(
        "this rollback of Cluster/{name}, as {teller} tells it: {key}; {signing}"
    ))
}

/// Whether a change to a cluster that is open has to be signed all the same, as kithd asks it
/// (`access_sign::guard`): the admin's key, once there is one, and `spec.signing` change only by the
/// admin's word. The keys that may sign it; none where the node is `unsure` and knows of none. `None`: it
/// goes unsigned, also where not all of it can be seen here: kithd then says whether it has to be signed
/// ([`raw_status`]).
fn changes_who_signs(
    kithd: &Kithd,
    unsure: bool,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Option<Vec<String>>, String> {
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let is_cluster = |kind: &str| kind.eq_ignore_ascii_case("Cluster");
    let named = |route: Option<&str>| {
        let (kind, name) = route?.split_once('/')?;
        is_cluster(kind).then(|| name.to_string())
    };
    // Each Cluster the change touches, and its spec after it (none: deleted).
    let after: Vec<(String, Option<Value>)> = match method {
        "POST" if route == "/v1/apply" && query != "dryRun=true" => {
            let all: Vec<Value> = serde_json::from_slice(body).unwrap_or_default();
            let clusters = all.into_iter().filter(|r| r["kind"].as_str().is_some_and(is_cluster));
            clusters
                .map(|r| {
                    let name = r["metadata"]["name"].as_str().unwrap_or_default();
                    (name.to_string(), Some(r["spec"].clone()))
                })
                .collect()
        }
        "POST" => rolled_back_to(kithd, path)
            .and_then(|(name, was)| Some((name, Some(was?))))
            .into_iter()
            .collect(),
        "DELETE" => named(route.strip_prefix("/v1/resources/"))
            .map(|name| (name, None))
            .into_iter()
            .collect(),
        _ => Vec::new(),
    };
    if after.is_empty() {
        return Ok(None);
    }
    let Ok(clusters) = request::<Vec<Resource>>(kithd, "GET", "/v1/resources?kind=Cluster", b"") else {
        return Ok(None);
    };
    let mut specs: BTreeMap<String, Value> = clusters.into_iter().map(|c| (c.metadata.name, c.spec)).collect();
    // (An Identity is shown the Clusters its Roles name, and a list without this one may be without its key.)
    let over_tls = matches!(kithd.route, Route::Node { .. });
    if over_tls && after.iter().any(|(name, _)| !specs.contains_key(name)) {
        return Ok(None);
    }
    let who = |specs: &BTreeMap<String, Value>| {
        let keys = specs.values().filter_map(|spec| spec["adminKey"].as_str());
        let keys: BTreeSet<String> = keys.map(String::from).collect();
        (keys, specs.values().any(|spec| spec["signing"] == "required"))
    };
    let (keys, required) = who(&specs);
    for (name, spec) in after {
        match spec {
            Some(spec) => specs.insert(name, spec),
            None => specs.remove(&name),
        };
    }
    let (keys_after, required_after) = who(&specs);
    if required == required_after && (keys.is_empty() || keys == keys_after) {
        return Ok(None);
    }
    if keys.is_empty() && !unsure {
        let none = match over_tls {
            true => "no admin's key is visible to this identity",
            false => "this cluster has no admin's key yet",
        };
        return fail(format!(
            "spec.signing is changed only by a write the admin signed, and {none}: set one with `kith admin key`, \
             then do this again. Nothing was sent"
        ));
    }
    Ok(Some(keys.into_iter().collect()))
}

/// The signature a request carries where the cluster says `signing: required`, or is open and the
/// change is one of who signs ([`changes_who_signs`]). None for any other change to an open cluster, or
/// a read of the node's own: kithd reads those as its own. At kithd's socket a read
/// another node may pass on is signed: the logs and a volume's files (kithd's and this crate's
/// `passed_on`, kith-api). Over TLS, what [`signed_over_tls`] says. Its key is the passphrase's, salted
/// with the cluster's id ([`signing_status`]).
fn signed(kithd: &Kithd, method: &str, path: &str, body: &[u8]) -> Result<Option<String>, String> {
    signed_after(kithd, method, path, body, false)
}

/// [`signed`]; `refused`: kithd was sent it unsigned, and said it takes it signed alone.
fn signed_after(kithd: &Kithd, method: &str, path: &str, body: &[u8], refused: bool) -> Result<Option<String>, String> {
    let asked_for = match kithd.route {
        Route::Socket(_) => !matches!(method, "GET" | "HEAD") || kith_api::passed_on(method, path),
        Route::Node { .. } => signed_over_tls(method, path),
    };
    if !asked_for {
        return Ok(None);
    }
    signature_for(kithd, method, path, body, &signing_status(kithd)?, refused)
}

fn signature_for(
    kithd: &Kithd,
    method: &str,
    path: &str,
    body: &[u8],
    status: &serde_json::Value,
    refused: bool,
) -> Result<Option<String>, String> {
    // (A kithd too old to be asked looks at no signature here: it decides, as it always did.)
    if OLDER.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(None);
    }
    // Over TLS even an open cluster requires an admin signature on a
    // voter backup. The node and the recipient were both supplied by the user.
    // (A copy of the CA is given on the signature alone, at the local socket and where signing is open too.)
    let backup =
        matches!(kithd.route, Route::Node { .. }) && kith_api::store_copy(path) || kith_api::ca_copy(path).is_some();
    let mut unsure = status["unsure"] == true && !refused && !backup;
    let mut signers = Vec::new();
    if status["signing"] != "required" && !refused && !backup {
        match changes_who_signs(kithd, unsure, method, path, body)? {
            Some(keys) => (signers, unsure) = (keys, false),
            // (Where the node cannot say, a passphrase at hand signs, and with none kithd decides.)
            None if unsure => {}
            None => return Ok(None),
        }
    }
    let Some(cluster) = status["clusterId"].as_str() else {
        return fail("kithd gave no cluster id to sign with: update kithd");
    };
    if let Route::Node { server, .. } = &kithd.route
        && !kithd.typed
    {
        // (Nobody is there to be shown it: it goes unsigned, as to an open cluster, and kithd decides.)
        if unsure && !at_a_terminal() {
            return Ok(None);
        }
        // (What the Secret was is the same node's word, and is said to be.)
        let was = |key: &str| {
            let all: Vec<Revision> =
                request(kithd, "GET", &format!("/v1/history/{}", escape(key)), b"").unwrap_or_default();
            let last = all.into_iter().max_by_key(|was| was.resource.metadata.revision);
            last.map(|was| was.resource).filter(|was| was.key() == key)
        };
        let show = |bare| change_text(method, path, body, bare, was);
        agree(server, &show(false)?, || show(true))?;
    }
    if let Some(said) = rollback_says(kithd, path) {
        eprintln!("kith: {said}");
    }
    let Some(key) = admins_key(kithd, cluster, unsure)? else {
        return Ok(None);
    };
    // (An open cluster takes a signature that does not hold as none, and would say only that there was none.)
    if !signers.is_empty() && !signers.contains(&signing::public(key)) {
        return fail("the passphrase given is not the one this cluster's admin key was made of: nothing was sent");
    }
    let asked = signing::Request { method, path, body };
    // "*": this node is the one it is sent to, and a node passes it on only to where it belongs.
    signature(key, cluster, "*", &asked).map(Some)
}

/// `asked`, signed as the admin's for the node `target`.
fn signature(
    key: &ring::signature::Ed25519KeyPair,
    cluster: &str,
    target: &str,
    asked: &signing::Request,
) -> Result<String, String> {
    let expires = kith_api::store::now() + 300;
    Ok(signing::header(
        key,
        cluster,
        target,
        asked,
        expires,
        &signing::nonce()?,
    ))
}

/// The admin's key for `cluster`, of the passphrase given for this run. None: it is `unsure` that one is
/// needed, and there is none at hand.
fn admins_key(
    kithd: &Kithd,
    cluster: &str,
    unsure: bool,
) -> Result<Option<&'static ring::signature::Ed25519KeyPair>, String> {
    // (The key is derived once per run: PBKDF2 at 600000 rounds is the slow part, and a follow polls.)
    let key = match KEY.get() {
        Some(key) => key,
        None => {
            if PASSPHRASE.get().is_none() {
                if NO_PROMPT.load(std::sync::atomic::Ordering::SeqCst) {
                    return fail(
                        "this cluster began requiring the admin's signature after kith docker serve started: restart it",
                    );
                }
                let typed = match admin_passphrase("The admin's passphrase, which signs this change: ", false) {
                    Ok(typed) if unsure && typed.is_empty() => return Ok(None),
                    Err(_) if unsure => return Ok(None),
                    typed => typed?,
                };
                // (An empty one signs only a cluster whose key an older kith made of it, so that cluster keeps
                // its writes until its owner sets a real key. `kith admin key` makes no new empty one.)
                if typed.is_empty() && !made_of_empty(stored_admin_key(kithd)?.as_deref(), cluster) {
                    return fail(NO_PASSPHRASE);
                }
                if typed.is_empty() {
                    eprintln!(
                        "kith: the admin's key of this cluster was made from an empty passphrase: its writes are signed \
                         with that, until its owner sets a real key (kith admin key)"
                    );
                }
                let _ = PASSPHRASE.set(typed);
            }
            KEY.get_or_init(|| signing::key(PASSPHRASE.get().map_or("", String::as_str), cluster))
        }
    };
    Ok(Some(key))
}

/// Does `why` say that the node a read was passed on to refused it (kithd's `passed_on_answer`)?
fn refused_there(why: &str) -> bool {
    why.contains("asking node ") && why.contains("403 Forbidden")
}

/// A unit's output (`path`, of the resource `key`), from whichever node it runs on. Under `signing:
/// required` that node takes nobody's word for who asks but the admin's signature, made for it: it is
/// asked for once the node called was refused there. That node is told by the node called, which may lie:
/// the signature is for one read, of what the user named, and good at one node.
fn output(kithd: &Kithd, path: &str, key: &str) -> Result<(u16, Vec<u8>), (u16, String)> {
    /// The node the last output came from: a follow asks again and again.
    static LAST: std::sync::Mutex<Option<(String, String)>> = std::sync::Mutex::new(None);
    let last = || LAST.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let ask = |there: Option<String>| {
        let own = signed(kithd, "GET", path, b"").map_err(|e| (0, e))?;
        exchange(kithd, "GET", path, b"", own, there)
    };
    let there = |node: &str| -> Result<Option<String>, String> {
        let status = signing_status(kithd)?;
        let Some(cluster) = status["clusterId"].as_str().filter(|_| status["signing"] == "required") else {
            return Ok(None);
        };
        let Some(admin) = admins_key(kithd, cluster, false)? else {
            return Ok(None);
        };
        let path = kith_api::logs_there(path);
        let (method, body) = ("GET", &b""[..]);
        signature(
            admin,
            cluster,
            node,
            &signing::Request {
                method,
                path: &path,
                body,
            },
        )
        .map(Some)
    };
    let known = last().clone().filter(|(of, _)| of == key);
    if let Some((_, node)) = known
        && let Ok(Some(header)) = there(&node)
        && let Ok(done) = ask(Some(header))
    {
        return Ok(done);
    }
    let (code, why) = match ask(None) {
        // (Where that node is down, or fails, no signature helps.)
        Err((code, why)) if refused_there(&why) => (code, why),
        done => return done,
    };
    let replica = match path.split_once("?replica=") {
        Some((_, rest)) if !key.starts_with("Job/") => rest.split('&').next().unwrap_or("0"),
        _ => "0",
    };
    let resource = request::<serde_json::Value>(kithd, "GET", &format!("/v1/resources/{key}"), b"");
    let resource = resource.unwrap_or_default();
    let node = resource["status"]["nodes"][replica].as_str();
    // (A name alone: a signature for `*` would be one for every node.)
    let Some(node) = node.filter(|node| kith_api::check_name(node).is_ok()) else {
        return Err((code, why));
    };
    match there(node) {
        Ok(None) => Err((code, why)),
        Ok(header) => {
            let done = ask(header)?;
            *last() = Some((key.into(), node.into()));
            Ok(done)
        }
        Err(e) => {
            let e = e.trim_start_matches("error: ");
            Err((
                code,
                format!("{why}\nIt runs on {node}, which gives it for the admin's signature alone, but {e}"),
            ))
        }
    }
}

/// The same, the reply's body as it came.
fn raw(kithd: &Kithd, method: &str, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    raw_status(kithd, method, path, body)
        .map(|(_, reply)| reply)
        .map_err(|(_, why)| why)
}

/// The same, with kithd's status: the reply's status and body, or a refusal's status (0 when
/// kithd was not reached) and why.
fn raw_status(kithd: &Kithd, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), (u16, String)> {
    if let Some(key) = path.strip_prefix("/v1/logs/").filter(|_| method == "GET") {
        return output(kithd, path, key.split('?').next().unwrap_or(key));
    }
    let sign = |refused: bool| signed_after(kithd, method, path, body, refused);
    // A restore writes no spec, so kithd takes it from an Identity whose Roles allow it, at the node
    // that has the volume. The passphrase is asked for only once kithd has said that is not enough.
    let restore = matches!(kithd.route, Route::Node { .. }) && method == "POST" && is_restore(path);
    // (Before the connection: a signed write first asks kithd for its cluster's id.)
    let signature = match restore {
        true => None,
        false => sign(false).map_err(|e| (0, e))?,
    };
    let bare = signature.is_none();
    let wants_it = |status: u16, why: &str| match restore {
        true => status == 403 || why.contains("an unsigned caller passed on by node"),
        // (What was not to be seen from here: that the change is one of who signs. An Identity with no Role
        // for the Cluster is told that first, and the admin's signature needs none. A Role that is wanting for
        // something else in the file is no word of the Cluster, and does not have it all signed.)
        false => {
            let the_cluster = ["apply Cluster ", "apply Cluster:", "delete Cluster ", "delete Cluster:"];
            let no_role = why.contains("no Role bound to it")
                && the_cluster.iter().any(|what| why.contains(&format!("may not {what}")));
            bare && (no_role || why.contains(ADMINS_ALONE))
        }
    };
    let (status, why) = match exchange(kithd, method, path, body, signature, None) {
        Err((status, why)) if wants_it(status, &why) => (status, why),
        done => return done,
    };
    match sign(!restore) {
        Ok(Some(signature)) => exchange(kithd, method, path, body, Some(signature), None),
        Ok(None) => Err((status, why)),
        Err(e) => Err((
            status,
            format!(
                "{why}\nThe admin's signature would do, but {}",
                e.trim_start_matches("error: ")
            ),
        )),
    }
}

/// One request and its answer, with the signature it carries, if any.
fn exchange(
    kithd: &Kithd,
    method: &str,
    path: &str,
    body: &[u8],
    signature: Option<String>,
    there: Option<String>,
) -> Result<(u16, Vec<u8>), (u16, String)> {
    use std::io::Write;
    let plain = |e: String| (0u16, e);
    let (is_signed, is_signed_there) = (signature.is_some(), there.is_some());
    let line =
        |name: &str, header: Option<String>| header.map_or(String::new(), |header| format!("{name}: {header}\r\n"));
    let signed = line(signing::SIGNED, signature) + &line(kith_api::SIGNED_THERE, there);
    let mut stream = connect(kithd).map_err(plain)?;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: kithd\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{signed}\r\n",
        body.len()
    );
    let mut reply = Vec::new();
    let sent = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(body));
    // kithd may refuse a request before reading all of it (too large): its reply still explains why.
    let read = if kith_api::store_copy(path) || kith_api::ca_copy(path).is_some() {
        // Allow for the digest line and HTTP headers. A longer reply is invalid.
        let limit = kith_api::STORE_COPY_LIMIT + 64 * 1024;
        let read = stream.take(limit as u64 + 1).read_to_end(&mut reply);
        if reply.len() > limit {
            return Err(plain("backup reply too large".into()));
        }
        read
    } else {
        stream.read_to_end(&mut reply)
    };
    let sent = if reply.is_empty() { sent } else { Ok(()) };
    sent.and(read)
        .or_else(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                let secs = kithd.timeout.as_secs();
                // A change that timed out may still have landed: say so rather than imply it did not.
                let maybe = if method == "GET" {
                    ""
                } else {
                    "; the change may still have been applied"
                };
                fail(format!(
                    "kithd has not answered for {secs} s (--timeout sets how long to wait){maybe}"
                ))
            }
            _ => fail(format!("talking to kithd: {e}")),
        })
        .map_err(plain)?;

    let split = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or((0, "error: kithd sent no reply".to_string()))?;
    let head = String::from_utf8_lossy(&reply[..split]).to_ascii_lowercase();
    let body = &reply[split + 4..];
    if head.contains("transfer-encoding") {
        return fail("kithd sent a chunked reply, which this kith cannot read").map_err(plain);
    }
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        let why = refusal(body);
        // (A restore is asked unsigned first, whatever the node: `raw_status` says what is to be done.)
        let hint = match !is_signed && is_restore(path) {
            true => String::new(),
            false => refusal_hint(kithd, is_signed, is_signed_there, &why),
        };
        return Err((status, format!("error: {why}{hint}")));
    }
    // (A reply cut short is not the reply: a blob that came through another node, say.)
    let said = head.lines().find_map(|line| line.strip_prefix("content-length:"));
    if said
        .and_then(|length| length.trim().parse().ok())
        .is_some_and(|length: usize| length != body.len())
    {
        return fail("kithd's reply was cut short").map_err(plain);
    }
    Ok((status, body.to_vec()))
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let timeout = std::time::Duration::from_secs(cli.timeout);
    let backend = || {
        // A named context always counts; the file's current one only when no flag says where kithd is.
        let wanted = cli.context.is_some() || (cli.store.is_none() && cli.server.is_none() && cli.socket.is_none());
        let chosen = match (wanted, cli.context.is_some()) {
            (true, true) => context::pick(&context::file()?, cli.context.as_deref())?,
            // (No HOME is no file, as for a service. A file that is there and cannot be used ends it:
            // what was meant for its cluster would change the one on this machine.)
            (true, false) => match context::file() {
                Ok(file) => context::pick(&file, None).map_err(|e| {
                    let repair = context::repair(&file);
                    format!("{e} ({repair}; --socket PATH calls the kithd of this machine)")
                })?,
                Err(_) => None,
            },
            (false, _) => None,
        };
        // (An explicit --socket is not sent to a context's server.)
        let chosen = chosen.filter(|_| cli.socket.is_none());
        if let (Some(c), None) = (&chosen, &cli.context) {
            static SAID: std::sync::Once = std::sync::Once::new();
            SAID.call_once(|| eprintln!("kith: using the current context's server {}", c.server));
        }
        let server = cli.server.clone().or_else(|| chosen.as_ref().map(|c| c.server.clone()));
        let identity = cli.identity.clone().or_else(|| chosen.map(|c| c.identity));
        let root = nix::unistd::getuid().is_root();
        match (
            &cli.store,
            server,
            cli.socket.clone().or_else(|| kith_api::default_socket(root)),
        ) {
            (Some(path), _, _) => Ok(Backend::Local(path.clone())),
            (None, Some(server), _) => match identity {
                Some(identity) => Ok(Backend::Daemon(Kithd {
                    route: Route::Node { server, identity },
                    timeout,
                    typed: false,
                })),
                None => fail("--server needs --identity DIR: the identity kithd is to see (kith identity makes one)"),
            },
            (None, None, Some(socket)) => Ok(Backend::Daemon(Kithd {
                route: Route::Socket(socket),
                timeout,
                typed: false,
            })),
            (None, None, None) => {
                fail("no kithd socket: set --socket, --server or --context, or --store for a store file")
            }
        }
    };
    match cli.command {
        Command::Store {
            command:
                StoreCommand::Backup {
                    node,
                    recipient,
                    output,
                },
        } => {
            store_copy::backup(backend()?, &node, &recipient, &output)?;
        }
        Command::Context { command } => {
            let file = context::file()?;
            match command {
                ContextCommand::Add { name, server, identity } => context::add(&file, &name, &server, &identity)?,
                ContextCommand::Use { name } => context::use_(&file, &name)?,
                ContextCommand::Rm { name } => context::rm(&file, &name)?,
                ContextCommand::Ls => print!("{}", context::ls(&file)?),
            }
            return Ok(ExitCode::SUCCESS);
        }
        Command::Import { command } => return import::run(command),
        #[cfg(feature = "docker")]
        Command::Docker {
            command: DockerCommand::Serve { listen, node },
        } => {
            let root = nix::unistd::getuid().is_root();
            let path = match listen.or_else(|| kith_api::default_socket(root).map(|s| s.with_file_name("docker.sock")))
            {
                Some(path) => path,
                None => return fail("no place for the socket: set --listen PATH"),
            };
            if node.as_deref().is_some_and(|node| kith_api::check_name(node).is_err()) {
                return fail("--node needs a node's name");
            }
            // (The backend first: one that cannot be reached makes no socket.)
            let backend = backend()?;
            let signs = sign_before_serving(&backend)?;
            let store = docker_store::DockerStore(backend, node);
            let listener = kith_docker::listen(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            eprintln!(
                "kith: the Docker API is on {}: DOCKER_HOST=unix://{} docker version",
                path.display(),
                path.display()
            );
            if signs {
                eprintln!(
                    "kith: every change asked for there is signed as the admin's while this runs: whoever may open {} is the admin",
                    path.display()
                );
            }
            kith_docker::serve_with(listener, Some(Box::new(store)));
            return Ok(ExitCode::SUCCESS);
        }
        Command::Machine { command } => return machine::run(command, &backend),
        Command::Exec {
            pod,
            namespace,
            container,
            argv,
        } => return machine::shell::exec(&backend()?, &namespace, &pod, container.as_deref(), argv),
        Command::Lint { files } => {
            let n = load(&files)?.len();
            println!("{n} resource{} ok", if n == 1 { "" } else { "s" });
        }
        Command::Eval { file } => {
            let found = lang(&file, false).map_err(|wrong| wrong.join("\n"))?;
            let documents: Vec<String> = found.iter().map(kith_api::Resource::to_yaml).collect();
            print!("{}", documents.join("---\n"));
        }
        Command::Diff { files } => {
            let mut counts = [0; 3];
            for change in backend()?.apply(load(&files)?, true)? {
                counts[change.action as usize] += 1;
                let diff = change.diff();
                if !diff.is_empty() {
                    println!("{}", diff.trim_end_matches('\n'));
                }
            }
            eprintln!(
                "{} to create, {} to update, {} unchanged",
                counts[0], counts[1], counts[2]
            );
            return Ok(ExitCode::from(u8::from(counts[0] + counts[1] > 0)));
        }
        Command::Apply { files, dry_run } => {
            for change in backend()?.typed().apply(load(&files)?, dry_run)? {
                let what = match change.action {
                    Action::Created => "created",
                    Action::Updated => "updated",
                    Action::Unchanged => "unchanged",
                };
                let revision = change.after.metadata.revision.unwrap_or(0);
                let dry = if dry_run { " (dry run)" } else { "" };
                println!("{} {what} (revision {revision}){dry}", change.after.key());
                warn_of_admin_controller(&change);
            }
        }
        Command::RenewTls {
            service,
            namespace,
            revision,
            certificate,
        } => {
            renew_tls(&backend()?, &service, &namespace, revision, &certificate)?;
        }
        Command::Get {
            target,
            name,
            namespace,
            output,
            watch,
        } => {
            let (kind_name, name) = match &target {
                Some(t) => match t.split_once('/') {
                    Some((kind, name)) => (Some(kind), Some(name.to_string())),
                    None => (Some(t.as_str()), name),
                },
                None => (None, None),
            };
            let info = kind_name.map(|name| Kind::find(name, &backend)).transpose()?;
            let single = name.is_some();
            if watch {
                let Backend::Daemon(kithd) = backend()? else {
                    return fail("-w needs kithd: it cannot watch a --store file");
                };
                if !matches!(output, Output::Table) {
                    return fail("-w prints a table: leave out -o");
                }
                let one = info
                    .as_ref()
                    .zip(name.as_deref())
                    .map(|(info, n)| info.key(n, namespace.as_deref()));
                let keep = |r: &Resource| match &one {
                    Some(one) => r.key() == *one,
                    None => namespace.is_none() || r.metadata.namespace == namespace,
                };
                return watch_get(&kithd, info.as_ref().map(|i| i.kind.as_str()), keep);
            }
            let mut found: Vec<Resource> = match (&info, name) {
                (Some(info), Some(name)) => vec![backend()?.get(&info.key(&name, namespace.as_deref()))?],
                (info, _) => {
                    let mut all = backend()?.list(info.as_ref().map(|i| i.kind.as_str()))?;
                    all.retain(|r| namespace.is_none() || r.metadata.namespace == namespace);
                    all
                }
            };
            // Older stores record a departed mesh as null. Only the display
            // copy loses that field, leaving unrelated nulls and live meshes alone.
            if matches!(output, Output::Json | Output::Yaml) {
                for node in &mut found {
                    if node.kind == "Node"
                        && let Some(serde_json::Value::Object(status)) = &mut node.status
                        && status.get("mesh").is_some_and(serde_json::Value::is_null)
                    {
                        status.retain(|name, _| name != "mesh");
                    }
                }
            }
            match output {
                Output::Yaml => {
                    let docs: Vec<String> = found.iter().map(|r| r.to_yaml()).collect();
                    if !docs.is_empty() {
                        println!("{}", docs.join("---\n").trim_end());
                    }
                }
                // One named resource is an object; a listing is an array.
                Output::Json if single => println!("{}", serde_json::to_string_pretty(&found[0]).or_else(fail)?),
                Output::Json => println!("{}", serde_json::to_string_pretty(&found).or_else(fail)?),
                // A kind with columns of its own (a KindDefinition's) shows those.
                Output::Table if info.as_ref().is_some_and(|info| !info.columns.is_empty()) => {
                    let columns = &info.as_ref().expect("checked").columns;
                    let titles: Vec<String> = columns.iter().map(|(name, _)| name.to_uppercase()).collect();
                    let header = ["NAMESPACE", "NAME", "REVISION"]
                        .into_iter()
                        .chain(titles.iter().map(String::as_str));
                    let row = |r: &Resource| {
                        let whole = serde_json::to_value(r).unwrap_or_default();
                        let cell =
                            |(_, path): &(String, String)| match path.split('.').fold(&whole, |at, part| &at[part]) {
                                serde_json::Value::Null => String::new(),
                                serde_json::Value::String(text) => text.replace(char::is_control, ""),
                                other => other.to_string(),
                            };
                        let m = &r.metadata;
                        let own = [
                            m.namespace.clone().unwrap_or_default(),
                            m.name.clone(),
                            m.revision.unwrap_or(0).to_string(),
                        ];
                        own.into_iter().chain(columns.iter().map(cell)).collect()
                    };
                    print_rows(
                        &header.collect::<Vec<_>>(),
                        &found.iter().map(row).collect::<Vec<Vec<String>>>(),
                    );
                }
                Output::Table => {
                    let rows = found.iter().map(table_row);
                    print_table(["KIND", "NAMESPACE", "NAME", "REVISION", "STATUS"], rows.collect());
                    // (While the cluster holds nodes' keys and nobody was shown a recovery
                    // key of any; a kithd from before this, or one that refuses, says nothing.)
                    if let (Some("Node"), Ok(Backend::Daemon(kithd))) =
                        (info.as_ref().map(|i| i.kind.as_str()), backend())
                    {
                        let said = request::<serde_json::Value>(&kithd, "GET", "/v1/lock", b"").ok();
                        if let Some(warning) = said.as_ref().and_then(|said| said["warning"].as_str()) {
                            eprintln!("warning: {warning}");
                        }
                    }
                }
            }
        }
        Command::Delete { target, now } => {
            let key = target.key(&backend)?;
            let answer = backend()?.typed().delete_with(&key, now)?;
            println!("{}", deletion_message(&key, &answer, now));
        }
        Command::Run { on, via, argv } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("remote apps go through kithd: leave out --store");
            };
            remote::watch();
            return remote::run(&kithd, &on, via.as_deref(), &argv);
        }
        Command::Logs {
            target,
            unit,
            replica,
            stderr,
            previous,
            tail,
            follow,
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("logs are kept by kithd: leave out --store");
            };
            let mut path = format!("/v1/logs/{}?replica={replica}", escape(&target.key(&backend)?));
            for (flag, option) in [(stderr, "&stderr=true"), (previous, "&previous=true")] {
                path += if flag { option } else { "" };
            }
            if let Some(unit) = unit {
                path += &format!("&unit={}", escape(&unit));
            }
            stream_logs(&kithd, &path, tail, follow, &mut std::io::stdout())?;
        }
        Command::Launch(launch) => return launch::launch(launch, &backend()?.typed()),
        // (Not typed: it is made of the Service the node answered with.)
        Command::Share(share) => return share::share(&share, &backend()?),
        Command::Ps(ps) => launch::ps(&ps, &backend()?)?,
        Command::History { target } => {
            let history = backend()?.history(&target.key(&backend)?)?;
            let rows = history.iter().map(|r| {
                let m = &r.resource.metadata;
                [m.revision.unwrap_or(0).to_string(), rfc3339(r.at)]
            });
            print_table(["REVISION", "APPLIED"], rows.collect());
        }
        Command::Rollback { target, to, base } => {
            let key = target.key(&backend)?;
            let change = match base {
                None => backend()?.typed().rollback(&key, to)?,
                Some(base) => {
                    // (The revision `to` as it was, laid over the head that was read: the store refuses it if that moved.)
                    let backend = backend()?;
                    let was = backend
                        .history(&key)?
                        .into_iter()
                        .find(|was| was.resource.metadata.revision == Some(to))
                        .ok_or_else(|| format!("error: {key} has no revision {to}"))?;
                    let mut resource = was.resource;
                    is_the_one_asked(&resource, &key)?;
                    resource.metadata.revision = Some(base);
                    backend
                        .apply(vec![resource], false)?
                        .pop()
                        .ok_or_else(|| format!("error: kithd gave no change for {key}"))?
                }
            };
            match change.action {
                Action::Unchanged => println!("{key} already matches revision {to}"),
                _ => println!(
                    "{key} rolled back to revision {to} (now revision {})",
                    change.after.metadata.revision.unwrap_or(0)
                ),
            }
        }
        Command::Switch {
            claim,
            workload,
            namespace,
        } => {
            let backend = backend()?;
            let namespace = namespace.as_deref().unwrap_or(DEFAULT_NAMESPACE);
            let (kind, name) = workload.split_once('/').unwrap_or(("Workload", workload.as_str()));
            let holder = format!("{kind}/{name}");
            // (The revision it came with stays: a change made meanwhile is refused, not overwritten.)
            let key = format!("DeviceClaim/{namespace}/{claim}");
            let mut resource = backend.get(&key)?;
            resource.spec["holder"] = serde_json::json!(holder);
            let switched = resource.validated().or_else(fail)?;
            // (A holder that is not there would switch nothing: say so instead.)
            backend
                .get(&format!("{kind}/{namespace}/{name}"))
                .map_err(|e| format!("{holder}: {e}"))?;
            let applied = backend.apply(vec![switched], false).map_err(|e| {
                if e.contains("is at revision") {
                    format!("{key}: the claim changed meanwhile: run it again")
                } else {
                    e
                }
            })?;
            for change in applied {
                let revision = change.after.metadata.revision.unwrap_or(0);
                println!(
                    "{} asks for {holder} (revision {revision}): `kith get deviceclaim {claim}` shows who holds it",
                    change.after.key()
                );
            }
        }
        Command::Backup {
            command: BackupCommand::Now { name, namespace },
        } => {
            let Backend::Daemon(mut kithd) = backend()? else {
                return fail("a backup is made by kithd: leave out --store");
            };
            let namespace = encode_path(&namespace, false);
            let part = encode_path(&name, false);
            let start = std::time::Instant::now();
            let path = format!("/v1/backups/{namespace}/{part}/now");
            let queued: serde_json::Value = request(&kithd, "POST", &path, b"")?;
            let asked = queued["asked"]
                .as_u64()
                .ok_or("kithd did not return a backup request time")?;
            let path = format!("/v1/resources/Backup/{namespace}/{part}");
            loop {
                kithd.timeout = timeout.saturating_sub(start.elapsed());
                if kithd.timeout.is_zero() {
                    return fail(format!(
                        "{name}: still waiting for the backup after {} s (--timeout). Check its status with kith get backup",
                        timeout.as_secs()
                    ));
                }
                let backup: serde_json::Value = request(&kithd, "GET", &path, b"")?;
                let status = &backup["status"];
                if let Some(at) = status["backups"]
                    .as_array()
                    .and_then(|entries| entries.last())
                    .and_then(|last| last["at"].as_u64())
                    .filter(|at| *at >= asked)
                {
                    println!("{name}: backup kept at {at}");
                    break;
                }
                if status["tried"].as_u64().is_some_and(|tried| tried >= asked) {
                    return fail(format!(
                        "{name}: {}",
                        status["message"].as_str().unwrap_or("backup failed")
                    ));
                }
                std::thread::sleep(
                    timeout
                        .saturating_sub(start.elapsed())
                        .min(std::time::Duration::from_secs(1)),
                );
            }
        }
        Command::Backup {
            command:
                BackupCommand::Restore {
                    name,
                    namespace,
                    at,
                    into,
                    replace,
                },
        } => {
            let Backend::Daemon(kithd) = backend()?.typed() else {
                return fail("a backup is restored by kithd: leave out --store");
            };
            let mut path = format!(
                "/v1/backups/{}/{}/restore",
                encode_path(&namespace, false),
                encode_path(&name, false)
            );
            let mut query = Vec::new();
            if let Some(at) = at {
                query.push(format!("at={at}"));
            }
            if let Some(volume) = into {
                kith_api::check_name(&volume)?;
                path.push_str("-to/");
                path.push_str(&volume);
            }
            if replace {
                query.push("replace=true".into());
            }
            if !query.is_empty() {
                path.push('?');
                path.push_str(&query.join("&"));
            }
            let done: serde_json::Value = request(&kithd, "POST", &path, b"")?;
            println!(
                "{name}: the backup made at {} is back in volume {} on node {}",
                done["restored"]["at"],
                done["volume"].as_str().unwrap_or_default(),
                done["node"].as_str().unwrap_or_default()
            );
        }
        Command::Image {
            command: ImageCommand::Scan { image, node },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("an image is scanned by the node that has it: leave out --store");
            };
            let path = format!("/v1/scan/{}?image={}", escape(&node), escape(&image));
            let said: serde_json::Value = request(&kithd, "GET", &path, b"")?;
            print!("{}", scan_said(&said));
        }
        Command::Blob { command } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("blobs are kept by kithd: leave out --store");
            };
            match command {
                BlobCommand::Put {
                    file,
                    namespace,
                    copies,
                } => {
                    let mut input = std::fs::File::open(&file).or_else(|e| fail(format!("{}: {e}", file.display())))?;
                    let copies = copies.map_or(String::new(), |copies| format!("&copies={copies}"));
                    let path = format!("/v1/blobs?namespace={}{copies}", escape(&namespace));
                    let reply = carry(&kithd, "PUT", &path, Some(Upload::Blob(&mut input)), None)?;
                    let kept: serde_json::Value =
                        serde_json::from_slice(&reply).or_else(|e| fail(format!("reading kithd's reply: {e}")))?;
                    println!("{}", kept["name"].as_str().unwrap_or_default());
                }
                BlobCommand::Get {
                    name,
                    namespace,
                    output,
                } => {
                    let path = format!("/v1/blobs/{}/{}", escape(&namespace), escape(&name));
                    match output {
                        Some(file) => blob_file(&kithd, &path, &file)?,
                        None => {
                            carry(&kithd, "GET", &path, None, Some(&mut std::io::stdout().lock()))?;
                        }
                    }
                }
            }
        }
        Command::Volume { command } => {
            use std::process::Stdio;
            let Backend::Daemon(kithd) = backend()? else {
                return fail("a volume's files are kept by kithd: leave out --store");
            };
            let no_tar = |e: std::io::Error| {
                fail(format!(
                    "running tar: {e}\nkith uses this machine's tar: with none, give - as PATH and pipe a tar"
                ))
            };
            let route =
                |namespace: &str, name: &str| format!("/v1/volumes/{}/{}/files", escape(namespace), escape(name));
            match command {
                VolumeCommand::Move { name, to, namespace } => {
                    for part in [&name, &namespace, &to] {
                        kith_api::check_name(part)?;
                    }
                    let mut client = kithd;
                    let start = std::time::Instant::now();
                    let path = format!("/v1/volume-move/{namespace}/{name}?to={to}");
                    let _: serde_json::Value = request(&client, "POST", &path, b"")?;
                    let path = format!("/v1/resources/Volume/{namespace}/{name}");
                    loop {
                        client.timeout = timeout.saturating_sub(start.elapsed());
                        if client.timeout.is_zero() {
                            return fail(format!(
                                "{name}: still waiting for {to} to become primary (--timeout). Check the Volume status before retrying"
                            ));
                        }
                        let result: serde_json::Value = request(&client, "GET", &path, b"")?;
                        let status = &result["status"];
                        if status["primary"] == to {
                            println!("{name}: {to} is now primary");
                            break;
                        }
                        let error = &status["move-error"];
                        if error["to"] == to {
                            return fail(format!(
                                "{name}: {}",
                                error["why"].as_str().unwrap_or("handover failed")
                            ));
                        }
                        std::thread::sleep(
                            timeout
                                .saturating_sub(start.elapsed())
                                .min(std::time::Duration::from_secs(1)),
                        );
                    }
                }
                VolumeCommand::Put { name, path, namespace } => {
                    let route = route(&namespace, &name);
                    let done = if path.as_os_str() == "-" {
                        STDIN_WAS_INPUT.store(true, std::sync::atomic::Ordering::SeqCst);
                        carry(
                            &kithd,
                            "PUT",
                            &route,
                            Some(Upload::Volume(&mut std::io::stdin().lock())),
                            None,
                        )?
                    } else {
                        // A directory's content, or the one file, under the name it has.
                        let found = std::fs::metadata(&path).or_else(|e| fail(format!("{}: {e}", path.display())))?;
                        let named = path.file_name().filter(|_| !found.is_dir());
                        let (dir, what) = match named {
                            Some(name) => (path.parent().unwrap_or(Path::new("")), Path::new(".").join(name)),
                            None => (path.as_path(), PathBuf::from(".")),
                        };
                        let dir = if dir.as_os_str().is_empty() {
                            Path::new(".")
                        } else {
                            dir
                        };
                        let packing = tar("-cf", dir).arg(what).stdout(Stdio::piped()).spawn();
                        let mut packing = packing.or_else(no_tar)?;
                        let packed = packing.stdout.take().expect("it was asked for");
                        carry(
                            &kithd,
                            "PUT",
                            &route,
                            Some(Upload::Volume(&mut Piped(packing, packed))),
                            None,
                        )?
                    };
                    let done: serde_json::Value =
                        serde_json::from_slice(&done).or_else(|e| fail(format!("reading kithd's reply: {e}")))?;
                    for link in done["leftOut"].as_array().into_iter().flatten() {
                        let link = link.as_str().unwrap_or_default();
                        eprintln!("left out, a link that points out of the volume: {}", shown(link));
                    }
                    println!(
                        "{} files ({} bytes) are in volume {name} on node {}",
                        done["files"],
                        done["bytes"],
                        done["node"].as_str().unwrap_or_default()
                    );
                }
                VolumeCommand::Get { name, path, namespace } => {
                    let route = route(&namespace, &name);
                    if path.as_os_str() == "-" {
                        carry(&kithd, "GET", &route, None, Some(&mut std::io::stdout().lock()))?;
                    } else {
                        std::fs::create_dir_all(&path).or_else(|e| fail(format!("{}: {e}", path.display())))?;
                        let unpacking = tar("-xf", &path).stdin(Stdio::piped()).spawn();
                        let mut unpacking = unpacking.or_else(no_tar)?;
                        let mut into = unpacking.stdin.take().expect("it was asked for");
                        let got = carry(&kithd, "GET", &route, None, Some(&mut into));
                        drop(into);
                        let unpacked = unpacking.wait();
                        got?;
                        if !unpacked.is_ok_and(|unpacked| unpacked.success()) {
                            return fail("tar did not unpack all of it (it says why above)");
                        }
                    }
                }
            }
        }
        Command::Seat {
            command: SeatCommand::Activity { name, state },
        } => {
            kith_api::check_name(&name)?;
            let Backend::Daemon(kithd) = backend()? else {
                return fail("seat activity needs kithd: leave out --store");
            };
            let path = format!("/v1/seats/{name}/activity?state={state}");
            let _: serde_json::Value = request(&kithd, "POST", &path, b"")?;
            println!("{name} is {state}");
        }
        Command::Node {
            command: NodeCommand::Token { worker, ingress },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("tokens are made by kithd: leave out --store");
            };
            let route = match (worker, ingress) {
                (true, true) => "/v1/tokens?trust=worker&store=whole",
                (true, false) => "/v1/tokens?trust=worker",
                _ => "/v1/tokens",
            };
            let reply: serde_json::Value = request(&kithd, "POST", route, b"")?;
            println!("{}", reply["token"].as_str().unwrap_or_default());
        }
        Command::Node {
            command:
                NodeCommand::Netboot {
                    image,
                    mac,
                    card,
                    minutes,
                    disk,
                    encrypt,
                    unattended,
                    approve,
                    off,
                },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("machines are installed by kithd: leave out --store");
            };
            let now: serde_json::Value = match (image, off) {
                (Some(image), _) => {
                    let file = std::fs::read(&image).or_else(|e| fail(format!("{}: {e}", image.display())))?;
                    // (A card's name is letters, digits and `._-` as the kernel names one: anything else is not in the query.)
                    let card = match card {
                        Some(card)
                            if card.is_empty()
                                || !card.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) =>
                        {
                            return fail(format!("--card {card}: a network card's name, as `ip link` shows it"));
                        }
                        Some(card) => format!("&card={card}"),
                        None => String::new(),
                    };
                    let path = format!(
                        "/v1/netboot?macs={}&minutes={minutes}&disk={disk}&encrypt={encrypt}&unattended={unattended}{card}",
                        mac.join(",")
                    );
                    request(&kithd, "PUT", &path, &file)?
                }
                (None, true) => request(&kithd, "DELETE", "/v1/netboot", b"")?,
                (None, false) if approve.is_some() => {
                    request(&kithd, "POST", &approval(&approve.unwrap_or_default())?, b"")?
                }
                (None, false) => request(&kithd, "GET", "/v1/netboot", b"")?,
            };
            match now["on"].as_bool() {
                Some(true) => {
                    println!(
                        "netboot is on for {} more minutes",
                        now["secondsLeft"].as_u64().unwrap_or(0).div_ceil(60)
                    );
                    for machine in now["machines"].as_array().into_iter().flatten() {
                        let served = machine["served"].as_bool().unwrap_or(false);
                        let mac = machine["mac"].as_str().unwrap_or_default();
                        println!("  {mac}  {}", if served { "has the installer" } else { "not seen yet" });
                    }
                }
                _ => println!("netboot is off"),
            }
            for machine in now["waiting"].as_array().into_iter().flatten() {
                let mac = machine["mac"].as_str().unwrap_or_default();
                match (machine["approved"] == true, machine["shown"] == true) {
                    (true, true) => println!("  {mac}  may join: its code was said"),
                    (true, false) => println!(
                        "  {mac}  has not shown the code you said. If it waits, look at its console and say it again"
                    ),
                    _ => println!(
                        "  {mac}  joins once you say the code it shows on its own console: kith node netboot --approve {mac}=CODE"
                    ),
                }
                for one in machine["asked"].as_array().into_iter().flatten() {
                    let said = |what: &str| one[what].as_str().unwrap_or_default().to_string();
                    println!(
                        "      asked by what calls itself {}, from {} (anybody on that network can; a code is on the console alone)",
                        said("name"),
                        said("from")
                    );
                }
            }
        }
        Command::Node {
            command:
                command @ (NodeCommand::Lock { .. }
                | NodeCommand::Unlock { .. }
                | NodeCommand::Seal { .. }
                | NodeCommand::Wipe { .. }),
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("keys are held by kithd: leave out --store");
            };
            let (name, what) = match command {
                NodeCommand::Lock { name } => (name, "lock"),
                NodeCommand::Unlock { name } => (name, "unlock"),
                NodeCommand::Seal { name, off } => (name, if off { "unseal" } else { "seal" }),
                NodeCommand::Wipe { name, erase } if name == erase => (name, "wipe"),
                _ => return fail("--erase is not the node's name: nothing was done"),
            };
            let _: serde_json::Value = request(&kithd, "POST", &lock_path(&name, what), b"")?;
            println!(
                "{}",
                match what {
                    "lock" => format!("{name} is locked: it restarts, and waits until `kith node unlock {name}`"),
                    "unlock" => format!("{name} is unlocked: it is handed its key when it asks"),
                    "seal" => format!(
                        "{name} may seal the key of its state to its own TPM: `kith get NodeKey {name}` says once it has, or why not"
                    ),
                    "unseal" => format!(
                        "{name} drops its TPM's seal when it hears of it: from then on it asks the cluster for its key"
                    ),
                    _ => format!("{name} is wiped: the cluster has forgotten the key of its state"),
                }
            );
        }
        Command::Peer {
            command:
                PeerCommand::Add {
                    name,
                    node,
                    level,
                    replace,
                },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("keys are made by kithd: leave out --store");
            };
            let body = serde_json::json!({"name": name, "node": node, "level": level, "replace": replace});
            let made = request::<serde_json::Value>(&kithd, "POST", "/v1/peers", body.to_string().as_bytes())?;
            print!("{}", peer_text(&made)?);
        }
        Command::Node {
            command: NodeCommand::Recovery { name },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("keys are held by kithd: leave out --store");
            };
            // (The node writes the new key before it answers: an answer that is lost on
            // its way leaves a key nobody was shown, and the old one opens no more.)
            let made = request::<serde_json::Value>(&kithd, "POST", &lock_verb_path(&name, "recovery"), b"{}");
            let made = made.map_err(|e| {
                format!("{e}\nNo recovery key was shown. If {name} made one before this failed, the key it had opens it no more: run this again while {name} runs.")
            })?;
            println!(
                "{name}'s recovery key, shown this once and kept nowhere: write it down. Typed at {name}'s console when it starts and no node hands its key out, it opens its state; the key {name} had before opens it no more (where {name}'s policy has `wipe` off, it does until this one is typed there once).\n\n    {}\n",
                made["recovery"].as_str().unwrap_or_default()
            );
        }
        Command::Node {
            command: NodeCommand::Encrypt { name, cancel },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("keys are held by kithd: leave out --store");
            };
            // (The node writes its record and marker before it answers, and restarts after: an
            // answer lost on the way leaves the marker, which `--cancel` takes away until it starts.)
            let body = serde_json::json!({ "cancel": cancel });
            let said = request::<serde_json::Value>(
                &kithd,
                "POST",
                &lock_verb_path(&name, "encrypt"),
                body.to_string().as_bytes(),
            )?;
            print!("{}", encrypt_text(&name, cancel, &said)?);
        }
        Command::Node {
            command: NodeCommand::Duress { name, all, off },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("keys are held by kithd: leave out --store");
            };
            let path = match (&name, off) {
                (Some(name), _) => lock_path(name, if off { "no-duress" } else { "duress" }),
                (None, true) => "/v1/duress?off".to_string(),
                (None, false) => "/v1/duress".to_string(),
            };
            let made: serde_json::Value = request(&kithd, "POST", &path, b"")?;
            let nodes: Vec<&str> = made["nodes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|node| node.as_str())
                .collect();
            let whose = name.clone().unwrap_or(nodes.join(", "));
            let code = made["code"].as_str().unwrap_or_default();
            println!(
                "{}",
                match (all, off) {
                    (_, true) => format!("{whose}: no duress code from when each hears of it"),
                    (false, false) => format!(
                        "A duress code for {whose}, shown this once and kept nowhere:\n\n    {code}\n\nTyped at {whose}'s console while it waits for its key, it erases what the disk opens with (its recovery key and passphrase open it no more) and has the cluster forget its key; the console says what it says of a wrong key. There is no way back, and a disk copied beforehand, with its recovery key, still opens. Take the code away with --off."
                    ),
                    (true, false) => format!(
                        "A duress code for the whole cluster ({whose}), shown this once and kept nowhere:\n\n    {code}\n\nTyped at the waiting console of any of them, it erases what that node's disk opens with and has the cluster forget the key of every one of them: the others run on, and open from then on with their own recovery keys alone, until `kith node unlock NAME`. A node that joins later is not under it. Take the code away with --all --off."
                    ),
                }
            );
        }
        Command::Node {
            command: NodeCommand::Drain { name, dry_run },
        } => {
            let Backend::Daemon(kithd) = backend()?.typed() else {
                return fail("drains are planned by kithd: leave out --store");
            };
            drain_change(&kithd, &name, "drain", dry_run)?;
            if !dry_run {
                println!("{name} is drained: its replicas above move, and nothing new is placed on it");
            }
        }
        Command::Node {
            command: NodeCommand::Undrain { name },
        } => {
            let Backend::Daemon(kithd) = backend()?.typed() else {
                return fail("drains are set by kithd: leave out --store");
            };
            drain_change(&kithd, &name, "undrain", false)?;
            println!("{name} takes replicas again: the replicas that moved off it are not moved back");
        }
        Command::Node {
            command: NodeCommand::Passphrase { name, off },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("keys are held by kithd: leave out --store");
            };
            let passphrase = match off {
                true => None,
                false => Some(secret(&format!("A passphrase for {name}'s state: "), true)?),
            };
            let body = serde_json::json!({ "passphrase": passphrase }).to_string();
            let _: serde_json::Value = request(&kithd, "POST", &lock_verb_path(&name, "passphrase"), body.as_bytes())?;
            println!(
                "{}",
                match off {
                    true => format!("{name} has no passphrase: it asks the cluster for the key of its state"),
                    false => format!(
                        "{name} opens its state with that passphrase, typed at its console when it starts and no node answers (as its keys lie at start: the kernel's own layout, US). Take it away with --off"
                    ),
                }
            );
        }
        Command::Node {
            command: NodeCommand::Disk { command },
        } => {
            let Backend::Daemon(mut kithd) = backend()? else {
                return fail("disks are added by kithd: leave out --store");
            };
            match command {
                DiskCommand::Add {
                    node,
                    serial,
                    wipe,
                    quick,
                } => {
                    // (Zeroing a disk through its encryption takes as long as writing the disk.)
                    kithd.timeout = kithd.timeout.max(std::time::Duration::from_secs(24 * 3600));
                    let body = serde_json::json!({ "serial": serial, "wipe": wipe, "quick": quick }).to_string();
                    let said: serde_json::Value =
                        request(&kithd, "POST", &format!("/v1/disks/{node}"), body.as_bytes())?;
                    let (id, disk) = (said["id"].as_str().unwrap_or("?"), said["disk"].as_str().unwrap_or("?"));
                    println!("{node}: {disk} (serial {serial}) is now a data disk, id {id}");
                    match said["why"].as_str() {
                        Some(why) => println!("{why}"),
                        None => println!("it is mounted: the node mounts it at every start"),
                    }
                }
                DiskCommand::Remove { node, id } => {
                    let said: serde_json::Value = request(&kithd, "DELETE", &format!("/v1/disks/{node}/{id}"), b"")?;
                    match said["absent"].as_bool() {
                        Some(true) => println!(
                            "{node}: disk {id} was not in the machine: it is no longer a data disk, its key is forgotten and nothing could be zeroed"
                        ),
                        _ => println!(
                            "{node}: disk {id} is no longer a data disk: its header is zeroed and its key forgotten"
                        ),
                    }
                }
                DiskCommand::List { node } => {
                    let said: serde_json::Value = request(&kithd, "GET", &format!("/v1/disks/{node}"), b"")?;
                    print!("{}", disks_said(&said));
                }
            }
        }
        Command::Node {
            command: NodeCommand::Pin { name, untried_tpm, off },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("keys are held by kithd: leave out --store");
            };
            if !off && !untried_tpm {
                return fail(
                    "a PIN has run against a software TPM only, never yet against a machine's own: run \"On hardware: the owner's checklist\" in docs/adr-unlock.md on it, then give the PIN with --untried-tpm. Know first: where the TPM's lockout authorization is empty, kithd takes the TPM's lockout authorization and keeps it only in the node's encrypted state; if that state is lost, only clearing the TPM gives it back. And each setting of a PIN tries one wrong PIN, which the TPM counts. Make the PIN random digits: a date or 123456 is among the first guesses",
                );
            }
            // (Read here, unseen, never from the command line; for the kithd asked, which takes
            // it for itself alone and passes it on to no node.)
            let pin = match off {
                true => None,
                false => Some(secret(&format!("A PIN for {name}'s state, 6 to 32 digits: "), true)?),
            };
            let body = serde_json::json!({ "pin": pin, "untried": untried_tpm }).to_string();
            let said: serde_json::Value = request(&kithd, "POST", &lock_verb_path(&name, "pin"), body.as_bytes())?;
            match said["lockout"].as_str() {
                Some(lockout) => println!(
                    "{name} opens its state with its TPM and that PIN, typed at its console when it starts, or with the cluster's key as before; its TPM alone no longer does. {lockout}. Take it away with --off"
                ),
                None => println!("{name} has no PIN: it asks the cluster for the key of its state"),
            }
        }
        Command::Node {
            command: NodeCommand::Key { command },
        } => {
            let Backend::Daemon(mut kithd) = backend()? else {
                return fail("keys are held by kithd: leave out --store");
            };
            let (name, body) = match &command {
                KeyCommand::Add { name } => {
                    kithd.timeout = kithd.timeout.max(kith_api::KEY_ENROL_CLIENT);
                    eprintln!("Follow the prompts on {name}. Plug in each key in turn and touch it twice.");
                    (name, br#"{"keys":2}"#)
                }
                KeyCommand::Remove { name } => (name, br#"{"keys":0}"#),
            };
            let said: serde_json::Value = request(&kithd, "POST", &lock_verb_path(name, "fido2"), body)?;
            match command {
                KeyCommand::Add { .. } => println!(
                    "Either key can unlock {name} at its console when no node answers. Other unlock methods still work. Remove both with `kith node key remove {name}`."
                ),
                KeyCommand::Remove { .. } => println!(
                    "{name} has no security keys. {}",
                    said["note"].as_str().unwrap_or_default()
                ),
            }
        }
        Command::Admin {
            command: AdminCommand::Key,
        } => {
            let backend = backend()?;
            let Backend::Daemon(kithd) = &backend else {
                return fail("the admin's key is set through kithd: leave out --store");
            };
            let status: serde_json::Value = signing_status(kithd)?;
            let Some(cluster_id) = status["clusterId"].as_str() else {
                return fail("kithd gave no cluster id to derive the key with: update kithd");
            };
            // (The key there is the one that has to check its own replacement, signing required or not: one
            // an empty passphrase made is replaced by a write signed with that empty key.)
            let stored = stored_admin_key(kithd)?;
            let made_empty = made_of_empty(stored.as_deref(), cluster_id);
            if made_empty {
                eprintln!(
                    "kith: this cluster's admin key is made of an empty passphrase: it is replaced now, and until then \
                     its writes are signed with that empty key"
                );
            }
            let passphrase = admin_passphrase("A passphrase for the admin's key: ", true)?;
            if passphrase.is_empty() {
                return fail(NO_PASSPHRASE);
            }
            let public = signing::public(&signing::key(&passphrase, cluster_id));
            let signer = match stored {
                _ if made_empty => String::new(),
                Some(stored) if stored != public => admin_passphrase(
                    "The admin's passphrase until now, which signs the change of its key: ",
                    false,
                )?,
                _ => passphrase,
            };
            let _ = PASSPHRASE.set(signer);
            let clusters = backend.list(Some("Cluster"))?;
            let [mut cluster] = <[Resource; 1]>::try_from(clusters).map_err(|all| {
                let keys: serde_json::Map<_, _> = all
                    .iter()
                    .filter(|one| one.spec["adminKey"].is_string())
                    .map(|one| (one.metadata.name.clone(), one.spec["adminKey"].clone()))
                    .collect();
                let keys = store_copy::admin_keys(&serde_json::json!({ "adminKeys": keys }));
                let each = match keys.len() {
                    0 => String::new(),
                    n => format!(
                        ". {n} of them have an admin key, and each signs as this cluster's admin: {}. Delete those \
                             that are not yours",
                        keys.join(", ")
                    ),
                };
                format!(
                    "error: {} Clusters: exactly one is needed to set its key{each}",
                    all.len()
                )
            })?;
            cluster.spec["adminKey"] = serde_json::json!(public);
            backend.apply(vec![cluster], false)?;
            println!("The Cluster's spec.adminKey is set: writes signed with this passphrase are its admin's");
        }
        Command::Identity {
            command: IdentityCommand::Cert { name, out, node_key },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("certificates are made by kithd: leave out --store");
            };
            if let Route::Node { server, .. } = &kithd.route {
                return fail(format!(
                    "kithd makes certificates at its own socket alone, not over --server {server}: run kith identity cert on the node that holds the CA"
                ));
            }
            // The key is made here: only its public half is sent, which kithd signs, and the private
            // half never leaves this machine (T-1407). A kithd older than this makes the key itself,
            // and says so by its reply's key, which is then the one written.
            // (`--node-key`: no key is sent, and the node makes it, as it did before.)
            let (private, body) = match node_key {
                true => (String::new(), String::new()),
                false => {
                    let (private, public) = person_key()?;
                    (private, serde_json::json!({ "publicKey": public }).to_string())
                }
            };
            let made: serde_json::Value = request(
                &kithd,
                "POST",
                &format!("/v1/identities/{name}/certificate"),
                body.as_bytes(),
            )?;
            let key = cert_key(node_key, &made, &private)?;
            if !node_key && made["key"].as_str().is_some_and(|key| !key.is_empty()) {
                eprintln!("kith: kithd made this key itself (an older kithd): its private half was on the node");
            }
            let files = [
                (format!("{name}.key"), key.as_str()),
                (format!("{name}.crt"), made["cert"].as_str().unwrap_or_default()),
                ("ca.crt".to_string(), made["ca"].as_str().unwrap_or_default()),
            ];
            for (file, text) in files {
                let path = out.join(file);
                // (The mode is for the key; it does the others no harm.)
                context::write_private(&path, text).map_err(|e| format!("error: writing {}: {e}", path.display()))?;
            }
            let out = out.display();
            println!(
                "Identity/{name} can call the API with {out}/{name}.crt and {out}/{name}.key (nodes show {out}/ca.crt, as `kith`)"
            );
            println!("It may do what Roles bound to it allow: nothing, until a RoleBinding names it.");
        }
        Command::Ca {
            command:
                CaCommand::Backup {
                    recipient,
                    output,
                    node,
                },
        } => store_copy::ca_backup(backend()?, node, &recipient, &output)?,
        Command::Ca {
            command: CaCommand::Export { file, mdns },
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("the CA is kithd's: leave out --store");
            };
            let on_the_node = "kith ca export runs on the node that holds the CA (kithd's admin socket serves the certificate, no remote context does)";
            if matches!(kithd.route, Route::Node { .. }) {
                return fail(format!("error: {on_the_node}"));
            }
            let path = if mdns { "/v1/ca/mdns" } else { "/v1/ca/lan" };
            let reply = raw(&kithd, "GET", path, b"").map_err(|e| format!("{e}\n(note: {on_the_node})"))?;
            let pem = String::from_utf8(reply).map_err(|_| "error: kithd's reply is not text".to_string())?;
            // (A certificate and nothing else: what is written for the world to trust holds no key.)
            if pem.contains("PRIVATE KEY") || !pem.contains("BEGIN CERTIFICATE") {
                return fail("kithd's reply is not a certificate alone (a private key is never exported)");
            }
            match file {
                Some(file) => {
                    std::fs::write(&file, &pem).map_err(|e| format!("error: writing {}: {e}", file.display()))?;
                    let scope = if mdns {
                        "NAME.kith.local"
                    } else {
                        "the cluster's LAN domains"
                    };
                    println!("Wrote the public CA certificate for {scope} to {}", file.display());
                }
                None => print!("{pem}"),
            }
        }
        Command::Controller {
            command:
                ControllerCommand::Set {
                    kind,
                    controller,
                    admission,
                },
        } => {
            if controller.is_none() && admission.is_none() {
                return fail("give --controller FILE, --admission FILE or both");
            }
            let backend = backend()?;
            let definitions = backend.list(Some("KindDefinition"))?;
            let named = |definition: &Resource| {
                definition.spec["kind"]
                    .as_str()
                    .is_some_and(|k| k.eq_ignore_ascii_case(&kind))
            };
            let Some(mut definition) = definitions.into_iter().find(named) else {
                return fail(format!("no KindDefinition makes a kind `{kind}`"));
            };
            let mut said = Vec::new();
            for (role, file) in [("controller", controller), ("admission", admission)] {
                let Some(file) = file else { continue };
                let module = std::fs::read(&file).map_err(|e| format!("error: reading {}: {e}", file.display()))?;
                let module_text = base64(&module);
                own_value(&module_text, format!("your {}", file.display()));
                definition.spec[role] = serde_json::json!({ "wasm": module_text });
                said.push(format!(
                    "{}: {role} is {} ({} bytes)",
                    definition.key(),
                    file.display(),
                    module.len()
                ));
            }
            definition.status = None;
            let changes = backend.apply(vec![definition], false)?;
            println!("{}", said.join("\n"));
            changes.iter().for_each(warn_of_admin_controller);
        }
        Command::Ui { port } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("the web UI is kithd's: leave out --store");
            };
            ui::serve(&kithd.route, port)?;
        }
        Command::Audit { tail } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("the audit log is kithd's: leave out --store");
            };
            let entries: Vec<serde_json::Value> = request(&kithd, "GET", &format!("/v1/audit?tail={tail}"), b"")?;
            let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_string();
            let rows = entries.iter().map(|entry| {
                let what = entry["what"].as_array().into_iter().flatten().map(text);
                let outcome = if entry["ok"] == true {
                    "ok".into()
                } else {
                    text(&entry["error"])
                };
                let at = rfc3339(entry["at"].as_u64().unwrap_or(0));
                [
                    at,
                    text(&entry["who"]),
                    text(&entry["verb"]),
                    what.collect::<Vec<_>>().join(" "),
                    outcome,
                ]
            });
            print_table(["WHEN", "WHO", "DID", "WHAT", "OUTCOME"], rows.collect());
        }
        Command::Node {
            command: NodeCommand::Features { name },
        } => {
            let node = backend()?.get(&format!("Node/{name}"))?;
            print!("{}", features_spec(&node)?);
        }
        Command::Node {
            command: NodeCommand::Status,
        } => {
            let Backend::Daemon(kithd) = backend()? else {
                return fail("only kithd knows: leave out --store");
            };
            let reply: serde_json::Value = request(&kithd, "GET", "/v1/cluster", b"")?;
            if let Some(cluster) = reply["clusterId"].as_str() {
                warn_if_empty_admin_key(&kithd, cluster);
            }
            let names = |value: &serde_json::Value| {
                let names = value.as_array().into_iter().flatten().filter_map(|name| name.as_str());
                names.collect::<Vec<_>>().join(", ")
            };
            if let Some(view) = reply.get("view") {
                // A worker keeps no store: it leads nothing and has no vote to speak of.
                println!(
                    "this node: {}, a worker: its view of the store is at change {}, sent by {}",
                    reply["node"].as_str().unwrap_or_default(),
                    view["applied"],
                    view["from"].as_str().unwrap_or("no control node yet")
                );
            } else {
                println!("leader:    {}", reply["leader"].as_str().unwrap_or("none"));
                println!("voters:    {}", names(&reply["voters"]));
                println!("receiving: {}", names(&reply["learners"]));
                if let Some(format) = reply["storeFormat"].as_u64() {
                    println!("store format: {format}");
                    if format < 7 && reply["signing"] == "required" {
                        eprintln!(
                            "kith: voters are still automatic until store format 7. Check the leader's update log."
                        );
                    }
                }
                println!(
                    "this node: {}, change {}",
                    reply["node"].as_str().unwrap_or_default(),
                    reply["applied"]
                );
            }
            if reply["caCopies"].is_array() {
                let copies = store_copy::ca_copies(&reply);
                println!("{}", store_copy::ca_copies_said(copies.len()));
                copies.iter().for_each(|copy| println!("           {copy}"));
            }
            let keys = store_copy::admin_keys(&reply);
            if keys.len() > 1 {
                eprintln!(
                    "kith: {} Clusters have an admin key, and each signs as this cluster's admin: {}",
                    keys.len(),
                    keys.join(", ")
                );
            }
            if let Some(reason) = reply["accessWarning"].as_str() {
                eprintln!("kith: not current, {reason}");
            }
            let (lines, warnings) = certificates_said(&reply["certificates"]);
            lines.iter().for_each(|line| println!("{line}"));
            warnings.iter().for_each(|why| eprintln!("kith: {why}"));
            for peer in reply["mesh"].as_array().into_iter().flatten() {
                let shook = match peer["handshake"].as_u64() {
                    Some(ago) => format!("handshake {ago} s ago"),
                    None => "no handshake yet".into(),
                };
                let how = match (peer["relayed"] == true, peer["reached"] == false) {
                    (true, _) => ", through an edge node",
                    (false, true) => ", unreachable",
                    (false, false) => ", direct",
                };
                let (node, address) = (peer["node"].as_str(), peer["address"].as_str());
                println!(
                    "mesh:      {} at {}, {shook}{how}",
                    node.unwrap_or_default(),
                    address.unwrap_or_default()
                );
            }
        }
        Command::Package {
            command:
                PackageCommand::Render {
                    dir,
                    name,
                    namespace,
                    values,
                    set,
                    live,
                },
        } => {
            let package = load_package(&dir)?;
            let mut layers = Vec::new();
            for path in &values {
                let source = std::fs::read_to_string(path).or_else(|e| fail(format!("{}: {e}", path.display())))?;
                let layer = kith_yaml::from_str(&source).map_err(|e| e.render(&path.display().to_string(), &source))?;
                layers.push(layer);
            }
            for assignment in &set {
                layers.push(set_value(assignment)?);
            }
            let release = kith_packages::Release {
                name: name.as_deref().unwrap_or(&package.meta.name),
                namespace: &namespace,
            };
            let rendered = match live {
                false => package.render(release, &layers),
                true => {
                    let mut there = backend()?.list(None)?;
                    there.retain(|resource| resource.metadata.namespace.as_deref() == Some(namespace.as_str()));
                    let seen = kith_packages::Live {
                        specs: there.into_iter().map(|there| (there.key(), there.spec)).collect(),
                        refused: None,
                    };
                    package.render_live(release, &layers, &seen)
                }
            };
            let rendered = rendered.or_else(fail)?;
            let documents: Vec<String> = rendered.resources.iter().map(kith_api::Resource::to_yaml).collect();
            print!("{}", documents.join("---\n"));
            if let Some(notes) = rendered.notes {
                eprintln!("{}", notes.trim_end());
            }
        }
        Command::Package {
            command: PackageCommand::Lint { dir },
        } => {
            let package = kith_packages::Package::load(&dir).or_else(fail)?;
            let wrong = package.lint();
            if !wrong.is_empty() {
                return fail(wrong.join("\n"));
            }
            println!("{} {} ok", package.meta.name, package.meta.version);
        }
        Command::Package {
            command: PackageCommand::Push { dir, to, key },
        } => {
            let package = load_package(&dir)?;
            let wrong = package.lint();
            if !wrong.is_empty() {
                return fail(wrong.join("\n"));
            }
            if let Some(to) = to {
                let signature = match key {
                    None => None,
                    Some(key) => {
                        let secret =
                            std::fs::read_to_string(&key).or_else(|e| fail(format!("{}: {e}", key.display())))?;
                        Some(package.sign(&secret).or_else(fail)?)
                    }
                };
                let asked = serde_json::json!({ "to": to, "files": package.files, "signature": signature });
                let pushed: String = backend()?.registry("push", &to, asked)?;
                let signed = if signature.is_some() { "signed" } else { "not signed" };
                println!("{pushed} pushed ({signed})");
                return Ok(ExitCode::SUCCESS);
            }
            for change in backend()?
                .typed()
                .apply(vec![package.resource().or_else(fail)?], false)?
            {
                let what = match change.action {
                    Action::Created => "created",
                    Action::Updated => "updated",
                    Action::Unchanged => "unchanged",
                };
                println!("{} {what}", change.after.key());
            }
        }
        Command::Package {
            command:
                PackageCommand::Pull {
                    from,
                    name,
                    version,
                    public_key,
                    output,
                },
        } => {
            let asked = serde_json::json!({ "from": from, "name": name, "version": version, "publicKey": public_key });
            let files: std::collections::BTreeMap<String, String> = backend()?.registry("pull", &from, asked)?;
            // (Checked here too: what is written is what this kith takes for a package.)
            let package = kith_packages::Package::from_files(files).or_else(fail)?;
            let dir = output.unwrap_or_else(|| PathBuf::from(format!("{name}-{version}")));
            let wrote = |path: &std::path::Path, done: std::io::Result<()>| {
                done.or_else(|e| fail(format!("{}: {e}", path.display())))
            };
            // (Never into a directory that is there: nothing of anyone's is written over.)
            wrote(&dir, std::fs::create_dir(&dir))?;
            for (path, text) in &package.files {
                let path = dir.join(path);
                let parent = path.parent().unwrap_or(&dir);
                wrote(parent, std::fs::create_dir_all(parent))?;
                wrote(&path, std::fs::write(&path, text))?;
            }
            let checked = if public_key.is_some() {
                "signature checked"
            } else {
                "signature not checked"
            };
            println!(
                "{} {} in {} ({checked})",
                package.meta.name,
                package.meta.version,
                dir.display()
            );
        }
        Command::Package {
            command: PackageCommand::Keygen { file },
        } => {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let (secret, public) = kith_packages::artifact::keygen().or_else(fail)?;
            // (A new file only its owner reads: a key is not written over, nor left open.)
            let made = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&file);
            let written = made.and_then(|mut made| writeln!(made, "{secret}"));
            written.or_else(|e| fail(format!("{}: {e}", file.display())))?;
            println!("{public}");
        }
        Command::Source {
            command: SourceCommand::Approve { name, namespace },
        } => {
            let backend = backend()?;
            let mut source = backend.get(&format!(
                "Source/{}/{name}",
                namespace.as_deref().unwrap_or(DEFAULT_NAMESPACE)
            ))?;
            let pending = source
                .status
                .as_ref()
                .and_then(|status| status["pending"]["revision"].as_str());
            let Some(revision) = pending.map(str::to_string) else {
                return fail(format!("{} has nothing waiting to be approved", source.key()));
            };
            source.spec["approve"] = serde_json::json!(revision);
            (source.metadata.revision, source.status) = (None, None);
            backend.apply(vec![source.validated().or_else(fail)?], false)?;
            println!("{name}: revision {revision} approved");
        }
        Command::Source {
            command: SourceCommand::Push { dir, to },
        } => {
            // (Files themselves, not links: nothing from elsewhere on this machine goes out.)
            fn read(
                dir: &std::path::Path,
                under: &str,
                files: &mut std::collections::BTreeMap<String, String>,
            ) -> std::io::Result<()> {
                for entry in std::fs::read_dir(dir)? {
                    let entry = entry?;
                    let name = format!("{under}{}", entry.file_name().to_string_lossy());
                    let kind = entry.file_type()?;
                    if kind.is_dir() {
                        read(&entry.path(), &format!("{name}/"), files)?;
                    } else if kind.is_file() && [".yaml", ".yml", ".json"].iter().any(|suffix| name.ends_with(suffix)) {
                        files.insert(name, std::fs::read_to_string(entry.path())?);
                    }
                }
                Ok(())
            }
            let mut files = std::collections::BTreeMap::new();
            read(&dir, "", &mut files).or_else(|e| fail(format!("{}: {e}", dir.display())))?;
            let Some((url, name)) = to.rsplit_once('/') else {
                return fail("--to is oci://HOST/PATH/NAME[:TAG]");
            };
            let (name, tag) = name.split_once(':').unwrap_or((name, "latest"));
            let count = files.len();
            let asked = serde_json::json!({ "to": url, "files": files, "source": [name, tag] });
            let pushed: String = backend()?.registry("push", url, asked)?;
            println!("{pushed} pushed ({count} files)");
        }
        Command::Schema { kind: None } => {
            let rows = KINDS
                .iter()
                .map(|k| [k.kind, if k.namespaced { "namespaced" } else { "cluster" }, k.about].map(String::from));
            // (And the kinds the cluster's KindDefinitions make, when there is a cluster to ask.)
            let defined = backend()
                .and_then(|backend| backend.list(Some("KindDefinition")))
                .unwrap_or_else(|why| {
                    eprintln!("kith: could not list KindDefinitions ({why}), showing built-in kinds only");
                    Vec::new()
                });
            let made = defined.iter().map(|d| {
                let text = |field: &str| d.spec[field].as_str().unwrap_or_default().replace(char::is_control, "");
                let scope = if d.spec["namespaced"] == false {
                    "cluster"
                } else {
                    "namespaced"
                };
                [
                    text("kind"),
                    scope.into(),
                    format!("{}/{} ({})", text("group"), text("version"), d.key()),
                ]
            });
            print_table(["KIND", "SCOPE", "ABOUT"], rows.chain(made).collect());
        }
        Command::Schema { kind: Some(name) } => {
            let schema = match kith_api::kind(&name) {
                Some(own) => own.schema(),
                None => Kind::find(&name, &backend)?.schema,
            };
            println!("{}", serde_json::to_string_pretty(&schema).or_else(fail)?);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn table_row(r: &Resource) -> [String; 5] {
    let m = &r.metadata;
    let mut status = status_summary(r);
    if r.kind == "Node" && r.status.as_ref().is_some_and(|s| s["accessUnconfirmed"] == true) {
        if !status.is_empty() {
            status.push_str(", ");
        }
        status.push_str("node reports unconfirmed access");
    }
    [
        r.kind.clone(),
        m.namespace.clone().unwrap_or_default(),
        m.name.clone(),
        m.revision.unwrap_or(0).to_string(),
        status,
    ]
}

/// `kith get -w`: the table, then each row that changes (a deleted one says so),
/// by long-polling `GET /v1/watch` until interrupted or kithd goes away.
fn watch_get(kithd: &Kithd, kind: Option<&str>, keep: impl Fn(&Resource) -> bool) -> Result<ExitCode, String> {
    #[derive(serde::Deserialize)]
    struct Watched {
        generation: u64,
        resources: Vec<Resource>,
    }
    // The reply must come back before --timeout, or every quiet minute would be an error.
    let wait = kithd.timeout.as_secs().saturating_sub(1).min(25);
    let kind = kind.map(|k| format!("&kind={k}")).unwrap_or_default();
    let mut shown = std::collections::BTreeMap::new();
    let mut after = None;
    loop {
        let path = match after {
            None => format!("/v1/watch?wait=0{kind}"),
            Some(g) => format!("/v1/watch?after={g}&wait={wait}{kind}"),
        };
        let now: Watched = match request(kithd, "GET", &path, b"") {
            Ok(now) => now,
            // A kithd too busy to answer in time has not changed anything we would miss: ask again.
            Err(e) if after.is_some() && e.contains("has not answered") => continue,
            Err(e)
                if after.is_some()
                    && (e.contains("cannot reach kithd")
                        || e.contains("sent no reply")
                        || e.contains("without closing TLS")) =>
            {
                return fail("kithd stopped");
            }
            Err(e) => return Err(e),
        };
        let rows: std::collections::BTreeMap<String, [String; 5]> = now
            .resources
            .iter()
            .filter(|r| keep(r))
            .map(|r| (r.key(), table_row(r)))
            .collect();
        if after.is_none() {
            print_table(
                ["KIND", "NAMESPACE", "NAME", "REVISION", "STATUS"],
                rows.values().cloned().collect(),
            );
        } else {
            // ponytail: changed rows are not aligned with the first table's columns
            for (key, row) in &rows {
                if shown.get(key) != Some(row) {
                    println!("{}", row.join("  ").trim_end());
                }
            }
            for (key, row) in &shown {
                if !rows.contains_key(key) {
                    println!("{}", [&row[0], &row[1], &row[2], "", "deleted"].join("  "));
                }
            }
        }
        shown = rows;
        if after == Some(now.generation) && wait == 0 {
            // --timeout 1: kithd answers at once, so do not spin.
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        after = Some(now.generation);
    }
}

/// How far an image pull is, as a container's `pull` says it: "pulling 3 of 7 layers, 12 of 40 MB".
fn pull_text(pull: &serde_json::Value) -> Option<String> {
    let said = |field: &str| pull[field].as_u64();
    let (layers, of, bytes, total) = (
        said("layers")?,
        said("layersTotal")?,
        said("bytes")?,
        said("bytesTotal")?,
    );
    let (unit, size) = [("GB", 1e9), ("MB", 1e6), ("KB", 1e3)]
        .into_iter()
        .find(|(_, size)| total as f64 >= *size)
        .unwrap_or(("B", 1.0));
    let show = |n: u64| match n as f64 / size {
        x if x >= 10.0 || size == 1.0 => format!("{x:.0}"),
        x => format!("{x:.1}"),
    };
    Some(format!(
        "pulling {layers} of {of} layers, {} of {} {unit}",
        show(bytes),
        show(total)
    ))
}

/// Derive the command from typed fields. Never suggest running text supplied
/// by a status writer.
fn renewal_command(service: &Resource) -> Option<String> {
    let tls = service.status.as_ref()?.get("tls")?;
    if service.kind != "Service" || tls["state"] != "owner-unknown" {
        return None;
    }
    let name = &service.metadata.name;
    let namespace = service.metadata.namespace.as_deref()?;
    kith_api::check_name(name).ok()?;
    kith_api::check_name(namespace).ok()?;
    let revision = tls["uncertainRevision"].as_u64()?;
    let certificate = tls["certificate"].as_str()?;
    if revision < 2 || certificate.len() != 64 || !certificate.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!(
        "kith renew-tls {name} --namespace {namespace} --revision {revision} --certificate {certificate}"
    ))
}

/// An ordinary conditional Secret apply. Preserve the contents and the
/// operator's other metadata. The next edit invalidates this consent.
fn renew_tls(backend: &Backend, name: &str, namespace: &str, revision: u64, certificate: &str) -> Result<(), String> {
    const ISSUED: &str = "kith.dev/tls-issued-revision";
    kith_api::check_name(name).or_else(fail)?;
    kith_api::check_name(namespace).or_else(fail)?;
    let service = backend.get(&format!("Service/{namespace}/{name}"))?;
    let stale = "error: the certificate or its owner changed. Check the Service again with kith get";
    let tls = service.status.as_ref().and_then(|s| s.get("tls")).ok_or(stale)?;
    let expose = &service.spec["expose"];
    let host = expose["host"].as_str().ok_or(stale)?.to_ascii_lowercase();
    let key = format!("Secret/{namespace}/tls-{host}");
    if renewal_command(&service).is_none()
        || expose["issuer"] == "cluster"
        || tls["secret"] != key
        || tls["uncertainRevision"] != revision
        || tls["certificate"] != certificate
    {
        return Err(stale.into());
    }
    let mut secret = backend.get(&key)?;
    let chain = secret.spec["data"]["tls.crt"].as_str().ok_or(stale)?;
    let digest = ring::digest::digest(&ring::digest::SHA256, chain.as_bytes());
    let actual: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if actual != certificate
        || secret.metadata.revision != Some(revision)
        || [ISSUED, "kith.dev/owned-by", "kube.kith.dev/sent"]
            .iter()
            .any(|k| secret.metadata.annotations.contains_key(*k))
    {
        return Err(stale.into());
    }
    let next = revision.checked_add(1).ok_or(stale)?;
    secret.metadata.annotations.insert(ISSUED.into(), next.to_string());
    backend.apply(vec![secret], false)?;
    println!("{key} enabled for ACME renewal at revision {next}");
    Ok(())
}

/// The STATUS column: what a controller reported, in a few words, and of a Cluster who may be its CA or its
/// admin besides (`store_copy::cluster_summary`).
fn status_summary(resource: &Resource) -> String {
    let said = reported_summary(resource);
    let status = resource.status.as_ref().filter(|_| resource.kind == "Cluster");
    match status.and_then(store_copy::cluster_summary) {
        Some(more) if said.is_empty() => more,
        Some(more) => format!("{said}; {more}"),
        None => said,
    }
}

fn reported_summary(resource: &Resource) -> String {
    // First line only, and nothing that could drive the terminal: messages quote image names and output.
    let clean = |m: &str| m.lines().next().unwrap_or_default().replace(char::is_control, "");
    // A Cluster's house address (T-0730): its endpoint, and which node holds it since when.
    if let (Some(address), "Cluster") = (resource.spec["home"]["address"].as_str(), resource.kind.as_str()) {
        let said = |value: &serde_json::Value| value.as_str().map(clean);
        let endpoint = said(&resource.spec["home"]["endpoint"]).map(|at| format!(", endpoint {at}"));
        let held = resource.status.as_ref().map(|status| &status["home"]);
        let held = match held.and_then(|home| Some((said(&home["holder"])?, said(&home["since"])?))) {
            Some((holder, since)) => format!(", held by {holder} since {since}"),
            None => ", held by no one yet".to_string(),
        };
        return format!("house {}{}{held}", clean(address), endpoint.unwrap_or_default());
    }
    let Some(status) = &resource.status else {
        return String::new();
    };
    if let Some(command) = renewal_command(resource) {
        let expiry = status["tls"]["expires"]
            .as_str()
            .map(clean)
            .unwrap_or_else(|| "unknown".into());
        return format!("TLS owner unknown, expiry {expiry}. To allow renewal, run {command}");
    }
    if resource.kind == "UpdatePlan"
        && let Some(phase) = status["phase"].as_str()
    {
        let mut summary = clean(phase);
        if let Some(reason) = status["reason"].as_str().map(clean).filter(|s| !s.is_empty()) {
            summary.push_str(": ");
            summary.push_str(&reason);
        }
        return summary;
    }
    match (status["ready"].as_u64(), status["replicas"].as_u64()) {
        (Some(ready), Some(replicas)) => {
            // Why it is not ready, if a container said so.
            let containers = status["containers"].as_array().into_iter().flatten();
            let containers: Vec<_> = containers.collect();
            // A pull that goes on is the news; a message beside it is from before.
            let why = containers.iter().find_map(|c| pull_text(&c["pull"]));
            let why = why.or_else(|| containers.iter().find_map(|c| c["message"].as_str()).map(clean));
            let why = why.map(|m| format!(": {m}")).unwrap_or_default();
            format!("{ready}/{replicas} ready{why}")
        }
        // A Job or a DNS record; a Node: its state and where it is.
        _ => match (
            status["state"].as_str(),
            status["message"].as_str(),
            status["address"].as_str(),
        ) {
            (Some(state), Some(why), _) if state != "succeeded" => format!("{state}: {}", clean(why)),
            // A Node: its address, which is its LAN address unless it roams (then a mesh address), and what it serves.
            (Some(state), _, Some(address)) if resource.kind == "Node" => {
                // (A node the leader has moved onto the mesh keeps its LAN address in `status.lan`.)
                let mesh = if resource.spec["roaming"] == true || status["lan"].is_string() {
                    " (mesh)"
                } else {
                    ""
                };
                let serves = serves_summary(status);
                let why = unschedulable_text(&resource.spec)
                    .map(|why| format!("; {why}"))
                    .unwrap_or_default();
                format!("{state} at {}{mesh}{serves}{why}", clean(address))
            }
            (Some(state), _, Some(address)) => format!("{state} at {}", clean(address)),
            // An encrypted Volume that is not open says why (T-1030).
            (Some(state), ..) if resource.kind == "Volume" && status["reason"].is_string() => {
                format!("{state}: {}", clean(status["reason"].as_str().unwrap_or_default()))
            }
            (Some(state), ..) | (None, _, Some(state)) => clean(state),
            _ => String::new(),
        },
    }
}

/// Why a Node takes no workloads, from its taints: the update's cordon and the drain, each put on by
/// an update plan (named), by an operator (`owner`), or with no stamp at all, which no plan's end
/// lifts (an operator does that by hand). `None` when it takes them.
fn unschedulable_text(spec: &serde_json::Value) -> Option<String> {
    let said: Vec<String> = spec["taints"]
        .as_array()?
        .iter()
        .filter_map(|taint| {
            let what = match taint["key"].as_str()? {
                "kith.dev/update" => "update cordon",
                "kith.dev/drain" => "drain",
                _ => return None,
            };
            let value = taint["value"].as_str().unwrap_or_default();
            let owner = value == "owner" || value.starts_with("owner;");
            let plan = value.strip_prefix("owner;").unwrap_or(value).strip_prefix("plan:");
            Some(match (plan, owner) {
                (Some(plan), _) => format!("{what} of update plan {plan}"),
                (None, true) => format!("{what} by an operator"),
                (None, false) => format!("{what}, unstamped: no plan's end lifts it"),
            })
        })
        .collect();
    (!said.is_empty()).then(|| format!("unschedulable: {}", said.join("; ")))
}

#[cfg(test)]
mod unschedulable_tests {
    use super::unschedulable_text;
    use serde_json::json;

    #[test]
    fn get_node_says_why_a_node_is_unschedulable_by_plan_operator_or_unstamped() {
        let by_plan = json!({ "taints": [{ "key": "kith.dev/update", "effect": "noSchedule", "value": "plan:web" }] });
        assert_eq!(
            unschedulable_text(&by_plan).as_deref(),
            Some("unschedulable: update cordon of update plan web")
        );
        // An operator cordoned it first, then the update drained it: the drain is the plan's, the cordon the operator's.
        let both = json!({ "taints": [
            { "key": "kith.dev/update", "effect": "noSchedule", "value": "owner;plan:web" },
            { "key": "kith.dev/drain", "effect": "noExecute", "value": "owner" },
        ] });
        assert_eq!(
            unschedulable_text(&both).as_deref(),
            Some("unschedulable: update cordon of update plan web; drain by an operator")
        );
        // The n21 case: an update cordon with no plan stamp, and a drain an operator put on.
        let unstamped = json!({ "taints": [{ "key": "kith.dev/update", "effect": "noSchedule" }] });
        assert_eq!(
            unschedulable_text(&unstamped).as_deref(),
            Some("unschedulable: update cordon, unstamped: no plan's end lifts it")
        );
        assert_eq!(unschedulable_text(&json!({ "taints": [] })), None);
        assert_eq!(
            unschedulable_text(&json!({ "taints": [{ "key": "example.com/other" }] })),
            None
        );
    }
}

/// What a Node says it serves (`status.serves`), for its STATUS: `; serves dns 53, ingress`, or nothing.
/// An ingress that has not got its ports says why: `ingress (not yet: port 443: Address already in use)`.
fn serves_summary(status: &serde_json::Value) -> String {
    let serves = &status["serves"];
    let mut said = Vec::new();
    if let Some(port) = serves["dns"].as_u64() {
        said.push(format!("dns {port}"));
    }
    if serves["ingress"] == true {
        said.push(match serves["waiting"].as_str() {
            // (A node's own words: one line, and nothing a terminal acts on.)
            Some(why) => {
                let why = why.lines().next().unwrap_or_default();
                format!("ingress (not yet: {})", why.replace(char::is_control, ""))
            }
            None => "ingress".to_string(),
        });
    }
    if said.is_empty() {
        String::new()
    } else {
        format!("; serves {}", said.join(", "))
    }
}

/// A kind as a command needs it: one of kith's own, or one a KindDefinition in the
/// cluster makes.
struct Kind {
    kind: String,
    namespaced: bool,
    /// The columns `kith get` shows for it (name, dotted path), when it says.
    columns: Vec<(String, String)>,
    /// The schema of its spec (a made kind's only: kith's own have a whole one).
    schema: serde_json::Value,
}

impl Kind {
    /// The kind called `name`, in any case; the cluster is asked only when it is not kith's own.
    fn find(name: &str, backend: &dyn Fn() -> Result<Backend, String>) -> Result<Kind, String> {
        if let Some(own) = kith_api::kind(name) {
            return Ok(Kind {
                kind: own.kind.into(),
                namespaced: own.namespaced,
                columns: Vec::new(),
                schema: serde_json::Value::Null,
            });
        }
        let unknown = |why: &str| {
            fail(format!(
                "error: unknown kind `{name}` (`kith schema` lists the kinds{why})"
            ))
        };
        let defined = match backend().and_then(|backend| backend.list(Some("KindDefinition"))) {
            Ok(defined) => defined,
            Err(e) => return unknown(&format!("; the cluster's own could not be asked for: {e}")),
        };
        let made = |d: &&Resource| {
            d.spec["kind"]
                .as_str()
                .is_some_and(|kind| kind.eq_ignore_ascii_case(name))
        };
        let Some(definition) = defined.iter().find(made) else {
            return unknown("");
        };
        let columns = definition.spec["columns"].as_array().into_iter().flatten();
        let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().replace(char::is_control, "");
        Ok(Kind {
            kind: text(&definition.spec["kind"]),
            namespaced: definition.spec["namespaced"] != false,
            columns: columns
                .map(|column| (text(&column["name"]), text(&column["path"])))
                .collect(),
            schema: definition.spec["schema"].clone(),
        })
    }

    fn key(&self, name: &str, namespace: Option<&str>) -> String {
        match self.namespaced {
            true => format!("{}/{}/{name}", self.kind, namespace.unwrap_or(DEFAULT_NAMESPACE)),
            false => format!("{}/{name}", self.kind),
        }
    }
}

impl Target {
    fn key(&self, backend: &dyn Fn() -> Result<Backend, String>) -> Result<String, String> {
        let (kind, name) = match (self.target.split_once('/'), &self.name) {
            (Some((kind, name)), None) => (kind, name),
            (None, Some(name)) => (self.target.as_str(), name.as_str()),
            _ => return fail("name the resource as KIND/NAME or KIND NAME"),
        };
        Ok(Kind::find(kind, backend)?.key(name, self.namespace.as_deref()))
    }
}

/// What a file in kith's own language gives (README: kith's own language), or all that
/// is wrong with it, each with its place. `listed`: it is one of a directory, where a
/// file that is only there to be imported gives nothing and is no mistake.
fn lang(path: &Path, listed: bool) -> Result<Vec<Resource>, Vec<String>> {
    // (Imports are of files beside it: its directory is all it can read.)
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let beside = kith_lang::dir(dir.unwrap_or(Path::new(".")));
    // (The file that was named may be a link, as a YAML file may: what it imports may not.)
    let named = std::fs::read_to_string(path).map_err(|e| e.to_string());
    let read = |file: &str| if file == name { named.clone() } else { beside(file) };
    let found = match listed {
        true => kith_lang::resources_if_any(&name, &read, &[]),
        false => kith_lang::resources(&name, &read, &[]),
    };
    // (A place is said by the file's name in that directory: here, by its path.)
    let shown = |wrong: kith_lang::Error| match (&wrong.at, dir) {
        (Some(_), Some(dir)) => format!("{}/{wrong}", dir.display()),
        (Some(_), None) => wrong.to_string(),
        (None, _) => format!("{}: {wrong}", path.display()),
    };
    found.map_err(|wrong| wrong.into_iter().map(shown).collect())
}

/// Read and validate every document in the given files. All problems are
/// reported at once, each as `file:line:column: message`.
fn load(files: &Files) -> Result<Vec<Resource>, String> {
    let mut paths = Vec::new();
    for path in &files.files {
        if path.is_dir() {
            let entries = std::fs::read_dir(path).or_else(|e| fail(format!("{}: {e}", path.display())))?;
            let mut found: Vec<PathBuf> = entries
                .filter_map(|e| Some(e.ok()?.path()))
                .filter(|p| {
                    matches!(
                        p.extension().and_then(|e| e.to_str()),
                        Some("yaml" | "yml" | "json" | "kith")
                    )
                })
                .collect();
            found.sort();
            paths.extend(found.into_iter().map(|found| (found, true)));
        } else {
            paths.push((path.clone(), false));
        }
    }
    let (mut resources, mut errors) = (Vec::new(), Vec::new());
    for (path, listed) in paths {
        if path.extension().is_some_and(|extension| extension == "kith") {
            match lang(&path, listed) {
                Ok(found) => resources.extend(found),
                Err(wrong) => errors.extend(wrong),
            }
            continue;
        }
        let (name, src) = if path.as_os_str() == "-" {
            STDIN_WAS_INPUT.store(true, std::sync::atomic::Ordering::SeqCst);
            let mut src = String::new();
            std::io::stdin()
                .read_to_string(&mut src)
                .or_else(|e| fail(format!("stdin: {e}")))?;
            ("<stdin>".to_string(), src)
        } else {
            let src = std::fs::read_to_string(&path).or_else(|e| fail(format!("{}: {e}", path.display())))?;
            (path.display().to_string(), src)
        };
        match Resource::from_source(&src) {
            Err(e) => errors.push(e.render(&name, &src)),
            Ok(docs) => {
                for doc in docs {
                    match doc {
                        Ok(resource) => resources.push(resource),
                        Err(e) => errors.push(e.render(&name, &src)),
                    }
                }
            }
        }
    }
    if errors.is_empty() {
        for resource in &resources {
            for field in resource.not_acted_on() {
                let key = resource.key();
                eprintln!("note: {key}: spec.{field} is kept and not acted on (nothing in kith reads it)");
            }
        }
        Ok(resources)
    } else {
        Err(errors.join("\n"))
    }
}

/// Print a unit's output from kithd's `path` (`kith logs`, and `kith launch` following its Job):
/// from `tail` lines back or the start; with `follow`, until no more may come. False when stdout
/// was closed first (`kith logs | head`). It is written to `out`.
fn stream_logs(
    kithd: &Kithd,
    path: &str,
    tail: Option<u64>,
    follow: bool,
    out: &mut dyn std::io::Write,
) -> Result<bool, String> {
    let mut from = tail.map_or("&offset=0".into(), |lines| format!("&tail={lines}"));
    loop {
        let reply: serde_json::Value = request(kithd, "GET", &format!("{path}{from}"), b"")?;
        let data = reply["data"].as_str().unwrap_or_default();
        // (A reader that has gone ends the logs, which go on in kithd; any other failure to write
        // them is the command's, not a success.)
        if let Err(e) = out.write_all(data.as_bytes()).and_then(|()| out.flush()) {
            return match e.kind() {
                std::io::ErrorKind::BrokenPipe => Ok(false),
                _ => Err(format!("writing the logs: {e}")),
            };
        }
        from = format!("&offset={}", reply["next"].as_u64().unwrap_or(0));
        if data.is_empty() {
            // Drained. Without -f that is all; with it, wait for more while more may come.
            if !follow || reply["more"] != true {
                return Ok(true);
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
}

fn print_table<const N: usize>(header: [&str; N], rows: Vec<[String; N]>) {
    print_rows(&header, &rows.into_iter().map(Vec::from).collect::<Vec<_>>());
}

fn print_rows(header: &[&str], rows: &[Vec<String>]) {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| shown(cell)).collect())
        .collect();
    let rows = rows.as_slice();
    let mut widths: Vec<usize> = header.iter().map(|title| title.chars().count()).collect();
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let cols: Vec<String> = cells.iter().zip(&widths).map(|(c, w)| format!("{c:<w$}")).collect();
        println!("{}", cols.join("  ").trim_end());
    };
    line(header.to_vec());
    for row in rows {
        line(row.iter().map(String::as_str).collect());
    }
}

/// Where a machine's code is said to kithd, of `ADDRESS=CODE` as it was typed.
fn approval(said: &str) -> Result<String, String> {
    let (mac, code) = said
        .split_once('=')
        .ok_or("--approve ADDRESS=CODE: the machine's network card, and the code it shows")?;
    let code: String = code.chars().filter(char::is_ascii_alphanumeric).collect();
    let good = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '-';
    match mac.chars().all(good) && !code.is_empty() {
        true => Ok(format!("/v1/netboot?mac={mac}&code={code}")),
        false => Err(format!(
            "--approve {said}: a card is 52:54:00:12:34:56, and a code is letters and digits"
        )),
    }
}

/// The nodes' certificates as `kith node status` says them: a line for each, and what is wrong with them.
fn certificates_said(said: &serde_json::Value) -> (Vec<String>, Vec<String>) {
    let ends = |left: i64| {
        let (days, hours) = (left.unsigned_abs() / 86_400, left.unsigned_abs() / 3600);
        let long = if days >= 2 {
            format!("{days} days")
        } else {
            format!("{hours} hours")
        };
        if left < 0 {
            format!("ended {long} ago")
        } else {
            format!("ends in {long}")
        }
    };
    let by: Vec<&str> = said["by"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|name| name.as_str())
        .collect();
    let by = if by.is_empty() {
        "no node known".into()
    } else {
        by.join(", ")
    };
    let (mut lines, mut warnings) = (Vec::new(), Vec::new());
    for one in said["nodes"].as_array().into_iter().flatten() {
        let node = one["node"].as_str().unwrap_or_default();
        let ends = ends(one["left"].as_i64().unwrap_or_default());
        lines.push(format!("certificate of {node} {ends}"));
        if one["overdue"] == true {
            warnings.push(format!(
                "the certificate of {node} {ends} and is not made again. Who makes them: {by}. Is that node there? \
                 The cluster goes on without it while a majority of its voters is there"
            ));
        }
    }
    if let Some(left) = said["people"].as_i64().filter(|_| !warnings.is_empty()) {
        warnings.push(format!(
            "what this node shows kubectl, a browser and kith --server {}: they turn away then, and docs/guide/cluster.md \
             says how to get in without it",
            ends(left)
        ));
    }
    if let Some(why) = said["waits"].as_str() {
        lines.push(format!("certificates are made for ten years for now: {why}"));
    }
    (lines, warnings)
}

/// The `--spec` file of the features NAME's hardware wants (`status.os.wants`, from its PCI cards
/// matched by os/features' `# pci:` ids), for os/build.sh. A name that is not a feature name is
/// refused: os/build.sh reads the list as names, so a comma in one would add a feature.
fn features_spec(node: &Resource) -> Result<String, String> {
    let name = &node.metadata.name;
    let wants = node
        .status
        .as_ref()
        .and_then(|status| status["os"]["wants"].as_array())
        .ok_or_else(|| {
            format!("{name} has not said what its hardware wants: it runs no kith OS, or its kithd is older")
        })?;
    let names = wants
        .iter()
        .map(|want| {
            want.as_str()
                .filter(|want| {
                    !want.is_empty()
                        && want
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
                .ok_or_else(|| format!("{name}'s wants are not feature names"))
        })
        .collect::<Result<Vec<&str>, String>>()?;
    let mut text = if names.is_empty() {
        format!("# {name}: no feature matches its PCI cards, so none is wanted\n")
    } else {
        format!("# {name}: the features its hardware wants, from its PCI cards (os/features' # pci: ids)\n")
    };
    text.push_str(&format!("features: [{}]\n", names.join(", ")));
    Ok(text)
}

/// What `kith node encrypt` says of the node's answer: its recovery key, shown once, and what
/// happens next; or that an encryption not yet started was taken away.
fn encrypt_text(name: &str, cancel: bool, said: &serde_json::Value) -> Result<String, String> {
    if cancel {
        return Ok(format!(
            "{name}'s encryption is cancelled: nothing was encrypted, and its state is as it was.\n"
        ));
    }
    let key = said["recovery"].as_str().ok_or(format!(
        "No recovery key was shown. If {name} marked its state before this failed, `kith node encrypt {name} --cancel` takes the mark away until it starts."
    ))?;
    Ok(format!(
        "{name}'s recovery key, shown this once and kept nowhere: write it down. {name} restarts now and encrypts its state as it starts, which takes a while: it is down until that is done. Typed at {name}'s console when it starts and no node hands its key out, the key opens its state. `kith node encrypt {name} --cancel` takes the encryption away only until it starts. On flash, old plain blocks may survive: see the cluster guide.\n\n    {key}\n"
    ))
}

/// The private key `identity cert` writes, from kithd's reply to the request. With `--node-key` the node made
/// the key, so its reply must carry it: without one, nothing is written (a reply without it would leave
/// NAME.key empty and say success). Without the flag the key made here is written, unless the reply
/// carries one (an older kithd makes its own; its reply's is then the one written, and said).
fn cert_key(node_key: bool, made: &serde_json::Value, private: &str) -> Result<String, String> {
    match made["key"].as_str().filter(|key| !key.is_empty()) {
        Some(key) => Ok(key.to_string()),
        None if node_key => Err(
            "error: kithd's reply has no key, and --node-key asks for the node to make one: nothing was written".into(),
        ),
        None => Ok(private.to_string()),
    }
}

#[cfg(test)]
mod cert_key_tests {
    use super::cert_key;
    use serde_json::json;

    /// `--node-key` writes the node's key, and refuses a reply with none before any file is written.
    #[test]
    fn node_key_needs_a_key_in_the_reply() {
        let made = json!({ "key": "NODE-KEY", "cert": "c" });
        assert_eq!(cert_key(true, &made, "").unwrap(), "NODE-KEY");
        let empty = json!({ "key": "", "cert": "c" });
        let refused = cert_key(true, &empty, "").unwrap_err();
        assert!(refused.contains("nothing was written"), "{refused}");
        assert!(cert_key(true, &json!({ "cert": "c" }), "").is_err());
    }

    /// Without the flag the key made here is written, unless an older kithd's reply carries its own.
    #[test]
    fn the_key_made_here_is_written_unless_the_reply_has_one() {
        assert_eq!(cert_key(false, &json!({ "cert": "c" }), "LOCAL").unwrap(), "LOCAL");
        assert_eq!(
            cert_key(false, &json!({ "key": "", "cert": "c" }), "LOCAL").unwrap(),
            "LOCAL"
        );
        assert_eq!(cert_key(false, &json!({ "key": "OLD" }), "LOCAL").unwrap(), "OLD");
    }
}

/// What `kith delete` (`--now`: `now`) says of the answer it got. A Release with delete hooks that is only
/// marked is being deleted: its hooks run before it goes, and one that is held says why. One removed with
/// its hooks not run (asked for, or below the format that runs them, for which every node must be updated
/// first) says so, plainly.
fn deletion_message(key: &str, answer: &kith_api::Resource, now: bool) -> String {
    let status = answer.status.as_ref();
    let flag = |name: &str| status.is_some_and(|status| status[name] == true);
    let had_hooks = status.is_some_and(|status| status["deleteJobs"].as_array().is_some_and(|jobs| !jobs.is_empty()));
    // (One with something installed and no record: nobody can say that it had none.)
    let unknown = status.is_some_and(|status| !status["version"].is_null() && !status["deleteJobs"].is_array());
    if now && answer.kind == "Release" && unknown {
        return format!("{key} deleted; whether it had delete hooks was not known, and none ran");
    }
    if now && (had_hooks || flag("deleting")) {
        return format!("{key} deleted without its delete hooks");
    }
    if flag("deleting") && !flag("hooksFinished") {
        let held = status.filter(|status| status["state"] == "error");
        return match held.and_then(|status| status["message"].as_str()) {
            Some(why) => format!("{key} being deleted, and held: {why}"),
            None => format!("{key} being deleted: its delete hooks run before it goes"),
        };
    }
    if had_hooks && !flag("deleting") {
        return format!(
            "{key} deleted; its delete hooks ran none: they run once every node is updated to the format that runs them"
        );
    }
    format!("{key} deleted")
}

#[cfg(test)]
mod deletion_message_tests {
    use super::deletion_message;

    fn release(status: serde_json::Value) -> kith_api::Resource {
        let text = "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: mine, namespace: shop }\nspec: { package: { name: maps } }\n";
        let mut release = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        release.status = Some(status);
        release
    }

    /// A marked Release is "being deleted", and a finished one is "deleted".
    #[test]
    fn a_marked_release_is_being_deleted_and_a_finished_one_is_deleted() {
        let marked = release(serde_json::json!({ "deleting": true }));
        assert_eq!(
            deletion_message("Release/shop/mine", &marked, false),
            "Release/shop/mine being deleted: its delete hooks run before it goes"
        );
        // (Asked again while it is held: why, and what helps.)
        let held = release(serde_json::json!({ "deleting": true, "state": "error", "message": "it failed" }));
        assert_eq!(
            deletion_message("Release/shop/mine", &held, false),
            "Release/shop/mine being deleted, and held: it failed"
        );
        assert_eq!(
            deletion_message("Release/shop/mine", &held, true),
            "Release/shop/mine deleted without its delete hooks"
        );
        let done = release(serde_json::json!({ "deleting": true, "hooksFinished": true }));
        assert_eq!(
            deletion_message("Release/shop/mine", &done, false),
            "Release/shop/mine deleted"
        );
    }

    /// A Release with delete hooks removed without them says its hooks ran none, and why.
    #[test]
    fn a_release_removed_with_hooks_not_run_says_so() {
        let removed = release(serde_json::json!({ "deleteJobs": [{ "kind": "Job" }] }));
        let said = deletion_message("Release/shop/mine", &removed, false);
        assert!(said.contains("its delete hooks ran none"), "{said}");
        assert!(said.contains("once every node is updated"), "{said}");
        let plain = release(serde_json::json!({ "version": "1.0.0", "deleteJobs": [] }));
        assert_eq!(
            deletion_message("Release/shop/mine", &plain, true),
            "Release/shop/mine deleted"
        );
        // With `--now`, one with a version and no record: not said to have had none.
        for status in [
            serde_json::json!({ "version": "1.0.0" }),
            serde_json::json!({ "version": "1.0.0", "deleteJobs": "x" }),
        ] {
            assert_eq!(
                deletion_message("Release/shop/mine", &release(status), true),
                "Release/shop/mine deleted; whether it had delete hooks was not known, and none ran"
            );
        }
        let refused = release(serde_json::json!({ "state": "error" }));
        assert_eq!(
            deletion_message("Release/shop/mine", &refused, true),
            "Release/shop/mine deleted"
        );
    }
}

#[cfg(test)]
mod node_encrypt_tests {
    use super::{Cli, Command, NodeCommand, encrypt_text};
    use clap::Parser;
    use serde_json::json;

    #[test]
    fn node_encrypt_takes_a_name_and_cancel_and_nothing_else() {
        let parsed = |args: &[&str]| match Cli::try_parse_from(args).map(|cli| cli.command) {
            Ok(Command::Node {
                command: NodeCommand::Encrypt { name, cancel },
            }) => Some((name, cancel)),
            _ => None,
        };
        assert_eq!(parsed(&["kith", "node", "encrypt", "n1"]), Some(("n1".into(), false)));
        assert_eq!(
            parsed(&["kith", "node", "encrypt", "n1", "--cancel"]),
            Some(("n1".into(), true))
        );
        assert_eq!(parsed(&["kith", "node", "encrypt"]), None);
        assert_eq!(parsed(&["kith", "node", "encrypt", "n1", "--now"]), None);
    }

    #[test]
    fn node_encrypt_shows_the_recovery_key_once_and_says_what_next() {
        let key = "0123 4567 89ab cdef 0123 4567 89ab cdef";
        let text = encrypt_text("n1", false, &json!({ "node": "n1", "recovery": key })).unwrap();
        assert_eq!(text.matches(key).count(), 1, "{text}");
        assert!(text.contains("restarts") && text.contains("--cancel"), "{text}");
        assert!(text.contains("On flash, old plain blocks may survive"), "{text}");
        assert!(encrypt_text("n1", false, &json!({ "node": "n1" })).is_err());
    }

    #[test]
    fn node_encrypt_cancel_says_so_and_shows_no_key() {
        let text = encrypt_text("n1", true, &json!({ "node": "n1", "cancelled": true })).unwrap();
        assert!(text.contains("cancelled") && !text.contains("recovery"), "{text}");
    }
}

#[cfg(test)]
mod passphrase_tests {
    use super::{Source, passphrase_source};

    #[test]
    fn the_admin_passphrase_comes_from_the_terminal_or_one_stdin_line_never_a_manifest() {
        assert_eq!(passphrase_source(true, false), Source::Tty);
        assert_eq!(passphrase_source(true, true), Source::Tty);
        assert_eq!(passphrase_source(false, false), Source::Stdin);
        assert_eq!(passphrase_source(false, true), Source::Refuse);
    }

    #[test]
    fn a_read_another_node_may_pass_on_is_signed_and_the_rest_are_not() {
        // (The list is kith-api's, shared with kithd: its own test checks each route.)
        assert!(kith_api::passed_on("GET", "/v1/logs/Workload/default/web?replica=0"));
        assert!(kith_api::passed_on("GET", "/v1/volumes/default/data/files"));
        assert!(!kith_api::passed_on("GET", "/v1/cluster"));
        assert!(!kith_api::passed_on("GET", "/v1/resources?namespace=default"));
    }

    #[test]
    fn node_status_says_when_certificates_end_and_warns_of_one_not_made_again() {
        let day = 86_400;
        let said = super::certificates_said(&serde_json::json!({ "by": [], "waits": null, "people": 397 * day,
            "nodes": [{ "node": "alpha", "left": 14 * day, "overdue": false }] }));
        assert!(said.1.is_empty(), "nothing is wrong yet");
        let (lines, warnings) = super::certificates_said(
            &serde_json::json!({ "by": ["alpha"], "waits": null, "people": 390 * day, "nodes": [
            { "node": "alpha", "left": 14 * day + 5, "overdue": false },
            { "node": "beta", "left": 7 * day, "overdue": true },
            { "node": "gamma", "left": -3 * day, "overdue": true },
            { "node": "delta", "left": 30 * 3600, "overdue": true },
        ] }),
        );
        assert_eq!(
            lines,
            [
                "certificate of alpha ends in 14 days",
                "certificate of beta ends in 7 days",
                "certificate of gamma ended 3 days ago",
                "certificate of delta ends in 30 hours"
            ]
        );
        assert_eq!(warnings.len(), 4);
        assert!(
            warnings[3].contains("kith --server ends in 390 days"),
            "{}",
            warnings[3]
        );
        assert!(
            warnings[0].contains("certificate of beta ends in 7 days") && warnings[0].contains("makes them: alpha.")
        );
        // A cluster that waits says for whom, and a kithd from before says nothing.
        let waits =
            serde_json::json!({ "by": [], "nodes": [], "waits": "node x runs a kithd that knows no short ones" });
        assert!(super::certificates_said(&waits).0[0].contains("ten years for now: node x"));
        assert_eq!(super::certificates_said(&serde_json::Value::Null), (vec![], vec![]));
    }

    #[test]
    fn a_streamed_put_is_refused_where_writes_must_be_signed_and_says_why() {
        use super::streamed_refusal;
        let why = streamed_refusal(&serde_json::json!({"signing": "required"})).unwrap();
        assert!(
            why.contains("as a stream") && why.contains("spec.signing: required"),
            "{why}"
        );
        assert!(streamed_refusal(&serde_json::json!({"signing": "open"})).is_none());
    }
}

#[cfg(test)]
mod peer_tests {
    use super::{Cli, peer_text};
    use clap::Parser;
    use serde_json::json;

    /// As `rsync -e 'kith exec'` calls it: the pod, then the command with its own flags.
    #[test]
    fn exec_takes_the_command_as_rsync_sends_it() {
        let exec = |args: &[&str]| match Cli::try_parse_from(args).map(|cli| cli.command) {
            Ok(super::Command::Exec {
                pod,
                namespace,
                container,
                argv,
            }) => Some((pod, namespace, container, argv)),
            _ => None,
        };
        let (pod, namespace, container, argv) = exec(&[
            "kith",
            "exec",
            "w-1",
            "rsync",
            "--server",
            "-logDtpre.iLsfxCIvu",
            ".",
            "/work/",
        ])
        .unwrap();
        assert_eq!((pod.as_str(), namespace.as_str(), container), ("w-1", "default", None));
        assert_eq!(argv, ["rsync", "--server", "-logDtpre.iLsfxCIvu", ".", "/work/"]);
        let (_, namespace, container, argv) =
            exec(&["kith", "exec", "-n", "ci", "-c", "py", "w-0", "--", "python3", "-V"]).unwrap();
        assert_eq!((namespace.as_str(), container.as_deref()), ("ci", Some("py")));
        assert_eq!(argv, ["python3", "-V"]);
        assert!(exec(&["kith", "exec", "w-0"]).is_none(), "a command is needed");
    }

    #[test]
    fn peer_add_asks_for_a_name_a_node_and_a_level() {
        let cli = Cli::try_parse_from(["kith", "peer", "add", "phone", "--node", "n1", "--level", "family"]);
        assert!(cli.is_ok());
        assert!(Cli::try_parse_from(["kith", "peer", "add", "phone", "--node", "n1"]).is_err());
        assert!(Cli::try_parse_from(["kith", "peer", "add", "--node", "n1", "--level", "family"]).is_err());
    }

    #[test]
    fn peer_add_replace_is_a_flag_and_off_unless_given() {
        use super::{Command, PeerCommand};
        let replace_of = |args: &[&str]| match Cli::try_parse_from(args).unwrap().command {
            Command::Peer {
                command: PeerCommand::Add { replace, .. },
            } => replace,
            _ => panic!("not peer add"),
        };
        let base = ["kith", "peer", "add", "phone", "--node", "n1", "--level", "family"];
        assert!(!replace_of(&base));
        assert!(replace_of(&[&base[..], &["--replace"]].concat()));
    }

    #[test]
    fn peer_add_prints_the_configuration_and_says_it_is_shown_once() {
        let answer = json!({
            "name": "phone", "node": "n1", "level": "family",
            "publicKey": "cHVibGlj",
            "addresses": {"ipv4": "100.89.0.2", "ipv6": "fd00::2"},
            "config": "[Interface]\nPrivateKey = c2VjcmV0\nAddress = 100.89.0.2/32\n\n[Peer]\nPublicKey = bm9kZQ==\n",
        });
        let text = peer_text(&answer).unwrap();
        assert!(text.contains("shown this once"), "{text}");
        assert!(text.contains("kept nowhere"), "{text}");
        assert!(text.contains("whoever has it is this peer"), "{text}");
        assert!(text.contains("[Interface]\nPrivateKey = c2VjcmV0\n"), "{text}");
        assert!(text.contains("phone"), "{text}");
        // An answer with no configuration is no answer: nothing is printed as one.
        assert!(peer_text(&json!({"name": "phone"})).is_err());
    }
}

#[cfg(test)]
mod drain_tests {
    use super::drain_text;
    use serde_json::json;

    #[test]
    fn pull_progress_shows_in_the_status_column_while_an_image_is_pulled() {
        use kith_api::Resource;
        let workload = |status: serde_json::Value| {
            let workload = json!({
                "apiVersion": "kith.dev/v1", "kind": "Workload", "metadata": { "name": "web" },
                "spec": {}, "status": status,
            });
            super::status_summary(&serde_json::from_value::<Resource>(workload).unwrap())
        };
        let pull = json!({ "layers": 3, "layersTotal": 7, "bytes": 12_000_000, "bytesTotal": 40_000_000 });
        let pulling = workload(json!({ "ready": 0, "replicas": 1, "containers": [
            { "name": "web", "message": "pending", "pull": pull },
        ]}));
        assert_eq!(pulling, "0/1 ready: pulling 3 of 7 layers, 12 of 40 MB");
        // Small images count in KB; a container that does not pull says what it said.
        let small = json!({ "layers": 0, "layersTotal": 1, "bytes": 0, "bytesTotal": 4_500 });
        let said = workload(json!({ "ready": 0, "replicas": 1, "containers": [
            { "name": "a", "message": "stopped" }, { "name": "b", "pull": small },
        ]}));
        assert_eq!(said, "0/1 ready: pulling 0 of 1 layers, 0.0 of 4.5 KB");
        let plain =
            workload(json!({ "ready": 0, "replicas": 1, "containers": [{ "name": "a", "message": "stopped" }] }));
        assert_eq!(plain, "0/1 ready: stopped");
        assert_eq!(
            workload(json!({ "ready": 1, "replicas": 1, "containers": [{ "name": "a" }] })),
            "1/1 ready"
        );
    }

    #[test]
    fn update_plan_status_shows_the_phase_and_one_clean_reason_line() {
        let summary = |kind, status| {
            let resource = json!({
                "apiVersion": "kith.dev/v1", "kind": kind, "metadata": { "name": "next" },
                "spec": {}, "status": status,
            });
            super::status_summary(&serde_json::from_value(resource).unwrap())
        };
        let paused = json!({ "phase": "Paused", "reason": "slot failed\nmore" });
        assert_eq!(summary("UpdatePlan", paused.clone()), "Paused: slot failed");
        assert_eq!(summary("Other", paused), "");
        assert_eq!(
            summary("UpdatePlan", json!({ "phase": "Waiting", "reason": "" })),
            "Waiting"
        );
        assert_eq!(summary("UpdatePlan", json!({ "phase": "Done" })), "Done");
        let controls = json!({ "phase": "Drai\tning", "reason": "moving\u{1b} replicas\r\nmore" });
        assert_eq!(summary("UpdatePlan", controls), "Draining: moving replicas");
    }

    #[test]
    fn a_volume_not_open_says_why_in_the_status_column() {
        use kith_api::Resource;
        let volume = |status: serde_json::Value| {
            let volume = json!({
                "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "data" },
                "spec": {}, "status": status,
            });
            super::status_summary(&serde_json::from_value::<Resource>(volume).unwrap())
        };
        assert_eq!(
            volume(json!({ "state": "pending", "reason": "no seed\u{1b}[2J" })),
            "pending: no seed[2J"
        );
        assert_eq!(volume(json!({ "state": "bound" })), "bound");
    }

    #[test]
    fn drain_says_what_moves_stays_and_what_is_lost_before_anything_changes() {
        let plan = [
            json!({"key": "Workload/web", "replica": "0", "outcome": "moves", "to": "b", "why": "",
                   "if_lost": "moves to another node once the node is lost, if one can take it"}),
            json!({"key": "Job/default/train", "replica": "0", "outcome": "stays", "to": null,
                   "why": "running here: a drain leaves it to finish",
                   "if_lost": "starts over on another node once the node is lost, if one can take it"}),
            json!({"key": "Workload/data", "replica": "0", "outcome": "stays", "to": null,
                   "why": "no other node can take it: 0/2 nodes can take it: 1 cordoned, 1 not enough cpu",
                   "if_lost": "moves to another node once the node is lost, if one can take it"}),
            json!({"key": "NodeWorkload/agent", "replica": null, "outcome": "removed", "to": null,
                   "why": "another NoExecute taint is on the node", "if_lost": "its copy comes back when the node does"}),
        ];
        let text = drain_text("a", &plan);
        assert_eq!(text.len(), 4, "{text:?}");
        assert_eq!(text[0], "  Workload/web#0 moves to b", "{text:?}");
        assert!(
            text[1].contains("Job/default/train#0 stays on a: running here"),
            "{text:?}"
        );
        // The last node that can run it: the drain keeps it, and says why.
        assert!(text[2].contains("stays on a: no other node can take it"), "{text:?}");
        assert!(text[3].starts_with("  NodeWorkload/agent comes off a:"), "{text:?}");
        assert_eq!(drain_text("a", &[]), ["nothing runs on a: nothing moves"]);
    }

    #[test]
    fn nodes_say_their_lan_address_or_that_they_are_on_the_mesh_and_what_they_serve() {
        use crate::table_row;
        use kith_api::Resource;
        let node = |spec: serde_json::Value, status: serde_json::Value| {
            let node = json!({
                "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": "n" },
                "spec": spec, "status": status,
            });
            serde_json::from_value::<Resource>(node).unwrap()
        };
        let warning = |value: serde_json::Value| {
            let n = node(
                json!({}),
                json!({"state":"ready","address":"local","accessUnconfirmed":value}),
            );
            table_row(&n)[4].clone()
        };
        assert_eq!(warning(json!(true)), "ready at local, node reports unconfirmed access");
        assert_eq!(warning(json!(false)), "ready at local");
        assert_eq!(warning(json!("untrusted")), "ready at local");
        let lan = node(
            json!({}),
            json!({ "address": "192.0.2.7:7443", "state": "ready", "serves": { "dns": 53, "ingress": true } }),
        );
        assert_eq!(lan.lan_address().map(|ip| ip.to_string()).as_deref(), Some("192.0.2.7"));
        assert_eq!(table_row(&lan)[4], "ready at 192.0.2.7:7443; serves dns 53, ingress");
        // An ingress that has not got its ports says why.
        let waits = json!({ "ingress": true, "waiting": "port 443: Address already in use" });
        let waits = node(
            json!({}),
            json!({ "address": "192.0.2.7:7443", "state": "ready", "serves": waits }),
        );
        assert_eq!(
            table_row(&waits)[4],
            "ready at 192.0.2.7:7443; serves ingress (not yet: port 443: Address already in use)"
        );
        // Moved onto the mesh by the leader: its LAN address is the one it was moved from.
        let moved = node(
            json!({}),
            json!({ "address": "[fd00::7]:7443", "lan": "192.0.2.7:7443", "state": "ready" }),
        );
        assert_eq!(
            moved.lan_address().map(|ip| ip.to_string()).as_deref(),
            Some("192.0.2.7")
        );
        assert_eq!(table_row(&moved)[4], "ready at [fd00::7]:7443 (mesh)");
        let roaming = node(
            json!({ "roaming": true }),
            json!({ "address": "10.8.0.4:7443", "state": "ready" }),
        );
        assert!(roaming.lan_address().is_none());
        assert_eq!(table_row(&roaming)[4], "ready at 10.8.0.4:7443 (mesh)");
        let plain = node(
            json!({}),
            json!({ "address": "198.51.100.9:7443", "state": "ready", "serves": {} }),
        );
        assert_eq!(table_row(&plain)[4], "ready at 198.51.100.9:7443");
    }

    #[test]
    fn get_cluster_home_says_the_house_address_endpoint_holder_and_since() {
        use crate::table_row;
        use kith_api::Resource;
        let cluster = |spec: serde_json::Value, status: Option<serde_json::Value>| {
            let mut cluster = json!({ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "house" }, "spec": spec });
            cluster["status"] = status.unwrap_or(serde_json::Value::Null);
            serde_json::from_value::<Resource>(cluster).unwrap()
        };
        let home = json!({ "home": { "address": "192.168.1.250/24", "endpoint": "house.example.org:51820" } });
        let held = json!({ "home": { "holder": "n1", "since": "2026-11-18T09:00:00Z" } });
        assert_eq!(
            table_row(&cluster(home.clone(), Some(held)))[4],
            "house 192.168.1.250/24, endpoint house.example.org:51820, held by n1 since 2026-11-18T09:00:00Z"
        );
        // Not held yet, and no endpoint: it says so, and no more.
        let bare = json!({ "home": { "address": "192.168.1.250/24" } });
        assert_eq!(
            table_row(&cluster(bare, None))[4],
            "house 192.168.1.250/24, held by no one yet"
        );
        // A Cluster with no house says nothing here.
        assert_eq!(table_row(&cluster(json!({}), None))[4], "");
        // What a node writes there cannot drive the terminal.
        let held = json!({ "home": { "holder": "n\u{1b}[2J", "since": "now" } });
        assert!(!table_row(&cluster(home, Some(held)))[4].contains('\u{1b}'));
    }

    #[test]
    fn features_spec_writes_all_for_a_node_that_wants_all() {
        use super::features_spec;
        use kith_api::Resource;
        let node = json!({
            "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": "gtx" },
            "spec": {}, "status": { "os": { "wants": ["all"] } },
        });
        let spec = features_spec(&serde_json::from_value::<Resource>(node).unwrap()).unwrap();
        assert!(spec.ends_with("features: [all]\n"), "{spec}");
    }

    #[test]
    fn node_features_prints_the_spec_the_node_wants() {
        use super::features_spec;
        use kith_api::Resource;
        let node = |status: serde_json::Value| {
            let node = json!({
                "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": "n1" },
                "spec": {}, "status": status,
            });
            serde_json::from_value::<Resource>(node).unwrap()
        };
        let spec = features_spec(&node(json!({ "os": { "wants": ["gpu-amd-phoenix", "nic-x"] } }))).unwrap();
        assert_eq!(
            spec,
            "# n1: the features its hardware wants, from its PCI cards (os/features' # pci: ids)\nfeatures: [gpu-amd-phoenix, nic-x]\n"
        );
        let none = features_spec(&node(json!({ "os": { "wants": [] } }))).unwrap();
        assert!(none.contains("# n1: no feature matches its PCI cards"), "{none}");
        assert!(none.ends_with("features: []\n"), "{none}");
        // Not a kith OS node (no status.os.wants at all): said, not an empty spec.
        assert!(features_spec(&node(json!({ "state": "ready" }))).is_err());
        // A name that is not a feature name is refused, so none can add a feature to the spec.
        assert!(features_spec(&node(json!({ "os": { "wants": ["a, gpu"] } }))).is_err());
    }

    #[test]
    fn an_empty_passphrase_signs_only_a_cluster_whose_key_it_made() {
        let made = super::signing::public(&super::signing::key("", "c-1"));
        assert!(super::made_of_empty(Some(&made), "c-1"));
        // (A key is the cluster's own: another cluster's, or one from a passphrase, is not an empty one's.)
        assert!(!super::made_of_empty(Some(&made), "c-2"));
        let typed = super::signing::public(&super::signing::key("x", "c-1"));
        assert!(!super::made_of_empty(Some(&typed), "c-1"));
        assert!(!super::made_of_empty(None, "c-1"));
    }

    #[test]
    fn disks_said_prints_nothing_a_node_sent_raw() {
        let said = json!({
            "known": [{ "disk": "sda\n[2J", "serial": "S1\u{202e}", "state": "ok\u{1b}", "id": "ab\nforged", "why": "x\ny" }],
            "unknown": [],
        });
        let out = super::disks_said(&said);
        // (The title and the row, then the line for the disks left alone: a row cannot be split in two.)
        let lines: Vec<_> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out:?}");
        assert!(lines[1].starts_with("  sda?[2J  ok?"), "{out:?}");
        assert!(!out.chars().any(|c| c == '\u{1b}' || c == '\u{202e}'), "{out:?}");
    }

    #[test]
    fn scan_said_has_a_row_for_each_id_with_its_link_and_prints_nothing_a_node_sent_raw() {
        let said = json!({
            "node": "alpha", "image": "debian:12", "ecosystem": "Debian:12", "packages": 90,
            "vulnerable": [
                { "name": "openssl", "version": "3.0.11-1", "ids": ["CVE-2023-5678", "DSA-5532-1"] },
                { "name": "ba\u{1b}sh", "version": "5.2", "ids": ["CVE-1"] },
            ],
        });
        let out = super::scan_said(&said);
        let lines: Vec<_> = out.lines().collect();
        assert_eq!(
            lines[0],
            "debian:12 on alpha: 90 packages (Debian:12), 2 with advisories in OSV"
        );
        assert!(
            lines[1].starts_with("PACKAGE") && lines[1].ends_with("ADVISORY"),
            "{out}"
        );
        assert!(
            lines[2].ends_with("CVE-2023-5678  https://osv.dev/vulnerability/CVE-2023-5678"),
            "{out}"
        );
        // (A package's name and version come once, on its first row.)
        assert!(
            lines[3].starts_with(' ') && lines[3].ends_with("https://osv.dev/vulnerability/DSA-5532-1"),
            "{out}"
        );
        assert!(lines[4].starts_with("ba?sh"), "{out}");
        assert!(!out.contains('\u{1b}'));
        // Format characters (a right-to-left override, a zero-width space, a byte-order mark) are not printed either.
        let tricky = super::scan_said(&json!({
            "node": "a\u{202e}b", "image": "i\u{200b}\u{feff}\u{2066}", "ecosystem": "E", "packages": 1,
            "vulnerable": [{ "name": "n\u{061c}", "version": "1", "ids": ["CVE-1\u{2069}"] }],
        }));
        assert!(
            !tricky
                .chars()
                .any(|c| ['\u{202e}', '\u{200b}', '\u{feff}', '\u{2066}', '\u{2069}', '\u{061c}'].contains(&c)),
            "{tricky:?}"
        );
        // A scan that did not read it all says so, and says what it left out.
        let partial = super::scan_said(&json!({
            "node": "a", "image": "i", "ecosystem": "E", "packages": 3, "skipped": 2, "incomplete": 1,
            "vulnerable": [],
        }));
        assert!(
            partial.contains("2 records") && partial.contains("not looked at"),
            "{partial}"
        );
        assert!(
            partial.contains("1 package") && partial.contains("more advisories"),
            "{partial}"
        );
        // Nothing found: the header alone.
        let clean = super::scan_said(
            &json!({ "node": "a", "image": "i", "ecosystem": "Alpine:v3.19", "packages": 3, "vulnerable": [] }),
        );
        assert_eq!(clean, "i on a: 3 packages (Alpine:v3.19), 0 with advisories in OSV\n");
    }
}

#[cfg(test)]
mod node_lock_tests {
    use super::{P256_SPKI, lock_path, lock_verb_path, person_key};

    #[test]
    fn node_lock_escapes_the_name_in_the_path_it_asks() {
        assert_eq!(super::escape("Volume/demo/a b%/é"), "Volume/demo/a%20b%25/%C3%A9");
        assert_eq!(lock_verb_path("n1", "pin"), "/v1/lock/n1/pin");
        assert_eq!(
            lock_verb_path("a/../b?x", "recovery"),
            "/v1/lock/a%2F..%2Fb%3Fx/recovery"
        );
        assert!(!lock_verb_path("n1/../../x", "encrypt").contains("/../"));
        assert_eq!(lock_path("a/b", "no-duress"), "/v1/lock/a%2Fb?do=no-duress");
        assert_eq!(lock_path("n1", "lock"), "/v1/lock/n1?do=lock");
        assert_eq!(
            lock_path("a/../b?x#y z", "wipe"),
            "/v1/lock/a%2F..%2Fb%3Fx%23y%20z?do=wipe"
        );
        assert!(!lock_path("n1&do=wipe", "lock").contains('&'));
    }

    /// (T-1407) The key `kith identity cert` makes is a P-256 pair: its public half is the
    /// SubjectPublicKeyInfo kithd checks, and its private half is the PKCS#8 that signs with it.
    #[test]
    fn a_person_key_is_a_p256_pair_that_the_public_half_names() {
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        let (private, public) = person_key().unwrap();
        assert!(private.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(public.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        let der = base64_decode_pem(&public);
        assert_eq!(der.len(), P256_SPKI.len() + 65, "a P-256 point after its prefix");
        assert_eq!(&der[..P256_SPKI.len()], &P256_SPKI[..], "a P-256 public key");
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = base64_decode_pem(&private);
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng).unwrap();
        assert_eq!(
            &der[P256_SPKI.len()..],
            pair.public_key().as_ref(),
            "the halves belong together"
        );
    }

    /// The DER in a PEM text, from its base64 lines (the test's own reader, not kithd's).
    fn base64_decode_pem(pem: &str) -> Vec<u8> {
        let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
        let mut bits = 0u32;
        let mut count = 0;
        let mut out = Vec::new();
        for byte in body.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => continue,
            };
            bits = bits << 6 | u32::from(value);
            count += 1;
            if count == 4 {
                out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
                bits = 0;
                count = 0;
            }
        }
        // (A last group of two or three letters is padded: one or two bytes of it.)
        if count > 0 {
            let bits = bits << (6 * (4 - count));
            let last = [(bits >> 16) as u8, (bits >> 8) as u8, bits as u8];
            out.extend_from_slice(&last[..count - 1]);
        }
        out
    }
}

#[cfg(test)]
mod set_value_tests {
    use super::set_value;
    use serde_json::json;

    /// `--set key=null` clears a default: it is YAML's null, in each spelling the resolver reads, not
    /// the text "null"; an empty value stays empty text.
    #[test]
    fn set_value_reads_the_null_spellings_as_null() {
        for spelling in ["null", "Null", "NULL", "~"] {
            assert_eq!(
                set_value(&format!("key={spelling}")).unwrap(),
                json!({ "key": null }),
                "{spelling}"
            );
        }
        assert_eq!(set_value("key=").unwrap(), json!({ "key": "" }));
        assert_eq!(set_value("a.key=null").unwrap(), json!({ "a": { "key": null } }));
    }
}

#[cfg(test)]
mod admin_key_tests {
    use super::{made_of_empty, signing};

    #[test]
    fn an_admin_key_made_of_an_empty_passphrase_is_recognised_for_its_cluster_only() {
        let empty = signing::public(&signing::key("", "c1"));
        assert!(made_of_empty(Some(&empty), "c1"));
        assert!(!made_of_empty(Some(&empty), "c2"), "the key is the cluster's own");
        assert!(!made_of_empty(Some(&signing::public(&signing::key("x", "c1"))), "c1"));
        assert!(!made_of_empty(None, "c1"));
    }
}
