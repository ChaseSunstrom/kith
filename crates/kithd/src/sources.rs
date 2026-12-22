//! Sources (PLAN.md §4.9): the node that leads the store keeps what a `Source` points
//! at (a path in a git repository, or an OCI artifact) applied. What a Source applied
//! is marked and kept to itself like a Release's: a Source applies into its own
//! namespace, and one in `kith-system` anywhere (that is the cluster's own).
//!
//! `approval: manual` holds a new revision in `status.pending` until `spec.approve`
//! names it. What a Source applied and someone changed since is put back, and listed in
//! `status.drift`: the source is what is true.
//! Applying one of these by hand is checked by `releases::claims` (releases.rs:470), not by
//! claims.rs, which covers DeviceClaims only.
//
// ponytail: git is the node's `git`, run as a program (a git inside kithd is several MB
// for what the program does); nothing is ever checked out, so no link in a repository
// is followed and no hook runs.

use crate::Shared;
use crate::registry::Login;
use crate::releases::{KEY, OWNER, REPOSITORY, Step, WRITER, carry_out, owner, reconcile, recorded, writer_may};
use kith_api::Resource;
use kith_api::kinds::{Approval, GitSource, RegistryCredentials, SourceSpec};
use kith_api::store::Store;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::sync::watch;

type Fallible<T> = Result<T, String>;

/// The most files a source may hold under its path, and the most bytes in them.
const FILES_LIMIT: usize = 2000;
const BYTES_LIMIT: u64 = 4 << 20;
/// The most resources one Source's files give.
pub(crate) const RESOURCES_LIMIT: usize = 2000;
/// How long git gets for one thing.
const PATIENCE: Duration = Duration::from_secs(120);
/// The most git may say in one go (the list of a big repository's files fits).
const OUTPUT_LIMIT: u64 = 16 << 20;
/// The most a git repository of a Source may take on disk, and the most of it git may
/// write to one file (a pack).
const DISK_LIMIT: u64 = 256 << 20;
/// How many Sources are fetched at once.
const FETCHES_AT_ONCE: usize = 4;
/// The longest a Source that keeps failing is left alone.
const BACKOFF_LIMIT: Duration = Duration::from_secs(3600);

/// What a source holds, at one revision.
#[derive(Debug, Clone, PartialEq)]
pub struct Fetched {
    pub revision: String,
    /// The YAML and JSON files under the path, by their path in the source.
    pub files: BTreeMap<String, String>,
    /// What is there and was not read, and why.
    pub skipped: Vec<String>,
    /// The resources in the files, once worked out (see `desired`).
    pub resources: OnceLock<Fallible<Vec<Resource>>>,
    /// What its Kubernetes manifests say that is taken and changes nothing (set with `resources`).
    pub said: OnceLock<Vec<String>>,
}

/// May a Source name this git URL? Over the network only (`file://` and this machine's plain
/// HTTP for tests, when kithd is told so): never a path on the node, never a transport that runs a
/// program.
pub fn url_allowed(url: &str, local: bool) -> Fallible<()> {
    let is = |schemes: &[&str]| schemes.iter().any(|scheme| url.starts_with(scheme));
    match is(&["https://", "ssh://"]) || (local && is(&["file://", "http://127.0.0.1:"])) {
        true => Ok(()),
        false => Err(format!("{url}: a git URL is https:// or ssh://")),
    }
}

/// The host a git or OCI URL names (`scheme://[user@]HOST[:port]/...`).
fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let rest = rest.split('/').next().unwrap_or_default();
    let rest = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    match rest.strip_prefix('[').and_then(|v6| v6.split_once(']')) {
        Some((v6, _)) => v6,
        None => rest.rsplit_once(':').map_or(rest, |(host, _)| host),
    }
}

/// Is this an address of this node or of the networks around it (loopback, private,
/// link-local, shared, unspecified, broadcast, multicast), in whatever form it is
/// written? With `lan`, the private and shared ranges (10/8, 172.16/12, 192.168/16,
/// 100.64/10, fc00::/7) are not: a server on the LAN may be asked; the rest still are, and
/// so is a private address carried inside a 6to4, NAT64, SIIT or Teredo one (that goes off the
/// LAN). Even with `lan`, refused: the reserved IPv4 ranges (0/8, 192.0.0.0/24, 198.18/15),
/// the local-use NAT64 prefix 64:ff9b:1::/48 whatever it carries, and a Teredo address
/// carrying an inward IPv4.
fn inward(ip: std::net::IpAddr, lan: bool) -> bool {
    let v4 = |ip: std::net::Ipv4Addr, lan: bool| {
        let shared = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
        let private = (ip.is_private() || shared) && !lan;
        // (0.0.0.0/8 "this network", 198.18.0.0/15 benchmarking, 192.0.0.0/24 protocol assignments.)
        let reserved = ip.octets()[0] == 0
            || (ip.octets()[0] == 198 && ip.octets()[1] & 0xfe == 18)
            || ip.octets()[..3] == [192, 0, 0];
        ip.is_loopback()
            || private
            || reserved
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_multicast()
    };
    match ip {
        std::net::IpAddr::V4(ip) => v4(ip, lan),
        std::net::IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            // (Unique-local, link-local, the old site-local, multicast; and the forms that
            // carry an IPv4 address inside: mapped, compatible, 6to4, NAT64.)
            let unique = (first & 0xfe00) == 0xfc00 && !lan;
            let local = unique || (first & 0xffc0) == 0xfe80 || (first & 0xffc0) == 0xfec0 || ip.is_multicast();
            let [a, b, c, d] = [ip.octets()[2], ip.octets()[3], ip.octets()[4], ip.octets()[5]];
            let sixtofour = first == 0x2002 && v4(std::net::Ipv4Addr::new(a, b, c, d), false);
            let [a, b, c, d] = [ip.octets()[12], ip.octets()[13], ip.octets()[14], ip.octets()[15]];
            let nat64 =
                ip.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && v4(std::net::Ipv4Addr::new(a, b, c, d), false);
            // (The SIIT translated form, ::ffff:0:a.b.c.d: neither to_ipv4_mapped nor to_ipv4 reads it.)
            let siit = ip.segments()[..6] == [0, 0, 0, 0, 0xffff, 0] && v4(std::net::Ipv4Addr::new(a, b, c, d), false);
            // (The local-use NAT64 prefix 64:ff9b:1::/48 reaches nothing outside its own network,
            // whatever it carries: all of it. Teredo, 2001::/32, carries its client's IPv4
            // address in the last 32 bits, each bit inverted.)
            let local_nat64 = ip.segments()[..3] == [0x64, 0xff9b, 1];
            let [a, b, c, d] = [
                ip.octets()[12] ^ 0xff,
                ip.octets()[13] ^ 0xff,
                ip.octets()[14] ^ 0xff,
                ip.octets()[15] ^ 0xff,
            ];
            let teredo = ip.segments()[..2] == [0x2001, 0] && v4(std::net::Ipv4Addr::new(a, b, c, d), false);
            let ours = ip.is_loopback() || local || sixtofour || nat64 || siit || local_nat64 || teredo;
            ours || ip.to_ipv4_mapped().or(ip.to_ipv4()).is_some_and(|ip| v4(ip, lan))
        }
    }
}

/// May a Source that is not the cluster's own (not in `kith-system`) be fetched from
/// `url`? Not with the node's own ssh keys, and not from this node or the networks
/// around it, whatever name they go by: whoever may write a Source in a namespace does
/// not get to have kithd ask them.
///
/// Says where it is, as git's `http.curloptResolve` takes it (`HOST:PORT:ADDRESS`): the
/// fetch connects there and nowhere else, so a name that changes its answer after this
/// look gets nothing by it.
pub async fn outward(url: &str) -> Fallible<Vec<String>> {
    let (host, port, found) = vetted(url, false).await?;
    // (One entry for the name: curl keeps only the last it is given for a host and port.)
    let all: Vec<String> = found.iter().map(|address| at(address.ip())).collect();
    Ok(vec![format!("{host}:{port}:{}", all.join(","))])
}

/// The addresses the cluster's Nodes say they are at (`status.address`), as [`run`] last
/// read them.
static NODES: std::sync::Mutex<Vec<std::net::IpAddr>> = std::sync::Mutex::new(Vec::new());

/// Is this an address one of this machine's cards has, or one a Node of the cluster
/// says it is at, public ones included?
//
// ponytail: neither set is seen through 6to4 or NAT64, a public address that a NAT in
// front of this machine holds for it is known only if a Node advertises it, and a Node
// that joins during a round of fetches is known from the next round on.
fn ours(ip: std::net::IpAddr) -> bool {
    let ip = ip.to_canonical();
    let has = |card: nix::ifaddrs::InterfaceAddress| {
        let address = card.address?;
        let v4 = address.as_sockaddr_in().map(|at| std::net::IpAddr::from(at.ip()));
        let v6 = address
            .as_sockaddr_in6()
            .map(|at| std::net::IpAddr::from(at.ip()).to_canonical());
        Some(v4.or(v6)? == ip)
    };
    let mut cards = nix::ifaddrs::getifaddrs().into_iter().flatten();
    cards.any(|card| has(card) == Some(true))
        || NODES
            .lock()
            .expect("nothing panics holding the Nodes' addresses")
            .contains(&ip)
}

/// Read where the Nodes say they are (a name is looked up) for [`ours`].
async fn nodes(shared: &Shared) {
    let said: Vec<String> = {
        let state = shared.store.lock().expect("nothing panics holding the store");
        said_by_nodes(state.store.list(Some("Node")))
    };
    let mut found = Vec::new();
    for at in said {
        if let Ok(Ok(all)) = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(at)).await {
            found.extend(all.map(|at| at.ip().to_canonical()));
        }
    }
    *NODES.lock().expect("nothing panics holding the Nodes' addresses") = found;
}

/// Where the Nodes say they are: each one's LAN address and its `address` (on the mesh, once the
/// leader has moved it there), so that no place a node is reached at is one a Source may fetch from.
fn said_by_nodes<'a>(nodes: impl Iterator<Item = &'a Resource>) -> Vec<String> {
    nodes
        .flat_map(|node| node.node_addresses().map(str::to_string))
        .collect()
}

#[cfg(test)]
thread_local! {
    /// For a test whose "outside" server is on this machine: its own thread takes loopback for outside.
    pub static LOOPBACK_IS_OUTSIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Why [`vetted`] took no address.
#[derive(Debug, PartialEq)]
pub enum Refused {
    /// The URL is not one that is fetched from (its shape, its port, ssh, its lookup): says why.
    Address(String),
    /// This host is (or is also) this node or its own networks.
    Inward(String),
}

/// (A Source's words for it; another caller says its own.)
impl From<Refused> for String {
    fn from(refused: Refused) -> String {
        match refused {
            Refused::Address(why) => why,
            Refused::Inward(host) => {
                format!("{host}: only a Source in kith-system is fetched from this node or its own networks")
            }
        }
    }
}

/// The host and port `url` names and the addresses it is at, if none of them is this
/// node or its networks (with `lan`, the networks' private ranges may be: [`inward`]).
/// With no port, the scheme's: 80 for http, 443 otherwise.
pub async fn vetted(url: &str, lan: bool) -> Result<(String, u16, Vec<std::net::SocketAddr>), Refused> {
    let host = host(url);
    let authority = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = authority.split('/').next().unwrap_or_default();
    // What is vetted must be what whoever fetches connects to: nothing that one reader
    // of a URL takes for the host's end and another does not.
    if url.contains(['?', '#', '\\']) || authority.contains(['@', '%']) || url.chars().any(char::is_whitespace) {
        return Err(Refused::Address(format!(
            "{url}: an address here is scheme://host[:port]/path, and no more"
        )));
    }
    // (A name with a dot at its end is another spelling of the name: whoever connects may
    // look it up again under the one that was not held.)
    if host.ends_with('.') {
        return Err(Refused::Address(format!(
            "{url}: a host is written with no dot at its end"
        )));
    }
    let after = authority.rsplit_once(']').map_or(authority, |(_, after)| after);
    let port: u16 = match after.rsplit_once(':') {
        Some((_, port)) => port
            .parse()
            .map_err(|_| Refused::Address(format!("{url}: {port:?} is not a port")))?,
        // (The port held must be the one connected to: a client given a held address
        // with a port uses that port when the URL names none.)
        None if url.starts_with("http://") => 80,
        None => 443,
    };
    if url.starts_with("ssh://") {
        return Err(Refused::Address(format!(
            "{host}: only a Source in kith-system is fetched over ssh (with this node's keys)"
        )));
    }
    let found: Vec<_> = match tokio::net::lookup_host((host, port)).await {
        Ok(found) => found.collect(),
        Err(e) => return Err(Refused::Address(format!("{host}: {e}"))),
    };
    let inward = |ip: std::net::IpAddr| inward(ip, lan) || ours(ip);
    #[cfg(test)]
    let inward = |ip: std::net::IpAddr| inward(ip) && !(ip.is_loopback() && LOOPBACK_IS_OUTSIDE.get());
    match found.is_empty() || found.iter().any(|address| inward(address.ip())) {
        true => Err(Refused::Inward(host.to_string())),
        false => Ok((host.to_string(), port, found)),
    }
}

/// Does the git that says this of its version know `http.curloptResolve` (2.37 on)?
fn pinnable(version: &str) -> bool {
    let mut numbers = version.split_whitespace().nth(2).unwrap_or_default().split('.');
    let mut number = || numbers.next().and_then(|number| number.parse::<u32>().ok());
    matches!((number(), number()), (Some(major), Some(minor)) if (major, minor) >= (2, 37))
}

/// An address as curl's `--resolve` takes it.
fn at(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(ip) => ip.to_string(),
        std::net::IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

/// May a Source name this branch, tag or commit? (Nothing git could take for an option
/// or a range.)
pub fn rev_allowed(rev: &str) -> Fallible<()> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._/-".contains(c);
    match !rev.is_empty() && !rev.starts_with('-') && !rev.contains("..") && rev.chars().all(plain) {
        true => Ok(()),
        false => Err(format!("{rev:?}: not a branch, tag or commit")),
    }
}

/// A plain path inside a source: no way up or out of it.
pub fn path_allowed(path: &str) -> Fallible<()> {
    let part = |part: &str| !matches!(part, "" | "." | "..") && !part.starts_with('-');
    match path.split('/').all(part) && !path.contains(['\\', '\0', ':']) {
        true => Ok(()),
        false => Err(format!("{path:?}: not a path inside the source")),
    }
}

/// Run git in the bare repository `dir`: with no configuration but ours, nothing to
/// ask anyone, and only the transports a Source may use. With `pins` (see [`outward`]) it
/// connects only where they say and follows no redirect to anywhere else. It may write no
/// file bigger than `limit` bytes (run under `ulimit -f`, in 512-byte blocks; the program
/// that is stopped for it is said so).
async fn git(limit: u64, dir: &Path, local: bool, pins: &[String], args: &[&str]) -> Fallible<Vec<u8>> {
    git_as(limit, dir, local, pins, None, args).await
}

/// [`git`], telling the server it asks `login`. It is then followed nowhere else: git would send
/// the login on to wherever the server points.
async fn git_as(
    limit: u64,
    dir: &Path,
    local: bool,
    pins: &[String],
    login: Option<&Login>,
    args: &[&str],
) -> Fallible<Vec<u8>> {
    let mut command = tokio::process::Command::new("sh");
    command
        .args([
            "-c",
            &format!("ulimit -f {} && exec git \"$@\"", limit.div_ceil(512)),
            "git",
        ])
        .arg("-C")
        .arg(dir);
    let file = if local { "always" } else { "never" };
    for setting in [
        "protocol.allow=never",
        "protocol.https.allow=always",
        "protocol.ssh.allow=always",
        &format!("protocol.file.allow={file}"),
        &format!("protocol.http.allow={file}"),
        "core.hooksPath=/dev/null",
        "credential.helper=",
    ] {
        command.args(["-c", setting]);
    }
    // (Every fetch into one pack file, which the file limit bounds: left to itself git
    // unpacks a small pack into as many loose files as it has objects.)
    command.args(["-c", "fetch.unpackLimit=1", "-c", "transfer.unpackLimit=1"]);
    for pin in pins {
        command.args(["-c", &format!("http.curloptResolve={pin}")]);
    }
    if let Some(login) = login {
        // (In its environment, which only this node's root reads: a command line is everyone's.)
        command
            .args(["-c", "http.followRedirects=false"])
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.extraHeader")
            .env(
                "GIT_CONFIG_VALUE_0",
                format!("Authorization: {}", crate::registry::basic(login)),
            );
    }
    if !pins.is_empty() {
        // (And through no proxy, which would look the name up again itself.)
        command.args(["-c", "http.followRedirects=false", "-c", "http.proxy="]);
        for proxy in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            command.env_remove(proxy);
        }
    }
    command
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_SSH_COMMAND", "ssh -oBatchMode=yes")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // (kithd collects the children nobody waits for: this one is waited for.)
    let child = match kith_runtime::spawn_awaited(|| command.spawn(), tokio::process::Child::id) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("this node has no git or no sh: a Source from a git repository needs both".into());
        }
        Err(e) => return Err(format!("running git: {e}")),
        Ok(child) => child,
    };
    let (mut child, _awaited) = child;
    // (No more of what it says is kept than a source may hold; the rest ends it.)
    let (stdout, stderr) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
    let (mut out, mut said) = (Vec::new(), Vec::new());
    let ran = async {
        let mut stderr = stderr.take(64 << 10);
        let said = async {
            let _ = stderr.read_to_end(&mut said).await;
            let _ = tokio::io::copy(&mut stderr.into_inner(), &mut tokio::io::sink()).await;
        };
        let mut stdout = stdout.take(OUTPUT_LIMIT + 1);
        let drained = async {
            let _ = stdout.read_to_end(&mut out).await;
            // (What is said past the limit is read and dropped: left in the pipe it holds git.)
            let _ = tokio::io::copy(&mut stdout.into_inner(), &mut tokio::io::sink()).await;
        };
        let _ = tokio::join!(drained, said);
        child.wait().await
    };
    let ran = match tokio::time::timeout(PATIENCE, ran).await {
        Err(_) => return Err(format!("git {}: not done in {} s", args[0], PATIENCE.as_secs())),
        Ok(Err(e)) => return Err(format!("running git: {e}")),
        Ok(Ok(ran)) => ran,
    };
    if out.len() as u64 > OUTPUT_LIMIT {
        return Err(format!("git {}: more than {OUTPUT_LIMIT} bytes to say", args[0]));
    }
    // (SIGXFSZ: it tried to write a file past the limit.)
    if std::os::unix::process::ExitStatusExt::signal(&ran) == Some(25) {
        return Err(format!("git {}: more than {limit} bytes in a file", args[0]));
    }
    match ran.success() {
        true => Ok(out),
        false => {
            let said = String::from_utf8_lossy(&said);
            Err(format!(
                "git {}: {}",
                args[0],
                said.trim().lines().last().unwrap_or("failed")
            ))
        }
    }
}

/// Fetch `rev` of the repository at `url` into the bare repository `dir` (made if it
/// is not there) and read the files under `path`.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_git(
    dir: &Path,
    url: &str,
    rev: Option<&str>,
    path: Option<&str>,
    local: bool,
    pins: &[String],
    login: Option<&Login>,
    held: Option<Fetched>,
) -> Fallible<Fetched> {
    fetch_within(DISK_LIMIT, dir, url, rev, path, local, pins, login, held).await
}

/// What `dir` holds, in bytes (links are not followed).
fn disk_used(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut used = 0;
    for entry in entries.flatten() {
        match entry.metadata() {
            Ok(meta) if meta.is_dir() => used += disk_used(&entry.path()),
            Ok(meta) => used += meta.len(),
            Err(_) => {}
        }
    }
    used
}

/// [`fetch_git`] with a bound on the disk: git writes no file past `limit`, and a
/// repository that holds more than that after the fetch is dropped.
// (`held` is what was fetched under the same spec: the fetch that reads nothing again needs it.)
#[allow(clippy::too_many_arguments)]
async fn fetch_within(
    limit: u64,
    dir: &Path,
    url: &str,
    rev: Option<&str>,
    path: Option<&str>,
    local: bool,
    pins: &[String],
    login: Option<&Login>,
    held: Option<Fetched>,
) -> Fallible<Fetched> {
    url_allowed(url, local)?;
    if login.is_some() && url.starts_with("ssh://") {
        return Err(format!(
            "{url}: spec.credentials are for https://: over ssh:// this node's own keys are used"
        ));
    }
    if !pins.is_empty() {
        // (An older git takes the setting that pins it for nothing, and says nothing.)
        // (Asked from a directory that is there: the clone's may not be yet.)
        let version = git(limit, Path::new("/"), local, &[], &["version"]).await?;
        if !pinnable(&String::from_utf8_lossy(&version)) {
            return Err("this node's git is older than 2.37: it cannot be held to the address that was checked".into());
        }
    }
    let rev = rev.unwrap_or("HEAD");
    rev_allowed(rev)?;
    let path = path.map(|path| path.trim_matches('/')).filter(|path| !path.is_empty());
    path.map_or(Ok(()), path_allowed)?;
    if !dir.join("HEAD").exists() {
        let failed = |e: std::io::Error| format!("{}: {e}", dir.display());
        tokio::fs::create_dir_all(dir).await.map_err(failed)?;
        git(limit, dir, local, pins, &["init", "--quiet", "--bare", "."]).await?;
    }
    let fetch = [
        "fetch",
        "--quiet",
        "--depth=1",
        "--no-tags",
        "--no-recurse-submodules",
        "--",
        url,
        rev,
    ];
    let fetched = git_as(limit, dir, local, pins, login, &fetch).await;
    // (A file is held to `limit`, the repository as a whole is counted here. A fetch that
    // failed may leave half a pack: start again from nothing.)
    // ponytail: the whole is only counted once git is done, in its 120 s: many files each
    // under the limit can fill the disk that far; a quota on the state disk is the upgrade.
    let dir_ = dir.to_path_buf();
    let used = tokio::task::spawn_blocking(move || disk_used(&dir_)).await.unwrap_or(0);
    if fetched.is_err() || used > limit {
        let _ = tokio::fs::remove_dir_all(dir).await;
        return Err(fetched
            .err()
            .unwrap_or_else(|| format!("the repository takes more than {limit} bytes on disk")));
    }
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).map_err(|_| "git said something that is not text".to_string());
    let revision = text(git(limit, dir, local, pins, &["rev-parse", "FETCH_HEAD"]).await?)?
        .trim()
        .to_string();
    // (The revision held, under the same spec (the caller's check): what it holds is what it held,
    // so nothing is listed, read or parsed again.)
    if let Some(held) = held.filter(|held| held.revision == revision) {
        return Ok(held);
    }

    // What is there, and how big, before any of it is read.
    let mut list = vec!["ls-tree", "-r", "-l", "-z", "FETCH_HEAD"];
    list.extend(path.iter().flat_map(|path| ["--", *path]));
    // (A name that is not text is no reason to refuse the rest.)
    let listed = git(limit, dir, local, pins, &list).await?;
    let listed = String::from_utf8_lossy(&listed);
    let (mut wanted, mut skipped, mut bytes) = (Vec::new(), Vec::new(), 0u64);
    for entry in listed.split('\0').filter(|entry| !entry.is_empty()) {
        // `<mode> <type> <object> <size>\t<path>`
        let Some((about, name)) = entry.split_once('\t') else {
            continue;
        };
        let about: Vec<&str> = about.split_whitespace().collect();
        let [mode, _, object, size] = about.as_slice() else {
            continue;
        };
        if ![".yaml", ".yml", ".json"].iter().any(|suffix| name.ends_with(suffix)) {
            continue;
        }
        if !mode.starts_with("100") {
            skipped.push(format!("{name}: a link or a repository in the repository, not a file"));
            continue;
        }
        bytes += size.parse::<u64>().unwrap_or(BYTES_LIMIT + 1);
        wanted.push((name.to_string(), object.to_string()));
        if wanted.len() > FILES_LIMIT || bytes > BYTES_LIMIT {
            return Err(format!(
                "more than {FILES_LIMIT} files, or more than {BYTES_LIMIT} bytes in them"
            ));
        }
    }
    let mut files = BTreeMap::new();
    for (name, object) in wanted {
        match String::from_utf8(git(limit, dir, local, pins, &["cat-file", "blob", &object]).await?) {
            Ok(file) => drop(files.insert(name, file)),
            Err(_) => skipped.push(format!("{name}: not text")),
        }
    }
    Ok(Fetched {
        revision,
        files,
        skipped,
        resources: OnceLock::new(),
        said: OnceLock::new(),
    })
}

/// The files of the OCI artifact `oci://HOST/PATH/NAME[:TAG]` (as `kith source push`
/// makes one), under `path`. Its revision is the blob's digest.
///
/// `outward`: of a Source that is not the cluster's own, so every connection made for it
/// (the registry, where its tokens come from, where a redirect leads) goes only to an
/// address that was just seen to be outside this node and its networks.
pub async fn fetch_oci(reference: &str, path: Option<&str>, outward: bool, login: Option<&Login>) -> Fallible<Fetched> {
    let (url, name) = reference
        .rsplit_once('/')
        .ok_or(format!("{reference}: not oci://HOST/PATH/NAME[:TAG]"))?;
    let (name, tag) = name.split_once(':').unwrap_or((name, "latest"));
    let (blob, _) = crate::registry::pull_as(url, name, tag, outward, login).await?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &blob);
    let revision: String = digest.as_ref()[..16].iter().map(|byte| format!("{byte:02x}")).collect();
    let files = kith_packages::artifact::files(&blob)?;
    let path = path
        .map(|path| format!("{}/", path.trim_matches('/')))
        .filter(|path| path != "/");
    let under = |name: &String| path.as_ref().is_none_or(|path| name.starts_with(path.as_str()));
    let wanted = |name: &String| [".yaml", ".yml", ".json"].iter().any(|suffix| name.ends_with(suffix));
    Ok(Fetched {
        revision,
        files: files
            .into_iter()
            .filter(|(name, _)| under(name) && wanted(name))
            .collect(),
        skipped: Vec::new(),
        resources: OnceLock::new(),
        said: OnceLock::new(),
    })
}

/// Where the Source `source` keeps its copy of a git repository, under `state`.
fn clone_of(state: &Path, source: &str) -> PathBuf {
    let name = source.strip_prefix("Source/").unwrap_or(source).replace('/', "_");
    state.join("sources").join(format!("{name}.git"))
}

/// The resources in what was fetched for `source`: each in the Source's namespace
/// unless it names one, marked as the Source's, and where a Source may put things.
fn desired(key: &str, fetched: &Fetched) -> Fallible<Vec<Resource>> {
    let home = key.split('/').nth(1).unwrap_or_default();
    // Each resource: the file it is in, and whether it says where it goes.
    let mut found: Vec<(&str, bool, Resource)> = Vec::new();
    let mut objects = Vec::new();
    for (path, text) in &fetched.files {
        let shown = |e: kith_yaml::Error| e.render(path, text);
        for document in kith_yaml::parse(text).map_err(shown)? {
            // What was written for Kubernetes is taken as kithd's Kubernetes API takes it.
            let version = document.get("apiVersion").and_then(kith_yaml::Node::as_str);
            if version.is_some_and(crate::kube::speaks) {
                objects.push(kith_yaml::from_node(&document).map_err(shown)?);
                continue;
            }
            let placed = document
                .get("metadata")
                .is_some_and(|metadata| metadata.get("namespace").is_some());
            found.push((path, placed, Resource::from_node(&document).map_err(shown)?));
        }
    }
    let (taken, said) = crate::kube::from_files(objects, home)?;
    let _ = fetched.said.set(said);
    let theirs = taken
        .into_iter()
        .map(|resource| ("a Kubernetes manifest", true, resource));
    found.extend(theirs);
    if found.len() > RESOURCES_LIMIT {
        return Err(format!("more than {RESOURCES_LIMIT} resources in the source"));
    }
    let mut resources: Vec<Resource> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (path, placed, mut resource) in found {
        // (A kind some KindDefinition makes is placed when the store is at hand: `settled`.)
        let own = kith_api::kind(&resource.kind);
        let scoped = own.is_some_and(|kind| kind.namespaced);
        if !placed && scoped {
            resource.metadata.namespace = Some(home.to_string());
        }
        let at = resource.key();
        if home != "kith-system" && own.is_some() {
            if !scoped || resource.kind == "Source" {
                return Err(format!(
                    "{path}: {at}: only a Source in kith-system gets to make a {}",
                    resource.kind
                ));
            }
            if resource.metadata.namespace.as_deref() != Some(home) {
                return Err(format!(
                    "{path}: {at}: a Source stays in its own namespace ({home}) unless it is in kith-system"
                ));
            }
        }
        if at == key {
            return Err(format!("{path}: {at}: a Source does not apply itself"));
        }
        if !seen.insert(at.clone()) {
            return Err(format!("{path}: {at} is in the source twice"));
        }
        (resource.metadata.revision, resource.status) = (None, None);
        resource.metadata.annotations.insert(OWNER.into(), key.to_string());
        resources.push(resource);
    }
    Ok(resources)
}

/// What of a Source's files did nothing: the files that were passed over, and what its
/// Kubernetes manifests say that kith takes and has no use for.
fn skipped(fetched: &Fetched) -> Vec<String> {
    let said = fetched.said.get().into_iter().flatten();
    fetched.skipped.iter().chain(said).cloned().collect()
}

/// A message with nothing in it for a terminal to act on (it may quote a file's name
/// or what a server said).
fn plain(message: &str) -> String {
    message.chars().filter(|c| !c.is_control() || *c == '\n').collect()
}

/// `resources` (see `desired`) with those of kinds a `KindDefinition` makes put where
/// such a kind lives, and kept where a Source may put things. The definition is the
/// store's, or one the source brings along.
fn settled<'a>(store: &Store, key: &str, resources: &'a [Resource]) -> Fallible<std::borrow::Cow<'a, [Resource]>> {
    let custom = |resource: &Resource| kith_api::kind(&resource.kind).is_none();
    if !resources.iter().any(custom) {
        return Ok(resources.into());
    }
    let home = key.split('/').nth(1).unwrap_or_default();
    let mut kinds = crate::releases::custom_kinds(store);
    let brought = resources.iter().filter(|resource| resource.kind == "KindDefinition");
    kinds.extend(brought.map(|definition| {
        let kind = definition.spec["kind"].as_str().unwrap_or_default();
        (kind.to_string(), definition.spec["namespaced"] != false)
    }));
    let mut resources = resources.to_vec();
    let mut seen = BTreeSet::new();
    for resource in &mut resources {
        // (A kind nothing makes is for the store to refuse, in its words.)
        let scoped = match kinds.get(&resource.kind) {
            Some(scoped) if custom(resource) => *scoped,
            _ => {
                seen.insert(resource.key());
                continue;
            }
        };
        if scoped && resource.metadata.namespace.is_none() {
            resource.metadata.namespace = Some(home.to_string());
        }
        let at = resource.key();
        if home != "kith-system" && !scoped {
            return Err(format!(
                "{at}: only a Source in kith-system gets to make a {}",
                resource.kind
            ));
        }
        if home != "kith-system" && resource.metadata.namespace.as_deref() != Some(home) {
            return Err(format!(
                "{at}: a Source stays in its own namespace ({home}) unless it is in kith-system"
            ));
        }
        if !seen.insert(at.clone()) {
            return Err(format!("{at} is in the source twice"));
        }
    }
    Ok(resources.into())
}

/// What was fetched for each Source, or why it could not be.
type Fetches = BTreeMap<String, Result<Fetched, String>>;

/// What the store needs done for its Sources, given what was fetched.
fn plan(store: &Store, fetches: &Fetches) -> Vec<Step> {
    let mut steps = Vec::new();
    // What the Sources before this one (by key) keep: a resource is one Source's.
    let mut claimed = BTreeSet::new();
    for source in store.list(Some("Source")) {
        let key = source.key();
        let Some(fetched) = fetches.get(&key) else {
            continue;
        };
        let Ok(spec) = serde_json::from_value::<SourceSpec>(source.spec.clone()) else {
            continue;
        };
        let live = source.status.as_ref();
        let mut step = Step {
            release: key.clone(),
            apply: Vec::new(),
            delete: Vec::new(),
            status: None,
        };
        // (Worked out once for each fetch, not each time the store changes.)
        let done = fetched.as_ref().map_err(String::clone).and_then(|fetched| {
            let resources = fetched.resources.get_or_init(|| desired(&key, fetched));
            let resources = resources.as_ref().map_err(String::clone)?;
            // (Only kithd's own fetcher says a Package came from a Repository, once it has
            // checked it: a repository's file saying so would be rendered as one, unasked
            // of the Source's writer.)
            if let Some(resource) = resources
                .iter()
                .find(|resource| resource.metadata.annotations.contains_key(REPOSITORY))
            {
                return Err(format!(
                    "{} is annotated {REPOSITORY}, which says kithd fetched and checked it: a repository's file cannot say so, remove it",
                    resource.key()
                ));
            }
            let mut resources = settled(store, &key, resources)?;
            // What a Source makes that makes more is the Source writer's too (its name and its
            // key's print), whatever the repository says of it.
            let makes = |resource: &Resource| {
                matches!(
                    resource.kind.as_str(),
                    "Release" | "Source" | "KindDefinition" | "Package" | "Repository"
                )
            };
            if resources.iter().any(makes) {
                for resource in resources.to_mut().iter_mut().filter(|resource| makes(resource)) {
                    let annotations = &mut resource.metadata.annotations;
                    match source.metadata.annotations.get(WRITER) {
                        Some(writer) => annotations.insert(WRITER.into(), writer.clone()),
                        None => annotations.remove(WRITER),
                    };
                    match source.metadata.annotations.get(KEY) {
                        Some(print) => annotations.insert(KEY.into(), print.clone()),
                        None => annotations.remove(KEY),
                    };
                }
            }
            // (What another owns now is no longer ours, whatever we recorded: else two
            // Sources that named one resource take it back from each other for ever.)
            let ours = |at: &&str| {
                store
                    .get(at)
                    .is_none_or(|live| owner(live).is_none_or(|owner| owner == key))
            };
            let before: BTreeSet<&str> = recorded(source).into_iter().filter(ours).collect();
            let done = reconcile(store, &key, &before, &resources, spec.prune == Some(true))?;
            // (And one that an earlier Source in this very pass took is that Source's.)
            if let Some(at) = done.kept.iter().find(|at| claimed.contains(at.as_str())) {
                return Err(format!("{at} is there already and is not {key}'s"));
            }
            // (Asked on every pass: a writer that loses a right is told at once.)
            writer_may(store, source, &resources, &done.delete)?;
            Ok((fetched, done))
        });
        let status = match done {
            // (What was applied before stays as it is.)
            Err(e) => json!({ "state": "error", "message": plain(&e), "observedRevision": source.metadata.revision }),
            Ok((fetched, done)) => {
                claimed.extend(done.kept.iter().cloned());
                let synced = live.is_some_and(|live| live["revision"] == fetched.revision.as_str());
                let held =
                    matches!(spec.approval, Some(Approval::Manual)) && spec.approve.as_ref() != Some(&fetched.revision);
                if held && !synced {
                    // A revision nobody approved: what it would do, and nothing done.
                    let removed = done.delete.iter().map(|key| format!("-{key}"));
                    let changes: Vec<String> = done.apply.iter().map(Resource::key).chain(removed).collect();
                    json!({
                        "state": "pending", "message": null, "skipped": skipped(fetched),
                        "pending": { "revision": fetched.revision, "changes": changes },
                        "observedRevision": source.metadata.revision,
                    })
                } else {
                    let mut status = json!({
                        "state": "synced", "message": null, "revision": fetched.revision, "pending": null,
                        "resources": done.kept, "skipped": skipped(fetched), "observedRevision": source.metadata.revision,
                    });
                    // Changed since this very revision was applied: someone's doing,
                    // undone. (The list stays until a new revision or more drift.)
                    if synced && !done.differ.is_empty() {
                        status["drift"] = json!(done.differ);
                    } else if !synced {
                        status["drift"] = json!([]);
                    }
                    (step.apply, step.delete) = (done.apply, done.delete);
                    status
                }
            }
        };
        let Value::Object(status) = status else {
            unreachable!("an object")
        };
        if !status
            .iter()
            .all(|(field, value)| live.is_some_and(|live| &live[field] == value))
        {
            step.status = Some(status);
        }
        if !step.apply.is_empty() || !step.delete.is_empty() || step.status.is_some() {
            steps.push(step);
        }
    }
    steps
}

/// How often a Source is fetched when it does not say, and the least it may say.
const INTERVAL: u64 = 60;
const LEAST_INTERVAL: u64 = 5;

/// How often `source` asks to be fetched.
fn interval(source: &SourceSpec) -> Duration {
    Duration::from_secs(u64::from(source.interval_seconds.unwrap_or(INTERVAL as u32)).max(LEAST_INTERVAL))
}

/// How long to leave a Source that failed `failed` times in a row: its interval, doubled
/// for each, up to an hour (never less than the interval).
fn backed_off(every: Duration, failed: u32) -> Duration {
    every.saturating_mul(1 << failed.min(10)).min(BACKOFF_LIMIT).max(every)
}

/// Whether a Source is to be fetched: it never was, its spec changed, or its wait (see
/// [`backed_off`]) is over. `prev` is the spec it was fetched from, how long ago, and how
/// many fetches in a row failed. (`approve` is no reason to fetch again: the caller leaves
/// it out of `about`, it is about what was fetched.)
fn is_due(prev: Option<(&Value, Duration, u32)>, about: &Value, every: Duration) -> bool {
    prev.is_none_or(|(was, ago, failed)| was != about || ago >= backed_off(every, failed))
}

/// Whether the fetch caches were filled in `term`: `filled` is the term they were last filled in,
/// and is set to `term` now. Another term means another leader may have applied since, so the
/// caches are not fresh (the caller clears them).
fn fresh_for_term(filled: &mut Option<u64>, term: u64) -> bool {
    let fresh = *filled == Some(term);
    *filled = Some(term);
    fresh
}

/// How many fetches in a row of this spec have failed, once one more has `ok`ed or not. A
/// changed Source starts again: what failed was another spec.
fn failures_after(prev: Option<(&Value, u32)>, about: &Value, ok: bool) -> u32 {
    let was = prev.filter(|(was, _)| *was == about).map_or(0, |(_, n)| n);
    if ok { 0 } else { was.saturating_add(1) }
}

/// Run `start` on each of `due`, `at_once` at a time (a slow or dead one holds the rest no
/// longer than its own time) and say what they gave; `None` if `stopping` said so first:
/// the fetches still going are dropped. A fetch that panicked gives nothing, and is tried
/// again next time.
async fn fetch_all<D, T, F>(
    due: Vec<D>,
    at_once: usize,
    start: impl Fn(D) -> F,
    stopping: &mut watch::Receiver<bool>,
) -> Option<Vec<T>>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (mut waiting, mut running, mut done) = (due.into_iter(), tokio::task::JoinSet::new(), Vec::new());
    loop {
        while running.len() < at_once
            && let Some(one) = waiting.next()
        {
            running.spawn(start(one));
        }
        tokio::select! {
            finished = running.join_next() => match finished {
                None => return Some(done),
                Some(finished) => done.extend(finished),
            },
            _ = stopping.changed() => return None,
        }
    }
}

/// In the repository in `dir`, is the commit `revision` (or the commit that tag is of) signed by
/// one of the Source's `signers`, if it asks for that? (One that lists signers does, unless it says
/// `verifySignedCommits: false`.)
async fn verified(dir: &Path, local: bool, git_source: &GitSource, revision: &str) -> Fallible<()> {
    if !git_source.verify_signed_commits.unwrap_or(git_source.signers.is_some()) {
        return Ok(());
    }
    let commit = git(DISK_LIMIT, dir, local, &[], &["cat-file", "commit", revision]).await?;
    let signers = git_source.signers.as_deref().unwrap_or_default();
    crate::commits::signed(&commit, signers).map_err(|why| format!("{revision}: {why}"))
}

/// A Source to fetch: its key, its spec, what it is fetched for (that spec as [`run`] compares it),
/// what its Secret says to ask with, and what was fetched for that same: a git revision it still
/// names is not read again.
struct Due {
    key: String,
    source: SourceSpec,
    about: Value,
    login: Fallible<Option<Login>>,
    held: Option<Fetched>,
}

/// Fetch what the Source of `due` points at.
async fn fetch_one(state: PathBuf, local: bool, due: Due) -> (String, Value, Fallible<Fetched>) {
    let Due {
        key,
        source,
        about,
        login,
        held,
    } = due;
    let login = match login {
        Ok(login) => login,
        Err(why) => return (key, about, Err(why)),
    };
    let login = login.as_ref();
    let named = source.git.as_ref().map(|git| &git.url).or(source.oci.as_ref());
    let own = key.starts_with("Source/kith-system/") || (local && source.git.is_some());
    let allowed = match named.filter(|_| !own) {
        Some(url) => outward(url).await,
        None => Ok(Vec::new()),
    };
    let outward = named.is_some() && !own;
    let got = match (&source.git, &source.oci, allowed) {
        (_, _, Err(refused)) => Err(refused),
        (Some(git), _, Ok(pins)) => {
            let dir = clone_of(&state, &key);
            let fetched = fetch_git(
                &dir,
                &git.url,
                git.rev.as_deref(),
                source.path.as_deref(),
                local,
                &pins,
                login,
                held,
            )
            .await;
            match fetched {
                Ok(fetched) => verified(&dir, local, git, &fetched.revision).await.map(|()| fetched),
                Err(why) => Err(why),
            }
        }
        (None, Some(oci), _) => fetch_oci(oci, source.path.as_deref(), outward, login).await,
        (None, None, _) => Err("neither git nor oci".into()),
    };
    // (Read here, not while the store is held.)
    if let Ok(fetched) = &got {
        fetched.resources.get_or_init(|| desired(&key, fetched));
    }
    (key, about, got)
}

/// What `source` is to be asked with: what the Secret its `credentials` name says.
fn login_of(store: &Store, source: &Resource) -> Fallible<Option<Login>> {
    let named = serde_json::from_value::<Option<RegistryCredentials>>(source.spec["credentials"].clone());
    let named = named.map_err(|e| format!("spec.credentials: {e}"))?;
    named
        .map(|named| crate::registry::login(store, source, named))
        .transpose()
}

/// Keep the Sources synced, as long as this node leads the store, until told to stop.
/// Git repositories are kept under `state`; `local` lets a Source name a `file://` one.
pub async fn run(shared: Arc<Shared>, state: PathBuf, local: bool, mut stopping: watch::Receiver<bool>) {
    let mut generation = shared.generation.subscribe();
    let mut fetches = Fetches::new();
    // (When each was fetched, and from what spec: a changed Source is fetched at once.)
    // (And how many fetches in a row failed: see `backed_off`.)
    let mut fetched: BTreeMap<String, (Value, tokio::time::Instant, u32)> = BTreeMap::new();
    // (The Raft term the caches above were filled in: see `fresh_for_term`.)
    let mut filled_in: Option<u64> = None;
    loop {
        let metrics = shared.raft.metrics().borrow().clone();
        let mut next = Duration::from_secs(INTERVAL);
        nodes(&shared).await;
        if metrics.current_leader == Some(metrics.id) {
            // (A term another node led in since the caches were filled may have applied a newer
            // revision: what was fetched then is not applied now.)
            if !fresh_for_term(&mut filled_in, metrics.current_term) {
                fetched.clear();
                fetches.clear();
            }
            // (With what the Secret each names says now: a password put right is asked with at once.)
            let sources: Vec<(String, Value, Fallible<Option<Login>>)> = {
                let state = shared.store.lock().expect("nothing panics holding the store");
                let sources = state.store.list(Some("Source"));
                sources
                    .map(|source| (source.key(), source.spec.clone(), login_of(&state.store, source)))
                    .collect()
            };
            let there: BTreeSet<&String> = sources.iter().map(|(key, ..)| key).collect();
            for gone in fetched.keys().filter(|key| !there.contains(key)) {
                let _ = tokio::fs::remove_dir_all(clone_of(&state, gone)).await;
            }
            fetched.retain(|key, _| there.contains(key));
            fetches.retain(|key, _| there.contains(key));
            let mut due = Vec::new();
            for (key, spec, login) in &sources {
                let Ok(source) = serde_json::from_value::<SourceSpec>(spec.clone()) else {
                    continue;
                };
                // (`approve` is no reason to fetch again: it is about what was fetched.)
                let mut about = spec.clone();
                about.as_object_mut().map(|about| about.remove("approve"));
                let about = json!({ "spec": about, "login": login });
                let prev = fetched.get(key).map(|(was, at, failed)| (was, at.elapsed(), *failed));
                if is_due(prev, &about, interval(&source)) {
                    // (What was fetched under this same spec, held for its revision: `fetch_one` reads
                    // nothing again if that revision is still the one there.)
                    let held = match fetched.get(key) {
                        Some((was, _, _)) if *was == about => fetches.remove(key).and_then(Result::ok),
                        _ => None,
                    };
                    due.push(Due {
                        key: key.clone(),
                        source,
                        about,
                        login: login.clone(),
                        held,
                    });
                }
            }
            // (A stop does not wait for the fetches: they are dropped, and git with them.)
            let start = |due| fetch_one(state.clone(), local, due);
            let Some(done) = fetch_all(due, FETCHES_AT_ONCE, start, &mut stopping).await else {
                return;
            };
            for (key, about, got) in done {
                let prev = fetched.get(&key).map(|(was, _, failed)| (was, *failed));
                let failed = failures_after(prev, &about, got.is_ok());
                fetches.insert(key.clone(), got);
                fetched.insert(key, (about, tokio::time::Instant::now(), failed));
            }
            // (Leadership may have gone while the fetches ran: then nothing is planned on them, and
            // the caches go, as a term led again must start from what it fetches.)
            let now = shared.raft.metrics().borrow().clone();
            let still = now.current_leader == Some(now.id) && now.current_term == metrics.current_term;
            if !still {
                filled_in = None;
                fetched.clear();
                fetches.clear();
            }
            for (key, spec, _) in &sources {
                let Ok(source) = serde_json::from_value::<SourceSpec>(spec.clone()) else {
                    continue;
                };
                let every = interval(&source);
                let left = fetched.get(key).map_or(every, |(_, at, failed)| {
                    backed_off(every, *failed).saturating_sub(at.elapsed())
                });
                next = next.min(left.max(Duration::from_secs(1)));
            }
            if still {
                let steps = {
                    let state = shared.store.lock().expect("nothing panics holding the store");
                    plan(&state.store, &fetches)
                };
                carry_out(&shared, steps, Vec::new()).await;
            }
        }
        tokio::select! {
            _ = generation.changed() => {}
            () = tokio::time::sleep(next) => {}
            _ = stopping.changed() => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::releases::{bobs_note, by_bob};

    #[test]
    fn what_a_source_may_name() {
        assert!(url_allowed("https://example.org/a.git", false).is_ok());
        assert!(url_allowed("ssh://git@example.org/a.git", false).is_ok());
        for url in [
            "file:///etc",
            "/etc",
            "ext::sh -c id",
            "git@example.org:a.git",
            "--upload-pack=id",
            "http://x",
        ] {
            assert!(url_allowed(url, false).is_err(), "{url}");
        }
        assert!(url_allowed("file:///tmp/a", true).is_ok() && url_allowed("ext::sh", true).is_err());
        assert!(rev_allowed("main").is_ok() && rev_allowed("v1.2").is_ok() && rev_allowed("release/1").is_ok());
        for rev in ["", "-x", "--upload-pack=id", "a..b", "a b", "a:b", "a^{}"] {
            assert!(rev_allowed(rev).is_err(), "{rev}");
        }
        for (url, at) in [
            ("https://example.org/a.git", "example.org"),
            ("ssh://git@example.org:22/a", "example.org"),
            ("oci://[::1]:5000/x/y", "::1"),
            ("https://user:pass@10.0.0.1:8080/a", "10.0.0.1"),
            ("https:///a", ""),
        ] {
            assert_eq!(host(url), at);
        }
        for ip in ["8.8.8.8", "2606:4700::1111", "100.128.0.1"] {
            assert!(!inward(ip.parse().unwrap(), false), "{ip}");
        }
        // Allowing the LAN lets its private ranges through, and nothing more of this node.
        for ip in [
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "100.64.0.1",
            "fd00::1",
            "::ffff:10.1.2.3",
        ] {
            assert!(
                inward(ip.parse().unwrap(), false) && !inward(ip.parse().unwrap(), true),
                "{ip}"
            );
        }
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            // (A private address inside a 6to4 or NAT64 one is reached through a relay.)
            "2002:0a01:0203::1",
            "64:ff9b::10.1.2.3",
        ] {
            assert!(inward(ip.parse().unwrap(), true), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::127.0.0.1",
            "224.0.0.1",
            "ff02::1",
        ] {
            assert!(inward(ip.parse().unwrap(), false), "{ip}");
        }
        assert!(path_allowed("clusters/prod").is_ok());
        for path in ["../x", "a/../b", "/abs", "a//b", "-x", ":(top)"] {
            assert!(path_allowed(path).is_err(), "{path}");
        }
    }

    /// The reserved ranges beyond the common ones, and the forms that carry an inward IPv4
    /// (local-use NAT64, Teredo: its client's address is the last 32 bits, inverted)
    #[test]
    fn inward_refuses_reserved_and_teredo_ranges() {
        for ip in [
            "0.1.2.3",
            "0.255.255.255",
            "198.18.0.1",
            "198.19.255.254",
            "192.0.0.8",
            "64:ff9b:1::7f00:1",
            // The whole /48 is refused, whatever it carries: 8.8.8.8 is public, and still refused.
            "64:ff9b:1::808:808",
            "64:ff9b:1:ffff:ffff:ffff:a9fe:a9fe",
            // SIIT carrying 127.0.0.1 and 10.1.2.3
            "::ffff:0:7f00:1",
            "::ffff:0:a01:203",
            // Teredo carrying 127.0.0.1 (7f00:0001 ^ ffff:ffff = 80ff:fffe)
            "2001:0:4136:e378:8000:63bf:80ff:fffe",
            // Teredo carrying 10.1.2.3 (0a01:0203 ^ ffff:ffff = f5fe:fdfc)
            "2001:0:4136:e378:8000:63bf:f5fe:fdfc",
        ] {
            assert!(inward(ip.parse().unwrap(), false), "{ip}");
            assert!(inward(ip.parse().unwrap(), true), "{ip} (lan)");
        }
        // Outside the ranges: just beside them, and a Teredo carrying a public address
        // (8.8.8.8 = 0808:0808 ^ ffff:ffff = f7f7:f7f7).
        for ip in [
            "1.2.3.4",
            "198.17.255.255",
            "198.20.0.0",
            "192.0.1.1",
            "64:ff9b:2::1",
            "2001:0:4136:e378:8000:63bf:f7f7:f7f7",
            "::ffff:0:808:808",
            "2001:1::1",
        ] {
            assert!(!inward(ip.parse().unwrap(), false), "{ip}");
        }
    }

    /// However this node or its networks are spelt, a namespace's Source is not fetched
    /// from them, nor over ssh.
    #[tokio::test]
    async fn a_namespaces_source_is_fetched_from_outside_only() {
        for url in [
            "https://localhost/a",
            "https://127.0.0.1:8080/a",
            "oci://[::1]:5000/x/y",
            "https://[::ffff:7f00:1]/x",
            "https://2130706433/a",
            "https://0x7f.1/a",
            "https://user@10.1.2.3/a",
            "https:///a",
            "ssh://git@8.8.8.8/a",
            // What one reader of a URL ends the host at and another does not.
            "https://127.0.0.1#@8.8.8.8/a",
            "https://127.0.0.1:8080#@8.8.8.8/a", // pragma: allowlist secret
            "https://8.8.8.8/a?b",
            "https://127.0.0.1\\@8.8.8.8/a",
            "https://8.8.8.8:x/a",
            "https://user@8.8.8.8/a",
            "https://[2002:7f00:1::1]/a",
            "https://[64:ff9b::a00:1]/a",
            "https://[fec0::1]/a",
        ] {
            assert!(outward(url).await.is_err(), "{url}");
        }
        assert_eq!(
            outward("https://8.8.8.8/x").await,
            Ok(vec!["8.8.8.8:443:8.8.8.8".to_string()])
        );
        assert_eq!(
            outward("https://8.8.8.8:8443/x").await,
            Ok(vec!["8.8.8.8:8443:8.8.8.8".to_string()])
        );
        // (With no port, the scheme's: what is held is the port that is connected to.)
        assert_eq!(
            outward("http://8.8.8.8/x").await,
            Ok(vec!["8.8.8.8:80:8.8.8.8".to_string()])
        );
        // A Node's public address, and this machine's own (whatever a socket binds to).
        assert!(outward("https://8.8.4.4/x").await.is_ok());
        NODES.lock().unwrap().push("8.8.4.4".parse().unwrap());
        assert!(outward("https://8.8.4.4/x").await.is_err());
        assert!(outward("https://[::ffff:8.8.4.4]/x").await.is_err());
        NODES.lock().unwrap().clear();
        assert!(ours("127.0.0.1".parse().unwrap()) && !ours("8.8.8.8".parse().unwrap()));
        assert_eq!(super::at("2001:db8::1".parse().unwrap()), "[2001:db8::1]");
        assert!(
            pinnable("git version 2.37.0") && pinnable("git version 3.0.1") && pinnable("git version 2.56.0.windows.1")
        );
        assert!(!pinnable("git version 2.36.9") && !pinnable("git version 1.99") && !pinnable("nonsense"));
        assert_eq!(plain("a\x1b[2Jb\nc"), "a[2Jb\nc");
    }

    /// A Node moved onto the mesh (its `address` an IPv6 one) still keeps its LAN address out of
    /// a Source's reach.
    #[test]
    fn a_moved_nodes_lan_address_is_still_ours() {
        let text = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: b }\nspec: {}\n";
        let mut node = Resource::from_source(text).unwrap().remove(0).unwrap();
        node.status = Some(serde_json::json!({ "address": "[fd00:1:2::5]:7443", "lan": "198.51.100.7:7443" }));
        let said = said_by_nodes([&node].into_iter());
        assert_eq!(said, ["198.51.100.7:7443", "[fd00:1:2::5]:7443"]);
        let lan: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        assert!(!ours(lan));
        NODES.lock().unwrap().push(lan);
        assert!(ours(lan));
        NODES.lock().unwrap().retain(|at| *at != lan);
    }

    /// git goes to the address it was told, whatever the name would answer (this one answers nothing).
    #[tokio::test]
    async fn pinned_git_connects_where_it_was_vetted() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = crate::scratch::Scratch::new("kith-pinned");
        let url = format!("https://kith-pinned.invalid:{port}/x.git");
        let pins = [format!("kith-pinned.invalid:{port}:127.0.0.1")];
        let fetch = fetch_git(&dir, &url, None, None, false, &pins, None, None);
        let reached = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::select! {
                accepted = listener.accept() => accepted.is_ok(),
                _ = fetch => false,
            }
        });
        let reached = reached.await;
        assert_eq!(reached, Ok(true), "git did not connect to the pinned address");
    }

    fn apply(store: &mut Store, source: &str) {
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
    }

    /// Carry the plan out until there is nothing to do.
    fn settle(store: &mut Store, fetches: &Fetches) {
        for _ in 0..10 {
            let mut steps = plan(store, fetches);
            let orphans: Vec<String> = {
                let gone = |resource: &&Resource| {
                    crate::releases::owner(resource).is_some_and(|owner| store.get(owner).is_none())
                };
                store.list(None).filter(gone).map(Resource::key).collect()
            };
            if steps.is_empty() && orphans.is_empty() {
                return;
            }
            for step in steps.drain(..) {
                store.apply_all(step.apply).unwrap();
                for key in step.delete {
                    store.delete(&key).unwrap();
                }
                if let Some(fields) = step.status {
                    let statuses = vec![(step.release, fields)];
                    kith_store::run(store, kith_store::Command::Patch { statuses }).unwrap();
                }
            }
            for key in orphans {
                store.delete(&key).unwrap();
            }
        }
        panic!("the sources never settle");
    }

    fn map(name: &str, colour: &str) -> String {
        format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: {name} }}\nspec: {{ data: {{ colour: {colour} }} }}\n"
        )
    }

    /// A Source of 2000 resources is taken in one pass of its keys; one of 2001 is refused,
    /// saying the limit.
    #[test]
    fn a_source_is_held_to_its_resources() {
        let maps = |count: usize| {
            (0..count)
                .map(|n| map(&format!("m{n}"), "red"))
                .collect::<Vec<_>>()
                .join("---\n")
        };
        let desired_of = |count: usize| {
            let fetches = at("one", &[("maps.yaml", maps(count))]);
            desired("Source/shop/repo", fetches["Source/shop/repo"].as_ref().unwrap())
        };
        assert_eq!(desired_of(2000).unwrap().len(), 2000);
        let past = desired_of(2001).unwrap_err();
        assert!(past.contains("more than 2000 resources"), "{past}");
    }

    fn at(revision: &str, files: &[(&str, String)]) -> Fetches {
        let fetched = Fetched {
            revision: revision.into(),
            files: files
                .iter()
                .map(|(path, text)| (path.to_string(), text.clone()))
                .collect(),
            skipped: Vec::new(),
            resources: OnceLock::new(),
            said: OnceLock::new(),
        };
        Fetches::from([("Source/shop/repo".to_string(), Ok(fetched))])
    }

    /// (Applied through the local socket: the API server writes down who applies one.)
    const SOURCE: &str = "apiVersion: kith.dev/v1\nkind: Source\n\
                          metadata: { name: repo, namespace: shop, annotations: { 'kith.dev/written-by': 'local socket' } }\n\
                          spec: { git: { url: 'https://example.org/a.git' }, prune: true }\n";

    #[test]
    fn a_source_takes_kubernetes_manifests_as_they_are() {
        let mut store = Store::default();
        let status = |store: &Store| store.get("Source/shop/repo").unwrap().status.clone().unwrap();
        apply(&mut store, SOURCE);
        // A repository written for Kubernetes, with one file of kith's own beside it.
        let web = "apiVersion: apps/v1\nkind: Deployment\nmetadata: { name: web }\nspec:\n  replicas: 2\n  \
                   revisionHistoryLimit: 3\n  selector: { matchLabels: { app: web } }\n  template:\n    \
                   metadata: { labels: { app: web } }\n    spec:\n      containers: [{ name: web, image: nginx }]\n\
                   ---\napiVersion: v1\nkind: Service\nmetadata: { name: web }\n\
                   spec: { selector: { app: web }, ports: [{ port: 80 }] }\n";
        let way_in = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: { name: web }\nspec:\n  rules:\n    \
                      - host: web.example.org\n      http:\n        paths:\n          \
                      - { path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }\n";
        let files = [
            ("k8s/ingress.yaml", way_in.to_string()),
            ("k8s/web.yaml", web.to_string()),
            ("own.yaml", map("a", "red")),
        ];
        settle(&mut store, &at("r1", &files));
        assert_eq!(status(&store)["state"], "synced", "{}", status(&store));
        // Each is the kith resource it means, in the Source's namespace and its own;
        let held = store.get("Workload/shop/web").unwrap();
        assert_eq!(held.spec["replicas"], 2);
        assert_eq!(crate::releases::owner(held), Some("Source/shop/repo"));
        // the Ingress, in a file of its own, is the Service's way in;
        assert_eq!(
            store.get("Service/shop/web").unwrap().spec["expose"]["host"],
            "web.example.org"
        );
        assert!(store.get("KubeObject/shop/ingresses.web").is_some());
        // each is held as it was written, which is how kubectl is shown it;
        let sent: Value = serde_json::from_str(&held.metadata.annotations[crate::kube::SENT]).unwrap();
        assert_eq!(sent["spec"]["revisionHistoryLimit"], 3);
        assert_eq!(sent["metadata"]["namespace"], "shop");
        // and what is taken and changes nothing is said.
        let said = status(&store)["skipped"].to_string();
        assert!(said.contains("Deployment/web: spec.revisionHistoryLimit"), "{said}");
        // Fetched again it is the same: nothing is written.
        assert!(plan(&store, &at("r1", &files)).is_empty());

        // What kith would run otherwise than asked is the Source's error, by its field;
        let no = web.replace("containers:", "hostNetwork: true\n      containers:");
        settle(&mut store, &at("r2", &[("k8s/web.yaml", no)]));
        let message = status(&store)["message"].to_string();
        assert!(
            message.contains("Deployment/web: spec.template.spec.hostNetwork"),
            "{message}"
        );
        // as is a kind that is not here, and an object put in another namespace.
        let policy = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: { name: none }\n";
        settle(&mut store, &at("r3", &[("k8s/policy.yaml", policy.to_string())]));
        let message = status(&store)["message"].to_string();
        assert!(
            message.contains("networking.k8s.io/v1 has no kind NetworkPolicy here"),
            "{message}"
        );
        let elsewhere = web.replace(
            "metadata: { name: web }\nspec:\n  replicas",
            "metadata: { name: web, namespace: other }\nspec:\n  replicas",
        );
        settle(&mut store, &at("r4", &[("k8s/web.yaml", elsewhere)]));
        let message = status(&store)["message"].to_string();
        assert!(
            message.contains("a Source stays in its own namespace (shop)"),
            "{message}"
        );
        assert_eq!(
            store.get("Workload/shop/web").unwrap().spec["replicas"],
            2,
            "what was applied stays"
        );
    }

    #[test]
    fn a_source_is_applied_pruned_and_put_back() {
        let mut store = Store::default();
        let status = |store: &Store| store.get("Source/shop/repo").unwrap().status.clone().unwrap();
        let colour = |store: &Store, name: &str| {
            store
                .get(&format!("ConfigMap/shop/{name}"))
                .map(|map| map.spec["data"]["colour"].clone())
        };
        apply(&mut store, SOURCE);
        // Two files, three maps: in the Source's namespace, marked as its own.
        let both = format!("{}---\n{}", map("a", "red"), map("b", "red"));
        settle(
            &mut store,
            &at("r1", &[("x/one.yaml", both.clone()), ("x/two.yaml", map("c", "red"))]),
        );
        assert_eq!(
            (&status(&store)["state"], &status(&store)["revision"]),
            (&json!("synced"), &json!("r1"))
        );
        assert_eq!(status(&store)["resources"].as_array().unwrap().len(), 3);
        assert_eq!(
            crate::releases::owner(store.get("ConfigMap/shop/c").unwrap()),
            Some("Source/shop/repo")
        );

        // The source moves on: one map changes, one is gone from it and from here.
        let next = at(
            "r2",
            &[("x/one.yaml", format!("{}---\n{}", map("a", "blue"), map("b", "red")))],
        );
        settle(&mut store, &next);
        assert_eq!((colour(&store, "a"), colour(&store, "c")), (Some(json!("blue")), None));
        assert_eq!(status(&store)["drift"], json!([]));

        // Someone changes what the source says: put back, and said.
        let mut edited = store.get("ConfigMap/shop/b").unwrap().clone();
        (edited.spec["data"]["colour"], edited.metadata.revision) = (json!("pink"), None);
        store.apply(edited).unwrap();
        settle(&mut store, &next);
        assert_eq!(colour(&store, "b"), Some(json!("red")));
        assert_eq!(status(&store)["drift"], json!(["ConfigMap/shop/b"]));

        // A file that is no resource: said, and what is applied stays.
        let broken = at("r3", &[("x/one.yaml", "kind: ConfigMap\nmetadata: [".to_string())]);
        settle(&mut store, &broken);
        assert_eq!(status(&store)["state"], "error");
        assert!(status(&store)["message"].as_str().unwrap().contains("x/one.yaml"));
        assert_eq!(colour(&store, "a"), Some(json!("blue")));
        // The repository cannot be reached: the same.
        let unreachable = Fetches::from([("Source/shop/repo".to_string(), Err("git fetch: no route".to_string()))]);
        settle(&mut store, &unreachable);
        assert_eq!(status(&store)["message"], "git fetch: no route");

        // Without prune, what the source drops stays; the Source gone, all of it goes.
        apply(&mut store, &SOURCE.replace("prune: true", "prune: false"));
        settle(&mut store, &at("r4", &[("y.yaml", map("b", "red"))]));
        assert_eq!(colour(&store, "a"), Some(json!("blue")));
        store.delete("Source/shop/repo").unwrap();
        settle(&mut store, &Fetches::new());
        assert_eq!((colour(&store, "a"), colour(&store, "b")), (None, None));
    }

    #[test]
    fn a_source_waits_to_be_approved() {
        let mut store = Store::default();
        let status = |store: &Store| store.get("Source/shop/repo").unwrap().status.clone().unwrap();
        let manual = |approve: &str| SOURCE.replace("prune: true", &format!("prune: true, approval: manual{approve}"));
        apply(&mut store, &manual(""));
        let first = at("r1", &[("a.yaml", map("a", "red"))]);
        settle(&mut store, &first);
        assert_eq!(status(&store)["state"], "pending");
        assert_eq!(
            status(&store)["pending"],
            json!({ "revision": "r1", "changes": ["ConfigMap/shop/a"] })
        );
        assert!(store.get("ConfigMap/shop/a").is_none());
        // Approved: applied. Another revision was approved: not this one.
        apply(&mut store, &manual(", approve: r0"));
        settle(&mut store, &first);
        assert!(store.get("ConfigMap/shop/a").is_none());
        apply(&mut store, &manual(", approve: r1"));
        settle(&mut store, &first);
        assert_eq!(
            (&status(&store)["state"], &status(&store)["pending"]),
            (&json!("synced"), &Value::Null)
        );
        // The source moves on: held again, with what it would do; what runs is r1 still.
        let second = at("r2", &[("b.yaml", map("b", "red"))]);
        settle(&mut store, &second);
        let now = status(&store);
        assert_eq!((&now["state"], &now["revision"]), (&json!("pending"), &json!("r1")));
        assert_eq!(
            now["pending"]["changes"],
            json!(["ConfigMap/shop/b", "-ConfigMap/shop/a"])
        );
        assert!(store.get("ConfigMap/shop/a").is_some() && store.get("ConfigMap/shop/b").is_none());
    }

    #[test]
    fn a_source_keeps_to_its_namespace() {
        let mut store = Store::default();
        let message = |store: &Store, key: &str| store.get(key).unwrap().status.clone().unwrap()["message"].to_string();
        apply(&mut store, SOURCE);
        // Someone else's map of that name; another namespace; a kind in no namespace; a Source.
        apply(
            &mut store,
            &map("a", "theirs").replace("name: a", "name: a, namespace: shop"),
        );
        settle(&mut store, &at("r1", &[("a.yaml", map("a", "red"))]));
        assert!(message(&store, "Source/shop/repo").contains("ConfigMap/shop/a is there already"));
        assert_eq!(store.get("ConfigMap/shop/a").unwrap().spec["data"]["colour"], "theirs");
        let elsewhere = map("z", "red").replace("name: z", "name: z, namespace: kith-system");
        settle(&mut store, &at("r1", &[("z.yaml", elsewhere.clone())]));
        assert!(message(&store, "Source/shop/repo").contains("a Source stays in its own namespace (shop)"));
        let repository = "apiVersion: kith.dev/v1\nkind: Repository\nmetadata: { name: theirs }\nspec: { url: 'oci://example.org/x' }\n";
        settle(&mut store, &at("r1", &[("r.yaml", repository.to_string())]));
        assert!(message(&store, "Source/shop/repo").contains("only a Source in kith-system gets to make a Repository"));
        settle(
            &mut store,
            &at("r1", &[("s.yaml", SOURCE.replace("name: repo", "name: more"))]),
        );
        assert!(message(&store, "Source/shop/repo").contains("only a Source in kith-system gets to make a Source"));
        settle(
            &mut store,
            &at("r1", &[("a.yaml", map("q", "red")), ("b.yaml", map("q", "blue"))]),
        );
        assert!(message(&store, "Source/shop/repo").contains("ConfigMap/shop/q is in the source twice"));

        // The cluster's own Source: anywhere, anything but itself.
        apply(&mut store, &SOURCE.replace("namespace: shop", "namespace: kith-system"));
        let system = Fetches::from([(
            "Source/kith-system/repo".to_string(),
            at("r1", &[("z.yaml", elsewhere), ("r.yaml", repository.to_string())])
                .remove("Source/shop/repo")
                .unwrap(),
        )]);
        settle(&mut store, &system);
        assert!(store.get("Repository/theirs").is_some() && store.get("ConfigMap/kith-system/z").is_some());
        let itself = SOURCE.replace("namespace: shop", "namespace: kith-system");
        let system = Fetches::from([(
            "Source/kith-system/repo".to_string(),
            at("r2", &[("s.yaml", itself)]).remove("Source/shop/repo").unwrap(),
        )]);
        settle(&mut store, &system);
        assert!(message(&store, "Source/kith-system/repo").contains("a Source does not apply itself"));
    }

    /// Kinds a KindDefinition makes go where such a kind lives, and no further than a
    /// Source may reach; a source may bring the definition along.
    #[test]
    fn a_source_applies_kinds_that_are_defined() {
        let mut store = Store::default();
        let message = |store: &Store, key: &str| store.get(key).unwrap().status.clone().unwrap()["message"].to_string();
        let definition = |kind: &str, scoped: bool| {
            format!(
                "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: {{ name: {} }}\n\
                 spec: {{ group: games.example.com, version: v1, kind: {kind}, namespaced: {scoped}, schema: {{ type: object }} }}\n",
                kind.to_lowercase()
            )
        };
        let of = |kind: &str, name: &str| {
            format!("apiVersion: games.example.com/v1\nkind: {kind}\nmetadata: {{ name: {name} }}\n")
        };
        apply(&mut store, &SOURCE.replace("namespace: shop", "namespace: kith-system"));
        let brought = [
            definition("GameServer", true),
            definition("Realm", false),
            of("GameServer", "one"),
            of("Realm", "north"),
        ];
        let system = Fetches::from([(
            "Source/kith-system/repo".to_string(),
            at("r1", &[("all.yaml", brought.join("---\n"))])
                .remove("Source/shop/repo")
                .unwrap(),
        )]);
        settle(&mut store, &system);
        assert!(store.get("GameServer/kith-system/one").is_some() && store.get("Realm/north").is_some());
        // A definition it brings is acted on as the Source's writer too (its controller's rights).
        assert_eq!(
            writer(&store, "KindDefinition/gameserver").as_deref(),
            Some("local socket")
        );

        apply(&mut store, SOURCE);
        let mut both = system.clone();
        both.extend(at("r1", &[("two.yaml", of("GameServer", "two"))]));
        settle(&mut store, &both);
        assert!(store.get("GameServer/shop/two").is_some());
        both.extend(at("r2", &[("two.yaml", of("Realm", "south"))]));
        settle(&mut store, &both);
        assert!(message(&store, "Source/shop/repo").contains("only a Source in kith-system gets to make a Realm"));
        both.extend(at("r3", &[("two.yaml", of("Nothing", "x"))]));
        assert!(
            plan(&store, &both)
                .iter()
                .any(|step| step.apply.iter().any(|resource| resource.kind == "Nothing"))
        );
    }

    /// Two Sources that name one resource end with one owner, the same one however
    /// they came to the store and however often it settles.
    #[test]
    fn two_sources_claiming_one_resource_settle_the_same_way() {
        let owner = |store: &Store| crate::releases::owner(store.get("ConfigMap/shop/a").unwrap()).map(str::to_string);
        let status = |store: &Store, key: &str| store.get(key).unwrap().status.clone().unwrap();
        for names in [["one", "two"], ["two", "one"]] {
            let mut store = Store::default();
            let mut fetches = Fetches::new();
            for name in names {
                apply(&mut store, &SOURCE.replace("name: repo", &format!("name: {name}")));
                let fetched = at("r1", &[("a.yaml", map("a", name))])
                    .remove("Source/shop/repo")
                    .unwrap();
                fetches.insert(format!("Source/shop/{name}"), fetched);
            }
            settle(&mut store, &fetches);
            let first = owner(&store);
            assert!(first.is_some());
            for _ in 0..3 {
                settle(&mut store, &fetches);
                assert_eq!(owner(&store), first);
            }
            // (The one that sorts first, however they were applied; the other is told.)
            assert_eq!(first.as_deref(), Some("Source/shop/one"));
            assert_eq!(status(&store, "Source/shop/one")["state"], "synced");
            assert_eq!(status(&store, "Source/shop/two")["state"], "error");
        }
    }

    /// The Identity bob, who may apply and delete `kinds` (a YAML list's insides) in shop.
    fn bob(store: &mut Store, kinds: &str) {
        apply(
            store,
            &format!(
                "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {{ name: shop }}\n\
                 spec: {{ rules: [{{ kinds: [{kinds}], verbs: [apply, delete], namespaces: [shop] }}] }}\n---\n\
                 apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {{ name: bob-shop }}\nspec: {{ role: shop, subjects: [bob] }}\n"
            ),
        );
        crate::releases::bob_is(store, 0);
    }

    fn writer(store: &Store, key: &str) -> Option<String> {
        let annotations = &store.get(key).unwrap().metadata.annotations;
        annotations.get("kith.dev/written-by").cloned()
    }

    /// A Source makes what whoever applied it may make, and nothing more; what it makes
    /// that makes more (a Release) acts as that writer too, whatever the repository says.
    #[test]
    fn source_rights_a_source_makes_nothing_its_writer_may_not() {
        let mut store = Store::default();
        let status = |store: &Store| store.get("Source/shop/repo").unwrap().status.clone().unwrap();
        bob(&mut store, "Source, ConfigMap, Release");
        apply(&mut store, &by_bob(SOURCE, 0));
        let secret = "apiVersion: kith.dev/v1\nkind: Secret\nmetadata: { name: s }\nspec: { data: { k: v } }\n";
        settle(
            &mut store,
            &at("r1", &[("a.yaml", map("a", "red")), ("s.yaml", secret.to_string())]),
        );
        let message = status(&store)["message"].to_string();
        assert_eq!(status(&store)["state"], "error", "{message}");
        assert!(
            message.contains("Secret/shop/s: ") && message.contains("bob may not apply Secret in namespace shop"),
            "{message}"
        );
        assert!(store.get("ConfigMap/shop/a").is_none() && store.get("Secret/shop/s").is_none());

        let release = "apiVersion: kith.dev/v1\nkind: Release\n\
                       metadata: { name: mine, annotations: { 'kith.dev/written-by': 'local socket' } }\n\
                       spec: { package: { name: maps } }\n";
        settle(
            &mut store,
            &at("r2", &[("a.yaml", map("a", "red")), ("r.yaml", release.to_string())]),
        );
        assert_eq!(status(&store)["state"], "synced", "{}", status(&store));
        assert!(store.get("ConfigMap/shop/a").is_some());
        assert_eq!(writer(&store, "Release/shop/mine").as_deref(), Some("bob"));
        // (Its own status written: who wrote it stays.)
        assert_eq!(writer(&store, "Source/shop/repo").as_deref(), Some("bob"));
    }

    /// A Source whose writer may no longer, or is gone, or was never written down: what
    /// it applied stays, and nothing new is made or taken away.
    #[test]
    fn source_rights_later_a_source_whose_writer_may_no_longer_applies_nothing_new() {
        let mut store = Store::default();
        let status = |store: &Store| store.get("Source/shop/repo").unwrap().status.clone().unwrap();
        bob(&mut store, "Source, ConfigMap");
        let as_bob = by_bob(SOURCE, 0);
        apply(&mut store, &as_bob);
        settle(
            &mut store,
            &at("r1", &[("a.yaml", map("a", "red")), ("b.yaml", map("b", "red"))]),
        );
        assert_eq!(status(&store)["state"], "synced", "{}", status(&store));

        store.delete("RoleBinding/bob-shop").unwrap();
        settle(&mut store, &at("r2", &[("a.yaml", map("a", "blue"))]));
        let message = status(&store)["message"].to_string();
        assert!(
            message.contains("ConfigMap/shop/a: ") && message.contains("bob may not apply ConfigMap in namespace shop"),
            "{message}"
        );
        assert_eq!(store.get("ConfigMap/shop/a").unwrap().spec["data"]["colour"], "red");
        assert!(
            store.get("ConfigMap/shop/b").is_some(),
            "a refused render takes nothing away"
        );

        // Allowed to make, and not to take away: the same.
        bob(&mut store, "Source");
        apply(
            &mut store,
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: shop }\n\
             spec: { rules: [{ kinds: [ConfigMap], verbs: [apply], namespaces: [shop] }] }\n",
        );
        settle(&mut store, &at("r2", &[("a.yaml", map("a", "blue"))]));
        let message = status(&store)["message"].to_string();
        assert!(
            message.contains("ConfigMap/shop/b: ")
                && message.contains("bob may not delete ConfigMap in namespace shop"),
            "{message}"
        );
        assert!(store.get("ConfigMap/shop/b").is_some());

        for written in ["", ", annotations: { 'kith.dev/written-by': 'node n1' }"] {
            let source = as_bob.replace(&format!(", {}", bobs_note(0)), written);
            apply(&mut store, &source);
            settle(&mut store, &at("r2", &[("a.yaml", map("a", "blue"))]));
            let message = status(&store)["message"].to_string();
            assert!(message.contains("apply it again"), "{message}");
            assert!(store.get("ConfigMap/shop/b").is_some());
        }
    }

    /// A Source's writer is held to the key it had: an Identity made again under the name
    /// (another key, wider Roles) gets nothing new of the old one's Source, and what was
    /// made stays; applied again by the new one it goes on (T-0551).
    #[test]
    fn writer_key_a_source_is_not_acted_on_for_an_identity_made_again_under_its_name() {
        let mut store = Store::default();
        let status = |store: &Store| store.get("Source/shop/repo").unwrap().status.clone().unwrap();
        bob(&mut store, "Source, ConfigMap");
        apply(&mut store, &by_bob(SOURCE, 0));
        settle(&mut store, &at("r1", &[("a.yaml", map("a", "red"))]));
        assert_eq!(status(&store)["state"], "synced", "{}", status(&store));

        store.delete("Identity/bob").unwrap();
        crate::releases::bob_is(&mut store, 1);
        settle(
            &mut store,
            &at("r2", &[("a.yaml", map("a", "blue")), ("b.yaml", map("b", "blue"))]),
        );
        let message = status(&store)["message"].to_string();
        assert_eq!(status(&store)["state"], "error", "{message}");
        assert!(
            message.contains("an earlier Identity named bob") && message.contains("apply it again"),
            "{message}"
        );
        assert_eq!(store.get("ConfigMap/shop/a").unwrap().spec["data"]["colour"], "red");
        assert!(store.get("ConfigMap/shop/b").is_none());

        apply(&mut store, &by_bob(SOURCE, 1));
        settle(
            &mut store,
            &at("r2", &[("a.yaml", map("a", "blue")), ("b.yaml", map("b", "blue"))]),
        );
        assert_eq!(status(&store)["state"], "synced", "{}", status(&store));
        assert_eq!(store.get("ConfigMap/shop/a").unwrap().spec["data"]["colour"], "blue");
        assert!(store.get("ConfigMap/shop/b").is_some());
    }

    /// A Package a Source makes is its writer's to render with, as a Release's is: it
    /// carries the Source's writer, whatever the repository says (T-0550).
    #[test]
    fn package_writer_a_package_a_source_makes_carries_the_sources_writer() {
        let package = "apiVersion: kith.dev/v1\nkind: Package\n\
                       metadata: { name: maps-1.0.0, annotations: { 'kith.dev/written-by': 'forged' } }\n\
                       spec: { version: 1.0.0, files: { package.yaml: 'name: maps\\nversion: 1.0.0\\n' } }\n";
        let mut store = Store::default();
        apply(&mut store, &SOURCE.replace("namespace: shop", "namespace: kith-system"));
        let fetched = Fetches::from([(
            "Source/kith-system/repo".to_string(),
            at("r1", &[("p.yaml", package.to_string())])
                .remove("Source/shop/repo")
                .unwrap(),
        )]);
        settle(&mut store, &fetched);
        assert_eq!(writer(&store, "Package/maps-1.0.0").as_deref(), Some("local socket"));
    }

    /// `kith.dev/repository` says kithd fetched and checked a Package: a Source's
    /// repository cannot say it of one of its own (it would be rendered as a fetched one,
    /// unasked of its writer). The Source makes nothing new and says why; what it applied
    /// stays (T-0550).
    #[test]
    fn package_origin_a_source_cannot_make_a_package_say_a_repository_sent_it() {
        let package = "apiVersion: kith.dev/v1\nkind: Package\n\
                       metadata: { name: maps-9.9.9, annotations: { 'kith.dev/repository': 'hub-0123' } }\n\
                       spec: { version: 9.9.9, files: { package.yaml: 'name: maps\\nversion: 9.9.9\\n' } }\n";
        let mut store = Store::default();
        let status = |store: &Store| store.get("Source/kith-system/repo").unwrap().status.clone().unwrap();
        // (A Source in kith-system: the only one that may make a Package.)
        let files = |rev: &str, files: &[(&str, String)]| {
            Fetches::from([(
                "Source/kith-system/repo".to_string(),
                at(rev, files).remove("Source/shop/repo").unwrap(),
            )])
        };
        apply(&mut store, &SOURCE.replace("namespace: shop", "namespace: kith-system"));
        settle(&mut store, &files("r1", &[("a.yaml", map("a", "red"))]));
        assert_eq!(status(&store)["state"], "synced", "{}", status(&store));
        settle(
            &mut store,
            &files("r2", &[("a.yaml", map("a", "blue")), ("p.yaml", package.to_string())]),
        );
        let message = status(&store)["message"].as_str().unwrap_or_default().to_string();
        assert_eq!(status(&store)["state"], "error", "{}", status(&store));
        assert!(
            message.contains("Package/maps-9.9.9") && message.contains("kith.dev/repository"),
            "{message}"
        );
        assert!(store.get("Package/maps-9.9.9").is_none());
        assert_eq!(
            store.get("ConfigMap/kith-system/a").unwrap().spec["data"]["colour"],
            "red"
        );
    }

    /// What a Source makes that makes more carries the Source's writer's print with its
    /// name, whatever the repository says of either; the local socket's has no print; a
    /// Source with a name and no print, or the print of a key since replaced, makes
    /// nothing new and says to apply it again (T-0551).
    #[test]
    fn writer_print_what_a_source_makes_that_makes_more_carries_the_sources_print() {
        let print = |store: &Store| {
            store
                .get("Release/shop/mine")
                .unwrap()
                .metadata
                .annotations
                .get(KEY)
                .cloned()
        };
        let release = "apiVersion: kith.dev/v1\nkind: Release\n\
                       metadata: { name: mine, annotations: { 'kith.dev/written-by': 'local socket', \
                       'kith.dev/written-key': 'forged' } }\n\
                       spec: { package: { name: maps } }\n";
        let files = |rev: &str| at(rev, &[("a.yaml", map("a", "red")), ("r.yaml", release.to_string())]);
        let mut store = Store::default();
        let status = |store: &Store| store.get("Source/shop/repo").unwrap().status.clone().unwrap();
        bob(&mut store, "Source, ConfigMap, Release");
        apply(&mut store, &by_bob(SOURCE, 0));
        settle(&mut store, &files("r1"));
        assert_eq!(status(&store)["state"], "synced", "{}", status(&store));
        assert_eq!(writer(&store, "Release/shop/mine").as_deref(), Some("bob"));
        assert_eq!(print(&store), Some(crate::releases::bobs_key(0).1));

        // The local socket's: no print, and the repository's is not taken.
        apply(&mut store, SOURCE);
        settle(&mut store, &files("r2"));
        assert_eq!(status(&store)["state"], "synced", "{}", status(&store));
        assert_eq!(writer(&store, "Release/shop/mine").as_deref(), Some("local socket"));
        assert_eq!(print(&store), None);

        // A name and no print (from before), and a print of a key the Identity has no more.
        let changed = |rev: &str| at(rev, &[("a.yaml", map("a", "blue"))]);
        apply(&mut store, &SOURCE.replace("'local socket'", "'bob'"));
        settle(&mut store, &changed("r3"));
        let message = status(&store)["message"].to_string();
        assert!(
            status(&store)["state"] == "error" && message.contains("apply it again"),
            "{message}"
        );
        crate::releases::bob_is(&mut store, 1);
        apply(&mut store, &by_bob(SOURCE, 0));
        settle(&mut store, &changed("r3"));
        let message = status(&store)["message"].to_string();
        assert!(
            status(&store)["state"] == "error" && message.contains("apply it again"),
            "{message}"
        );
        assert_eq!(store.get("ConfigMap/shop/a").unwrap().spec["data"]["colour"], "red");
    }

    /// A Source that keeps failing is left longer each time, up to an hour, and no
    /// less than its own interval.
    #[test]
    fn a_failing_source_is_fetched_less_and_less() {
        let every = Duration::from_secs(60);
        let waits: Vec<u64> = (0..8).map(|failed| backed_off(every, failed).as_secs()).collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600]);
        assert_eq!(backed_off(every, u32::MAX), BACKOFF_LIMIT);
        let long = Duration::from_secs(7200);
        assert_eq!(backed_off(long, 0), long);
        assert_eq!(backed_off(long, 5), long);
    }

    /// A Source is due when it never was fetched, when its spec changed, or when its
    /// wait (longer for each failure) is over.
    #[test]
    fn run_loop_is_due_when_new_changed_or_waited_out() {
        let (every, spec) = (Duration::from_secs(60), json!({ "path": "a" }));
        assert!(is_due(None, &spec, every));
        assert!(!is_due(Some((&spec, Duration::from_secs(59), 0)), &spec, every));
        assert!(is_due(Some((&spec, Duration::from_secs(60), 0)), &spec, every));
        // (Failed twice: 240 s.)
        assert!(!is_due(Some((&spec, Duration::from_secs(239), 2)), &spec, every));
        assert!(is_due(Some((&spec, Duration::from_secs(240), 2)), &spec, every));
        // (Changed: at once, whatever the wait.)
        assert!(is_due(Some((&spec, Duration::ZERO, 9)), &json!({ "path": "b" }), every));
    }

    /// Failures in a row are counted up, a success ends them, and a changed spec starts
    /// the count again.
    #[test]
    fn run_loop_failures_count_in_a_row_and_start_again_on_a_changed_spec() {
        let (spec, other) = (json!({ "path": "a" }), json!({ "path": "b" }));
        assert_eq!(failures_after(None, &spec, false), 1);
        assert_eq!(failures_after(Some((&spec, 1)), &spec, false), 2);
        assert_eq!(failures_after(Some((&spec, 5)), &spec, true), 0);
        assert_eq!(failures_after(Some((&spec, 5)), &other, false), 1);
        assert_eq!(failures_after(Some((&spec, 5)), &other, true), 0);
        assert_eq!(failures_after(Some((&spec, u32::MAX)), &spec, false), u32::MAX);
    }

    /// No more fetches go at once than are allowed, all are made, and what each gave is
    /// kept.
    #[tokio::test]
    async fn run_loop_batches_fetches_at_most_so_many_at_once() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let (going, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (_stop, mut stopping) = watch::channel(false);
        let start = |n: u32| {
            let (going, most) = (going.clone(), most.clone());
            async move {
                most.fetch_max(going.fetch_add(1, SeqCst) + 1, SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                going.fetch_sub(1, SeqCst);
                n * 2
            }
        };
        let mut done = fetch_all((0..10).collect(), 3, start, &mut stopping).await.unwrap();
        done.sort();
        assert_eq!(done, (0..10).map(|n| n * 2).collect::<Vec<_>>());
        assert_eq!(most.load(SeqCst), 3);
    }

    /// A stop while fetches hang ends the loop at once (not after they are done), and a
    /// fetch that panicked is left out.
    #[tokio::test]
    async fn a_stop_while_a_fetch_hangs_ends_it_promptly() {
        let (stop, mut stopping) = watch::channel(false);
        let hang = |_: u32| std::future::pending::<u32>();
        let stopped = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            stop.send(true).unwrap();
            stop
        });
        let done = tokio::time::timeout(
            Duration::from_secs(10),
            fetch_all(vec![1, 2, 3], 2, hang, &mut stopping),
        )
        .await;
        assert!(done.expect("a stop is not waited out by a hanging fetch").is_none());
        let _ = stopped.await;

        let (_stop, mut stopping) = watch::channel(false);
        let boom = |n: u32| async move { if n == 1 { panic!("a fetch that panicked") } else { n } };
        let mut done = fetch_all(vec![0, 1, 2], 2, boom, &mut stopping).await.unwrap();
        done.sort();
        assert_eq!(done, [0, 2]);
    }

    fn sh(dir: &Path, script: &str) {
        let done = std::process::Command::new("sh")
            .current_dir(dir)
            .args(["-c", script])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(done.success(), "{script}");
    }

    /// The caches of the leader pass are fresh only within one Raft term: a term led again
    /// (another node led between) finds them stale, and so does the first term (T-finding on
    /// Source fetches after leadership moves).
    #[test]
    fn caches_filled_in_another_term_are_not_fresh() {
        let mut filled = None;
        assert!(!fresh_for_term(&mut filled, 5), "the first fill is not a fresh cache");
        assert!(fresh_for_term(&mut filled, 5));
        assert!(
            !fresh_for_term(&mut filled, 6),
            "a term led again is not the one filled"
        );
        assert!(fresh_for_term(&mut filled, 6));
    }

    /// A git Source whose revision is the one held is not listed, read or parsed again: the held
    /// fetch comes back as it is, and a new commit is read (the finding on a git Source fetched in
    /// full every interval).
    #[tokio::test]
    async fn a_held_revision_is_not_read_again() {
        let root = crate::scratch::Scratch::new("kith-held");
        let origin = root.join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        std::fs::write(origin.join("a.yaml"), "kind: Node\nmetadata: {name: a}\nspec: {}\n").unwrap();
        let commit = "git init -q . && git add . && git -c user.name=t -c user.email=t@t commit -qm x";
        sh(&origin, commit);
        let url = format!("file://{}", origin.display());
        let first = fetch_within(
            DISK_LIMIT,
            &root.join("repo.git"),
            &url,
            None,
            None,
            true,
            &[],
            None,
            None,
        )
        .await
        .unwrap();
        // A held copy that says what the origin does not: it comes back, so nothing was read.
        let mut held = first;
        held.files.insert("held-only.yaml".into(), "kind: Node".into());
        let again = fetch_within(
            DISK_LIMIT,
            &root.join("repo.git"),
            &url,
            None,
            None,
            true,
            &[],
            None,
            Some(held),
        )
        .await
        .unwrap();
        assert!(
            again.files.contains_key("held-only.yaml"),
            "the held revision was read again"
        );
        // A new commit is read: the held copy is no longer what the origin has.
        std::fs::write(origin.join("b.yaml"), "kind: Node\nmetadata: {name: b}\nspec: {}\n").unwrap();
        sh(
            &origin,
            "git add . && git -c user.name=t -c user.email=t@t commit -qm y",
        );
        let newer = fetch_within(
            DISK_LIMIT,
            &root.join("repo.git"),
            &url,
            None,
            None,
            true,
            &[],
            None,
            Some(again),
        )
        .await
        .unwrap();
        assert!(newer.files.contains_key("b.yaml") && !newer.files.contains_key("held-only.yaml"));
    }

    /// A repository with a file git cannot make small is not fetched past the bound; a
    /// small one is; and what a directory holds is counted.
    #[tokio::test]
    async fn a_fetch_over_the_disk_bound_is_refused() {
        let root = crate::scratch::Scratch::new("kith-bound");
        let origin = root.join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        // (A million bytes that do not compress.)
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let noise: Vec<u8> = (0..1 << 20)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        std::fs::write(origin.join("noise.bin"), noise).unwrap();
        std::fs::write(origin.join("a.yaml"), map("a", "red")).unwrap();
        let commit = "git init -q . && git add . && git -c user.name=t -c user.email=t@t commit -qm x";
        sh(&origin, commit);
        let url = format!("file://{}", origin.display());

        let big = fetch_within(
            256 << 10,
            &root.join("big.git"),
            &url,
            None,
            None,
            true,
            &[],
            None,
            None,
        )
        .await;
        assert!(big.is_err(), "{big:?}");
        // (What was fetched is not kept.)
        assert!(!root.join("big.git").exists());
        let fine = fetch_within(
            64 << 20,
            &root.join("fine.git"),
            &url,
            None,
            None,
            true,
            &[],
            None,
            None,
        )
        .await;
        assert!(fine.unwrap().files.contains_key("a.yaml"));

        let held = root.join("held");
        std::fs::create_dir_all(held.join("in")).unwrap();
        std::fs::write(held.join("x"), [0; 3000]).unwrap();
        std::fs::write(held.join("in/y"), [0; 5000]).unwrap();
        assert_eq!(disk_used(&held), 8000);
    }

    /// The other arm of the disk bound: no file is over it (git is not stopped), but the
    /// repository as a whole is, and it is dropped.
    #[tokio::test]
    async fn a_fetch_whose_total_is_over_the_bound_is_refused() {
        let root = crate::scratch::Scratch::new("kith-total");
        let origin = root.join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        std::fs::write(origin.join("a.yaml"), map("a", "red")).unwrap();
        sh(
            &origin,
            "git init -q . && git add . && git -c user.name=t -c user.email=t@t commit -qm x",
        );
        let url = format!("file://{}", origin.display());

        // (A bare repository is some 20 KB of templates and a pack: many files, each far
        // under 16 KB.)
        let refused = fetch_within(
            16 << 10,
            &root.join("total.git"),
            &url,
            None,
            None,
            true,
            &[],
            None,
            None,
        )
        .await;
        let said = refused.expect_err("the total is over the bound");
        assert!(said.contains("on disk"), "{said}");
        assert!(!root.join("total.git").exists());
    }

    /// A Source to fetch, of `spec`, as the store that holds it and its Secret says.
    fn due(spec: Value) -> Due {
        let text = "apiVersion: kith.dev/v1\nkind: Secret\nmetadata: { name: login }\n\
                    spec: { data: { username: ann, password: s3cret } }\n";
        let mut store = Store::default();
        for resource in Resource::from_source(text).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let source: Resource = serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Source", "spec": spec,
            "metadata": { "name": "r", "annotations": { WRITER: "local socket" } },
        }))
        .unwrap();
        Due {
            key: source.key(),
            login: login_of(&store, &source),
            source: serde_json::from_value(source.spec).unwrap(),
            about: Value::Null,
            held: None,
        }
    }

    /// Only a commit one of the Source's `signers` signed is applied, where it asks for that: it was
    /// taken unsigned, and nothing said so (T-0055).
    #[tokio::test]
    async fn an_unsigned_commit_is_refused_where_signed_ones_are_asked_for() {
        use crate::commits::tests::{COMMIT, FILE, SIGNER};
        let root = crate::scratch::Scratch::new("kith-signed");
        let origin = root.join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        std::fs::write(origin.join("a.yaml"), FILE).unwrap();
        std::fs::write(root.join("commit"), COMMIT).unwrap();
        let commit = "git init -q . && git add . && git write-tree > ../tree && \
                      git update-ref HEAD $(git hash-object -t commit -w ../commit)";
        sh(&origin, commit);
        let git = |more: Value| {
            let mut git = json!({ "url": format!("file://{}", origin.display()) });
            git.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            due(json!({ "git": git }))
        };
        let fetch = |due| async { fetch_one(root.join("state"), true, due).await.2 };
        let asked = json!({ "verifySignedCommits": true, "signers": [SIGNER] });
        let signed = fetch(git(asked.clone())).await;
        assert!(
            signed.as_ref().is_ok_and(|got| got.files.contains_key("a.yaml")),
            "{signed:?}"
        );
        let nobody = fetch(git(json!({ "verifySignedCommits": true }))).await.unwrap_err();
        assert!(
            nobody.contains("spec.git.signers") && nobody.contains("after every node is updated"),
            "{nobody}"
        );

        // A commit on top of it that nobody signed; and one, tagged, is read as its commit is.
        let more = "git -c user.name=t -c user.email=t@t commit -q --allow-empty -m x && \
                    git -c user.name=t -c user.email=t@t tag -m t v1 HEAD~";
        sh(&origin, more);
        let unsigned = fetch(git(asked.clone())).await.unwrap_err();
        assert!(unsigned.contains("the commit is not signed"), "{unsigned}");
        assert!(fetch(git(json!({}))).await.is_ok(), "not asked for");
        // (Signers alone ask for it; only a plain no does not.)
        let listed = fetch(git(json!({ "signers": [SIGNER] }))).await;
        assert!(listed.is_err_and(|why| why.contains("the commit is not signed")));
        let no = json!({ "signers": [SIGNER], "verifySignedCommits": false });
        assert!(fetch(git(no)).await.is_ok());
        let mut tagged = asked;
        tagged["rev"] = "v1".into();
        let tagged = fetch(git(tagged)).await;
        assert!(tagged.is_ok(), "{tagged:?}");
    }

    /// A private repository is read with the login of the Source's Secret and with no other, by the
    /// node's git from a server that is one (git's own, behind a door that asks who it is).
    #[tokio::test]
    async fn a_private_repository_is_fetched_with_the_login() {
        use axum::extract::State;
        use axum::http::{HeaderMap, Method, StatusCode, Uri};
        use axum::response::{IntoResponse, Response};
        use tokio::io::AsyncWriteExt;
        async fn serve(
            State(root): State<PathBuf>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> Response {
            let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default();
            let ann = crate::registry::basic(&("ann".into(), "s3cret".into())); // pragma: allowlist secret
            if header("authorization") != ann {
                let ask = [("www-authenticate", "Basic realm=\"git\"")];
                return (StatusCode::UNAUTHORIZED, ask).into_response();
            }
            let mut backend = tokio::process::Command::new("git")
                .arg("http-backend")
                .env("GIT_PROJECT_ROOT", root)
                .env("GIT_HTTP_EXPORT_ALL", "1")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("REQUEST_METHOD", method.as_str())
                .env("PATH_INFO", uri.path())
                .env("QUERY_STRING", uri.query().unwrap_or_default())
                .env("CONTENT_TYPE", header("content-type"))
                .env("CONTENT_LENGTH", body.len().to_string())
                .env("HTTP_CONTENT_ENCODING", header("content-encoding"))
                .env("HTTP_GIT_PROTOCOL", header("git-protocol"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            backend.stdin.take().unwrap().write_all(&body).await.unwrap();
            let said = backend.wait_with_output().await.unwrap().stdout;
            let end = said.windows(4).position(|four| four == b"\r\n\r\n").unwrap();
            let head = String::from_utf8_lossy(&said[..end]).to_string();
            let mut answer = Response::new(axum::body::Body::from(said[end + 4..].to_vec()));
            for (name, value) in head.lines().filter_map(|line| line.split_once(": ")) {
                match name {
                    "Status" => *answer.status_mut() = value[..3].parse().unwrap(),
                    _ => drop(answer.headers_mut().insert(
                        axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                        value.parse().unwrap(),
                    )),
                }
            }
            answer
        }
        let root = crate::scratch::Scratch::new("kith-private-git");
        let origin = root.join("team/repo.git");
        std::fs::create_dir_all(&origin).unwrap();
        std::fs::write(origin.join("a.yaml"), "kind: Node\nmetadata: {name: a}\nspec: {}\n").unwrap();
        sh(
            &origin,
            "git init -q . && git add . && git -c user.name=t -c user.email=t@t commit -qm x",
        );
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let router = axum::Router::new().fallback(serve).with_state(root.to_path_buf());
        tokio::spawn(async move { axum::serve(tcp, router).await });

        let git = json!({ "url": format!("http://127.0.0.1:{port}/team/repo.git") });
        let named = json!({ "namespace": "default", "secret": "login" });
        let state = root.join("state");
        let mut wrong = due(json!({ "git": git, "credentials": named }));
        wrong.login = Ok(Some(("ann".into(), "other".into()))); // pragma: allowlist secret
        for refused in [due(json!({ "git": git })), wrong] {
            let got = fetch_one(state.clone(), true, refused).await.2;
            assert!(got.is_err(), "{got:?}");
        }
        let got = fetch_one(state, true, due(json!({ "git": git, "credentials": named })))
            .await
            .2;
        assert!(
            got.as_ref().is_ok_and(|got| got.files.contains_key("a.yaml")),
            "{got:?}"
        );
    }

    /// A private repository is asked with what the Source's Secret says, and only there: where the
    /// server points on to is not followed, and gets nothing (T-0055).
    #[tokio::test]
    async fn a_private_repository_is_asked_with_the_sources_secret() {
        use axum::http::{HeaderMap, StatusCode, Uri};
        async fn server(to: Option<String>) -> (u16, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
            let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
            let log = asked.clone();
            let answer = move |uri: Uri, headers: HeaderMap| {
                let login = headers.get("authorization").and_then(|value| value.to_str().ok());
                let login = login.unwrap_or_default().to_string();
                log.lock().unwrap().push((uri.path().to_string(), login));
                let to = to.clone().map(|to| [("location", format!("{to}{}", uri.path()))]);
                async move { to.map_or(Err(StatusCode::NOT_FOUND), |to| Ok((StatusCode::FOUND, to))) }
            };
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = tcp.local_addr().unwrap().port();
            tokio::spawn(async move { axum::serve(tcp, axum::Router::new().fallback(answer)).await });
            (port, asked)
        }
        let (elsewhere, reached) = server(None).await;
        let (port, asked) = server(Some(format!("http://127.0.0.1:{elsewhere}"))).await;
        let root = crate::scratch::Scratch::new("kith-private");
        let url = format!("http://127.0.0.1:{port}/team/repo.git");
        let named = json!({ "namespace": "default", "secret": "login" });
        let spec = json!({ "git": { "url": url }, "credentials": named });
        let (_, _, got) = fetch_one(root.join("state"), true, due(spec)).await;
        assert!(got.is_err());
        let ann = crate::registry::basic(&("ann".into(), "s3cret".into())); // pragma: allowlist secret
        assert_eq!(*asked.lock().unwrap(), [("/team/repo.git/info/refs".to_string(), ann)]);
        assert!(reached.lock().unwrap().is_empty(), "the login's request was sent on");

        // Over ssh the node's own keys are what is used: a login says it is not.
        let spec = json!({ "git": { "url": "ssh://git@git.example/r" }, "credentials": named });
        let refused = fetch_one(root.join("state"), true, due(spec)).await.2.unwrap_err();
        assert!(refused.contains("spec.credentials are for https://"), "{refused}");
        // And a Secret that is not there is what the Source's status says.
        let gone = json!({ "namespace": "default", "secret": "gone" });
        let spec = json!({ "git": { "url": url }, "credentials": gone });
        let refused = fetch_one(root.join("state"), true, due(spec)).await.2.unwrap_err();
        assert!(refused.contains("is not there"), "{refused}");
        assert_eq!(asked.lock().unwrap().len(), 1);
    }

    /// What git says past `OUTPUT_LIMIT` is read and thrown away: left in the pipe it
    /// would hold git until `PATIENCE` ran out.
    #[tokio::test]
    async fn git_stdout_past_the_limit_does_not_block_git() {
        let root = crate::scratch::Scratch::new("kith-noisy");
        // (Some 40 MB that is a few bytes in the repository.)
        let commit = "git init -q . && head -c 40000000 /dev/zero > big && git add . && git -c user.name=t -c user.email=t@t commit -qm x";
        sh(&root, commit);
        let said = git(64 << 20, &root, false, &[], &["cat-file", "blob", "HEAD:big"]);
        let said = tokio::time::timeout(Duration::from_secs(30), said)
            .await
            .expect("git is not held by a full pipe");
        assert!(said.unwrap_err().contains("bytes to say"));
    }
}
