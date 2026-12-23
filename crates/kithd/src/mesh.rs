//! The mesh (`--mesh`): this node's WireGuard interface, kept in step with the cluster's
//! Nodes. The node writes its public key, mesh address and port into its own Node's
//! status (`mesh`); every other Node that has done so is a peer, at the address the
//! cluster reaches it at. A peer that has not answered for three minutes is reached
//! through an edge node, and directly again once it answers. The addresses and the peers
//! are the `kith-mesh` crate's.
//
// ponytail: netlink is asked on the daemon's one thread (a few short system calls every
// ten seconds). An edge node has to be let pass traffic on by whoever runs it
// (net.ipv6.conf.all.forwarding): kithd says so and leaves the host's setting alone.

use crate::Shared;
use crate::root_part::{KeyStep, Told};
use kith_api::store::Store;
use kith_mesh::{Key, Member};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Notify, watch};

/// A peer silent for this long is not reached directly (WireGuard itself gives up on
/// keys this old).
const QUIET: Duration = Duration::from_secs(180);

pub struct Options {
    pub interface: String,
    pub port: u16,
    /// Where this node's private key is kept.
    pub key: PathBuf,
    /// `--resolver`: systemd-resolved sends `~kith` to kithd while the interface is up.
    pub resolver: bool,
}

/// How often the resolver entry on the link is read, and set again if it is gone (NetworkManager or a
/// restart of systemd-resolved drops a link's DNS that was set from outside).
const RESOLVER_EVERY: Duration = Duration::from_secs(30);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What this node says of itself under `status.mesh`. `kept`: its kithd keeps the connections
/// other nodes pass a Service's on by; `link`: it takes a link to another node's kithd, a
/// stream for each (services.rs). A node of before says neither, and is reached as it was.
fn says_of(public: &[u8], address: Ipv6Addr, port: u16) -> Value {
    let mut says =
        json!({ "key": hex(public), "address": address.to_string(), "port": port, "kept": true, "link": true });
    if crate::services::links_off() {
        says.as_object_mut().expect("an object").remove("link");
    }
    says
}

/// A key from its text: exactly 64 lower-case hex digits (what `hex` writes), so one key has one
/// text and two texts are the same key when they are the same text.
pub(crate) fn key_of(hex: &str) -> Option<Key> {
    let digit = |c: u8| matches!(c, b'0'..=b'9' | b'a'..=b'f');
    if hex.len() != 64 || !hex.bytes().all(digit) {
        return None;
    }
    let byte = |at: usize| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).ok();
    (0..32).map_while(byte).collect::<Vec<u8>>().try_into().ok()
}

/// The cluster's /48, the same on every node of it.
pub fn prefix(ca: &str) -> Ipv6Addr {
    let print = crate::pki::fingerprint(ca);
    kith_mesh::prefix(print.as_deref().unwrap_or(ca).as_bytes())
}

/// The names of the cluster registered with the system's resolver, or taken back. (Off the thread that
/// serves: it runs a program, and may wait to start it for one that is entering a container.)
async fn resolver(interface: &str, on: bool) -> Result<(), String> {
    let interface = interface.to_string();
    let asked = move || crate::root_part::mesh_resolver(&crate::root_part::Direct::new(), &interface, on);
    let done = tokio::task::spawn_blocking(asked).await;
    done.unwrap_or_else(|e| Err(e.to_string()))
}

/// The key in `path`.
pub(crate) fn read_key(path: &std::path::Path) -> std::io::Result<Key> {
    // (With `--split` the serving part may put files in this directory, and not take root's away: one
    // it chose under a key's name is no key of this node's.)
    let text = crate::split::read_own(path)?;
    key_of(text.trim()).ok_or_else(|| std::io::Error::other(format!("{} is not a key", path.display())))
}

/// `key` written to `path`: whole or not at all (half a key file would be no key for good), for
/// its owner alone, and in the directory when this returns (so a power cut keeps it; a directory
/// that will not sync is said, and is no failure: the file is the key by then).
pub(crate) fn write_key(path: &std::path::Path, key: &Key) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let new = path.with_extension("new");
    // (A file of its own, never what is at that name: what a write that was cut short left goes, and
    // a link the serving part put there is not followed.)
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    let mut file = options.write(true).create_new(true).mode(0o600).open(&new)?;
    file.write_all(hex(key).as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&new, path)?;
    // The file is the key now, whatever the sync says: an error here must not read as "not written"
    // (the node would go back to the old key while the file holds the new). Tried twice, then said.
    let synced = || kith_api::sync_parent(path);
    if let Err(e) = synced().or_else(|_| synced()) {
        eprintln!(
            "kithd: mesh: {} is written, but its directory is not synced: {e}",
            path.display()
        );
    }
    Ok(())
}

pub(crate) fn random_key() -> std::io::Result<Key> {
    let mut key = [0; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut key)
        .map_err(|_| std::io::Error::other("no random numbers"))?;
    Ok(key)
}

/// This node's private key: made the first time, and never anywhere but in its file.
pub(crate) fn private_key(path: &std::path::Path) -> std::io::Result<Key> {
    match read_key(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = random_key()?;
            write_key(path, &key).map(|()| key)
        }
        read => read,
    }
}

/// Where the public half of the key that is to replace the one in `key` is kept until it does (`mesh.next`
/// beside `mesh.key`): a kithd that starts between the two knows by it the interface that is on that key, and
/// puts it back on the old one. It is read for nothing else, and the private half is in no file. (Kithds
/// before this one had the private key there.)
pub(crate) fn next_path(key: &std::path::Path) -> PathBuf {
    key.with_extension("next")
}

/// Dropping an unfinished join, including on cancellation, releases just the
/// interface it created. The root part holds the device by link index.
pub struct Joining<F: FnOnce() -> Result<(), String>>(Option<F>);

impl<F: FnOnce() -> Result<(), String>> Joining<F> {
    pub fn keep(mut self) {
        self.0 = None;
    }
}

impl<F: FnOnce() -> Result<(), String>> Drop for Joining<F> {
    fn drop(&mut self) {
        if let Some(down) = self.0.take() {
            match down() {
                Ok(()) => eprintln!("kithd: mesh: removed the interface made for this join"),
                Err(e) => eprintln!("kithd: mesh: removing the interface made for this join: {e}"),
            }
        }
    }
}

type JoinResult<F> = Result<(String, Joining<F>), String>;

fn key_before_joining<F: FnOnce() -> Result<(), String>>(
    up: impl FnOnce() -> Result<(Key, bool), String>,
    down: F,
) -> JoinResult<F> {
    let (key, created) = up()?;
    Ok((hex(&key), Joining(created.then_some(down))))
}

/// The public key and the link that should survive only a successful join.
pub fn join_interface<'a>(
    options: &'a Options,
    token: &str,
    name: &str,
) -> JoinResult<impl FnOnce() -> Result<(), String> + 'a> {
    let (_, pinned, _) = crate::pki::token_parts(token)?;
    let prefix = kith_mesh::prefix(pinned.as_bytes());
    let address = kith_mesh::node_address(prefix, name);
    let hint = "--roaming takes the mesh: the kernel's WireGuard and CAP_NET_ADMIN";
    key_before_joining(
        || {
            told_root(options, name, prefix)?;
            crate::root_part::join_key(&options.interface, address)
        },
        || crate::root_part::mesh_down(&crate::root_part::Direct::new(), &options.interface),
    )
    .map_err(|e| format!("no mesh: {e} ({hint})"))
}

/// The root part told what the node was started with: the interface, its port and key file, the
/// node's name, and the cluster's range.
fn told_root(options: &Options, name: &str, prefix: Ipv6Addr) -> Result<(), String> {
    crate::root_part::set_mesh(
        options.interface.clone(),
        options.port,
        options.key.clone(),
        name.to_string(),
    )?;
    crate::root_part::set_prefix(prefix)
}

/// Where the peers a roaming node was told of as it joined are kept: who to call before
/// the store (which comes over the mesh) has arrived.
pub fn first_peers(key: &std::path::Path) -> PathBuf {
    key.with_file_name("mesh-peers.json")
}

fn told(path: &std::path::Path) -> Vec<Member> {
    let read = std::fs::read(path)
        .ok()
        .and_then(|text| serde_json::from_slice::<Vec<Value>>(&text).ok());
    let member = |peer: Value| {
        Some(Member {
            name: peer["name"].as_str()?.to_string(),
            key: key_of(peer["key"].as_str()?)?,
            endpoint: peer["endpoint"].as_str()?.parse().ok(),
            edge: false,
            reached: true,
            direct_only: false,
            reaches: Vec::new(),
            seen: None,
        })
    };
    read.unwrap_or_default().into_iter().filter_map(member).collect()
}

/// Did this peer agree on keys with the interface lately?
fn shook_lately(shook: &BTreeMap<Key, Option<Duration>>, key: &Key) -> bool {
    shook.get(key).copied().flatten().is_some_and(|ago| ago < QUIET)
}

/// The names of the members this node shook hands with lately, in order: what it tells the
/// others it reaches (they pick the relay by it).
fn reaching(members: &[Member], shook: &BTreeMap<Key, Option<Duration>>) -> Vec<String> {
    let mut names: Vec<String> = members
        .iter()
        .filter(|member| shook_lately(shook, &member.key))
        .map(|member| member.name.clone())
        .collect();
    kith_sort::all(&mut names);
    names
}

/// Where this node saw each member it shook hands with lately, by name: what an edge node
/// tells the others, so two nodes behind NAT can call each other there (kith_mesh::wanted).
fn seeing(members: &[Member], shook: &BTreeMap<Key, Option<Duration>>, at: &BTreeMap<Key, SocketAddr>) -> Value {
    let seen = members.iter().filter(|member| shook_lately(shook, &member.key));
    let seen = seen.filter_map(|member| Some((member.name.clone(), json!(at.get(&member.key)?.to_string()))));
    Value::Object(seen.collect())
}

/// The other nodes as the mesh sees them. `shook` has, for the interface's peers, how
/// long ago each last agreed on keys; `known` remembers since when each has been a peer
/// (one that is new has its three minutes to answer).
fn members(
    store: &Store,
    shook: &BTreeMap<Key, Option<Duration>>,
    known: &mut BTreeMap<Key, Instant>,
    now: Instant,
) -> Vec<Member> {
    let edge = |node: &kith_api::Resource| {
        node.spec["roles"]
            .as_array()
            .is_some_and(|roles| roles.contains(&"edge".into()))
    };
    // Where each node was seen: by the first edge node, by name, that says so. (Only an edge
    // node's word is taken: the cluster's admin made it one.)
    let mut seen: BTreeMap<String, SocketAddr> = BTreeMap::new();
    for node in store.list(Some("Node")).filter(|node| edge(node)) {
        let said = node
            .status
            .as_ref()
            .and_then(|status| status["mesh"]["seen"].as_object());
        for (name, at) in said.into_iter().flatten() {
            if let Some(at) = at.as_str().and_then(|at| at.parse().ok()) {
                seen.entry(name.clone()).or_insert(at);
            }
        }
    }
    let member = |node: &kith_api::Resource| {
        let status = node.status.as_ref()?;
        // (A key of zeros or a port that is none would be refused by the kernel.)
        let key = key_of(status["mesh"]["key"].as_str()?).filter(|key| *key != [0; 32])?;
        let port = u16::try_from(status["mesh"]["port"].as_u64()?)
            .ok()
            .filter(|port| *port != 0)?;
        // (Its LAN address when the leader has moved `address` onto the mesh: WireGuard is not called through itself.)
        let at = node.node_addresses().next();
        let at = at.and_then(|at| at.parse::<SocketAddr>().ok());
        let since = *known.entry(key).or_insert(now);
        let fresh = shook_lately(shook, &key);
        let reaches = status["mesh"]["reaches"].as_array();
        Some(Member {
            name: node.metadata.name.clone(),
            key,
            // A node that roams is wherever it last called from: the interface keeps that
            // address by itself, and an address from the store would put it back where it was.
            endpoint: at
                .filter(|_| node.spec["roaming"] != true)
                .map(|at| SocketAddr::new(at.ip(), port)),
            edge: edge(node),
            reached: fresh || now.saturating_duration_since(since) < QUIET,
            direct_only: node.spec["mesh"]["relay"] == "never",
            reaches: reaches
                .into_iter()
                .flatten()
                .filter_map(|name| name.as_str().map(str::to_string))
                .collect(),
            seen: seen.get(&node.metadata.name).copied(),
        })
    };
    let mut members: Vec<Member> = store.list(Some("Node")).filter_map(member).collect();
    // One key is one node: of the nodes that say the same key, the first by name is the node and
    // the later ones are left out, so every node agrees on one peer for the key. (A copier named
    // before the real node still takes the key from it, as both were left out before: it cannot
    // read what is sent to the key, and a node writes only its own status, T-0649.)
    kith_sort::by(&mut members, |a, b| a.name.cmp(&b.name));
    let mut seen = BTreeSet::new();
    members.retain(|member| seen.insert(member.key));
    known.retain(|key, _| members.iter().any(|member| member.key == *key));
    members
}

/// Who `me` is to call at the Cluster's house endpoint (`spec.home.endpoint`, as written: a name
/// or an address with a port, the router's forward to the house address): the holder
/// (`status.home.holder`), and only when `me` roams, is not the holder, and has not shaken hands
/// with it for `QUIET` (a healthy tunnel does about every two minutes). Every other peer, and the
/// holder once it answers, stays where it was last called from.
fn home_endpoint(
    store: &Store,
    me: &str,
    members: &[Member],
    shook: &BTreeMap<Key, Option<Duration>>,
) -> Option<(String, String)> {
    let roaming = store
        .get(&format!("Node/{me}"))
        .is_some_and(|node| node.spec["roaming"] == true);
    // The Cluster whose house address every node takes (`home::configured_in`), not the first listed.
    let (key, _) = crate::home::configured_in(store)?;
    let cluster = store.get(&key)?;
    let holder = cluster.status.as_ref()?["home"]["holder"].as_str()?;
    let endpoint = cluster.spec["home"]["endpoint"].as_str()?.to_string();
    let holder = members.iter().find(|member| member.name == holder)?;
    (roaming && holder.name != me && !shook_lately(shook, &holder.key)).then(|| (holder.name.clone(), endpoint))
}

/// What the house endpoint resolved to the last time it was looked up (`found`: not yet looked up,
/// or the lookup's answer), when, how many lookups this endpoint has had, and whether one runs.
#[derive(Default)]
struct Lookup {
    endpoint: String,
    found: Option<Option<SocketAddr>>,
    tried: Option<Instant>,
    lookups: u32,
    running: bool,
}

/// The address of the house endpoint, from the last lookup, never waiting for one: a lookup (a
/// name may take seconds) runs in its own task when none is cached or the cached one is old (a
/// minute when it resolved, half of that when it did not), and wakes the loop when its answer
/// differs. The old answer is kept meanwhile. It logs when the outcome changes, not every try.
fn resolving(cache: &Arc<std::sync::Mutex<Lookup>>, endpoint: &str, wake: &Arc<Notify>) -> Option<SocketAddr> {
    let mut now = cache.lock().expect("nothing panics holding the lookup");
    if now.endpoint != endpoint {
        *now = Lookup {
            endpoint: endpoint.to_string(),
            ..Lookup::default()
        };
    }
    let after = Duration::from_secs(if now.found.flatten().is_some() { 60 } else { 30 });
    if !now.running && now.tried.is_none_or(|tried| tried.elapsed() >= after) {
        (now.running, now.tried, now.lookups) = (true, Some(Instant::now()), now.lookups + 1);
        let (cache, wake, endpoint) = (cache.clone(), wake.clone(), endpoint.to_string());
        tokio::spawn(async move {
            let found = tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(&endpoint)).await;
            let at = found.ok().and_then(Result::ok).and_then(|mut found| found.next());
            let mut now = cache.lock().expect("nothing panics holding the lookup");
            now.running = false;
            if now.endpoint != endpoint || now.found == Some(at) {
                return;
            }
            now.found = Some(at);
            let shown: String = endpoint.chars().filter(|c| !c.is_control()).collect();
            match at {
                Some(at) => eprintln!("kithd: mesh: the house endpoint {shown} is {at}"),
                None => eprintln!("kithd: mesh: the house endpoint {shown} did not resolve"),
            }
            wake.notify_one();
        });
    }
    now.found.flatten()
}

/// A name for a rotation that is one: some text, not long, with nothing in it a log line would break on.
pub(crate) fn rotate_name(id: &str) -> bool {
    (1..=64).contains(&id.chars().count()) && !id.chars().any(char::is_control)
}

/// Where the last rotation this node ended is kept (`mesh.rotated` beside `mesh.key`): a node that
/// starts again with `spec.mesh.rotate` still naming it does not do it again (T-1056).
fn rotated_path(key: &std::path::Path) -> PathBuf {
    key.with_extension("rotated")
}

/// A rotation done, with the key it made and the last one that was done before it (`was`): what
/// the commit writes, and what `recorded` reads.
fn done_record(id: &str, key: &Key, was: Option<&String>) -> Value {
    json!({ "done": id, "key": hex(key), "was": was })
}

/// A rotation given up, with the last one that was done (a node's status may not say it any more).
fn failure(id: &str, done: Option<&String>) -> Value {
    match done {
        Some(done) => json!({ "failed": id, "was": done }),
        None => json!({ "failed": id }),
    }
}

/// `ended` kept: `{"done": id, "key": the new public key}` or `failure`'s (`was`: the last done), whole or not at all, and
/// not written again when it is what is there. A done one is kept before the commit that makes it so,
/// so no crash leaves a done rotation unkept. A directory that will not sync is said, and is no
/// failure once the file is renamed (as `write_key`).
fn record(key: &std::path::Path, ended: Value) -> Result<(), String> {
    use std::io::Write;
    let path = rotated_path(key);
    let text = ended.to_string();
    if std::fs::read(&path).is_ok_and(|had| had == text.as_bytes()) {
        return Ok(());
    }
    let new = path.with_extension("rotated.new");
    let wrote = (|| {
        let mut file = std::fs::File::create(&new)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&new, &path)
    })();
    wrote.map_err(|e| format!("keeping {}: {e}", path.display()))?;
    // (`path` is beside the key file, so it is in the same directory.)
    let synced = || kith_api::sync_parent(&path);
    if let Err(e) = synced().or_else(|_| synced()) {
        eprintln!(
            "kithd: mesh: {} is written, but its directory is not synced: {e}",
            path.display()
        );
    }
    Ok(())
}

/// The rotations that were ended before this start, as (given up, done). A done one counts only if
/// the node runs on the key it made (`public`): a crash between the record and the commit leaves the
/// old key, and that rotation is given up (not rotated again, nor said done). A file that is not
/// ours, or torn, is none.
fn recorded(key: &std::path::Path, public: &Key) -> (Option<String>, Option<String>) {
    let kept = std::fs::read(rotated_path(key)).ok();
    let kept = kept.and_then(|text| serde_json::from_slice::<Value>(&text).ok());
    let id = |field: &str| {
        kept.as_ref()?[field]
            .as_str()
            .filter(|id| rotate_name(id))
            .map(str::to_string)
    };
    match (id("done"), id("failed")) {
        (Some(id), _) if kept.as_ref().is_some_and(|k| k["key"] == hex(public)) => (None, Some(id)),
        // (Not committed: the last done is the one it replaced, which the record names as `was`.)
        (Some(uncommitted), _) => (Some(uncommitted), id("was")),
        // (A given-up one carries the last done: that one was committed.)
        (None, failed) => (failed, id("was")),
    }
}

/// The rotation `spec.mesh.rotate` asks for, unless it was done or given up.
fn to_rotate(spec: Option<String>, rotated: Option<&String>, failed: Option<&String>) -> Option<String> {
    spec.filter(|id| rotated != Some(id) && failed != Some(id))
}

/// How long each of a key's two waits lasts (for the peers to take the new key, then for them to
/// shake hands on it) before the node goes back to the old key it never left the file of.
const ROTATE_WAIT: Duration = Duration::from_secs(120);

/// How long the interface is on the new key before it is given it again, where a peer has not shaken hands
/// since. (A handshake in the instant of the switch is not told from one before it, and WireGuard makes the
/// next only after two minutes, as long as the wait. Longer than a keepalive and a pass: 25 s and 10 s.)
const AGAIN: Duration = Duration::from_secs(45);

/// A rotation of this node's key under way (T-1017), as this node holds it. In memory only: a
/// node that stops in the middle has `mesh.key` still the old key and starts on it, and what it
/// says first leaves out the `next` it said. (How one ended is kept: `record`.)
struct Rotation {
    /// What `spec.mesh.rotate` said: made once for each name.
    id: String,
    next: Key,
    /// The peers (by name) that were reached when it began, and have to agree on the new key.
    need: Vec<String>,
    /// When the peers were asked to take the key, then when the interface was switched to it.
    since: Instant,
    switched: Option<Instant>,
    /// The interface was given the key a second time (`AGAIN`).
    again: bool,
}

/// What a rotation does next.
#[derive(Debug, PartialEq, Eq)]
enum Turn {
    Wait,
    /// Every peer has taken the key: the interface runs on it. Or it does already, and not every peer has shaken
    /// hands on it: it is given the key again, and so shakes hands anew.
    Switch,
    /// Every peer has shaken hands on the new key: the file is the new key.
    Commit,
    /// Given up, and why: the old key is the node's still.
    Revert(&'static str),
}

/// Where a rotation stands, from what the peers say. `took`: who has taken the new key; `shook`:
/// how long ago each peer last shook hands (by name), and `on_key` how long the interface has had
/// the key it was switched to. One handshake since the switch is the proof that the peer holds the
/// new key: it is only the new key that could have made it. (Both are the root part's, read together:
/// by this process's own clock the switch is when its answer came, and with traffic in the mesh the
/// handshake was before that.)
fn turn(
    rotation: &Rotation,
    took: &BTreeSet<String>,
    shook: &BTreeMap<String, Duration>,
    on_key: Option<Duration>,
    now: Instant,
) -> Turn {
    let waited = |since: Instant| now.saturating_duration_since(since) >= ROTATE_WAIT;
    match rotation.switched {
        None if rotation.need.iter().all(|name| took.contains(name)) => Turn::Switch,
        None if waited(rotation.since) => Turn::Revert("the peers did not take the new key"),
        None => Turn::Wait,
        Some(at) => {
            let after = |name: &String| shook.get(name).is_some_and(|ago| on_key.is_some_and(|key| *ago < key));
            if rotation.need.iter().all(after) {
                Turn::Commit
            } else if waited(at) {
                Turn::Revert("no handshake on the new key")
            } else if !rotation.again && on_key.is_some_and(|key| key >= AGAIN) {
                Turn::Switch
            } else {
                Turn::Wait
            }
        }
    }
}

/// The keys other nodes say they are to take next (`status.mesh.next`), by node name. One is
/// taken only if it is a key, is no node's key (this node's `own` included) and is said by one
/// node alone: a node that says another's cannot make this node call that one by another key.
fn nexts(store: &Store, me: &str, own: &Key, pending: Option<&Key>) -> BTreeMap<String, Key> {
    let say = |node: &kith_api::Resource, field: &str| {
        let status = node.status.as_ref()?;
        key_of(status["mesh"][field].as_str()?).filter(|key| *key != [0; 32])
    };
    let mut keys = BTreeSet::new();
    keys.extend(store.list(Some("Node")).filter_map(|node| say(node, "key")));
    keys.extend([*own].into_iter().chain(pending.copied()));
    let said: Vec<(String, Key)> = store
        .list(Some("Node"))
        .filter(|node| node.metadata.name != me)
        .filter_map(|node| Some((node.metadata.name.clone(), say(node, "next")?)))
        .collect();
    // Exclude every occurrence of a duplicate, including the first one.
    let mut seen = BTreeSet::new();
    for &(_, key) in &said {
        if !seen.insert(key) {
            keys.insert(key);
        }
    }
    crate::resource_index(said.into_iter().filter(|(_, key)| !keys.contains(key)))
}

/// `nexts` without those said for `ROTATE_WAIT` or longer: a node that says a `next` and never
/// commits it (its own wait gives up by then) is not one this node waits for for ever. `seen`:
/// when each was first said, kept while it is said. (A node that takes its `next` back and says
/// one again has the wait start over: that costs this node a wait of its own, once.)
fn fresh(
    mut nexts: BTreeMap<String, Key>,
    seen: &mut BTreeMap<String, Instant>,
    now: Instant,
) -> BTreeMap<String, Key> {
    seen.retain(|name, _| nexts.contains_key(name));
    for name in nexts.keys() {
        seen.entry(name.clone()).or_insert(now);
    }
    nexts.retain(|name, _| now.saturating_duration_since(seen[name]) < ROTATE_WAIT);
    nexts
}

/// Whether this node says `takes` for the `next` of `name`, as `me` is. A node whose own rotation is
/// under way says it only for an earlier-named node's: so of two begun in one apply, the earlier one
/// can switch and the later one cannot, since the earlier one never takes the later one's `next`
/// (audit: both switched, and both were cut off for two minutes).
fn says_take(me: &str, name: &str, rotating: bool) -> bool {
    !rotating || name < me
}

/// The `takes` this node says of the `nexts` it is shown: the keys it holds (`held`) that
/// `says_take` allows, at most 64 (the rest are said on the next pass they are not). A node whose own
/// rotation has switched says none: the peers that take its `next` are what it waits for, and its
/// `takes` would let an earlier-named node switch too (audit: both switched).
fn takes_said(
    me: &str,
    nexts: &BTreeMap<String, Key>,
    rotation: Option<&Rotation>,
    held: impl Fn(&Key) -> bool,
) -> Vec<String> {
    let rotating = rotation.is_some();
    let switched = rotation.is_some_and(|active| active.switched.is_some());
    nexts
        .iter()
        .filter(|(name, key)| !switched && says_take(me, name, rotating) && held(key))
        .take(64)
        .map(|(_, key)| hex(key))
        .collect()
}

/// Whether a rotation of this node that has not switched yields to an earlier-named node's `next`
/// (`says_take`): its key is taken away, and it waits for that one, as at a start.
fn yields_to(me: &str, nexts: &BTreeMap<String, Key>) -> bool {
    nexts.keys().any(|name| name.as_str() < me)
}

/// Whether a rotation that is due waits for its peers: while none is reached, on the first passes
/// after a start, when no handshake can have happened yet. It is given up only once `ROTATE_WAIT`
/// of the start has passed (audit: it was given up at once, and kept as failed for the life of the process).
fn waits_for_peers(need_empty: bool, since_start: Duration) -> bool {
    need_empty && since_start < ROTATE_WAIT
}

/// The peers with the keys they are to take: each member that has a `next` has it as a peer
/// too, which answers its handshakes and has no addresses (so what it sends is not taken as
/// anyone's) until it has shaken hands: then it is the member's peer, and the old key is not.
fn standby(
    peers: &mut Vec<kith_mesh::Peer>,
    members: &[Member],
    nexts: &BTreeMap<String, Key>,
    shook: &BTreeMap<Key, Option<Duration>>,
) {
    for member in members {
        let Some(next) = nexts.get(&member.name) else { continue };
        let Some(old) = peers.iter_mut().find(|peer| peer.key == member.key) else {
            continue;
        };
        let mut new = kith_mesh::Peer {
            key: *next,
            endpoint: None,
            allowed: Vec::new(),
            keepalive: 0,
        };
        if shook_lately(shook, next) {
            new.endpoint = old.endpoint;
            new.allowed = std::mem::take(&mut old.allowed);
            new.keepalive = std::mem::replace(&mut old.keepalive, 0);
        }
        peers.push(new);
    }
}

/// Set `field` in the status of Node `node`: what this node says of itself under it, or null to take it back.
pub(crate) async fn say(shared: &Shared, node: &str, field: &str, value: Value) -> Result<(), String> {
    let fields = serde_json::Map::from_iter([(field.to_string(), value)]);
    let statuses = vec![(node.to_string(), fields)];
    let patch = shared.submit(kith_store::Command::Patch { statuses }).await;
    patch.map(drop).map_err(|e| e.to_string())
}

/// Keep the interface as the Nodes say, until stopped; then take it away.
pub async fn run(shared: Arc<Shared>, options: Options, mut stopping: watch::Receiver<bool>) {
    let Some(cluster) = &shared.cluster else {
        // (No mesh, so nothing listens by its port: what the services and pods read is taken back, as below, T-1569.)
        shared.mesh_port.send_replace(None);
        return eprintln!("kithd: --mesh is for a node of a cluster (--listen or --join): no mesh");
    };
    let me = cluster.me.name.as_str();
    let prefix = prefix(&cluster.me.ca);
    let address = kith_mesh::node_address(prefix, me);
    let root = crate::root_part::Direct::new();
    let up =
        told_root(&options, me, prefix).and_then(|()| crate::root_part::mesh_key(&root, &options.interface, address));
    let mut public = match up {
        Ok(public) => public,
        Err(e) => {
            let hint = "it takes the kernel's WireGuard and the right to set up interfaces, CAP_NET_ADMIN";
            eprintln!("kithd: no mesh: {e} ({hint})");
            // Not a mesh this node is on: what listens by the port (services, pods) is not to
            // wait on one, and `kith node status` says why (T-1076). One try: until the switch
            // changes, or kithd starts again.
            shared.mesh_port.send_replace(None);
            let error = json!({ "error": format!("no mesh: {e} ({hint})") });
            if let Err(e) = say(&shared, &format!("Node/{me}"), "mesh", error).await {
                eprintln!("kithd: mesh: telling the cluster why there is none: {e}");
            }
            return;
        }
    };
    // What the root part was last asked for the interface: not asked again while it is the same.
    let mut asked = None;
    // `--resolver`: when the entry was last read, whether it was set (so it is taken back), and whether
    // a failure to set it was said.
    let (mut resolver_at, mut resolver_on, mut resolver_said): (Option<Instant>, bool, bool) = (None, false, false);
    eprintln!("kithd: mesh address {address} on {}", options.interface);
    let mut base = says_of(&public, address, options.port);
    // A key's replacement under way, the rotation that was last given up, and the last one that was done
    // (the last two as kept beside the key file, so a start does not make them again).
    let mut rotation: Option<Rotation> = None;
    let (mut failed, mut done) = recorded(&options.key, &public);
    // When each other node first said the `next` it says now.
    let mut said_next: BTreeMap<String, Instant> = BTreeMap::new();
    let node = format!("Node/{me}");
    let first = told(&first_peers(&options.key));
    let mut known = BTreeMap::new();
    let mut generation = shared.generation.subscribe();
    // (When this start began: a rotation pending at it waits for its peers, `waits_for_peers`.)
    let started = Instant::now();
    let mut warned = false;
    let (lookup, wake) = (
        Arc::new(std::sync::Mutex::new(Lookup::default())),
        Arc::new(Notify::new()),
    );
    loop {
        // (Before the interface is asked: a handshake read after it is not newer than this.)
        let now = Instant::now();
        let peers = crate::root_part::mesh_seen(&root, &options.interface).unwrap_or_else(|e| {
            eprintln!("kithd: mesh: reading the peers of {}: {e}", options.interface);
            Vec::new()
        });
        let on_key = peers.iter().find_map(|peer| peer.on_key);
        let mut shook = BTreeMap::new();
        let mut at = BTreeMap::new();
        for peer in &peers {
            shook.insert(peer.key, peer.handshake);
            if let Some(endpoint) = peer.endpoint {
                at.insert(peer.key, endpoint);
            }
        }
        let (mut members, mine, said, edge, services, home, turns) = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let own = state.store.get(&node);
            let mut members = members(&state.store, &shook, &mut known, Instant::now());
            // The key replacement: what this node's spec asks, what it has done, the keys the others are to
            // take, and who has taken this node's.
            let spec = own.and_then(|own| own.spec["mesh"]["rotate"].as_str());
            let spec = spec.filter(|id| rotate_name(id)).map(str::to_string);
            let rotated = done
                .clone()
                .or_else(|| own?.status.as_ref()?["mesh"]["rotated"].as_str().map(str::to_string));
            let pending = rotation.as_ref().map(|rotation| &rotation.next);
            let nexts = fresh(nexts(&state.store, me, &public, pending), &mut said_next, now);
            let took: BTreeSet<String> = match &rotation {
                None => BTreeSet::new(),
                Some(rotation) => {
                    let next = hex(&rotation.next);
                    let takes = |node: &kith_api::Resource| {
                        let said = node.status.as_ref()?["mesh"]["takes"].as_array()?.clone();
                        said.contains(&next.clone().into()).then(|| node.metadata.name.clone())
                    };
                    state.store.list(Some("Node")).filter_map(takes).collect()
                }
            };
            // (Until the store says who the nodes are: those this node was told of as it joined.)
            // Once it does, they are forgotten: a node that has left since is not called for ever.
            let nobody = members.iter().all(|member| member.name == me);
            let more: Vec<Member> = first.iter().filter(|peer| nobody && peer.name != me).cloned().collect();
            members.extend(more);
            let edge = members.iter().any(|member| member.name == me && member.edge);
            // What this node says of itself (written only when it changed). An edge node
            // says who it reaches too, and where it saw them: it is asked when a relay is
            // picked and where to call a node behind NAT, the others are not.
            let mut mine = base.clone();
            // The API listens on every IPv6 address, the mesh's too: the leader may move the Node's address here.
            if crate::cluster::SERVES_MESH.load(std::sync::atomic::Ordering::Relaxed) {
                mine["api"] = true.into();
            }
            if edge {
                mine["reaches"] = json!(reaching(&members, &shook));
                mine["seen"] = seeing(&members, &shook, &at);
            }
            // (`takes`: the keys it has as peers, as far as the interface was last asked.)
            let held = |key: &Key| {
                asked
                    .as_ref()
                    .is_some_and(|(peers, _): &Told| peers.iter().any(|p| p.key == *key))
            };
            let takes = takes_said(me, &nexts, rotation.as_ref(), held);
            if !takes.is_empty() {
                mine["takes"] = json!(takes);
            }
            if let Some(rotation) = &rotation {
                mine["next"] = json!(hex(&rotation.next));
            }
            if let Some(id) = &rotated {
                mine["rotated"] = json!(id);
            }
            if let Some(id) = &failed {
                mine["failed"] = json!(id);
            }
            let said = own.is_none_or(|own| own.status.as_ref().is_some_and(|status| status["mesh"] == mine));
            let services = crate::services::addresses(&state.store, prefix);
            let home = home_endpoint(&state.store, me, &members, &shook);
            let turns = (to_rotate(spec, rotated.as_ref(), failed.as_ref()), took, nexts);
            (members, mine, said, edge, services.into_values().collect(), home, turns)
        };
        let (asking, took, nexts) = turns;
        // The key replacement goes a step on (the next pass, at once, says it). It waits while another
        // node's is under way (it says a `next`), for `ROTATE_WAIT` of it at most.
        let waiting = !nexts.is_empty();
        let shook_by_name: BTreeMap<String, Duration> = crate::resource_index(
            members
                .iter()
                .filter(|member| member.name != me)
                .filter_map(|member| Some((member.name.clone(), shook.get(&member.key).copied().flatten()?))),
        );
        let step = |step| crate::root_part::mesh_key_step(&root, &options.interface, step);
        // A rotation given up is kept (a failure to keep it is said: it may be tried again after a restart).
        let give_up = |id: &str, done: Option<&String>| {
            if let Err(e) = record(&options.key, failure(id, done)) {
                eprintln!("kithd: mesh: {e}");
            }
        };
        let mut moved = true;
        match rotation.take() {
            None => match asking {
                // (One node at a time: two that switch together have no key to call each other by.)
                Some(_) if waiting => moved = false,
                Some(id) => {
                    let need: Vec<String> = members
                        .iter()
                        .filter(|member| member.name != me && shook_lately(&shook, &member.key))
                        .map(|member| member.name.clone())
                        .collect();
                    // (On the first passes after a start no handshake can have happened yet: the peers are
                    // waited for, and no key is made or given up until the wait is over.)
                    if waits_for_peers(need.is_empty(), now.saturating_duration_since(started)) {
                        moved = false;
                    } else {
                        match (need.is_empty(), step(KeyStep::Make)) {
                            (false, Ok(Some(next))) => {
                                eprintln!(
                                    "kithd: mesh: replacing this node's key ({id}): asking {} peers to take the new one",
                                    need.len()
                                );
                                rotation = Some(Rotation {
                                    id,
                                    next,
                                    need,
                                    since: now,
                                    switched: None,
                                    again: false,
                                });
                            }
                            (true, made) => {
                                if made.is_ok() {
                                    let _ = step(KeyStep::Revert);
                                }
                                eprintln!(
                                    "kithd: mesh: not replacing the key ({id}): no peer is reached to take the new one"
                                );
                                failed = Some(id);
                            }
                            (false, made) => {
                                let why = made.err().unwrap_or_default();
                                eprintln!("kithd: mesh: not replacing the key ({id}): {why}");
                                give_up(&id, done.as_ref());
                                failed = Some(id);
                            }
                        }
                    }
                }
                None => moved = false,
            },
            // (Two begun in one apply: the one named first goes on, and this one takes its key away, so its
            // `next` is no longer said, and waits without a failure, as at a start.)
            Some(active) if active.switched.is_none() && yields_to(me, &nexts) => match step(KeyStep::Revert) {
                Ok(_) => eprintln!(
                    "kithd: mesh: waiting for an earlier-named node's key replacement before {}",
                    active.id
                ),
                Err(e) => {
                    asked = None;
                    eprintln!("kithd: mesh: taking away the key of {}: {e}", active.id);
                    rotation = Some(active);
                    moved = false;
                }
            },
            Some(mut active) => {
                // Ok: whether it is done. Err: given up, and why.
                let went: Result<bool, String> = match turn(&active, &took, &shook_by_name, on_key, now) {
                    Turn::Wait => {
                        moved = false;
                        Ok(false)
                    }
                    Turn::Switch => match step(KeyStep::Use) {
                        Ok(Some(key)) if key == active.next => {
                            // (The wait is from the first time.)
                            active.again = active.switched.is_some();
                            active.switched.get_or_insert(Instant::now());
                            Ok(false)
                        }
                        Ok(_) => Err("the interface did not answer with the new key".to_string()),
                        Err(e) => Err(e),
                    },
                    // (Kept first: a crash between the two has the node on its old key, which `recorded` reads as given up.)
                    Turn::Commit => record(&options.key, done_record(&active.id, &active.next, done.as_ref()))
                        .and_then(|()| step(KeyStep::Commit))
                        .map(|_| true),
                    Turn::Revert(why) => Err(why.to_string()),
                };
                match went {
                    Ok(true) => {
                        eprintln!("kithd: mesh: this node's key is replaced ({})", active.id);
                        public = active.next;
                        base = says_of(&public, address, options.port);
                        done = Some(active.id);
                        failed = None;
                    }
                    Ok(false) => rotation = Some(active),
                    // (Kept first, as the commit is: a revert that fails is tried every pass, and a start in
                    // between gives up. The old key back before the others are told to forget the new one.)
                    Err(why) => {
                        // (A key step that failed halfway leaves the peers unknown: they are told again below.)
                        asked = None;
                        give_up(&active.id, done.as_ref());
                        match step(KeyStep::Revert) {
                            Ok(_) => {
                                eprintln!(
                                    "kithd: mesh: the key replacement {} is given up ({why}): this node keeps its old key",
                                    active.id
                                );
                                failed = Some(active.id);
                            }
                            Err(e) => {
                                eprintln!("kithd: mesh: going back to the old key: {e}");
                                rotation = Some(active);
                                moved = false;
                            }
                        }
                    }
                }
            }
        }
        if moved {
            wake.notify_one();
        }
        // (Resolved beside the loop, not here: the endpoint may be a name. Until it is, the holder is called where it was.)
        if let Some((holder, endpoint)) = home
            && let Some(at) = resolving(&lookup, &endpoint, &wake)
            && let Some(member) = members.iter_mut().find(|member| member.name == holder)
        {
            member.endpoint = Some(at);
        }
        // (Its own Node may not be there yet, right after joining: next time round.)
        if !said && let Err(e) = say(&shared, &node, "mesh", mine).await {
            eprintln!("kithd: mesh: telling the cluster this node's key: {e}");
        }
        let forwards = || std::fs::read_to_string(crate::split::proc("sys/net/ipv6/conf/all/forwarding"));
        if edge && !warned && forwards().is_ok_and(|on| on.trim() == "0") {
            warned = true;
            eprintln!(
                "kithd: this node is an edge node, and the machine does not pass traffic on: \
                 set net.ipv6.conf.all.forwarding=1 for nodes to reach each other through it"
            );
        }
        let mut peers = kith_mesh::wanted(prefix, me, &members);
        standby(&mut peers, &members, &nexts, &shook);
        // Every node has every Service's address (crate::services listens on them).
        match crate::root_part::mesh(&root, &mut asked, &options.interface, peers.clone(), services) {
            // (A new key taken is said at once: the node that asked is waiting for it.)
            Ok(true) if !nexts.is_empty() => wake.notify_one(),
            Ok(_) => {}
            Err(e) => eprintln!("kithd: mesh: setting {}: {e}", options.interface),
        }
        if options.resolver && resolver_at.is_none_or(|at| at.elapsed() >= RESOLVER_EVERY) {
            match resolver(&options.interface, true).await {
                Ok(()) => (resolver_at, resolver_on, resolver_said) = (Some(Instant::now()), true, false),
                // (Said once: asked again on every pass until it works, in case resolved comes up, and
                // then every half minute.)
                Err(e) if !std::mem::replace(&mut resolver_said, true) => {
                    eprintln!("kithd: mesh: --resolver on {}: {e}", options.interface);
                }
                Err(_) => {}
            }
        }
        // For `kith node status`.
        let path = |member: &Member| {
            let peer = peers.iter().find(|peer| peer.key == member.key)?;
            Some(json!({
                "node": member.name,
                "address": kith_mesh::node_address(prefix, &member.name).to_string(),
                "handshake": shook.get(&member.key).copied().flatten().map(|ago| ago.as_secs()),
                "relayed": peer.allowed.is_empty(),
                "reached": member.reached,
            }))
        };
        let paths: Vec<Value> = members.iter().filter_map(path).collect();
        *shared.mesh.lock().expect("nothing panics holding the mesh") = paths.into();
        tokio::select! {
            _ = generation.changed() => {}
            () = wake.notified() => {}
            () = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = stopping.changed() => break,
        }
    }
    // (What this node said of itself stays: it is back with the same key when kithd
    // starts again, and the others need not forget it for a restart. See `left`.)
    // (The entry goes before the link does: resolved is not left sending .kith to a server that is going.)
    if resolver_on && let Err(e) = resolver(&options.interface, false).await {
        eprintln!("kithd: mesh: --resolver off {}: {e}", options.interface);
    }
    if let Err(e) = crate::root_part::mesh_down(&root, &options.interface) {
        eprintln!("kithd: mesh: removing {}: {e}", options.interface);
    }
}

/// A node started without the mesh (or without the people's device) that still says it is on
/// it has left: take back what it said under `field`, so the others stop calling it.
pub async fn left(shared: Arc<Shared>, field: &str, mut stopping: watch::Receiver<bool>) {
    let Some(cluster) = &shared.cluster else { return };
    let node = format!("Node/{}", cluster.me.name);
    // (The peers of the mesh that was: the interface is gone, `status` is not to show them.)
    *shared.mesh.lock().expect("nothing panics holding the mesh") = Value::Null;
    loop {
        // (Not known until the store has this node: asked again until it does.)
        let says = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let own = state.store.get(&node).map(|own| own.status.as_ref());
            own.map(|status| status.is_some_and(|status| !status[field].is_null()))
        };
        match says {
            Some(false) => return,
            Some(true) => match say(&shared, &node, field, Value::Null).await {
                Ok(()) => return,
                Err(e) => eprintln!("kithd: mesh: taking back this node's mesh status: {e}"),
            },
            None => {}
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = stopping.changed() => return,
        }
    }
}

/// The cluster's mesh switch (`Cluster.spec.mesh`), for a node started without `--mesh`.
pub mod spec {
    use kith_api::store::Store;

    /// The mesh's port where no flag or Cluster names one.
    pub const PORT: u16 = 51820;

    /// What the Clusters in `store` say: `None` while it holds none (a store just opened may not
    /// have them yet, which is not an answer); `Some(Some(port))` if one has `mesh.enabled: true`,
    /// else `Some(None)`.
    pub fn wanted(store: &Store) -> Option<Option<u16>> {
        let mut all = store.list(Some("Cluster")).peekable();
        all.peek()?;
        let on = all.find(|cluster| cluster.spec["mesh"]["enabled"] == true);
        Some(on.map(|cluster| {
            let port = cluster.spec["mesh"]["port"].as_u64();
            port.and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0)
                .unwrap_or(PORT)
        }))
    }
}

/// How long a node with no Cluster in its store waits before it takes that for "off".
const SETTLE: Duration = Duration::from_secs(60);

/// Keep `work` going for what the mesh is to be: the port from `--mesh` (`flag`), else the
/// Cluster's switch ([`spec::wanted`]). `work(Some(port), ended)` is the mesh task, `work(None, ended)`
/// takes back what it said; each ends when `ended` is set, which is when the switch changes or
/// `stopping` is. The port is told to `shared.mesh_port` too, for what listens by it.
///
/// ponytail: a node whose store is not there yet (a restart) is held off for [`SETTLE`] rather
/// than told "off", so it is not taken off the mesh for a few seconds each start; one whose store
/// is older than the switch (it has a Cluster that does not say) can still flap once.
pub async fn follow<F>(
    shared: Arc<Shared>,
    flag: Option<u16>,
    mut stopping: watch::Receiver<bool>,
    work: impl Fn(Option<u16>, watch::Receiver<bool>) -> F,
) where
    F: std::future::Future<Output = ()>,
{
    let (mut generation, since) = (shared.generation.subscribe(), Instant::now());
    let decide = || {
        let said = flag.map(Some).or_else(|| {
            let state = shared.store.lock().expect("nothing panics holding the store");
            spec::wanted(&state.store)
        });
        said.or_else(|| (since.elapsed() >= SETTLE).then_some(None))
    };
    loop {
        let port = loop {
            if let Some(port) = decide() {
                break port;
            }
            tokio::select! {
                _ = generation.changed() => {}
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = stopping.changed() => return,
            }
        };
        shared.mesh_port.send_replace(port);
        let (end, ended) = watch::channel(false);
        let watching = async {
            loop {
                tokio::select! {
                    _ = generation.changed() => {}
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                    _ = stopping.changed() => return true,
                }
                if decide().is_some_and(|now| now != port) {
                    return false;
                }
            }
        };
        let watching = async {
            let stop = watching.await;
            let _ = end.send(true);
            stop
        };
        if tokio::join!(work(port, ended), watching).1 {
            return;
        }
    }
}

#[cfg(test)]
mod spec_tests {
    use super::*;
    use kith_api::Resource;

    fn store_of(clusters: &[&str]) -> Store {
        let mut store = Store::default();
        for (i, spec) in clusters.iter().enumerate() {
            let text = format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: c{i} }}\nspec: {spec}\n");
            store
                .apply(Resource::from_source(&text).unwrap().remove(0).unwrap())
                .unwrap();
        }
        store
    }

    #[test]
    fn spec_switch_says_on_only_when_enabled_is_true() {
        let wanted = |clusters: &[&str]| spec::wanted(&store_of(clusters));
        assert_eq!(wanted(&[]), None, "no Cluster in the store yet: not said");
        for off in [
            "{}",
            "{ mesh: {} }",
            "{ mesh: { cidr: 'fd00::/48', port: 4000 } }",
            "{ mesh: { enabled: false } }",
        ] {
            assert_eq!(wanted(&[off]), Some(None), "{off}");
        }
        assert_eq!(wanted(&["{ mesh: { enabled: true } }"]), Some(Some(51820)));
        assert_eq!(wanted(&["{ mesh: { enabled: true, port: 4000 } }"]), Some(Some(4000)));
        assert_eq!(wanted(&["{ mesh: { enabled: true, port: 0 } }"]), Some(Some(51820)));
        assert_eq!(wanted(&["{}", "{ mesh: { enabled: true } }"]), Some(Some(51820)));
    }

    /// A node started without `--mesh` follows the Cluster: the mesh task is started when it says on,
    /// and stopped again when it says off; one started with the flag keeps it whatever the Cluster says.
    #[tokio::test]
    async fn spec_switch_starts_and_stops_the_mesh_task() {
        use crate::cluster::pinned_peer::{node, shared_with};
        let ca = crate::pki::Ca::create().unwrap();
        let shared = shared_with("mesh-spec", node(&ca, "ms-a"), &[]).await;
        let apply = |spec: &str| {
            let store = store_of(&[spec]);
            let mut state = shared.store.lock().unwrap();
            state.store = store;
            drop(state);
            shared.generation.send_modify(|g| *g += 1);
        };
        let (stop, stopping) = watch::channel(false);
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let work = {
            let log = log.clone();
            move |port: Option<u16>, mut ended: watch::Receiver<bool>| {
                let log = log.clone();
                async move {
                    log.lock().unwrap().push(port);
                    let _ = ended.changed().await;
                }
            }
        };
        let seen = || log.lock().unwrap().clone();
        let waits = |want: Vec<Option<u16>>| async move {
            for _ in 0..200 {
                if seen() == want {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("the mesh task was started as {:?}, not {want:?}", seen());
        };
        apply("{ mesh: { enabled: false } }");
        let followed = tokio::spawn(follow(shared.clone(), None, stopping.clone(), work.clone()));
        waits(vec![None]).await;
        assert_eq!(*shared.mesh_port.borrow(), None);
        apply("{ mesh: { enabled: true, port: 4000 } }");
        waits(vec![None, Some(4000)]).await;
        assert_eq!(*shared.mesh_port.borrow(), Some(4000));
        apply("{ mesh: { enabled: false } }");
        waits(vec![None, Some(4000), None]).await;
        assert_eq!(*shared.mesh_port.borrow(), None);
        stop.send(true).unwrap();
        followed.await.unwrap();

        // With the flag: on at once, and the Cluster does not take it away.
        log.lock().unwrap().clear();
        let (stop, stopping) = watch::channel(false);
        let followed = tokio::spawn(follow(shared.clone(), Some(51821), stopping, work));
        waits(vec![Some(51821)]).await;
        apply("{ mesh: { enabled: false } }");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(seen(), vec![Some(51821)]);
        stop.send(true).unwrap();
        followed.await.unwrap();
    }

    /// The switch off takes the paths of the last mesh away: `status` would otherwise show peers of
    /// a mesh that is gone.
    #[tokio::test]
    async fn spec_switch_off_clears_the_paths_of_the_mesh_that_was() {
        use crate::cluster::pinned_peer::{node, shared_with};
        let ca = crate::pki::Ca::create().unwrap();
        let shared = shared_with("mesh-off", node(&ca, "mo-a"), &[]).await;
        *shared.mesh.lock().unwrap() = json!([{ "node": "b", "address": "fd00::b" }]);
        let (stop, stopping) = watch::channel(false);
        stop.send(true).unwrap();
        left(shared.clone(), "mesh", stopping).await;
        assert!(shared.mesh.lock().unwrap().is_null());
    }

    /// A node the switch is on for that cannot bring the mesh up (no WireGuard, no right to make an
    /// interface) says so on its Node, and does not say it is on a mesh: `mesh_port` is what the
    /// services listen by.
    #[tokio::test]
    async fn spec_switch_on_that_cannot_come_up_says_why_and_claims_no_mesh() {
        // (A node that leads a cluster of its own, with its Node in the store: it can say.)
        let ca = crate::pki::Ca::create().unwrap();
        let me = crate::cluster::pinned_peer::node(&ca, "mf-a");
        let up = crate::view::Upstream {
            name: "mf-a".into(),
            address: "127.0.0.1:1".into(),
            certificate: None,
        };
        let cluster = crate::cluster::Cluster::new(me, Some(ca)).unwrap();
        let shared = crate::cluster::pinned_peer::shared_of("mesh-fail", cluster, &[up]).await;
        let id = shared.raft.metrics().borrow().id;
        let leads = shared.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        say(&shared, "Node/mf-a", "mesh", json!({"port":4000,"key":"ab".repeat(32)}))
            .await
            .unwrap();
        shared.mesh_port.send_replace(Some(4000));
        let options = Options {
            interface: "kith0".into(),
            port: 4000,
            // (Not made: its directory is not there, so the interface is not either.)
            key: PathBuf::from("/nonexistent/kithd-test/mesh.key"),
            resolver: false,
        };
        let (_stop, stopping) = watch::channel(false);
        run(shared.clone(), options, stopping).await;
        assert_eq!(*shared.mesh_port.borrow(), None);
        let state = shared.store.lock().unwrap();
        let status = state.store.get("Node/mf-a").and_then(|node| node.status.clone());
        let error = status.as_ref().and_then(|status| status["mesh"]["error"].as_str());
        assert!(error.is_some_and(|e| e.contains("no mesh")), "{status:?}");
        assert_eq!(
            status.unwrap()["mesh"].as_object().unwrap().len(),
            1,
            "old mesh key and port were cleared"
        );
    }

    #[tokio::test]
    async fn left_clears_mesh_and_keeps_the_rest() {
        let ca = crate::pki::Ca::create().unwrap();
        let me = crate::cluster::pinned_peer::node(&ca, "ml-b");
        let up = crate::view::Upstream {
            name: "ml-b".into(),
            address: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 1)).to_string(),
            certificate: None,
        };
        let cluster = crate::cluster::Cluster::new(me, Some(ca)).unwrap();
        let shared = crate::cluster::pinned_peer::shared_of("mesh-left", cluster, &[up]).await;
        let id = shared.raft.metrics().borrow().id;
        let leads = shared.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let (stop, stopping) = watch::channel(false);
        say(
            &shared,
            "Node/ml-b",
            "mesh",
            json!({ "key": "ab".repeat(32), "port": 4000 }),
        )
        .await
        .unwrap();
        say(&shared, "Node/ml-b", "peopleNotes", json!("kept")).await.unwrap();
        *shared.mesh.lock().unwrap() = json!([{ "node": "x" }]);
        left(shared.clone(), "mesh", stopping.clone()).await;
        let status = |shared: &Shared| {
            let state = shared.store.lock().unwrap();
            state
                .store
                .get("Node/ml-b")
                .and_then(|node| node.status.clone())
                .unwrap()
        };
        let said = status(&shared);
        assert!(said["mesh"].is_null());
        assert_eq!(said["peopleNotes"], "kept");
        assert_eq!(said["address"], "127.0.0.1:1");
        assert!(shared.mesh.lock().unwrap().is_null());
        // (Nothing to take back: it returns at once, and the status is as it was.)
        left(shared.clone(), "mesh", stopping).await;
        assert_eq!(status(&shared), said);
        drop(stop);
    }

    /// A node with no cluster has no mesh, and what listens by the mesh's port is not told of one (T-1569).
    #[tokio::test]
    async fn a_node_with_no_cluster_is_told_no_mesh_port() {
        let dir = crate::scratch::Scratch::new("kithd-mesh-no-cluster");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        assert!(shared.scratch.set(dir).is_ok());
        shared.mesh_port.send_replace(Some(4000));
        let options = Options {
            interface: "kith0".into(),
            port: 4000,
            key: PathBuf::from("/nonexistent/kithd-test/mesh.key"),
            resolver: false,
        };
        let (_stop, stopping) = watch::channel(false);
        run(shared.clone(), options, stopping).await;
        assert_eq!(*shared.mesh_port.borrow(), None);
    }

    /// Which `takes` a node says: all it holds when it is not rotating, the earlier-named ones' while
    /// it is, and none once its own rotation has switched (audit: two rotations were switched at once).
    #[test]
    fn a_switched_rotation_says_no_takes() {
        let nexts = BTreeMap::from([("node-a".to_string(), [1u8; 32]), ("node-c".to_string(), [2u8; 32])]);
        let held = |_: &Key| true;
        assert_eq!(takes_said("node-b", &nexts, None, held).len(), 2);
        let rotating = Rotation {
            id: "r".into(),
            next: [9; 32],
            need: Vec::new(),
            since: Instant::now(),
            switched: None,
            again: false,
        };
        assert_eq!(takes_said("node-b", &nexts, Some(&rotating), held), [hex(&[1u8; 32])]);
        let switched = Rotation {
            switched: Some(Instant::now()),
            ..rotating
        };
        assert!(takes_said("node-b", &nexts, Some(&switched), held).is_empty());
    }

    /// Two nodes whose rotations begin in one apply (`a` named first), each with the other's `next`
    /// and each saying it takes it: only one may switch to its new key, or both are cut off (audit).
    #[test]
    fn two_rotations_begun_together_are_not_both_switched() {
        let key = [7u8; 32];
        let rotation = |other: &str| Rotation {
            id: "r".into(),
            next: key,
            need: vec![other.into()],
            since: Instant::now(),
            switched: None,
            again: false,
        };
        let (a, b) = ("node-a", "node-b");
        // Who says it takes this node's next: the other, if it is one that may take it (`says_take`).
        let took = |me: &str, other: &str| -> BTreeSet<String> {
            match says_take(other, me, true) {
                true => BTreeSet::from([other.to_string()]),
                false => BTreeSet::new(),
            }
        };
        let now = Instant::now();
        let shook = BTreeMap::new();
        let (turn_a, turn_b) = (
            turn(&rotation(b), &took(a, b), &shook, None, now),
            turn(&rotation(a), &took(b, a), &shook, None, now),
        );
        let switched = [&turn_a, &turn_b].iter().filter(|turn| ***turn == Turn::Switch).count();
        assert_eq!(switched, 1, "{turn_a:?} and {turn_b:?}");
        // The later-named one gives way to the earlier-named one's next, and the earlier one does not.
        let said = |name: &str| BTreeMap::from([(name.to_string(), key)]);
        assert!(yields_to(b, &said(a)), "later-named node yields");
        assert!(!yields_to(a, &said(b)), "earlier-named node does not");
        assert!(!says_take(a, b, true), "a rotating node takes no later-named next");
        assert!(says_take(b, a, true), "a rotating node takes an earlier-named next");
        assert!(says_take(a, b, false), "a node not rotating takes any next");
    }

    /// A rotation due at a start waits for its peers' handshakes, and is given up only after the
    /// wait: no handshake can have happened on the first pass (audit).
    #[test]
    fn a_rotation_at_a_start_waits_for_its_peers_before_it_is_given_up() {
        assert!(
            waits_for_peers(true, Duration::ZERO),
            "no handshake yet on the first pass"
        );
        assert!(waits_for_peers(true, ROTATE_WAIT - Duration::from_secs(1)));
        assert!(!waits_for_peers(true, ROTATE_WAIT), "given up once the wait is over");
        assert!(
            !waits_for_peers(false, Duration::ZERO),
            "a peer reached starts it at once"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `store` with what `node` says replaced.
    fn store_with_node(store: &Store, node: &str, status: Value) -> Store {
        let mut store = store.clone();
        store.set_status(node, Some(status)).unwrap();
        store
    }

    /// `store` with what Node c says replaced.
    fn store_with(store: &Store, status: Value) -> Store {
        store_with_node(store, "Node/c", status)
    }
    #[test]
    fn a_refused_join_takes_down_only_what_it_made() {
        use std::cell::Cell;
        let removed = Cell::new(0);
        let down = || {
            removed.set(removed.get() + 1);
            Ok(())
        };
        // A failed lookup is not proof of ownership.
        assert!(key_before_joining(|| Err("cannot determine ownership".into()), down).is_err());
        assert_eq!(removed.get(), 0);
        for created in [false, true] {
            for success in [false, true] {
                removed.set(0);
                let (key, link) = key_before_joining(|| Ok(([1; 32], created)), down).unwrap();
                assert_eq!(key, "01".repeat(32));
                assert_eq!(removed.get(), 0, "kept until the join returns");
                if success {
                    link.keep();
                } else {
                    drop(link);
                }
                assert_eq!(removed.get(), usize::from(created && !success));
            }
        }
    }

    #[test]
    fn a_pair_that_does_not_reach_each_other_goes_through_the_edge_at_both_ends() {
        let mut store = Store::default();
        for (name, roles) in [("a", ""), ("b", "edge"), ("c", "")] {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{ roles: [{roles}] }}\n"
            );
            store
                .apply(kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap())
                .unwrap();
        }
        let key = |byte: u8| hex(&[byte; 32]);
        for (name, byte, reaches) in [("a", 1, json!([])), ("b", 2, json!(["a", "c"])), ("c", 3, json!([]))] {
            let at = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 7400 + u16::from(byte))).to_string();
            let status = json!({ "address": at, "mesh": { "key": key(byte), "port": 51820, "reaches": reaches } });
            store.set_status(&format!("Node/{name}"), Some(status)).unwrap();
        }
        let prefix = kith_mesh::prefix(b"a cluster's CA");
        let (start, mut known) = (Instant::now(), BTreeMap::new());
        members(&store, &BTreeMap::new(), &mut known, start);
        // (Past the three minutes new peers are given: only a handshake lately counts as reached.)
        let (later, fresh) = (start + QUIET, Some(Duration::from_secs(20)));
        let net = |name: &str| std::net::IpAddr::V6(kith_mesh::node_net(prefix, name));
        // What `me` is to have: for each peer, by name, the nodes it carries.
        let peers_of = |me: &str, shook: BTreeMap<Key, Option<Duration>>| {
            let got = members(&store, &shook, &mut known.clone(), later);
            let name = |key: Key| got.iter().find(|member| member.key == key).unwrap().name.clone();
            let wanted = kith_mesh::wanted(prefix, me, &got);
            wanted
                .into_iter()
                .map(|peer| {
                    (
                        name(peer.key),
                        peer.allowed.into_iter().map(|(net, _)| net).collect::<Vec<_>>(),
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        // a answers b and not c; c answers b and not a; b answers both.
        let a = peers_of("a", BTreeMap::from([([2; 32], fresh), ([3; 32], None)]));
        let c = peers_of("c", BTreeMap::from([([2; 32], fresh), ([1; 32], None)]));
        let b = peers_of("b", BTreeMap::from([([1; 32], fresh), ([3; 32], fresh)]));
        assert_eq!(a["b"], [net("b"), net("c")]);
        assert!(a["c"].is_empty());
        assert_eq!(c["b"], [net("b"), net("a")]);
        assert!(c["a"].is_empty());
        assert_eq!((&b["a"], &b["c"]), (&vec![net("a")], &vec![net("c")]));
    }

    /// A node says it keeps connections and takes links, which is what the other nodes' kithds read
    /// before they open a stream on a link ([`crate::services`]) or keep a connection.
    #[test]
    fn a_node_says_it_takes_links_beside_keeping_connections() {
        let says = says_of(&[7; 32], Ipv6Addr::LOCALHOST, 4000);
        assert_eq!(
            (&says["kept"], &says["link"], &says["port"]),
            (&json!(true), &json!(true), &json!(4000))
        );
        assert_eq!(says["key"], "07".repeat(32));
    }

    #[test]
    fn members_come_from_the_nodes() {
        let mut store = Store::default();
        let node = |name: &str, roles: &str| {
            format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{ roles: [{roles}] }}\n")
        };
        for (name, roles) in [("a", "worker"), ("b", "edge"), ("c", "")] {
            let resource = kith_api::Resource::from_source(&node(name, roles)).unwrap().remove(0);
            store.apply(resource.unwrap()).unwrap();
        }
        let key = |byte: u8| hex(&[byte; 32]);
        let mesh = |byte: u8| json!({ "key": key(byte), "port": 51820, "address": "fd00::1" });
        let said = [
            ("Node/a", json!({ "address": "10.0.0.1:7443", "mesh": mesh(1) })),
            ("Node/b", json!({ "address": "[2001:db8::2]:7443", "mesh": mesh(2) })),
            // c has no mesh (yet): not a member.
            ("Node/c", json!({ "address": "10.0.0.3:7443" })),
        ];
        for (node, status) in said {
            store.set_status(node, Some(status)).unwrap();
        }

        let start = Instant::now();
        let mut known = BTreeMap::new();
        let none = BTreeMap::new();
        let got = members(&store, &none, &mut known, start);
        let names: Vec<&str> = got.iter().map(|member| member.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(got[0].endpoint, Some("10.0.0.1:51820".parse().unwrap()));
        assert_eq!(got[1].endpoint, Some("[2001:db8::2]:51820".parse().unwrap()));
        assert_eq!((got[0].edge, got[1].edge, got[0].key), (false, true, [1; 32]));
        // What a node says it reaches is its `reaches`; what this node says is the ones it shook hands with.
        assert!(got.iter().all(|member| member.reaches.is_empty()));
        let said = json!({ "address": "10.0.0.2:7443", "mesh": { "key": key(2), "port": 51820, "reaches": ["a", 3] } });
        let with = store_with_node(&store, "Node/b", said);
        assert_eq!(members(&with, &none, &mut BTreeMap::new(), start)[1].reaches, ["a"]);
        // Moved onto the mesh by the leader: the endpoint stays the LAN address it was moved from.
        let moved =
            json!({ "address": "[fd00::2]:7443", "lan": "10.0.0.2:7443", "mesh": { "key": key(2), "port": 51820 } });
        let with = store_with_node(&store, "Node/b", moved);
        assert_eq!(
            members(&with, &none, &mut BTreeMap::new(), start)[1].endpoint,
            Some("10.0.0.2:51820".parse().unwrap())
        );
        let heard = BTreeMap::from([([1; 32], Some(Duration::from_secs(20))), ([2; 32], Some(QUIET))]);
        assert_eq!(reaching(&got, &heard), ["a"]);
        // New peers have three minutes to answer; after that only one that shook hands
        // lately counts as reached.
        assert!(got.iter().all(|member| member.reached));
        let later = start + QUIET;
        let shook = BTreeMap::from([([1; 32], Some(Duration::from_secs(20))), ([2; 32], None)]);
        let got = members(&store, &shook, &mut known, later);
        assert_eq!((got[0].reached, got[1].reached), (true, false));
        let stale = BTreeMap::from([([1; 32], Some(QUIET))]);
        assert!(!members(&store, &stale, &mut known, later)[0].reached);
        // Where a node was seen is what an edge node says, and only an edge node: b's word on a
        // is taken; a's on b (a is no edge node) is not, nor an address that is none.
        let saw = |byte, seen: Value| json!({ "address": "10.0.0.1:7443", "mesh": { "key": key(byte), "port": 51820, "seen": seen } });
        let with = store_with_node(
            &store,
            "Node/b",
            saw(2, json!({ "a": "203.0.113.2:40001", "x": "nowhere" })),
        );
        let with = store_with_node(&with, "Node/a", saw(1, json!({ "b": "203.0.113.9:1" })));
        let got = members(&with, &none, &mut BTreeMap::new(), start);
        assert_eq!(got[0].seen, Some("203.0.113.2:40001".parse().unwrap()));
        assert_eq!(got[1].seen, None);
        // What an edge node says it saw: each member it shook hands with lately, where from.
        let at = BTreeMap::from([
            ([1; 32], "203.0.113.2:40001".parse().unwrap()),
            ([2; 32], "203.0.113.3:1".parse().unwrap()),
        ]);
        assert_eq!(seeing(&got, &heard, &at), json!({ "a": "203.0.113.2:40001" }));
        // A port that is none or a key of zeros: no member (a key two nodes say: the next test).
        let c = |mesh: Value| store_with(&store, json!({ "address": "10.0.0.3:7443", "mesh": mesh }));
        let named = |store: &Store| {
            let got = members(store, &none, &mut BTreeMap::new(), later);
            got.into_iter().map(|member| member.name).collect::<Vec<_>>()
        };
        assert_eq!(named(&c(mesh(3))), ["a", "b", "c"]);
        assert_eq!(named(&c(json!({ "key": key(3), "port": 65536 }))), ["a", "b"]);
        assert_eq!(named(&c(json!({ "key": key(3), "port": 0 }))), ["a", "b"]);
        assert_eq!(named(&c(mesh(0))), ["a", "b"]);
        // A node that left the mesh has its `mesh` cleared (null): no member.
        assert_eq!(named(&c(Value::Null)), ["a", "b"]);
        // c says a's key: c is the later name, so c is left out and a stays.
        assert_eq!(named(&c(mesh(1))), ["a", "b"]);
        // A key that is no key is no member, and a node that is gone is forgotten.
        assert_eq!(key_of("zz"), None);
        assert_eq!(key_of(&key(7)), Some([7; 32]));
        store.delete("Node/b").unwrap();
        members(&store, &none, &mut known, later);
        assert_eq!(known.len(), 1);
    }

    /// A roaming node unheard by the house's holder for as long as a peer is called silent (QUIET)
    /// calls it at the house endpoint, and no one else: not a node that stays put, not a holder
    /// heard lately, not another peer.
    #[test]
    fn home_endpoint_goes_to_the_holder_of_a_roaming_node_unheard_for_quiet() {
        let mut store = Store::default();
        let source = |kind: &str, name: &str, spec: &str| {
            format!("apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{ name: {name} }}\nspec: {spec}\n")
        };
        let sources = [
            source("Node", "a", "{ roaming: true }"),
            source("Node", "b", "{}"),
            source("Node", "c", "{}"),
            source(
                "Cluster",
                "house",
                "{ home: { address: 10.9.0.100/24, endpoint: \"203.0.113.7:51820\" } }",
            ),
        ];
        for text in sources {
            store
                .apply(kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap())
                .unwrap();
        }
        for (byte, name) in [(1, "a"), (2, "b"), (3, "c")] {
            let mesh = json!({ "key": hex(&[byte; 32]), "port": 51820 });
            store
                .set_status(
                    &format!("Node/{name}"),
                    Some(json!({ "address": "10.0.0.1:7443", "mesh": mesh })),
                )
                .unwrap();
        }
        let holds = |store: &Store, holder: &str| {
            let mut store = store.clone();
            store
                .set_status(
                    "Cluster/house",
                    Some(json!({ "home": { "holder": holder, "since": "2026-01-01T00:00:00Z" } })),
                )
                .unwrap();
            store
        };
        let start = Instant::now();
        let got = |store: &Store, me: &str, shook: &BTreeMap<Key, Option<Duration>>| {
            let members = members(store, shook, &mut BTreeMap::new(), start);
            home_endpoint(store, me, &members, shook)
        };
        let none = BTreeMap::new();
        let at = Some(("b".to_string(), "203.0.113.7:51820".to_string()));
        // No one holds it yet: nothing to call.
        assert_eq!(got(&store, "a", &none), None);
        let store = holds(&store, "b");
        // Never heard, or not for as long as a silent peer is (QUIET): call the holder at the house endpoint.
        assert_eq!(got(&store, "a", &none), at);
        assert_eq!(got(&store, "a", &BTreeMap::from([([2; 32], None)])), at);
        assert_eq!(got(&store, "a", &BTreeMap::from([([2; 32], Some(QUIET))])), at);
        // Heard lately (a healthy tunnel shakes hands about every two minutes): it keeps the
        // address it called from. Another peer's silence is not the holder's.
        assert_eq!(
            got(
                &store,
                "a",
                &BTreeMap::from([([2; 32], Some(Duration::from_secs(120)))])
            ),
            None
        );
        assert_eq!(
            got(
                &store,
                "a",
                &BTreeMap::from([([2; 32], Some(QUIET - Duration::from_secs(1)))])
            ),
            None
        );
        assert_eq!(
            got(
                &store,
                "a",
                &BTreeMap::from([([2; 32], Some(QUIET)), ([3; 32], Some(Duration::ZERO))])
            ),
            at
        );
        // Two Clusters with a house: the one home.rs holds (the lowest address) is the one asked.
        let mut two = store.clone();
        let other = source(
            "Cluster",
            "aaa",
            "{ home: { address: 10.9.0.200/24, endpoint: \"198.51.100.1:1\" } }",
        );
        two.apply(kith_api::Resource::from_source(&other).unwrap().remove(0).unwrap())
            .unwrap();
        two.set_status(
            "Cluster/aaa",
            Some(json!({ "home": { "holder": "b", "since": "2026-01-01T00:00:00Z" } })),
        )
        .unwrap();
        assert_eq!(got(&two, "a", &none), at);
        // Only a node that roams (b and c stay put) and never the holder itself.
        assert_eq!(got(&store, "c", &none), None);
        assert_eq!(got(&holds(&store, "a"), "a", &none), None);
        // A Cluster that gives no endpoint gives none.
        let mut bare = store.clone();
        let text = source("Cluster", "house", "{ home: { address: 10.9.0.100/24 } }");
        bare.apply(kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap())
            .unwrap();
        assert_eq!(got(&bare, "a", &none), None);
    }

    /// The house endpoint is resolved beside the loop: a pass is never held for it (the first answer
    /// is nothing, and the loop is woken when the lookup is done), a settled answer is kept, and a
    /// name that does not resolve is not looked up again until its backoff is over.
    #[tokio::test]
    async fn home_endpoint_is_resolved_beside_the_loop_and_a_failure_waits_its_backoff() {
        let (cache, wake) = (
            Arc::new(std::sync::Mutex::new(Lookup::default())),
            Arc::new(Notify::new()),
        );
        let started = Instant::now();
        assert_eq!(resolving(&cache, "127.0.0.1:51820", &wake), None);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the first call does not wait for the lookup"
        );
        tokio::time::timeout(Duration::from_secs(5), wake.notified())
            .await
            .expect("the loop is woken");
        let at: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        assert_eq!(resolving(&cache, "127.0.0.1:51820", &wake), Some(at));
        assert_eq!(
            cache.lock().unwrap().lookups,
            1,
            "a settled answer is not looked up again at once"
        );
        // A name that does not resolve: one lookup, then the backoff holds the next.
        assert_eq!(resolving(&cache, "nowhere.invalid:1", &wake), None);
        tokio::time::timeout(Duration::from_secs(5), wake.notified())
            .await
            .expect("a failure wakes it too");
        assert_eq!(resolving(&cache, "nowhere.invalid:1", &wake), None);
        assert_eq!(
            cache.lock().unwrap().lookups,
            1,
            "the backoff holds the retry (a new endpoint starts the count)"
        );
    }

    /// Two Nodes that say one key (one copied the other): the earlier-named one stays a member
    /// and the later one is left out, whichever the store lists first.
    #[test]
    fn two_nodes_with_one_key_keep_only_the_earlier() {
        let mut store = Store::default();
        for name in ["zed", "amy", "bob"] {
            let source = format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{}}\n");
            let resource = kith_api::Resource::from_source(&source).unwrap().remove(0);
            store.apply(resource.unwrap()).unwrap();
        }
        let mesh = |byte: u8| json!({ "address": "10.0.0.1:7443", "mesh": { "key": hex(&[byte; 32]), "port": 51820 } });
        store.set_status("Node/zed", Some(mesh(1))).unwrap();
        store.set_status("Node/amy", Some(mesh(1))).unwrap();
        store.set_status("Node/bob", Some(mesh(2))).unwrap();
        let got = members(&store, &BTreeMap::new(), &mut BTreeMap::new(), Instant::now());
        let named: Vec<(&str, Key)> = got.iter().map(|member| (member.name.as_str(), member.key)).collect();
        assert_eq!(named, [("amy", [1; 32]), ("bob", [2; 32])]);
    }

    #[test]
    fn whole_torn_or_empty_first_peers_file_is_no_peers() {
        let dir = crate::scratch::Scratch::new("kith-whole-mesh");
        let path = first_peers(&dir.join("mesh.key"));
        assert_eq!(path, dir.join("mesh-peers.json"));
        for torn in ["", "[{\"name\":\"b\",\"ke"] {
            crate::pki::write_whole(&path, torn.as_bytes()).unwrap();
            assert!(told(&path).is_empty(), "{torn:?}");
        }
    }

    fn rotation(need: &[&str], since: Instant, switched: Option<Instant>) -> Rotation {
        let need = need.iter().map(|name| name.to_string()).collect();
        Rotation {
            id: "r".into(),
            next: [9; 32],
            need,
            since,
            switched,
            again: false,
        }
    }

    /// A rotation switches once every peer took the key, commits once every peer shook hands after
    /// the switch (a handshake from before it proves nothing), and gives the old key back when
    /// either wait runs out: it never commits on less.
    #[test]
    fn a_rotation_commits_only_on_a_handshake_after_the_switch() {
        let start = Instant::now();
        let both: BTreeSet<String> = ["a", "b"].iter().map(|name| name.to_string()).collect();
        let one: BTreeSet<String> = ["a"].iter().map(|name| name.to_string()).collect();
        let r = rotation(&["a", "b"], start, None);
        assert_eq!(
            turn(&r, &one, &BTreeMap::new(), None, start + Duration::from_secs(5)),
            Turn::Wait
        );
        assert_eq!(
            turn(&r, &both, &BTreeMap::new(), None, start + Duration::from_secs(5)),
            Turn::Switch
        );
        assert!(matches!(
            turn(&r, &one, &BTreeMap::new(), None, start + ROTATE_WAIT),
            Turn::Revert(_)
        ));
        // Switched 40 s ago: a handshake 50 s ago is the old key's; 10 s ago is the new one's.
        let now = start + Duration::from_secs(100);
        let r = rotation(&["a", "b"], start, Some(now - Duration::from_secs(40)));
        let on_key = Some(Duration::from_secs(40));
        let ago = |a: u64, b: u64| {
            BTreeMap::from([
                ("a".to_string(), Duration::from_secs(a)),
                ("b".to_string(), Duration::from_secs(b)),
            ])
        };
        assert_eq!(turn(&r, &both, &ago(10, 50), on_key, now), Turn::Wait);
        assert_eq!(turn(&r, &both, &BTreeMap::new(), on_key, now), Turn::Wait);
        assert_eq!(turn(&r, &both, &ago(10, 20), on_key, now), Turn::Commit);
        // A millisecond after the switch is after it, and one before it is not, whoever else has shaken hands.
        let near = |a: u64, b: u64| ago(0, 0).into_keys().zip([a, b].map(Duration::from_millis)).collect();
        assert_eq!(turn(&r, &both, &near(39_999, 39_999), on_key, now), Turn::Commit);
        assert_eq!(turn(&r, &both, &near(39_999, 40_001), on_key, now), Turn::Wait);
        // The answer to the switch came 30 ms after it, and the peers had shaken hands by then.
        let answered = rotation(&["a", "b"], start, Some(now - Duration::from_millis(39_970)));
        assert_eq!(turn(&answered, &both, &near(39_998, 39_999), on_key, now), Turn::Commit);
        // A while without a handshake: the key is set again, which begins the age anew and not the wait.
        let on_it = |secs: u64| Some(Duration::from_secs(secs));
        assert_eq!(turn(&r, &both, &ago(10, 50), on_it(45), now), Turn::Switch);
        assert_eq!(turn(&r, &both, &ago(10, 20), on_it(45), now), Turn::Commit);
        assert_eq!(turn(&r, &both, &ago(10, 20), on_it(1), now), Turn::Wait);
        // Once: it has every peer shake hands anew, and a second time would leave them too little of the wait.
        let again = Rotation {
            again: true,
            ..rotation(&["a", "b"], start, r.switched)
        };
        assert_eq!(turn(&again, &both, &ago(10, 50), on_it(45), now), Turn::Wait);
        assert_eq!(turn(&again, &both, &ago(10, 20), on_it(45), now), Turn::Commit);
        assert_eq!(turn(&r, &both, &ago(0, 0), on_it(1), now), Turn::Commit);
        let given_up = turn(&r, &both, &ago(10, 50), on_it(45), now + ROTATE_WAIT);
        assert!(matches!(given_up, Turn::Revert(_)));
        // (An interface that this kithd gave no other key proves nothing.)
        assert_eq!(turn(&r, &both, &ago(10, 20), None, now), Turn::Wait);
        let late = now + ROTATE_WAIT;
        let on_key = on_key.map(|key| key + ROTATE_WAIT);
        assert!(matches!(turn(&r, &both, &ago(500, 500), on_key, late), Turn::Revert(_)));
        // A rotation with nobody to agree has nothing to wait for.
        assert_eq!(
            turn(&rotation(&[], start, None), &one, &BTreeMap::new(), None, start),
            Turn::Switch
        );
    }

    /// The keys other nodes say they take next: only a key that is none of the nodes' keys, not
    /// zeros, and said once.
    #[test]
    fn a_next_key_is_taken_only_if_it_is_new_and_the_only_one() {
        let mut store = Store::default();
        for name in ["a", "b", "c", "d", "e", "f", "g", "h"] {
            let source = format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{}}\n");
            let resource = kith_api::Resource::from_source(&source).unwrap().remove(0);
            store.apply(resource.unwrap()).unwrap();
        }
        let status = |key: u8, next: Option<u8>| {
            let mut mesh = json!({ "key": hex(&[key; 32]), "port": 51820 });
            if let Some(next) = next {
                mesh["next"] = json!(hex(&[next; 32]));
            }
            json!({ "address": "10.9.0.1:7443", "mesh": mesh })
        };
        for (node, key, next) in [
            ("a", 1, Some(10)),
            ("b", 2, Some(11)),
            ("c", 3, Some(11)),
            ("d", 4, Some(2)),
        ] {
            store
                .set_status(&format!("Node/{node}"), Some(status(key, next)))
                .unwrap();
        }
        store.set_status("Node/e", Some(status(5, Some(0)))).unwrap();
        store.set_status("Node/f", Some(status(6, Some(1)))).unwrap();
        store.set_status("Node/g", Some(status(7, None))).unwrap();
        store.set_status("Node/h", Some(status(8, Some(12)))).unwrap();
        let got = nexts(&store, "h", &[9; 32], None);
        // b and c say one key (neither is taken), d says b's key, e's is zeros, f says a's key.
        assert_eq!(got, BTreeMap::from([("a".to_string(), [10; 32])]));
        // This node's own key is not another's to take, and its own `next` is not one it takes.
        store.set_status("Node/a", Some(status(1, Some(9)))).unwrap();
        assert!(nexts(&store, "h", &[9; 32], None).is_empty());
        // Nor is the key this node has made and not yet switched to (a node that says it is refused).
        store.set_status("Node/a", Some(status(1, Some(10)))).unwrap();
        assert_eq!(nexts(&store, "h", &[9; 32], None).len(), 1);
        assert!(nexts(&store, "h", &[9; 32], Some(&[10; 32])).is_empty());
        // All three peers offering the same value must be excluded. Removing
        // the second offer and keeping the third would let the last peer win.
        store.set_status("Node/g", Some(status(7, Some(11)))).unwrap();
        assert_eq!(nexts(&store, "h", &[9; 32], None), got);
        store.set_status("Node/b", Some(status(2, None))).unwrap();
        store.set_status("Node/c", Some(status(3, None))).unwrap();
        assert_eq!(nexts(&store, "h", &[9; 32], None).get("g"), Some(&[11; 32]));
    }

    /// A peer that is to change keys has the new key beside the old, with no addresses (and no
    /// endpoint, no keepalive) until it shook hands on it; then it has the old peer's, and the old
    /// has none.
    #[test]
    fn a_standby_peer_has_nothing_until_it_shook_hands() {
        let old = kith_mesh::Peer {
            key: [1; 32],
            endpoint: Some("127.0.0.1:51820".parse().unwrap()),
            allowed: vec![(std::net::IpAddr::V6(Ipv6Addr::LOCALHOST), 128)],
            keepalive: 25,
        };
        let member = |name: &str, byte: u8| Member {
            name: name.into(),
            key: [byte; 32],
            endpoint: None,
            edge: false,
            reached: true,
            direct_only: false,
            reaches: Vec::new(),
            seen: None,
        };
        let members = [member("a", 1), member("b", 2)];
        let nexts = BTreeMap::from([("a".to_string(), [10; 32]), ("x".to_string(), [11; 32])]);
        let mut peers = vec![old.clone()];
        standby(&mut peers, &members, &nexts, &BTreeMap::new());
        let blank = kith_mesh::Peer {
            key: [10; 32],
            endpoint: None,
            allowed: Vec::new(),
            keepalive: 0,
        };
        assert_eq!(peers, [old.clone(), blank]);
        let mut peers = vec![old.clone()];
        let shook = BTreeMap::from([([10; 32], Some(Duration::from_secs(3)))]);
        standby(&mut peers, &members, &nexts, &shook);
        let flipped = kith_mesh::Peer {
            key: [10; 32],
            ..old.clone()
        };
        let inert = kith_mesh::Peer {
            allowed: Vec::new(),
            keepalive: 0,
            ..old
        };
        assert_eq!(peers, [inert, flipped]);
    }

    #[test]
    fn a_rotation_name_is_short_text_with_no_control_characters() {
        assert!(rotate_name("first") && rotate_name(&"x".repeat(64)));
        assert!(!rotate_name("") && !rotate_name(&"x".repeat(65)) && !rotate_name("a\nb"));
    }

    /// A key file is written whole, for its owner alone, with no half-written file left beside it;
    /// writing again replaces it, and `private_key` reads what is there and makes one if not.
    #[test]
    fn a_key_file_is_written_whole_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::scratch::Scratch::new("kith-key-file");
        let path = dir.join("mesh.key");
        let made = private_key(&path).unwrap();
        assert_eq!(read_key(&path).unwrap(), made);
        assert_eq!(private_key(&path).unwrap(), made);
        assert_eq!(next_path(&path), dir.join("mesh.next"));
        let new = random_key().unwrap();
        assert_ne!(new, made);
        write_key(&path, &new).unwrap();
        assert_eq!(read_key(&path).unwrap(), new);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let names: BTreeSet<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, BTreeSet::from(["mesh.key".to_string()]));
    }

    /// What holds this node's rotation back is a `next` another node says, and for `ROTATE_WAIT`
    /// at most: a node that is asked to rotate (a lower name, say) and has not started says none,
    /// and one whose `next` is older than that is not waited for.
    #[test]
    fn a_node_that_has_not_started_or_never_finishes_holds_no_one_back() {
        let mut store = Store::default();
        for name in ["a", "b"] {
            let source = format!(
                "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{ mesh: {{ rotate: r1 }} }}\n"
            );
            let resource = kith_api::Resource::from_source(&source).unwrap().remove(0);
            store.apply(resource.unwrap()).unwrap();
        }
        let key = |byte: u8| hex(&[byte; 32]);
        // a is asked to rotate and has said no `next`: no one waits for it.
        store
            .set_status("Node/a", Some(json!({ "mesh": { "key": key(1) } })))
            .unwrap();
        let (mut seen, start) = (BTreeMap::new(), Instant::now());
        assert!(fresh(nexts(&store, "z", &[9; 32], None), &mut seen, start).is_empty());
        // Once it says one, this node waits, until it is older than ROTATE_WAIT.
        store
            .set_status("Node/a", Some(json!({ "mesh": { "key": key(1), "next": key(2) } })))
            .unwrap();
        let mut said = |at| fresh(nexts(&store, "z", &[9; 32], None), &mut seen, at);
        assert_eq!(said(start).len(), 1);
        assert_eq!(said(start + ROTATE_WAIT - Duration::from_secs(1)).len(), 1);
        assert!(said(start + ROTATE_WAIT).is_empty());
    }

    /// The record the commit writes (`done_record`, as the Commit arm makes it) is read back the way a
    /// restart reads it: done on the new key, and given up on the old one with the done it replaced.
    #[test]
    fn the_done_record_the_commit_writes_names_the_done_it_replaced() {
        let dir = crate::scratch::Scratch::new("kith-done-record");
        let key = dir.join("mesh.key");
        let (old, new) = ([1; 32], [2; 32]);
        let r1 = "r1".to_string();
        record(&key, done_record("r1", &new, None)).unwrap();
        assert_eq!(recorded(&key, &new), (None, Some("r1".to_string())));
        record(&key, done_record("r2", &new, Some(&r1))).unwrap();
        assert_eq!(recorded(&key, &new), (None, Some("r2".to_string())));
        assert_eq!(recorded(&key, &old), (Some("r2".to_string()), Some("r1".to_string())));
    }

    /// A rotation ended is kept beside `mesh.key` (T-1056): a node that starts again, with
    /// `spec.mesh.rotate` still naming it, does not rotate again, whether or not its status said so.
    #[test]
    fn a_rotation_ended_is_remembered_across_a_restart() {
        let dir = crate::scratch::Scratch::new("kith-rotated");
        let key = dir.join("mesh.key");
        let (old, new) = ([1; 32], [2; 32]);
        let read = |public: &Key| recorded(&key, public);
        // Nothing kept, torn or not ours: nothing ended.
        assert_eq!(read(&old), (None, None));
        std::fs::write(rotated_path(&key), b"{\"done\": \"r1\"").unwrap();
        assert_eq!(read(&old), (None, None));
        std::fs::write(rotated_path(&key), b"[1]").unwrap();
        assert_eq!(read(&old), (None, None));
        // Done: written before the key file is, so it is done only if the node starts on the new key.
        record(&key, json!({ "done": "r1", "key": hex(&new) })).unwrap();
        assert_eq!(read(&new), (None, Some("r1".to_string())));
        // (A crash after the record and before the commit: the old key is still the node's. Given up.)
        assert_eq!(read(&old), (Some("r1".to_string()), None));
        // A done one that names the done it replaced (`was`): given up on the old key, and that one is the last done.
        record(&key, json!({ "done": "r2", "key": hex(&new), "was": "r1" })).unwrap();
        assert_eq!(read(&new), (None, Some("r2".to_string())));
        assert_eq!(read(&old), (Some("r2".to_string()), Some("r1".to_string())));
        // Given up stays so, and a later end replaces the earlier one.
        record(&key, json!({ "failed": "r2" })).unwrap();
        assert_eq!(read(&old), (Some("r2".to_string()), None));
        // A given-up one keeps the last done name too: it is still skipped when the status is gone.
        record(&key, failure("r2", Some(&"r1".to_string()))).unwrap();
        assert_eq!(read(&old), (Some("r2".to_string()), Some("r1".to_string())));
        // The same text again is not written again (a revert that fails is tried every pass).
        // (A write is a rename: a new file. The one that is there stays.)
        let inode = || std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(rotated_path(&key)).unwrap());
        let had = inode();
        record(&key, failure("r2", Some(&"r1".to_string()))).unwrap();
        assert_eq!(inode(), had);
        record(&key, failure("r3", None)).unwrap();
        assert_ne!(inode(), had);
        // (No leftover temp file.)
        assert!(!dir.join("mesh.rotated.new").exists());
        // What was asked is not asked again when it ended either way; a new name still is.
        let (r1, r2, r3) = ("r1".to_string(), "r2".to_string(), "r3".to_string());
        assert_eq!(to_rotate(Some(r1.clone()), Some(&r1), None), None);
        assert_eq!(to_rotate(Some(r2.clone()), None, Some(&r2)), None);
        assert_eq!(to_rotate(Some(r3.clone()), Some(&r1), Some(&r2)), Some(r3));
        assert_eq!(to_rotate(None, None, None), None);
    }

    /// A key is exactly 64 lower-case hex digits: one text per key, so that comparing the texts
    /// of two keys is comparing the keys.
    #[test]
    fn a_key_is_64_lower_case_hex_digits_and_nothing_else() {
        let good = "ab".repeat(32);
        assert_eq!(key_of(&good), Some([0xab; 32]));
        assert_eq!(key_of(&good.to_uppercase()), None);
        assert_eq!(key_of(&format!("aB{}", &good[2..])), None);
        assert_eq!(key_of(&good[..63]), None);
        assert_eq!(key_of(&format!("{good}a")), None);
        assert_eq!(key_of(&format!("{good} ")), None);
        // (`from_str_radix` takes a sign.)
        assert_eq!(key_of(&format!("+a{}", &good[2..])), None);
        assert_eq!(key_of(&format!("{}zz", &good[..62])), None);
        assert_eq!(key_of(&hex(&[0x5c; 32])), Some([0x5c; 32]));
    }

    /// A peer's `next` that has not been taken in `ROTATE_WAIT` stops holding this node's
    /// rotation back (its own rotation gave up by then); a `next` said again after it was taken
    /// back starts the wait over.
    #[test]
    fn a_next_key_that_never_commits_stops_holding_others_back() {
        let start = Instant::now();
        let said = BTreeMap::from([("a".to_string(), [10; 32])]);
        let mut seen = BTreeMap::new();
        assert_eq!(fresh(said.clone(), &mut seen, start), said);
        assert_eq!(
            fresh(said.clone(), &mut seen, start + ROTATE_WAIT - Duration::from_secs(1)),
            said
        );
        let late = start + ROTATE_WAIT;
        assert!(fresh(said.clone(), &mut seen, late).is_empty());
        assert!(fresh(said.clone(), &mut seen, late + Duration::from_secs(500)).is_empty());
        // Taken back (not said for a pass), then said: a new wait.
        assert!(fresh(BTreeMap::new(), &mut seen, late + Duration::from_secs(501)).is_empty());
        assert_eq!(fresh(said.clone(), &mut seen, late + Duration::from_secs(502)), said);
    }
}
