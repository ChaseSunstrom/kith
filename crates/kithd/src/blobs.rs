//! The blob store: bytes kept by what they are.
//!
//! PUT /v1/blobs?namespace=NS&copies=N   the body -> {name, size}; makes the Blob
//! GET /v1/blobs/NS/NAME                 the bytes, from here or from a node that has them
//! GET /v1/blob-copy/NAME                the bytes if they are here                nodes only
//!
//! A blob is a file `<state>/blobs/NAME`, NAME being the first 62 hex digits of the BLAKE3
//! hash of its bytes (a resource's name is at most 63 long), so the same bytes are kept
//! once whoever puts them and in whichever namespace. A `Blob` resource says the bytes
//! are wanted, how many there are and on how many nodes (`copies`, 2 unless said). Each
//! node works out the same holders from the name and the nodes it hears from, fetches
//! what it should hold from a node that says it has it, and says in the Blob's
//! `status.nodes` that it holds it. Nothing gets a blob's name before its bytes hashed to
//! it: an upload cut short or a copy that is not the same bytes leaves no file.
//!
//! A node that holds a blob it need not hold keeps it until the nodes that should all
//! say they have it. A file no Blob names is removed once it is ten minutes old.

use crate::Shared;
use crate::access::Caller;
use crate::api::{ApiError, permit};
use crate::cluster::Peer;
use crate::view::Upstream;
use axum::Json;
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Path as UrlPath, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use kith_api::kinds::Verb;
use kith_api::store::Error;
use kith_store::Command;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::watch;

/// On how many nodes, when the Blob does not say.
pub(crate) const COPIES: usize = 2;
/// How many blob copies a node runs at once.
const FETCHES: usize = 3;
/// How often a node looks at what it should hold.
const ROUND: Duration = Duration::from_secs(3);
/// A node not heard from for this long is not given blobs to hold.
const AWAY: Duration = Duration::from_secs(60);
/// A node that sends nothing of a blob for this long is given up on.
const QUIET: Duration = Duration::from_secs(30);
/// A file no Blob names is left alone this long: its Blob may be on its way.
const UNNAMED: Duration = Duration::from_secs(600);

/// Where this node's blobs are.
pub fn dir(shared: &Shared) -> PathBuf {
    shared.logs.with_file_name("blobs")
}

/// Is `name` one a blob can have? (Asked before a name is ever part of a path.)
pub fn named(name: &str) -> bool {
    name.len() == 62 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The name of the bytes in the file at `path`.
pub(crate) fn name_of(path: &Path) -> std::io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    std::io::copy(&mut std::fs::File::open(path)?, &mut hasher)?;
    Ok(hasher.finalize().to_hex()[..62].to_string())
}

/// Bytes on their way into the store: they get their name when all of them are there.
pub struct Incoming {
    file: std::fs::File,
    path: PathBuf,
    hasher: blake3::Hasher,
    size: u64,
}

impl Incoming {
    pub fn new(dir: &Path) -> std::io::Result<Incoming> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        std::fs::create_dir_all(dir)?;
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = dir.join(format!("in-{}-{next}", std::process::id()));
        let file = std::fs::File::create(&path)?;
        Ok(Incoming {
            file,
            path,
            hasher: blake3::Hasher::new(),
            size: 0,
        })
    }

    // ponytail: written on the async thread, a chunk at a time, as the logs are read;
    // move to the blocking pool if blobs land on slow disks.
    pub fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.hasher.update(bytes);
        self.size += bytes.len() as u64;
        self.file.write_all(bytes)
    }

    /// Where the bytes are until they are kept, and gone once this is dropped.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The name of what is there so far.
    pub(crate) fn name(&self) -> String {
        self.hasher.finalize().to_hex()[..62].to_string()
    }

    /// The bytes `fill` puts in the file, in whatever order it has them.
    pub(crate) fn filled(&mut self, fill: impl FnOnce(&std::fs::File) -> std::io::Result<()>) -> std::io::Result<()> {
        fill(&self.file)?;
        let mut file = std::fs::File::open(&self.path)?;
        self.hasher.reset();
        self.size = std::io::copy(&mut file, &mut self.hasher)?;
        Ok(())
    }

    /// The file under its name, on disk. `expected`: the name the bytes must hash to.
    pub fn keep(self, expected: Option<&str>) -> Result<(String, u64), String> {
        let name = self.name();
        if expected.is_some_and(|expected| expected != name) {
            return Err(format!("the bytes are those of {name}"));
        }
        let to = self.path.with_file_name(&name);
        // Renamed over a file already there too: the bytes hashed to its name, so a copy that
        // rotted is replaced, not kept (the scrub would find it and remove it). The rename is
        // atomic, and readers with the old file open keep it; a new mtime keeps the file from
        // being removed as one no Blob names yet.
        let kept = self.file.sync_all().and_then(|()| {
            let _names = NAMES.lock().unwrap_or_else(PoisonError::into_inner);
            std::fs::rename(&self.path, &to)
        });
        // (The name is on the disk before it is told, and not while the lock is held.)
        let kept = kept.and_then(|()| kith_api::sync_parent(&to));
        kept.map_err(|e| format!("{}: {e}", to.display()))?;
        Ok((name, self.size))
    }
}

/// (For what writes an archive into the store: a backup.)
impl Write for Incoming {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Incoming::write(self, bytes).map(|()| bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        // (Renamed if it was kept: then there is nothing here to remove.)
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The `copies` of `nodes` that should hold `name`: every node that sees the same nodes
/// picks the same ones, and a node that comes or goes moves only the blobs that were its.
pub fn holders<'a>(name: &str, nodes: &[&'a str], copies: usize) -> Vec<&'a str> {
    let score = |node: &&str| *blake3::hash(format!("{name}/{node}").as_bytes()).as_bytes();
    let mut nodes = nodes.to_vec();
    kith_sort::by_key(&mut nodes, score);
    nodes.truncate(copies.max(1));
    nodes
}

/// A new Blob comes of putting its bytes, never of an apply: whoever could write one for
/// a name it has only heard of could read, through it, bytes put in a namespace it may
/// not read. And no apply says whether a Blob is a Package's: only [`spill`] does.
pub fn put_first(store: &kith_api::store::Store, resources: &[kith_api::Resource]) -> Result<(), String> {
    let marked = |blob: &kith_api::Resource| blob.metadata.annotations.contains_key(SPILLED);
    let blobs = || resources.iter().filter(|resource| resource.kind == "Blob");
    // (One that no Package keeps any more, and that is not swept yet, may become its writer's.)
    let turned = |blob: &&kith_api::Resource| match store.get(&blob.key()).is_some_and(marked) {
        true => !marked(blob) && kept_for(store, &blob.key()).is_some(),
        false => marked(blob),
    };
    if let Some(blob) = blobs().find(turned) {
        let key = blob.key();
        return Err(format!("{key}: the annotation {SPILLED} is kithd's: leave it as it is"));
    }
    let new = |resource: &&kith_api::Resource| resource.kind == "Blob" && store.get(&resource.key()).is_none();
    match resources.iter().find(new) {
        Some(blob) => Err(format!(
            "{}: a Blob is made by putting its bytes: kith blob put FILE",
            blob.key()
        )),
        None => Ok(()),
    }
}

/// A Package's file of this many bytes or more is kept as a blob, not as text in the store.
const SPILL_MIN: usize = 64 << 10;
/// The namespace the blobs of Packages' files are in (a Package is in none).
const SYSTEM: &str = "kith-system";
/// Marks a Blob [`spill`] made: the ones [`sweep`] takes away.
const SPILLED: &str = "kith.dev/spilled";
/// How long the other voters get to take the files of a Package before its entry is made.
const HANDED: Duration = Duration::from_secs(5);
/// Held for reading while a Package that names blobs goes into the log, and alone by [`sweep`], which
/// takes away no blob a Package on its way names, and by [`put`] in [`SYSTEM`].
static SPILLING: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

/// The blob a Package's file is kept as, where one stands for its text.
pub(crate) fn reference(text: &str) -> Option<&str> {
    kith_packages::artifact::kept(text).filter(|name| named(name))
}

/// Is there a Blob `name` that [`spill`] made? What a Package names is read from no other.
fn spilled(store: &kith_api::store::Store, name: &str) -> bool {
    let blob = store.get(&format!("Blob/{SYSTEM}/{name}"));
    blob.is_some_and(|blob| blob.metadata.annotations.contains_key(SPILLED))
}

/// The Package that keeps a file as the Blob `key`, in a revision of it kept here.
fn kept_for(store: &kith_api::store::Store, key: &str) -> Option<String> {
    let name = key.strip_prefix("Blob/")?.strip_prefix(SYSTEM)?.strip_prefix('/')?;
    let names = |package: &&kith_api::Resource| {
        let mut kept = store.history(&package.key()).into_iter().flatten();
        kept.any(|was| references(&was.resource).any(|(_, kept)| kept == name))
    };
    if !spilled(store, name) {
        return None;
    }
    store.list(Some("Package")).find(names).map(kith_api::Resource::key)
}

/// May the Blob `key` be deleted? Not one that holds a Package's file: that goes with the Package.
pub fn deletable(store: &kith_api::store::Store, key: &str) -> Result<(), String> {
    match kept_for(store, key) {
        Some(package) => Err(format!(
            "{key} holds a file of {package}, in a revision of it kept here: it goes once none is"
        )),
        None => Ok(()),
    }
}

/// The files of a Package, by path.
fn files(package: &kith_api::Resource) -> impl Iterator<Item = (&String, &str)> {
    let files = (package.kind == "Package").then(|| package.spec["files"].as_object());
    let files = files.flatten().into_iter().flatten();
    files.filter_map(|(path, text)| Some((path, text.as_str()?)))
}

/// The files `package` keeps as blobs: the path of each, and its blob.
fn references(package: &kith_api::Resource) -> impl Iterator<Item = (&String, &str)> {
    files(package).filter_map(|(path, text)| Some((path, reference(text)?)))
}

/// Has `package` a file that [`spill`] makes a blob of? Not one its owner (a Source, a Release)
/// compares with what is here on every pass: it would find it changed each time.
fn spills(package: &kith_api::Resource) -> bool {
    crate::releases::owner(package).is_none() && files(package).any(|(_, text)| text.len() >= SPILL_MIN)
}

/// A Package names no blob but those its own kept revisions name (one applied as `kith get` gave it,
/// or gone back to): whoever could name any other would read through a render what they may not.
pub fn references_kept(store: &kith_api::store::Store, resources: &[kith_api::Resource]) -> Result<(), String> {
    for package in resources {
        let kept = || store.history(&package.key()).into_iter().flatten();
        let own = |name: &str| kept().any(|was| references(&was.resource).any(|(_, kept)| kept == name));
        if let Some((path, name)) = references(package).find(|(_, name)| !own(name)) {
            return Err(format!(
                "{}: {path} names the blob {name}, which no revision of it kept here does: push the file's text",
                package.key()
            ));
        }
    }
    Ok(())
}

/// What [`spill`] did to a command: to be held until the command is applied.
#[derive(Default)]
pub(crate) struct Spilled {
    /// The keys of the Blobs it added, which the writer did not send.
    added: BTreeSet<String>,
    _held: Option<tokio::sync::RwLockReadGuard<'static, ()>>,
}

impl Spilled {
    /// What the writer is told: what was done, without the Blobs added.
    pub(crate) fn told(&self, mut done: kith_store::Done) -> kith_store::Done {
        if let kith_store::Done::Changes(changes) = &mut done {
            changes.retain(|change| !self.added.contains(&change.after.key()));
        }
        done
    }
}

/// `command` as the leader puts it in the log: each big file of a Package it applies becomes a blob
/// on this node, with the name of it in its place and the Blob in the same entry, so that neither is
/// ever there without the other. The entry is made once a majority of the voters has the file
/// ([`handed`]), as a majority has every other write that was answered. As it came on a node that does
/// not lead (which sends on what it was given), and also
///
/// - an entry somebody signed: every node holds it to what was signed;
/// - a Package with an owner ([`spills`]);
/// - a file whose Blob a user put here, who may take it away;
/// - all of it, while no majority takes the files;
/// - all of it, until every member reads a file kept so ([`kith_store::FIELDS`]): an older one
///   that led would stop at it.
pub(crate) async fn spill(shared: &Shared, command: Command) -> Result<(Command, Spilled), String> {
    let touched = |package: &kith_api::Resource| spills(package) || references(package).next().is_some();
    let leads = {
        let metrics = shared.raft.metrics().borrow().clone();
        metrics.current_leader == Some(metrics.id)
    };
    let (mut resources, at) = match command {
        Command::Apply { resources, at } if leads && resources.iter().any(touched) => (resources, at),
        command => return Ok((command, Spilled::default())),
    };
    let held = SPILLING.read().await;
    let read_by_all = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        crate::own_writes::decided_at(&state.store, kith_store::FIELDS)
    };
    // Each file kept: its Package's place in `resources`, its path, and its blob's name and size.
    let mut kept: Vec<(usize, String, String, u64)> = Vec::new();
    if read_by_all {
        let dir = dir(shared);
        let written = tokio::task::spawn_blocking(move || {
            for (place, package) in resources.iter().enumerate().filter(|(_, package)| spills(package)) {
                for (path, text) in files(package).filter(|(_, text)| text.len() >= SPILL_MIN) {
                    let failed = |e: std::io::Error| format!("{}: {e}", dir.display());
                    let mut incoming = Incoming::new(&dir).map_err(failed)?;
                    incoming.write(text.as_bytes()).map_err(failed)?;
                    let (name, size) = incoming.keep(None)?;
                    kept.push((place, path.clone(), name, size));
                }
            }
            Ok::<_, String>((resources, kept))
        });
        (resources, kept) = written.await.map_err(|e| e.to_string())??;
        let names: BTreeSet<&str> = kept.iter().map(|(_, _, name, _)| name.as_str()).collect();
        if !handed(shared, &names).await {
            kept.clear();
        }
    }
    let copies = shared
        .raft
        .metrics()
        .borrow()
        .membership_config
        .membership()
        .voter_ids()
        .count()
        / 2
        + 1;
    let mut added = BTreeSet::new();
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let key = |name: &str| format!("Blob/{SYSTEM}/{name}");
    // (`references_kept` was asked before the sweep was held off: the last revision that named the
    // blob may have gone since, and the blob with it.)
    let mut named = resources.iter().flat_map(references);
    if let Some((path, name)) = named.find(|(_, name)| !spilled(&state.store, name)) {
        return Err(format!("{path}: the blob {name} is gone: push the file's text"));
    }
    drop(named);
    for (place, path, name, size) in kept {
        match state.store.get(&key(&name)) {
            Some(blob) if !blob.metadata.annotations.contains_key(SPILLED) => continue,
            None if added.insert(key(&name)) => {
                let blob = json!({
                    "apiVersion": "kith.dev/v1", "kind": "Blob",
                    "metadata": { "name": name, "namespace": SYSTEM, "annotations": { SPILLED: "true" } },
                    "spec": { "size": size, "copies": copies.max(COPIES) },
                });
                resources.push(kith_yaml::from_value(&blob).map_err(|e| e.to_string())?);
            }
            _ => {}
        }
        resources[place].spec["files"][&path] = kith_packages::artifact::kept_as(&name).into();
    }
    drop(state);
    let held = Some(held);
    Ok((Command::Apply { resources, at }, Spilled { added, _held: held }))
}

/// Give the files `names`, which are here, to the other voters: has a majority them then, this node
/// counted? (Of the old voters and of the new while the voters change.) One that holds more than its
/// share lets go of it once those that should hold it do, as of any blob.
async fn handed(shared: &Shared, names: &BTreeSet<&str>) -> bool {
    let metrics = shared.raft.metrics().borrow().clone();
    let membership = metrics.membership_config.membership();
    let mut have = BTreeSet::from([metrics.id]);
    let enough = |have: &BTreeSet<kith_store::NodeId>| {
        let of = |voters: &BTreeSet<_>| voters.intersection(have).count() > voters.len() / 2;
        membership.get_joint_config().iter().all(of)
    };
    let dir = dir(shared);
    let others = membership.voter_ids().filter(|id| *id != metrics.id);
    let mut giving: futures_util::stream::FuturesUnordered<_> = others
        .map(|id| {
            let (dir, address) = (&dir, membership.get_node(&id).map(|node| &node.addr));
            async move {
                let (client, _) = crate::raft::to_voter(shared, id).ok()?;
                for name in names {
                    let bytes = tokio::fs::read(dir.join(name)).await.ok()?;
                    let url = format!("https://{}/v1/blob-copy/{name}", address?);
                    let answer = client.put(url).body(bytes).send().await.ok()?;
                    answer.error_for_status().ok()?;
                }
                Some(id)
            }
        })
        .collect();
    let given = async {
        while !names.is_empty() && !enough(&have) {
            match giving.next().await {
                Some(gave) => have.extend(gave),
                None => return false,
            }
        }
        true
    };
    tokio::time::timeout(HANDED, given).await.unwrap_or(false)
}

/// `PUT /v1/blob-copy/NAME` (control nodes only): the bytes, kept here under their name. The leader
/// gives them so ([`handed`]); with no Blob after ten minutes they go as any file no Blob names.
pub async fn take(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath(name): UrlPath<String>,
    bytes: axum::body::Bytes,
) -> Response {
    let control = match &peer.subject {
        Some(crate::pki::Subject::Node(node, ..)) => {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            !crate::access::is_worker(&state.store, node)
        }
        _ => false,
    };
    if !control || !named(&name) {
        let why = "a control node gives another a blob, by its name";
        return (StatusCode::FORBIDDEN, why).into_response();
    }
    let dir = dir(&shared);
    let kept = tokio::task::spawn_blocking(move || {
        let mut incoming = Incoming::new(&dir).map_err(|e| e.to_string())?;
        incoming.write(&bytes).map_err(|e| e.to_string())?;
        incoming.keep(Some(&name)).map(drop)
    });
    match kept.await.map_err(|e| e.to_string()).and_then(|kept| kept) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(why) => (StatusCode::INTERNAL_SERVER_ERROR, why).into_response(),
    }
}

/// The Blobs [`spill`] made that no kept revision of a Package names any more.
fn unspent(store: &kith_api::store::Store) -> Vec<String> {
    let spilled = store.list(Some("Blob")).filter(|blob| {
        blob.metadata.namespace.as_deref() == Some(SYSTEM) && blob.metadata.annotations.contains_key(SPILLED)
    });
    let mut spilled: BTreeMap<&str, String> = spilled.map(|blob| (blob.metadata.name.as_str(), blob.key())).collect();
    if !spilled.is_empty() {
        for package in store.list(Some("Package")) {
            for was in store.history(&package.key()).into_iter().flatten() {
                for (_, name) in references(&was.resource) {
                    spilled.remove(name);
                }
            }
        }
    }
    spilled.into_values().collect()
}

/// Take away, on the leader, the Blobs of files that no kept revision of a Package names. Not under
/// `spec.signing: required`, where the log takes no node's word for it: they wait for signing to be
/// open again.
pub async fn sweep(shared: &Shared) {
    let unspent = || {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        match state.store.checking() && crate::access_sign::required(&state.store) {
            true => Vec::new(),
            false => unspent(&state.store),
        }
    };
    if unspent().is_empty() {
        return;
    }
    let _alone = SPILLING.write().await;
    // (A Package whose writer stopped waiting for a majority may still be on its way in the log.)
    let last = shared.raft.metrics().borrow().last_log_index;
    let wait = shared.raft.wait(Some(Duration::from_secs(10)));
    if wait
        .applied_index_at_least(last, "the writes before a sweep")
        .await
        .is_err()
    {
        return;
    }
    for key in unspent() {
        match shared.submit_node_here(Command::Delete { key: key.clone() }).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => eprintln!("kithd: blobs: removing {key}: {e}"),
        }
    }
}

/// `files` (a Package's text by path) with the text of each file that is kept as a blob, fetched
/// from a node that has it if this one does not.
pub(crate) async fn read_files(shared: &Shared, files: &mut BTreeMap<String, String>) -> Result<(), String> {
    for (path, text) in files {
        let Some(name) = reference(text) else { continue };
        let ours = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            spilled(&state.store, name)
        };
        let read = match ours {
            true => here(shared, &format!("Blob/{SYSTEM}/{name}")).await,
            false => Err(format!("{name} is no blob of a Package's file here")),
        };
        let read = match read {
            Ok(file) => tokio::fs::read_to_string(file).await.map_err(|e| e.to_string()),
            Err(why) => Err(why),
        };
        *text = read.map_err(|why| format!("{path} is kept as a blob that cannot be read: {why}"))?;
    }
    Ok(())
}

/// What the Blobs of one name ask for.
#[derive(Default, Debug, PartialEq)]
struct Want {
    copies: usize,
    /// (key, the nodes its status says hold it)
    keys: Vec<(String, BTreeSet<String>)>,
}

/// Every blob some Blob names. (A Blob whose name is none a blob can have asks nothing.)
fn wants(store: &kith_api::store::Store) -> BTreeMap<String, Want> {
    let mut wants: BTreeMap<String, Want> = BTreeMap::new();
    for blob in store.list(Some("Blob")).filter(|blob| named(&blob.metadata.name)) {
        let want = wants.entry(blob.metadata.name.clone()).or_default();
        let copies = blob.spec["copies"].as_u64().map_or(COPIES, |copies| copies as usize);
        want.copies = want.copies.max(copies);
        let says = blob.status.as_ref().and_then(|status| status["nodes"].as_array());
        let says = says.into_iter().flatten().filter_map(Value::as_str);
        want.keys.push((blob.key(), says.map(String::from).collect()));
    }
    wants
}

/// What a make of an Image or a Backup applies for one of its Blobs: the Blob to write, if any,
/// and why a raise of a Blob that is there was not made (the Blob is then used as it is).
pub(crate) struct Wanted {
    pub(crate) resource: Option<kith_api::Resource>,
    pub(crate) refused: Option<String>,
}

/// What a make of an Image or a Backup applies for its Blob `name` of `size` in `namespace`,
/// made by `who`, asking for `copies`: the Blob when there is none yet, and the Blob that is
/// there with its copies raised when this asks for more than it holds. Copies only go up (the
/// Blob keeps what a user or another maker set), and its mark and status stay as they are.
pub(crate) fn wanted(
    store: &kith_api::store::Store,
    node: &str,
    namespace: &str,
    name: &str,
    size: u64,
    who: &str,
    copies: Option<u32>,
) -> Result<Wanted, String> {
    if let Some(there) = store.get(&format!("Blob/{namespace}/{name}")) {
        // (An absent count asks for the default, as a Blob without one holds it.)
        let holds = there.spec["copies"].as_u64().unwrap_or(COPIES as u64);
        let asked = u64::from(copies.unwrap_or(COPIES as u32));
        if asked <= holds {
            return Ok(Wanted {
                resource: None,
                refused: None,
            });
        }
        // A Blob this node may not raise is used as it is, and the make says why.
        if let Some(why) = crate::worker::raise_refused(store, node, there, asked) {
            return Ok(Wanted {
                resource: None,
                refused: Some(format!("{name}: {why}")),
            });
        }
        let mut raised = there.clone();
        raised.spec["copies"] = asked.into();
        return Ok(Wanted {
            resource: Some(raised),
            refused: None,
        });
    }
    let mut spec = json!({ "size": size });
    if let Some(copies) = copies {
        spec["copies"] = copies.into();
    }
    let wanted = json!({
        "apiVersion": "kith.dev/v1", "kind": "Blob",
        "metadata": { "name": name, "namespace": namespace, "annotations": { MADE_BY: who } },
        "spec": spec,
    });
    let resource = kith_yaml::from_value(&wanted).map_err(|e| e.to_string())?;
    Ok(Wanted {
        resource: Some(resource),
        refused: None,
    })
}

/// The status message of a make whose Blobs keep fewer copies than it asked, for the reasons its
/// refused raises gave (`refused`); none where every raise was made or nothing was asked.
pub(crate) fn copies_message(refused: &[String]) -> Value {
    match refused.is_empty() {
        true => Value::Null,
        false => json!(format!(
            "some Blobs keep fewer copies than asked: {}",
            refused.join("; ")
        )),
    }
}

/// Writes the Blobs that `wanted` gives for a make, read from the store as it is now. A raise
/// carries the revision it was read at, so a change to the Blob since then is a conflict: then
/// it is read again, once, and written again (a second conflict is the answer). Returns why each
/// raise was not made, for the make to say.
pub(crate) async fn write_wanted(
    shared: &Shared,
    wanted: impl Fn(&kith_api::store::Store) -> Result<Vec<Wanted>, String>,
) -> Result<Vec<String>, String> {
    let mut read_again = false;
    loop {
        let (resources, refused) = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            let wanted = wanted(&state.store)?;
            let refused: Vec<String> = wanted.iter().filter_map(|w| w.refused.clone()).collect();
            let resources: Vec<kith_api::Resource> = wanted.into_iter().filter_map(|w| w.resource).collect();
            (resources, refused)
        };
        if resources.is_empty() {
            return Ok(refused);
        }
        let at = kith_api::store::now();
        let applied = crate::raft::as_node(shared.write(Command::Apply { resources, at })).await;
        match applied {
            Ok(_) => return Ok(refused),
            Err(Error::Conflict(_)) if !read_again => read_again = true,
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// What `me`, holding `have`, does this round: (fetch NAME from one of NODES, remove NAME).
fn plan(
    wants: &BTreeMap<String, Want>,
    have: &BTreeSet<String>,
    me: &str,
    live: &[&str],
) -> (Vec<(String, Vec<String>)>, Vec<String>) {
    let (mut fetch, mut remove) = (Vec::new(), Vec::new());
    for (name, want) in wants {
        let should = holders(name, live, want.copies);
        let say = |node: &str| want.keys.iter().all(|(_, says)| says.contains(node));
        let said: BTreeSet<&String> = want.keys.iter().flat_map(|(_, says)| says).collect();
        match (have.contains(name), should.contains(&me)) {
            (false, true) => {
                let from: Vec<String> = said.into_iter().filter(|node| *node != me).cloned().collect();
                if !from.is_empty() {
                    fetch.push((name.clone(), from));
                }
            }
            // (Not while one that should hold it has yet to say it does.)
            (true, false) if should.iter().all(|node| say(node)) => remove.push(name.clone()),
            _ => {}
        }
    }
    (fetch, remove)
}

/// The blobs in `dir`, and the files there no blob would be called, each with its age.
fn held(dir: &Path) -> (BTreeSet<String>, Vec<(PathBuf, Duration)>) {
    let (mut blobs, mut others) = (BTreeSet::new(), Vec::new());
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let changed = entry.metadata().and_then(|file| file.modified()).ok();
        let age = changed.and_then(|at| SystemTime::now().duration_since(at).ok());
        let age = age.unwrap_or_default();
        if named(&name) {
            blobs.insert(name);
        } else {
            others.push((entry.path(), age));
        }
    }
    (blobs, others)
}

/// Keep at most one read in flight. A slow disk must not delay the other copies or their reports.
#[derive(Default)]
struct Scrub {
    last: Option<String>,
    resume: Option<Instant>,
    checking: tokio::task::JoinSet<(String, std::io::Result<Option<BadCopy>>)>,
}

impl Scrub {
    /// Walk the existing sorted names, then rest for a day. A restart begins a fresh pass.
    fn next<'a>(&mut self, have: &'a BTreeSet<String>, now: Instant) -> Option<&'a str> {
        use std::ops::Bound::{Excluded, Unbounded};
        if self.resume.is_some_and(|until| now < until) || have.is_empty() {
            return None;
        }
        let next = match &self.last {
            Some(last) => have.range::<String, _>((Excluded(last), Unbounded)).next(),
            None => have.first(),
        };
        if next.is_none() || next == have.last() {
            self.last = None;
            self.resume = Some(now + Duration::from_secs(86400));
        } else {
            self.last = next.cloned();
        }
        next.map(String::as_str)
    }

    fn tick(&mut self, dir: &Path, have: &mut BTreeSet<String>, now: Instant) -> std::io::Result<()> {
        if let Some(checked) = self.checking.try_join_next() {
            let (name, bad) = checked.map_err(std::io::Error::other)?;
            if let Some(bad) = bad?
                && remove_spoiled(&dir.join(&name), bad)?
            {
                have.remove(&name);
            }
        }
        if self.checking.is_empty()
            && let Some(name) = self.next(have, now)
        {
            let (path, name) = (dir.join(name), name.to_owned());
            self.checking.spawn_blocking(move || {
                let result = spoiled(&path, &name);
                (name, result)
            });
        }
        Ok(())
    }
}

/// Keep the descriptor until the next round so its inode number cannot be reused.
struct BadCopy {
    file: std::fs::File,
    before: std::fs::Metadata,
}

fn spoiled(path: &Path, name: &str) -> std::io::Result<Option<BadCopy>> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::File::options()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(std::io::Error::other("expected a regular blob file"));
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(&mut file)?;
    let bad = &hasher.finalize().to_hex()[..62] != name;
    Ok(bad.then_some(BadCopy { file, before }))
}

/// The names of the blobs: taken by [`Incoming::keep`]'s rename over a name and by [`remove_spoiled`]'s
/// check and removal, so a copy kept over a rotted one is not the file that is removed (the check and
/// the removal are two steps).
static NAMES: Mutex<()> = Mutex::new(());

/// Only the replication loop removes named files. If another copy took its place, leave it alone.
fn remove_spoiled(path: &Path, bad: BadCopy) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let _names = NAMES.lock().unwrap_or_else(PoisonError::into_inner);
    let current = std::fs::symlink_metadata(path)?;
    let checked = bad.file.metadata()?;
    if current.dev() != checked.dev()
        || current.ino() != checked.ino()
        || checked.len() != bad.before.len()
        || checked.modified()? != bad.before.modified()?
    {
        return Ok(false);
    }
    std::fs::remove_file(path)?;
    Ok(true)
}

/// What a copy comes to, once it has ended, as its callers see it.
type Answer = watch::Receiver<Option<Result<(), String>>>;

/// The copies being made, by the file each makes. A caller that asks for a blob while it is
/// copied waits for that copy; its entry goes when the copy ends, however it ends.
static COPYING: Mutex<BTreeMap<PathBuf, Answer>> = Mutex::new(BTreeMap::new());

/// How many copies are being made into `dir` now, whoever asked for them.
fn being_made(dir: &Path) -> usize {
    let copying = COPYING.lock().unwrap_or_else(PoisonError::into_inner);
    copying.keys().filter(|path| path.parent() == Some(dir)).count()
}

/// Takes a copy off COPYING when the copy ends (a panic too).
struct Copying(PathBuf);

impl Drop for Copying {
    fn drop(&mut self) {
        COPYING.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.0);
    }
}

/// `name` into `dir`, from the first of `from` (node, address) that gives it. The copy runs in
/// a task of its own: it goes on, and is kept, when the caller that asked is gone; a caller
/// that asks while it runs waits for that one copy and makes none.
async fn copied(client: &reqwest::Client, dir: &Path, name: &str, from: Vec<(String, Contact)>) -> Result<(), String> {
    let path = dir.join(name);
    let mut answers = {
        let mut copying = COPYING.lock().unwrap_or_else(PoisonError::into_inner);
        match copying.get(&path).cloned() {
            Some(answers) => answers,
            None if path.exists() => return Ok(()),
            None => {
                let (tell, answers) = watch::channel(None);
                copying.insert(path.clone(), answers.clone());
                // (Made here, not in the task: a task that is never polled still takes its entry off.)
                let entry = Copying(path.clone());
                tokio::spawn(copying_task(
                    client.clone(),
                    dir.to_path_buf(),
                    name.to_string(),
                    from,
                    tell,
                    entry,
                ));
                answers
            }
        }
    };
    let answer = answers.wait_for(Option::is_some).await.map(|answer| (*answer).clone());
    match answer {
        Ok(Some(answer)) => answer,
        _ => Err(format!("the copy of blob {name} ended with no answer")),
    }
}

/// The copy `copied` waits on: from each of `from` in turn until one gives the blob, and then
/// whoever waits is told how it came to.
async fn copying_task(
    client: reqwest::Client,
    dir: PathBuf,
    name: String,
    from: Vec<(String, Contact)>,
    tell: watch::Sender<Option<Result<(), String>>>,
    copying: Copying,
) {
    // (QUIET bounds each chunk, and RATE_FLOOR the copy's pace: a source that trickles bytes gives its
    // slot up. A caller that finds the copy under way waits on it, and its own `from` is not asked.)
    let mut answer = Err(format!("no node says it holds blob {name}"));
    for (node, address) in from {
        answer = fetch(&client, &address, &name, &dir)
            .await
            .map_err(|e| format!("blob {name} was not copied from node {node}: {e}"));
        if answer.is_ok() {
            break;
        }
    }
    // (Off the map before anyone is told: a caller after this finds the file, or copies again.)
    drop(copying);
    // (A failure nobody waits for, because its caller went, is said here, or it leaves no trace.)
    if let (Err(e), 0) = (&answer, tell.receiver_count()) {
        eprintln!("kithd: {e}");
    }
    tell.send_replace(Some(answer));
}

#[derive(Clone)]
struct Contact {
    address: String,
    lan: Option<String>,
}

impl Contact {
    fn of(node: &kith_api::Resource) -> Option<Self> {
        Some(Self {
            address: node.status.as_ref()?["address"].as_str()?.to_owned(),
            lan: crate::view::lan_fallback(node).map(str::to_owned),
        })
    }
}

/// Both addresses belong to the same holder. Use the same client (including
/// its peer pin for streaming) and retry only when the connection failed.
async fn request(
    client: &reqwest::Client,
    address: &str,
    lan: Option<&str>,
    name: &str,
) -> reqwest::Result<reqwest::Response> {
    let send = |at: &str| client.get(format!("https://{at}/v1/blob-copy/{name}")).send();
    match (send(address).await, lan) {
        (Err(e), Some(other)) if e.is_connect() => send(other).await,
        (answer, _) => answer,
    }
}

fn holder_addresses(store: &kith_api::store::Store) -> BTreeMap<String, Contact> {
    let holders = store
        .list(Some("Node"))
        .filter_map(|node| Some((node.metadata.name.clone(), Contact::of(node)?)));
    crate::resource_index(holders)
}

/// `name` from the node at `address`, into `dir` under its name if its bytes are its.
async fn fetch(client: &reqwest::Client, contact: &Contact, name: &str, dir: &Path) -> Result<(), String> {
    // (A node that stops answering halfway must not hold up every other blob.)
    let slow = |_| format!("nothing came for {} s", QUIET.as_secs());
    let asked = request(client, &contact.address, contact.lan.as_deref(), name);
    let asked = tokio::time::timeout(QUIET, asked).await.map_err(slow)?;
    let mut answer = asked
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| e.to_string())?;
    let mut incoming = Incoming::new(dir).map_err(|e| e.to_string())?;
    let mut pace = Pace::new(tokio::time::Instant::now());
    let mut got = 0u64;
    // (Whether it is too slow is asked of a copy that has more to come: one whose bytes are all here
    // is not thrown away for how long they took.)
    let mut fast: Result<(), String> = Ok(());
    loop {
        let chunk = tokio::time::timeout(QUIET, answer.chunk()).await.map_err(slow)?;
        let Some(chunk) = chunk.map_err(|e| e.to_string())? else {
            break;
        };
        fast?;
        incoming.write(&chunk).map_err(|e| e.to_string())?;
        got += chunk.len() as u64;
        pace.sharing(being_made(dir));
        fast = pace.check(tokio::time::Instant::now(), got);
    }
    incoming.keep(Some(name)).map(drop)
}

/// Starts the copy of blob `name` as a task of `copies`, from the nodes of `from` that have an
/// address. Each still shares its in-flight copy with other readers; a bad source ends only its
/// own task, and the rounds go on.
fn start_copy(
    copies: &mut tokio::task::JoinSet<Result<(), String>>,
    client: &reqwest::Client,
    dir: &Path,
    addresses: &BTreeMap<String, Contact>,
    name: String,
    from: Vec<String>,
) -> tokio::task::Id {
    let from: Vec<(String, Contact)> = from
        .into_iter()
        .filter_map(|node| {
            let contact = addresses.get(&node)?.clone();
            Some((node, contact))
        })
        .collect();
    let (client, dir) = (client.clone(), dir.to_path_buf());
    copies
        .spawn(async move {
            if from.is_empty() {
                return Ok(());
            }
            copied(&client, &dir, &name, from).await
        })
        .id()
}

/// A copy's end: the blob copied, or why it was not.
type CopyEnd = Result<(), String>;

/// The blob copies a node runs, shared by `run` and the tests. At most `FETCHES` at once, each name
/// once. A round gives the list of what it wants (in name order) and the slots take names from it as
/// they free: the first name after the last one started, wrapping round. A name whose copy has ended
/// (failed, or copied, or found already held) is not started again until the next round: a dead source
/// is tried once per round, and a copy that is quick cannot make the round spin, nor keep the names
/// behind it from their slots.
#[derive(Default)]
struct Copies {
    tasks: tokio::task::JoinSet<CopyEnd>,
    flying: BTreeMap<tokio::task::Id, String>,
    list: Vec<(String, Vec<String>)>,
    last: Option<String>,
    done: BTreeSet<String>,
    /// Why each name that is still wanted was last not copied, and what of that no round has said yet.
    failed: BTreeMap<String, String>,
    unsaid: Vec<String>,
}

impl Copies {
    /// Takes a round's list, and forgets which names ended in the last round. Starts nothing.
    fn set_round(&mut self, list: Vec<(String, Vec<String>)>) {
        self.list = list;
        self.done.clear();
    }

    /// Forgets the failures of the names that are not `missing` here any more. (A name can be missing and
    /// not be in a round's list, while none of its holders can be asked: its failure is not new after.)
    fn forget_but(&mut self, missing: impl Fn(&str) -> bool) {
        self.failed.retain(|name, _| missing(name));
    }

    /// The failures since this was last asked, as one line. One that goes on is said once, until its
    /// blob is copied or no longer wanted; another blob's copy ending well takes none of them away.
    fn news(&mut self) -> Option<String> {
        let unsaid = std::mem::take(&mut self.unsaid);
        let first = unsaid.first()?;
        Some(match unsaid.len() - 1 {
            0 => first.clone(),
            more => format!("{first} (and {more} more blobs were not copied)"),
        })
    }

    /// Takes a round's list, and starts what the free slots allow (the tests read a round whole; `run`
    /// calls `set_round` and `start_copies`).
    #[cfg(test)]
    fn round(
        &mut self,
        list: Vec<(String, Vec<String>)>,
        start: &mut impl FnMut(&mut tokio::task::JoinSet<CopyEnd>, String, Vec<String>) -> tokio::task::Id,
    ) {
        self.set_round(list);
        self.refill(start);
    }

    /// Starts the names of the list that the free slots allow, from the first after the last one started.
    fn refill(
        &mut self,
        start: &mut impl FnMut(&mut tokio::task::JoinSet<CopyEnd>, String, Vec<String>) -> tokio::task::Id,
    ) {
        // (The list is in name order, so the first name after the last one started is found by search.)
        let n = self.list.len();
        let from = match &self.last {
            Some(last) => self.list.partition_point(|(name, _)| name <= last),
            None => 0,
        };
        for index in (from..n).chain(0..from) {
            if self.flying.len() >= FETCHES {
                break;
            }
            let (name, holders) = &self.list[index];
            if self.done.contains(name) || self.flying.values().any(|copying| copying == name) {
                continue;
            }
            let id = start(&mut self.tasks, name.clone(), holders.clone());
            self.flying.insert(id, name.clone());
            self.last = Some(name.clone());
        }
    }

    /// Takes an ended copy off the slots, and says why it failed, if it did.
    fn ended(&mut self, ended: Result<(tokio::task::Id, CopyEnd), tokio::task::JoinError>) -> Option<String> {
        let (name, why) = match ended {
            Ok((id, answer)) => (self.flying.remove(&id), answer.err()),
            Err(e) => (self.flying.remove(&e.id()), Some(e.to_string())),
        };
        if let Some(name) = name {
            match &why {
                None => {
                    self.failed.remove(&name);
                }
                Some(why) => {
                    // (Without its numbers: how far a slow copy got is another each time.)
                    let reason: String = why.chars().filter(|c| !c.is_ascii_digit()).collect();
                    if self.failed.get(&name) != Some(&reason) {
                        self.failed.insert(name.clone(), reason);
                        self.unsaid.push(why.clone());
                    }
                }
            }
            self.done.insert(name);
        }
        why
    }
}

/// Runs one round's copies to their end, through `Copies`, and says the last error: the tests read a
/// round's copies whole. `run` takes them as they end, across rounds.
#[cfg(test)]
async fn fetch_many(
    client: &reqwest::Client,
    dir: &Path,
    addresses: &BTreeMap<String, Contact>,
    fetches: Vec<(String, Vec<String>)>,
) -> String {
    let mut copies = Copies::default();
    let mut start =
        |tasks: &mut tokio::task::JoinSet<CopyEnd>, name, from| start_copy(tasks, client, dir, addresses, name, from);
    let mut saying = String::new();
    copies.round(fetches, &mut start);
    while let Some(ended) = copies.tasks.join_next_with_id().await {
        if let Some(why) = copies.ended(ended) {
            saying = why;
        }
        copies.refill(&mut start);
    }
    saying
}

/// Starts the copies that the free slots of `copies` allow, from this node's client; none in agent
/// mode, which has no cluster to copy from.
fn start_copies(copies: &mut Copies, shared: &Shared, dir: &Path, peers: &BTreeMap<String, Contact>) {
    if let Some(cluster) = &shared.cluster {
        copies.refill(&mut |tasks, name, from| start_copy(tasks, &cluster.client, dir, peers, name, from));
    }
}

/// The fetches with the holders that are `silent` taken out; a fetch with none left is not made.
fn without_silent(fetches: Vec<(String, Vec<String>)>, silent: &[&str]) -> Vec<(String, Vec<String>)> {
    asked_of(fetches, |node| !silent.contains(&node))
}

/// The fetches with only the holders that `may` be asked; a fetch with none left is not made.
fn asked_of(fetches: Vec<(String, Vec<String>)>, may: impl Fn(&str) -> bool) -> Vec<(String, Vec<String>)> {
    fetches
        .into_iter()
        .filter_map(|(name, from)| {
            let from: Vec<String> = from.into_iter().filter(|node| may(node)).collect();
            (!from.is_empty()).then_some((name, from))
        })
        .collect()
}

/// The least the copies of a node may move together: `RATE_FLOOR` bytes a second, measured over each
/// `RATE_WINDOW`. They share the node's line, so each is held to its part of it, by how many were being
/// made at once in the window; one that moves less is given up. So a copy over a slow line takes as
/// long as it takes and finishes (a 60 GB blob over 20 Mbit/s moves about 750 MB a window), three over
/// a line hardly faster than the floor do too, and a source that trickles bytes gives up its slot.
const RATE_FLOOR: u64 = 64 << 10;
const RATE_WINDOW: Duration = Duration::from_secs(300);

/// Measures a copy's bytes window by window, against its part of `RATE_FLOOR`.
struct Pace {
    since: tokio::time::Instant,
    at: u64,
    /// The most copies that shared the line at once in this window, this one among them.
    among: u64,
}

impl Pace {
    fn new(now: tokio::time::Instant) -> Pace {
        Pace {
            since: now,
            at: 0,
            among: 1,
        }
    }

    /// `copies` are being made now, this one among them.
    fn sharing(&mut self, copies: usize) {
        self.among = self.among.max(copies as u64);
    }

    /// With `got` bytes of the copy by `now`: an error if the window that has ended moved less than the
    /// copy's part of the floor, and otherwise the next window starts here.
    fn check(&mut self, now: tokio::time::Instant, got: u64) -> Result<(), String> {
        if now.duration_since(self.since) < RATE_WINDOW {
            return Ok(());
        }
        let moved = got - self.at;
        let floor = RATE_FLOOR / self.among;
        if moved < floor * RATE_WINDOW.as_secs() {
            return Err(format!(
                "moved {moved} bytes in {} s, under {floor} bytes a second (copies at once: {})",
                RATE_WINDOW.as_secs(),
                self.among
            ));
        }
        *self = Pace {
            at: got,
            ..Pace::new(now)
        };
        Ok(())
    }
}

/// What the loop of `run` waits for.
enum Wake {
    /// The round is due.
    Round,
    /// A copy ended.
    Ended(Result<(tokio::task::Id, CopyEnd), tokio::task::JoinError>),
    /// The node stops.
    Stopped,
}

/// Waits until the round is due at `round_at`, a copy ends, or the node stops. A copy ending does not
/// move the round: a run of short copies must not hold back the status, the scrub and the removals.
async fn wake(copies: &mut Copies, round_at: tokio::time::Instant, stopping: &mut watch::Receiver<bool>) -> Wake {
    tokio::select! {
        _ = tokio::time::sleep_until(round_at) => Wake::Round,
        Some(ended) = copies.tasks.join_next_with_id(), if !copies.tasks.is_empty() => Wake::Ended(ended),
        _ = stopping.changed() => Wake::Stopped,
    }
}

/// When the next round is due: `ROUND` after the last one began, so two begin at least that far apart;
/// one that took longer (its write waited for a leader, say) is followed by a whole `ROUND` of pause.
struct Rounds {
    due: tokio::time::Instant,
    /// A round was given out, and what it did is over when the next wait begins.
    ran: bool,
}

impl Rounds {
    fn new() -> Rounds {
        Rounds {
            due: tokio::time::Instant::now() + ROUND,
            ran: false,
        }
    }

    async fn wake(&mut self, copies: &mut Copies, stopping: &mut watch::Receiver<bool>) -> Wake {
        let now = tokio::time::Instant::now();
        // (Only after a round: a copy that ended when the round was due does not put it off.)
        if std::mem::take(&mut self.ran) && self.due <= now {
            self.due = now + ROUND;
        }
        let woken = wake(copies, self.due, stopping).await;
        if matches!(woken, Wake::Round) {
            self.due = tokio::time::Instant::now() + ROUND;
            self.ran = true;
        }
        woken
    }
}

/// Keeps what this node should hold, lets go of what it need not, and says which it has.
pub async fn run(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    let (dir, me) = (dir(&shared), shared.members.me().to_string());
    let mut said = String::new();
    let mut scrub = Scrub::default();
    // The blobs a Blob has named since this kithd started.
    let mut named_once: BTreeSet<String> = BTreeSet::new();
    // The copies in flight, kept across rounds (see `Copies`). The holders of the round's list, for
    // a slot that frees between rounds.
    let mut copies = Copies::default();
    let mut peers: BTreeMap<String, Contact> = BTreeMap::new();
    // (Copies ending do not move the next round.)
    let mut rounds = Rounds::new();
    loop {
        match rounds.wake(&mut copies, &mut stopping).await {
            Wake::Stopped => return,
            // (A slot is refilled as soon as its copy ends, not once per round.)
            Wake::Ended(ended) => {
                copies.ended(ended);
                start_copies(&mut copies, &shared, &dir, &peers);
                continue;
            }
            Wake::Round => {}
        }
        // (A copy still going says nothing yet, and does not hold the round: what this node holds is
        // said at each round meanwhile.)
        if let Some(news) = copies.news() {
            eprintln!("kithd: {news}");
        }
        let (wants, addresses, workers) = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            let addresses = holder_addresses(&state.store);
            // A worker is never one that should hold a blob: no node lets go of its copy on
            // a worker's word, and a worker keeps one only as long as it uses it.
            let workers: BTreeSet<String> = addresses
                .keys()
                .chain([&me])
                .filter(|node| crate::access::is_worker(&state.store, node))
                .cloned()
                .collect();
            (wants(&state.store), addresses, workers)
        };
        let (mut have, others) = held(&dir);
        let now = Instant::now();
        if let Err(e) = scrub.tick(&dir, &mut have, now)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("kithd: checking a stored blob: {e}");
        }
        copies.forget_but(|name| wants.contains_key(name) && !have.contains(name));
        if wants.is_empty() && have.is_empty() && others.is_empty() {
            // (Nothing is wanted: the copies still in flight are not refilled from a list no Blob names.)
            copies.set_round(Vec::new());
            continue;
        }
        let here = |node: &&str| shared.members.lost_for(node, now).is_some_and(|gone| gone < AWAY);
        let mut live: Vec<&str> = addresses.keys().map(String::as_str).filter(here).collect();
        if !live.contains(&me.as_str()) {
            live.push(&me);
        }
        live.retain(|node| !workers.contains(*node));
        let (fetches, removes) = plan(&wants, &have, &me, &live);
        // (Holders heard from and silent for AWAY are not asked: each costs a failed call a round.)
        let silent: Vec<&str> = addresses
            .keys()
            .map(String::as_str)
            .filter(|node: &&str| shared.members.lost_for(node, now).is_some_and(|gone| gone >= AWAY))
            .collect();
        // (Nor one with no address known: a copy nobody was asked for would end as if it had been made.)
        let fetches = asked_of(without_silent(fetches, &silent), |node| addresses.contains_key(node));
        // (Let go of at once: what the nodes said of themselves is as fresh as it gets.)
        for name in removes {
            let _ = std::fs::remove_file(dir.join(name));
        }
        let mut saying = String::new();
        if shared.cluster.is_some() {
            peers = addresses.clone();
            copies.set_round(fetches);
            start_copies(&mut copies, &shared, &dir, &peers);
        }
        // Read again, and nothing awaited from here to the removals: a Blob put while this
        // node was fetching is seen, and so is what the others said meanwhile.
        let wants = self::wants(&shared.store.lock().expect("a handler panicked holding the store").store);
        let older = |path: &Path, than: Duration| {
            let age = std::fs::metadata(path).and_then(|file| file.modified()).ok();
            let age = age.and_then(|at| SystemTime::now().duration_since(at).ok());
            age.is_some_and(|age| age > than)
        };
        let (have, others) = held(&dir);
        // A file whose last Blob went is let go of now, and not kept for whoever still knows
        // its name; one no Blob has named yet waits (its Blob may be on its way), and so
        // does one written a moment ago (the same bytes put again).
        let unnamed = have.iter().filter(|name| !wants.contains_key(*name));
        let unnamed = unnamed.map(|name| (dir.join(name), if named_once.contains(name) { QUIET } else { UNNAMED }));
        for (path, wait) in unnamed.chain(others.into_iter().map(|(path, _)| (path, UNNAMED))) {
            if older(&path, wait) {
                let _ = std::fs::remove_file(path);
            }
        }
        let (have, _) = held(&dir);
        named_once.retain(|name| have.contains(name));
        named_once.extend(wants.keys().cloned());
        // ponytail: each node writes the whole list with itself in or out; two that write
        // at once lose one of the two, which its node puts right the next round.
        let mut statuses = Vec::new();
        for (name, want) in &wants {
            for (key, says) in &want.keys {
                if says.contains(&me) != have.contains(name) {
                    let mut nodes = says.clone();
                    if !nodes.remove(&me) {
                        nodes.insert(me.clone());
                    }
                    let fields = json!({ "nodes": nodes });
                    statuses.push((key.clone(), fields.as_object().expect("an object").clone()));
                }
            }
        }
        if !statuses.is_empty()
            && let Err(e) = shared.submit(Command::Patch { statuses }).await
        {
            saying = format!("which blobs this node holds was not said: {e}");
        }
        if saying != said {
            if !saying.is_empty() {
                eprintln!("kithd: {saying}");
            }
            said = saying;
        }
    }
}

/// The file as a reply that says how long it is (the CLI reads no chunked replies).
fn file_reply(path: &Path) -> std::io::Result<Response> {
    let file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    Ok(([(header::CONTENT_LENGTH, size)], Body::from_stream(chunks(file))).into_response())
}

/// A file a piece at a time, each read on the blocking pool: a slow disk or a pipe holds a
/// blocking thread, never the async one.
pub fn chunks(file: std::fs::File) -> impl futures_util::Stream<Item = std::io::Result<Vec<u8>>> + Send + 'static {
    futures_util::stream::unfold(Some(file), |file| async move {
        let mut file = file?;
        let read = tokio::task::spawn_blocking(move || {
            let mut chunk = vec![0; 64 << 10];
            let read = file.read(&mut chunk).map(|n| {
                chunk.truncate(n);
                chunk
            });
            (file, read)
        });
        match read.await {
            Ok((_, Ok(chunk))) if chunk.is_empty() => None,
            Ok((file, Ok(chunk))) => Some((Ok(chunk), Some(file))),
            Ok((file, Err(e))) => Some((Err(e), Some(file))),
            // (The read's task panicked: the file went with it.)
            Err(e) => Some((Err(std::io::Error::other(e)), None)),
        }
    })
}

/// The file of the blob the Blob `key` names, on this node: fetched from a node that says
/// it holds it if it is not here.
pub async fn here(shared: &Shared, key: &str) -> Result<PathBuf, String> {
    let name = key.rsplit('/').next().unwrap_or_default();
    let (dir, me) = (dir(shared), shared.members.me());
    let from: Vec<(String, Contact)> = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let blob = state
            .store
            .get(key)
            .filter(|_| named(name))
            .ok_or(format!("{key} is not there"))?;
        let nodes = blob.status.as_ref().and_then(|status| status["nodes"].as_array());
        let nodes = nodes.into_iter().flatten().filter_map(Value::as_str);
        let address = |node: &str| {
            let there = state.store.get(&format!("Node/{node}"))?;
            Some((node.to_string(), Contact::of(there)?))
        };
        nodes.filter(|node| *node != me).filter_map(address).collect()
    };
    let path = dir.join(name);
    if path.exists() {
        return Ok(path);
    }
    // (Nobody to ask: no copy is made, so no caller joins one that cannot succeed.)
    let Some(cluster) = shared.cluster.as_ref().filter(|_| !from.is_empty()) else {
        return Err(format!("no node says it holds blob {name}"));
    };
    copied(&cluster.client, &dir, name, from).await.map(|()| path)
}

fn io(what: String) -> ApiError {
    ApiError::Store(Error::Io(what))
}

#[derive(serde::Deserialize)]
pub struct Put {
    namespace: Option<String>,
    copies: Option<u32>,
}

/// `PUT /v1/blobs`: the body is kept under its name, and a Blob says it is wanted.
pub async fn put(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Query(put): Query<Put>,
    body: Body,
) -> Result<Json<Value>, ApiError> {
    let namespace = put.namespace.unwrap_or_else(|| "default".into());
    permit(&shared, &caller, Verb::Apply, |_| {
        vec![("Blob".into(), Some(namespace.clone()))]
    })?;
    let quota = shared
        .store
        .lock()
        .expect("reading namespace quota")
        .store
        .blob_quota(&namespace)
        .map_err(ApiError::Store)?;
    let mut incoming = Incoming::new(&dir(&shared)).map_err(|e| io(format!("the blob store: {e}")))?;
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|e| ApiError::Store(Error::Invalid(format!("the upload ended early: {e}"))))?;
        if let Some(limit) = &quota {
            limit
                .check_stream(&namespace, incoming.size.saturating_add(chunk.len() as u64))
                .map_err(ApiError::Store)?;
        }
        incoming.write(&chunk).map_err(|e| io(format!("the blob store: {e}")))?;
    }
    // Before publishing a file, disambiguate a possible repeat by its digest.
    // A concurrent upload can still win the space. Store::plan makes the final call.
    if let Some(limit) = &quota
        && let Err(full) = limit.check_new(&namespace, incoming.size)
    {
        let key = format!("Blob/{namespace}/{}", incoming.name());
        if shared
            .store
            .lock()
            .expect("checking a repeated blob")
            .store
            .get(&key)
            .is_none()
        {
            return Err(ApiError::Store(full));
        }
    }
    // (The same bytes as a Package's file: an apply over its Blob would make it the user's, who may
    // take it away. Asked with no Package on its way.)
    let _alone = match namespace == SYSTEM {
        true => Some(SPILLING.write().await),
        false => None,
    };
    let key = format!("Blob/{namespace}/{}", incoming.name());
    let package = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        kept_for(&state.store, &key)
    };
    if let Some(package) = package {
        let why = format!("{key} holds a file of {package} already: put these bytes in another namespace");
        return Err(ApiError::Store(Error::Conflict(why)));
    }
    let kept = tokio::task::spawn_blocking(move || incoming.keep(None)).await;
    let (name, size) = kept.map_err(|e| io(e.to_string()))?.map_err(io)?;
    let mut spec = json!({ "size": size });
    if let Some(copies) = put.copies {
        spec["copies"] = copies.into();
    }
    let blob = json!({
        "apiVersion": "kith.dev/v1", "kind": "Blob",
        "metadata": { "name": name, "namespace": namespace }, "spec": spec,
    });
    let resources = vec![kith_yaml::from_value(&blob).map_err(|e| io(e.to_string()))?];
    let at = kith_api::store::now();
    // (For who put it: a control node that does not lead passes this on, and with no caller named the
    // leader would hold it to what a node may write as itself.)
    let applied = shared.write_for(Command::Apply { resources, at }, &caller).await;
    let what = vec![format!("Blob/{namespace}/{name}")];
    let said = applied.as_ref().map(drop).map_err(|e| e.to_string());
    shared.audit.record(&caller, "apply", what, said);
    applied.map_err(ApiError::Store)?;
    Ok(Json(json!({ "name": name, "namespace": namespace, "size": size })))
}

/// `GET /v1/blobs/NS/NAME`: the bytes, for who may read the Blob.
pub async fn get(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    UrlPath((namespace, name)): UrlPath<(String, String)>,
) -> Result<Response, ApiError> {
    permit(&shared, &caller, Verb::Get, |_| {
        vec![("Blob".into(), Some(namespace.clone()))]
    })?;
    let key = format!("Blob/{namespace}/{name}");
    let missing = || ApiError::Store(Error::NotFound(key.clone()));
    let me = shared.members.me();
    let (size, elsewhere) = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let blob = state.store.get(&key).filter(|_| named(&name)).ok_or_else(missing)?;
        let nodes = blob.status.as_ref().and_then(|status| status["nodes"].as_array());
        let nodes = nodes.into_iter().flatten().filter_map(Value::as_str);
        let there = |name: &str| {
            let node = state.store.get(&format!("Node/{name}"))?;
            Some((Upstream::of(node)?, crate::view::lan_fallback(node).map(str::to_owned)))
        };
        let elsewhere: Vec<_> = nodes.filter(|node| *node != me).filter_map(there).collect();
        (blob.spec["size"].as_u64(), elsewhere)
    };
    if let Ok(reply) = file_reply(&dir(&shared).join(&name)) {
        return Ok(reply);
    }
    let mut failed = format!("no node says it holds blob {name} yet");
    for (there, lan) in elsewhere {
        let Some(cluster) = &shared.cluster else { break };
        // (The holder the Blob names and no other at its address: its bytes are passed on unchecked.)
        let client = match cluster.to(&there) {
            Ok(client) => client,
            Err(e) => {
                failed = format!("asking node {} for blob {name}: {e}", there.name);
                continue;
            }
        };
        let asked = request(&client, &there.address, lan.as_deref(), &name).await;
        match asked.and_then(reqwest::Response::error_for_status) {
            // (Passed on as it comes: the node it comes from checked the bytes when it took them.)
            Ok(answer) => {
                let size = answer.content_length().or(size).unwrap_or_default();
                let chunks = futures_util::stream::unfold(answer, |mut answer| async move {
                    answer.chunk().await.transpose().map(|chunk| (chunk, answer))
                });
                return Ok(([(header::CONTENT_LENGTH, size)], Body::from_stream(chunks)).into_response());
            }
            Err(e) => {
                failed = format!(
                    "asking node {} for blob {name}: {}",
                    there.name,
                    crate::cluster::why(&e)
                )
            }
        }
    }
    Err(io(failed))
}

/// `GET /v1/blob-copy/NAME` (members only): the bytes if they are here. A control node may
/// be a holder of any blob; a worker is sent one only where something on it names it.
pub async fn copy(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath(name): UrlPath<String>,
) -> Response {
    if let Some(crate::pki::Subject::Node(node, ..)) = &peer.subject {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        if crate::access::is_worker(&state.store, node) && !crate::worker::may_fetch(&state.store, node, &name) {
            drop(state);
            let why = format!("nothing on worker {node} names blob {name}");
            let who = Caller::Node(node.clone());
            shared
                .audit
                .record(&who, "GET", vec![format!("/v1/blob-copy/{name}")], Err(why.clone()));
            return (StatusCode::FORBIDDEN, why).into_response();
        }
    }
    let found = named(&name).then(|| file_reply(&dir(&shared).join(&name)));
    match found {
        Some(Ok(reply)) => reply,
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The annotation on a Blob that a maker put there, so that its pruning never takes a Blob
/// put by hand; its value is the maker's name ([`BACKUP`], [`IMAGE`]).
pub const MADE_BY: &str = "kith.dev/made-by";
pub const BACKUP: &str = "backup";
pub const IMAGE: &str = "image";

/// Whether `blob` says `who` ([`BACKUP`] or [`IMAGE`]) made it: the annotation's value, not
/// just that the key is there. It is a mark, not a proof: a person may still put a Blob
/// with a maker's name there, and that Blob is pruned like the maker's own.
pub fn made_by(blob: &kith_api::Resource, who: &str) -> bool {
    blob.metadata.annotations.get(MADE_BY).is_some_and(|by| by == who)
}

/// For the tests of what a maker forgets: a node of its own whose store has a Blob in
/// `default` for each (name, made-by value), put in directly (an apply makes no new Blob).
#[cfg(test)]
pub(crate) async fn shared_with_blobs(tag: &str, blobs: &[(&str, &str)]) -> (Arc<Shared>, crate::scratch::Scratch) {
    let dir = crate::scratch::Scratch::new(&format!("kithd-blobs-{tag}"));
    let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
    for (name, by) in blobs {
        let source = format!(
            "apiVersion: kith.dev/v1\nkind: Blob\nmetadata: {{ name: {name}, annotations: {{ {MADE_BY}: {by} }} }}\nspec: {{ size: 2 }}\n"
        );
        let blob = kith_api::Resource::from_source(&source).unwrap().remove(0).unwrap();
        shared.store.lock().unwrap().store.apply(blob).unwrap();
    }
    (shared, dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::new(&format!("kith-blob-{name}"))
    }

    fn put(dir: &Path, bytes: &[u8], expected: Option<&str>) -> Result<(String, u64), String> {
        let mut incoming = Incoming::new(dir).unwrap();
        incoming.write(bytes).unwrap();
        incoming.keep(expected)
    }

    async fn upload(shared: &Arc<Shared>, ns: &str, body: Body) -> Result<Value, String> {
        super::put(
            State(shared.clone()),
            Extension(Caller::Admin),
            Query(Put {
                namespace: Some(ns.into()),
                copies: None,
            }),
            body,
        )
        .await
        .map(|Json(value)| value)
        .map_err(|e| match e {
            ApiError::Store(Error::Invalid(msg)) => msg,
            ApiError::Store(other) => format!("unexpected error {other:?}"),
            _ => "authorization failed".into(),
        })
    }

    async fn with_quota(tag: &str) -> (Arc<Shared>, crate::scratch::Scratch) {
        let (shared, dir) = shared_with_blobs(tag, &[]).await;
        let ns = serde_json::from_value(json!({"apiVersion":"kith.dev/v1","kind":"Namespace",
            "metadata":{"name":"team"},"spec":{"blobs":"5"}}))
        .unwrap();
        shared.store.lock().unwrap().store.put(ns);
        (shared, dir)
    }

    #[tokio::test]
    async fn blobs_put_past_the_namespace_quota_stops_reading_and_leaves_no_file() {
        let (shared, _dir) = with_quota("quota").await;
        let parts = futures_util::stream::iter([
            Ok::<_, std::io::Error>("abc"),
            Ok("def"),
            Err(std::io::Error::other("read past quota")),
        ]);
        let refused = upload(&shared, "team", Body::from_stream(parts)).await.unwrap_err();
        assert!(
            refused.contains("quota")
                && refused.contains("team")
                && refused.contains("5")
                && !refused.contains("read past"),
            "{refused}"
        );
        assert_eq!(std::fs::read_dir(dir(&shared)).unwrap().count(), 0);
        let first = upload(&shared, "team", Body::from("abcde")).await.unwrap();
        assert_eq!(
            upload(&shared, "team", Body::from("abcde")).await.unwrap()["name"],
            first["name"]
        );
        let refused = upload(&shared, "team", Body::from("other")).await.unwrap_err();
        assert!(refused.contains("quota") && refused.contains("team"), "{refused}");
        assert_eq!(std::fs::read_dir(dir(&shared)).unwrap().count(), 1);
        assert!(upload(&shared, "other", Body::from("longer")).await.is_ok());
        let _ = shared.raft.shutdown().await;
    }

    #[tokio::test]
    async fn blobs_put_past_the_namespace_quota_cannot_race_another_upload() {
        let (shared, _dir) = with_quota("quota-race").await;
        let wait = Arc::new(tokio::sync::Barrier::new(2));
        // Both handlers have read the same initial allowance before either body completes.
        let chunk = |bytes: &'static str| {
            let wait = wait.clone();
            Body::from_stream(futures_util::stream::once(async move {
                wait.wait().await;
                Ok::<_, std::io::Error>(bytes)
            }))
        };
        let (a, b) = tokio::join!(
            upload(&shared, "team", chunk("abc")),
            upload(&shared, "team", chunk("def"))
        );
        assert_ne!(a.is_ok(), b.is_ok(), "{a:?} {b:?}");
        let refusal = a.err().or_else(|| b.err()).unwrap();
        assert!(
            refusal.contains("quota") && !refusal.contains("unexpected"),
            "{refusal}"
        );
        assert_eq!(shared.store.lock().unwrap().store.list(Some("Blob")).count(), 1);
        let _ = shared.raft.shutdown().await;
    }

    #[test]
    fn chunks_does_not_hold_the_async_thread() {
        // A pipe no one writes to: a read of it waits. On a runtime of one thread, another task
        // must still run while chunks waits on it.
        let dir = temp("chunks-fifo");
        let pipe = dir.join("pipe");
        // (`mkfifo` the program: no unsafe here.)
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .unwrap()
                .success()
        );
        // (Read and write: the open does not wait for a writer, and this end keeps it one.)
        let file = std::fs::OpenOptions::new().read(true).write(true).open(&pipe).unwrap();
        let (done, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                tokio::spawn(async move { Box::pin(chunks(file)).next().await });
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = done.send(());
            });
        });
        let ran = heard.recv_timeout(Duration::from_secs(10));
        // (Let the waiting read end, whichever way it went.)
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(&pipe)
            .and_then(|mut w| w.write_all(b"x"));
        assert!(ran.is_ok(), "a waiting read held the runtime's only thread");
    }

    #[tokio::test]
    async fn chunks_gives_a_file_whole() {
        let dir = temp("chunks-whole");
        let bytes: Vec<u8> = (0..200 << 10).map(|i: u32| (i % 251) as u8).collect();
        std::fs::write(dir.join("file"), &bytes).unwrap();
        let file = std::fs::File::open(dir.join("file")).unwrap();
        let read: Vec<u8> = chunks(file).map(|chunk| chunk.unwrap()).concat().await;
        assert_eq!(read, bytes);
    }

    #[tokio::test]
    async fn pinned_peer_is_asked_for_a_blob_and_no_other_gives_one() {
        use crate::cluster::pinned_peer::{answering_as, at, node, shared_with};
        use std::sync::atomic::Ordering;
        let ca = crate::pki::Ca::create().unwrap();
        let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
        // Node/b holds the Blob, and is where another node of the cluster answers now.
        let (taken, to_x) = answering_as(&x).await;
        let there = at("b", &taken, Some(crate::pki::print_of(&b.cert).unwrap()));
        let shared = shared_with("blob", a, &[there]).await;
        let name = "ab".repeat(31);
        let source =
            format!("apiVersion: kith.dev/v1\nkind: Blob\nmetadata: {{ name: {name} }}\nspec: {{ size: 2 }}\n");
        {
            let blob = kith_api::Resource::from_source(&source).unwrap().remove(0).unwrap();
            let mut state = shared.store.lock().unwrap();
            state.store.apply(blob).unwrap();
            let status = Some(json!({ "nodes": ["b"] }));
            state.store.set_status(&format!("Blob/default/{name}"), status).unwrap();
        }
        let asked = get(
            State(shared),
            Extension(Caller::Admin),
            UrlPath(("default".into(), name)),
        )
        .await;
        let answer = asked.into_response();
        assert_ne!(answer.status(), StatusCode::OK);
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await.unwrap();
        let said = String::from_utf8_lossy(&body);
        assert!(said.contains("node b was called, and node x answered"), "{said}");
        assert_eq!(
            to_x.load(Ordering::SeqCst),
            0,
            "x was asked, and its bytes could have been passed on"
        );
    }

    #[test]
    fn a_blob_is_made_by_only_its_own_maker() {
        let blob = |notes: &str| {
            let source = format!(
                "apiVersion: kith.dev/v1\nkind: Blob\nmetadata: {{ name: x, annotations: {{ {notes} }} }}\nspec: {{ size: 2 }}\n"
            );
            kith_api::Resource::from_source(&source).unwrap().remove(0).unwrap()
        };
        let by = |who: &str| blob(&format!("{MADE_BY}: {who}"));
        assert!(made_by(&by(BACKUP), BACKUP));
        assert!(made_by(&by(IMAGE), IMAGE));
        assert!(!made_by(&by(IMAGE), BACKUP), "an image's Blob is not a backup's");
        assert!(!made_by(&by(BACKUP), IMAGE));
        assert!(!made_by(&by("mine"), BACKUP), "a user's value is no maker's");
        assert!(!made_by(&blob("other: backup"), BACKUP), "no key, no maker");
    }

    #[test]
    fn a_blob_is_kept_once_under_its_hash_and_never_under_another() {
        let dir = temp("store");
        let (name, size) = put(&dir, b"the same bytes", None).unwrap();
        // (What `b3sum` prints for these bytes, less its last two digits.)
        assert_eq!(name, blake3::hash(b"the same bytes").to_hex()[..62]);
        assert!(named(&name) && size == 14);
        assert_eq!(put(&dir, b"the same bytes", Some(&name)).unwrap().0, name);
        let refused = put(&dir, b"other bytes", Some(&name)).unwrap_err();
        assert!(refused.starts_with("the bytes are those of "), "{refused}");
        // One file: the second put added none, the refused one left none.
        let (blobs, others) = held(&dir);
        assert_eq!((blobs.len(), others.len()), (1, 0));
        assert_eq!(std::fs::read(dir.join(&name)).unwrap(), b"the same bytes");
        // An upload that never ends leaves no file either.
        drop(Incoming::new(&dir).unwrap());
        assert_eq!(held(&dir).1.len(), 0);
    }

    #[test]
    fn a_blob_stored_again_over_a_rotted_copy_replaces_it_with_the_good_bytes() {
        let dir = temp("rotted");
        let (name, _) = put(&dir, b"the good bytes", None).unwrap();
        // The copy rotted on disk and the scrub has not reached it yet.
        std::fs::write(dir.join(&name), b"the bad bytes").unwrap();
        assert_eq!(put(&dir, b"the good bytes", Some(&name)).unwrap().0, name);
        assert_eq!(std::fs::read(dir.join(&name)).unwrap(), b"the good bytes");
        let (blobs, others) = held(&dir);
        assert_eq!((blobs.len(), others.len()), (1, 0));
    }

    #[test]
    fn a_blob_name_is_62_hex_digits_and_nothing_else() {
        let name = "ab".repeat(31);
        assert!(named(&name));
        for bad in [
            "",
            "../../etc/passwd",
            &name[1..],
            &format!("{name}a"),
            &name.to_uppercase(),
        ] {
            assert!(!named(bad), "{bad}");
        }
        assert!(!named(&format!("{}/.", &name[2..])));
    }

    #[test]
    fn blob_holders_are_the_same_whatever_order_the_nodes_come_in() {
        let name = "ab".repeat(31);
        let two = holders(&name, &["a", "b", "c", "d"], 2);
        assert_eq!(two.len(), 2);
        assert_eq!(holders(&name, &["d", "c", "b", "a"], 2), two);
        // A node that is no holder going away moves nothing.
        let left: Vec<&str> = ["a", "b", "c", "d"].into_iter().filter(|n| two.contains(n)).collect();
        let mut again = holders(&name, &left, 2);
        again.sort_unstable();
        let mut sorted = two.clone();
        sorted.sort_unstable();
        assert_eq!(again, sorted);
        // Fewer nodes than copies: all of them. No copies asked: still one.
        assert_eq!(holders(&name, &["a"], 3), ["a"]);
        assert_eq!(holders(&name, &["a", "b"], 0).len(), 1);
    }

    #[test]
    fn a_blob_is_fetched_by_who_should_hold_it_and_let_go_only_when_the_holders_have_it() {
        let name = "cd".repeat(31);
        let live = ["a", "b", "c"];
        let should = holders(&name, &live, 2);
        let other = *live.iter().find(|n| !should.contains(n)).unwrap();
        let want = |says: &[&str]| {
            let says = says.iter().map(|s| s.to_string()).collect();
            BTreeMap::from([(
                name.clone(),
                Want {
                    copies: 2,
                    keys: vec![(format!("Blob/default/{name}"), says)],
                },
            )])
        };
        let (none, has) = (BTreeSet::new(), BTreeSet::from([name.clone()]));
        // Put on the node that need not hold it: the holders fetch it from there...
        let (fetch, remove) = plan(&want(&[other]), &none, should[0], &live);
        assert_eq!(fetch, [(name.clone(), vec![other.to_string()])]);
        assert!(remove.is_empty());
        // ...and it keeps its copy while one of them has yet to say it holds it.
        assert_eq!(plan(&want(&[other, should[0]]), &has, other, &live), (vec![], vec![]));
        let all = [other, should[0], should[1]];
        assert_eq!(plan(&want(&all), &has, other, &live).1, std::slice::from_ref(&name));
        // A holder never lets go, and nobody fetches what no node says it has.
        assert_eq!(plan(&want(&all), &has, should[0], &live), (vec![], vec![]));
        assert_eq!(plan(&want(&[]), &none, should[0], &live), (vec![], vec![]));
    }

    #[test]
    fn blobs_wanted_are_read_from_the_store_and_a_bad_name_asks_nothing() {
        let name = "ef".repeat(31);
        let mut store = kith_api::store::Store::default();
        let blob = |namespace: &str, name: &str, copies: u64| {
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Blob",
                "metadata": { "name": name, "namespace": namespace },
                "spec": { "size": 1, "copies": copies },
            }))
            .unwrap()
        };
        let resources = vec![
            blob("default", &name, 1),
            blob("other", &name, 3),
            blob("default", "not-a-hash", 2),
        ];
        kith_store::run(&mut store, Command::Apply { resources, at: 0 }).unwrap();
        let nodes = json!({ "nodes": ["a"] }).as_object().unwrap().clone();
        let statuses = vec![(format!("Blob/other/{name}"), nodes)];
        kith_store::run(&mut store, Command::Patch { statuses }).unwrap();
        // An apply may change a Blob that is there (its copies), and never make one.
        let again = vec![blob("other", &name, 2), blob("third", &name, 2)];
        assert!(put_first(&store, &again[..1]).is_ok());
        let refused = put_first(&store, &again).unwrap_err();
        assert!(
            refused.starts_with(&format!("Blob/third/{name}: a Blob is made by putting")),
            "{refused}"
        );
        let wants = wants(&store);
        assert_eq!(wants.len(), 1);
        let want = &wants[&name];
        assert_eq!((want.copies, want.keys.len()), (3, 2));
        assert_eq!(want.keys[1].1, BTreeSet::from(["a".to_string()]));
    }

    /// The store of one node `w`, with its Volume `here`, an Image of it and a Backup of it asking
    /// for three copies (so there is an ask for three of an Image's and of a Backup's Blob alike).
    fn node_w() -> kith_api::store::Store {
        let source = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: w }\nspec: { trust: worker }\n---\n\
            apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: here }\nspec: { node: w, path: here }\n---\n\
            apiVersion: kith.dev/v1\nkind: Image\nmetadata: { name: packed }\nspec: { volume: here }\n---\n\
            apiVersion: kith.dev/v1\nkind: Backup\nmetadata: { name: nightly }\nspec: { volume: here, every: 1d, copies: 3 }\n";
        let mut store = kith_api::store::Store::default();
        for resource in kith_api::Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        store
    }

    /// A Blob of `name` the way node `w` makes one: its maker's mark, and the node that made it.
    fn made_on_w(store: &mut kith_api::store::Store, name: &str, maker: &str, copies: Option<u64>) {
        let mut spec = json!({ "size": 2 });
        if let Some(copies) = copies {
            spec["copies"] = copies.into();
        }
        let blob = json!({
            "apiVersion": "kith.dev/v1", "kind": "Blob",
            "metadata": { "name": name, "namespace": "default",
                "annotations": { MADE_BY: maker, crate::worker::MADE_ON: "w" } },
            "spec": spec,
        });
        store.apply(serde_json::from_value(blob).unwrap()).unwrap();
    }

    /// A make of an Image or a Backup raises the Blob it names to the copies it asks, where this
    /// node made the Blob, and lowers none: what the replication plan reads is the Blob's own copies.
    #[test]
    fn a_make_raises_a_blob_to_the_copies_it_asks_and_never_lowers_one() {
        let name = "ef".repeat(31);
        let mut store = node_w();
        made_on_w(&mut store, &name, IMAGE, Some(1));
        let apply = |store: &mut kith_api::store::Store, made: Option<kith_api::Resource>| {
            if let Some(resource) = made {
                kith_store::run(
                    store,
                    Command::Apply {
                        resources: vec![resource],
                        at: 0,
                    },
                )
                .unwrap();
            }
        };
        // A Backup asks for three of this Image's Blob too: it is raised, and keeps its mark.
        let raised = wanted(&store, "w", "default", &name, 2, BACKUP, Some(3))
            .unwrap()
            .resource;
        assert!(raised.is_some(), "a Blob of one copy is not raised to the three asked");
        apply(&mut store, raised);
        assert!(
            made_by(store.get(&format!("Blob/default/{name}")).unwrap(), IMAGE),
            "the mark changed"
        );
        assert_eq!(
            wants(&store)[&name].copies,
            3,
            "the replication plan still reads one copy"
        );
        // Asking for fewer, or none, lowers nothing.
        assert!(
            wanted(&store, "w", "default", &name, 2, IMAGE, Some(2))
                .unwrap()
                .resource
                .is_none()
        );
        assert!(
            wanted(&store, "w", "default", &name, 2, IMAGE, None)
                .unwrap()
                .resource
                .is_none()
        );
        assert_eq!(wants(&store)[&name].copies, 3);
    }

    /// A make that names no count asks for the default, so it raises a Blob that holds less.
    #[test]
    fn a_make_that_names_no_count_raises_a_blob_to_the_default() {
        let name = "ef".repeat(31);
        let mut store = node_w();
        made_on_w(&mut store, &name, IMAGE, Some(1));
        let raised = wanted(&store, "w", "default", &name, 2, IMAGE, None).unwrap().resource;
        assert_eq!(
            raised.map(|blob| blob.spec["copies"].clone()),
            Some(json!(COPIES as u64))
        );
    }

    /// A Blob with no maker's mark (one put by hand) is used as it is, never raised; and a Blob
    /// another node made that nothing here lists is used as it is too.
    #[test]
    fn an_unmarked_blob_or_another_nodes_unlisted_one_is_used_as_it_is() {
        let name = "ef".repeat(31);
        let mut store = node_w();
        let by_hand = json!({
            "apiVersion": "kith.dev/v1", "kind": "Blob",
            "metadata": { "name": name, "namespace": "default" },
            "spec": { "size": 2, "copies": 1 },
        });
        store.apply(serde_json::from_value(by_hand).unwrap()).unwrap();
        let raised = wanted(&store, "w", "default", &name, 2, IMAGE, Some(3)).unwrap();
        assert!(raised.resource.is_none(), "an unmarked Blob was raised");
        assert!(
            raised.refused.as_deref().is_some_and(|why| why.contains("not made by")),
            "{:?}",
            raised.refused
        );
        let other = "dc".repeat(31);
        let mut store = node_w();
        let blob = json!({
            "apiVersion": "kith.dev/v1", "kind": "Blob",
            "metadata": { "name": other, "namespace": "default",
                "annotations": { MADE_BY: BACKUP, crate::worker::MADE_ON: "x" } },
            "spec": { "size": 2, "copies": 1 },
        });
        store.apply(serde_json::from_value(blob).unwrap()).unwrap();
        assert!(
            wanted(&store, "w", "default", &other, 2, BACKUP, Some(3))
                .unwrap()
                .resource
                .is_none(),
            "another node's Blob was raised"
        );
    }

    /// A raise that is refused is said to the make: the Blob is used as it is, and the reason is what
    /// `write_wanted` reports back for the make's status.
    #[tokio::test]
    async fn a_refused_raise_is_reported_to_the_make() {
        let name = "ef".repeat(31);
        let (shared, _dir) = shared_with_blobs("refused-note", &[(&name, IMAGE)]).await;
        let notes = write_wanted(&shared, |store| {
            Ok(vec![wanted(store, "w", "default", &name, 2, BACKUP, Some(3))?])
        })
        .await
        .unwrap();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("only the node that made it"), "{notes:?}");
        let copies = shared
            .store
            .lock()
            .unwrap()
            .store
            .get(&format!("Blob/default/{name}"))
            .unwrap()
            .spec["copies"]
            .clone();
        assert!(copies.is_null(), "the Blob was raised anyway: {copies}");
    }

    /// A raise that conflicts with a change made since it was read is read again, once, and
    /// written: the second read is what the write is based on.
    #[tokio::test]
    async fn a_conflicting_raise_is_read_again_once() {
        let name = "ef".repeat(31);
        let (shared, _dir) = shared_with_blobs("write-again", &[(&name, BACKUP)]).await;
        let stale = shared
            .store
            .lock()
            .unwrap()
            .store
            .get(&format!("Blob/default/{name}"))
            .unwrap()
            .clone();
        // A change to the Blob after the read the raise is based on: its revision moves on.
        let mut moved = stale.clone();
        moved.spec["copies"] = 2.into();
        shared.store.lock().unwrap().store.apply(moved).unwrap();
        let calls = std::cell::Cell::new(0);
        let key = format!("Blob/default/{name}");
        let result = write_wanted(&shared, |store| {
            calls.set(calls.get() + 1);
            // The first read is the stale one; the second is the Blob as it is.
            let based_on = match calls.get() {
                1 => stale.clone(),
                _ => store.get(&key).unwrap().clone(),
            };
            let mut raised = based_on;
            raised.spec["copies"] = 3.into();
            Ok(vec![Wanted {
                resource: Some(raised),
                refused: None,
            }])
        })
        .await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(calls.get(), 2, "the raise was not read again");
        assert_eq!(shared.store.lock().unwrap().store.get(&key).unwrap().spec["copies"], 3);
    }

    const BYTES: &[u8] = b"the first half of a blob, and then the rest of it";

    /// A node that serves `bytes` (BYTES, or bytes that are not the blob's) in two pieces: the
    /// first at once, the rest once `gate` is open. Each request is counted in `served`, and
    /// `started` is told of it.
    struct Holder {
        address: String,
        served: Arc<std::sync::atomic::AtomicUsize>,
        started: Arc<tokio::sync::Notify>,
        gate: watch::Sender<bool>,
    }

    async fn serving(ca: &crate::pki::Ca, bytes: &'static [u8]) -> Holder {
        serving_each(ca, move |_| bytes).await
    }

    async fn serving_each(
        ca: &crate::pki::Ca,
        content: impl Fn(&str) -> &'static [u8] + Clone + Send + Sync + 'static,
    ) -> Holder {
        use crate::cluster::{listen, pinned_peer::node};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, crate::pki::server_config(&node(ca, "b")).unwrap()).unwrap();
        let served = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let (gate, open) = watch::channel(false);
        let (count, tell) = (served.clone(), started.clone());
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let bytes = content(uri.path().rsplit('/').next().unwrap());
            count.fetch_add(1, Ordering::SeqCst);
            tell.notify_one();
            let mut open = open.clone();
            async move {
                let half = bytes.len() / 2;
                let head = futures_util::stream::once(async move { Ok::<_, std::io::Error>(bytes[..half].to_vec()) });
                let rest = futures_util::stream::once(async move {
                    let _ = open.wait_for(|open| *open).await;
                    Ok::<_, std::io::Error>(bytes[half..].to_vec())
                });
                axum::body::Body::from_stream(futures_util::StreamExt::chain(head, rest))
            }
        });
        tokio::spawn(async move { drop(axum::serve(listener, app.into_make_service()).await) });
        Holder {
            address,
            served,
            started,
            gate,
        }
    }

    /// Node `a` with the Blob of BYTES, which says node `b` holds it; `b` is `serving`.
    async fn copier(tag: &str) -> (Arc<Shared>, String, Holder) {
        copier_serving(tag, BYTES).await
    }

    /// As `copier`, but `b` serves `served` for the blob that is BYTES' name.
    async fn copier_serving(tag: &str, served: &'static [u8]) -> (Arc<Shared>, String, Holder) {
        use crate::cluster::pinned_peer::{at, node, shared_with};
        let ca = crate::pki::Ca::create().unwrap();
        let holder = serving(&ca, served).await;
        let shared = shared_with(tag, node(&ca, "a"), &[at("b", &holder.address, None)]).await;
        let name = blake3::hash(BYTES).to_hex()[..62].to_string();
        let source = format!(
            "apiVersion: kith.dev/v1\nkind: Blob\nmetadata: {{ name: {name} }}\nspec: {{ size: {} }}\n",
            BYTES.len()
        );
        {
            let blob = kith_api::Resource::from_source(&source).unwrap().remove(0).unwrap();
            let mut state = shared.store.lock().unwrap();
            state.store.apply(blob).unwrap();
            let status = Some(json!({ "nodes": ["b"] }));
            state.store.set_status(&format!("Blob/default/{name}"), status).unwrap();
        }
        (shared, name, holder)
    }

    #[tokio::test]
    async fn lan_fallback_fetches_and_proxies_from_a_moved_holder() {
        use std::net::{Ipv6Addr, SocketAddr};
        use std::sync::atomic::Ordering;
        let (shared, name, peer) = copier("blob-fallback").await;
        let port = peer.address.parse::<SocketAddr>().unwrap().port();
        // The holder listens on IPv4 only. The first contact has the right port
        // but no listener, just as when the tunnel is no longer available.
        let first = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        {
            let mut state = shared.store.lock().unwrap();
            let mut status = state.store.get("Node/b").unwrap().status.clone().unwrap();
            status["lan"] = json!(peer.address);
            status["address"] = json!(first);
            state.store.set_status("Node/b", Some(status)).unwrap();
        }
        peer.gate.send(true).unwrap();
        let key = format!("Blob/default/{name}");
        let path = here(&shared, &key).await.expect("copy via the LAN contact");
        assert_eq!(std::fs::read(&path).unwrap(), BYTES);
        std::fs::remove_file(&path).unwrap();
        let reply = get(
            State(shared.clone()),
            Extension(Caller::Admin),
            UrlPath(("default".into(), name.clone())),
        )
        .await
        .ok()
        .expect("stream via the same pinned holder");
        let body = axum::body::to_bytes(reply.into_body(), BYTES.len()).await.unwrap();
        assert_eq!(body.as_ref(), BYTES);
        let addresses = holder_addresses(&shared.store.lock().unwrap().store);
        let fetches = vec![(name.clone(), vec!["b".into()])];
        let client = &shared.cluster.as_ref().unwrap().client;
        assert_eq!(fetch_many(client, &dir(&shared), &addresses, fetches).await, "");
        assert_eq!(std::fs::read(&path).unwrap(), BYTES);
        assert_eq!(peer.served.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn scrub_removes_a_held_copy_whose_bytes_do_not_match_its_name() {
        use std::sync::atomic::Ordering;
        let (shared, name, peer) = copier("scrub-fetch").await;
        let dir = dir(&shared);
        put(&dir, BYTES, Some(&name)).unwrap();
        let path = dir.join(&name);
        std::fs::write(&path, &BYTES[..BYTES.len() - 1]).unwrap();
        let (mut have, _) = held(&dir);
        let mut scrub = Scrub::default();
        let now = Instant::now();
        scrub.tick(&dir, &mut have, now).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while have.contains(&name) {
                tokio::task::yield_now().await;
                scrub.tick(&dir, &mut have, now).unwrap();
            }
        })
        .await
        .expect("corrupt file still advertised");
        assert!(!path.exists());

        let wanted = wants(&shared.store.lock().unwrap().store);
        let (fetches, _) = plan(&wanted, &have, "a", &["a", "b"]);
        let addresses = holder_addresses(&shared.store.lock().unwrap().store);
        peer.gate.send(true).unwrap();
        let client = &shared.cluster.as_ref().unwrap().client;
        assert_eq!(fetch_many(client, &dir, &addresses, fetches).await, "");
        assert_eq!(peer.served.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(path).unwrap(), BYTES);
    }

    #[test]
    fn scrub_leaves_a_good_copy_and_checks_each_blob_once_a_day() {
        let dir = crate::scratch::Scratch::new("scrub-good");
        put(&dir, b"one", None).unwrap();
        put(&dir, b"two", None).unwrap();
        let incoming = Incoming::new(&dir).unwrap();
        let (have, _) = held(&dir);
        assert_eq!(have.len(), 2);
        let mut scrub = Scrub::default();
        let now = Instant::now();
        for name in &have {
            assert_eq!(scrub.next(&have, now), Some(name.as_str()));
            assert!(spoiled(&dir.join(name), name).unwrap().is_none());
        }
        assert_eq!(scrub.next(&have, now + Duration::from_secs(86399)), None);
        assert_eq!(
            scrub.next(&have, now + Duration::from_secs(86400)),
            have.first().map(String::as_str)
        );
        assert_eq!(held(&dir).0, have);
        assert!(incoming.path().exists());
    }

    #[test]
    fn scrub_keeps_a_replacement_and_never_follows_a_link() {
        let dir = crate::scratch::Scratch::new("scrub-replaced");
        let (name, _) = put(&dir, b"one", None).unwrap();
        let path = dir.join(&name);
        std::fs::write(&path, b"bad").unwrap();
        let bad = spoiled(&path, &name).unwrap().unwrap();
        let moved = dir.join("moved");
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, b"one").unwrap();
        assert!(!remove_spoiled(&path, bad).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&moved, &path).unwrap();
        assert!(spoiled(&path, &name).is_err());
        assert_eq!(std::fs::read(moved).unwrap(), b"bad");
    }

    #[tokio::test]
    async fn blobs_are_fetched_several_at_once_and_the_bytes_are_the_same() {
        use crate::cluster::pinned_peer::{at, node, shared_with};
        use std::sync::atomic::Ordering;
        let ca = crate::pki::Ca::create().unwrap();
        let files = [b"first".as_slice(), b"second", b"third", b"fourth", b"fifth"];
        let names: BTreeMap<_, _> = files
            .into_iter()
            .map(|bytes| (blake3::hash(bytes).to_hex()[..62].to_string(), bytes))
            .collect();
        let served = names.clone();
        let peer = serving_each(&ca, move |name| served[name]).await;
        let shared = shared_with("multi-blob", node(&ca, "a"), &[at("b", &peer.address, None)]).await;
        let addresses = holder_addresses(&shared.store.lock().unwrap().store);
        let requests = names.keys().map(|name| (name.clone(), vec!["b".into()])).collect();
        let dir = dir(&shared);
        let copying = fetch_many(&shared.cluster.as_ref().unwrap().client, &dir, &addresses, requests);
        tokio::pin!(copying);
        // Each request is held halfway through. Three must arrive before any may finish.
        let full = async {
            while peer.served.load(Ordering::SeqCst) < 3 {
                peer.started.notified().await;
            }
        };
        tokio::select! {
            early = &mut copying => panic!("finished before the peer replied: {early}"),
            ready = tokio::time::timeout(Duration::from_secs(5), full) => {
                ready.expect("peer did not receive three simultaneous requests");
            }
        }
        assert_eq!(peer.served.load(Ordering::SeqCst), 3);
        peer.gate.send(true).unwrap();
        assert_eq!(copying.await, "");
        assert_eq!(peer.served.load(Ordering::SeqCst), files.len());
        for (name, bytes) in names {
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), bytes);
        }
    }

    #[tokio::test]
    async fn blob_copy_goes_on_when_its_caller_is_dropped() {
        use std::sync::atomic::Ordering;
        let (shared, name, holder) = copier("copy-dropped").await;
        let key = format!("Blob/default/{name}");
        let path = dir(&shared).join(&name);
        let caller = tokio::spawn({
            let shared = shared.clone();
            let key = key.clone();
            async move { here(&shared, &key).await }
        });
        tokio::time::timeout(Duration::from_secs(10), holder.started.notified())
            .await
            .expect("nothing asked the node for the blob");
        // The caller goes mid-copy, and nothing waits for the copy any more.
        caller.abort();
        let _ = caller.await;
        holder.gate.send_replace(true);
        for _ in 0..500 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            BYTES,
            "the copy did not go on to the end"
        );
        assert_eq!(holder.served.load(Ordering::SeqCst), 1);
        // The next caller finds the blob there: no second copy.
        assert_eq!(here(&shared, &key).await.unwrap(), path);
        assert_eq!(holder.served.load(Ordering::SeqCst), 1, "the blob was copied again");
        let _ = std::fs::remove_dir_all(dir(&shared));
    }

    #[tokio::test]
    async fn blob_copy_second_caller_waits_on_the_copy_in_progress() {
        use std::sync::atomic::Ordering;
        let (shared, name, holder) = copier("copy-shared").await;
        let key = format!("Blob/default/{name}");
        let path = dir(&shared).join(&name);
        let ask = |shared: &Arc<Shared>, key: &String| {
            let (shared, key) = (shared.clone(), key.clone());
            tokio::spawn(async move { here(&shared, &key).await })
        };
        let first = ask(&shared, &key);
        tokio::time::timeout(Duration::from_secs(10), holder.started.notified())
            .await
            .expect("nothing asked the node for the blob");
        let second = ask(&shared, &key);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!second.is_finished(), "the second caller did not wait for the copy");
        holder.gate.send_replace(true);
        let both = async { (first.await.unwrap(), second.await.unwrap()) };
        let (one, two) = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("the callers did not get the blob");
        assert_eq!((one.unwrap(), two.unwrap()), (path.clone(), path.clone()));
        assert_eq!(
            holder.served.load(Ordering::SeqCst),
            1,
            "one copy was not made for both callers"
        );
        assert_eq!(std::fs::read(&path).unwrap(), BYTES);
        let _ = std::fs::remove_dir_all(dir(&shared));
    }

    /// A holder that serves bytes that are not the blob's: both callers get an error, the copy
    /// leaves no entry in COPYING and no temporary file, and a later caller asks again.
    #[tokio::test]
    async fn blob_copy_of_wrong_bytes_fails_for_every_caller_and_leaves_nothing() {
        use std::sync::atomic::Ordering;
        let (shared, name, holder) = copier_serving("copy-wrong", b"these are not the bytes of the blob").await;
        let key = format!("Blob/default/{name}");
        let path = dir(&shared).join(&name);
        let ask = |shared: &Arc<Shared>, key: &String| {
            let (shared, key) = (shared.clone(), key.clone());
            tokio::spawn(async move { here(&shared, &key).await })
        };
        let first = ask(&shared, &key);
        tokio::time::timeout(Duration::from_secs(10), holder.started.notified())
            .await
            .expect("nothing asked the node for the blob");
        let second = ask(&shared, &key);
        tokio::time::sleep(Duration::from_millis(50)).await;
        holder.gate.send_replace(true);
        let both = async { (first.await.unwrap(), second.await.unwrap()) };
        let (one, two) = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("the callers did not get an answer");
        assert!(one.is_err() && two.is_err(), "wrong bytes were taken: {one:?} {two:?}");
        assert_eq!(
            holder.served.load(Ordering::SeqCst),
            1,
            "one copy was not made for both callers"
        );
        assert!(
            !COPYING.lock().unwrap().contains_key(&path),
            "the failed copy is still listed"
        );
        let leftover: Vec<_> = std::fs::read_dir(dir(&shared))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|file| file.to_string_lossy().starts_with("in-"))
            .collect();
        assert!(leftover.is_empty(), "temporary files were left: {leftover:?}");
        assert!(!path.exists());
        // The next caller asks again, and gets the same refusal.
        assert!(here(&shared, &key).await.is_err());
        assert_eq!(
            holder.served.load(Ordering::SeqCst),
            2,
            "the later caller did not ask again"
        );
        let _ = std::fs::remove_dir_all(dir(&shared));
    }

    /// A copy that stalls does not hold up the node's round: the round ends with the node's stop
    /// while the copy waits on its second half, where the round used to wait for the copy itself.
    #[tokio::test]
    async fn a_slow_copy_does_not_hold_up_stopping_the_node() {
        let (shared, first, holder) = copier("copy-stop-meanwhile").await;
        let dir = dir(&shared);
        let (stop, stopping) = watch::channel(false);
        let looping = tokio::spawn(run(shared.clone(), stopping));
        tokio::time::timeout(Duration::from_secs(30), holder.started.notified())
            .await
            .expect("the copy of the first blob began");
        stop.send_replace(true);
        tokio::time::timeout(Duration::from_secs(10), looping)
            .await
            .expect("the round ends with the node's stop, not with the copy")
            .unwrap();
        assert!(!dir.join(&first).exists(), "the slow copy has not ended");
        holder.gate.send_replace(true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A copy task that never ends the way the test lets it: the one `start` makes for a name that
    /// is dead (it fails at once) or good (it is copied). Each name it starts is logged.
    fn fake_start(
        started: &std::cell::RefCell<Vec<String>>,
    ) -> impl FnMut(&mut tokio::task::JoinSet<Result<(), String>>, String, Vec<String>) -> tokio::task::Id + '_ {
        move |tasks, name, _from| {
            started.borrow_mut().push(name.clone());
            let dead = name.starts_with('d');
            tasks
                .spawn(async move {
                    if dead {
                        Err(format!("{name} has no live holder"))
                    } else {
                        Ok(())
                    }
                })
                .id()
        }
    }

    fn round_of(names: &[&str]) -> Vec<(String, Vec<String>)> {
        names
            .iter()
            .map(|name| (name.to_string(), vec!["b".to_string()]))
            .collect()
    }

    /// Three blobs that cannot be fetched come first in name order, a good one behind them: the good
    /// one takes the first slot a dead one leaves, and the dead ones are not tried again in the same
    /// round, nor is the list walked again from its first name.
    #[tokio::test]
    async fn three_dead_sources_do_not_keep_a_good_blob_from_its_slot() {
        let started = std::cell::RefCell::new(Vec::new());
        let mut start = fake_start(&started);
        let mut copies = Copies::default();
        copies.round(round_of(&["d1", "d2", "d3", "g"]), &mut start);
        assert_eq!(*started.borrow(), ["d1", "d2", "d3"]);
        let ended = copies.tasks.join_next_with_id().await.expect("a copy ends");
        assert_eq!(copies.ended(ended).as_deref(), Some("d1 has no live holder"));
        copies.refill(&mut start);
        assert_eq!(
            started.borrow()[3],
            "g",
            "the slot a dead blob freed takes the good one at once"
        );
        while let Some(ended) = copies.tasks.join_next_with_id().await {
            copies.ended(ended);
            copies.refill(&mut start);
        }
        assert_eq!(
            *started.borrow(),
            ["d1", "d2", "d3", "g"],
            "a failed name waits for the next round"
        );
        // The next round tries the dead ones again, once each.
        copies.round(round_of(&["d1", "d2", "d3", "g"]), &mut start);
        assert_eq!(started.borrow()[4..], ["d1", "d2", "d3"]);
    }

    /// A name whose copy ended, Ok or not, is not started again in the same round: a copy that is
    /// quick (a blob already held) must not come round again as the slots free, which would spin
    /// for ever. The loop is bounded here, so that such a spin fails the test instead of hanging it.
    #[tokio::test]
    async fn a_name_whose_copy_ended_is_not_started_again_in_its_round() {
        let started = std::cell::RefCell::new(Vec::new());
        let mut start = fake_start(&started);
        let mut copies = Copies::default();
        copies.round(round_of(&["g1", "g2", "g3", "g4", "d1"]), &mut start);
        let mut ends = 0;
        while let Some(ended) = copies.tasks.join_next_with_id().await {
            ends += 1;
            assert!(
                ends <= 5,
                "the copies of one round did not stop at the round's end: {:?}",
                started.borrow()
            );
            copies.ended(ended);
            copies.refill(&mut start);
        }
        let mut names = started.borrow().clone();
        names.sort();
        assert_eq!(
            names,
            ["d1", "g1", "g2", "g3", "g4"],
            "each name is started once in the round"
        );
    }

    /// A node `a` in a directory of its own, and a holder `b` of `blobs`, each of which it sends `piece`
    /// bytes at a time, one piece `every` so long: what a slow line or a trickling holder is.
    async fn trickling(
        tag: &str,
        blobs: Vec<Vec<u8>>,
        piece: usize,
        every: Duration,
    ) -> (Arc<Shared>, BTreeMap<String, Contact>, Vec<String>) {
        use crate::cluster::{listen, pinned_peer::at, pinned_peer::node, pinned_peer::shared_with};
        let ca = crate::pki::Ca::create().unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, crate::pki::server_config(&node(&ca, "b")).unwrap()).unwrap();
        let named: BTreeMap<String, Vec<u8>> = blobs
            .into_iter()
            .map(|bytes| (blake3::hash(&bytes).to_hex()[..62].to_string(), bytes))
            .collect();
        let names = named.keys().cloned().collect();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let bytes = named[uri.path().rsplit('/').next().unwrap()].clone();
            async move {
                let pieces = futures_util::stream::unfold((bytes, false), move |(mut left, next)| async move {
                    if left.is_empty() {
                        return None;
                    }
                    // (The first at once, so that the answer is not later than its head.)
                    if next {
                        tokio::time::sleep(every).await;
                    }
                    let rest = left.split_off(piece.min(left.len()));
                    Some((Ok::<_, std::io::Error>(left), (rest, true)))
                });
                axum::body::Body::from_stream(pieces)
            }
        });
        tokio::spawn(async move { drop(axum::serve(listener, app.into_make_service()).await) });
        let shared = shared_with(tag, node(&ca, "a"), &[at("b", &address, None)]).await;
        let addresses = BTreeMap::from([("b".to_string(), Contact { address, lan: None })]);
        (shared, addresses, names)
    }

    /// `work` to its end on the paused clock, a second at a time with a moment of real time in each: what
    /// goes over a socket then gets there before the clock passes what waits for it. (A paused clock left
    /// alone jumps to the next timer as soon as nothing is ready. It does not while a blocking task runs.)
    async fn in_steps<T>(work: impl Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        loop {
            let moment = tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(2)));
            tokio::select! {
                biased;
                done = &mut work => return done,
                _ = moment => tokio::time::advance(Duration::from_secs(1)).await,
            }
        }
    }

    /// Three copies that share a line which gives each less than the floor, and all together more, are
    /// finished: none is given up for what the other two took.
    #[tokio::test(start_paused = true)]
    async fn three_copies_over_a_slow_line_are_each_held_to_their_part_of_the_floor() {
        // 400,000 bytes in 16 s is 25 kB a second each, 75 together; 21 pieces are 320 s, past a window.
        let (piece, every) = (400_000, Duration::from_secs(16));
        let blobs = (0..3).map(|n| vec![n; 21 * piece]).collect();
        let (shared, addresses, names) = trickling("copy-three", blobs, piece, every).await;
        let client = &shared.cluster.as_ref().unwrap().client;
        let begun = tokio::time::Instant::now();
        let fetches = names.iter().map(|name| (name.clone(), vec!["b".to_string()])).collect();
        let said = in_steps(fetch_many(client, &dir(&shared), &addresses, fetches)).await;
        assert_eq!(said, "");
        assert!(begun.elapsed() > RATE_WINDOW, "the copies did not pass a window");
        for name in &names {
            assert!(dir(&shared).join(name).exists(), "{name} is not here");
        }
        let _ = std::fs::remove_dir_all(dir(&shared));
    }

    /// A holder that sends a few bytes now and then, each piece well under QUIET, has its copy given up
    /// at the end of a window, and nothing of it is left; one whose last bytes came is kept, however
    /// slow it was.
    #[tokio::test(start_paused = true)]
    async fn a_trickling_holder_is_given_up_and_a_whole_blob_is_not() {
        let (piece, every) = (1000, Duration::from_secs(21));
        // (The last of 16 pieces comes at 315 s, the first past the window; 60 would take 20 minutes.)
        let blobs = vec![vec![1; 16 * piece], vec![2; 60 * piece]];
        let (shared, addresses, names) = trickling("copy-trickle", blobs, piece, every).await;
        let client = &shared.cluster.as_ref().unwrap().client;
        let whole = blake3::hash(&vec![1; 16 * piece]).to_hex()[..62].to_string();
        let endless = names.iter().find(|name| **name != whole).unwrap();
        let begun = tokio::time::Instant::now();
        let blobs = dir(&shared);
        let said = in_steps(fetch(client, &addresses["b"], endless, &blobs))
            .await
            .unwrap_err();
        assert!(said.contains("bytes a second"), "{said}");
        assert!(begun.elapsed() <= RATE_WINDOW + every * 3, "{:?}", begun.elapsed());
        let blobs = dir(&shared);
        in_steps(fetch(client, &addresses["b"], &whole, &blobs)).await.unwrap();
        let (have, others) = held(&dir(&shared));
        assert_eq!(have, BTreeSet::from([whole]));
        assert!(others.is_empty(), "the copy given up left {others:?}");
        let _ = std::fs::remove_dir_all(dir(&shared));
    }

    /// What a copy failed for is said by the next round, though another ended well after it; once, for
    /// as long as it goes on; and again when it fails after a copy that did not.
    #[tokio::test]
    async fn a_failed_copy_is_said_once_whatever_the_others_did() {
        let bad = std::cell::Cell::new(true);
        let mut start = |tasks: &mut tokio::task::JoinSet<CopyEnd>, name: String, _from: Vec<String>| {
            let fails = bad.get() && name == "d";
            tasks
                .spawn(async move {
                    if fails {
                        Err("d has no live holder".to_string())
                    } else {
                        Ok(())
                    }
                })
                .id()
        };
        let mut copies = Copies::default();
        let mut said = Vec::new();
        for failing in [true, true, false, true] {
            bad.set(failing);
            copies.round(round_of(&["d", "g", "h"]), &mut start);
            while let Some(ended) = copies.tasks.join_next_with_id().await {
                copies.ended(ended);
            }
            said.push(copies.news());
        }
        let d = || Some("d has no live holder".to_string());
        assert_eq!(said, [d(), None, None, d()]);
        // A round in which nobody can be asked for it does not make it new; one no longer wanted is.
        for (missing, wanted) in [(true, None), (false, d())] {
            copies.round(Vec::new(), &mut start);
            copies.forget_but(|name| missing && name == "d");
            copies.round(round_of(&["d"]), &mut start);
            let ended = copies.tasks.join_next_with_id().await.unwrap();
            copies.ended(ended);
            assert_eq!(copies.news(), wanted, "still missing: {missing}");
        }
    }

    /// A slow copy that is given up again and again is one failure, though it got further each time;
    /// another reason is another failure.
    #[tokio::test]
    async fn a_failure_whose_numbers_change_is_said_once() {
        let mut copies = Copies::default();
        let tries = std::cell::Cell::new(0);
        let mut start = |tasks: &mut tokio::task::JoinSet<CopyEnd>, _name: String, _from: Vec<String>| {
            tries.set(tries.get() + 1);
            let why = match tries.get() {
                tries @ 1..=3 => format!("moved {tries}000 bytes in 300 s (copies at once: {tries})"),
                _ => "connection refused".to_string(),
            };
            tasks.spawn(async move { Err(why) }).id()
        };
        let mut said = Vec::new();
        for _ in 0..5 {
            copies.round(round_of(&["d"]), &mut start);
            let ended = copies.tasks.join_next_with_id().await.unwrap();
            copies.ended(ended);
            said.extend(copies.news());
        }
        assert_eq!(
            said,
            ["moved 1000 bytes in 300 s (copies at once: 1)", "connection refused"]
        );
    }

    /// A blob whose holder has no address is not fetched at all: a copy that asked nobody would end as
    /// one that was made.
    #[test]
    fn a_fetch_is_not_offered_to_a_holder_with_no_address() {
        let fetches = vec![
            ("a".to_string(), vec!["known".to_string(), "unknown".to_string()]),
            ("b".to_string(), vec!["unknown".to_string()]),
        ];
        assert_eq!(
            asked_of(fetches, |node| node == "known"),
            [("a".to_string(), vec!["known".to_string()])]
        );
    }

    /// A round that took longer than ROUND (its write waited for a leader) is followed by a whole
    /// ROUND's wait, and not by the next at once.
    #[tokio::test(start_paused = true)]
    async fn a_round_that_took_long_is_followed_by_a_pause() {
        let (_keep, mut stopping) = watch::channel(false);
        let mut copies = Copies::default();
        let mut rounds = Rounds::new();
        for took in [ROUND * 4, Duration::from_secs(1), ROUND * 2] {
            assert!(matches!(rounds.wake(&mut copies, &mut stopping).await, Wake::Round));
            let began = tokio::time::Instant::now();
            tokio::time::advance(took).await;
            let ended = tokio::time::Instant::now();
            assert!(matches!(rounds.wake(&mut copies, &mut stopping).await, Wake::Round));
            let (since_began, since_ended) = (began.elapsed(), ended.elapsed());
            match took > ROUND {
                true => assert!(since_ended >= ROUND, "{since_ended:?} after a round of {took:?}"),
                false => assert!(since_began <= ROUND + Duration::from_millis(5), "{since_began:?}"),
            }
        }
    }

    /// A copy moving the floor in each window goes on, however long it takes (a slow line finishes);
    /// one that moves less than the floor in a window is given up.
    #[tokio::test(start_paused = true)]
    async fn a_copy_is_given_up_only_when_it_moves_under_the_floor_in_a_window() {
        let mut pace = Pace::new(tokio::time::Instant::now());
        let window = RATE_FLOOR * RATE_WINDOW.as_secs();
        tokio::time::advance(RATE_WINDOW).await;
        assert!(
            pace.check(tokio::time::Instant::now(), window).is_ok(),
            "a window at the floor"
        );
        tokio::time::advance(RATE_WINDOW).await;
        assert!(
            pace.check(tokio::time::Instant::now(), window + 1000).is_err(),
            "a trickle is given up"
        );
        // A 60 GB blob over 20 Mbit/s moves 2.5 MB a second, so 750 MB a window: far above the floor.
        assert!(20_000_000 / 8 * RATE_WINDOW.as_secs() > window);
    }

    /// The copies end every second, three at a time, and the rounds still come every ROUND: a copy
    /// ending does not restart the round's wait. (The loop is bounded, so a round that never comes
    /// fails the test rather than hanging it.)
    #[tokio::test(start_paused = true)]
    async fn a_copy_that_ends_every_second_does_not_hold_the_rounds_off() {
        let mut start = |tasks: &mut tokio::task::JoinSet<CopyEnd>, _name: String, _from: Vec<String>| {
            tasks
                .spawn(async {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    Ok(())
                })
                .id()
        };
        let mut copies = Copies::default();
        let names: Vec<(String, Vec<String>)> = (0..60).map(|n| (format!("{n:062}"), Vec::new())).collect();
        copies.round(names, &mut start);
        let (_keep, mut stopping) = watch::channel(false);
        let begun = tokio::time::Instant::now();
        let mut round_at = begun + ROUND;
        let (mut rounds, mut ends) = (0, 0);
        while rounds < 3 {
            ends += 1;
            assert!(ends <= 1000, "no round came in 1000 copy ends");
            match wake(&mut copies, round_at, &mut stopping).await {
                Wake::Round => {
                    rounds += 1;
                    round_at = tokio::time::Instant::now() + ROUND;
                }
                Wake::Ended(ended) => {
                    copies.ended(ended);
                    copies.refill(&mut start);
                }
                Wake::Stopped => panic!("the node did not stop"),
            }
        }
        assert!(
            begun.elapsed() <= ROUND * 3 + Duration::from_millis(100),
            "three rounds took {:?}",
            begun.elapsed()
        );
    }

    /// A holder heard from and silent for AWAY is not asked for a blob, and is never a reason to ask
    /// nothing: the fetch keeps the holders that are not silent. A holder not heard from yet is asked.
    #[test]
    fn a_fetch_is_not_offered_to_a_holder_silent_for_good() {
        let fetch = vec![(
            "a".repeat(62),
            vec!["dead".to_string(), "live".to_string(), "unheard".to_string()],
        )];
        let silent = ["dead"];
        assert_eq!(
            without_silent(fetch.clone(), &silent),
            [("a".repeat(62), vec!["live".to_string(), "unheard".to_string()])]
        );
        assert!(without_silent(fetch, &["dead", "live", "unheard"]).is_empty());
    }

    fn name_of(bytes: &[u8]) -> String {
        blake3::hash(bytes).to_hex()[..62].to_string()
    }

    fn package(version: &str, big: &str) -> kith_api::Resource {
        let package = json!({
            "apiVersion": "kith.dev/v1", "kind": "Package", "metadata": { "name": "web" },
            "spec": { "version": version, "files": { "templates/big.yaml": big, "templates/small.yaml": "small" } },
        });
        serde_json::from_value(package).unwrap()
    }

    fn apply(resource: kith_api::Resource) -> Command {
        let at = kith_api::store::now();
        let resources = vec![resource];
        Command::Apply { resources, at }
    }

    /// What the store holds under `key` for the Package's big file.
    fn big_of(shared: &Shared) -> String {
        let state = shared.store.lock().unwrap();
        let package = state.store.get("Package/web").unwrap();
        package.spec["files"]["templates/big.yaml"].as_str().unwrap().into()
    }

    fn blobs(shared: &Shared) -> BTreeSet<String> {
        let state = shared.store.lock().unwrap();
        state
            .store
            .list(Some("Blob"))
            .map(|blob| blob.metadata.name.clone())
            .collect()
    }

    /// Every member reads a file kept as a blob from format 11 on: before its mark none is made, for a
    /// build of an earlier format that led would stop at it.
    #[tokio::test]
    async fn no_file_is_a_blob_before_every_member_reads_one() {
        let (shared, _dir) = shared_with_blobs("spill-before", &[]).await;
        let text = "e".repeat(SPILL_MIN);
        for mark in [Command::MarkRegistration, Command::MarkDrain] {
            shared.write_at(mark).await.unwrap();
            shared.submit(apply(package("1.0.0", &text))).await.unwrap();
            assert_eq!(big_of(&shared), text);
        }
        shared.write_at(Command::MarkFields).await.unwrap();
        shared.submit(apply(package("1.0.0", &text))).await.unwrap();
        assert!(reference(&big_of(&shared)).is_some());
    }

    /// The Blob that holds a Package's file is the Package's: nobody deletes it, nor makes it theirs by
    /// putting the same bytes, while a kept revision names it; and no other blob is read for a file.
    #[tokio::test]
    async fn a_blob_of_a_packages_file_is_the_packages() {
        let (shared, _dir) = shared_with_blobs("spill-held", &[]).await;
        shared.write_at(Command::MarkFields).await.unwrap();
        let text = "h".repeat(SPILL_MIN);
        shared.submit(apply(package("1.0.0", &text))).await.unwrap();
        let key = format!("Blob/{SYSTEM}/{}", name_of(text.as_bytes()));
        {
            let state = shared.store.lock().unwrap();
            let blob = state.store.get(&key).unwrap().clone();
            let mut turned = blob.clone();
            turned.metadata.annotations.clear();
            put_first(&state.store, &[blob]).unwrap();
            assert!(put_first(&state.store, &[turned]).is_err_and(|why| why.contains(SPILLED)));
        }
        let delete = |key: &str| Command::Delete { key: key.into() };
        for who in [None, Some(&Caller::Admin)] {
            let refused = shared.submit_as(delete(&key), who).await;
            assert!(
                matches!(&refused, Err(Error::Invalid(why)) if why.contains("Package/web")),
                "{refused:?}"
            );
        }
        let refused = upload(&shared, SYSTEM, Body::from(text.clone())).await.unwrap_err();
        assert!(refused.contains("Package/web"), "{refused}");
        // (In a namespace of one's own the same bytes are one's own.)
        upload(&shared, "default", Body::from(text.clone())).await.unwrap();
        shared.submit(delete("Package/web")).await.unwrap();
        sweep(&shared).await;
        assert_eq!(blobs(&shared).len(), 1, "the one in default");

        let other = upload(&shared, SYSTEM, Body::from("a user's")).await.unwrap();
        let named = kith_packages::artifact::kept_as(other["name"].as_str().unwrap());
        let refused = read_files(&shared, &mut BTreeMap::from([("big".into(), named)])).await;
        assert!(refused.is_err_and(|why| why.contains("no blob of a Package's file")));
    }

    /// A Package's big file is a blob once every member reads one kept so, its writer is told of the
    /// Package alone, a render reads the file's text back, and the blob goes with the last kept
    /// revision that names it, not before (T-1022).
    #[tokio::test]
    async fn a_packages_big_file_is_a_blob_until_no_revision_names_it() {
        let (shared, _dir) = shared_with_blobs("spill", &[]).await;
        let (first, second) = ("x".repeat(SPILL_MIN), "y".repeat(SPILL_MIN));
        let write = |command| shared.submit_as(command, Some(&Caller::Admin));
        shared.write_at(Command::MarkFields).await.unwrap();
        let told = write(apply(package("1.0.0", &first))).await.unwrap();
        let kith_store::Done::Changes(changes) = told else {
            panic!("an apply is answered with its changes");
        };
        let keys: Vec<String> = changes.iter().map(|change| change.after.key()).collect();
        assert_eq!(keys, ["Package/web"]);
        let name = name_of(first.as_bytes());
        assert_eq!(big_of(&shared), kith_packages::artifact::kept_as(&name));
        assert_eq!(blobs(&shared), BTreeSet::from([name.clone()]));

        let mut read = BTreeMap::from([("big".to_string(), big_of(&shared)), ("small".into(), "small".into())]);
        read_files(&shared, &mut read).await.unwrap();
        assert_eq!((&read["big"], read["small"].as_str()), (&first, "small"));

        // Another text: the earlier revision, and so its blob, is still there to go back to.
        write(apply(package("1.0.1", &second))).await.unwrap();
        sweep(&shared).await;
        assert_eq!(blobs(&shared).len(), 2);
        let back = package("1.0.0", &kith_packages::artifact::kept_as(&name));
        write(apply(back)).await.unwrap();
        assert_eq!(big_of(&shared), kith_packages::artifact::kept_as(&name));

        shared
            .submit(Command::Delete {
                key: "Package/web".into(),
            })
            .await
            .unwrap();
        sweep(&shared).await;
        assert_eq!(blobs(&shared), BTreeSet::new(), "nothing names them any more");
        // And a file whose blob is gone says so instead of being rendered as its name.
        let named = kith_packages::artifact::kept_as(&name);
        let refused = read_files(&shared, &mut BTreeMap::from([("big".into(), named)])).await;
        assert!(refused.is_err_and(|why| why.contains("cannot be read")));
    }

    /// No Package is applied that names a blob which is not its own: a render would read it out.
    /// And a blob a user put with the same bytes is not relied on, for they may take it away.
    #[tokio::test]
    async fn a_package_names_no_blob_but_its_own_and_relies_on_none_of_a_users() {
        let (shared, _dir) = shared_with_blobs("spill-own", &[]).await;
        shared.write_at(Command::MarkFields).await.unwrap();
        let text = "z".repeat(SPILL_MIN);
        let put = upload(&shared, SYSTEM, Body::from(text.clone())).await.unwrap();
        let name = put["name"].as_str().unwrap().to_string();
        let named = package("1.0.0", &kith_packages::artifact::kept_as(&name));
        let refused = shared.submit_as(apply(named), Some(&Caller::Admin)).await;
        assert!(
            matches!(&refused, Err(Error::Invalid(why)) if why.contains("names the blob")),
            "{refused:?}"
        );
        let whole = shared
            .submit_as(apply(package("1.0.0", &text)), Some(&Caller::Admin))
            .await;
        whole.unwrap();
        assert_eq!(big_of(&shared), text);
        sweep(&shared).await;
        assert_eq!(blobs(&shared), BTreeSet::from([name]), "a user's blob is theirs");
    }

    /// What somebody signed goes in the log as it was signed, and what an owner made as it made it.
    #[tokio::test]
    async fn a_signed_or_an_owned_package_keeps_its_text() {
        let (shared, _dir) = shared_with_blobs("spill-as-is", &[]).await;
        shared.write_at(Command::MarkFields).await.unwrap();
        let text = "s".repeat(SPILL_MIN);
        let signed = Command::Signed {
            proposed_at: None,
            header: String::new(),
            method: "POST".into(),
            path: "/v1/apply".into(),
            body: String::new(),
            command: Box::new(apply(package("1.0.0", &text))),
        };
        let before = serde_json::to_value(&signed).unwrap();
        let (after, _) = spill(&shared, signed).await.unwrap();
        assert_eq!(serde_json::to_value(&after).unwrap(), before);
        let mut owned = package("1.0.0", &text);
        let owner = "Source/kith-system/all".to_string();
        owned.metadata.annotations.insert(crate::releases::OWNER.into(), owner);
        shared.submit(apply(owned)).await.unwrap();
        assert_eq!(big_of(&shared), text);
    }
}
