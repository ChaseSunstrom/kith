//! A Volume with `encrypted: true`: a file on its node under dm-crypt, its key held by the
//! cluster's other nodes.
//!
//! The volume is a file as big as its `size`, under the node's state (`encrypted/NS/NAME`).
//! It is given a block device (a loop device), opened under aes-xts with a 512-bit key (what
//! [`crate::crypt`] does for a node's whole state) and mounted where the volume's directory
//! would be: `volumes/NS/NAME`. Its file system starts as the small ext4 one kith OS carries
//! ([`SEED`]) and is grown to the file's size where it is mounted. A node that is not kith OS has
//! no seed: its file system is made by the `mkfs.ext4` on its PATH, with mkfs's own sizing.
//!
//! The key is made by the volume's node and never written there. Other control nodes keep it
//! in files of their own state (`volume-keys/NODE/NS/NAME`) and hand it to the volume's node
//! alone, over the cluster's mutual TLS, each time that node has to open the volume. A disk
//! taken from the node has the volume's file and no key; `kith node lock` has the others
//! refuse. A key is made only while the volume has no file, and another node has it before
//! anything is written under it; a key a node keeps is never written over.
//
// ponytail: a node with a lock record keeps the key wrapped under that record's secret (the disk's
// config partition), bound to the volume's node, namespace and name, so a copy of its state alone
// holds no key; the copies it kept before are wrapped at start, once: a plain one found after a wrapped
// one is refused, not read. One with no lock record keeps it as it is. A node that is not
// kith OS has no seed file: the file system is made by the mkfs.ext4 on its PATH. A cluster of one node
// has nobody to keep a key and no encrypted volume. What a Backup, an Image or a Share makes of the volume
// is not encrypted by this.
// Why a volume is not open is in the Volume's status (`reason`) and its node's log. A file system from the
// seed keeps the seed's journal (4 MiB) and its one inode for 32 KiB however big it grows; one made by mkfs
// has mkfs's journal and inode sizing for its size,
// and a volume whose `size` is raised is that big when it is next opened (`enlarge`: its node's next
// start, as it stays open while the node runs); it is never cut to a smaller one. A Volume that has been gone
// from the store for a day (`GONE`, tracked on each node across restarts and leader gaps)
// has its key copies erased where they are held (zeros,
// then unlinked) and its file unlinked (not shredded: the blocks are the disk's), closed first
// if it is open (unmounted, then its mapping removed: a mount in use is left, and tried again at
// the next round); a Volume of the name in the store keeps both, whatever it says. A node keeps
// the copy it holds for another's volume until that node's Node says (`status.encrypted`, a list,
// `[]` for none) it holds no file of it, and a day more. Once the Volume is gone, a full day
// without contact with its owner also expires a copy. While a volume is open its key is in kithd's memory on its node (as it is
// in the kernel's), for the nodes that join later. Each is left for later; the first to
// come is a key sealed to each holder's TPM.

use crate::Shared;
use crate::cluster::Peer;
use crate::view::Upstream;
use crate::volumes::Dir;
use axum::extract::{ConnectInfo, Path as Named, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use kith_api::store::Store;
use ring::rand::SecureRandom;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use zeroize::Zeroizing;

type VolumeKey = Zeroizing<Vec<u8>>;

/// Plain legacy files must be wiped on drop too, including on an error path.
fn read_copy(path: &Path) -> std::io::Result<VolumeKey> {
    std::fs::read(path).map(Zeroizing::new)
}

/// The file system every encrypted volume starts as: ext4, 8 MiB, made when kith OS is
/// built (os/build.sh).
pub const SEED: &str = "/usr/share/kith/volume.ext4";
const ROUND: Duration = Duration::from_secs(10);
/// Every so many rounds the nodes there are now are given the key: one that joined since
/// the volume was made keeps it too, and the volume outlives the nodes that had it first.
const SPREAD: u32 = 30;
/// How long a node has to answer about a key.
const QUIET: Duration = Duration::from_secs(5);
const KEY: usize = 64;

/// Where the volume's file is on its node.
fn backing(state: &Path, namespace: &str, name: &str) -> PathBuf {
    state.join("encrypted").join(namespace).join(name)
}

/// Whether the volume was made encrypted on this node: its file is there.
pub fn made(state: &Path, namespace: &str, name: &str) -> bool {
    backing(state, namespace, name).exists()
}

/// Where the volume is mounted on its node: its directory, as of any volume.
fn root(state: &Path, namespace: &str, name: &str) -> PathBuf {
    state.join("volumes").join(namespace).join(name)
}

/// Where another node keeps the volume's key: under the name of the node the volume is on,
/// so a Volume that is made to name another node is not that node's way to this key.
fn kept(state: &Path, dir: &Dir) -> PathBuf {
    let of = state.join("volume-keys").join(&dir.node);
    of.join(&dir.namespace).join(&dir.name)
}

/// The name of the volume's dm-crypt mapping (a mapping's name is short and has no `/`).
fn mapping(namespace: &str, name: &str) -> String {
    let hash = blake3::hash(format!("{namespace}/{name}").as_bytes()).to_hex();
    format!("kith-vol-{}", &hash[..16])
}

/// Whether the volume whose directory is `root` is open: a file system is mounted there.
pub fn open(root: &Path) -> bool {
    let on = |path: &Path| std::fs::metadata(path).map(|found| found.dev());
    matches!((on(root), root.parent().map(on)), (Ok(here), Some(Ok(above))) if here != above)
}

// ---- On the other nodes: keeping the key ----

/// The encrypted Volume `namespace`/`name`, if `node` is the node it is on and may have its
/// key now.
fn asked(store: &Store, namespace: &str, name: &str, node: &str) -> Result<Dir, String> {
    let dir = crate::volumes::dir(store, namespace, name).filter(|dir| dir.encrypted && dir.node == node);
    let dir = dir.ok_or("no encrypted volume of the node that asks is named so")?;
    // (A node that was deleted, its disk lost say, is no node of this cluster's any more.)
    if store.get(&format!("Node/{node}")).is_none() {
        return Err(format!("{node} is no node of this cluster"));
    }
    // (`kith node lock`: the cluster opens nothing of that node's, and a wiped one is gone.)
    let locked = |key: &kith_api::Resource| key.spec["locked"] == true || key.spec["wiped"] == true;
    if store.get(&format!("NodeKey/{node}")).is_some_and(locked) {
        return Err(format!("{node} is locked: nothing of its is opened"));
    }
    Ok(dir)
}

/// Keep `key` as the volume's. One that is kept already stays: the same is fine, another is
/// refused.
fn keep(state: &Path, dir: &Dir, key: &[u8]) -> Result<(), String> {
    keep_held(
        state,
        dir,
        key,
        crate::crypt::holder(),
        crate::crypt::bare_copies_refused(),
    )
}

/// [`keep`] with the holder's secret and whether its lock record is unread given: the copy is wrapped
/// under `secret`, or kept bare when there is none and it may be.
fn keep_held(state: &Path, dir: &Dir, key: &[u8], secret: Option<&[u8]>, unread: bool) -> Result<(), String> {
    if let Some(why) = bare_refusal(secret, unread) {
        return Err(why.into());
    }
    keep_under(state, dir, key, secret)
}

/// Why a key copy may not be kept bare now, if it may not: with no lock secret while this start
/// could not read its lock record (a copy of the state alone would hold the key).
fn bare_refusal(secret: Option<&[u8]>, unread: bool) -> Option<&'static str> {
    (secret.is_none() && unread).then_some("this node's lock record is not read: its key copy is not kept")
}

/// What a wrapped copy is bound to (its AAD): the node the volume is on, its namespace and name.
fn bound(node: &str, namespace: &str, name: &str) -> Vec<u8> {
    // (Each field after its length: a name with a `|` in it cannot be read as another split.)
    let mut bound = b"kith-vkey".to_vec();
    for field in [node, namespace, name] {
        bound.extend((field.len() as u64).to_le_bytes());
        bound.extend(field.as_bytes());
    }
    bound
}

/// The first line of a wrapped copy (format 2); then the wrapped key.
const STAMP: &[u8] = b"kith-volume-key format ";

/// A wrapped copy as it is kept: the stamp line (with [`KEY_FORMAT`]), then the wrapped key.
fn stamped(wrapped: &[u8]) -> Vec<u8> {
    [STAMP, format!("{KEY_FORMAT}\n").as_bytes(), wrapped].concat()
}

struct CopyLock {
    folder: File,
}

impl Drop for CopyLock {
    fn drop(&mut self) {
        // A child between fork and exec can still hold the same open file description.
        // Closing our descriptor alone would leave the directory locked until it exits or execs.
        let _ = self.folder.unlock();
    }
}

/// Keep the check, stage and rename together. Another writer in this directory
/// retries on the owner's next round instead of replacing a file still being written.
fn lock_copies(parent: &Path) -> std::io::Result<CopyLock> {
    let folder = File::open(parent)?;
    folder.try_lock()?;
    Ok(CopyLock { folder })
}

/// The separator cannot occur in a Volume name. A decimal suffix such as .9.1
/// is legal and must not turn a different volume's old temporary file into ours.
fn temp(parent: &Path, name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    parent.join(format!(".{name}~{}~{next}.new", std::process::id()))
}

fn staged_name(file: &str) -> Option<&str> {
    let rest = file.strip_prefix('.')?.strip_suffix(".new")?;
    let Some((name, suffix)) = rest.split_once('~') else {
        return Some(rest);
    };
    let (pid, sequence) = suffix.split_once('~')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits(pid) && digits(sequence)).then_some(name)
}

/// Only while holding the directory lock. An interrupted link may still share
/// the kept file's inode, so unlink the temporary name without writing to it.
fn sweep(parent: &Path, name: &str) -> std::io::Result<()> {
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        if entry.file_name().to_str().and_then(staged_name) == Some(name) {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// A file written whole at `new` (never there before), on the disk when this returns.
fn stage(new: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = File::options().write(true).create_new(true).mode(0o600).open(new)?;
    let written = std::io::Write::write_all(&mut file, bytes).and_then(|()| file.sync_all());
    // (A part written is no copy: gone, so no rename of it can put it over the bare key.)
    if written.is_err() {
        let _ = std::fs::remove_file(new);
    }
    written
}

/// [`keep`], the copy wrapped under `secret` (this node's lock record's) when there is one: a copy
/// of the state alone (a backup, a snapshot) then holds no key. With a secret, a bare copy of the
/// same key (kept before) is rewritten wrapped, atomically; a bare one of another key is refused.
fn keep_under(state: &Path, dir: &Dir, key: &[u8], secret: Option<&[u8]>) -> Result<(), String> {
    keep_with(state, dir, key, secret, stage)
}

fn keep_with(
    state: &Path,
    dir: &Dir,
    key: &[u8],
    secret: Option<&[u8]>,
    write: impl FnOnce(&Path, &[u8]) -> std::io::Result<()>,
) -> Result<(), String> {
    let path = kept(state, dir);
    let stored = Zeroizing::new(match secret {
        Some(secret) => stamped(&crate::crypt::wrap_bound(
            secret,
            &bound(&dir.node, &dir.namespace, &dir.name),
            key,
        )),
        // (A bare key that begins with the stamp would be read as a wrapped copy: not kept.)
        None if key.starts_with(STAMP) => return Err("a key that begins like a wrapped copy is not kept bare".into()),
        None => key.to_vec(),
    });
    let failed = |e: std::io::Error| format!("keeping the key: {e}");
    let parent = path.parent().unwrap_or(state);
    let mut made = std::fs::DirBuilder::new();
    made.recursive(true).mode(0o700).create(parent).map_err(failed)?;
    // Queue local PUTs on the blocking pool. Migration and writers in another
    // process still use the nonblocking directory lock and can retry next round.
    static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = WRITER.lock().expect("a volume key writer panicked");
    let guard = lock_copies(parent).map_err(failed)?;
    // Zeros are an erase cut short (forget writes them, then unlinks): no key, so it goes.
    if read_copy(&path).is_ok_and(|held| held.iter().all(|&b| b == 0)) {
        std::fs::remove_file(&path).map_err(failed)?;
    }
    // Whole under another name first, then given its name only if nothing has it: a key is
    // there entirely or not at all, and never in place of another.
    let new = temp(parent, &dir.name);
    let bare_here = secret.is_some() && read_copy(&path).is_ok_and(|bare| bare.as_slice() == key);
    // Repeated PUTs of an already stored key need no new file or directory scan.
    if !bare_here && let Ok(Some(held)) = held_under(state, dir, secret) {
        return if held.as_slice() == key {
            // A completed link whose temporary name was never removed.
            if path.metadata().map_err(failed)?.nlink() > 1 {
                sweep(parent, &dir.name).map_err(failed)?;
            }
            guard.folder.sync_all().map_err(failed)
        } else {
            Err("this node keeps another key for a volume of that name".into())
        };
    }
    sweep(parent, &dir.name).map_err(failed)?;
    let named = write(&new, &stored).and_then(|()| {
        if bare_here {
            std::fs::rename(&new, &path)
        } else {
            std::fs::hard_link(&new, &path)
        }
    });
    let _ = std::fs::remove_file(&new);
    match named {
        // (On the disk before the volume's node hears that it is kept.)
        Ok(()) => guard.folder.sync_all().map_err(failed),
        // (A bare copy that did not get its wrap is still no wrapped copy: not kept, so not "Ok".)
        Err(_) if bare_here => Err("the key copy kept here is not wrapped under this node's lock secret".into()),
        Err(e) => match held_under(state, dir, secret) {
            Ok(Some(held)) if held.as_slice() == key => Ok(()),
            Ok(Some(_)) => Err("this node keeps another key for a volume of that name".into()),
            Ok(None) => Err(failed(e)),
            Err(why) => Err(why.to_string()),
        },
    }
}

/// Whether a copy is named: not a `.NAME.new` that a put or a seal cut short left (it is no copy).
fn named(copy: &Found) -> bool {
    !copy
        .path
        .file_name()
        .is_some_and(|file| file.to_string_lossy().starts_with('.'))
}

/// Whether any named wrapped copy (format 2) is kept under `volume-keys` in `state`. (ponytail: someone who
/// deletes every wrapped copy resets this; a flag in the lock record on the config partition would not be.)
fn wrapped_kept(state: &Path) -> bool {
    found(state)
        .iter()
        .any(|copy| copy.owner.is_some() && wrapped_copy(copy))
}

/// Whether a named copy is wrapped (format 2): a `.NAME.new` a put or a seal cut short left is no copy.
fn wrapped_copy(copy: &Found) -> bool {
    named(copy) && read_copy(&copy.path).is_ok_and(|bytes| bytes.starts_with(STAMP))
}

/// Wrap every bare copy under `volume-keys` with `secret`, once: the copies kept before this build
/// had a lock secret to wrap with. Once any named copy is wrapped (format 2) nothing is wrapped any more,
/// and a bare copy found after that is refused by [`held_under`]: there is no marker to
/// delete, since a node that has written a wrapped copy has left the time before. A bare copy
/// left by a start cut short is made whole again when the volume's node gives the key (`keep_under`).
/// Whoever writes the state of a node that has no wrapped copy at all is not stopped by this
/// (ponytail: a flag in the lock record, on the config partition, would be).
fn seal_bare(state: &Path, secret: &[u8]) {
    if wrapped_kept(state) {
        return;
    }
    let all = found(state);
    for copy in all.into_iter().filter(|copy| copy.owner.is_some()) {
        let (Some(node), Some(parent), Some(file)) = (&copy.owner, copy.path.parent(), copy.path.file_name()) else {
            continue;
        };
        // (A temporary file of a put that did not end is `.name.new`; one already wrapped is not KEY long.
        // Zeros are an erase cut short: no key, never wrapped.)
        let guard = match lock_copies(parent) {
            Ok(folder) => folder,
            Err(e) => {
                eprintln!("kithd: cannot lock the key copies for {node}/{}: {e}", copy.namespace);
                continue;
            }
        };
        let Ok(bare) = read_copy(&copy.path) else { continue };
        if file.to_string_lossy().starts_with('.')
            || bare.len() != KEY
            || bare.starts_with(STAMP)
            || bare.iter().all(|&b| b == 0)
        {
            continue;
        }
        let stored = stamped(&crate::crypt::wrap_bound(
            secret,
            &bound(node, &copy.namespace, &copy.name),
            &bare,
        ));
        let new = temp(parent, &copy.name);
        let done = sweep(parent, &copy.name)
            .and_then(|()| stage(&new, &stored))
            .and_then(|()| std::fs::rename(&new, &copy.path))
            .and_then(|()| guard.folder.sync_all());
        match done {
            Ok(()) => eprintln!(
                "kithd: the key copy of {}/{} is wrapped under this node's lock secret",
                copy.namespace, copy.name
            ),
            Err(e) => {
                let _ = std::fs::remove_file(&new);
                eprintln!(
                    "kithd: the key copy of {}/{} is not wrapped (the volume's node gives it again): {e}",
                    copy.namespace, copy.name
                );
            }
        }
    }
}

/// The newest format of a kept key file this build reads. Format 1 is the bare key (`KEY` bytes),
/// which a node with no lock record still writes: a stamp ahead of it would make a kithd of a release
/// before it find no key where there is one. Format 2 is a copy wrapped under the holder's lock
/// secret (`kith-volume-key format 2\n`, then the wrapped key). A kithd of the release before this
/// one reads only bare keys, so it finds a format 2 copy as keeping none (not gated: a mixed upgrade only). A later
/// format is refused.
const KEY_FORMAT: u32 = 2;

#[derive(Debug)]
enum CopyError {
    Newer(String),
    Unreadable(String),
}

impl std::fmt::Display for CopyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Newer(message) | Self::Unreadable(message) => f.write_str(message),
        }
    }
}

/// The key this node keeps for the volume. A file of a format newer than this build reads is
/// refused, not taken for no key (T-0219).
fn held(state: &Path, dir: &Dir) -> Result<Option<VolumeKey>, CopyError> {
    held_under(state, dir, crate::crypt::holder())
}

/// [`held`], a wrapped copy opened with `secret` and the volume it is bound to: refused when there
/// is none, or it is not the one that wrapped it, or the copy is of another volume (not taken for
/// no key: a volume's node would make a new one). A bare copy is read with no secret, and with one
/// only while no wrapped copy is kept anywhere in the state (`wrapped_kept`): once one is, a bare one
/// is no copy this node wrote, and is refused.
fn held_under(state: &Path, dir: &Dir, secret: Option<&[u8]>) -> Result<Option<VolumeKey>, CopyError> {
    let path = kept(state, dir);
    // (A file that is there and not read is not "keeps none": the volume's node would make a new key.)
    let file = match read_copy(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CopyError::Unreadable(format!("its key copy is not read: {}", e.kind()))),
    };
    if let Some(rest) = file.strip_prefix(STAMP) {
        let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
        // (No digits: a damaged stamp, not a format newer than any this build has.)
        if digits == 0 {
            return Err(CopyError::Unreadable(
                "its key copy is neither a key nor a wrapped one".into(),
            ));
        }
        // (Digits too many for a u32 are a format newer than any this build reads.)
        let format: u32 = std::str::from_utf8(&rest[..digits])
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(u32::MAX);
        kith_store::refuse_newer(&path, format, KEY_FORMAT).map_err(CopyError::Newer)?;
        if format != KEY_FORMAT || rest.get(digits) != Some(&b'\n') {
            return Err(CopyError::Unreadable("invalid key copy format".into()));
        }
        let wrapped = &rest[digits + 1..];
        let opened = secret.and_then(|secret| {
            crate::crypt::unwrap_bound(secret, &bound(&dir.node, &dir.namespace, &dir.name), wrapped)
        });
        return opened.filter(|key| key.len() == KEY).map(Some).ok_or_else(|| {
            CopyError::Unreadable("its key copy is not one this node's lock secret wrapped for this volume".into())
        });
    }
    // (Zeros are an erase cut short, no key: forget writes them, then unlinks. Not served, and a key sent again takes its place.)
    if file.len() == KEY && file.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    // (A bare copy once a wrapped one is kept is the downgrade a copy of the state would be: refused.)
    if file.len() == KEY && secret.is_some() && wrapped_kept(state) {
        return Err(CopyError::Unreadable(
            "its key copy is not wrapped, and this node has a lock secret".into(),
        ));
    }
    // (Neither a bare key nor a stamped copy: damaged, or not ours. The `kith-vkey1` prefix of an
    // earlier draft never shipped, so no reader of it is kept.)
    match file.len() == KEY {
        true => Ok(Some(file)),
        false => Err(CopyError::Unreadable(
            "its key copy is neither a key nor a wrapped one".into(),
        )),
    }
}

/// The node at the other end and the volume it names, if it may have that volume's key.
fn theirs(shared: &Shared, peer: &Peer, namespace: &str, name: &str) -> Result<Dir, String> {
    let Some(crate::pki::Subject::Node(node, ..)) = &peer.subject else {
        return Err("this is for the cluster's nodes".into());
    };
    let state = shared.store.lock().expect("a handler panicked holding the store");
    // (Refused, not "keeps none": a node that asks a worker has heard nothing of the key.)
    if crate::access::is_worker(&state.store, shared.members.me()) {
        return Err("this node is a worker: it keeps no volume's key".into());
    }
    asked(&state.store, namespace, name, node)
}

/// `GET /v1/volume-key/NS/NAME` (members only): the key, for the volume's node alone. 204
/// when this node may be asked and keeps none.
pub async fn get(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Named((namespace, name)): Named<(String, String)>,
) -> Response {
    match (theirs(&shared, &peer, &namespace, &name), shared.logs.parent()) {
        (Err(why), _) => (StatusCode::FORBIDDEN, why).into_response(),
        (Ok(dir), Some(state)) => {
            let answer = held(state, &dir);
            // (The state's path is this node's: said in the log, not to the peer.)
            match &answer {
                Ok(Some(_)) => eprintln!("kithd: handed {} the key of its volume {namespace}/{name}", dir.node),
                Err(why) => eprintln!("kithd: the key of {namespace}/{name} is not read: {why}"),
                Ok(None) => {}
            }
            held_answer(answer)
        }
        (Ok(_), None) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// What a peer that asks for its volume's key is answered: the key; 204 when this node keeps none;
/// for a copy it cannot read, a 500 (never 204: that says none is kept) and a body in brief.
fn held_answer(held: Result<Option<VolumeKey>, CopyError>) -> Response {
    match held {
        Ok(Some(key)) => axum::body::Bytes::from_owner(key).into_response(),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(why) => {
            let body = match why {
                CopyError::Newer(_) => "its key copy is of a format newer than this kithd reads",
                CopyError::Unreadable(_) => "its key copy is not readable here",
            };
            (StatusCode::INTERNAL_SERVER_ERROR, body).into_response()
        }
    }
}

/// `PUT /v1/volume-key/NS/NAME` (members only): keep this key, from the volume's node alone.
pub async fn put(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Named((namespace, name)): Named<(String, String)>,
    key: axum::body::Bytes,
) -> Response {
    let dir = match theirs(&shared, &peer, &namespace, &name) {
        Ok(dir) if key.len() == KEY => dir,
        Ok(_) => return (StatusCode::BAD_REQUEST, "a key is 64 bytes").into_response(),
        Err(why) => return (StatusCode::FORBIDDEN, why).into_response(),
    };
    let Some(state) = shared.logs.parent().map(Path::to_path_buf) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    // Own the queued request as a zeroizing key, including on cancellation.
    let key = VolumeKey::new(key.into());
    match tokio::task::spawn_blocking(move || keep(&state, &dir, &key)).await {
        Ok(Ok(())) => StatusCode::OK.into_response(),
        Ok(Err(why)) => (StatusCode::CONFLICT, why).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

// ---- On the volume's node: opening it ----

/// What a node that was asked for the key said: the key, that it keeps none, or nothing
/// (no answer, or a refusal).
#[derive(Debug, Clone, PartialEq)]
enum Said {
    Key(VolumeKey),
    None,
    Nothing,
}

/// What to do about a volume that is not open.
#[derive(Debug, PartialEq)]
enum Plan {
    /// Open it with one of these keys (more than one only after a volume of the same name).
    Open(Vec<VolumeKey>),
    /// Make a key and the volume.
    Make,
    Wait(&'static str),
}

/// A key is made only for a volume with no file yet, and only when a node that could keep
/// it said it keeps none: never because nobody answered, and never over a file that is there.
fn plan(exists: bool, said: &[Said]) -> Plan {
    let key = |said: &Said| match said {
        Said::Key(key) => Some(key.clone()),
        _ => None,
    };
    let mut keys: Vec<_> = said.iter().filter_map(key).collect();
    kith_sort::by(&mut keys, |a, b| a.as_slice().cmp(b.as_slice()));
    keys.dedup();
    match (keys.is_empty(), exists, said.contains(&Said::None)) {
        (false, ..) => Plan::Open(keys),
        (true, false, true) => Plan::Make,
        (true, true, _) => Plan::Wait("no node that answers keeps its key"),
        (true, false, false) => Plan::Wait("its key is for the cluster's other nodes to keep, and none answers"),
    }
}

fn url(address: &str, dir: &Dir) -> String {
    format!("https://{address}/v1/volume-key/{}/{}", dir.namespace, dir.name)
}

async fn ask(client: &reqwest::Client, address: &str, dir: &Dir) -> Said {
    let Ok(Ok(answer)) = tokio::time::timeout(QUIET, client.get(url(address, dir)).send()).await else {
        return Said::Nothing;
    };
    match answer.status() {
        StatusCode::OK => match tokio::time::timeout(QUIET, answer.bytes()).await {
            Ok(Ok(key)) if key.len() == KEY => Said::Key(VolumeKey::new(key.into())),
            _ => Said::Nothing,
        },
        StatusCode::NO_CONTENT => Said::None,
        _ => Said::Nothing,
    }
}

/// Whether the node at `address` keeps `key` now.
async fn give(client: &reqwest::Client, address: &str, dir: &Dir, key: &[u8]) -> bool {
    let body = axum::body::Bytes::from_owner(Zeroizing::new(key.to_vec()));
    let sent = client.put(url(address, dir)).body(body).send();
    matches!(tokio::time::timeout(QUIET, sent).await, Ok(Ok(answer)) if answer.status().is_success())
}

/// The file at `path` as a device under `key`: a loop device, and the mapping `name` over it.
fn map(path: &Path, name: &str, key: &[u8]) -> Result<PathBuf, String> {
    // (No path in what it says: it is shown in the Volume's status, which namespace readers see; the log names the volume.)
    let said = |e: std::io::Error| format!("its file: {e}");
    let file = File::options().read(true).write(true).open(path).map_err(said)?;
    let sectors = file.metadata().map_err(said)?.len() / 512;
    // (One left by a start that got no further. One in use stays, and making it fails.)
    let _ = kith_dm_sys::remove(name);
    let (held, device) = kith_dm_sys::attach(&file).map_err(|e| format!("a loop device for it: {e}"))?;
    let mapped = kith_dm_sys::crypt(name, &device, 0, sectors, key).map_err(|e| format!("dm-crypt: {e}"));
    // (The mapping has the loop device open now, which goes when the mapping does.)
    drop(held);
    mapped
}

/// How long mkfs.ext4 may run on a volume's device before it is given up on (T-1683): a device that
/// stalls it must not stall the boot path, where `make` is awaited.
const MKFS_LIMIT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The file system a volume starts as, on `device`: the seed copied in, or with no seed (a node that
/// is not kith OS) the `mkfs.ext4` found on `path` run on it (T-1031), for at most `limit` (T-1683).
fn fresh_fs(
    device: &Path,
    seed: Option<File>,
    path: &std::ffi::OsStr,
    limit: std::time::Duration,
) -> Result<(), String> {
    let said = |e: std::io::Error| format!("making it: {e}");
    let Some(mut seed) = seed else {
        let Some(mkfs) = find_mkfs(path) else {
            return Err(format!(
                "{SEED} is absent (it comes with kith OS) and mkfs.ext4 is not on PATH"
            ));
        };
        // ponytail: sized by mkfs to the whole device; discard is off (a dm-crypt over a file has none to give).
        return run_mkfs(&mkfs, device, limit);
    };
    let mut through = File::options().write(true).open(device).map_err(said)?;
    std::io::copy(&mut seed, &mut through).map_err(said)?;
    through.sync_all().map_err(said)
}

/// Run `mkfs` on `device` for at most `limit` (T-1683). `-F` is no question on the null stdin; `-q`
/// keeps its progress out of the log. Its words go to the log, not the Volume's status (the namespace
/// reads that). A mkfs still running at the limit is killed, and reaped by a thread of its own: a
/// process stuck in device I/O may not die, and the boot path does not wait for it.
fn run_mkfs(mkfs: &Path, device: &Path, limit: std::time::Duration) -> Result<(), String> {
    let mut command = std::process::Command::new(mkfs);
    command
        .env_clear()
        .args(["-q", "-F", "-E", "nodiscard"])
        .arg(device)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    // (Awaited until it is collected: the controller's `reap_orphans` would else take how it ended.)
    let (mut child, awaited) = kith_runtime::spawn_awaited(|| command.spawn(), |child| Some(child.id()))
        .map_err(|e| format!("mkfs.ext4 on PATH could not be run: {}", e.kind()))?;
    // (Read on a thread of its own: a full pipe would stop mkfs, and the wait below has the limit.)
    let (words, read) = std::sync::mpsc::channel();
    if let Some(mut stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = std::io::Read::read_to_end(&mut stderr, &mut bytes);
            let _ = words.send(bytes);
        });
    }
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= limit => {
                stop(child, awaited);
                return Err(format!("mkfs.ext4 took longer than {limit:?}"));
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(e) => {
                stop(child, awaited);
                return Err(format!("mkfs.ext4 could not be waited for: {}", e.kind()));
            }
        }
    };
    if status.success() {
        return Ok(());
    }
    let bytes = read.recv_timeout(std::time::Duration::from_secs(1)).unwrap_or_default();
    eprintln!("kithd: mkfs.ext4 said: {}", String::from_utf8_lossy(&bytes).trim());
    Err(format!("mkfs.ext4 failed ({status})"))
}

/// Kill a mkfs.ext4 and wait a moment for it to go (review 2), so that its mapping can be removed after it.
/// One that does not go in that moment (stuck in device I/O) is left to a thread that reaps it: the boot
/// path does not wait for it.
fn stop(mut child: std::process::Child, awaited: kith_runtime::Awaited) {
    let _ = child.kill();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < until {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    std::thread::spawn(move || {
        let _ = child.wait();
        drop(awaited);
    });
}

/// The mkfs.ext4 in the first absolute directory of `path` that has one. A relative or empty element
/// is skipped: run by name, a search of it would look in kithd's working directory.
fn find_mkfs(path: &std::ffi::OsStr) -> Option<PathBuf> {
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("mkfs.ext4"))
        .find(|file| file.is_file())
}

/// Where mkfs.ext4 is looked for: kithd's own PATH, or a usual one when it has none (PID 1 may have
/// no PATH at all). An empty PATH has no directory, so no mkfs.ext4 is found in it.
fn mkfs_path(var: Option<std::ffi::OsString>) -> std::ffi::OsString {
    var.unwrap_or_else(|| "/usr/sbin:/sbin:/usr/bin:/bin".into())
}

/// Make the volume's file: `size` bytes, and the seed file system written through `key`.
fn make(state: &Path, dir: &Dir, key: &[u8], size: u64) -> Result<(), String> {
    let path = backing(state, &dir.namespace, &dir.name);
    let said = |e: std::io::Error| format!("making it: {e}");
    // (Mounted over, they would be hidden and still in the clear.)
    let before = std::fs::read_dir(root(state, &dir.namespace, &dir.name));
    if before.is_ok_and(|mut found| found.next().is_some()) {
        return Err("its directory has files from before it was encrypted: move them away first".into());
    }
    // (None on a node that is not kith OS: its file system is then made by the mkfs.ext4 it has.
    // A seed that is there and not read is no reason to make another kind of file system.)
    let mut seed = match File::open(SEED) {
        Ok(seed) => Some(seed),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("its seed file system: {e}")),
    };
    let parent = path.parent().unwrap_or(state);
    let mut made = std::fs::DirBuilder::new();
    made.recursive(true).mode(0o700).create(parent).map_err(said)?;
    // Under another name until the file system is in it: a file with the volume's name is
    // one that has been written under its key, and is never made again.
    let new = parent.join(format!(".{}.new", dir.name));
    let mut written = || {
        // A mapping of this name that a start left (it holds the blocks of its file) goes first (review 2).
        clear_stale(&mapping(&dir.namespace, &dir.name))?;
        let file = File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&new)
            .map_err(said)?;
        // All of it now: a volume has its size, and a state that fills up later takes nothing
        // from under the file system in it.
        let whole = nix::fcntl::fallocate(
            file.as_raw_fd(),
            nix::fcntl::FallocateFlags::empty(),
            0,
            (size & !4095) as i64,
        );
        whole.map_err(|e| format!("room for its {size} bytes: {e}"))?;
        let name = mapping(&dir.namespace, &dir.name);
        let device = map(&new, &name, key)?;
        let wrote = fresh_fs(&device, seed.take(), &mkfs_path(std::env::var_os("PATH")), MKFS_LIMIT);
        let closed = kith_dm_sys::remove(&name).map_err(|e| format!("its mapping could not be removed: {e}"));
        made_and_unmapped(wrote, closed)?;
        // (Its name on the disk too: what a workload then has written through it is under
        // a file that is still there after a power cut.)
        std::fs::rename(&new, &path).map_err(said)?;
        kith_api::sync_parent(&path).map_err(said)
    };
    written().inspect_err(|_| drop(std::fs::remove_file(&new)))
}

/// A mapping of `name` that is not there is no fault; one that is in use is said.
fn clear_stale(name: &str) -> Result<(), String> {
    clear_stale_with(name, kith_dm_sys::remove)
}

/// [`clear_stale`] with its removal given, for the test.
fn clear_stale_with(name: &str, remove: impl FnOnce(&str) -> std::io::Result<()>) -> Result<(), String> {
    match remove(name) {
        Ok(()) => Ok(()),
        // (No such device: device-mapper's ENXIO or ENOENT.)
        Err(e) if matches!(e.raw_os_error(), Some(code) if code == nix::errno::Errno::ENXIO as i32 || code == nix::errno::Errno::ENOENT as i32) => {
            Ok(())
        }
        Err(e) => Err(format!("a mapping of its name left by an earlier start is in use: {e}")),
    }
}

/// The end of making a volume: mkfs's failure is said first, and a mapping that would not go with it, since
/// the mapping holds the blocks of the file until it goes (review 2).
fn made_and_unmapped(made: Result<(), String>, closed: Result<(), String>) -> Result<(), String> {
    match (made, closed) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(why), Ok(())) | (Ok(()), Err(why)) => Err(why),
        (Err(why), Err(also)) => Err(format!("{why}; {also}")),
    }
}

/// Make the volume's file, which nothing has open, as long as `size` where it is shorter: all of the
/// room taken now, as [`make`] takes it. Whether it was. One that cannot be made longer is as it was.
/// (What is new in it is no part of the file system before [`mount`] grows that, so a stop between the
/// two is made good at the next open. A smaller `size` changes nothing: a file system is not cut.)
fn enlarge(path: &Path, size: u64) -> std::io::Result<bool> {
    let file = File::options().write(true).open(path)?;
    let (was, size) = (file.metadata()?.len(), size & !4095);
    if size <= was {
        return Ok(false);
    }
    let long = |size: u64| i64::try_from(size).map_err(|_| std::io::Error::from(std::io::ErrorKind::FileTooLarge));
    let more = nix::fcntl::fallocate(
        file.as_raw_fd(),
        nix::fcntl::FallocateFlags::empty(),
        long(was)?,
        long(size - was)?,
    );
    let more = more.map_err(std::io::Error::from).and_then(|()| file.sync_all());
    match more {
        Ok(()) => Ok(true),
        Err(e) => {
            // (A disk that filled up on the way can have given part of it.)
            file.set_len(was)?;
            Err(e)
        }
    }
}

/// What came of growing a file system by `grow`: with `strict`, one that did not is an error, for the
/// volume was just made and holds nothing yet; else it stays open as big as it was, and that is said:
/// what is in it is worth more than the room.
fn grown(grow: std::io::Result<()>, strict: bool) -> Result<Option<String>, String> {
    match grow {
        Ok(()) => Ok(None),
        Err(e) if strict => Err(format!("growing its file system to its size: {e}")),
        Err(e) => Ok(Some(format!(
            "it is open and smaller than its `size`: its file system could not be grown: {e}"
        ))),
    }
}

/// Open the volume's file under `key`, mount it, and grow its file system to the file: what is to be
/// said of it though it is open, if anything is ([`grown`]).
fn mount(state: &Path, dir: &Dir, key: &[u8], strict: bool) -> Result<Option<String>, String> {
    use nix::mount::MsFlags;
    let (name, root) = (
        mapping(&dir.namespace, &dir.name),
        root(state, &dir.namespace, &dir.name),
    );
    let path = backing(state, &dir.namespace, &dir.name);
    let size = std::fs::metadata(&path).map_or(0, |file| file.len());
    let device = map(&path, &name, key)?;
    // (Closed, as any made on the way to a Volume: `volumes::passable` opens the way to a shared one.)
    let mut made = std::fs::DirBuilder::new();
    made.recursive(true).mode(crate::volumes::CLOSED);
    made.create(&root).map_err(|e| format!("its directory: {e}"))?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOATIME;
    if let Err(e) = nix::mount::mount(Some(&device), &root, Some("ext4"), flags, None::<&str>) {
        let _ = kith_dm_sys::remove(&name);
        // (Under a key that is not its own there is no file system to find.)
        return Err(format!("mounting it: {e}"));
    }
    // (Asked each time: the kernel does nothing when it is that big already. One that was just made
    // and is not grown is closed again and tried at the next round.)
    let block = nix::sys::statvfs::statvfs(&root).map_or(4096, |stat| stat.fragment_size().max(512));
    grown(kith_dm_sys::grow(&root, size / block), strict).inspect_err(|_| {
        let _ = nix::mount::umount(&root);
        let _ = kith_dm_sys::remove(&name);
    })
}

/// What a node knows of the size of a volume of its, from one round to the next.
#[derive(Default)]
struct Sized {
    /// This kithd made it, and it was not open at its size yet.
    new: bool,
    /// Why it is open and smaller than its `size`.
    short: Option<String>,
}

/// Close every encrypted volume this node has open: before its state is unmounted.
pub fn close(state: &Path) {
    let inside = |path: PathBuf| std::fs::read_dir(path).into_iter().flatten().flatten();
    for namespace in inside(state.join("encrypted")) {
        for volume in inside(namespace.path()) {
            let (namespace, name) = (namespace.file_name(), volume.file_name());
            let (Some(namespace), Some(name)) = (namespace.to_str(), name.to_str()) else {
                continue;
            };
            if nix::mount::umount(&root(state, namespace, name)).is_ok() {
                let _ = kith_dm_sys::remove(&mapping(namespace, name));
            }
        }
    }
}

/// See to one volume of this node: open it if it is not, and every so often give its key
/// to the nodes there are. What was done, if anything was. A stop ends its waits for other nodes, and
/// nothing is begun after it; what is under way on this node's own disk is finished.
async fn tend(
    cluster: Option<&crate::cluster::Cluster>,
    peers: &[Upstream],
    state: &Path,
    (dir, size): (&Dir, u64),
    (key, sized): (&mut Option<VolumeKey>, &mut Sized),
    spread: bool,
    stopping: &mut watch::Receiver<bool>,
) -> Result<Option<&'static str>, String> {
    let is_open = open(&root(state, &dir.namespace, &dir.name));
    if is_open && !spread {
        return Ok(None);
    }
    let mut said = Vec::new();
    for peer in peers {
        // ponytail: one node after another, each given `QUIET` to answer; all at once when
        // a cluster is big enough for that to be felt.
        // (Each is the node it is, and not another at its address: a key is for that node's volume.)
        let Some(cluster) = cluster else { continue };
        let client = match cluster.to(peer) {
            Ok(client) => client,
            Err(why) => {
                eprintln!(
                    "kithd: no call to node {} for the key of {}/{}: {why}",
                    peer.name, dir.namespace, dir.name
                );
                continue;
            }
        };
        match &*key {
            Some(key) if is_open => drop(unless_stopped(stopping, give(&client, &peer.address, dir, key)).await),
            _ => said.extend(unless_stopped(stopping, ask(&client, &peer.address, dir)).await),
        }
    }
    if is_open {
        // (kithd started again under a volume that stayed open: the key is learned again.)
        let learned = said.into_iter().find_map(|said| match said {
            Said::Key(key) => Some(key),
            _ => None,
        });
        *key = key.take().or(learned);
        return Ok(None);
    }
    // (Who was not asked may have the key: nothing is planned on what the others said.)
    if *stopping.borrow() {
        return Ok(None);
    }
    let exists = backing(state, &dir.namespace, &dir.name).exists();
    let blocking = |work: Box<dyn FnOnce() -> Result<Option<String>, String> + Send>| async {
        let done = tokio::task::spawn_blocking(work).await;
        done.map_err(|e| e.to_string()).and_then(|done| done)
    };
    let (state, dir) = (state.to_path_buf(), dir.clone());
    let (keys, what) = match plan(exists, &said) {
        Plan::Wait(why) => return Err(why.into()),
        Plan::Open(keys) => (keys, "opened"),
        Plan::Make => {
            let mut new = Zeroizing::new(vec![0; KEY]);
            let filled = ring::rand::SystemRandom::new().fill(&mut new);
            filled.expect("the kernel gives random bytes");
            let mut keepers = 0;
            for peer in peers {
                let client = cluster.expect("a node answered").to(peer)?;
                let kept = unless_stopped(stopping, give(&client, &peer.address, &dir, &new)).await;
                keepers += usize::from(kept == Some(true));
            }
            if *stopping.borrow() {
                return Ok(None);
            }
            if keepers == 0 {
                return Err("no other node took its key to keep".into());
            }
            (vec![new], "made")
        }
    };
    if !exists {
        let (at, of, with) = (state.clone(), dir.clone(), keys[0].clone());
        blocking(Box::new(move || make(&at, &of, &with, size).map(|()| None))).await?;
        *sized = Sized { new: true, short: None };
    } else {
        // (Its `size` was raised since it was made. Its data is worth more than the room: it is opened
        // as it is when there is none.)
        let path = backing(&state, &dir.namespace, &dir.name);
        let of = format!("{}/{}", dir.namespace, dir.name);
        let longer = move || {
            Ok(match enlarge(&path, size) {
                Ok(true) => {
                    eprintln!("kithd: encrypted volume {of}: its file is {size} bytes now");
                    None
                }
                Ok(false) => None,
                Err(e) => Some(format!(
                    "it is open and smaller than its `size`: its file could not be made longer: {e}"
                )),
            })
        };
        sized.short = blocking(Box::new(longer)).await?;
    }
    let strict = sized.new;
    let mut failed = String::new();
    for tried in keys {
        let (at, of, with) = (state.clone(), dir.clone(), tried.clone());
        match blocking(Box::new(move || mount(&at, &of, &with, strict))).await {
            Ok(short) => {
                sized.new = false;
                sized.short = sized.short.take().or(short);
                *key = Some(tried);
                return Ok(Some(what));
            }
            Err(e) => failed = e,
        }
    }
    Err(format!("the key the cluster keeps does not open it: {failed}"))
}

/// The nodes that keep the keys of `me`'s volumes, as they are called: the other control
/// nodes. A worker is given none and asked for none.
fn keepers(store: &Store, me: &str) -> Vec<Upstream> {
    let others = store
        .list(Some("Node"))
        .filter(|node| node.metadata.name != me && node.spec["trust"] != "worker");
    others.filter_map(Upstream::of).collect()
}

/// What to write in the Volume's status so that it says `why` it is not open, or not as big as it is
/// to be (`None`: it is, and says nothing): the Patch for its key, if the status does not say that already.
fn reason_write(
    store: &Store,
    dir: &Dir,
    why: Option<&str>,
) -> Option<(String, serde_json::Map<String, serde_json::Value>)> {
    let key = format!("Volume/{}/{}", dir.namespace, dir.name);
    let volume = store.get(&key)?;
    let said = volume.status.as_ref().and_then(|status| status["reason"].as_str());
    // (At most 1 KiB, cut on a character: a worker's write of it is refused above that.)
    let end = why.map(|why| {
        (0..=why.len().min(1024))
            .rev()
            .find(|&i| why.is_char_boundary(i))
            .unwrap_or(0)
    });
    let why = why.zip(end).map(|(why, end)| &why[..end]);
    (said != why).then(|| (key, [("reason".to_string(), why.into())].into_iter().collect()))
}

/// How long a Volume has to be gone from the store before what its node and the others keep
/// of it is erased: the window in which applying it again brings back its file and its key.
const GONE: u64 = 86_400;

/// What is in `path` as (name, path). What starts with a `.` is the file of a start that got no
/// further (`keep` and a volume's file are each made under such a name first): left out unless
/// `strays` asks for it.
fn inside(path: &Path, strays: bool) -> Vec<(String, PathBuf)> {
    let found = std::fs::read_dir(path).into_iter().flatten().flatten();
    let named = found.filter_map(|entry| Some((entry.file_name().into_string().ok()?, entry.path())));
    named.filter(|(name, _)| strays || !name.starts_with('.')).collect()
}

/// The regular files in `path` (a link is none).
fn files(path: &Path, strays: bool) -> Vec<(String, PathBuf, (u64, u64))> {
    inside(path, strays)
        .into_iter()
        .filter_map(|(name, path)| {
            let m = std::fs::symlink_metadata(&path).ok()?;
            m.is_file().then(|| (name, path, (m.dev(), m.ino())))
        })
        .collect()
}

/// The folders in `path` (a link is none).
fn folders(path: &Path) -> Vec<(String, PathBuf)> {
    let real = |(_, path): &(String, PathBuf)| std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    inside(path, false).into_iter().filter(real).collect()
}

/// How many files a node says it holds: what its Node's write of them is refused above.
pub(crate) const HELD: usize = 1024;

/// The Volumes (`NAMESPACE/NAME`) whose files this node holds, in order: a Volume that is gone
/// from the store and not open has its file erased after [`GONE`], and the node's keepers keep
/// their copies of its key until it says it does not hold the file.
fn files_held(state: &Path) -> Option<Vec<String>> {
    // Only a missing top-level directory means there have been no files.
    // If a subdirectory disappears during the scan, wait for the next round.
    let root = state.join("encrypted");
    let folders = match std::fs::symlink_metadata(&root) {
        Ok(m) if m.is_dir() => std::fs::read_dir(&root).ok()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && state.is_dir() => return Some(Vec::new()),
        _ => return None,
    };
    let mut names = Vec::new();
    for folder in folders {
        let folder = folder.ok()?;
        let namespace = folder.file_name().into_string().ok()?;
        if namespace.starts_with('.') {
            continue;
        }
        if !folder.file_type().ok()?.is_dir() {
            return None;
        }
        for entry in std::fs::read_dir(folder.path()).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            if name.starts_with('.') {
                continue;
            }
            if !entry.file_type().ok()?.is_file() || names.len() == HELD {
                return None;
            }
            names.push(format!("{namespace}/{name}"));
        }
    }
    kith_sort::all(&mut names);
    Some(names)
}

/// What to write in `me`'s own Node so that it says which files it holds (`status.encrypted`:
/// `[]` for none, which is not the same as saying nothing), if it does not say that already.
fn held_write(
    store: &Store,
    me: &str,
    files: &[String],
) -> Option<(String, serde_json::Map<String, serde_json::Value>)> {
    let key = format!("Node/{me}");
    let said = store
        .get(&key)?
        .status
        .as_ref()
        .map_or(serde_json::Value::Null, |s| s["encrypted"].clone());
    let want = serde_json::Value::from(files);
    (said != want).then(|| (key, [("encrypted".to_string(), want)].into_iter().collect()))
}

/// Whether `what` (what went wrong with `at`) is news: it is not what was said of `at` last.
/// `None` (it went right) is not, and what goes wrong after it is.
fn news(said: &mut BTreeMap<String, String>, at: &str, what: Option<&str>) -> bool {
    let Some(what) = what else {
        said.remove(at);
        return false;
    };
    let new = said.get(at).is_none_or(|last| last != what);
    if new {
        said.insert(at.to_string(), what.to_string());
    }
    new
}

/// A file this node keeps for a Volume, as it is found on the disk.
struct Found {
    file: (u64, u64),
    namespace: String,
    name: String,
    path: PathBuf,
    /// The node a key copy is for: none for a volume's own file.
    owner: Option<String>,
}

/// What [`Timers::due`] looks at: the keys this node holds for other nodes' volumes
/// (`volume-keys/NODE/NS/NAME`, and the `.NAME.new` of a `keep` that was cut short, which holds
/// one too) and the files of its own (`encrypted/NS/NAME`). It reads the disk and nothing else:
/// not under the store's lock.
fn found(state: &Path) -> Vec<Found> {
    let mut all = Vec::new();
    for (owner, node) in folders(&state.join("volume-keys")) {
        for (namespace, folder) in folders(&node) {
            for (file, path, identity) in files(&folder, true) {
                // (Another name that starts with a `.` is none of ours.)
                let name = match file.strip_prefix('.') {
                    Some(_) => staged_name(&file).map(str::to_string),
                    None => Some(file.clone()),
                };
                let owner = Some(owner.clone());
                all.extend(name.map(|name| Found {
                    file: identity,
                    namespace: namespace.clone(),
                    name,
                    path,
                    owner,
                }));
            }
        }
    }
    for (namespace, folder) in folders(&state.join("encrypted")) {
        let own = files(&folder, false).into_iter();
        all.extend(own.map(|(name, path, file)| Found {
            file,
            namespace: namespace.clone(),
            name,
            path,
            owner: None,
        }));
    }
    all
}

/// Only the first plausible wall time anchors the journal. Clock steps while
/// this daemon is running cannot spend the remaining grace period.
#[derive(Default)]
struct RetentionClock(Option<(std::time::Instant, u64)>);

impl RetentionClock {
    fn seconds(&mut self, now: std::time::Instant, wall_us: i64) -> Option<u64> {
        if self.0.is_none() && wall_us >= crate::clock::FLOOR_US {
            self.0 = Some((now, wall_us as u64 / 1_000_000));
        }
        let (start, epoch) = self.0?;
        Some(epoch.saturating_add(now.saturating_duration_since(start).as_secs()))
    }
}

/// The time this file became eligible. The journal can supply only a time,
/// never a path to erase. A new file at the same path gets a new day.
#[derive(Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
struct Missing {
    file: (u64, u64),
    since: u64,
}

#[derive(Default)]
struct Timers {
    seen: BTreeMap<PathBuf, Missing>,
    dirty: bool,
}

impl Found {
    /// None until we know whether the owner is still in contact. A live
    /// owner gets to finish using its volume even after deletion.
    fn absent(&self, store: &Store, lost: impl Fn(&str) -> Option<Duration>) -> Option<bool> {
        let volume = format!("{}/{}", self.namespace, self.name);
        if store.get(&format!("Volume/{volume}")).is_some() {
            return Some(false);
        }
        let Some(owner) = &self.owner else { return Some(true) };
        let Some(node) = store.get(&format!("Node/{owner}")) else {
            return Some(true);
        };
        let files = node.status.as_ref().and_then(|s| s["encrypted"].as_array());
        if files.is_some_and(|files| !files.iter().any(|file| file == &volume)) {
            return Some(true);
        }
        // The timer runs only while both the Volume and contact with the
        // owner are absent. A fresh report resets the whole day.
        lost(owner).map(|elapsed| elapsed >= crate::members::GRACE)
    }

    fn unchanged(&self) -> bool {
        std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_file() && (m.dev(), m.ino()) == self.file)
    }
}

impl Timers {
    fn load(state: &Path) -> Self {
        let path = state.join("volume-gone.json");
        let seen = std::fs::read(path)
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default();
        Self { seen, dirty: false }
    }

    fn save(&mut self, state: &Path) -> std::io::Result<()> {
        if self.dirty {
            let bytes = serde_json::to_vec(&self.seen)?;
            crate::pki::write_whole(&state.join("volume-gone.json"), &bytes)?;
            self.dirty = false;
        }
        Ok(())
    }

    fn due(
        &mut self,
        store: Option<&Store>,
        found: Vec<Found>,
        now: u64,
        lost: impl Fn(&str) -> Option<Duration>,
    ) -> Vec<Found> {
        let Some(store) = store else { return Vec::new() };
        let mut next = BTreeMap::new();
        let mut due = Vec::new();
        for copy in found {
            let previous = self
                .seen
                .get(&copy.path)
                .filter(|m| m.file == copy.file && m.since <= now);
            let absent = copy.absent(store, &lost);
            match absent {
                Some(false) => continue,
                None if previous.is_none() => continue,
                _ => {}
            }
            let mark = previous.copied().unwrap_or(Missing {
                file: copy.file,
                since: now,
            });
            next.insert(copy.path.clone(), mark);
            if absent == Some(true) && now.saturating_sub(mark.since) >= GONE {
                due.push(copy);
            }
        }
        self.dirty |= self.seen != next;
        self.seen = next;
        due
    }
}

/// How long a round waits for its barrier before it gives up for now: the next round tries again.
const BARRIER_WAIT: Duration = Duration::from_secs(5);
/// What the barrier's failures are said under ([`news`]).
const BARRIER: &str = "the erase barrier";

/// A barrier that passed: this node's store holds what was committed when the round asked. Only
/// [`past_barrier`] makes one, and whatever erases asks for it.
struct Passed(());

/// What a round found to erase, before its barrier.
struct Due {
    /// The key copies and volume files that [`Timers::due`] listed.
    copies: Vec<Found>,
    /// The folder of the keys this node kept as a control node: its store says it is a worker.
    worker_keys: bool,
}

/// Ends when the node is stopping. (It asks for the value and not for its change: a stop that was seen
/// once is still a stop to whoever waits next.)
async fn stopped(stopping: &mut watch::Receiver<bool>) {
    let _ = stopping.wait_for(|stop| *stop).await;
}

/// What `work` gives. None: the node is stopping, and `work`, a wait for another node, is given up.
async fn unless_stopped<T>(stopping: &mut watch::Receiver<bool>, work: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        () = stopped(stopping) => None,
        done = work => Some(done),
    }
}

/// Waits for `barrier`, for [`BARRIER_WAIT`] at most (a late one is an error, like one that says no).
/// None: the node is stopping, and a shutdown is not kept waiting on a barrier.
async fn past_barrier(
    barrier: impl Future<Output = Result<(), String>>,
    stopping: &mut watch::Receiver<bool>,
) -> Option<Result<Passed, String>> {
    let done = unless_stopped(stopping, tokio::time::timeout(BARRIER_WAIT, barrier)).await?;
    Some(match done {
        Ok(said) => said.map(Passed),
        Err(_) => Err(format!("no answer in {} s", BARRIER_WAIT.as_secs())),
    })
}

/// Whether a key copy the timers say is due is erased now: only past the barrier, and only where
/// the store, as it is now, says the copy is absent (see [`Found::absent`]). Pure, so the rules run it.
fn erase_due(copy: &Found, store: &Store, _: &Passed, lost: impl Fn(&str) -> Option<Duration>) -> bool {
    copy.absent(store, lost) == Some(true)
}

/// Asks the store whether what is to go is still to go, and makes the step it is given while the store is
/// locked for that answer, so nothing comes between the two. False: it stays, and no step was made. The
/// step is a rename at most: a slow disk is not waited for under the store's lock.
type Gone<'a> = &'a dyn Fn(&dyn Fn() -> std::io::Result<()>) -> std::io::Result<bool>;

/// The end of the name of what is on its way out: renamed so under the store's lock and deleted outside
/// it. (A `~` is in no Volume's name.) What a start finds of it was given up before: [`sweep_retired`].
const RETIRED: &str = "~gone";

/// Where the worker's folder of keys is while it is deleted.
fn retired_keys(state: &Path) -> PathBuf {
    state.join(format!("volume-keys{RETIRED}"))
}

/// Deletes the retired folder of keys, if there is one.
fn sweep_retired_keys(state: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(retired_keys(state)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// Deletes what an earlier start had retired and did not get to delete.
fn sweep_retired(state: &Path) {
    let said = |at: &Path, e: std::io::Error| eprintln!("kithd: {} is not deleted: {e}", at.display());
    if let Err(e) = sweep_retired_keys(state) {
        said(&retired_keys(state), e);
    }
    for (_, folder) in folders(&state.join("encrypted")) {
        for (name, path, _) in files(&folder, true) {
            if name.starts_with('.')
                && name.ends_with(RETIRED)
                && let Err(e) = std::fs::remove_file(&path)
            {
                said(&path, e);
            }
        }
    }
}

/// Deletes the volume keys this node kept as a control node, if the store (`worker`, asked past the
/// barrier) still says it is a worker. Says whether they were deleted. The folder is given another
/// name in that moment: a key put here once the node is a control node again is in a new one.
fn remove_worker_keys(state: &Path, _: &Passed, worker: Gone) -> std::io::Result<bool> {
    sweep_retired_keys(state)?;
    let kept = state.join("volume-keys");
    if !kept.exists() || !worker(&|| std::fs::rename(&kept, retired_keys(state)))? {
        return Ok(false);
    }
    sweep_retired_keys(state).map(|()| true)
}

/// The erase part of a round, and the only way to it: what is `due` goes once `barrier` has passed, if the
/// store, read again after it, still says so ([`Gone`]). The erase (`forget`) is made outside the store's
/// lock: a slow disk can hold it up for long. Without the barrier nothing goes, and the round goes on.
/// Gives the paths that were erased; None: the node is stopping, and the round ends.
async fn erase_round(
    shared: &Arc<Shared>,
    state: &Path,
    due: Due,
    barrier: impl Future<Output = Result<(), String>>,
    stopping: &mut watch::Receiver<bool>,
    unsaid: &mut BTreeMap<String, String>,
    forget: impl Fn(&Path, &Found, Gone) -> std::io::Result<bool> + Send + 'static,
) -> Option<Vec<PathBuf>> {
    if due.copies.is_empty() && !due.worker_keys {
        return Some(Vec::new());
    }
    let passed = match past_barrier(barrier, stopping).await? {
        Ok(passed) => passed,
        Err(why) => {
            if news(unsaid, BARRIER, Some(&why)) {
                eprintln!(
                    "kithd: no volume key or file is erased for now, the store is not known to be current: {why}"
                );
            }
            return Some(Vec::new());
        }
    };
    news(unsaid, BARRIER, None);
    let (shared, at, stop) = (shared.clone(), state.to_path_buf(), stopping.clone());
    let step = tokio::task::spawn_blocking(move || {
        let worker_keys = match due.worker_keys {
            true => remove_worker_keys(&at, &passed, &|step| {
                let held = shared.store.lock().expect("a handler panicked holding the store");
                match crate::access::is_worker(&held.store, shared.members.me()) {
                    true => step().map(|()| true),
                    false => Ok(false),
                }
            }),
            false => Ok(false),
        };
        let mut copies = Vec::new();
        for copy in due.copies {
            // (A stop is not kept waiting on the copies that are left: they are due at the next start.)
            if *stop.borrow() || shared.raft.metrics().borrow().current_leader.is_none() {
                break;
            }
            let gone = |step: &dyn Fn() -> std::io::Result<()>| {
                let held = shared.store.lock().expect("a handler panicked holding the store");
                let lost = |owner: &str| shared.members.lost_for(owner, std::time::Instant::now());
                match erase_due(&copy, &held.store, &passed, lost) {
                    true => step().map(|()| true),
                    false => Ok(false),
                }
            };
            match forget(&at, &copy, &gone) {
                Ok(false) => {}
                done => copies.push((done, copy.path)),
            }
        }
        (worker_keys, copies)
    });
    // (An erase that hangs in the kernel does not hold up a stop: it is left to its thread, and no other is
    // begun. One that is cut short is due again at the next start, as after a loss of power.)
    let done = tokio::select! {
        biased;
        done = step => done,
        () = stopped(stopping) => return None,
    };
    // (A step that panicked has said so itself: what is left is due at the next round.)
    let Ok((worker_keys, copies)) = done else {
        return Some(Vec::new());
    };
    match worker_keys {
        Ok(gone) => {
            news(unsaid, "volume-keys", None);
            if gone {
                eprintln!("kithd: this node is a worker: the volume keys it kept are deleted");
            }
        }
        Err(e) => {
            if news(unsaid, "volume-keys", Some(&e.to_string())) {
                eprintln!(
                    "kithd: this node is a worker, and the volume keys it kept are not deleted (tried again later): {e}"
                );
            }
        }
    }
    let mut erased = Vec::new();
    for (done, path) in copies {
        let at = path.display().to_string();
        match done {
            Ok(_) => {
                news(unsaid, &at, None);
                eprintln!("kithd: {at} is erased: its Volume has been gone for a day");
                erased.push(path);
            }
            Err(e) => {
                if news(unsaid, &at, Some(&e.to_string())) {
                    eprintln!("kithd: {at} is not erased (tried again later): {e}");
                }
            }
        }
    }
    Some(erased)
}

/// Erase a key kept in `path`: written over with zeros, then unlinked. One that is not there
/// is erased.
fn erase(path: &Path) -> std::io::Result<()> {
    let zeros = || {
        let flags = nix::fcntl::OFlag::O_NOFOLLOW.bits();
        let mut file = File::options().write(true).custom_flags(flags).open(path)?;
        let len = file.metadata()?.len();
        // (A key is 64 bytes; a stray file here is not read whole.)
        std::io::Write::write_all(&mut file, &vec![0; len.min(1 << 20) as usize])?;
        file.sync_all()
    };
    match zeros().and_then(|()| std::fs::remove_file(path)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// Erase what [`Timers::due`] listed: a key kept under `state`'s `volume-keys` is written over and
/// unlinked; a volume's file (as big as the volume) is only unlinked, after it is closed: its
/// root unmounted if that is mounted, and its mapping removed if there is one (whether or not
/// the root is mounted: an unmount that went through and a removal that did not leave a mapping
/// over the file). One still in use stays open and is an error, to be tried again at the next
/// round, and the file stays. One that is not there is erased. False: it is not the file the timers saw,
/// or the store does not say that it is `gone` any more, and it stays.
/// The store is asked about a key copy under the lock of the copy's folder ([`lock_copies`]), which the
/// erase then keeps: a key that this node says it keeps, for a Volume made again, was put before
/// (and the store has that Volume) or is put after (and is a new file).
fn forget(state: &Path, copy: &Found, gone: Gone) -> std::io::Result<bool> {
    let folder = copy.path.parent().filter(|_| copy.owner.is_some());
    let _guard = match folder.map(lock_copies).transpose() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        guard => guard?,
    };
    if !copy.unchanged() || !gone(&|| Ok(()))? {
        return Ok(false);
    }
    let umount = |at: &Path| nix::mount::umount(at).map_err(std::io::Error::from);
    forget_with(state, &copy.path, &umount, &kith_dm_sys::remove, gone)
}

/// [`forget`], with `umount` (a volume's root) and `unmap` (its mapping's name) to close it. A
/// mapping that is not there (no such device, or no device mapper at all) is closed. Closing takes
/// its time, so the store is asked again after it, and the file is retired in that moment.
fn forget_with(
    state: &Path,
    path: &Path,
    umount: &dyn Fn(&Path) -> std::io::Result<()>,
    unmap: &dyn Fn(&str) -> std::io::Result<()>,
    gone: Gone,
) -> std::io::Result<bool> {
    if path.starts_with(state.join("volume-keys")) {
        return erase(path).map(|()| true);
    }
    let named = |path: &Path| path.file_name()?.to_str().map(str::to_string);
    if let (Some(name), Some(namespace)) = (named(path), path.parent().and_then(named)) {
        let at = root(state, &namespace, &name);
        if open(&at) {
            umount(&at)?;
        }
        match unmap(&mapping(&namespace, &name)) {
            Err(e)
                if matches!(
                    e.raw_os_error().map(nix::errno::Errno::from_raw),
                    Some(nix::errno::Errno::ENXIO | nix::errno::Errno::ENOENT)
                ) => {}
            done => done?,
        }
    }
    let retired = path.with_file_name(format!(".{}{RETIRED}", named(path).unwrap_or_default()));
    let done = match gone(&|| std::fs::rename(path, &retired)) {
        Ok(true) => std::fs::remove_file(&retired),
        Ok(false) => return Ok(false),
        Err(e) => Err(e),
    };
    match done {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        done => done.map(|()| true),
    }
}

/// Keeps this node's encrypted volumes open.
pub async fn run(shared: Arc<Shared>, state: PathBuf, stopping: watch::Receiver<bool>) {
    let asked = shared.clone();
    let barrier = || async { crate::cluster::committed_here(&asked).await.map_err(|e| e.to_string()) };
    rounds(shared, state, stopping, barrier).await
}

/// [`run`], with `barrier` to say that this node's store holds what the cluster has committed: asked once in
/// a round that has something to erase ([`erase_round`]).
async fn rounds<F: Future<Output = Result<(), String>>>(
    shared: Arc<Shared>,
    state: PathBuf,
    mut stopping: watch::Receiver<bool>,
    barrier: impl Fn() -> F,
) {
    let me = shared.members.me().to_string();
    // The keys of the volumes that are open (for the nodes that join later), and what was
    // last said of each that is not, so that it is said once.
    let mut keys: BTreeMap<String, Option<VolumeKey>> = BTreeMap::new();
    let mut sizes: BTreeMap<String, Sized> = BTreeMap::new();
    let mut said: BTreeMap<String, String> = BTreeMap::new();
    // What failed to be erased or written, by path or key, said once like `said`.
    let mut unsaid: BTreeMap<String, String> = BTreeMap::new();
    let mut round = 0u32;
    // Carry time across restarts, but use elapsed time within this process.
    let mut timers = Timers::load(&state);
    let mut clock = RetentionClock::default();
    // What the last start was deleting goes first. Then the copies kept before this node had a secret to wrap them
    // with are wrapped (once), before the first round.
    let at = state.clone();
    let ready = tokio::task::spawn_blocking(move || {
        sweep_retired(&at);
        if let Some(secret) = crate::crypt::holder() {
            seal_bare(&at, secret);
        }
    });
    let _ = ready.await;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(ROUND) => {}
            () = stopped(&mut stopping) => return,
        }
        let led = shared.raft.metrics().borrow().current_leader.is_some();
        // (What is on the disk is read before the store is, and not while it is locked.)
        let on_disk = match led {
            true => {
                let at = state.clone();
                tokio::task::spawn_blocking(move || found(&at))
                    .await
                    .unwrap_or_default()
            }
            false => Vec::new(),
        };
        let (mine, peers, forgot, worker_keys) = {
            let held = shared.store.lock().expect("a handler panicked holding the store");
            // A worker that was a control node before deletes what it kept then, once its store has
            // caught up (below): a store that is behind may not yet know what it is a worker of.
            // (Or what is left of it, where the last round could not delete it all.)
            let kept = state.join("volume-keys").exists() || retired_keys(&state).exists();
            let worker_keys = kept && crate::access::is_worker(&held.store, &me);
            let now = std::time::Instant::now();
            let leader = led && shared.raft.metrics().borrow().current_leader.is_some();
            let forgot = match clock.seconds(now, crate::clock::now_us()) {
                Some(epoch) => timers.due(leader.then_some(&held.store), on_disk, epoch, |owner| {
                    shared.members.lost_for(owner, now)
                }),
                None => Vec::new(),
            };
            (
                crate::volumes::encrypted(&held.store, &me),
                keepers(&held.store, &me),
                forgot,
                worker_keys,
            )
        };
        if timers.dirty {
            let at = state.clone();
            let saved = tokio::task::spawn_blocking(move || {
                let result = timers.save(&at);
                (timers, result)
            })
            .await;
            let Ok((current, result)) = saved else {
                timers = Timers::default();
                continue;
            };
            timers = current;
            if news(
                &mut unsaid,
                "volume-gone.json",
                result.err().map(|e| e.to_string()).as_deref(),
            ) {
                eprintln!("kithd: could not persist volume deletion times, retrying");
            }
        }
        // A worker's keys go once its trust is known to be current, and an expired copy once this store
        // holds what the leader committed: a store that is behind may not have a Volume that was deleted
        // and created again while this node was away. A worker that runs from a view has no Raft to hold
        // that barrier (it is shut down there), so a view line from its control node since this start
        // stands for it: for its trust alone, no copy is erased on a view's word.
        let viewed = shared.view.borrow().is_some();
        let confirmed = shared.view_confirmed.load(std::sync::atomic::Ordering::Relaxed);
        let current = async {
            match (viewed, confirmed) {
                (false, _) => barrier().await,
                (true, true) => Ok(()),
                (true, false) => Err("no view from a control node yet".to_string()),
            }
        };
        let copies = if viewed || timers.dirty { Vec::new() } else { forgot };
        let due = Due { copies, worker_keys };
        let erased = erase_round(&shared, &state, due, current, &mut stopping, &mut unsaid, forget);
        let Some(erased) = erased.await else { return };
        for path in erased {
            // (Its key goes from memory too: that is for a volume's own file.)
            if let (Some(name), Some(namespace)) = (path.file_name(), path.parent().and_then(Path::file_name))
                && !path.starts_with(state.join("volume-keys"))
            {
                keys.remove(&format!("{}/{}", namespace.to_string_lossy(), name.to_string_lossy()));
            }
        }
        // Which files it holds, in its own Node: its keepers erase their copies of a key only when it lets go.
        let write = files_held(&state).and_then(|files| {
            let held = shared.store.lock().expect("a handler panicked holding the store");
            held_write(&held.store, &me, &files)
        });
        if let Some((key, fields)) = write {
            let statuses = vec![(key.clone(), fields)];
            let write = shared.submit(kith_store::Command::Patch { statuses });
            let Some(done) = unless_stopped(&mut stopping, write).await else {
                return;
            };
            let failed = done.err().map(|e| e.to_string());
            if news(&mut unsaid, &key, failed.as_deref()) {
                eprintln!(
                    "kithd: {key} did not say which volume files it holds (tried again later): {}",
                    failed.unwrap_or_default()
                );
            }
        }
        round += 1;
        let cluster = shared.cluster.as_ref();
        for (dir, size) in mine {
            // (A volume takes its time to open, and longer with its keepers away: none is begun past a stop.)
            if *stopping.borrow() {
                return;
            }
            let name = format!("{}/{}", dir.namespace, dir.name);
            let key = keys.entry(name.clone()).or_default();
            let spread = round.is_multiple_of(SPREAD);
            let sized = sizes.entry(name.clone()).or_default();
            let outcome = tend(
                cluster,
                &peers,
                &state,
                (&dir, size),
                (key, sized),
                spread,
                &mut stopping,
            )
            .await;
            match &outcome {
                Ok(None) => {}
                Ok(Some(what)) => {
                    said.remove(&name);
                    eprintln!(
                        "kithd: {what} the encrypted volume {name}: its key is kept by the cluster's other nodes"
                    );
                    if let Some(short) = &sized.short {
                        eprintln!("kithd: the encrypted volume {name}: {short}");
                    }
                }
                Err(why) if said.get(&name) != Some(why) => {
                    eprintln!("kithd: the encrypted volume {name} is not open: {why}");
                    said.insert(name, why.clone());
                }
                Err(_) => {}
            }
            // In the Volume's status too, where `kith get volumes` shows it: what the log says, until it is
            // open; and while it is open and too small, that.
            let write = {
                let held = shared.store.lock().expect("a handler panicked holding the store");
                let why = outcome.as_ref().err().or(sized.short.as_ref());
                reason_write(&held.store, &dir, why.map(String::as_str))
            };
            if let Some((key, fields)) = write {
                let statuses = vec![(key.clone(), fields)];
                let write = shared.submit(kith_store::Command::Patch { statuses });
                let Some(done) = unless_stopped(&mut stopping, write).await else {
                    return;
                };
                let failed = done.err().map(|e| e.to_string());
                if news(&mut unsaid, &key, failed.as_deref()) {
                    eprintln!(
                        "kithd: the status of {key} was not written (tried again later): {}",
                        failed.unwrap_or_default()
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::barrier::gone_now;
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// [`super::forget_with`] of what the store says is gone, however often it is asked.
    fn forget_with(
        state: &Path,
        path: &Path,
        umount: &dyn Fn(&Path) -> std::io::Result<()>,
        unmap: &dyn Fn(&str) -> std::io::Result<()>,
    ) -> std::io::Result<bool> {
        super::forget_with(state, path, umount, unmap, &gone_now)
    }

    /// The erase of the key copy at `path`, which has nothing to close.
    fn forget(state: &Path, path: &Path) -> std::io::Result<bool> {
        forget_with(state, path, &|_| unreachable!(), &|_| unreachable!())
    }

    /// The controller collects every child nobody waits for, in the same process: a mkfs that ended just
    /// before is still this one's to hear of. (In a process of its own: what it reaps would else be
    /// another test's.)
    #[test]
    fn encrypted_mkfs_is_heard_of_while_orphans_are_reaped() {
        use std::os::unix::fs::PermissionsExt;
        const ALONE: &str = "KITH_TEST_REAPS_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let mut again = std::process::Command::new(std::env::current_exe().unwrap());
            again.args([
                "--exact",
                "encrypted::tests::encrypted_mkfs_is_heard_of_while_orphans_are_reaped",
                "--nocapture",
            ]);
            again
                .env(ALONE, "1")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let (child, _awaited) = kith_runtime::spawn_awaited(|| again.spawn(), |child| Some(child.id())).unwrap();
            let done = child.wait_with_output().unwrap();
            let said = [done.stdout, done.stderr].concat();
            let said = String::from_utf8_lossy(&said);
            assert!(done.status.success() && said.contains("1 passed"), "{said}");
            return;
        }
        let dir = crate::scratch::Scratch::new("kithd-mkfs-reaped");
        let mkfs = dir.join("mkfs.ext4");
        std::fs::write(&mkfs, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&mkfs, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::thread::spawn(|| {
            loop {
                kith_runtime::reap_orphans(&[]);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
        for n in 0..20 {
            assert_eq!(
                run_mkfs(&mkfs, &dir, std::time::Duration::from_secs(10)),
                Ok(()),
                "the {n}th"
            );
        }
    }

    /// A kept key file is raw bytes in format 1 (what a kithd before the stamp wrote, and still
    /// writes); a later format begins with its stamp. One newer than this kithd reads is refused,
    /// not taken for no key, and not for another volume's (T-0219).
    #[test]
    fn state_file_format_volume_key_newer_is_refused() {
        let dir = Dir {
            namespace: "default".into(),
            name: "vault".into(),
            node: "a".into(),
            path: String::new(),
            encrypted: true,
        };
        let state = state("key-format");
        let file = kept(&state, &dir);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let key = [7u8; KEY];
        std::fs::write(&file, key).unwrap();
        assert_eq!(
            held(&state, &dir).unwrap().as_deref().map(Vec::as_slice),
            Some(&key[..])
        );
        let newer = KEY_FORMAT + 1;
        std::fs::write(
            &file,
            [format!("kith-volume-key format {newer}\n").as_bytes(), &key].concat(),
        )
        .unwrap();
        let said = held(&state, &dir).unwrap_err().to_string();
        assert!(
            said.contains(&format!("format {newer}")) && said.contains(&format!("up to format {KEY_FORMAT}")),
            "{said}"
        );
    }

    fn vault() -> Dir {
        Dir {
            namespace: "default".into(),
            name: "vault".into(),
            node: "a".into(),
            path: String::new(),
            encrypted: true,
        }
    }

    #[test]
    fn encrypted_key_copy_lock_ends_with_the_writer_even_after_a_fork() {
        let state = crate::scratch::Scratch::new("kith-copy-lock");
        let writer = lock_copies(&state).unwrap();
        // Like a descriptor inherited by a child before exec, this shares the open file description.
        let inherited = writer.folder.try_clone().unwrap();
        assert_eq!(
            lock_copies(&state).err().unwrap().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(writer);
        let next = lock_copies(&state).unwrap();
        drop(inherited);
        assert_eq!(
            lock_copies(&state).err().unwrap().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(next);
    }

    /// A volume whose `size` was raised is as big when it is next opened; what is in it stays, and
    /// one with no room for that, or given a smaller size, opens as it was.
    #[test]
    fn encrypted_volume_file_grows_to_its_size_and_is_never_cut() {
        let state = state("enlarge");
        let path = state.join("vault");
        std::fs::write(&path, vec![7u8; 8192]).unwrap();
        let len = || std::fs::metadata(&path).unwrap().len();
        assert!(enlarge(&path, 100_000).unwrap());
        assert_eq!(len(), 98_304, "whole blocks, as it is made");
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes[..8192].iter().all(|b| *b == 7) && bytes[8192..].iter().all(|b| *b == 0));
        for size in [100_000, 98_304, 8192, 0] {
            assert!(!enlarge(&path, size).unwrap(), "{size}");
        }
        for size in [1 << 60, u64::MAX] {
            assert!(enlarge(&path, size).is_err(), "{size}");
            assert_eq!(len(), 98_304);
        }
        // `tend` does it before the volume is opened, and only where there is a file already.
        let source = include_str!("encrypted.rs");
        let tend = &source[source.find("async fn tend(").unwrap()..];
        let at = |what: &str| tend.find(what).unwrap();
        assert!(at("make(&at, &of, &with, size)") < at("enlarge(&path, size)"));
        assert!(at("enlarge(&path, size)") < at("mount(&at, &of, &with, strict)"));
    }

    /// A file system the kernel will not grow: the volume that was open before opens as it was and
    /// says so, and one that was just made is an error, as before.
    #[test]
    fn encrypted_volume_that_cannot_grow_opens_as_it_was_and_says_so() {
        let refused = || Err(std::io::Error::from_raw_os_error(nix::errno::Errno::EPERM as i32));
        let said = grown(refused(), false).expect("it stays open").expect("it is said");
        assert!(
            said.contains("smaller than its `size`") && said.contains("not permitted"),
            "{said}"
        );
        assert!(grown(refused(), true).unwrap_err().contains("growing its file system"));
        assert_eq!((grown(Ok(()), false), grown(Ok(()), true)), (Ok(None), Ok(None)));
        // And it is in the Volume's status, open as it is, until it is as big as it is to be.
        let mut store = Store::default();
        let volume = serde_json::json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "vault" },
                                         "spec": { "node": "a", "path": "x", "size": "1Gi", "encrypted": true } });
        store.apply_all(vec![serde_json::from_value(volume).unwrap()]).unwrap();
        let dir = crate::volumes::dir(&store, "default", "vault").unwrap();
        let (_, fields) = reason_write(&store, &dir, Some(&said)).unwrap();
        assert_eq!(fields["reason"], said);
    }

    #[test]
    fn encrypted_restart_with_the_key_on_a_peer_opens_the_volume() {
        let (peer, own) = (state("restart-peer"), state("restart-own"));
        let dir = asked(&store(""), "default", "vault", "a").unwrap();
        let key = VolumeKey::new(vec![7; KEY]);
        // The peer kept it (in its state); the volume's node has the file and no key.
        keep(&peer, &dir, &key).unwrap();
        std::fs::create_dir_all(own.join("encrypted/default")).unwrap();
        std::fs::write(backing(&own, "default", "vault"), b"made").unwrap();
        assert!(backing(&own, "default", "vault").exists() && held(&own, &dir).unwrap().is_none());
        let said = [Said::Key(held(&peer, &dir).unwrap().unwrap()), Said::Nothing];
        assert_eq!(plan(true, &said), Plan::Open(vec![VolumeKey::new(vec![7; KEY])]));
        // The order in `tend`: the key is given before the file is made.
        let source = include_str!("encrypted.rs");
        let tend = &source[source.find("async fn tend(").unwrap()..];
        let (given, made) = (
            tend.find("give(&client, &peer.address, &dir, &new)"),
            tend.find("make(&at, &of, &with, size)"),
        );
        assert!(
            given.unwrap() < made.unwrap(),
            "the key is given to the peers before make runs"
        );
    }

    /// A node's store, as the Nodes of `text` make it (`trust` is what decides a worker).
    fn store_of(text: &str) -> Store {
        let mut store = Store::default();
        for resource in kith_api::Resource::from_source(text).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        store
    }

    /// The keys a worker kept as a control node go once its store says worker, and stay while it says
    /// control: the store read here is the one under the lock, after the barrier, so a store that was
    /// behind cannot delete them (review of T-1545: a worker from a view, a store that is behind).
    #[test]
    fn a_worker_deletes_the_volume_keys_it_kept_only_while_its_store_says_so() {
        let state = state("worker-keys");
        let keys = state.join("volume-keys/default");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(keys.join("vault"), b"key").unwrap();
        let control = store_of("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: me}\nspec: {}\n");
        let says = |store: &Store| {
            let worker = crate::access::is_worker(store, "me");
            remove_worker_keys(&state, &Passed(()), &|step| Ok(worker && gone_now(step)?)).unwrap()
        };
        assert!(!says(&control));
        assert!(state.join("volume-keys").exists(), "a control node keeps its keys");
        let worker = store_of("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: me}\nspec: {trust: worker}\n");
        assert!(says(&worker));
        assert!(!state.join("volume-keys").exists(), "a worker's keys go");
        // Nothing kept: nothing to delete, and nothing reported.
        assert!(!says(&worker));
    }

    #[test]
    fn encrypted_key_temp_name_is_unique_and_keys_are_zeroized() {
        let state = state("temp");
        let (first, second) = (temp(&state, "vault"), temp(&state, "vault"));
        assert_ne!(first, second);
        assert_eq!(first.file_name().unwrap().to_str().and_then(staged_name), Some("vault"));
        let dir = asked(&store(""), "default", "vault", "a").unwrap();
        let key = VolumeKey::new(vec![9u8; KEY]);
        // (Plain, and wrapped under a lock secret: the other write path.)
        for round in 0..16 {
            let secret = (round % 2 == 0).then_some([5u8; 32]);
            let _ = std::fs::remove_dir_all(state.join("volume-keys"));
            let barrier = std::sync::Barrier::new(2);
            let results: Vec<_> = std::thread::scope(|scope| {
                let each = || {
                    scope.spawn(|| {
                        barrier.wait();
                        keep_under(&state, &dir, &key, secret.as_ref().map(|s| &s[..]))
                    })
                };
                [each(), each()].into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert!(results.iter().all(Result::is_ok), "{results:?}");
            assert_eq!(
                std::fs::read_dir(kept(&state, &dir).parent().unwrap()).unwrap().count(),
                1
            );
        }
        // What `held` gives is wiped when it goes (the type says so).
        fn wiped<Z: zeroize::ZeroizeOnDrop>(_: &Z) {}
        let held = held_under(&state, &dir, None).unwrap().unwrap();
        wiped(&held);
    }

    #[test]
    fn encrypted_key_copy_write_cut_short_keeps_the_bare_copy() {
        let (dir, secret, key) = (vault(), [5u8; 32], [7u8; KEY]);
        let state = state("key-cut");
        keep_under(&state, &dir, &key, None).unwrap();
        let cut = |new: &Path, bytes: &[u8]| {
            std::fs::write(new, &bytes[..bytes.len() / 2])?;
            Err(std::io::Error::other("no space left"))
        };
        assert!(keep_with(&state, &dir, &key, Some(&secret), cut).is_err());
        let folder = kept(&state, &dir).parent().unwrap().to_path_buf();
        assert_eq!(std::fs::read(kept(&state, &dir)).unwrap(), key);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        // The next whole write wraps it.
        keep_under(&state, &dir, &key, Some(&secret)).unwrap();
        assert!(
            std::fs::read(kept(&state, &dir))
                .unwrap()
                .starts_with(b"kith-volume-key format 2\n")
        );
    }

    #[test]
    fn encrypted_key_temp_after_a_link_is_removed_without_writing_through_it() {
        let (dir, key) = (vault(), [9u8; KEY]);
        let state = state("linked-temp");
        keep_under(&state, &dir, &key, None).unwrap();
        let file = kept(&state, &dir);
        let leftover = file.with_file_name(".vault~9~2.new");
        std::fs::hard_link(&file, &leftover).unwrap();
        keep_under(&state, &dir, &key, None).unwrap();
        assert!(!leftover.exists());
        assert!(read_copy(&file).unwrap().as_slice() == key);
    }

    #[test]
    fn encrypted_key_copy_leftover_temp_files_are_erased() {
        let (dir, secret, key) = (vault(), [5u8; 32], [7u8; KEY]);
        let state = state("key-sweep");
        let folder = kept(&state, &dir).parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&folder).unwrap();
        let strays = |names: &[&str]| {
            for name in names {
                std::fs::write(folder.join(name), [3u8; KEY]).unwrap();
            }
        };
        let left = |name: &str| folder.join(name).exists();
        strays(&[".vault.new", ".vault~9~1.new", ".other~9~1.new"]);
        keep_under(&state, &dir, &key, None).unwrap();
        assert!(!left(".vault.new") && !left(".vault~9~1.new") && left(".other~9~1.new"));
        strays(&[".vault~9~2.new"]);
        seal_bare(&state, &secret);
        assert!(!left(".vault~9~2.new") && left(".other~9~1.new"));
    }

    #[test]
    fn encrypted_forgotten_stray_temp_name_is_read_as_its_volume() {
        let state = state("forgotten-stray-temp");
        let folder = state.join("volume-keys/a/default");
        std::fs::create_dir_all(&folder).unwrap();
        let (ghost, live) = (folder.join(".ghost~77~1.new"), folder.join(".vault~77~2.new"));
        for path in [&ghost, &live] {
            std::fs::write(path, [9u8; KEY]).unwrap();
        }
        let numeric = folder.join(".vault.77.1.new");
        std::fs::write(&numeric, [9u8; KEY]).unwrap();
        assert!(
            found(&state)
                .iter()
                .any(|file| file.path == numeric && file.name == "vault.77.1")
        );
        std::fs::remove_file(numeric).unwrap();
        let mut seen = BTreeMap::new();
        let none = quiet("");
        let _ = forgotten(&none, &state, &mut seen, 0);
        assert_eq!(forgotten(&none, &state, &mut seen, GONE), vec![ghost.clone()]);
    }

    #[test]
    fn encrypted_key_copy_serializes_staging_and_migration() {
        let (dir, secret, key) = (vault(), [5u8; 32], [7u8; KEY]);
        let state = state("key-staging");
        keep_under(&state, &dir, &key, None).unwrap();
        let file = kept(&state, &dir);
        let parent = lock_copies(file.parent().unwrap()).unwrap();
        let pending = file.with_file_name(".vault.new");
        std::fs::write(&pending, b"working").unwrap();
        assert!(keep_under(&state, &dir, &key, Some(&secret)).is_err());
        assert_eq!(std::fs::read(&pending).unwrap(), b"working");
        seal_bare(&state, &secret);
        assert_eq!(std::fs::metadata(&file).unwrap().len(), KEY as u64);
        drop(parent);
        keep_under(&state, &dir, &key, Some(&secret)).unwrap();
        assert!(!pending.exists());
        assert!(std::fs::read(&file).unwrap().starts_with(STAMP));
    }

    #[test]
    fn encrypted_key_copy_uses_the_process_holder() {
        // The holder lives as long as the daemon. Give this test a process of its own.
        const CHILD: &str = "KITH_TEST_VOLUME_HOLDER";
        if std::env::var_os(CHILD).is_none() {
            let ran = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    concat!(module_path!(), "::encrypted_key_copy_uses_the_process_holder")
                        .split_once("::")
                        .unwrap()
                        .1,
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(ran.status.success() && String::from_utf8_lossy(&ran.stdout).contains("1 passed"));
            return;
        }
        let state = crate::scratch::Scratch::new("kith-holder");
        let dir = vault();
        crate::crypt::test_holder();
        keep(&state, &dir, &[7; KEY]).unwrap();
        let stored = std::fs::read(kept(&state, &dir)).unwrap();
        assert!(stored.starts_with(STAMP));
        assert!(
            held(&state, &dir)
                .unwrap()
                .is_some_and(|key| key.as_slice() == [7; KEY])
        );
    }

    #[test]
    fn encrypted_key_copy_does_not_reinterpret_a_stamped_legacy_format() {
        let state = crate::scratch::Scratch::new("kith-key-format");
        let dir = vault();
        let secret = [4; 32];
        keep_under(&state, &dir, &[7; KEY], Some(&secret)).unwrap();
        let file = kept(&state, &dir);
        let mut stored = std::fs::read(&file).unwrap();
        stored[STAMP.len()] = b'1';
        std::fs::write(file, stored).unwrap();
        assert!(held_under(&state, &dir, Some(&secret)).is_err());
    }

    #[test]
    fn encrypted_key_copy_reports_an_unreadable_existing_copy() {
        let state = crate::scratch::Scratch::new("kith-holder-changed");
        let dir = vault();
        keep_under(&state, &dir, &[7; KEY], Some(&[4; 32])).unwrap();
        let why = keep_under(&state, &dir, &[7; KEY], Some(&[5; 32])).unwrap_err();
        assert!(why.contains("lock secret"), "{why}");
        assert!(held_under(&state, &dir, Some(&[4; 32])).unwrap().is_some());
    }

    /// A node with a lock secret keeps a key copy wrapped under it (format 2): the file has no key in
    /// it, only that disk's secret opens it, the same key again is kept already and another is
    /// refused. A node with no lock record keeps it plain, as before (T-1031).
    #[test]
    fn encrypted_key_copy_is_wrapped_under_the_lock_secret() {
        let dir = vault();
        let state = state("key-copy");
        let (secret, key) = ([5u8; 32], [7u8; KEY]);
        keep_under(&state, &dir, &key, Some(&secret)).unwrap();
        let file = std::fs::read(kept(&state, &dir)).unwrap();
        assert!(
            !file.windows(KEY).any(|part| part == key),
            "the key is in the file in the clear"
        );
        // (A kithd of the release before this one reads a wrapped copy as keeping none: a mixed upgrade only.)
        assert!(file.starts_with(b"kith-volume-key format 2\n"));
        assert_eq!(
            held_under(&state, &dir, Some(&secret))
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&key[..])
        );
        // Only that disk's secret reads it: not the state alone, and not another disk's.
        assert!(held_under(&state, &dir, None).is_err());
        assert!(held_under(&state, &dir, Some(&[6u8; 32])).is_err());
        // The same again is kept already (each wrapping is new); another is refused, and the first stays.
        keep_under(&state, &dir, &key, Some(&secret)).unwrap();
        let other = keep_under(&state, &dir, &[9u8; KEY], Some(&secret));
        assert!(other.unwrap_err().contains("keeps another key"));
        assert_eq!(
            held_under(&state, &dir, Some(&secret))
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&key[..])
        );
        // A node with no lock record keeps it plain, as before.
        let bare = Dir {
            name: "bare".into(),
            ..dir.clone()
        };
        keep_under(&state, &bare, &key, None).unwrap();
        assert_eq!(std::fs::read(kept(&state, &bare)).unwrap(), key);
        assert_eq!(
            held_under(&state, &bare, None).unwrap().as_deref().map(Vec::as_slice),
            Some(&key[..])
        );
    }

    /// A plain 64-byte copy a node with a lock secret finds is read while no wrapped copy is kept (a
    /// plain file already there is still read); a put of another key does not replace it, a put of the
    /// same key wraps it in place (T-1031).
    #[test]
    fn encrypted_key_copy_plain_is_read_under_a_secret() {
        let (dir, secret, key) = (vault(), [5u8; 32], [7u8; KEY]);
        let state = state("key-plain");
        let file = kept(&state, &dir);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, [1u8; KEY]).unwrap();
        assert_eq!(
            held_under(&state, &dir, Some(&secret))
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&[1u8; KEY][..])
        );
        let other = keep_under(&state, &dir, &key, Some(&secret));
        assert!(other.unwrap_err().contains("keeps another key"));
        assert_eq!(std::fs::read(&file).unwrap(), [1u8; KEY]);
        // The same key as the plain one: it is wrapped now, whole, by a rename.
        keep_under(&state, &dir, &[1u8; KEY], Some(&secret)).unwrap();
        assert_eq!(
            held_under(&state, &dir, Some(&secret))
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&[1u8; KEY][..])
        );
        assert!(std::fs::read(&file).unwrap().starts_with(b"kith-volume-key format 2\n"));
        assert!(!file.with_file_name(".vault.new").exists());
    }

    /// A bare copy of the same key that cannot be wrapped (its staging write fails) stays bare and is
    /// not given back as kept: the put is an error, and the bare copy is still there (T-1031).
    #[test]
    fn encrypted_key_copy_bare_upgrade_that_fails_is_an_error() {
        let (dir, secret) = (vault(), [5u8; 32]);
        let state = state("key-upgrade-fails");
        let file = kept(&state, &dir);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, [1u8; KEY]).unwrap();
        // (A directory where the staging file goes: the stage fails, as a full disk would.)
        std::fs::create_dir(file.with_file_name(".vault.new")).unwrap();
        assert!(keep_under(&state, &dir, &[1u8; KEY], Some(&secret)).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), [1u8; KEY]);
    }

    /// A key copy that is there and is neither a bare key nor a wrapped one (cut short, damaged, an
    /// earlier draft's) is refused, with or without a secret: not "keeps none" (T-1031).
    #[test]
    fn encrypted_key_copy_unreadable_is_refused_not_none() {
        let (dir, secret) = (vault(), [5u8; 32]);
        let state = state("key-junk");
        let file = kept(&state, &dir);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        assert_eq!(held_under(&state, &dir, Some(&secret)).unwrap(), None);
        for junk in [
            &b""[..],
            b"kith-vkey1\nxxxx",
            b"kith-volume-key format 2\n",
            &[1u8; KEY - 1],
        ] {
            std::fs::write(&file, junk).unwrap();
            assert!(held_under(&state, &dir, Some(&secret)).is_err(), "{junk:?}");
            assert!(held_under(&state, &dir, None).is_err(), "{junk:?}");
        }
    }

    /// A wrapped copy is for one volume on one node: moved to the name of another it is refused.
    #[test]
    fn encrypted_key_copy_is_bound_to_its_volume() {
        let (dir, secret, key) = (vault(), [5u8; 32], [7u8; KEY]);
        let state = state("key-bound");
        keep_under(&state, &dir, &key, Some(&secret)).unwrap();
        for moved in [
            Dir {
                name: "other".into(),
                ..dir.clone()
            },
            Dir {
                node: "b".into(),
                ..dir.clone()
            },
            Dir {
                namespace: "kith-system".into(),
                ..dir.clone()
            },
        ] {
            let to = kept(&state, &moved);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::copy(kept(&state, &dir), &to).unwrap();
            assert!(held_under(&state, &moved, Some(&secret)).is_err(), "{moved:?}");
        }
    }

    /// The copies kept before the node had a lock secret are wrapped at start; once one is wrapped
    /// a plain one put in the state is not wrapped at any start after, and is refused while a wrapped
    /// copy is kept (T-1031): there is no marker for whoever writes the state to delete.
    #[test]
    fn encrypted_key_copy_plain_ones_are_wrapped_once() {
        let (dir, secret, key) = (vault(), [5u8; 32], [7u8; KEY]);
        let state = state("key-seal");
        keep_under(&state, &dir, &key, None).unwrap();
        // (A put that did not end is no copy.)
        let stray = kept(&state, &dir).with_file_name(".stray.new");
        std::fs::write(&stray, [3u8; KEY]).unwrap();
        seal_bare(&state, &secret);
        let file = std::fs::read(kept(&state, &dir)).unwrap();
        assert!(file.starts_with(b"kith-volume-key format 2\n"));
        assert_eq!(
            held_under(&state, &dir, Some(&secret))
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&key[..])
        );
        assert_eq!(std::fs::read(&stray).unwrap(), [3u8; KEY]);
        // A copy planted after (any file the state's writer deletes along with it: a marker, a log) is
        // not wrapped, start after start, and is refused while a wrapped copy is kept.
        let planted = Dir {
            name: "planted".into(),
            ..dir.clone()
        };
        std::fs::write(kept(&state, &planted), [1u8; KEY]).unwrap();
        for _ in 0..2 {
            seal_bare(&state, &secret);
            assert_eq!(std::fs::read(kept(&state, &planted)).unwrap(), [1u8; KEY]);
            let said = held_under(&state, &planted, Some(&secret)).unwrap_err().to_string();
            assert!(said.contains("not wrapped"), "{said}");
            // (With no secret it is still read: the copy the state's own reader has.)
            assert_eq!(
                held_under(&state, &planted, None)
                    .unwrap()
                    .as_deref()
                    .map(Vec::as_slice),
                Some(&[1u8; KEY][..])
            );
        }
    }

    /// A zeroed copy of key length (an erase cut short) is no key: a seal at a start does not wrap it, so
    /// it stays zeros and reads as none (T-1031).
    #[test]
    fn encrypted_key_copy_erased_zeros_are_not_wrapped() {
        let (dir, secret) = (vault(), [5u8; 32]);
        let state = state("key-zeros");
        let file = kept(&state, &dir);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, [0u8; KEY]).unwrap();
        seal_bare(&state, &secret);
        assert_eq!(std::fs::read(&file).unwrap(), [0u8; KEY]);
        assert_eq!(held_under(&state, &dir, Some(&secret)).unwrap(), None);
    }

    /// A `.NAME.new` a put or a seal cut short left is no copy: a wrapped one there does not stop the
    /// bare copies being wrapped at the next start, and is not read as a copy (T-1031).
    #[test]
    fn encrypted_key_copy_stray_new_is_no_wrapped_copy() {
        let (dir, secret, key) = (vault(), [5u8; 32], [7u8; KEY]);
        let state = state("key-stray");
        keep_under(&state, &dir, &key, None).unwrap();
        let stray = kept(&state, &dir).with_file_name(".stray.new");
        std::fs::write(&stray, [b"kith-volume-key format 2\n".as_slice(), &[9u8; 60]].concat()).unwrap();
        seal_bare(&state, &secret);
        let file = std::fs::read(kept(&state, &dir)).unwrap();
        assert!(file.starts_with(b"kith-volume-key format 2\n"));
        assert_eq!(
            held_under(&state, &dir, Some(&secret))
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&key[..])
        );
    }

    /// The production keep (`keep_held`, what `put` calls with the holder's secret) wraps the copy under
    /// a secret it is given, keeps it bare with none, and keeps none bare while a start could not read
    /// its lock record (T-1031). The holder is the process's, so the secret is given here, not read.
    #[test]
    fn encrypted_key_copy_is_kept_wrapped_by_the_secret_and_not_bare_when_its_record_is_unread() {
        let (dir, key, secret) = (vault(), [4u8; KEY], [5u8; 32]);
        let state = state("key-holder");
        keep_held(&state, &dir, &key, Some(&secret), false).unwrap();
        let file = std::fs::read(kept(&state, &dir)).unwrap();
        assert!(file.starts_with(b"kith-volume-key format 2\n"));
        assert_eq!(
            held_under(&state, &dir, Some(&secret))
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&key[..])
        );
        let plain = Dir {
            name: "plain".into(),
            ..dir.clone()
        };
        keep_held(&state, &plain, &key, None, false).unwrap();
        assert_eq!(std::fs::read(kept(&state, &plain)).unwrap(), key);
        let unread = Dir {
            name: "unread".into(),
            ..dir.clone()
        };
        let said = keep_held(&state, &unread, &key, None, true).unwrap_err();
        assert!(said.contains("not read"), "{said}");
        assert!(!kept(&state, &unread).exists());
        assert!(bare_refusal(None, true).is_some());
        assert!(bare_refusal(None, false).is_none());
        assert!(
            bare_refusal(Some(&[5u8; 32][..]), true).is_none(),
            "a wrap is no bare copy"
        );
    }

    /// What a peer asking for its volume's key is answered: the key, 204 for none, and a 500 for a
    /// copy this node cannot read (never 204, which says none is kept) (T-1031).
    #[test]
    fn encrypted_key_copy_answer_to_a_peer() {
        assert_eq!(held_answer(Ok(None)).status(), StatusCode::NO_CONTENT);
        assert_eq!(
            held_answer(Ok(Some(Zeroizing::new(vec![1; KEY])))).status(),
            StatusCode::OK
        );
        // A copy this kithd cannot read (a format newer than it reads) is an error answer, from the real reader.
        let dir = vault();
        let state = state("key-answer");
        let file = kept(&state, &dir);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"kith-volume-key format 3\nxxxx").unwrap();
        let said = held_under(&state, &dir, None).unwrap_err();
        assert!(
            matches!(&said, CopyError::Newer(text) if text.contains("format 3")),
            "{said}"
        );
        assert_eq!(held_answer(Err(said)).status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// With no seed file (a node that is not kith OS) the file system is made by the mkfs.ext4 found
    /// on the PATH it is given, run on the device; with neither it says so (T-1031).
    #[test]
    fn encrypted_fresh_fs_is_made_by_mkfs_from_the_path_without_a_seed() {
        let state = state("fresh-fs");
        let (bin, device) = (state.join("bin"), state.join("device"));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(&device, b"").unwrap();
        let fake = bin.join("mkfs.ext4");
        std::fs::write(&fake, "#!/bin/sh\nfor last; do :; done\necho \"made $*\" > \"$last\"\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        fresh_fs_untaken(&device, bin.as_os_str()).unwrap();
        let said = std::fs::read_to_string(&device).unwrap();
        assert!(
            said.starts_with("made ") && said.trim_end().ends_with(device.to_str().unwrap()),
            "{said}"
        );
        // No seed and no mkfs.ext4 on the PATH: refused, saying why.
        let empty = state.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let why = fresh_fs(&device, None, empty.as_os_str(), MKFS_LIMIT).unwrap_err();
        assert!(why.contains("mkfs.ext4") && why.contains("not on PATH"), "{why}");
        // One that is there and cannot be run (not executable) is said so, not as absent (no exec: no ETXTBSY).
        let unrunnable = state.join("unrunnable");
        std::fs::create_dir_all(&unrunnable).unwrap();
        std::fs::write(unrunnable.join("mkfs.ext4"), "not a program").unwrap();
        let why = fresh_fs(&device, None, unrunnable.as_os_str(), MKFS_LIMIT).unwrap_err();
        assert!(why.contains("could not be run") && !why.contains("absent"), "{why}");
        // One that fails says so in short: its words are in the log, not in a status the namespace reads.
        std::fs::write(bin.join("mkfs.ext4"), "#!/bin/sh\necho 'secret path /x' >&2\nexit 3\n").unwrap();
        let why = fresh_fs_untaken(&device, bin.as_os_str()).unwrap_err();
        assert!(
            why.contains("mkfs.ext4 failed") && !why.contains("secret path"),
            "{why}"
        );
        // A seed, when there is one, is copied and mkfs is not run.
        std::fs::write(state.join("seed"), b"seed fs").unwrap();
        fresh_fs(
            &device,
            File::open(state.join("seed")).ok(),
            bin.as_os_str(),
            MKFS_LIMIT,
        )
        .unwrap();
        assert!(std::fs::read(&device).unwrap().starts_with(b"seed fs"));
    }

    /// `fresh_fs` with no seed, run again while the script is still being written by another test's fork:
    /// exec then says ETXTBSY, which is no fault of the code under test, so it is tried again a few times.
    fn fresh_fs_untaken(device: &Path, path: &std::ffi::OsStr) -> Result<(), String> {
        let mut made = fresh_fs(device, None, path, MKFS_LIMIT);
        for _ in 0..40 {
            if !made.as_ref().is_err_and(|why| why.contains("executable file busy")) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            made = fresh_fs(device, None, path, MKFS_LIMIT);
        }
        made
    }

    /// T-1683: a mkfs.ext4 that runs past the limit is given up on, with the limit said, and not waited for:
    /// the fake one sleeps for 30 s and the limit is 200 ms, so the failure comes back within seconds.
    #[test]
    fn encrypted_fresh_fs_gives_up_on_a_mkfs_past_its_limit() {
        let state = state("fresh-fs-limit");
        let (bin, device) = (state.join("bin"), state.join("device"));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(&device, b"").unwrap();
        let fake = bin.join("mkfs.ext4");
        // The script writes its own pid first: exec keeps it, so that pid is the sleep's.
        let pidfile = state.join("mkfs.pid");
        let script = format!("#!/bin/sh\necho $$ > {}\nexec /bin/sleep 30\n", pidfile.display());
        std::fs::write(&fake, script).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let limit = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let mut made = fresh_fs(&device, None, bin.as_os_str(), limit);
        for _ in 0..40 {
            // (Again too where the limit was up before the script had got as far as its pid.)
            let busy = made.as_ref().is_err_and(|why| why.contains("executable file busy"));
            if !busy && std::fs::read_to_string(&pidfile).is_ok_and(|pid| pid.ends_with('\n')) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            made = fresh_fs(&device, None, bin.as_os_str(), limit);
        }
        let why = made.unwrap_err();
        assert!(why.contains("took longer than"), "{why}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "waited {:?}",
            started.elapsed()
        );
        // Review 2 and 7: the child is gone when the error comes back, not merely given up on.
        let pid: i32 = std::fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
        let alive = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None);
        assert_eq!(
            alive,
            Err(nix::errno::Errno::ESRCH),
            "mkfs (pid {pid}) still runs after its error"
        );
    }

    /// Review 2: a stale mapping that is not there is no fault, one in use is said, and a failed
    /// mkfs with a mapping that will not go reports both.
    #[test]
    fn encrypted_make_clears_a_stale_mapping_and_reports_both_failures() {
        use std::io::{Error, ErrorKind};
        assert_eq!(clear_stale_with("v", |_| Ok(())), Ok(()));
        assert_eq!(
            clear_stale_with("v", |_| Err(Error::from_raw_os_error(nix::errno::Errno::ENXIO as i32))),
            Ok(())
        );
        let busy = clear_stale_with("v", |_| Err(Error::from(ErrorKind::ResourceBusy))).unwrap_err();
        assert!(busy.contains("in use"), "{busy}");
        assert_eq!(made_and_unmapped(Ok(()), Ok(())), Ok(()));
        assert_eq!(made_and_unmapped(Ok(()), Err("x".into())), Err("x".into()));
        let both = made_and_unmapped(
            Err("mkfs.ext4 failed".into()),
            Err("its mapping could not be removed: busy".into()),
        )
        .unwrap_err();
        assert!(both.contains("mkfs.ext4 failed") && both.contains("busy"), "{both}");
    }

    /// An unset PATH is the usual one, and an empty one stays empty (no directory, so no mkfs.ext4 in it);
    /// the binding of a copy keeps its fields apart, so a `|` in a name is no other split (T-1031).
    #[test]
    fn encrypted_fresh_fs_unset_path_is_the_usual_one_and_the_binding_splits_no_field() {
        assert_eq!(
            mkfs_path(None),
            std::ffi::OsString::from("/usr/sbin:/sbin:/usr/bin:/bin")
        );
        assert_eq!(mkfs_path(Some("".into())), std::ffi::OsString::from(""));
        assert_eq!(mkfs_path(Some("/x/bin".into())), std::ffi::OsString::from("/x/bin"));
        assert_ne!(bound("a|b", "c", "d"), bound("a", "b|c", "d"));
        assert_ne!(bound("a", "b", "c|d"), bound("a", "b|c", "d"));
    }

    /// A relative element of PATH is never searched for mkfs.ext4: run by name it would be found in
    /// kithd's working directory. Here the only mkfs.ext4 is in a relative directory, so none is found (T-1031).
    #[test]
    fn encrypted_fresh_fs_relative_path_element_is_not_searched() {
        let rel = PathBuf::from(format!("kith-rel-mkfs-{}", std::process::id()));
        std::fs::create_dir_all(&rel).unwrap();
        std::fs::write(rel.join("mkfs.ext4"), b"").unwrap();
        let found = find_mkfs(rel.as_os_str());
        let empty = find_mkfs(std::ffi::OsStr::new(""));
        let _ = std::fs::remove_dir_all(&rel);
        assert_eq!(found, None);
        assert_eq!(empty, None);
    }

    fn state(name: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::canonical(&format!("kith-encrypted-{name}"))
    }

    const CLUSTER: &str = "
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
kind: Volume
metadata: { name: vault }
spec: { node: a, path: data, size: 1Gi, encrypted: true }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: plain }
spec: { node: a, path: data }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: anywhere, namespace: kith-system }
spec: { node: a, path: /srv/data, size: 1Gi, encrypted: true }
";

    fn store(extra: &str) -> Store {
        let mut store = Store::default();
        for resource in kith_api::Resource::from_source(&format!("{CLUSTER}{extra}")).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        store
    }

    /// [`store`], with both Nodes saying they hold no volume file (`[]`: that is not saying nothing).
    fn quiet(extra: &str) -> Store {
        let mut store = store(extra);
        for node in ["a", "b"] {
            let none = Some(serde_json::json!({ "encrypted": [] }));
            store.set_status(&format!("Node/{node}"), none).unwrap();
        }
        store
    }

    /// What [`Timers::due`] lists for what is on the disk under `state`.
    fn forgotten(store: &Store, state: &Path, seen: &mut BTreeMap<PathBuf, Missing>, now: u64) -> Vec<PathBuf> {
        let mut timers = Timers {
            seen: std::mem::take(seen),
            dirty: false,
        };
        let due = timers.due(Some(store), found(state), now, |_| Some(Duration::ZERO));
        *seen = timers.seen;
        due.into_iter().map(|copy| copy.path).collect()
    }

    /// Another node keeps the key for the volume's node and nobody else, keeps the first
    /// A worker is given no key to keep and asked for none.
    #[test]
    fn encrypted_volume_keys_are_kept_by_control_nodes() {
        let node = |name: &str, trust: &str| {
            format!("---\napiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{ {trust} }}\n")
        };
        let mut store = store(&format!("{}{}", node("c", ""), node("w", "trust: worker")));
        for (name, address) in [
            ("a", "10.0.0.1:7443"),
            ("b", "10.0.0.2:7443"),
            ("c", "10.0.0.3:7443"),
            ("w", "10.0.0.9:7443"),
        ] {
            let status = serde_json::json!({ "address": address });
            store.set_status(&format!("Node/{name}"), Some(status)).unwrap();
        }
        let addresses = |me| {
            keepers(&store, me)
                .into_iter()
                .map(|node| node.address)
                .collect::<Vec<_>>()
        };
        assert_eq!(addresses("a"), ["10.0.0.2:7443", "10.0.0.3:7443"]);
        // (A worker's own encrypted Volume is kept by the control nodes, all of them.)
        assert_eq!(addresses("w").len(), 3);
    }

    /// one it was given whatever comes later, and gives nothing to a node that is locked.
    #[test]
    fn encrypted_volume_keys_are_kept_for_its_node_alone_and_never_written_over() {
        let plain = store("");
        let dir = asked(&plain, "default", "vault", "a").unwrap();
        assert!((dir.encrypted, dir.node.as_str()) == (true, "a"));
        for (namespace, name, node) in [
            ("default", "vault", "b"),
            ("default", "plain", "a"),
            ("default", "nothing", "a"),
            ("other", "vault", "a"),
            ("kith-system", "anywhere", "a"),
            ("default", "../vault", "a"),
        ] {
            assert!(
                asked(&plain, namespace, name, node).is_err(),
                "{namespace}/{name} for {node}"
            );
        }
        let key = |spec: &str| {
            format!("---\napiVersion: kith.dev/v1\nkind: NodeKey\nmetadata: {{ name: a }}\nspec: {spec}\n")
        };
        assert!(asked(&store(&key("{ id: aa, wrapped: '01' }")), "default", "vault", "a").is_ok());
        let locked = asked(
            &store(&key("{ id: aa, wrapped: '01', locked: true }")),
            "default",
            "vault",
            "a",
        );
        assert!(locked.unwrap_err().contains("a is locked"));
        assert!(asked(&store(&key("{ id: aa, wiped: true }")), "default", "vault", "a").is_err());
        // A volume of a node that is no node any more (deleted: its disk was lost) is nobody's
        // to ask for, and one made to name another node has another place for its key.
        let gone = "---\napiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: left }\nspec: { node: c, path: d, size: 1Gi, encrypted: true }\n";
        assert!(
            asked(&store(gone), "default", "left", "c")
                .unwrap_err()
                .contains("no node of this cluster")
        );
        let moved = Dir {
            node: "b".into(),
            ..dir.clone()
        };
        assert_ne!(kept(Path::new("/s"), &dir), kept(Path::new("/s"), &moved));

        let state = state("keep");
        let (first, other) = ([7u8; KEY], [9u8; KEY]);
        assert_eq!(held(&state, &dir).unwrap(), None);
        keep(&state, &dir, &first).unwrap();
        assert_eq!(
            held(&state, &dir).unwrap().as_deref().map(Vec::as_slice),
            Some(&first[..])
        );
        // The same again is kept already; another is refused, and the first stays.
        keep(&state, &dir, &first).unwrap();
        assert!(keep(&state, &dir, &other).unwrap_err().contains("keeps another key"));
        assert_eq!(
            held(&state, &dir).unwrap().as_deref().map(Vec::as_slice),
            Some(&first[..])
        );
        // For this node's kithd alone to read, and nothing left beside it.
        let file = state.join("volume-keys/a/default/vault");
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);
        // An erase cut short (zeros written, the file not yet gone) keeps no key: it is not
        // served, and a key sent again takes its place.
        std::fs::write(&file, [0u8; KEY]).unwrap();
        assert_eq!(held(&state, &dir).unwrap(), None);
        keep(&state, &dir, &other).unwrap();
        assert_eq!(
            held(&state, &dir).unwrap().as_deref().map(Vec::as_slice),
            Some(&other[..])
        );
    }

    /// The volume's node makes a key only for a volume that has no file, and only once a node
    /// that could keep it says it keeps none; with a file there it waits for the key.
    #[test]
    fn encrypted_volume_is_made_only_where_there_was_none_and_a_node_can_keep_its_key() {
        let (one, two) = (
            Said::Key(Zeroizing::new(vec![1; KEY])),
            Said::Key(Zeroizing::new(vec![2; KEY])),
        );
        assert_eq!(plan(false, &[Said::None, Said::Nothing]), Plan::Make);
        // Alone, or with nobody answering: no key is made that nobody keeps.
        assert!(matches!(plan(false, &[]), Plan::Wait(why) if why.contains("none answers")));
        assert!(matches!(plan(false, &[Said::Nothing, Said::Nothing]), Plan::Wait(_)));
        // A file is there: never a new key, whoever says they keep none.
        assert!(matches!(plan(true, &[Said::None, Said::Nothing]), Plan::Wait(why) if why.contains("keeps its key")));
        assert!(matches!(plan(true, &[]), Plan::Wait(_)));
        // A key that is kept is the key, file or none (a start that ended before the file was whole).
        assert_eq!(
            plan(true, &[Said::None, one.clone(), one.clone()]),
            Plan::Open(vec![Zeroizing::new(vec![1; KEY])])
        );
        assert_eq!(
            plan(false, &[one.clone(), Said::Nothing]),
            Plan::Open(vec![Zeroizing::new(vec![1; KEY])])
        );
        assert_eq!(
            plan(true, &[two, one]),
            Plan::Open(vec![Zeroizing::new(vec![1; KEY]), Zeroizing::new(vec![2; KEY])])
        );
    }

    /// Closed, an encrypted volume has no directory for a workload: nothing is made there in
    /// the clear, and nothing of this node's keeps a key for its own volume.
    #[test]
    fn encrypted_volume_is_no_directory_while_it_is_closed() {
        let state = state("closed");
        let dir = asked(&store(""), "default", "vault", "a").unwrap();
        assert!(!open(&state.join("volumes/default/vault")));
        let refused = crate::volumes::host_dir(&state, &dir).unwrap_err();
        assert!(refused.contains("encrypted and not open"), "{refused}");
        assert!(!state.join("volumes").exists() && !state.join("volume-keys").exists());
        // (What is mounted is told from what is not by the device it is on.)
        assert!(open(Path::new("/proc")) && !open(&state));
        let plain = Dir {
            encrypted: false,
            ..dir
        };
        assert!(
            crate::volumes::host_dir(&state, &plain)
                .unwrap()
                .real()
                .ends_with("volumes/default/vault/data")
        );
        // With its file there, a volume that stopped saying `encrypted` is no empty directory
        // in the file's place.
        std::fs::create_dir_all(state.join("encrypted/default")).unwrap();
        std::fs::write(state.join("encrypted/default/vault"), b"").unwrap();
        let refused = crate::volumes::host_dir(&state, &plain).unwrap_err();
        assert!(refused.contains("was made encrypted"), "{refused}");
    }

    /// A volume that is not open says why in its status (`reason`), once, and says no more when
    /// it is open; the leader's work of the status leaves it, and only its node may write it.
    #[test]
    fn encrypted_volume_not_open_says_why() {
        let mut store = store("");
        let dir = asked(&store, "default", "vault", "a").unwrap();
        let key = "Volume/default/vault";
        let wrong = "the key the cluster keeps does not open it: mounting it: EINVAL";
        let (at, fields) = reason_write(&store, &dir, Some(wrong)).expect("said");
        assert_eq!((at.as_str(), fields["reason"].as_str()), (key, Some(wrong)));
        // Open, and nothing said before: nothing to write.
        assert_eq!(reason_write(&store, &dir, None), None);
        store
            .set_status(key, Some(serde_json::json!({ "reason": wrong })))
            .unwrap();
        // Said already: not written again. Another reason replaces it; open clears it.
        assert_eq!(reason_write(&store, &dir, Some(wrong)), None);
        let (_, fields) = reason_write(&store, &dir, Some("no seed")).unwrap();
        assert_eq!(fields["reason"], "no seed");
        let (_, fields) = reason_write(&store, &dir, None).unwrap();
        assert!(fields["reason"].is_null());
        // Cut at 1 KiB, on a character.
        let (_, long) = reason_write(&store, &dir, Some(&"é".repeat(2000))).unwrap();
        assert!(long["reason"].as_str().unwrap().len() <= 1024);
        // The leader works the status of every Volume again: it keeps what its node said.
        // (Nothing to write, as its status is just that, or a write with it in.)
        let kept = crate::volumes::writes(&store);
        let said = kept
            .iter()
            .find(|(at, _)| at == key)
            .map(|(_, now)| now.as_ref().map(|now| &now["reason"]));
        assert!(matches!(said, None | Some(Some(_))), "{kept:?}");
        assert!(
            said.is_none_or(|reason| reason == Some(&serde_json::json!(wrong))),
            "{kept:?}"
        );
        // (Of a Volume that is no encrypted one any more it does not.)
        let plain = "Volume/default/plain";
        store
            .set_status(plain, Some(serde_json::json!({ "reason": "stale" })))
            .unwrap();
        assert!(
            crate::volumes::writes(&store)
                .iter()
                .any(|(key, now)| key == plain && now.is_none())
        );
        // Its node says it, with the shape of a reason; another node does not.
        let nothing = |_: &str| false;
        let patch = |node: &str, fields: serde_json::Value| {
            let who = crate::worker::Worker {
                name: node,
                prefix: None,
                held: &nothing,
            };
            crate::worker::patch(&store, &who, key, fields.as_object().unwrap())
        };
        assert!(patch("a", serde_json::json!({ "reason": "no seed" })).is_ok());
        assert!(patch("a", serde_json::json!({ "reason": null })).is_ok());
        assert!(patch("a", serde_json::json!({ "reason": 7 })).is_err());
        assert!(patch("a", serde_json::json!({ "reason": "x".repeat(1025) })).is_err());
        assert!(patch("a", serde_json::json!({ "reason": "x", "primary": "a" })).is_err());
        assert!(patch("b", serde_json::json!({ "reason": "no seed" })).is_err());
        // Text, not a terminal's: no control character (it is shown where `kith get` prints it).
        assert!(patch("a", serde_json::json!({ "reason": "no\nseed" })).is_err());
        assert!(patch("a", serde_json::json!({ "reason": "no\u{1b}[2Jseed" })).is_err());
    }

    #[test]
    fn encrypted_incomplete_inventory_is_never_published() {
        let state = state("incomplete");
        let root = state.join("encrypted");
        std::fs::write(&root, b"not a directory").unwrap();
        assert!(files_held(&state).is_none());
        std::fs::remove_file(&root).unwrap();
        let folder = root.join("default");
        std::fs::create_dir_all(&folder).unwrap();
        for i in 0..HELD {
            File::create(folder.join(i.to_string())).unwrap();
        }
        assert_eq!(files_held(&state).unwrap().len(), HELD);
        File::create(folder.join("overflow")).unwrap();
        assert!(files_held(&state).is_none());
    }

    #[test]
    fn encrypted_key_buffers_are_wiped_on_drop() {
        let state = state("key-buffer");
        let dir = vault();
        keep_under(&state, &dir, &[7; KEY], None).unwrap();
        let copy: zeroize::Zeroizing<Vec<u8>> = held_under(&state, &dir, None).unwrap().unwrap();
        let Plan::Open(keys) = plan(true, &[Said::Key(copy)]) else {
            panic!("no key")
        };
        let _: &zeroize::Zeroizing<Vec<u8>> = &keys[0];
    }

    #[test]
    fn encrypted_retention_survives_restart_and_lost_leadership() {
        let state = state("key-restart");
        let ghost = Dir {
            name: "ghost".into(),
            ..vault()
        };
        keep_under(&state, &ghost, &[7; KEY], None).unwrap();
        let path = kept(&state, &ghost);
        let store = quiet("");
        let now = 1_000_000;
        let mut timers = Timers::load(&state);
        let live = |_: &str| Some(Duration::ZERO);
        assert!(timers.due(Some(&store), found(&state), now, live).is_empty());
        timers.save(&state).unwrap();
        let mut timers = Timers::load(&state);
        assert!(timers.due(None, vec![], now + GONE, live).is_empty());
        assert!(timers.due(Some(&store), found(&state), now + GONE - 1, live).is_empty());
        let due = timers.due(Some(&store), found(&state), now + GONE, live);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].path, path);
        let restored = quiet(
            "---\napiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: ghost }\nspec: { node: a, path: d, size: 1Gi, encrypted: true }\n",
        );
        assert!(timers.due(Some(&restored), found(&state), now + GONE, live).is_empty());
        timers.save(&state).unwrap();
        assert!(Timers::load(&state).seen.is_empty());
        assert!(path.is_file());
    }

    #[test]
    fn encrypted_retention_rechecks_file_and_recovers_from_a_failed_save() {
        let state = state("key-replace");
        let ghost = Dir {
            name: "ghost".into(),
            ..vault()
        };
        keep_under(&state, &ghost, &[7; KEY], None).unwrap();
        let path = kept(&state, &ghost);
        let store = quiet("");
        let mut timers = Timers::default();
        let live = |_: &str| Some(Duration::ZERO);
        let now = 1_000_000;
        let journal = state.join("volume-gone.json");
        assert!(timers.due(Some(&store), found(&state), now, live).is_empty());
        std::fs::create_dir(&journal).unwrap();
        assert!(timers.save(&state).is_err());
        assert!(timers.dirty);
        std::fs::remove_dir(&journal).unwrap();
        timers.save(&state).unwrap();
        assert!(!timers.dirty);
        let mut timers = Timers::load(&state);
        let due = timers.due(Some(&store), found(&state), now + GONE, live);
        assert_eq!(due.len(), 1);
        assert!(due[0].unchanged());
        std::fs::rename(&path, state.join("previous")).unwrap();
        keep_under(&state, &ghost, &[8; KEY], None).unwrap();
        assert!(!due[0].unchanged());
        assert!(timers.due(Some(&store), found(&state), now + GONE, live).is_empty());
        assert!(timers.dirty);
    }

    #[test]
    fn encrypted_inventory_refuses_unexpected_namespace_entries() {
        let state = state("key-inventory");
        let root = state.join("encrypted");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(state.join("missing"), root.join("default")).unwrap();
        assert!(files_held(&state).is_none());
    }

    #[test]
    fn encrypted_retention_waits_for_a_set_clock_and_ignores_steps() {
        let mut clock = RetentionClock::default();
        let now = std::time::Instant::now();
        assert_eq!(clock.seconds(now, 0), None);
        let wall = 1_795_089_600_000_000;
        assert_eq!(clock.seconds(now, wall), Some(1_795_089_600));
        assert_eq!(
            clock.seconds(now + ROUND, wall + 2 * 86_400_000_000),
            Some(1_795_089_610)
        );
    }

    #[test]
    fn encrypted_retention_stale_owner_and_corrupt_journal() {
        let state = state("key-lost-owner");
        let ghost = Dir {
            name: "ghost".into(),
            ..vault()
        };
        keep_under(&state, &ghost, &[7; KEY], None).unwrap();
        let mut store = store("");
        store
            .set_status("Node/a", Some(serde_json::json!({"encrypted": ["default/ghost"]})))
            .unwrap();
        std::fs::write(state.join("volume-gone.json"), b"{").unwrap();
        let mut timers = Timers::load(&state);
        let now = 1_000_000;
        let silent = |_: &str| Some(Duration::from_secs(GONE));
        assert!(timers.due(Some(&store), found(&state), now, silent).is_empty());
        assert!(
            timers
                .due(Some(&store), found(&state), now + GONE - 1, silent)
                .is_empty()
        );
        // A keeper starting again waits for membership information before acting.
        assert!(timers.due(Some(&store), found(&state), now + GONE, |_| None).is_empty());
        assert_eq!(timers.due(Some(&store), found(&state), now + GONE, silent).len(), 1);
        assert!(
            timers
                .due(Some(&store), found(&state), now + GONE, |_| Some(Duration::ZERO))
                .is_empty()
        );
        assert!(timers.seen.is_empty());
        assert!(
            timers
                .due(Some(&store), found(&state), now + GONE + 1, silent)
                .is_empty()
        );
    }

    /// A node says which volume files it holds (`status.encrypted` of its own Node): the shape of
    /// a short list of names, from that node only.
    #[test]
    fn encrypted_node_says_which_files_it_holds() {
        let state = state("held");
        assert!(files_held(&state).unwrap().is_empty());
        for (namespace, name) in [("default", "vault"), ("kith-system", "anywhere")] {
            let path = backing(&state, namespace, name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"sealed").unwrap();
        }
        // (A partial file of a start that got no further is no volume's.)
        std::fs::write(state.join("encrypted/default/.vault.new"), b"half").unwrap();
        let files = files_held(&state).unwrap();
        assert_eq!(files, ["default/vault", "kith-system/anywhere"]);
        let mut store = store("");
        // Said once: nothing more to write when the Node says it.
        let (at, fields) = held_write(&store, "a", &files).expect("said");
        assert_eq!(
            (at.as_str(), &fields["encrypted"]),
            ("Node/a", &serde_json::json!(files))
        );
        store
            .set_status("Node/a", Some(serde_json::json!({ "encrypted": files })))
            .unwrap();
        assert_eq!(held_write(&store, "a", &files), None);
        // None held: `[]` (said once too), which is not the same as nothing said.
        let (_, fields) = held_write(&store, "a", &[]).unwrap();
        assert_eq!(fields["encrypted"], serde_json::json!([]));
        store
            .set_status("Node/a", Some(serde_json::json!({ "encrypted": [] })))
            .unwrap();
        assert_eq!(held_write(&store, "a", &[]), None);
        // A Node that says nothing yet is told `[]` as well, when it holds none.
        let (_, fields) = held_write(&self::store(""), "b", &[]).unwrap();
        assert_eq!(fields["encrypted"], serde_json::json!([]));
        assert_eq!(held_write(&store, "nobody", &files), None);
        let nothing = |_: &str| false;
        let patch = |node: &str, fields: serde_json::Value| {
            let who = crate::worker::Worker {
                name: node,
                prefix: None,
                held: &nothing,
            };
            crate::worker::patch(&store, &who, "Node/a", fields.as_object().unwrap())
        };
        assert!(patch("a", serde_json::json!({ "encrypted": ["default/vault"] })).is_ok());
        assert!(patch("a", serde_json::json!({ "encrypted": null })).is_ok());
        assert!(patch("a", serde_json::json!({ "encrypted": "default/vault" })).is_err());
        assert!(patch("a", serde_json::json!({ "encrypted": [7] })).is_err());
        assert!(patch("a", serde_json::json!({ "encrypted": ["x".repeat(127)] })).is_ok());
        assert!(patch("a", serde_json::json!({ "encrypted": ["x".repeat(128)] })).is_err());
        assert!(patch("a", serde_json::json!({ "encrypted": vec!["x"; 1024] })).is_ok());
        assert!(patch("a", serde_json::json!({ "encrypted": vec!["x"; 1025] })).is_err());
        assert!(patch("b", serde_json::json!({ "encrypted": ["default/vault"] })).is_err());
    }

    /// A key copy is kept while the node it is for says it holds the Volume's file: that node
    /// may be running it still, and a Volume applied again then finds its file and its key.
    #[test]
    fn encrypted_forgotten_key_is_kept_while_its_owner_holds_the_file() {
        let state = state("forgotten-owner");
        let dir = asked(&store(""), "default", "vault", "a").unwrap();
        let dir = Dir {
            name: "ghost".into(),
            ..dir
        };
        keep(&state, &dir, &[8u8; KEY]).unwrap();
        let key = kept(&state, &dir);
        let said = |files: serde_json::Value| {
            let mut store = store("");
            store
                .set_status("Node/a", Some(serde_json::json!({ "encrypted": files })))
                .unwrap();
            store
        };
        let mut seen = BTreeMap::new();
        let holds = said(serde_json::json!(["default/ghost"]));
        // Days on, the owner still has it: kept.
        let _ = forgotten(&holds, &state, &mut seen, 0);
        assert!(forgotten(&holds, &state, &mut seen, 3 * GONE).is_empty());
        // Another volume of its is no reason to keep this one.
        let other = said(serde_json::json!(["default/else"]));
        assert!(forgotten(&other, &state, &mut seen, 3 * GONE).is_empty());
        // It lets go of the file (erased on its node): a day more, and the copy goes.
        assert!(forgotten(&other, &state, &mut seen, 4 * GONE - 1).is_empty());
        assert_eq!(forgotten(&other, &state, &mut seen, 4 * GONE), vec![key.clone()]);
        // It holds the file again: the clock starts over when it lets go.
        assert!(forgotten(&holds, &state, &mut seen, 5 * GONE).is_empty());
        assert!(seen.is_empty());
        // A node that has said nothing of its files (no list, or a null) is not known to hold
        // none: kept, however long. Only `[]` says it holds none.
        let unknown = store("");
        assert!(forgotten(&unknown, &state, &mut seen, 5 * GONE).is_empty());
        assert!(forgotten(&unknown, &state, &mut seen, 9 * GONE).is_empty());
        let null = said(serde_json::Value::Null);
        assert!(forgotten(&null, &state, &mut seen, 9 * GONE).is_empty());
        assert!(seen.is_empty());
        let none = said(serde_json::json!([]));
        let _ = forgotten(&none, &state, &mut seen, 10 * GONE);
        assert_eq!(forgotten(&none, &state, &mut seen, 11 * GONE), vec![key.clone()]);
        // A node that is not in the store holds nothing.
        let mut seen = BTreeMap::new();
        let gone = Store::default();
        let _ = forgotten(&gone, &state, &mut seen, 6 * GONE);
        assert_eq!(forgotten(&gone, &state, &mut seen, 7 * GONE), [key]);
    }

    /// What is erased is told by where it is: a key is written over and unlinked, a volume's file
    /// is only unlinked; neither is an error when it is gone already.
    #[test]
    fn encrypted_forgotten_is_erased_by_what_it_is() {
        let state = state("forgotten-by-what");
        let dir = asked(&store(""), "default", "vault", "a").unwrap();
        let dir = Dir {
            name: "ghost".into(),
            ..dir
        };
        keep(&state, &dir, &[8u8; KEY]).unwrap();
        let (key, file) = (kept(&state, &dir), backing(&state, "default", "ghost"));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"sealed").unwrap();
        let (key_copy, file_copy) = (state.join("key-copy"), state.join("file-copy"));
        std::fs::hard_link(&key, &key_copy).unwrap();
        std::fs::hard_link(&file, &file_copy).unwrap();
        forget(&state, &key).unwrap();
        let closed = |_: &Path| Ok(());
        let ok = |_: &str| Ok(());
        forget_with(&state, &file, &closed, &ok).unwrap();
        assert!(!key.exists() && !file.exists());
        assert_eq!(std::fs::read(&key_copy).unwrap(), vec![0u8; KEY]);
        assert_eq!(std::fs::read(&file_copy).unwrap(), b"sealed");
        assert!(forget(&state, &key).is_ok() && forget_with(&state, &file, &closed, &ok).is_ok());
    }

    /// A volume's file is closed before it is erased: its root unmounted if that is mounted, and
    /// its mapping removed if there is one, mounted or not (an unmount that went through and a
    /// removal that did not must not leave the file unlinked under a mapping). Busy leaves the
    /// file, an error, to be tried again; a mapping that is not there is closed already.
    #[test]
    fn encrypted_forgotten_open_file_is_closed_before_it_is_erased() {
        let state = state("forgotten-open");
        let file = |name: &str| {
            let path = backing(&state, "default", name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"sealed").unwrap();
            path
        };
        let (open, half, shut) = (file("open"), file("half"), file("shut"));
        // `open` is mounted over: a different device from the folder above it.
        std::fs::create_dir_all(state.join("volumes/default")).unwrap();
        std::os::unix::fs::symlink("/proc", state.join("volumes/default/open")).unwrap();
        let called = std::cell::RefCell::new(Vec::<String>::new());
        let (busy, no_device) = (16, 6);
        let umount = |fails: Option<i32>| {
            let called = &called;
            move |at: &Path| {
                called.borrow_mut().push(format!("umount {}", at.display()));
                fails.map_or(Ok(()), |e| Err(std::io::Error::from_raw_os_error(e)))
            }
        };
        let unmap = |fails: Option<i32>| {
            let called = &called;
            move |name: &str| {
                called.borrow_mut().push(format!("unmap {name}"));
                fails.map_or(Ok(()), |e| Err(std::io::Error::from_raw_os_error(e)))
            }
        };
        let (ok, stuck) = (umount(None), umount(Some(busy)));
        let at = root(&state, "default", "open").display().to_string();
        // The root is busy: an error, the mapping is not touched, the file stays.
        assert!(forget_with(&state, &open, &stuck, &unmap(None)).is_err());
        assert!(open.exists());
        assert_eq!(*called.borrow(), [format!("umount {at}")]);
        called.borrow_mut().clear();
        // Unmounted, but the mapping is in use: an error, the file stays.
        assert!(forget_with(&state, &open, &ok, &unmap(Some(busy))).is_err());
        assert!(open.exists());
        called.borrow_mut().clear();
        // The next pass: the root is not mounted (`half`'s is not) and the mapping is still
        // there: it is removed again, not skipped, and the file is not unlinked while that fails.
        assert!(forget_with(&state, &half, &stuck, &unmap(Some(busy))).is_err());
        assert!(half.exists());
        assert_eq!(*called.borrow(), [format!("unmap {}", mapping("default", "half"))]);
        // It goes through: then the file is unlinked.
        forget_with(&state, &half, &stuck, &unmap(None)).unwrap();
        assert!(!half.exists());
        // Both close, the root and then the mapping it was opened under; then it is erased.
        called.borrow_mut().clear();
        forget_with(&state, &open, &ok, &unmap(None)).unwrap();
        assert!(!open.exists());
        assert_eq!(
            *called.borrow(),
            [format!("umount {at}"), format!("unmap {}", mapping("default", "open"))]
        );
        // A mapping that is not there (no such device, or no device mapper) is closed: erased.
        forget_with(&state, &shut, &stuck, &unmap(Some(no_device))).unwrap();
        assert!(!shut.exists());
    }

    /// The half-made `.NAME.new` of a key kept that was cut short holds a key too: erased when
    /// NAME is gone, kept while it is in the store; another dot name is none of ours.
    #[test]
    fn encrypted_forgotten_stray_key_is_erased_with_its_volume() {
        let state = state("forgotten-stray");
        let folder = state.join("volume-keys/a/default");
        std::fs::create_dir_all(&folder).unwrap();
        let (ghost, live, other) = (
            folder.join(".ghost.new"),
            folder.join(".vault.new"),
            folder.join(".other"),
        );
        for path in [&ghost, &live, &other] {
            std::fs::write(path, [9u8; KEY]).unwrap();
        }
        let mut seen = BTreeMap::new();
        let none = quiet("");
        let _ = forgotten(&none, &state, &mut seen, 0);
        assert_eq!(forgotten(&none, &state, &mut seen, GONE), vec![ghost.clone()]);
        forget(&state, &ghost).unwrap();
        assert!(!ghost.exists() && live.exists() && other.exists());
    }

    /// A reason says what went wrong, not where the node keeps its state (`kith get` shows it to
    /// whoever reads the namespace).
    #[test]
    fn encrypted_reason_names_no_state_path() {
        let state = state("no-path");
        let dir = asked(&store(""), "default", "vault", "a").unwrap();
        // No file to open: what `map` fails with, before it asks the kernel for anything.
        let why = mount(&state, &dir, &[1u8; KEY], false).unwrap_err();
        assert!(why.starts_with("its file: "), "{why}");
        assert!(
            !why.contains(state.to_str().unwrap()) && !why.contains("encrypted/"),
            "{why}"
        );
        let why = map(&state.join("nothing"), "m", &[1u8; KEY]).unwrap_err();
        assert!(!why.contains(state.to_str().unwrap()), "{why}");
    }

    /// What goes wrong is said once for each thing, until it goes right or is another thing.
    #[test]
    fn encrypted_news_is_said_once() {
        let mut said = BTreeMap::new();
        assert!(news(&mut said, "a", Some("no")));
        assert!(!news(&mut said, "a", Some("no")));
        assert!(news(&mut said, "b", Some("no")));
        assert!(news(&mut said, "a", Some("still no")));
        // It went right: nothing to say, and a fault after is news again.
        assert!(!news(&mut said, "a", None));
        assert!(news(&mut said, "a", Some("still no")));
    }

    /// A key file or a volume's file under `state`: a Volume that is gone from the store for a
    /// day has them erased, one gone for less keeps them.
    #[test]
    fn encrypted_forgotten_key_is_erased_after_a_day_and_a_younger_gap_keeps_it() {
        let state = state("forgotten");
        let dir = asked(&store(""), "default", "vault", "a").unwrap();
        keep(&state, &dir, &[7u8; KEY]).unwrap();
        let ghost = Dir {
            name: "ghost".into(),
            ..dir.clone()
        };
        keep(&state, &ghost, &[8u8; KEY]).unwrap();
        let (live, gone) = (kept(&state, &dir), kept(&state, &ghost));
        let mut seen = BTreeMap::new();
        // First seen gone at 100: not yet at a day less a second, listed at the day (the
        // Volume that is in the store is never listed).
        assert!(forgotten(&quiet(""), &state, &mut seen, 100).is_empty());
        assert!(forgotten(&quiet(""), &state, &mut seen, 100 + GONE - 1).is_empty());
        assert_eq!(forgotten(&quiet(""), &state, &mut seen, 100 + GONE), vec![gone.clone()]);
        // Back in the store before then, it starts again: a Volume applied again is kept.
        let back = "---\napiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: ghost }\nspec: { node: a, path: d, size: 1Gi, encrypted: true }\n";
        assert!(forgotten(&store(back), &state, &mut seen, 100 + GONE).is_empty());
        assert!(seen.is_empty());
        assert!(forgotten(&quiet(""), &state, &mut seen, 200 + GONE).is_empty());
        assert_eq!(
            forgotten(&quiet(""), &state, &mut seen, 200 + 2 * GONE),
            vec![gone.clone()]
        );
        // A Volume of the name that is on another node now is in the store still: kept.
        let moved = back.replace("node: a", "node: c");
        assert!(forgotten(&store(&moved), &state, &mut seen, 200 + 2 * GONE).is_empty());

        // Erased: written over with zeros first (a second name for it shows what was left), then gone.
        let copy = state.join("copy");
        std::fs::hard_link(&gone, &copy).unwrap();
        erase(&gone).unwrap();
        assert!(!gone.exists() && live.exists());
        assert_eq!(std::fs::read(&copy).unwrap(), vec![0u8; KEY]);
        // (One that is not there is not an error: a second round finds it gone.)
        assert!(erase(&gone).is_ok());
    }

    /// The volume's file on its node is listed when its Volume is gone (open or not: an open one
    /// is closed when it is erased), and left when its Volume is in the store (whatever it says now).
    #[test]
    fn encrypted_forgotten_file_is_left_while_in_the_store() {
        let state = state("forgotten-file");
        let file = |name: &str| {
            let path = backing(&state, "default", name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"sealed").unwrap();
            path
        };
        let (vault, ghost, open) = (file("vault"), file("ghost"), file("open"));
        // `open` is mounted over: a different device from the folder above it.
        std::fs::create_dir_all(state.join("volumes/default")).unwrap();
        std::os::unix::fs::symlink("/proc", state.join("volumes/default/open")).unwrap();
        // (A partial file of a start that got no further is no volume's: not listed or erased.)
        std::fs::write(state.join("encrypted/default/.ghost.new"), b"half").unwrap();
        let mut seen = BTreeMap::new();
        // `vault` stays however it is now said (plain, say): its data is under the file.
        let plain =
            "---\napiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: vault }\nspec: { node: a, path: data }\n";
        let there = store("");
        let _ = forgotten(&there, &state, &mut seen, 0);
        // (`open` is listed: `forget` closes it first.)
        let mut listed = forgotten(&there, &state, &mut seen, GONE);
        listed.sort();
        assert_eq!(listed, [ghost.clone(), open.clone()]);
        let mut seen = BTreeMap::new();
        let mut now = Store::default();
        for resource in kith_api::Resource::from_source(plain).unwrap() {
            now.apply(resource.unwrap()).unwrap();
        }
        let _ = forgotten(&now, &state, &mut seen, 0);
        let listed = forgotten(&now, &state, &mut seen, GONE);
        assert!(
            listed.contains(&ghost) && !listed.contains(&vault) && listed.contains(&open),
            "{listed:?}"
        );
    }
}

/// The rule of the key copies' retention (kith-rules): over every order of the things that change
/// what this node may see, a key copy is erased only when its Volume is gone. The model keeps the
/// truth of the cluster and what this node's store shows (which is the truth only past the
/// barrier), and runs the retention round with the real `Timers::due`, `erase_due` and `Found::absent`.
#[cfg(test)]
mod rules {
    use super::*;
    use kith_api::{Metadata, Resource};
    use kith_rules::explore;
    use serde_json::{Value, json};

    /// A day in seconds, as `GONE` counts it.
    const DAY: u64 = 86_400;
    const VOLUME: &str = "ns/vol";

    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    enum Owner {
        Gone,
        Unlisted,
        Lists,
    }

    /// What a store says: whether the Volume is there, and what the owner's Node says of its files.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    struct View {
        volume: bool,
        owner: Owner,
    }

    #[derive(Clone, PartialEq, Eq, Hash, Debug)]
    struct World {
        /// The cluster's truth.
        truth: View,
        /// This node's store shows `local`: the truth while `settled`, else what it showed when it fell behind.
        local: View,
        settled: bool,
        leader: bool,
        /// Days the owner has been out of contact, `None` while it is in contact (capped at one).
        lost: Option<u8>,
        /// The day now (capped at two), the day the copy was first seen missing in memory and in the journal.
        day: u8,
        seen: Option<u8>,
        saved: Option<u8>,
        erased: bool,
        /// Erased while the Volume was there: the violation.
        wrong: bool,
    }

    fn resource(kind: &str, namespace: Option<&str>, name: &str, spec: Value, status: Option<Value>) -> Resource {
        Resource {
            api_version: kith_api::API_VERSION.into(),
            kind: kind.into(),
            metadata: Metadata {
                name: name.into(),
                namespace: namespace.map(str::to_string),
                labels: Default::default(),
                annotations: Default::default(),
                revision: None,
            },
            spec,
            status,
        }
    }

    /// The store a view makes: the Volume, and the owner's Node with the files it lists.
    fn store_of(view: View) -> Store {
        let mut store = Store::default();
        if view.volume {
            let spec = json!({ "node": "n1", "path": "data", "size": "1Gi" });
            store.apply(resource("Volume", Some("ns"), "vol", spec, None)).unwrap();
        }
        let files = match view.owner {
            Owner::Gone => None,
            Owner::Unlisted => Some(json!([])),
            Owner::Lists => Some(json!([VOLUME])),
        };
        if let Some(files) = files {
            store
                .apply(resource(
                    "Node",
                    None,
                    "n1",
                    json!({ "trust": "control" }),
                    Some(json!({ "encrypted": files })),
                ))
                .unwrap();
        }
        store
    }

    /// The same copy as `copy`: a `Found` is not Clone, and the round takes one by value.
    fn again(copy: &Found) -> Found {
        Found {
            file: copy.file,
            namespace: copy.namespace.clone(),
            name: copy.name.clone(),
            path: copy.path.clone(),
            owner: copy.owner.clone(),
        }
    }

    fn set_truth(w: &World, change: impl Fn(&mut View)) -> World {
        let mut next = w.clone();
        change(&mut next.truth);
        if next.settled {
            next.local = next.truth;
        }
        next
    }

    /// One pass of the retention round, as `run` makes it: the timers decide on the store the node
    /// has (`leader.then_some`), the journal is saved when it changed, and then the due copies are
    /// erased (`erase_due`, with the barrier).
    fn round(w: &World, copy: &Found) -> World {
        let local = store_of(w.local);
        let now = w.day as u64 * DAY;
        let seen = |day: u8| Missing {
            file: copy.file,
            since: day as u64 * DAY,
        };
        let mut timers = Timers {
            seen: w.seen.map(|day| (copy.path.clone(), seen(day))).into_iter().collect(),
            dirty: false,
        };
        let lost = |_: &str| w.lost.map(|days| Duration::from_secs(days as u64 * DAY));
        let due = timers.due(w.leader.then_some(&local), vec![again(copy)], now, lost);
        let mut next = w.clone();
        next.seen = timers.seen.get(&copy.path).map(|mark| (mark.since / DAY) as u8);
        if timers.dirty {
            next.saved = next.seen;
            timers.dirty = false;
        }
        if !due.is_empty() {
            // The barrier is what `committed_here` says: a leader's read has returned, so the store has what is committed.
            let passed = (w.leader && w.settled).then_some(Passed(()));
            for found in &due {
                if let Some(passed) = &passed
                    && found.unchanged()
                    && erase_due(found, &local, passed, lost)
                {
                    next.erased = true;
                    next.wrong |= w.truth.volume;
                }
            }
        }
        next
    }

    fn successors(w: &World, copy: &Found) -> Vec<(&'static str, World)> {
        let mut out = Vec::new();
        if w.erased {
            return out;
        }
        out.push(("a retention round runs", round(w, copy)));
        if !w.truth.volume {
            out.push(("the Volume is made", set_truth(w, |v| v.volume = true)));
        } else {
            out.push(("the Volume is deleted", set_truth(w, |v| v.volume = false)));
        }
        for (label, owner) in [
            ("the owner's Node is removed", Owner::Gone),
            ("the owner's Node stops listing the file", Owner::Unlisted),
            ("the owner's Node lists the file", Owner::Lists),
        ] {
            if w.truth.owner != owner {
                out.push((label, set_truth(w, |v| v.owner = owner)));
            }
        }
        if w.lost.is_none() {
            out.push((
                "the owner goes out of contact",
                World {
                    lost: Some(0),
                    ..w.clone()
                },
            ));
        } else {
            out.push((
                "the owner is back in contact",
                World {
                    lost: None,
                    ..w.clone()
                },
            ));
        }
        if w.day < 2 {
            // (Out of contact, the days count for the owner's grace: capped at one.)
            out.push((
                "a day passes",
                World {
                    day: w.day + 1,
                    lost: w.lost.map(|_| 1),
                    ..w.clone()
                },
            ));
        }
        out.push((
            "the leader is lost or back",
            World {
                leader: !w.leader,
                ..w.clone()
            },
        ));
        if w.settled {
            for volume in [false, true] {
                for owner in [Owner::Gone, Owner::Unlisted, Owner::Lists] {
                    let local = View { volume, owner };
                    if local != w.truth {
                        out.push((
                            "this node falls behind, and its store shows the Volume and the owner's files as they were",
                            World {
                                settled: false,
                                local,
                                ..w.clone()
                            },
                        ));
                    }
                }
            }
        } else {
            out.push((
                "this node catches up with the cluster",
                World {
                    settled: true,
                    local: w.truth,
                    ..w.clone()
                },
            ));
        }
        out.push((
            "the kithd restarts, and the journal is what it saved",
            World {
                seen: w.saved,
                ..w.clone()
            },
        ));
        out
    }

    #[test]
    fn a_key_copy_is_erased_only_when_its_volume_is_gone() {
        // A key copy of a volume this node's owner holds, with a real file to be its path.
        let dir = crate::scratch::Scratch::new("kith-retention-rule");
        let path = dir.join("key");
        std::fs::write(&path, [7u8; 64]).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let copy = Found {
            file: (meta.dev(), meta.ino()),
            namespace: "ns".into(),
            name: "vol".into(),
            path: path.clone(),
            owner: Some("n1".into()),
        };
        let start = View {
            volume: true,
            owner: Owner::Lists,
        };
        let init = World {
            truth: start,
            local: start,
            settled: true,
            leader: true,
            lost: None,
            day: 0,
            seen: None,
            saved: None,
            erased: false,
            wrong: false,
        };
        let states = explore(
            "a key copy is erased only when its Volume is gone",
            init,
            |w| successors(w, &copy),
            |w| match w.wrong {
                false => Ok(()),
                true => Err("the copy was erased while its Volume was there".into()),
            },
            200_000,
        );
        eprintln!("retention rule: {states} states");
        assert!(states > 100, "the model reached only {states} states");
    }
}

/// The erase part of a round ([`erase_round`]) and the loop around it, on a node that leads its own cluster:
/// only a barrier that passes erases, and only what the store still says after it.
#[cfg(test)]
mod barrier {
    use super::*;
    use crate::cluster::{Cluster, pinned_peer};
    use crate::scratch::Scratch;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// n1, leading a cluster of one, on a clock that runs only while everything waits.
    async fn leader(tag: &str) -> Arc<Shared> {
        let ca = crate::pki::Ca::create().unwrap();
        let me = pinned_peer::node(&ca, "n1");
        let up = pinned_peer::at("n1", "127.0.0.1:1", None);
        let cluster = Cluster::new(me, Some(ca)).unwrap();
        let shared = pinned_peer::shared_of(tag, cluster, &[up]).await;
        let id = shared.raft.metrics().borrow().id;
        let leads = shared.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        tokio::time::pause();
        shared
    }

    /// What a store says of a thing that is gone ([`Gone`]).
    pub(super) fn gone_now(step: &dyn Fn() -> std::io::Result<()>) -> std::io::Result<bool> {
        step().map(|()| true)
    }

    fn apply(shared: &Shared, text: &str) {
        let resource = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        shared.store.lock().unwrap().store.apply(resource).unwrap();
    }

    const WORKER: &str = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: n1}\nspec: {trust: worker}\n";
    const CONTROL: &str = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: n1}\nspec: {trust: control}\n";
    const VOLUME: &str = "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: {name: vol, namespace: ns}\nspec: {node: gone, path: data, size: 1Gi, encrypted: true}\n";

    /// The copy kept of ns/vol for the node `gone`, of which the store has neither: it is due.
    fn copy_in(state: &Path) -> Found {
        let folder = state.join("volume-keys/gone/ns");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("vol"), [7u8; KEY]).unwrap();
        found(state).pop().unwrap()
    }

    /// The first of the two ways to the erase: a copy whose day is over.
    fn copies(state: &Path) -> Due {
        Due {
            copies: vec![copy_in(state)],
            worker_keys: false,
        }
    }

    /// The other: the whole folder, of a node that is a worker now.
    fn worker_keys(state: &Path) -> Due {
        copy_in(state);
        Due {
            copies: Vec::new(),
            worker_keys: true,
        }
    }

    #[tokio::test]
    async fn a_failing_late_or_stopped_barrier_erases_nothing() {
        let shared = leader("barrier-erases").await;
        let state = Scratch::new("kith-barrier");
        let kept = state.join("volume-keys/gone/ns/vol");
        let mut unsaid = BTreeMap::new();
        for (what, due) in [
            ("a copy", copies as fn(&Path) -> Due),
            ("a worker's folder", worker_keys as fn(&Path) -> Due),
        ] {
            if what != "a copy" {
                apply(&shared, WORKER);
            }
            // A barrier that says no: nothing is erased, it is said, and the round goes on.
            let (stop, mut stopping) = watch::channel(false);
            let no = async { Err("no quorum".to_string()) };
            let erased = erase_round(&shared, &state, due(&state), no, &mut stopping, &mut unsaid, forget);
            assert_eq!(erased.await, Some(Vec::new()), "{what}: a failing barrier");
            assert!(kept.exists(), "{what}: a failing barrier erases nothing");
            assert_eq!(unsaid.get(BARRIER).map(String::as_str), Some("no quorum"));

            // One that passes after the limit: given up at the limit, and nothing is erased.
            let begun = tokio::time::Instant::now();
            let late = async {
                tokio::time::sleep(BARRIER_WAIT * 2).await;
                Ok(())
            };
            let erased = erase_round(&shared, &state, due(&state), late, &mut stopping, &mut unsaid, forget);
            assert_eq!(erased.await, Some(Vec::new()), "{what}: a late barrier");
            assert!(kept.exists(), "{what}: a late barrier erases nothing");
            assert!(
                begun.elapsed() < BARRIER_WAIT * 2,
                "{what}: it is given up at its limit"
            );
            assert!(unsaid[BARRIER].contains("no answer"), "{unsaid:?}");

            // A stop while it waits: the round ends there, and before the limit.
            let begun = tokio::time::Instant::now();
            let stops = async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                stop.send_replace(true);
                std::future::pending().await
            };
            let erased = erase_round(&shared, &state, due(&state), stops, &mut stopping, &mut unsaid, forget);
            assert_eq!(erased.await, None, "{what}: a stop ends the round");
            assert!(begun.elapsed() < BARRIER_WAIT, "{what}: a stop is not kept waiting");
            assert!(kept.exists(), "{what}: a stop erases nothing");

            // The control: past a barrier that passes, the same goes.
            let (_stop, mut stopping) = watch::channel(false);
            let yes = async { Ok(()) };
            let erased = erase_round(&shared, &state, due(&state), yes, &mut stopping, &mut unsaid, forget);
            assert!(erased.await.is_some(), "{what}: past the barrier");
            assert!(!kept.exists(), "{what}: past the barrier it goes");
            assert!(!unsaid.contains_key(BARRIER), "{what}: and the fault is over");
        }
    }

    /// The store is read again after the barrier: what it brought (the Volume made again, the node a
    /// control node again) keeps the copy.
    #[tokio::test]
    async fn what_the_barrier_brought_keeps_the_copy() {
        let shared = leader("barrier-reread").await;
        let state = Scratch::new("kith-barrier-reread");
        let kept = state.join("volume-keys/gone/ns/vol");
        let (_stop, mut stopping) = watch::channel(false);
        let mut unsaid = BTreeMap::new();
        apply(&shared, WORKER);
        for (what, due, brought) in [
            ("the node is a control node again", worker_keys(&state), CONTROL),
            ("the Volume is there again", copies(&state), VOLUME),
        ] {
            let barrier = async {
                apply(&shared, brought);
                Ok(())
            };
            let erased = erase_round(&shared, &state, due, barrier, &mut stopping, &mut unsaid, forget);
            assert_eq!(erased.await, Some(Vec::new()), "{what}");
            assert!(kept.exists(), "{what}");
        }
    }

    /// The store is free while a copy is erased: a disk that hangs holds up nobody else.
    #[tokio::test]
    async fn the_store_is_not_locked_while_a_copy_is_erased() {
        let shared = leader("barrier-lock").await;
        let state = Scratch::new("kith-barrier-lock");
        let (_stop, mut stopping) = watch::channel(false);
        let free = Arc::new(AtomicUsize::new(0));
        let (store, seen) = (shared.store.clone(), free.clone());
        let slow = move |_: &Path, _: &Found, gone: Gone| {
            assert!(gone(&|| Ok(()))?, "the store says it is gone");
            // (Raft's own hold of the store is a short one: asked again for two seconds.)
            let until = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < until {
                if store.try_lock().is_ok() {
                    seen.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(true)
        };
        let mut unsaid = BTreeMap::new();
        let (due, yes) = (copies(&state), async { Ok(()) });
        let erased = erase_round(&shared, &state, due, yes, &mut stopping, &mut unsaid, slow).await;
        assert_eq!(erased.map(|erased| erased.len()), Some(1));
        assert_eq!(free.load(Ordering::SeqCst), 1, "the store was locked during the erase");
    }

    /// A stop does not wait for an erase that hangs, and no other erase is begun after it.
    #[tokio::test]
    async fn a_stop_is_not_held_up_by_an_erase_that_hangs() {
        let shared = leader("barrier-hangs").await;
        let state = Scratch::new("kith-barrier-hangs");
        let (stop, mut stopping) = watch::channel(false);
        let begun = Arc::new(AtomicUsize::new(0));
        let (free, held) = std::sync::mpsc::channel::<()>();
        let (held, count) = (std::sync::Mutex::new(held), begun.clone());
        let hangs = move |_: &Path, _: &Found, _: Gone| {
            count.fetch_add(1, Ordering::SeqCst);
            stop.send_replace(true);
            let _ = held.lock().unwrap().recv_timeout(Duration::from_secs(5));
            Ok(true)
        };
        let mut due = copies(&state);
        due.copies.push(copy_in(&state));
        let mut unsaid = BTreeMap::new();
        let yes = async { Ok(()) };
        let erased = erase_round(&shared, &state, due, yes, &mut stopping, &mut unsaid, hangs).await;
        assert_eq!(erased, None, "the stop waited for the erase");
        drop(free);
        // (The step's thread is done once it has let go of its count.)
        while Arc::strong_count(&begun) > 1 {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(begun.load(Ordering::SeqCst), 1, "another erase after the stop");
    }

    /// A key put in the copy's place since the round looked is not the one that goes, and while one is
    /// being put the copy is left to the next round.
    #[test]
    fn a_key_put_since_the_round_looked_is_not_erased() {
        let state = Scratch::new("kith-barrier-other");
        let copy = copy_in(&state);
        let writer = lock_copies(copy.path.parent().unwrap()).unwrap();
        assert!(forget(&state, &copy, &gone_now).is_err(), "a writer has the folder");
        assert!(copy.unchanged());
        drop(writer);
        let new = copy.path.with_file_name(".vol.new");
        std::fs::write(&new, [9u8; KEY]).unwrap();
        std::fs::rename(&new, &copy.path).unwrap();
        assert!(!forget(&state, &copy, &gone_now).unwrap());
        assert_eq!(std::fs::read(&copy.path).unwrap(), [9u8; KEY]);
        // The file the round saw goes, and a folder that is gone has nothing to erase.
        let copy = found(&state).pop().unwrap();
        assert!(forget(&state, &copy, &gone_now).unwrap() && !copy.path.exists());
        std::fs::remove_dir_all(state.join("volume-keys")).unwrap();
        assert!(!forget(&state, &copy, &gone_now).unwrap());
    }

    /// The store is asked about a copy while its folder is locked, so a node told that its key is kept has
    /// it kept: the Volume is made again and the same key is put again, before the erase looks (the store has
    /// the Volume then, and the copy stays) or while it does (the put is refused, and is made again).
    #[test]
    fn a_key_said_to_be_kept_is_not_erased() {
        let state = Scratch::new("kith-barrier-kept");
        let dir = Dir {
            namespace: "ns".into(),
            name: "vol".into(),
            node: "gone".into(),
            path: String::new(),
            encrypted: true,
        };
        let copy = copy_in(&state);
        let kept = std::cell::Cell::new(None);
        // The put comes at the moment the store is asked, and the store was asked before the Volume was there.
        let gone = |step: &dyn Fn() -> std::io::Result<()>| {
            kept.set(Some(keep_under(&state, &dir, &[7u8; KEY], None).is_ok()));
            gone_now(step)
        };
        let erased = forget(&state, &copy, &gone).unwrap();
        let there = copy.path.exists();
        assert!(
            kept.get() != Some(true) || there,
            "erased ({erased}) after its owner was told it is kept"
        );
        // Not gone, says the store: it stays.
        let copy = copy_in(&state);
        assert!(!forget(&state, &copy, &|_| Ok(false)).unwrap());
        assert!(copy.unchanged());
    }

    /// The worker's folder is out of the way in the moment the store says worker: a key put after that, by a
    /// node that is a control node again, is in a new folder. What an earlier start left is no hindrance.
    #[test]
    fn a_key_put_while_a_workers_folder_is_deleted_stays() {
        let state = Scratch::new("kith-barrier-folder");
        let kept = copy_in(&state).path;
        std::fs::create_dir_all(retired_keys(&state).join("old/ns")).unwrap();
        let put = |step: &dyn Fn() -> std::io::Result<()>| {
            step()?;
            copy_in(&state);
            Ok(true)
        };
        assert!(remove_worker_keys(&state, &Passed(()), &put).unwrap());
        assert!(kept.exists(), "the key put again went with the old folder");
        assert!(!retired_keys(&state).exists());
    }

    /// A volume's file is retired in the moment the store says its Volume is gone, asked again once it is closed:
    /// a Volume made again while the unmount took its time keeps it, and one made after gets a new file.
    #[test]
    fn a_volume_made_again_while_its_file_is_closed_keeps_the_file() {
        let state = Scratch::new("kith-barrier-file");
        let path = backing(&state, "ns", "vol");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"old").unwrap();
        let made = std::cell::Cell::new(false);
        let unmap = |_: &str| {
            made.set(true);
            Ok(())
        };
        let gone = |step: &dyn Fn() -> std::io::Result<()>| Ok(!made.get() && gone_now(step)?);
        assert!(!forget_with(&state, &path, &|_| Ok(()), &unmap, &gone).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        let after = |step: &dyn Fn() -> std::io::Result<()>| {
            step()?;
            std::fs::write(&path, b"new").map(|()| true)
        };
        assert!(forget_with(&state, &path, &|_| Ok(()), &|_| Ok(()), &after).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(inside(path.parent().unwrap(), true).len(), 1, "the old one is deleted");
    }

    /// What a start was deleting when it ended goes at the next, and nothing else does.
    #[test]
    fn a_start_deletes_what_was_retired() {
        let state = Scratch::new("kith-barrier-sweep");
        let kept = copy_in(&state).path;
        std::fs::create_dir_all(retired_keys(&state).join("gone/ns")).unwrap();
        let folder = state.join("encrypted/ns");
        std::fs::create_dir_all(&folder).unwrap();
        for name in ["vol", ".vol~gone", ".vol.new"] {
            std::fs::write(folder.join(name), b"file").unwrap();
        }
        sweep_retired(&state);
        assert!(kept.exists() && !retired_keys(&state).exists());
        let mut left: Vec<String> = inside(&folder, true).into_iter().map(|(name, _)| name).collect();
        left.sort();
        assert_eq!(left, [".vol.new", "vol"]);
    }

    /// The loop ends when the stop comes while a volume waits for a node that does not answer.
    #[tokio::test]
    async fn the_loop_ends_at_a_stop_while_it_asks_for_a_key() {
        let shared = leader("barrier-ask").await;
        let state = Scratch::new("kith-barrier-ask");
        // It takes the connection and says nothing.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        apply(
            &shared,
            "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: n2}\nspec: {}\n",
        );
        let status = serde_json::json!({ "address": silent.local_addr().unwrap().to_string(), "state": "ready" });
        let set = shared.store.lock().unwrap().store.set_status("Node/n2", Some(status));
        set.unwrap();
        apply(&shared, &VOLUME.replace("node: gone", "node: n1"));
        let (stop, stopping) = watch::channel(false);
        let looped = rounds(shared.clone(), state.to_path_buf(), stopping, || async { Ok(()) });
        let stops = async {
            // (The connection is held: closed, it would be an answer.)
            let asked = loop {
                match silent.accept() {
                    Ok((asked, _)) => break asked,
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                }
            };
            stop.send_replace(true);
            (tokio::time::Instant::now(), asked)
        };
        let both = async { tokio::join!(looped, stops) };
        let ended = tokio::time::timeout(Duration::from_secs(120), both).await;
        let ((), (told, _)) = ended.expect("the node was asked, and the loop ends");
        assert!(
            told.elapsed() < QUIET / 2,
            "it waited for the node: {:?}",
            told.elapsed()
        );
        assert!(!state.join("encrypted").exists(), "nothing is made after a stop");
    }

    /// A state with a copy whose day is over, as the journal of an earlier start says.
    fn overdue(state: &Path) -> PathBuf {
        let copy = copy_in(state);
        let mark = Missing {
            file: copy.file,
            since: 1,
        };
        let journal = serde_json::to_vec(&BTreeMap::from([(copy.path.clone(), mark)])).unwrap();
        std::fs::write(state.join("volume-gone.json"), journal).unwrap();
        copy.path
    }

    /// The loop itself ends when the stop comes while its barrier waits: the daemon's shutdown joins it.
    #[tokio::test]
    async fn the_loop_ends_at_a_stop_during_its_barrier() {
        let shared = leader("barrier-stop").await;
        let state = Scratch::new("kith-barrier-stop");
        let kept = overdue(&state);
        let (stop, stopping) = watch::channel(false);
        let waiting = tokio::sync::Notify::new();
        let barrier = || {
            waiting.notify_one();
            std::future::pending()
        };
        let looped = rounds(shared.clone(), state.to_path_buf(), stopping, barrier);
        let stops = async {
            waiting.notified().await;
            stop.send_replace(true);
            tokio::time::Instant::now()
        };
        let both = async { tokio::join!(looped, stops) };
        let ended = tokio::time::timeout(Duration::from_secs(120), both).await;
        let ((), told) = ended.expect("the loop runs on after the stop");
        assert!(told.elapsed() < BARRIER_WAIT, "it ends at the stop, not at the limit");
        assert!(kept.exists());
    }

    /// A barrier that never answers costs a round its limit and no more: the round's other work is done
    /// (its Node says which files it holds), and the next round asks once again.
    #[tokio::test]
    async fn the_loop_goes_on_past_a_barrier_that_does_not_answer() {
        let shared = leader("barrier-limit").await;
        let state = Scratch::new("kith-barrier-limit");
        let kept = overdue(&state);
        let (stop, stopping) = watch::channel(false);
        let asked = AtomicUsize::new(0);
        let barrier = || {
            asked.fetch_add(1, Ordering::SeqCst);
            std::future::pending()
        };
        let looped = rounds(shared.clone(), state.to_path_buf(), stopping, barrier);
        let watched = async {
            while asked.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            stop.send_replace(true);
        };
        let both = async { tokio::join!(looped, watched) };
        let ended = tokio::time::timeout(Duration::from_secs(300), both).await;
        assert!(ended.is_ok(), "asked {} times", asked.load(Ordering::SeqCst));
        assert!(kept.exists());
        let held = shared.store.lock().unwrap();
        let status = held.store.get("Node/n1").unwrap().status.clone().unwrap();
        assert_eq!(status["encrypted"], serde_json::json!([]), "the round's other work");
    }
}
