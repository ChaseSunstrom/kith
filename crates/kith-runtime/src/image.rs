//! Pulling images and unpacking them.
//!
//! ```text
//! <root>/blobs/sha256/<hex>          layers, exactly as the registry serves them
//! <root>/images/<manifest hex>/      one unpacked image
//!     rootfs/                        shared read-only by its containers
//!     config.json                    written last: its presence means "complete"; it names
//!                                    the layers, and its time is when the image was last used
//! <root>/images/.lock                held shared by each pull, and by a removal alone
//! <root>/shared/<hex>-<mode>-<uid>-<gid>-<mtime>
//!                                    a file equal in all of these in several images: one
//!                                    inode, which each of them and this name link to
//! ```

use crate::outside::{Capped, Patience, Remote, layer_wait, within};
use crate::{Context, Result, err};
use oci_client::Reference;
use oci_client::config::ConfigFile;
use oci_client::manifest::OciImageManifest;
use oci_client::secrets::RegistryAuth;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::future::Future;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::SystemTime;

/// What an unpack says of a layer whose bytes are not those its digest names.
fn not_what_it_names(digest: &str) -> String {
    format!("layer {digest} is not what its digest names")
}

/// Lets go each of `layers` (a manifest's digest and the blob file it is stored as) whose bytes are
/// not that digest: each file is hashed as it is opened, and removed only if the path still is that
/// file. A layer that cannot be read is left alone. Returns how many were let go.
fn let_go_damaged(layers: &[(String, PathBuf)]) -> usize {
    let mut let_go = 0;
    for (digest, blob) in layers {
        let Ok(file) = File::open(blob) else { continue };
        let Ok(opened) = file.metadata() else { continue };
        let mut hashed = Hashed(file, ring::digest::Context::new(&ring::digest::SHA256));
        if std::io::copy(&mut hashed, &mut std::io::sink()).is_err() {
            continue;
        }
        let got = format!("sha256:{}", crate::keyless::hex(hashed.1.finish().as_ref()));
        if got == *digest {
            continue;
        }
        let still = fs::symlink_metadata(blob).ok().map(|meta| (meta.dev(), meta.ino()));
        if still == Some((opened.dev(), opened.ino())) && fs::remove_file(blob).is_ok() {
            let_go += 1;
        }
    }
    let_go
}

/// The newest format of a `refs/` note this build reads (and writes): a note with no number is 1.
pub const INDEX_FORMAT: u32 = 1;

/// The version of how an image is unpacked, written in its marker (`config.json`). A marker with
/// none is from before this was kept; such trees are not unpacked again (see the guide).
pub const UNPACK_VERSION: u32 = 2;

/// The most a note of `refs/` may be: a digest, and what the image says of how it is run.
const MOST_NOTE: u64 = 4 << 20;

/// The bytes of a note, which another user may have put there: a file under its own name (no link, and
/// not a pipe, which would be waited on), and no more of it than a note is.
fn note_file(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = File::options()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MOST_NOTE {
        return Err(std::io::Error::other("not a note of the store's"));
    }
    let mut note = Vec::new();
    file.take(MOST_NOTE).read_to_end(&mut note)?;
    Ok(note)
}

/// `Err` for a `refs/` note of a format past [`INDEX_FORMAT`]; no `"format"` is 1 (T-0219).
fn refuse_newer_json(file: &Path, note: Option<&serde_json::Value>) -> Result<()> {
    let format = note
        .and_then(|note| note["format"].as_u64())
        .map_or(1, |n| u32::try_from(n).unwrap_or(u32::MAX));
    if format > INDEX_FORMAT {
        return err(format!(
            "{} is in format {format} and this kithd reads up to format {INDEX_FORMAT}: start the kithd that wrote it, or a newer one",
            file.display()
        ));
    }
    Ok(())
}

// The steps an unpack made durable, in order (see `durable`); the tests read them.
#[cfg(test)]
thread_local! {
    static DURABLE: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Notes a step that makes an unpacked image durable, in order (the tests read the notes).
#[cfg_attr(not(test), allow(unused_variables))]
fn durable(step: &str) {
    #[cfg(test)]
    DURABLE.with(|log| log.borrow_mut().push(step.to_string()));
}

/// Runs the sync that makes one step of an unpack durable, and notes the step once it has run:
/// the note is not made without the sync.
fn synced(step: &str, sync: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<()> {
    sync()?;
    durable(step);
    Ok(())
}

#[derive(Clone)]
pub struct ImageStore {
    root: PathBuf,
    /// This node's own registry, where it serves one.
    pub local: Option<Local>,
    /// How long a pull from a registry is waited for: a connection, each read, and a metadata
    /// fetch as a whole. A start awaits its pull inside the controller's pass, so a registry
    /// that stalls would hold every unit's start with it; past these, the pull fails with its
    /// reason instead. Tests shorten them.
    pub patience: Patience,
    /// The pulls under way, by the reference they were asked with: what [`pull_progress`](Self::pull_progress) reads.
    pulls: Arc<Mutex<BTreeMap<String, Arc<Counts>>>>,
}

/// How far a pull is: the layers of its image and their bytes, those already stored counted done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub layers: usize,
    pub layers_total: usize,
    pub bytes: u64,
    pub bytes_total: u64,
}

/// A pull's counts, written by the layers being fetched and read by whoever asks.
struct Counts {
    layers: AtomicUsize,
    layers_total: usize,
    bytes: Arc<AtomicU64>,
    bytes_total: u64,
}

/// Takes a pull off `pulls` when it ends, however it ends.
struct Listed<'a>(&'a Mutex<BTreeMap<String, Arc<Counts>>>, String, Arc<Counts>);

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        let mut pulls = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // (Only its own entry: a second pull of the same reference may have replaced it.)
        if pulls.get(&self.1).is_some_and(|c| Arc::ptr_eq(c, &self.2)) {
            pulls.remove(&self.1);
        }
    }
}

/// A layer's file while it is fetched: gone with the fetch, whether it ended, failed or was given up on.
struct Partial(PathBuf);

impl Drop for Partial {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The most layers of one image fetched at once.
const LAYERS_AT_ONCE: usize = 4;

/// Runs `jobs`, at most `limit` at a time, on this task: the first to fail ends the rest (they are
/// dropped where they stand) and is the answer. (No task of its own and no `Send` for the borrowed
/// registry: the jobs only wait on the network, which is what runs side by side.)
async fn at_once<F: Future<Output = Result<()>>>(limit: usize, mut jobs: impl Iterator<Item = F>) -> Result<()> {
    let mut running: Vec<Pin<Box<F>>> = Vec::new();
    std::future::poll_fn(|cx| {
        loop {
            while running.len() < limit
                && let Some(job) = jobs.next()
            {
                running.push(Box::pin(job));
            }
            if running.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let before = running.len();
            let mut at = 0;
            while at < running.len() {
                match running[at].as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => drop(running.swap_remove(at)),
                    Poll::Ready(Err(e)) => {
                        running.clear();
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => at += 1,
                }
            }
            if running.len() == before {
                return Poll::Pending;
            }
        }
    })
    .await
}

/// This node's own registry of the cluster's Images, as its kithd made it at this start.
/// It is asked over TLS, trusting the one certificate it was started with and no other,
/// with a password nothing else on the node is told.
#[derive(Clone)]
pub struct Local {
    pub port: u16,
    pub password: String,
    /// The registry's certificate (DER), made when it is first asked for (a node that
    /// serves no Image makes no key), or why there is none.
    pub certificate: Arc<dyn Fn() -> std::result::Result<Vec<u8>, String> + Send + Sync>,
}

/// The registry and the repository `reference` names, as a pull reads it (`nginx` is
/// `docker.io/library/nginx`), with no tag or digest: what a rule for a prefix of images is
/// matched against. The registry is in lower case, without the port a pull would use anyway
/// (`ghcr.io:443` is `ghcr.io`), and Docker Hub by its one name. Another name that only
/// happens to reach the same machine (an address, an alias in DNS) stays another registry.
/// None for what is no reference.
pub fn repository(reference: &str) -> Option<String> {
    let reference = parse_reference(reference).ok()?;
    Some(format!("{}/{}", registry(reference.registry()), reference.repository()))
}

/// A registry's one name, of the ones it is written by (see [`repository`]).
pub fn registry(registry: &str) -> String {
    let registry = registry.to_ascii_lowercase();
    let usual = match protocol(&registry) {
        oci_client::client::ClientProtocol::Http => ":80",
        _ => ":443",
    };
    match registry.strip_suffix(usual).unwrap_or(&registry) {
        "index.docker.io" | "registry-1.docker.io" => "docker.io".to_string(),
        registry => registry.to_string(),
    }
}

impl Local {
    /// Whether `registry` (the `host:port` of a reference) is that registry: one of its
    /// two names at its very port, said just so. Nothing else is sent the password.
    pub fn is(&self, registry: &str) -> bool {
        ["localhost", "127.0.0.1"]
            .iter()
            .any(|host| registry == format!("{host}:{}", self.port))
    }

    /// The namespace of the cluster Image `reference` names, if it names one of this
    /// registry's (`localhost:PORT/NAMESPACE/NAME`).
    pub fn namespace(&self, reference: &str) -> Option<String> {
        let reference = parse_reference(reference).ok()?;
        let (namespace, _) = reference.repository().split_once('/')?;
        self.is(reference.registry()).then(|| namespace.to_string())
    }
}

/// A pulled, unpacked image.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Image {
    /// The manifest digest, `sha256:<hex>`.
    pub digest: String,
    pub rootfs: PathBuf,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    /// `NAME=value` entries.
    pub env: Vec<String>,
    pub working_dir: Option<String>,
    /// The user its programs are meant to run as, as the image says it: a number or a
    /// name of its `/etc/passwd`, with `:group` or without.
    pub user: Option<String>,
    /// The keys this node has found a signature of this image by (see [`ImageStore::pull_signed`]).
    pub signed_by: Vec<String>,
    /// Layers this pull had to download; 0 when everything was already stored.
    pub downloaded: usize,
    /// Answered from the store alone: the registry was not asked anything.
    pub from_cache: bool,
}

/// When to ask the registry what a reference points at. A reference of this node's own
/// registry is always asked, whatever the policy.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum PullPolicy {
    /// Only if this reference was never pulled here. A tag that moved at the
    /// registry is not noticed; use `Always`, or a digest, where that matters.
    #[default]
    IfNotPresent,
    Always,
    /// Use what is here or fail: no network at all (but for this node's own registry,
    /// which is asked).
    Never,
}

/// The hex part of a `sha256:<64 hex>` digest. Digests come from the registry
/// and become file names, so anything else is refused.
pub fn sha256_hex(digest: &str) -> Result<&str> {
    match digest.strip_prefix("sha256:") {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) => Ok(hex),
        _ => err(format!(
            "unsupported digest `{digest}`: expected sha256:<64 hex digits>"
        )),
    }
}

/// Recognize a conservative subset of tagged references without initializing
/// oci-spec's regex. Never reject a name here. Digests, unusual separators,
/// non-ASCII tags and everything else go through the full parser.
fn simple_reference(raw: &str) -> Option<Reference> {
    fn word(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    }

    let (registry, rest) = match raw.split_once('/') {
        Some((host, path)) if host.contains(['.', ':']) || host == "localhost" => {
            let domain = match host.split_once(':') {
                Some((domain, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => domain,
                Some(_) => return None,
                None => host,
            };
            if !domain.split(['.', '-']).all(word) {
                return None;
            }
            (if host == "index.docker.io" { "docker.io" } else { host }, path)
        }
        _ => ("docker.io", raw),
    };
    let (path, tag) = rest.split_once(':').unwrap_or((rest, "latest"));
    if tag.is_empty()
        || tag.len() > 128
        || tag.starts_with(['.', '-'])
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || !path.split(['/', '.', '_', '-']).all(word)
    {
        return None;
    }
    let repository = if registry == "docker.io" && !path.contains('/') {
        format!("library/{path}")
    } else {
        path.to_owned()
    };
    if repository.len() > 255 {
        return None;
    }
    Some(Reference::with_tag(registry.to_owned(), repository, tag.to_owned()))
}

fn parse_reference(raw: &str) -> std::result::Result<Reference, oci_client::ParseError> {
    match simple_reference(raw) {
        Some(reference) => Ok(reference),
        None => raw.parse(),
    }
}

/// Optionally precompile the full parser for callers expecting uncommon references.
/// Kithd leaves it cold until such a reference is actually used.
pub fn warm_reference() {
    static WARM: std::sync::Once = std::sync::Once::new();
    WARM.call_once(|| {
        let _ = std::thread::Builder::new().spawn(|| drop("local.test/warm:1".parse::<Reference>()));
    });
}

/// A lock file (`images/.lock`, the index's `.lock`), unlocked before it is closed. The lock
/// belongs to the open file, not to this descriptor: a child forked meanwhile (a container's
/// start) holds a copy until it execs, and closing ours alone would leave the lock held for as
/// long as that copy lives.
struct Held(File);

impl std::ops::Deref for Held {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // Nothing to say if it fails: the close that follows drops what this holds anyway.
        let _ = self.0.unlock();
    }
}

impl ImageStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<ImageStore> {
        let root = root.into();
        // Errors only if a provider is already installed, which is just as good.
        let _ = rustls::crypto::ring::default_provider().install_default();
        fs::create_dir_all(root.join("blobs/sha256")).ctx(format!("creating {}", root.display()))?;
        fs::create_dir_all(root.join("images")).ctx(format!("creating {}", root.display()))?;
        fs::create_dir_all(root.join("refs")).ctx(format!("creating {}", root.display()))?;
        // What a crashed pull left half-done. One owner per store (kithd holds the
        // state lock), so nothing here is still being written. (Here, not at a look: a store
        // kithd does not look after, the CLI's, has no look. A start never needs the name free,
        // as an unpack empties its own first.) What a removal cut short left, `.removing-`, is
        // the next look's, `tidy`: it may be a whole image, and a start does not wait for it.
        let store = Self::at(&root);
        let theirs = [store.opened(c"blobs/sha256").ok(), store.opened(c"refs").ok()];
        // (The two another user may write in by the open directory: a link there is not followed.)
        let [blobs, refs] = theirs
            .each_ref()
            .map(|open| open.as_ref().map(|(_, path)| path.clone()));
        for (dir, at, marker) in [
            ("blobs/sha256", blobs, ".partial-"),
            ("images", Some(root.join("images")), ".unpacking-"),
            ("refs", refs, ".ref-"),
            (SHARED, Some(root.join(SHARED)), ".shared-"),
        ] {
            let entries = at.and_then(|at| fs::read_dir(at).ok());
            for entry in entries.into_iter().flatten().flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                // Blob and image names are hex; a ref name never starts with a dot.
                if name.contains(marker) && (dir != "refs" || name.starts_with(marker)) {
                    let _ = remove(&entry.path());
                }
            }
        }
        // Images keep their setuid bits; nobody else on this machine gets to run them.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).ctx(format!("securing {}", root.display()))?;
        Ok(Self::at(root))
    }

    /// The store `new` made at `root`, taken as it is: nothing is created or cleaned, so it can
    /// be opened while a pull of the node's own store is under way (as the root part does).
    pub fn at(root: impl Into<PathBuf>) -> ImageStore {
        ImageStore {
            root: root.into(),
            local: None,
            patience: Patience::default(),
            pulls: Arc::default(),
        }
    }

    /// How far the pull of `reference` (as the pull was asked) is, while it fetches: none before
    /// the registry has named the layers, and none once it is done. Keyed by the reference alone: a
    /// second pull of the same reference (an API pull) reads as the first's, and the later one's
    /// counts replace the earlier's while both go on.
    pub fn pull_progress(&self, reference: &str) -> Option<Progress> {
        let pulls = self.pulls.lock().unwrap_or_else(|e| e.into_inner());
        let counts = pulls.get(reference)?;
        Some(Progress {
            layers: counts.layers.load(Ordering::Relaxed),
            layers_total: counts.layers_total,
            bytes: counts.bytes.load(Ordering::Relaxed).min(counts.bytes_total),
            bytes_total: counts.bytes_total,
        })
    }

    /// The directory `name` of the store, open, and a path to what is in it that goes by the open one.
    /// No link is followed on the way: `blobs` and `refs` are written by whoever pulls, which may be a
    /// process of another user (kithd's serving part), and what removes from them is root.
    fn opened(&self, name: &std::ffi::CStr) -> std::io::Result<(File, PathBuf)> {
        use std::os::fd::{AsFd, AsRawFd};
        static SAID: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
        let root = File::open(&self.root)?;
        let flags = nix::libc::O_RDONLY | nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW;
        let dir = kith_dm_sys::opened_beneath(root.as_fd(), name, flags, 0).inspect_err(|e| {
            let at = self.root.join(name.to_string_lossy().as_ref());
            let mut said = SAID.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            // (Said once: it is asked at every look at the images.)
            if e.kind() != std::io::ErrorKind::NotFound && !said.contains(&at) {
                eprintln!(
                    "kith: {}: {e}: what no image needs any more is not removed there (a link is not followed: mount the directory there instead, a bind mount)",
                    at.display()
                );
                said.push(at);
            }
        })?;
        let dir = File::from(dir);
        let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        Ok((dir, path))
    }

    /// Removes the shared files no image links any more, and says how many. Waits for an
    /// unpack that is sharing.
    pub fn sweep_shared(&self) -> Result<usize> {
        sweep(&self.root.join(SHARED))
            .map(|(swept, _)| swept)
            .ctx("sweeping the shared files")
    }

    /// The lock of `images/` (not yet taken): each pull holds it shared, from before it looks
    /// for its image here until it has marked the one it answers with used; a removal holds it
    /// alone, and only if it can at once.
    fn images_lock(&self) -> std::io::Result<Held> {
        File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("images/.lock"))
            .map(Held)
    }

    /// The images unpacked here that nothing uses, oldest first, each with when it was last
    /// used: pulled, or found in use, and never before `floor` (the caller's start: what
    /// happened before it, or while it was down, is not known; an image of a kithd from before
    /// was never marked used, and is not unused since it was unpacked). In use is the image one of the references `keep`
    /// resolved to when last pulled here, and one a container's bundle names (the bundles a
    /// [`crate::Runtime`] keeps under this same root, `containers/<id>/config.json`); those are
    /// marked used now, so an image's time to go counts from when the last unit using it went.
    /// A bundle that cannot be read is an error: nothing is unused that might be in use.
    pub fn unused(&self, keep: &[String], floor: SystemTime) -> Result<Vec<(String, SystemTime)>> {
        let images = self.root.join("images");
        let mut found = Vec::new();
        for entry in fs::read_dir(&images).ctx("listing the images")? {
            let entry = entry.ctx("listing the images")?;
            let name = entry.file_name();
            let Some(hex) = name.to_str().filter(|hex| sha256_hex(&format!("sha256:{hex}")).is_ok()) else {
                continue; // the lock, or an image on its way in or out
            };
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            // (No marker: not an image a start would take.)
            if let Ok(used) = fs::symlink_metadata(entry.path().join("config.json")).and_then(|m| m.modified()) {
                found.push((hex.to_string(), used.max(floor)));
            }
        }
        let mut kept = std::collections::BTreeSet::new();
        for reference in keep {
            if let Some(hex) = parse_reference(reference)
                .ok()
                .map(|reference| self.noted(&reference))
                .transpose()?
                .flatten()
            {
                kept.insert(hex);
            }
        }
        for named in self.bundles()? {
            let from = found.iter().map(|(hex, _)| hex);
            kept.extend(from.filter(|hex| named.contains(&format!("/images/{hex}/"))).cloned());
        }
        found.retain(|(hex, _)| {
            let used = kept.contains(hex);
            if used {
                mark_used(&images.join(hex));
            }
            !used
        });
        kith_sort::by(&mut found, |(a, at), (b, bt)| (at, a).cmp(&(bt, b)));
        Ok(found
            .into_iter()
            .map(|(hex, used)| (format!("sha256:{hex}"), used))
            .collect())
    }

    /// The text of each container bundle's `config.json` under this root: what names the image
    /// a bundle is made from. One that cannot be read is an error: nothing may be taken as
    /// unused that might be in use.
    fn bundles(&self) -> Result<Vec<String>> {
        let mut texts = Vec::new();
        match fs::read_dir(self.root.join("containers")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            listed => {
                for bundle in listed.ctx("listing the containers")? {
                    let config = bundle.ctx("listing the containers")?.path().join("config.json");
                    match fs::read_to_string(&config) {
                        Ok(named) => texts.push(named),
                        // A bundle being made or removed: what it is made from was marked used.
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e).ctx(format!("reading {}", config.display())),
                    }
                }
            }
        }
        Ok(texts)
    }

    /// The hex of the manifest `reference` resolved to when last pulled here, if it was.
    /// A note of a newer format is an error: its image is not one to call unused.
    fn noted(&self, reference: &Reference) -> Result<Option<String>> {
        let Some(saved) = self.read_note(reference)? else {
            return Ok(None);
        };
        Ok(saved["digest"]
            .as_str()
            .and_then(|digest| sha256_hex(digest).ok())
            .map(str::to_string))
    }

    /// Where the store keeps its files.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Unpacks the image `digest` into the store, as the root part does. `manifest` must be the
    /// digest's own text, and `files` its layers, one for each the manifest names, in order: the
    /// names, media types and sizes are the manifest's, never the asker's. The path is derived
    /// here from the digest, and each layer is hashed as it is read (under the decompression, so
    /// what is unpacked is what was hashed) and must be the digest the manifest gives it, or
    /// nothing is published. A layer must be a regular file, no larger than the manifest says,
    /// and no more than its length at the start is read. An image that is here stays as it is.
    pub fn unpack(&self, digest: &str, manifest: &str, files: Vec<File>) -> Result<()> {
        let hex = sha256_hex(digest)?;
        let dir = self.root.join("images").join(hex);
        if dir.join("config.json").exists() {
            return Ok(());
        }
        if crate::outside::digest_of(manifest.as_bytes()) != digest {
            return err(format!("the manifest given is not {digest}"));
        }
        let manifest: OciImageManifest = serde_json::from_str(manifest).ctx("reading the manifest")?;
        if manifest.layers.len() != files.len() {
            return err(format!(
                "{} layer files for the {} layers of {digest}",
                files.len(),
                manifest.layers.len()
            ));
        }
        let names = manifest
            .layers
            .iter()
            .map(|l| sha256_hex(&l.digest))
            .collect::<Result<Vec<_>>>()?;
        let mut layers = manifest.layers.iter().zip(files);
        unpack_with(
            &names,
            &dir.with_extension(scratch_name("unpacking")),
            &dir,
            Some(&self.root.join(SHARED)),
            Budget::IMAGE,
            |rootfs, budget| {
                layers.try_for_each(|(layer, file)| {
                    let digest = &layer.digest;
                    let meta = file.metadata().ctx("reading a layer")?;
                    if !meta.is_file() {
                        return err(format!("layer {digest} is not a regular file"));
                    }
                    if u64::try_from(layer.size).map_or(true, |size| meta.len() > size) {
                        // The manifest's size is its own word: a file past it is refused as the wrong size,
                        // and nothing is let go for it (the pull hashes the layer before it lets one go).
                        return err(format!(
                            "the manifest gives the wrong size of layer {digest}: its file is larger than the {} bytes it says",
                            layer.size
                        ));
                    }
                    let mut hashed = Hashed(file.take(meta.len()), ring::digest::Context::new(&ring::digest::SHA256));
                    let unpacked = unpack_layer_from(&mut hashed, &layer.media_type, rootfs, budget);
                    // What the tar's end left unread is the layer's too. A layer that did not unpack is
                    // read to its end and checked as well: a damaged one usually trips the tar reader
                    // before its digest is reached, and it is the digest that says it is damaged.
                    let rest = std::io::copy(&mut hashed, &mut std::io::sink());
                    // A read that failed is said as that: only a whole layer that is not its digest is damaged.
                    rest.ctx("reading a layer")?;
                    let got = format!("sha256:{}", crate::keyless::hex(hashed.1.finish().as_ref()));
                    if *digest != got {
                        return err(format!("{} (it is {got})", not_what_it_names(digest)));
                    }
                    unpacked
                })
            },
        )
    }

    /// Removes the unpacked image `digest` if it was last used no later than `before`, and no
    /// pull holds the store: taken out of `images/` by one rename, so whatever stops the
    /// removal, no start finds half of it; then the notes of the references that resolved to
    /// it, the layers no image names any more and none written after `before` (where every
    /// image says what it was made of), its tree (one `remove_dir_all`, which a stop does not
    /// cut), and the shared files nothing links any more. The bytes that freed, or `None` when
    /// it stays (used since, a pull under way, a container's bundle names it, not here). What a removal that stopped or failed
    /// leaves (`<hex>.removing-…`) goes at the next look, [`tidy`](Self::tidy).
    pub fn remove_image(&self, digest: &str, before: SystemTime) -> Result<Option<u64>> {
        let hex = sha256_hex(digest)?;
        let images = self.root.join("images");
        let held = self.images_lock().ctx("locking the images")?;
        match held.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
            Err(std::fs::TryLockError::Error(e)) => return Err(e).ctx("locking the images"),
        }
        let dir = images.join(hex);
        let marker = dir.join("config.json");
        match fs::symlink_metadata(&marker).and_then(|m| m.modified()) {
            Ok(used) if used <= before && fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) => {}
            _ => return Ok(None),
        }
        // Whatever the asker says of when it was used: an image a bundle names stays.
        let named = format!("/images/{hex}/");
        if self.bundles()?.iter().any(|text| text.contains(&named)) {
            return Ok(None);
        }
        let aside = dir.with_extension(scratch_name("removing"));
        fs::rename(&dir, &aside).ctx(format!("removing image {digest}"))?;
        // (Only for what it answers: a note of an image not here is asked again all the same.)
        let refs = self.opened(c"refs").ok();
        let notes = refs.as_ref().and_then(|(_, refs)| fs::read_dir(refs).ok());
        for entry in notes.into_iter().flatten().flatten() {
            // (A note is a file the store wrote; nothing else is read. One of a newer format is
            // none of this kithd's to drop: it is refused where it is read, as the newer kithd's.)
            let note = note_file(&entry.path()).ok();
            let note: Option<serde_json::Value> = note.and_then(|note| serde_json::from_slice(&note).ok());
            if note.as_ref().and_then(|note| sha256_hex(note["digest"].as_str()?).ok()) == Some(hex)
                && refuse_newer_json(&entry.path(), note.as_ref()).is_ok()
            {
                let _ = fs::remove_file(entry.path());
            }
        }
        let mut freed = self.unnamed_layers(before);
        // Out of `images/`: no pull looks at it any more.
        drop(held);
        freed += unlinked(&aside);
        // (A failure leaves it for the next look, `tidy`.)
        fs::remove_dir_all(&aside).ctx(format!("removing image {digest}"))?;
        // (Left for the next removal if it fails: an entry nothing links is no harm meanwhile.)
        freed += sweep(&self.root.join(SHARED)).map_or(0, |(_, bytes)| bytes);
        Ok(Some(freed))
    }

    /// What each look at the images does first: removes what a removal cut short left
    /// (`<hex>.removing-…`, by a stop or a failed delete), and, if no pull holds the store,
    /// the layers no image names written no later than `before` (none with no `before`: a pull
    /// cut short is likely tried again, and finds its layers here). The bytes that freed; what
    /// fails is tried at the next look.
    pub fn tidy(&self, before: Option<SystemTime>) -> u64 {
        let images = self.root.join("images");
        let mut freed = 0;
        for entry in fs::read_dir(&images).into_iter().flatten().flatten() {
            if entry.file_name().to_string_lossy().contains(".removing-") {
                let left = unlinked(&entry.path());
                if remove(&entry.path()).is_ok() {
                    freed += left;
                }
            }
        }
        if let Some(before) = before
            && let Ok(held) = self.images_lock()
            && held.try_lock().is_ok()
        {
            freed += self.unnamed_layers(before);
        }
        freed + sweep(&self.root.join(SHARED)).map_or(0, |(_, bytes)| bytes)
    }

    /// Removes the layers (`blobs/sha256/<hex>`) no image in `images/` names, written no later
    /// than `before` (one a pull cut short fetched is kept as long as an image), the bytes that
    /// freed: none while an image is here that does not say what it was made of (unpacked by
    /// a kithd from before, or half made), so nothing goes that one may need. The images lock
    /// is held alone, so no pull is fetching a layer it has not unpacked yet. (The cluster's
    /// Images are served from its Blobs, `<state>/blobs`, not from these.)
    fn unnamed_layers(&self, before: SystemTime) -> u64 {
        let mut named = std::collections::BTreeSet::new();
        let is_hex = |name: &str| sha256_hex(&format!("sha256:{name}")).is_ok();
        let Ok(listed) = fs::read_dir(self.root.join("images")) else {
            return 0;
        };
        for entry in listed {
            let Ok(entry) = entry else { return 0 };
            if entry.file_name().to_str().is_some_and(is_hex) {
                match layers_of(&entry.path().join("config.json")) {
                    Some(layers) => named.extend(layers),
                    None => return 0,
                }
            }
        }
        let Ok((_open, blobs)) = self.opened(c"blobs/sha256") else {
            return 0;
        };
        let Ok(listed) = fs::read_dir(&blobs) else { return 0 };
        let mut freed = 0;
        for entry in listed.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|name| is_hex(name) && !named.contains(*name)) else {
                continue; // a pull's `.partial-`, or a layer an image names
            };
            let blob = blobs.join(name);
            if let Ok(meta) = fs::symlink_metadata(&blob)
                && meta.is_file()
                && meta.modified().is_ok_and(|at| at <= before)
                && fs::remove_file(&blob).is_ok()
            {
                freed += meta.blocks() * 512;
            }
        }
        freed
    }

    /// Where the store remembers what `reference` resolved to.
    fn ref_file(&self, reference: &Reference) -> Result<PathBuf> {
        // The whole reference as one file name: `/` and anything unusual become `%xx`.
        use std::fmt::Write as _;
        let whole = reference.whole();
        let mut name = String::with_capacity(whole.len());
        for byte in whole.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._:@".contains(&byte) {
                name.push(char::from(byte));
            } else {
                write!(name, "%{byte:02x}").unwrap();
            }
        }
        if name.len() > 250 || name.starts_with('.') {
            return err(format!("image reference `{reference}` is too long"));
        }
        Ok(self.root.join("refs").join(name))
    }

    /// Validate the same bytes the caller uses. A concurrent pull can replace the note by rename.
    /// A reference with no file name has no note. A newer format must stop a pull or collection.
    fn read_note(&self, reference: &Reference) -> Result<Option<serde_json::Value>> {
        let Ok(file) = self.ref_file(reference) else {
            return Ok(None);
        };
        let saved = note_file(&file)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        refuse_newer_json(&file, saved.as_ref())?;
        Ok(saved)
    }

    /// The image last resolved here, with no pull, network or writes. A note in a format this
    /// build cannot read is an error that says so, not no image: that is not the same answer.
    pub fn here(&self, reference: &str) -> Result<Option<Image>> {
        match parse_reference(reference) {
            Ok(reference) => self.cached(&reference),
            Err(_) => Ok(None),
        }
    }

    fn cached(&self, reference: &Reference) -> Result<Option<Image>> {
        Ok(self
            .read_note(reference)?
            .and_then(|saved| self.image_from_note(&saved)))
    }

    fn image_from_note(&self, saved: &serde_json::Value) -> Option<Image> {
        let strings = |key: &str| -> Option<Vec<String>> { serde_json::from_value(saved[key].clone()).ok() };
        let digest = saved["digest"].as_str()?;
        let dir = self.root.join("images").join(sha256_hex(digest).ok()?);
        dir.join("config.json").exists().then_some(())?;
        Some(Image {
            digest: digest.into(),
            rootfs: dir.join("rootfs"),
            entrypoint: strings("entrypoint")?,
            cmd: strings("cmd")?,
            env: strings("env")?,
            working_dir: saved["workingDir"].as_str().map(String::from),
            // (A note with no `user` at all is from before this was kept: not an image
            // that names none. It is asked for again, and its layers are here already.)
            user: saved.get("user")?.as_str().map(String::from),
            signed_by: strings("signedBy").unwrap_or_default(),
            downloaded: 0,
            from_cache: true,
        })
    }

    /// Pull `reference` (e.g. `docker.io/library/busybox:1.36`) for this machine's
    /// platform. Under the default policy a reference pulled before is answered
    /// from the store with no network; otherwise the registry says which manifest
    /// it points at, and layers and unpacked images already stored are reused. It unpacks in this
    /// process: kithd pulls with [`pull_with`](Self::pull_with), which unpacks through its root part.
    // ponytail: anonymous pulls only; registry credentials arrive with Secrets in the controller.
    pub async fn pull(&self, reference: &str, policy: PullPolicy) -> Result<Image> {
        self.pull_signed(reference, policy, &[]).await
    }

    /// [`pull`](Self::pull), for an image that must be signed by one of the keys `signed_by`
    /// where any is named (see [`crate::signed`]). The signature is of the manifest's
    /// digest, found before a layer is fetched, and every layer is fetched by the digest
    /// that manifest gives it: what is unpacked is what was signed, whatever the tag is
    /// made to name meanwhile. An image that is here counts as signed only by the keys a
    /// signature of it was found by, here, before. It unpacks in this process, not through a
    /// root part: kithd's own pulls go through [`pull_with`](Self::pull_with).
    pub async fn pull_signed(&self, reference: &str, policy: PullPolicy, signed_by: &[String]) -> Result<Image> {
        let unpack = |digest: String, manifest: String, files: Vec<File>| -> Unpacking {
            let store = self.clone();
            Box::pin(async move {
                tokio::task::spawn_blocking(move || store.unpack(&digest, &manifest, files).map_err(|e| e.0))
                    .await
                    .map_err(|e| e.to_string())?
            })
        };
        self.pull_with(reference, policy, signed_by, &unpack).await
    }

    /// [`pull_signed`](Self::pull_signed) with what unpacks the image's layers (`unpack`: the
    /// image's digest, its manifest's text and its layer files, in order) said by the caller: a node asks its root part.
    /// The network, the signature and the choice of digest stay here.
    pub async fn pull_with(
        &self,
        reference: &str,
        policy: PullPolicy,
        signed_by: &[String],
        unpack: &(dyn Fn(String, String, Vec<File>) -> Unpacking + Sync),
    ) -> Result<Image> {
        let asked = reference.to_string();
        let reference = parse_reference(reference).ctx(format!("image reference `{reference}`"))?;
        let keys: Vec<crate::signed::Key> = signed_by
            .iter()
            .map(|key| crate::signed::key(key))
            .collect::<Result<_>>()?;
        // The node's own registry is always asked, whatever the policy: an Image of it that is
        // here may have been deleted with its namespace, or made again under the same name, since.
        let own = self.local.as_ref().filter(|local| local.is(reference.registry()));
        // Held until the image this answers with is marked used: no removal takes it between.
        let held = self.images_lock().ctx("locking the images")?;
        let held = tokio::task::spawn_blocking(move || held.lock_shared().map(|()| held))
            .await
            .ctx("locking the images")?
            .ctx("locking the images")?;
        let mut here = self.cached(&reference)?;
        let signed = |image: &Image| keys.is_empty() || keys.iter().any(|key| image.signed_by.contains(&key.id));
        if own.is_none()
            && policy != PullPolicy::Always
            && let Some(image) = here.take_if(|image| signed(image))
        {
            mark_used(image.rootfs.parent().unwrap_or(&image.rootfs));
            return Ok(image);
        }
        if own.is_none() && policy == PullPolicy::Never {
            return err(match here {
                None => format!("image `{reference}` is not here and its pull policy is `never`"),
                Some(_) => format!(
                    "image `{reference}` is here, but has not been checked for a signature by a key its template or the Cluster's rule for it names, and its pull policy is `never`"
                ),
            });
        }
        // The node's own registry is shown its password only once it has shown the
        // certificate it was started with: whatever else listens on that port is not it.
        let (certificate, auth, plain) = match own {
            Some(local) => (
                Some((local.certificate)().ctx("the node's registry")?),
                RegistryAuth::Basic("kithd".into(), local.password.clone()),
                false,
            ),
            None => (
                None,
                RegistryAuth::Anonymous,
                matches!(protocol(reference.registry()), oci_client::client::ClientProtocol::Http),
            ),
        };
        // The metadata is read by kith (capped, within the waits); the layers by oci-client.
        let remote = Remote::new(plain, certificate, auth, self.patience)?;
        let (manifest, digest, config, list, manifest_text) = within(
            self.patience.metadata,
            format!("pulling {reference}"),
            remote.image(&reference),
        )
        .await?;
        // Whose it is, before anything of it but its manifest and its config is here. (A
        // signature of an image for several machines is of the list this one was in.)
        let mut signed_by = here
            .filter(|image| image.digest == digest)
            .map(|image| image.signed_by)
            .unwrap_or_default();
        if !keys.is_empty() {
            let digests: Vec<&str> = list.iter().map(String::as_str).chain([digest.as_str()]).collect();
            let by = crate::signed::signer(&remote, &reference, &digests, &keys, self.patience.metadata).await?;
            signed_by.retain(|key| *key != by);
            signed_by.push(by);
        }
        let config: ConfigFile =
            serde_json::from_str(&config).ctx(format!("reading the image config of {reference}"))?;

        // The layers, in order, and which of them are to be fetched (once each: an image may name one twice).
        let mut layers = Vec::new();
        // (Each with how many times the image names it.)
        let mut fetch: Vec<(&oci_client::manifest::OciDescriptor, &PathBuf, usize)> = Vec::new();
        for layer in &manifest.layers {
            layers.push(self.root.join("blobs/sha256").join(sha256_hex(&layer.digest)?));
        }
        // What is stored already counts as done, and only what is stored (a registry's sizes are
        // its word: summed so that none overflows).
        let (mut stored, mut stored_bytes, mut bytes_total) = (0, 0u64, 0u64);
        for (layer, blob) in manifest.layers.iter().zip(&layers) {
            let size = u64::try_from(layer.size).unwrap_or(0);
            bytes_total = bytes_total.saturating_add(size);
            if blob.exists() {
                stored += 1;
                stored_bytes = stored_bytes.saturating_add(size);
            } else if let Some(again) = fetch.iter_mut().find(|(other, ..)| other.digest == layer.digest) {
                again.2 += 1;
            } else {
                fetch.push((layer, blob, 1));
            }
        }
        // Refused before the pull is listed or anything is stored: an image past what kith unpacks
        // would be refused at unpack, after its layers were downloaded.
        if bytes_total > Budget::IMAGE.bytes {
            return err(format!(
                "image {reference} declares {bytes_total} bytes of layers: more than the {} bytes kith unpacks",
                Budget::IMAGE.bytes
            ));
        }
        let counts = Arc::new(Counts {
            layers: AtomicUsize::new(stored),
            layers_total: manifest.layers.len(),
            bytes: Arc::new(AtomicU64::new(stored_bytes)),
            bytes_total,
        });
        self.pulls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(asked.clone(), counts.clone());
        let _listed = Listed(&self.pulls, asked, counts.clone());
        // Side by side, so a slow one is not waited for by the rest. (They share the link: each is
        // given the time its own size takes at the slowest rate, for as many sharing it as there are.)
        let sharing = LAYERS_AT_ONCE.min(fetch.len());
        let metadata = self.patience.metadata;
        let downloaded = fetch.len();
        at_once(
            LAYERS_AT_ONCE,
            fetch.into_iter().map(|(layer, blob, times)| {
                let (reference, remote, counts) = (&reference, &remote, &counts);
                async move {
                    // oci-client checks the bytes against the layer digest as they stream; the writer
                    // refuses more than the layer's descriptor says it is.
                    let partial = Partial(blob.with_extension(scratch_name("partial")));
                    let mut file = tokio::fs::File::create(&partial.0).await.ctx("storing a layer")?;
                    let what = format!("pulling layer {} of {reference} ({} bytes)", layer.digest, layer.size);
                    let mut into = Capped::new(&mut file, layer.size, counts.bytes.clone());
                    let wait = layer_wait(metadata, layer.size, sharing);
                    within(wait, what, remote.oci.pull_blob(reference, layer, &mut into)).await?;
                    // On disk before it gets its final name: a crash must not leave half a layer there.
                    file.sync_all().await.ctx("storing a layer")?;
                    fs::rename(&partial.0, blob).ctx("storing a layer")?;
                    // Stored: every place the image names it is done (its bytes were counted once, as they came).
                    let size = u64::try_from(layer.size).unwrap_or(0);
                    counts
                        .bytes
                        .fetch_add(size.saturating_mul(times as u64 - 1), Ordering::Relaxed);
                    counts.layers.fetch_add(times, Ordering::Relaxed);
                    Ok(())
                }
            }),
        )
        .await?;

        let dir = self.root.join("images").join(sha256_hex(&digest)?);
        if !dir.join("config.json").exists() {
            let files = layers
                .iter()
                .map(|blob| File::open(blob).ctx(format!("opening {}", blob.display())))
                .collect::<Result<Vec<_>>>()?;
            if let Err(why) = unpack(digest.clone(), manifest_text, files).await {
                // The stored layers are judged by their bytes, never by what the error says: an entry
                // path in a layer can say anything, and a manifest's size is only its own word.
                let stored: Vec<(String, PathBuf)> = manifest
                    .layers
                    .iter()
                    .zip(&layers)
                    .map(|(layer, blob)| (layer.digest.clone(), blob.clone()))
                    .collect();
                return Err(crate::Error(match let_go_damaged(&stored) {
                    0 => why,
                    1 => format!("{why}; 1 damaged stored layer is let go, so pull again to fetch it"),
                    n => format!("{why}; {n} damaged stored layers are let go, so pull again to fetch them"),
                }));
            }
        }

        let cfg = config.config.unwrap_or_default();
        let image = Image {
            digest,
            rootfs: dir.join("rootfs"),
            entrypoint: cfg.entrypoint.unwrap_or_default(),
            cmd: cfg.cmd.unwrap_or_default(),
            env: cfg.env.unwrap_or_default(),
            working_dir: cfg.working_dir.filter(|d| !d.is_empty()),
            user: cfg.user.filter(|user| !user.is_empty()),
            signed_by,
            downloaded,
            from_cache: false,
        };
        // Remember the answer. Written whole, then renamed: a reader sees the old one or the new one.
        let saved = serde_json::json!({
            "format": INDEX_FORMAT, "digest": image.digest, "entrypoint": image.entrypoint, "cmd": image.cmd,
            "env": image.env, "workingDir": image.working_dir, "user": image.user, "signedBy": image.signed_by,
        });
        // Best effort: the image is here either way, and without the note the next pull just asks again.
        if let Ok(file) = self.ref_file(&reference) {
            let scratch = file.with_file_name(format!(".{}", scratch_name("ref")));
            if fs::write(&scratch, saved.to_string())
                .and_then(|()| fs::rename(&scratch, &file))
                .is_err()
            {
                let _ = fs::remove_file(&scratch);
            }
        }
        mark_used(&dir);
        drop(held);
        Ok(image)
    }
}

/// How `registry` (`host[:port]`) is asked: with TLS, but for one on this very machine (as
/// container tools do), which is where a node serves the cluster's own Images.
fn protocol(registry: &str) -> oci_client::client::ClientProtocol {
    let host = match registry.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((v6, _)) => v6,
        None => registry.rsplit_once(':').map_or(registry, |(host, _)| host),
    };
    match ["localhost", "127.0.0.1", "::1"].contains(&host) {
        true => oci_client::client::ClientProtocol::Http,
        false => oci_client::client::ClientProtocol::Https,
    }
}

/// A name no other pull has, in this process or another: two pulls of one image
/// may run at once, and each needs its own files until the final rename.
fn scratch_name(what: &str) -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{what}-{}-{n}", std::process::id())
}

/// Where `path` from a layer lands under `rootfs`. Symlinks on the way are
/// followed the way the container will see them, with `rootfs` as `/`: an
/// absolute link (`/var/run -> /run`) or a run of `..` stays inside. The last
/// component is not followed: it is the thing being created or removed.
fn inside(rootfs: &Path, path: &Path) -> Result<PathBuf> {
    let mut todo = std::collections::VecDeque::new();
    for part in path.components() {
        match part {
            Component::Normal(p) => todo.push_back(Component::Normal(p).as_os_str().to_owned()),
            // (A name from `/`, as nixpkgs' dockerTools writes them: the rootfs is `/`.)
            Component::CurDir | Component::RootDir => {}
            _ => return err(format!("layer entry `{}` escapes the image", path.display())),
        }
    }
    let Some(name) = todo.pop_back() else {
        return Ok(rootfs.into()); // `./`, the root itself
    };
    let mut real = PathBuf::new(); // relative to rootfs
    let mut hops = 0;
    while let Some(part) = todo.pop_front() {
        if part == ".." {
            real.pop(); // at the root this stays at the root, as in a chroot
            continue;
        }
        let Ok(link) = fs::read_link(rootfs.join(&real).join(&part)) else {
            real.push(part);
            continue;
        };
        hops += 1;
        if hops > 40 {
            return err(format!(
                "layer entry `{}` goes through a loop of symlinks",
                path.display()
            ));
        }
        if link.is_absolute() {
            real = PathBuf::new();
        }
        for piece in link.components().rev() {
            match piece {
                Component::Normal(p) => todo.push_front(p.to_owned()),
                Component::ParentDir => todo.push_front("..".into()),
                _ => {}
            }
        }
    }
    Ok(rootfs.join(real).join(name))
}

fn remove(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(_) => Ok(()),
    }
}

/// Apply one layer on top of `rootfs`, as an unprivileged user: ownership is
/// not kept (everything belongs to us, which is root inside the container) and
/// device nodes are skipped (the runtime provides /dev).
/// What one image may unpack to, all layers together. Far above any real
/// image; one built to fill the disk or the memory (a few megabytes of gzip can
/// hold terabytes) stops here.
#[derive(Clone, Copy)]
struct Budget {
    bytes: u64,
    entries: usize,
}

impl Budget {
    const IMAGE: Budget = Budget {
        bytes: 32 << 30,
        entries: 4_000_000,
    };
}

/// Lets `left` bytes through and then fails, so nothing downstream (tar reads long
/// names and pax headers whole, into memory) ever sees more than the budget.
struct Metered<'a, R> {
    inner: R,
    left: &'a mut u64,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if *self.left == 0 {
            return Err(std::io::Error::other("the image is larger than kith unpacks"));
        }
        let most = buf.len().min(usize::try_from(*self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..most])?;
        *self.left -= n as u64;
        Ok(n)
    }
}

/// tar wraps the real reason (disk full, over the budget) in its own error; say both.
fn because(what: &str, e: std::io::Error) -> crate::Error {
    let mut text = format!("{what}: {e}");
    let mut cause = std::error::Error::source(&e);
    while let Some(inner) = cause {
        text.push_str(&format!(": {inner}"));
        cause = inner.source();
    }
    crate::Error(text)
}

/// Unpack `layers` in order into `staging`, then publish it as `target`.
/// However it fails, `staging` does not stay behind. With an `index`, the finished tree's
/// files that other images hold too become one with theirs before it is published.
#[cfg(test)]
fn unpack_image(
    layers: &[(PathBuf, String)],
    staging: &Path,
    target: &Path,
    index: Option<&Path>,
    budget: Budget,
) -> Result<()> {
    let names: Vec<_> = layers
        .iter()
        .filter_map(|(blob, _)| blob.file_name()?.to_str())
        .collect();
    unpack_with(&names, staging, target, index, budget, |rootfs, budget| {
        layers
            .iter()
            .try_for_each(|(blob, media_type)| unpack_layer_capped(blob, media_type, rootfs, budget))
    })
}

/// [`unpack_image`] for `layers` that are what `each` unpacks into the root of the image's files:
/// `names` are the layers' (the marker's).
fn unpack_with(
    names: &[&str],
    staging: &Path,
    target: &Path,
    index: Option<&Path>,
    mut budget: Budget,
    each: impl FnOnce(&Path, &mut Budget) -> Result<()>,
) -> Result<()> {
    let _ = fs::remove_dir_all(staging);
    let unpacked = (|| {
        fs::create_dir_all(staging.join("rootfs")).ctx("unpacking")?;
        each(&staging.join("rootfs"), &mut budget)?;
        // Once, over the whole tree: a file a later layer replaces was never worth sharing.
        if let Some(index) = index {
            share(&staging.join("rootfs"), index, |from, to| fs::hard_link(from, to));
        }
        // Durable before the marker says the image is whole: after a power cut the marker must
        // not sit over a tree the disk never got. The tree is one syncfs, which writes the whole
        // filesystem holding the store (whatever else is dirty on it waits too: the cost of it is
        // not measured on a busy disk).
        let tree = File::open(staging.join("rootfs")).ctx("unpacking")?;
        synced("tree", || Ok(rustix::fs::syncfs(&tree)?)).ctx("unpacking")?;
        // The marker that the image is complete, so it is written last. It says the layers
        // it was made of, and the unpack that made it: a removal takes the ones no other image
        // was, and a later unpack can tell the trees an earlier one left.
        let marker = staging.join("config.json");
        let text = serde_json::json!({ "layers": names, "unpack": UNPACK_VERSION });
        fs::write(&marker, text.to_string()).ctx("unpacking")?;
        synced("config", || File::open(&marker).and_then(|file| file.sync_all())).ctx("unpacking")?;
        synced("dir", || File::open(staging).and_then(|dir| dir.sync_all())).ctx("unpacking")?;
        match fs::rename(staging, target) {
            // Another pull of the same image finished first; theirs is as good as ours.
            Err(_) if target.join("config.json").exists() => return Ok(()),
            other => other.ctx("unpacking")?,
        }
        durable("renamed");
        // The rename is on disk too, or a reboot can undo it while the marker stays.
        if let Some(parent) = target.parent() {
            synced("images", || File::open(parent).and_then(|dir| dir.sync_all())).ctx("unpacking")?;
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(staging); // already renamed away when all went well
    unpacked
}

/// The store's index of shared files (see the module's head).
const SHARED: &str = "shared";

/// What, beside their bytes, two files must have alike to be one: the whole mode (setuid,
/// setgid and sticky with it), owner, group, last change to the second's billionth, length.
type Same = (u32, u32, u32, i64, i64, u64);

fn same(meta: &fs::Metadata) -> Same {
    let mode = meta.mode() & 0o7777;
    (
        mode,
        meta.uid(),
        meta.gid(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.len(),
    )
}

/// A file's name in the index: its SHA-256 and all of [`Same`] but the length, which the
/// hash holds.
fn shared_name(hex: &str, (mode, uid, gid, secs, nanos, _): Same) -> String {
    format!("{hex}-{mode:o}-{uid}-{gid}-{secs}.{nanos:09}")
}

/// The index's lock, held by an unpack while it shares and by the sweep: no entry is
/// swept between an unpack finding it and linking to it.
fn lock(index: &Path) -> std::io::Result<Held> {
    fs::create_dir_all(index)?;
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(index.join(".lock"))
        .map(Held)?;
    file.lock()?;
    Ok(file)
}

/// How a hard link is made: `fs::hard_link`, but for tests of a link that fails.
type Link = fn(&Path, &Path) -> std::io::Result<()>;

/// Makes each regular file of the finished tree `rootfs` one inode with the equal file of
/// other images, through `index`. Best effort: a file that cannot be (a link fails, there
/// are too many, the index is elsewhere) stays as it was. Nothing is written into a file:
/// a shared one is replaced whole, by a rename. A hard link shares the inode, so what
/// changes one image's copy on disk changes every image's; nothing does (containers see an
/// image read-only, or through an overlay), and the store is root's alone.
fn share(rootfs: &Path, index: &Path, link: Link) {
    let Ok(_held) = lock(index) else { return };
    let (mut files, mut todo) = (Vec::new(), vec![rootfs.to_path_buf()]);
    while let Some(dir) = todo.pop() {
        let within: std::sync::Arc<Path> = dir.into();
        for entry in fs::read_dir(&within).into_iter().flatten().flatten() {
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => todo.push(entry.path()),
                Ok(kind) if kind.is_file() => files.push((within.clone(), entry.file_name())),
                _ => {}
            }
        }
        // A few thousand at a time, and a name with its directory said once: the list stays
        // small whatever the image is. Only once a directory is read to its end, so a name
        // is seen once (a file is replaced by a rename within its own directory).
        if files.len() >= 4096 {
            share_all(&files, index, link);
            files.clear();
        }
    }
    share_all(&files, index, link);
}

/// [`share_one`] for each of `files` (a directory and a name in it), on a few threads: every
/// file is read again and hashed, which on one thread made the unpack a quarter longer. Two
/// that reach one entry at once: one makes the link and the other is linked to it. Where
/// both find an entry they cannot use, the later one's file is the entry and the two stay
/// two files, each whole.
fn share_all(files: &[(std::sync::Arc<Path>, std::ffi::OsString)], index: &Path, link: Link) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let work = || {
        let mut buf = vec![0; 64 << 10];
        while let Some((dir, name)) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
            share_one(&dir.join(name), index, link, &mut buf);
        }
    };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    std::thread::scope(|scope| {
        for _ in 1..threads.min(files.len()) {
            // (A thread the node has none left for costs time and nothing else.)
            let _ = std::thread::Builder::new().spawn_scoped(scope, work);
        }
        work();
    });
}

fn share_one(path: &Path, index: &Path, link: Link, buf: &mut [u8]) {
    let Ok((ours, hex)) = fingerprint(path, buf) else {
        return;
    };
    let entry = index.join(shared_name(&hex, same(&ours)));
    match link(path, &entry) {
        Ok(()) => return, // the first of its kind
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return,
    }
    let Ok(held) = fs::symlink_metadata(&entry) else { return };
    if (held.dev(), held.ino()) == (ours.dev(), ours.ino()) {
        return; // one already
    }
    // Checked, not trusted. An entry is only ever made by linking a finished file, so one
    // whose length, mode, owner or time are not what its name says (cut short, written
    // since) is not used. Its bytes are not read again: that cost a tenth of the unpack.
    let plain = || {
        matches!(
            rustix::fs::llistxattr_query(&entry),
            Ok(0) | Err(rustix::io::Errno::OPNOTSUPP)
        )
    };
    let scratch = |dir: &Path| dir.join(format!(".{}", scratch_name("shared")));
    let (from, scratch, to): (&Path, _, &Path) = match held.is_file() && same(&held) == same(&ours) && plain() {
        true => (&entry, scratch(path.parent().unwrap_or(path)), path),
        // Ours takes its place, for the images that come after.
        false => (path, scratch(index), &*entry),
    };
    if link(from, &scratch).is_ok() && fs::rename(&scratch, to).is_err() {
        let _ = fs::remove_file(&scratch);
    }
}

/// A regular file's metadata and the SHA-256 of its bytes. An error for anything else, and
/// for a file with an extended attribute (a file capability, a label): never shared.
fn fingerprint(path: &Path, buf: &mut [u8]) -> std::io::Result<(fs::Metadata, String)> {
    let flags = nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK;
    let mut file = File::options().read(true).custom_flags(flags).open(path)?;
    let meta = file.metadata()?;
    match rustix::fs::flistxattr_query(&file) {
        Ok(0) | Err(rustix::io::Errno::OPNOTSUPP) if meta.is_file() => {}
        _ => return Err(std::io::Error::other("not a plain file")),
    }
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    loop {
        match file.read(buf)? {
            0 => break,
            n => hash.update(&buf[..n]),
        }
    }
    let mut hex = String::with_capacity(64);
    for b in hash.finish().as_ref() {
        hex.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        hex.push(char::from_digit(u32::from(b & 15), 16).unwrap_or('0'));
    }
    Ok((meta, hex))
}

/// Removes the index's entries no image links any more; how many, and the bytes they held.
fn sweep(index: &Path) -> std::io::Result<(usize, u64)> {
    let _held = lock(index)?;
    let (mut swept, mut bytes) = (0, 0);
    for entry in fs::read_dir(index)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if !entry.file_name().to_string_lossy().starts_with('.') && meta.nlink() == 1 {
            fs::remove_file(entry.path())?;
            swept += 1;
            bytes += meta.blocks() * 512;
        }
    }
    Ok((swept, bytes))
}

/// Marks the image in `dir` used now: its marker's time. Best effort: an image that cannot
/// be marked only looks older than it is, and stays while a unit uses it all the same.
fn mark_used(dir: &Path) {
    let marker = File::options()
        .write(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(dir.join("config.json"));
    if let Ok(marker) = marker {
        let _ = marker.set_modified(SystemTime::now());
    }
}

/// The layers (blob names) the image whose marker is `marker` was made of, where it says:
/// not an image unpacked before this was written down.
fn layers_of(marker: &Path) -> Option<Vec<String>> {
    let said: serde_json::Value = serde_json::from_slice(&fs::read(marker).ok()?).ok()?;
    serde_json::from_value(said.get("layers")?.clone()).ok()
}

/// The bytes removing the tree `top` frees: its directories, and the files no other name
/// links (a shared file stays while its index entry does). Follows no link.
// ponytail: a file linked twice within the one image is not counted; it is freed all the same.
fn unlinked(top: &Path) -> u64 {
    let (mut bytes, mut todo) = (0, vec![top.to_path_buf()]);
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                bytes += meta.blocks() * 512;
                todo.push(entry.path());
            } else if meta.nlink() == 1 {
                bytes += meta.blocks() * 512;
            }
        }
    }
    bytes
}

#[cfg(test)]
fn unpack_layer(blob: &Path, media_type: &str, rootfs: &Path) -> Result<()> {
    unpack_layer_capped(blob, media_type, rootfs, &mut Budget::IMAGE.clone())
}

#[cfg(test)]
fn unpack_layer_capped(blob: &Path, media_type: &str, rootfs: &Path, budget: &mut Budget) -> Result<()> {
    let file = File::open(blob).ctx(format!("opening {}", blob.display()))?;
    unpack_layer_from(file, media_type, rootfs, budget)
}

/// What unpacks an image, as [`ImageStore::pull_with`] is given it: done when the image is in the store.
pub type Unpacking = std::pin::Pin<Box<dyn std::future::Future<Output = std::result::Result<(), String>> + Send>>;

/// A reader that hashes what it reads.
struct Hashed<R>(R, ring::digest::Context);

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.update(&buf[..n]);
        Ok(n)
    }
}

fn unpack_layer_from<'a>(file: impl Read + 'a, media_type: &str, rootfs: &Path, budget: &mut Budget) -> Result<()> {
    let reader: Box<dyn Read + 'a> = match media_type.rsplit(['+', '.']).next() {
        // (A layer may be several gzip members in a row, as eStargz writes it: one decoder reads
        // them all, where `GzDecoder` would end the tar at the first member's end.)
        Some("gzip") => Box::new(flate2::read::MultiGzDecoder::new(std::io::BufReader::new(file))),
        Some("tar") => Box::new(file),
        _ => {
            return err(format!(
                "unsupported layer type `{media_type}` (gzip and plain tar are supported)"
            ));
        }
    };
    let metered = Metered {
        inner: reader,
        left: &mut budget.bytes,
    };
    let mut archive = tar::Archive::new(metered);
    archive.set_preserve_permissions(true);
    // Where kithd is root every file is its image's user's, as the image says: a container
    // that may write its root, as that user, writes where the image means it to.
    archive.set_preserve_ownerships(nix::unistd::getuid().is_root());
    // What this layer has written so far. A whiteout applies to the layers below only (OCI),
    // so it spares these, whatever order the tar put them in.
    let mut written = std::collections::BTreeSet::new();
    // The directories whose opaque marker has been applied in this layer.
    let mut opaque = std::collections::BTreeSet::new();
    for entry in archive.entries().ctx("reading a layer")? {
        let mut entry = entry.map_err(|e| because("reading a layer", e))?;
        if budget.entries == 0 {
            return err("the image has more files than kith unpacks");
        }
        budget.entries -= 1;
        let path = entry.path().ctx("reading a layer")?.into_owned();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();

        // Whiteouts: this layer deletes something from the layers below.
        if name == ".wh..wh..opq" {
            // Check the marker's own path, so the directory it sits in is the one verified.
            let marker = inside(rootfs, &path)?;
            let dir = marker.parent().unwrap_or(rootfs);
            // The first marker of a directory in this layer clears what the layers below held there,
            // and what the layer writes after it stays: a later marker of the same directory has
            // nothing left to clear, so it is not walked again (a layer may repeat one many times).
            if opaque.insert(dir.to_path_buf()) {
                for child in fs::read_dir(dir).into_iter().flatten().flatten() {
                    hide(&child.path(), &written).ctx("applying a whiteout")?;
                }
            }
            continue;
        }
        if let Some(deleted) = name.strip_prefix(".wh.") {
            if deleted.is_empty() || deleted == "." || deleted == ".." {
                return err(format!("layer entry `{}` is a whiteout of nothing", path.display()));
            }
            hide(&inside(rootfs, &path.with_file_name(deleted))?, &written).ctx("applying a whiteout")?;
            continue;
        }

        let kind = entry.header().entry_type();
        if kind.is_character_special() || kind.is_block_special() || kind.is_fifo() {
            continue;
        }
        // A layer may turn a directory into a file or the other way round.
        let target = inside(rootfs, &path)?;
        written.insert(target.clone());
        if target == rootfs && !kind.is_dir() {
            return err("a layer replaces the image root with something that is not a directory");
        }
        if let Ok(existing) = fs::symlink_metadata(&target)
            && existing.is_dir() != kind.is_dir()
        {
            remove(&target).ctx("unpacking")?;
        }
        let what = format!("unpacking `{}`", path.display());
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).ctx(&what)?;
        }
        if kind.is_hard_link() {
            // The link's source is a path in the image too, and gets the same treatment.
            let source = entry
                .link_name()
                .ctx(&what)?
                .ok_or_else(|| crate::Error(format!("{what}: a link to nothing")))?;
            remove(&target).ctx(&what)?;
            fs::hard_link(inside(rootfs, &source)?, &target).ctx(&what)?;
            continue;
        }
        // `target` is ours down to its last component, which `unpack` replaces rather than follows.
        entry.unpack(&target).map_err(|e| because(&what, e))?;
        // Keep directories writable for us, or later entries and cleanup would fail.
        if kind.is_dir() {
            let mode = fs::metadata(&target).ctx("unpacking")?.permissions().mode();
            fs::set_permissions(&target, fs::Permissions::from_mode(mode | 0o700)).ctx("unpacking")?;
        }
    }
    Ok(())
}

/// Whether `written` has `path`, or something under it (a directory this layer makes a child of
/// is one it wrote). The paths of a set are in order by their components, so whatever is under
/// `path` comes straight after it: the first one at or past it is the one to ask.
fn written_under(written: &std::collections::BTreeSet<PathBuf>, path: &Path) -> bool {
    use std::ops::Bound::{Included, Unbounded};
    written
        .range::<Path, _>((Included(path), Unbounded))
        .next()
        .is_some_and(|first| first.starts_with(path))
}

/// A whiteout's removal of `path` from the layers below: what this layer wrote at or under
/// `path` stays, and so do the directories that hold it; what the layers below put there goes.
fn hide(path: &Path, written: &std::collections::BTreeSet<PathBuf>) -> std::io::Result<()> {
    let mut todo = vec![path.to_path_buf()];
    while let Some(path) = todo.pop() {
        if !written_under(written, &path) {
            remove(&path)?;
        } else if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
            todo.extend(fs::read_dir(&path)?.flatten().map(|child| child.path()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;
    use tar::{Builder, EntryType, Header};

    enum E<'a> {
        File(&'a str, &'a str),
        Dir(&'a str, u32),
        Link(&'a str, &'a str),
        /// A name written into the header as-is, the way a hostile layer would.
        Raw(&'a str),
    }

    fn layer(dir: &Path, name: &str, entries: &[E]) -> PathBuf {
        let mut tar = Builder::new(Vec::new());
        for entry in entries {
            let mut h = Header::new_gnu();
            match entry {
                E::File(path, body) => {
                    h.set_size(body.len() as u64);
                    h.set_mode(0o644);
                    tar.append_data(&mut h, path, body.as_bytes()).unwrap();
                }
                E::Dir(path, mode) => {
                    h.set_entry_type(EntryType::Directory);
                    h.set_size(0);
                    h.set_mode(*mode);
                    tar.append_data(&mut h, path, &[][..]).unwrap();
                }
                E::Link(path, to) => {
                    h.set_entry_type(EntryType::Symlink);
                    h.set_size(0);
                    tar.append_link(&mut h, path, to).unwrap();
                }
                E::Raw(path) => {
                    h.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
                    h.set_size(1);
                    h.set_mode(0o644);
                    h.set_cksum();
                    tar.append(&h, &b"x"[..]).unwrap();
                }
            }
        }
        let path = dir.join(name);
        fs::write(&path, tar.into_inner().unwrap()).unwrap();
        path
    }

    /// Keeps every other test of this process from forking while the caller's test runs. A
    /// child forked while a store's `images/.lock` is open here holds that lock (the open
    /// file is copied, and a created container's first process keeps it until it execs): a
    /// removal that must find the lock free then finds it taken. (The tests of removal
    /// hold it; a kithd that forks meanwhile only has its removal wait for the next look.)
    fn no_forks() -> std::sync::MutexGuard<'static, ()> {
        crate::container::FORKING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn sandbox(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kith-runtime-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("rootfs")).unwrap();
        (dir.clone(), dir.join("rootfs"))
    }

    const TAR: &str = "application/vnd.oci.image.layer.v1.tar";

    /// A note of a format past INDEX_FORMAT is no image to call unused (T-0219).
    #[test]
    fn state_file_format_newer_note_is_not_taken_for_an_unused_image() {
        let (dir, _) = sandbox("newer-note");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference: Reference = "busybox".parse().unwrap();
        let hex = "a".repeat(64);
        fs::create_dir_all(dir.join("store/images").join(&hex)).unwrap();
        fs::write(dir.join("store/images").join(&hex).join("config.json"), "{}").unwrap();
        let note = |format: u32| serde_json::json!({ "format": format, "digest": format!("sha256:{hex}") });
        let (file, keep) = (store.ref_file(&reference).unwrap(), ["busybox".to_string()]);
        fs::write(&file, note(INDEX_FORMAT).to_string()).unwrap();
        assert!(store.unused(&keep, SystemTime::UNIX_EPOCH).unwrap().is_empty());
        fs::write(&file, note(INDEX_FORMAT + 1).to_string()).unwrap();
        let said = store.unused(&keep, SystemTime::UNIX_EPOCH).unwrap_err().to_string();
        assert!(said.contains(&format!("format {}", INDEX_FORMAT + 1)), "{said}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A reference too long for a note's file name has no note to refuse: a pull is not stopped by
    /// the check before it, and `here` says none (T-0219).
    #[test]
    fn state_file_format_long_reference_has_no_note_to_refuse() {
        let (dir, _) = sandbox("long-reference");
        let store = ImageStore::new(dir.join("store")).unwrap();
        // OCI counts the repository, while the store escapes each slash as three bytes.
        let long = format!("example.com/{}app:1", "a/".repeat(60));
        let reference: Reference = long.parse().unwrap();
        assert!(store.ref_file(&reference).is_err());
        assert!(store.cached(&reference).unwrap().is_none());
        assert!(store.here(&long).unwrap().is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Removing an image keeps a note of a format past INDEX_FORMAT: its newer kithd reads it (T-0219).
    #[test]
    fn state_file_format_newer_note_survives_a_removal() {
        let (dir, _) = sandbox("newer-note-removal");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference: Reference = "busybox".parse().unwrap();
        let hex = "a".repeat(64);
        fs::create_dir_all(dir.join("store/images").join(&hex)).unwrap();
        fs::write(dir.join("store/images").join(&hex).join("config.json"), "{}").unwrap();
        let file = store.ref_file(&reference).unwrap();
        let note = serde_json::json!({ "format": INDEX_FORMAT + 1, "digest": format!("sha256:{hex}") });
        fs::write(&file, note.to_string()).unwrap();
        let removed = store.remove_image(&format!("sha256:{hex}"), SystemTime::now()).unwrap();
        assert!(
            removed.is_some(),
            "the image was not removed, so the note was not reached"
        );
        assert!(file.exists(), "a newer note was dropped");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_note_that_does_not_say_the_images_user_is_asked_again() {
        let (dir, _) = sandbox("old-note");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference: Reference = "busybox".parse().unwrap();
        let hex = "a".repeat(64);
        fs::create_dir_all(dir.join("store/images").join(&hex)).unwrap();
        fs::write(dir.join("store/images").join(&hex).join("config.json"), "{}").unwrap();
        let noted = |user: &str| {
            let text = format!(r#"{{"digest":"sha256:{hex}","entrypoint":[],"cmd":[],"env":[]{user}}}"#);
            fs::write(store.ref_file(&reference).unwrap(), text).unwrap();
            store.cached(&reference).unwrap().map(|image| image.user)
        };
        assert_eq!(noted(r#","user":"app""#), Some(Some("app".to_string())));
        assert_eq!(noted(r#","user":null"#), Some(None));
        // Written by a kithd from before a container ran as its image's user: taking it
        // for an image that names none would run it as nobody.
        assert_eq!(noted(""), None);
    }

    #[test]
    fn common_references_skip_the_regex_and_agree_with_oci() {
        for raw in [
            "busybox",
            "busybox:latest",
            "org/widget:1.2-rc",
            "docker.io/redis",
            "index.docker.io/library/alpine",
            "localhost:5000/dev/shell:v2",
            "127.0.0.1:5000/repo:tag",
            "ghcr.io/org/app_name:Demo_1",
            "registry-1.docker.io/library/test",
            "local.test/timing:1",
        ] {
            assert_eq!(
                simple_reference(raw).as_ref(),
                Some(&raw.parse::<Reference>().unwrap()),
                "{raw}"
            );
        }
    }

    #[test]
    fn a_tag_is_ascii_with_a_digest_behind_it_too() {
        let digest = format!("@sha256:{}", "a".repeat(64));
        assert!(parse_reference(&format!("nginx:e{digest}")).is_ok());
        for tag in ["é", "1é", "١"] {
            assert!(parse_reference(&format!("nginx:{tag}{digest}")).is_err(), "{tag}");
            assert!(parse_reference(&format!("nginx:{tag}")).is_err(), "{tag}");
        }
    }

    #[test]
    fn reference_parsing_preserves_oci_boundaries_and_errors() {
        // The same names go through signature matching, local image ownership and a pull.
        for host in [
            "",
            "user/",
            "localhost/",
            "docker.io/",
            "a.b/",
            "a:9/",
            "a:/",
            "a_b.c/",
            "a..b/",
            "a./",
            "A/",
            "example.io:443/",
        ] {
            for repo in [
                "", "a", "a/b", "a_b", "a__b", "a--b", "a.b", "a..b", "-a", "a-", ".", "../a", "a//b", "A", "a b", "é",
            ] {
                for tag in [
                    "",
                    ":",
                    ":1",
                    ":-1",
                    ":.x",
                    ":_x",
                    ":é",
                    ":1.2",
                    ":x:y",
                    "@sha256:abc",
                    ":1/other",
                ] {
                    let name = format!("{host}{repo}{tag}");
                    assert_eq!(parse_reference(&name), name.parse::<Reference>(), "{name}");
                }
            }
        }
        for n in [64, 127, 128, 129, 247, 248, 255, 256] {
            let s = "a".repeat(n);
            for name in [
                s.clone(),
                format!("r.test/{s}"),
                format!("repo:{s}"),
                format!("repo@sha256:{s}"),
            ] {
                assert_eq!(parse_reference(&name), name.parse::<Reference>(), "{name}");
            }
        }
    }

    #[test]
    fn remembered_references() {
        let (dir, _) = sandbox("refs");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference: Reference = "busybox".parse().unwrap();
        let file = store.ref_file(&reference).unwrap();
        // One file per reference, inside refs/, whatever the reference looks like.
        assert_eq!(file, dir.join("store/refs/docker.io%2flibrary%2fbusybox:latest"));
        assert_eq!(
            file,
            store
                .ref_file(&"docker.io/library/busybox:latest".parse().unwrap())
                .unwrap()
        );
        let long: Reference = format!("example.com/{}:1", "a/".repeat(100) + "b").parse().unwrap();
        assert!(store.ref_file(&long).is_err());

        // Nothing remembered, a damaged note, or a note about an image that is gone: ask the registry.
        assert!(store.cached(&reference).unwrap().is_none());
        fs::write(&file, "{ not json").unwrap();
        assert!(store.cached(&reference).unwrap().is_none());
        let digest = format!("sha256:{}", "a".repeat(64));
        let note = serde_json::json!({ "digest": digest, "entrypoint": ["sh"], "cmd": [], "env": ["A=1"], "workingDir": null, "user": null });
        fs::write(&file, note.to_string()).unwrap();
        assert!(store.cached(&reference).unwrap().is_none());
        fs::write(&file, note.to_string().replace("sha256:", "sha256:../")).unwrap();
        assert!(store.cached(&reference).unwrap().is_none());

        // The image is unpacked: the note is enough.
        fs::write(&file, note.to_string()).unwrap();
        let image_dir = dir.join("store/images").join("a".repeat(64));
        fs::create_dir_all(&image_dir).unwrap();
        fs::write(image_dir.join("config.json"), "{}").unwrap();
        let image = store.cached(&reference).unwrap().unwrap();
        assert!(image.from_cache);
        assert_eq!(
            (image.entrypoint, image.env, image.rootfs),
            (
                vec!["sh".to_string()],
                vec!["A=1".to_string()],
                image_dir.join("rootfs")
            )
        );
        // The cache must check the format of the same note it uses for the image.
        let mut future = note;
        future["format"] = (INDEX_FORMAT + 1).into();
        fs::write(&file, future.to_string()).unwrap();
        let error = store.cached(&reference).unwrap_err().to_string();
        assert!(error.contains(&format!("format {}", INDEX_FORMAT + 1)), "{error}");
        // A note past this build's format is said so by `here`, not taken for no image; an image
        // that has no note at all is still none.
        let said = store.here("busybox").unwrap_err().to_string();
        assert!(said.contains(&format!("format {}", INDEX_FORMAT + 1)), "{said}");
        assert!(store.here("alpine").unwrap().is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn absolute_links_and_caps() {
        let (dir, rootfs) = sandbox("links");
        // Debian-style: /var/run is an absolute link, and a later layer writes through it.
        let base = [
            E::Dir("run", 0o755),
            E::Dir("var", 0o755),
            E::Link("var/run", "/run"),
            E::File("bin-sh", "sh"),
        ];
        unpack_layer(&layer(&dir, "1.tar", &base), TAR, &rootfs).unwrap();
        unpack_layer(&layer(&dir, "2.tar", &[E::File("var/run/pid", "1")]), TAR, &rootfs).unwrap();
        assert_eq!(fs::read_to_string(rootfs.join("run/pid")).unwrap(), "1");
        assert!(rootfs.join("var/run").is_symlink());

        // A loop of links is an error, not a hang.
        let looped = [E::Link("a", "b"), E::Link("b", "a"), E::File("a/x", "")];
        assert!(unpack_layer(&layer(&dir, "loop.tar", &looped), TAR, &rootfs).is_err());

        // The budget, in bytes and in entries, is for the whole image: at it is fine,
        // over it is refused, and a refused image leaves nothing behind.
        let big = layer(
            &dir,
            "big.tar",
            &[E::File("one", "12345678"), E::File("two", "12345678")],
        );
        let size = fs::metadata(&big).unwrap().len();
        let layers = [(big.clone(), TAR.to_string()), (big, TAR.to_string())];
        let (staging, target) = (dir.join("staging"), dir.join("image"));
        let refused = [
            (size + 1024, 4, "larger than kith unpacks"),
            (2 * size, 3, "more files than kith unpacks"),
        ];
        for (bytes, entries, message) in refused {
            let e = unpack_image(&layers, &staging, &target, None, Budget { bytes, entries }).unwrap_err();
            assert!(e.to_string().contains(message), "{e}");
            assert!(!staging.exists() && !target.exists());
        }
        let enough = Budget {
            bytes: 2 * size,
            entries: 4,
        };
        unpack_image(&layers, &staging, &target, None, enough).unwrap();
        assert!(!staging.exists() && target.join("config.json").exists() && target.join("rootfs/two").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn layers_stack_with_whiteouts() {
        let (dir, rootfs) = sandbox("stack");
        let base = [
            E::Dir("./", 0o755),
            E::Dir("etc", 0o755),
            E::File("etc/keep", "1"),
            E::File("etc/gone", "2"),
            E::Dir("cache", 0o555),
            E::File("cache/a", "a"),
            E::File("cache/b", "b"),
            E::Dir("was-dir", 0o755),
            E::File("was-dir/x", "x"),
            E::File("was-file", "f"),
        ];
        unpack_layer(&layer(&dir, "1.tar", &base), TAR, &rootfs).unwrap();
        // A read-only directory from the image is still writable for us.
        assert_eq!(fs::read_to_string(rootfs.join("cache/a")).unwrap(), "a");

        let top = [
            E::File("etc/.wh.gone", ""),
            E::File("cache/.wh..wh..opq", ""),
            E::File("cache/c", "c"),
            E::File("was-dir", "now a file"),
            E::Dir("was-file", 0o755),
            E::File("was-file/y", "y"),
            E::File("etc/keep", "updated"),
        ];
        unpack_layer(&layer(&dir, "2.tar", &top), TAR, &rootfs).unwrap();
        assert_eq!(fs::read_to_string(rootfs.join("etc/keep")).unwrap(), "updated");
        assert!(!rootfs.join("etc/gone").exists());
        let cache: Vec<_> = fs::read_dir(rootfs.join("cache"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(cache, ["c"], "the opaque whiteout cleared what was below");
        assert_eq!(fs::read_to_string(rootfs.join("was-dir")).unwrap(), "now a file");
        assert_eq!(fs::read_to_string(rootfs.join("was-file/y")).unwrap(), "y");

        // gzip layers, by OCI and by Docker media type; anything else is refused.
        let plain = fs::read(layer(&dir, "3.tar", &[E::File("zipped", "z")])).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &plain).unwrap();
        fs::write(dir.join("3.tgz"), gz.finish().unwrap()).unwrap();
        unpack_layer(
            &dir.join("3.tgz"),
            "application/vnd.docker.image.rootfs.diff.tar.gzip",
            &rootfs,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(rootfs.join("zipped")).unwrap(), "z");
        let e = unpack_layer(
            &dir.join("3.tgz"),
            "application/vnd.oci.image.layer.v1.tar+zstd",
            &rootfs,
        )
        .unwrap_err();
        assert!(e.to_string().contains("unsupported layer type"), "{e}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A whiteout deletes what the layers below hold, never what its own layer wrote, whatever
    /// order the tar lists them in: a file before its directory's opaque marker, and a file
    /// before the single-name marker of the same name.
    #[test]
    fn a_whiteout_spares_what_its_own_layer_wrote() {
        let (dir, rootfs) = sandbox("whiteout-own-layer");
        let base = [
            E::Dir("dir", 0o755),
            E::File("dir/old", "o"),
            E::Dir("dir/sub", 0o755),
            E::File("dir/sub/lower", "l"),
            E::File("x", "from below"),
        ];
        unpack_layer(&layer(&dir, "1.tar", &base), TAR, &rootfs).unwrap();
        let top = [
            E::File("dir/new", "n"),
            E::File("dir/sub/deep", "d"),
            E::File("dir/.wh..wh..opq", ""),
            E::File("x", "from this layer"),
            E::File(".wh.x", ""),
        ];
        unpack_layer(&layer(&dir, "2.tar", &top), TAR, &rootfs).unwrap();
        assert_eq!(
            fs::read_to_string(rootfs.join("dir/new")).unwrap(),
            "n",
            "written before the marker"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("dir/sub/deep")).unwrap(),
            "d",
            "under a directory it wrote"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("x")).unwrap(),
            "from this layer",
            "before its own whiteout"
        );
        assert!(
            !rootfs.join("dir/old").exists(),
            "what the layers below held is deleted"
        );
        assert!(
            !rootfs.join("dir/sub/lower").exists(),
            "under a directory the layers below held"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An unpacked image is made durable before its marker says it is whole, and renamed into
    /// place after: the tree, then the marker, then its directory, then the rename, then the
    /// directory it lands in.
    #[test]
    fn an_unpacked_image_is_made_durable_before_it_takes_its_name() {
        let (dir, _) = sandbox("durable-order");
        let blob = layer(&dir, "1.tar", &[E::File("bin/hello", "hello")]);
        DURABLE.with(|log| log.take());
        unpack_image(
            &[(blob, TAR.to_string())],
            &dir.join("staging"),
            &dir.join("image"),
            None,
            Budget::IMAGE,
        )
        .unwrap();
        let steps = DURABLE.with(|log| log.take());
        assert_eq!(
            steps,
            ["tree", "config", "dir", "renamed", "images"],
            "the order it was made durable in"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An image whose layers, as declared, pass Budget::IMAGE (32 GiB) is refused before any layer
    /// is asked for: one declared past it, or two that together pass it. The registry holds no
    /// layer blob, so a request for one would fail with another reason.
    #[tokio::test]
    async fn an_image_whose_declared_layers_pass_the_budget_is_refused_before_download() {
        let limit = Budget::IMAGE.bytes;
        for declared in [vec![limit + 1], vec![limit / 2 + 1, limit / 2 + 1]] {
            let (dir, _) = sandbox("declared-budget");
            let registry = Registry::start(false);
            let layer = {
                let mut tar = tar::Builder::new(Vec::new());
                let mut h = tar::Header::new_gnu();
                h.set_size(5);
                h.set_mode(0o644);
                tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
                tar.into_inner().unwrap()
            };
            registry.publish_layer("1", "/bin/one", layer.clone(), 1024);
            let digest = sha(&layer);
            let key = "/v2/team/hello/manifests/1";
            {
                let mut files = registry.files.lock().unwrap();
                let mut manifest: serde_json::Value = serde_json::from_slice(&files[key].1).unwrap();
                manifest["layers"] = declared
                    .iter()
                    .map(|size| serde_json::json!({ "mediaType": TAR, "digest": digest, "size": size }))
                    .collect::<Vec<_>>()
                    .into();
                files.get_mut(key).unwrap().1 = manifest.to_string().into_bytes();
                files.remove(&format!("/v2/team/hello/blobs/{digest}"));
            }
            let store = ImageStore::new(dir.join("store")).unwrap();
            let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
            let Ok(result) =
                tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
            else {
                panic!("the pull was still going after 20 s");
            };
            let Err(reason) = result else {
                panic!("pulled an image declared at {declared:?} bytes against a budget of {limit}");
            };
            assert!(reason.to_string().contains(&limit.to_string()), "{reason}");
            let hex = sha256_hex(&digest).unwrap();
            assert!(!dir.join("store/blobs/sha256").join(hex).exists(), "a layer was kept");
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A stored layer that is damaged is found by the pull that unpacks it, and let go there, so
    /// the next pull of the image fetches it again and succeeds.
    #[tokio::test]
    async fn a_damaged_stored_layer_is_let_go_and_fetched_again() {
        let (dir, _) = sandbox("damaged-layer");
        let body = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let registry = Layers::start();
        registry.publish("1", &[(&body, 0)], &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let image = store.pull(&reference, PullPolicy::Always).await.unwrap();
        let blob = dir.join("store/blobs/sha256").join(sha256_hex(&sha(&body)).unwrap());
        fs::write(&blob, vec![b'x'; body.len()]).unwrap();
        fs::remove_dir_all(image.rootfs.parent().unwrap()).unwrap();
        let refused = store.pull(&reference, PullPolicy::Always).await;
        assert!(refused.is_err(), "a damaged layer was unpacked");
        assert!(!blob.exists(), "the damaged layer is still stored");
        let again = store.pull(&reference, PullPolicy::Always).await.unwrap();
        assert!(again.rootfs.join("bin/hello").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Two opaque markers in one directory of one layer: what the layer wrote between them stays,
    /// and what the layers below held there goes, as it does under one marker.
    #[test]
    fn a_repeated_opaque_marker_keeps_what_its_layer_wrote() {
        let (dir, rootfs) = sandbox("opaque-twice");
        let base = [E::Dir("d", 0o755), E::File("d/old", "o")];
        unpack_layer(&layer(&dir, "1.tar", &base), TAR, &rootfs).unwrap();
        let top = [
            E::File("d/.wh..wh..opq", ""),
            E::File("d/mine", "m"),
            E::File("d/.wh..wh..opq", ""),
        ];
        unpack_layer(&layer(&dir, "2.tar", &top), TAR, &rootfs).unwrap();
        assert!(!rootfs.join("d/old").exists(), "what the layers below held is deleted");
        assert_eq!(fs::read_to_string(rootfs.join("d/mine")).unwrap(), "m");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The marker of an unpacked image says which unpack made it, so a later version can tell
    /// the trees an earlier one left (see `UNPACK_VERSION`).
    #[test]
    fn an_unpacked_image_says_which_unpack_made_it() {
        let (dir, _) = sandbox("unpack-version");
        let blob = layer(&dir, "1.tar", &[E::File("bin/hello", "hello")]);
        unpack_image(
            &[(blob, TAR.to_string())],
            &dir.join("staging"),
            &dir.join("image"),
            None,
            Budget::IMAGE,
        )
        .unwrap();
        let marker: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("image/config.json")).unwrap()).unwrap();
        assert_eq!(marker["unpack"].as_u64(), Some(u64::from(UNPACK_VERSION)), "{marker}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A stored layer with bytes past its descriptor's size is not the layer its digest names: the
    /// pull that finds it let it go, as it does a damaged one, and the next pull fetches it again.
    #[tokio::test]
    async fn a_stored_layer_longer_than_its_descriptor_is_let_go() {
        let (dir, _) = sandbox("longer-layer");
        let body = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let registry = Layers::start();
        registry.publish("1", &[(&body, 0)], &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let image = store.pull(&reference, PullPolicy::Always).await.unwrap();
        let blob = dir.join("store/blobs/sha256").join(sha256_hex(&sha(&body)).unwrap());
        fs::OpenOptions::new()
            .append(true)
            .open(&blob)
            .unwrap()
            .write_all(b"trailing bytes")
            .unwrap();
        fs::remove_dir_all(image.rootfs.parent().unwrap()).unwrap();
        let why = store
            .pull(&reference, PullPolicy::Always)
            .await
            .unwrap_err()
            .to_string();
        assert!(why.contains("let go"), "{why}");
        assert!(!blob.exists(), "the longer layer is still stored");
        let again = store.pull(&reference, PullPolicy::Always).await.unwrap();
        assert!(again.rootfs.join("bin/hello").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Two images share a stored layer, and the second names its digest with a size too small.
    /// The layer is good, so the pull that refuses the second keeps it: a manifest's size is its
    /// own word, and it is not a reason to let a layer another image uses go.
    #[tokio::test]
    async fn a_manifest_with_a_wrong_size_does_not_let_go_a_good_shared_layer() {
        let (dir, _) = sandbox("shared-wrong-size");
        let body = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let registry = Layers::start();
        registry.publish("1", &[(&body, 0)], &[]);
        registry.publish("2", &[(&body, 0)], &[]);
        {
            let mut files = registry.files.lock().unwrap();
            let key = "/v2/team/hello/manifests/2";
            let mut manifest: serde_json::Value = serde_json::from_slice(&files[key].1).unwrap();
            manifest["layers"][0]["size"] = 10.into();
            files.get_mut(key).unwrap().1 = manifest.to_string().into_bytes();
        }
        let store = ImageStore::new(dir.join("store")).unwrap();
        let first = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let second = format!("127.0.0.1:{}/team/hello:2", registry.port);
        store.pull(&first, PullPolicy::Always).await.unwrap();
        let blob = dir.join("store/blobs/sha256").join(sha256_hex(&sha(&body)).unwrap());
        let why = store.pull(&second, PullPolicy::Always).await.unwrap_err().to_string();
        assert!(why.contains("wrong size"), "{why}");
        assert!(blob.exists(), "a good layer another image uses was let go: {why}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer whose entry path holds the words of another layer's digest error does not get that
    /// layer let go: what decides it is the bytes of each stored layer, never the error's text.
    #[tokio::test]
    async fn an_entry_path_saying_a_digest_is_wrong_does_not_let_go_that_layer() {
        let (dir, _) = sandbox("crafted-path");
        let good = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let good_digest = sha(&good);
        let crafted = {
            let mut tar = tar::Builder::new(Vec::new());
            // The tar crate will not write a `..` path, so the name is written as a GNU long name, as a
            // hostile layer would carry it, and the entry's header holds its first hundred bytes.
            let path = format!("../{}", not_what_it_names(&good_digest));
            let mut long = tar::Header::new_gnu();
            long.set_path("././@LongLink").unwrap();
            long.set_entry_type(tar::EntryType::new(b'L'));
            long.set_mode(0o644);
            long.set_size(path.len() as u64 + 1);
            long.set_cksum();
            let mut name = path.clone().into_bytes();
            name.push(0);
            tar.append(&long, &name[..]).unwrap();
            let mut h = tar::Header::new_gnu();
            h.as_old_mut().name[..100].copy_from_slice(&path.as_bytes()[..100]);
            h.set_size(1);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append(&h, &b"x"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let registry = Layers::start();
        registry.publish("1", &[(&good, 0), (&crafted, 0)], &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let why = store
            .pull(&reference, PullPolicy::Always)
            .await
            .unwrap_err()
            .to_string();
        assert!(why.contains("escapes"), "{why}");
        let blob = dir.join("store/blobs/sha256").join(sha256_hex(&good_digest).unwrap());
        assert!(
            blob.exists(),
            "a good layer was let go by the text of another layer's entry: {why}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer may be several gzip members in a row (eStargz and parallel compressors write
    /// them): the one tar is unpacked whole, not only up to the end of its first member. The
    /// tar is `first` (512 bytes of header, 512 of body) then `second` (header at 1024, body at
    /// 1536), split where the first member ends on an entry's boundary, and where it ends after
    /// the second's header, inside its body.
    #[test]
    fn a_layer_of_several_gzip_members_is_unpacked_whole() {
        let (dir, rootfs) = sandbox("gz-members");
        let plain = fs::read(layer(&dir, "m.tar", &[E::File("first", "1"), E::File("second", "2")])).unwrap();
        for cut in [1024, 1536] {
            let mut bytes = Vec::new();
            for part in [&plain[..cut], &plain[cut..]] {
                let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                gz.write_all(part).unwrap();
                bytes.extend(gz.finish().unwrap());
            }
            fs::write(dir.join("m.tgz"), &bytes).unwrap();
            let _ = fs::remove_dir_all(&rootfs);
            fs::create_dir_all(&rootfs).unwrap();
            unpack_layer(
                &dir.join("m.tgz"),
                "application/vnd.oci.image.layer.v1.tar+gzip",
                &rootfs,
            )
            .unwrap_or_else(|e| panic!("split at {cut}: {e}"));
            assert_eq!(fs::read_to_string(rootfs.join("first")).unwrap(), "1", "split at {cut}");
            assert_eq!(
                fs::read_to_string(rootfs.join("second")).unwrap(),
                "2",
                "split at {cut}"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A gzip layer is named by the digest of the bytes as they lie on disk (the compressed
    /// ones), not by its tar's: the file that matches passes, the same file under the inner
    /// tar's digest is refused.
    #[test]
    fn a_gzip_layer_is_named_by_its_compressed_bytes() {
        let (dir, _) = sandbox("gz-digest");
        let plain = fs::read(layer(&dir, "l.tar", &[E::File("zipped", "z")])).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&plain).unwrap();
        let gz = gz.finish().unwrap();
        fs::write(dir.join("l.tgz"), &gz).unwrap();
        let manifest = |named: &[u8]| {
            format!(
                r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{c}","size":2}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{d}","size":{n}}}]}}"#,
                c = "c".repeat(64),
                d = crate::outside::digest_of(named),
                n = gz.len(),
            )
        };
        let unpack = |store: &ImageStore, text: &str| {
            store.unpack(
                &crate::outside::digest_of(text.as_bytes()),
                text,
                vec![File::open(dir.join("l.tgz")).unwrap()],
            )
        };
        let store = ImageStore::new(dir.join("store")).unwrap();
        let wrong = manifest(&plain);
        let e = unpack(&store, &wrong).unwrap_err();
        assert!(e.to_string().contains("is not what its digest names"), "{e}");
        let at = |text: &str| {
            dir.join("store/images")
                .join(crate::outside::digest_of(text.as_bytes()).trim_start_matches("sha256:"))
        };
        assert!(!at(&wrong).exists(), "nothing is published");
        let right = manifest(&gz);
        unpack(&store, &right).unwrap();
        let rootfs = at(&right).join("rootfs");
        assert_eq!(fs::read_to_string(rootfs.join("zipped")).unwrap(), "z");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The node's own registry is two names at one port and nothing that looks like them:
    /// the password goes nowhere else, and an Image's namespace is read from no other.
    #[test]
    fn the_nodes_own_registry_is_its_two_names_at_its_port_and_nothing_else() {
        let local = Local {
            port: 5000,
            password: "p".into(),
            certificate: Arc::new(|| Ok(Vec::new())),
        };
        for own in ["localhost:5000", "127.0.0.1:5000"] {
            assert!(local.is(own), "{own}");
            let of = local.namespace(&format!("{own}/team/hello:1"));
            assert_eq!(of.as_deref(), Some("team"), "{own}");
        }
        for other in [
            "localhost",
            "localhost:5001",
            "localhost:50000",
            "127.0.0.1",
            "127.0.0.2:5000",
            "[::1]:5000",
            "localhost.example.org:5000",
            "localhost:5000.example.org",
            "example.org",
            "LOCALHOST:5000",
            "0.0.0.0:5000",
        ] {
            assert!(!local.is(other), "{other}");
            assert_eq!(local.namespace(&format!("{other}/team/hello:1")), None, "{other}");
        }
        // (Not an Image's name: the registry has nothing there, and the pull says so.)
        assert_eq!(local.namespace("localhost:5000/hello:1"), None);
        assert_eq!(local.namespace("docker.io/team/hello:1"), None);
    }

    /// Whatever listens on the node's registry port without its certificate is shown a
    /// TLS handshake and no password; and a registry that is not the node's own is asked
    /// as before, with none.
    #[tokio::test]
    async fn the_registry_password_is_shown_to_the_nodes_own_registry_only() {
        use std::io::Write;
        let (dir, _) = sandbox("local-password");
        let heard = |listener: std::net::TcpListener| {
            let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let into = heard.clone();
            std::thread::spawn(move || {
                for mut stream in listener.incoming().flatten() {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(300)));
                    let mut said = vec![0; 4096];
                    let n = stream.read(&mut said).unwrap_or(0);
                    into.lock().unwrap().extend_from_slice(&said[..n]);
                    let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            });
            heard
        };
        let squatter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (port, far) = (
            squatter.local_addr().unwrap().port(),
            other.local_addr().unwrap().port(),
        );
        let (squatted, asked) = (heard(squatter), heard(other));
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        // (Somebody's certificate for `localhost`, made for this test and its key thrown
        // away: what the node's registry would have shown, and the squatter cannot.)
        let certificate = "MIIBejCCASCgAwIBAgIUeB0Ob+IUKMsyzojHgFVmKdxIbzgwCgYIKoZIzj0EAwIw\
            FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTExNDEzMTAwMVoYDzIxMjYxMDIx\
            MTMxMDAxWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\
            PQMBBwNCAASemNdrUoBlAEh3pDAfln2GeFxSD58qyJsodvGQwHokep/TNITm0gEc\
            JQ2HJ/9ADMuLuqsXxCNIi28RTHguK4xuo04wTDAdBgNVHQ4EFgQUBVWGeBlQwQFA\
            EPE2hy5k7nDZ8X4wDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhv\
            c3SHBH8AAAEwCgYIKoZIzj0EAwIDSAAwRQIgJ7+DxgUL05UX018RauiWDrv57XiZ\
            kSKcG5ltxXmnZxMCIQDVSGK947WkxHyq5NIweKHgaf2GQNp8BU3fWPQ44u+doA==";
        let certificate = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, certificate).unwrap();
        store.local = Some(Local {
            port,
            password: "open-sesame".into(), // pragma: allowlist secret
            certificate: Arc::new(move || Ok(certificate.clone())),
        });
        let secret = |heard: &std::sync::Mutex<Vec<u8>>| {
            let heard = String::from_utf8_lossy(&heard.lock().unwrap()).to_lowercase();
            // (`kithd:open-sesame`, as Basic sends it.)
            heard.contains("authorization") || heard.contains("a2l0aGQ6b3Blbi1zZXNhbWU")
        };
        for name in ["localhost", "127.0.0.1"] {
            let pulled = store
                .pull(&format!("{name}:{port}/team/hello:1"), PullPolicy::Always)
                .await;
            assert!(pulled.is_err(), "{name}: nothing there shows the node's certificate");
        }
        // (A TLS hello and nothing after it: 0x16 is a handshake record.)
        assert_eq!(
            squatted.lock().unwrap().first(),
            Some(&0x16),
            "it was asked for its certificate"
        );
        assert!(!secret(&squatted), "whoever took the port was told the password");
        // Another registry on this machine, which asks for a password: it is not given this one.
        let pulled = store
            .pull(&format!("127.0.0.1:{far}/team/hello:1"), PullPolicy::Always)
            .await;
        assert!(pulled.is_err());
        assert!(!asked.lock().unwrap().is_empty(), "it was asked");
        assert!(!secret(&asked), "another registry was told the password");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Only a registry on this machine is asked without TLS.
    #[test]
    fn image_pulls_use_plain_http_for_this_machine_only() {
        use oci_client::client::ClientProtocol::{Http, Https};
        for local in ["localhost:5000", "127.0.0.1:5000", "localhost", "[::1]:5000", "[::1]"] {
            assert!(matches!(protocol(local), Http), "{local}");
        }
        for far in [
            "registry.example:5000",
            "docker.io",
            "localhost.example.org",
            "127.0.0.1.example:80",
            "10.0.0.1:5000",
        ] {
            assert!(matches!(protocol(far), Https), "{far}");
        }
    }

    /// nixpkgs' dockerTools names entries from `/` (`/nix/store/…`), as tar allows: they land
    /// under the rootfs, as in Docker; `/..` still does not get out.
    #[test]
    fn a_name_from_the_root_lands_in_the_rootfs() {
        let (dir, rootfs) = sandbox("from-root");
        unpack_layer(&layer(&dir, "nix.tar", &[E::Raw("/nix/store/hello")]), TAR, &rootfs).unwrap();
        assert_eq!(fs::read_to_string(rootfs.join("nix/store/hello")).unwrap(), "x");
        let e = unpack_layer(&layer(&dir, "up.tar", &[E::Raw("/../outside")]), TAR, &rootfs).unwrap_err();
        assert!(e.to_string().contains("escapes the image"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_layers_cannot_leave_the_rootfs() {
        let (dir, rootfs) = sandbox("hostile");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("victim"), "safe").unwrap();

        // `..` in a name.
        let e = unpack_layer(&layer(&dir, "dots.tar", &[E::Raw("../outside/victim")]), TAR, &rootfs).unwrap_err();
        assert!(e.to_string().contains("escapes the image"), "{e}");
        let e = unpack_layer(&layer(&dir, "wh.tar", &[E::Raw("../outside/.wh.victim")]), TAR, &rootfs).unwrap_err();
        assert!(e.to_string().contains("escapes the image"), "{e}");

        // A symlink planted by one layer, then used by the next to write, delete or clear
        // outside. The link is followed as the container would follow it, with the
        // rootfs as `/`, so all of it happens inside and the real target is untouched.
        let out = outside.to_str().unwrap();
        unpack_layer(
            &layer(&dir, "link.tar", &[E::Link("evil", out), E::Link("up", "../../../..")]),
            TAR,
            &rootfs,
        )
        .unwrap();
        for attack in [
            E::Raw("evil/victim"),
            E::Raw("evil/.wh.victim"),
            E::Raw("evil/.wh..wh..opq"),
            E::Raw("up/planted"),
            E::Raw("evil"), // replaces the link itself; never writes through it
        ] {
            unpack_layer(&layer(&dir, "attack.tar", &[attack]), TAR, &rootfs).unwrap();
            assert_eq!(fs::read_to_string(outside.join("victim")).unwrap(), "safe");
            let around: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert!(!around.iter().any(|n| n == "planted"), "{around:?}");
        }
        assert_eq!(
            fs::read_to_string(rootfs.join("planted")).unwrap(),
            "x",
            "`..` stops at the root"
        );
        assert!(rootfs.join("evil").is_file());
        fs::write(rootfs.join("evil"), "").unwrap();
        fs::remove_file(rootfs.join("evil")).unwrap();
        std::os::unix::fs::symlink(out, rootfs.join("evil")).unwrap();

        // Entries that would delete or replace the rootfs itself, lower layers included.
        for attack in [E::Raw(".wh."), E::Raw(".wh.."), E::Raw("./")] {
            assert!(unpack_layer(&layer(&dir, "root.tar", &[attack]), TAR, &rootfs).is_err());
            assert!(rootfs.join("evil").is_symlink(), "the lower layer is still there");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn digests_are_checked_before_becoming_file_names() {
        let good = format!("sha256:{}", "a1".repeat(32));
        assert_eq!(sha256_hex(&good).unwrap().len(), 64);
        for bad in [
            "sha256:../../etc/passwd",
            "sha256:abc",
            "sha512:00",
            &good.to_uppercase(),
            "",
        ] {
            assert!(sha256_hex(bad).is_err(), "{bad}");
        }
    }

    type Files = Arc<std::sync::Mutex<std::collections::HashMap<String, (String, Vec<u8>)>>>;
    /// The kind of a file sent a byte every 200 ms, for as long as the client stays.
    const TRICKLE: &str = "trickle";

    // (A test-only certificate for `localhost` and 127.0.0.1, valid for a hundred years and not
    // a CA, with its key below, made with openssl: nothing trusts it but these tests' clients,
    // which are told it by hand.)
    const REGISTRY_CERTIFICATE: &str = "MIIBhDCCASqgAwIBAgIUQSHn5qa3SOvSNwHc/zDY+GlIP7MwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTExNTA2MzI0M1oYDzIxMjYxMDIyMDYzMjQzWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATpxnpqkmfgCLaqxTLOdv1xxDiweTwOFG3jF2FaCkR4hVGagoDe3hu/JTJD806s3Y9/9PDt6EiF7SrPOnBnNFjAo1gwVjAdBgNVHQ4EFgQUQpZJwqh1DYSEgKBb1HmdJg9Lg1YwGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAwGA1UdEwEB/wQCMAAwCwYDVR0PBAQDAgeAMAoGCCqGSM49BAMCA0gAMEUCIEPXA9/RZwGM8VCZN/nY7RqxkR7HEDQUvV//jVG/rfSVAiEAwx4OjM7eaEMMDJmppsbKbm+yo1pXs9+RNuTT7RbpMfU="; // pragma: allowlist secret
    const REGISTRY_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpDvOyGoDPU2RfuNInjEEFAnwdX1/8mIVbtEL4zcvi2WhRANCAATpxnpqkmfgCLaqxTLOdv1xxDiweTwOFG3jF2FaCkR4hVGagoDe3hu/JTJD806s3Y9/9PDt6EiF7SrPOnBnNFjA"; // pragma: allowlist secret

    /// A registry for these tests, over TLS with the certificate above (as the node's own
    /// registry has one) or over plain HTTP. It serves `/v2/` and whatever `files` holds; any
    /// other path is a 404, as an Image deleted with its namespace is. `asked` counts the
    /// requests it answered (a handshake that fails answers none).
    struct Registry {
        port: u16,
        certificate: Vec<u8>,
        files: Files,
        asked: Arc<std::sync::atomic::AtomicUsize>,
        sent: Arc<std::sync::atomic::AtomicUsize>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Registry {
        fn start(tls: bool) -> Registry {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let decode = |text: &str| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, text).unwrap();
            let certificate = decode(REGISTRY_CERTIFICATE);
            let config = tls.then(|| {
                let key = rustls::pki_types::PrivatePkcs8KeyDer::from(decode(REGISTRY_KEY));
                let config =
                    rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(
                            vec![rustls::pki_types::CertificateDer::from(decode(REGISTRY_CERTIFICATE))],
                            key.into(),
                        )
                        .unwrap();
                Arc::new(config)
            });
            let files: Files = Arc::default();
            let asked = Arc::new(AtomicUsize::new(0));
            let sent = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let (serve_files, serve_asked, serve_sent, serve_stop) =
                (files.clone(), asked.clone(), sent.clone(), stop.clone());
            let thread = std::thread::spawn(move || {
                while !serve_stop.load(Ordering::SeqCst) {
                    let Ok((mut tcp, _)) = listener.accept() else {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    };
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    // (A client that stops reading is given up on, not waited for.)
                    let _ = tcp.set_write_timeout(Some(std::time::Duration::from_secs(10)));
                    match &config {
                        Some(config) => {
                            if let Ok(conn) = rustls::ServerConnection::new(config.clone()) {
                                let mut tls = rustls::StreamOwned::new(conn, tcp);
                                serve_one(&mut tls, &serve_files, &serve_asked, &serve_sent, &serve_stop);
                            }
                        }
                        None => serve_one(&mut tcp, &serve_files, &serve_asked, &serve_sent, &serve_stop),
                    }
                }
            });
            Registry {
                port,
                certificate,
                files,
                asked,
                sent,
                stop,
                thread: Some(thread),
            }
        }

        /// The node's own registry as its kithd would have made it: this certificate, this password.
        fn local(&self) -> Local {
            let certificate = self.certificate.clone();
            Local {
                port: self.port,
                password: "open-sesame".into(), // pragma: allowlist secret
                certificate: Arc::new(move || Ok(certificate.clone())),
            }
        }

        fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// The bytes of response bodies handed to a client so far (a client that closes early
        /// gets fewer than were there).
        fn sent(&self) -> usize {
            self.sent.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Publishes `team/hello` at `tag` with this entrypoint, and returns its manifest digest.
        /// Its one layer holds `bin/hello`, so an Image pulled again unchanged has a layer to not fetch.
        fn publish(&self, tag: &str, entrypoint: &str) -> String {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o755);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            let layer = tar.into_inner().unwrap();
            let size = layer.len();
            self.publish_layer(tag, entrypoint, layer, size)
        }

        /// As `publish`, with `layer` as the one layer and a descriptor that says it is `size` bytes.
        fn publish_layer(&self, tag: &str, entrypoint: &str, layer: Vec<u8>, size: usize) -> String {
            let layer_digest = sha(&layer);
            let config = serde_json::json!({
                "architecture": "amd64", "os": "linux",
                "config": { "Entrypoint": [entrypoint] },
                "rootfs": { "type": "layers", "diff_ids": [] },
            })
            .to_string()
            .into_bytes();
            let config_digest = sha(&config);
            let manifest = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": config_digest, "size": config.len(),
                },
                "layers": [{ "mediaType": TAR, "digest": layer_digest, "size": size }],
            })
            .to_string()
            .into_bytes();
            let digest = sha(&manifest);
            let json = "application/vnd.oci.image.manifest.v1+json";
            let mut files = self.files.lock().unwrap();
            files.insert(
                format!("/v2/team/hello/blobs/{config_digest}"),
                ("application/octet-stream".into(), config),
            );
            files.insert(
                format!("/v2/team/hello/blobs/{layer_digest}"),
                ("application/octet-stream".into(), layer),
            );
            files.insert(
                format!("/v2/team/hello/manifests/{tag}"),
                (json.into(), manifest.clone()),
            );
            files.insert(format!("/v2/team/hello/manifests/{digest}"), (json.into(), manifest));
            digest
        }

        /// The namespace `team` is deleted: nothing under it is served any more.
        fn delete_namespace(&self) {
            self.files
                .lock()
                .unwrap()
                .retain(|path, _| !path.starts_with("/v2/team/"));
        }

        /// The registry is down: it answers nothing, and its port refuses.
        fn stop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    impl Drop for Registry {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn sha(bytes: &[u8]) -> String {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        format!("sha256:{hex}")
    }

    #[test]
    fn registry_stops_during_a_trickle() {
        let mut registry = Registry::start(false);
        registry
            .files
            .lock()
            .unwrap()
            .insert("/slow".into(), (TRICKLE.into(), vec![0; 12]));
        let mut conn = std::net::TcpStream::connect(("127.0.0.1", registry.port)).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        conn.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        conn.read_exact(&mut [0]).unwrap(); // The server has started the reply.
        registry.stop();
        assert!(registry.sent() < 12, "finished a response after shutdown");
    }

    /// Answers one request on `conn`, then closes it.
    fn serve_one<S: Read + Write>(
        conn: &mut S,
        files: &Files,
        asked: &std::sync::atomic::AtomicUsize,
        sent: &std::sync::atomic::AtomicUsize,
        stop: &std::sync::atomic::AtomicBool,
    ) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
            match conn.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return,
            }
        }
        asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let head = String::from_utf8_lossy(&head).into_owned();
        let target = head.split_whitespace().nth(1).unwrap_or("");
        let path = target.split('?').next().unwrap_or("").to_string();
        let found = files.lock().unwrap().get(&path).cloned();
        let (status, kind, body, digest) = if path == "/v2/" {
            ("200 OK", "application/json".to_string(), b"{}".to_vec(), None)
        } else if let Some((kind, body)) = found {
            let digest = sha(&body);
            ("200 OK", kind, body, Some(digest))
        } else {
            let body = br#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"gone"}]}"#.to_vec();
            ("404 Not Found", "application/json".to_string(), body, None)
        };
        let mut reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some(digest) = digest {
            reply.push_str(&format!("Docker-Content-Digest: {digest}\r\n"));
        }
        reply.push_str("\r\n");
        let _ = conn.write_all(reply.as_bytes());
        // Counted as it goes: a client that closes early stops the count there.
        let trickle = kind == TRICKLE;
        for chunk in body.chunks(if trickle { 1 } else { 64 << 10 }) {
            if trickle {
                std::thread::sleep(Duration::from_millis(200));
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
            }
            if conn.write_all(chunk).is_err() {
                break;
            }
            sent.fetch_add(chunk.len(), std::sync::atomic::Ordering::SeqCst);
        }
        let _ = conn.flush();
    }

    /// A body of `head` (a JSON object, whole) and then spaces, to `total` bytes or its own length.
    fn padded(head: &str, total: usize) -> Vec<u8> {
        let mut body = head.as_bytes().to_vec();
        body.resize(total.max(body.len()), b' ');
        body
    }

    /// Puts `config` at its digest, and a manifest of it at `tag` that is `manifest_size` bytes.
    fn publish_manifest(registry: &Registry, tag: &str, config: &[u8], manifest_size: usize) {
        let config_digest = sha(config);
        let manifest = padded(
            &format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[]}}"#,
                config.len()
            ),
            manifest_size,
        );
        let mut files = registry.files.lock().unwrap();
        files.insert(
            format!("/v2/team/hello/blobs/{config_digest}"),
            ("application/octet-stream".into(), config.to_vec()),
        );
        files.insert(
            format!("/v2/team/hello/manifests/{tag}"),
            ("application/vnd.oci.image.manifest.v1+json".into(), manifest),
        );
    }

    /// Timeouts short enough for a test: a stall is cut at 1.5 s, a trickle of a byte a second
    /// is not an idle read, and the whole metadata fetch is at 3 s.
    fn short_patience() -> Patience {
        Patience {
            connect: Duration::from_millis(500),
            read: Duration::from_millis(1500),
            metadata: Duration::from_secs(3),
        }
    }

    const POLICIES: [PullPolicy; 3] = [PullPolicy::IfNotPresent, PullPolicy::Always, PullPolicy::Never];

    /// A cached reference of the node's own registry is asked for its manifest on every
    /// pull, whatever the policy, and an unchanged Image is not unpacked again.
    #[tokio::test]
    async fn own_registry_is_asked_on_every_pull_and_an_unchanged_image_is_not_unpacked_again() {
        use std::os::unix::fs::MetadataExt;
        let (dir, _) = sandbox("own-registry-unchanged");
        let registry = Registry::start(true);
        let digest = registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        let reference = format!("localhost:{}/team/hello:1", registry.port);
        let first = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        assert_eq!(first.digest, digest);
        assert_eq!(first.downloaded, 1, "the first pull did not fetch its layer");
        let unpacked = fs::metadata(&first.rootfs).unwrap().ino();
        for policy in POLICIES {
            let before = registry.asked();
            let again = store
                .pull(&reference, policy)
                .await
                .unwrap_or_else(|e| panic!("{policy:?}: {e}"));
            assert!(
                !again.from_cache,
                "{policy:?}: answered from the store, not the registry"
            );
            assert_eq!(again.digest, digest, "{policy:?}");
            assert_eq!(again.downloaded, 0, "{policy:?}: a layer was downloaded again");
            assert!(registry.asked() > before, "{policy:?}: the registry was not asked");
            assert_eq!(
                fs::metadata(&again.rootfs).unwrap().ino(),
                unpacked,
                "{policy:?}: unpacked again"
            );
        }
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An Image deleted with its namespace, and made again, is not started from the store's copy.
    #[tokio::test]
    async fn own_registry_fails_a_start_whose_image_it_no_longer_has() {
        let (dir, _) = sandbox("own-registry-deleted");
        let registry = Registry::start(true);
        registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        let reference = format!("localhost:{}/team/hello:1", registry.port);
        store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        registry.delete_namespace();
        for policy in POLICIES {
            let before = registry.asked();
            let failed = store.pull(&reference, policy).await;
            let Err(reason) = failed else {
                panic!("{policy:?}: started a deleted Image from the store");
            };
            assert!(registry.asked() > before, "{policy:?}: the registry was not asked");
            assert!(reason.to_string().contains("team/hello:1"), "{policy:?}: {reason}");
            // The registry's refusal, in the words its 404 gave (the envelope is read, not a bare status).
            assert!(
                reason.to_string().contains("OCI API error: gone"),
                "{policy:?}: {reason}"
            );
        }
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A tag that moved under the node's own registry starts as the new Image, whatever the policy.
    #[tokio::test]
    async fn own_registry_starts_a_changed_tag_as_the_new_image() {
        let (dir, _) = sandbox("own-registry-changed");
        let registry = Registry::start(true);
        let old = registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        let reference = format!("localhost:{}/team/hello:1", registry.port);
        store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        let new = registry.publish("1", "/bin/two");
        assert_ne!(old, new);
        for policy in POLICIES {
            let image = store
                .pull(&reference, policy)
                .await
                .unwrap_or_else(|e| panic!("{policy:?}: {e}"));
            assert_eq!(image.digest, new, "{policy:?}");
            assert_eq!(image.entrypoint, ["/bin/two"], "{policy:?}");
        }
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The node's own registry being down fails the start with the reason, not with the cached copy.
    #[tokio::test]
    async fn own_registry_being_down_fails_the_start_with_its_reason() {
        let (dir, _) = sandbox("own-registry-down");
        let mut registry = Registry::start(true);
        registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        let reference = format!("localhost:{}/team/hello:1", registry.port);
        store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        registry.stop();
        for policy in POLICIES {
            let failed = store.pull(&reference, policy).await;
            let Err(reason) = failed else {
                panic!("{policy:?}: started with the registry down");
            };
            assert!(reason.to_string().contains(&reference), "{policy:?}: {reason}");
            assert!(
                reason.to_string().contains("error sending request"),
                "{policy:?}: {reason}"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Another registry's reference keeps its policy: IfNotPresent answers from the store
    /// without asking, and only Always asks.
    #[tokio::test]
    async fn own_registry_leaves_another_registrys_policy_as_it_was() {
        let (dir, _) = sandbox("own-registry-other");
        let own = Registry::start(true);
        let other = Registry::start(false);
        other.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(own.local());
        let reference = format!("127.0.0.1:{}/team/hello:1", other.port);
        store.pull(&reference, PullPolicy::Always).await.unwrap();
        let before = other.asked();
        let cached = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        assert!(cached.from_cache, "another registry was asked under IfNotPresent");
        assert_eq!(other.asked(), before, "another registry was asked under IfNotPresent");
        store.pull(&reference, PullPolicy::Always).await.unwrap();
        assert!(other.asked() > before, "Always did not ask");
        drop((own, other));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Other names for the node's registry's port are not it: they are sent no request at all
    /// (no password either), and leave nothing in the store.
    #[tokio::test]
    async fn own_registry_names_at_its_port_that_are_not_its_own_pull_nothing() {
        let (dir, _) = sandbox("own-registry-names");
        let registry = Registry::start(true);
        registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        for name in ["[::1]", "LOCALHOST", "localhost.", "127.1"] {
            let reference = format!("{name}:{}/team/hello:1", registry.port);
            for policy in POLICIES {
                assert!(store.pull(&reference, policy).await.is_err(), "{reference} {policy:?}");
            }
        }
        assert_eq!(
            registry.asked(),
            0,
            "a name that is not the node's own was sent a request"
        );
        assert_eq!(
            fs::read_dir(dir.join("store/refs")).unwrap().count(),
            0,
            "a ref file was left"
        );
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A registry that accepts a connection and never answers fails the start with its reason
    /// within the own registry's timeouts, rather than holding the start for as long as it stalls.
    #[tokio::test]
    async fn own_registry_that_accepts_and_never_answers_fails_the_start_in_time() {
        let (dir, _) = sandbox("own-registry-stalls");
        // The kernel accepts a connection to it; nothing ever reads it or answers.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = silent.local_addr().unwrap().port();
        let certificate =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, REGISTRY_CERTIFICATE).unwrap();
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(Local {
            port,
            password: "open-sesame".into(), // pragma: allowlist secret
            certificate: Arc::new(move || Ok(certificate.clone())),
        });
        store.patience = Patience {
            connect: Duration::from_millis(200),
            read: Duration::from_millis(200),
            ..Patience::default()
        };
        let reference = format!("localhost:{port}/team/hello:1");
        let started = std::time::Instant::now();
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the start was still waiting on a registry that never answers after 20 s");
        };
        let Err(reason) = result else {
            panic!("started from a registry that never answered");
        };
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        assert!(reason.to_string().contains(&reference), "{reason}");
        drop(silent);
        fs::remove_dir_all(&dir).unwrap();
    }

    const SIXTY_FOUR_MIB: usize = 64 << 20;

    /// A manifest of 64 MiB from an outside registry is refused naming the limit, and not more
    /// than the limit (and a buffer or two) of it is taken from the registry.
    #[tokio::test]
    async fn outside_capped_manifest_is_refused_naming_the_limit_and_takes_no_more() {
        let (dir, _) = sandbox("outside-capped-manifest");
        let registry = Registry::start(false);
        let config = br#"{"architecture":"amd64","os":"linux","config":{"Entrypoint":["/bin/one"]}}"#;
        publish_manifest(&registry, "1", config, SIXTY_FOUR_MIB);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still reading the manifest after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled from a manifest of 64 MiB");
        };
        assert!(reason.to_string().contains("4 MiB"), "{reason}");
        let sent = registry.sent();
        assert!(
            sent <= 16 << 20,
            "{sent} bytes of the manifest were sent before it was refused"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The same for a config of 64 MiB, behind a small manifest.
    #[tokio::test]
    async fn outside_capped_config_is_refused_naming_the_limit_and_takes_no_more() {
        let (dir, _) = sandbox("outside-capped-config");
        let registry = Registry::start(false);
        let config = padded(
            r#"{"architecture":"amd64","os":"linux","config":{"Entrypoint":["/bin/one"]}}"#,
            SIXTY_FOUR_MIB,
        );
        publish_manifest(&registry, "1", &config, 0);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still reading the config after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled from a config of 64 MiB");
        };
        assert!(reason.to_string().contains("4 MiB"), "{reason}");
        let sent = registry.sent();
        assert!(
            sent <= 16 << 20,
            "{sent} bytes of the config were sent before it was refused"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A registry that accepts a connection and never answers fails a pull with its reason in
    /// time, rather than holding the pull for as long as it stalls.
    #[tokio::test]
    async fn outside_patience_accept_and_never_answer_fails_in_time() {
        let (dir, _) = sandbox("outside-stalls");
        // The kernel accepts a connection to it; nothing ever reads it or answers.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", silent.local_addr().unwrap().port());
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.patience = short_patience();
        let started = std::time::Instant::now();
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still waiting on a registry that never answers after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled from a registry that never answered");
        };
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        assert!(reason.to_string().contains(&reference), "{reason}");
        drop(silent);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Answers `/v2/`, and then any other request with a manifest of a thousand bytes sent a byte
    /// a second, for as long as the client stays.
    fn trickle(mut stream: std::net::TcpStream) {
        let mut head = Vec::new();
        let mut byte = [0u8];
        while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
            head.push(byte[0]);
        }
        let target = String::from_utf8_lossy(&head)
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        if target == "/v2/" {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            return;
        }
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n",
        );
        for _ in 0..1000 {
            std::thread::sleep(Duration::from_secs(1));
            if stream.write_all(b" ").is_err() {
                return;
            }
        }
    }

    /// A registry that trickles its manifest a byte a second fails the pull in time. (That is no
    /// idle read, so the read timeout does not catch it: the metadata's deadline does.)
    #[tokio::test]
    async fn outside_patience_trickle_one_byte_a_second_fails_in_time() {
        let (dir, _) = sandbox("outside-trickles");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", listener.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || trickle(stream));
            }
        });
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.patience = short_patience();
        let started = std::time::Instant::now();
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still waiting on a trickling manifest after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled from a manifest that trickled");
        };
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        assert!(reason.to_string().contains(&reference), "{reason}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer whose registry sends more than its descriptor says is refused at the descriptor's
    /// size, and nothing of it is kept.
    #[tokio::test]
    async fn outside_blob_layer_more_than_its_descriptor_is_refused() {
        let (dir, _) = sandbox("outside-blob");
        let registry = Registry::start(false);
        let mut tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(64 << 10);
        h.set_mode(0o644);
        tar.append_data(&mut h, "bin/hello", &vec![b'x'; 64 << 10][..]).unwrap();
        let layer = tar.into_inner().unwrap();
        // The descriptor says a kibibyte; its digest is of what is sent, so only the size is wrong.
        registry.publish_layer("1", "/bin/one", layer.clone(), 1024);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still storing the layer after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled a layer of {} bytes as one of 1024", layer.len());
        };
        assert!(reason.to_string().contains("1024"), "{reason}");
        let blobs = dir.join("store/blobs/sha256");
        assert_eq!(
            fs::read_dir(&blobs).unwrap().count(),
            0,
            "a layer past its size was kept"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer whose registry sends a byte every 200 ms (no idle read, so the read timeout does not
    /// catch it) fails its pull at its deadline: the metadata wait, here 3 s, and its size at the
    /// floor, and not when the trickle would end (1024 bytes is 205 s of it).
    #[tokio::test]
    async fn outside_blob_layer_that_trickles_fails_in_its_deadline() {
        let (dir, _) = sandbox("outside-trickle-layer");
        let registry = Registry::start(false);
        let layer = vec![b'x'; 1024];
        let layer_digest = sha(&layer);
        registry.publish_layer("1", "/bin/one", layer.clone(), layer.len());
        registry
            .files
            .lock()
            .unwrap()
            .get_mut(&format!("/v2/team/hello/blobs/{layer_digest}"))
            .unwrap()
            .0 = TRICKLE.into();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.patience = short_patience();
        let started = std::time::Instant::now();
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still waiting on a trickling layer after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled a layer that trickled");
        };
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        let said = reason.to_string();
        assert!(said.contains(&layer_digest) && said.contains("1024 bytes"), "{said}");
        assert!(said.contains("no answer in"), "{said}");
        assert_eq!(
            fs::read_dir(dir.join("store/blobs/sha256")).unwrap().count(),
            0,
            "a layer that trickled was kept"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A file of a finished tree, as unpacking leaves one.
    fn put(root: &Path, path: &str, bytes: &str, mode: u32, mtime: u64) -> PathBuf {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, bytes).unwrap();
        let opened = File::options().write(true).open(&file).unwrap();
        opened
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(mtime))
            .unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        file
    }

    fn ino(path: &Path) -> u64 {
        fs::symlink_metadata(path).unwrap().ino()
    }

    fn links(path: &Path) -> u64 {
        fs::symlink_metadata(path).unwrap().nlink()
    }

    /// What the index holds, but for its lock.
    fn entries(index: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(index)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with('.'))
            .collect();
        names.sort();
        names
    }

    fn hard_link(from: &Path, to: &Path) -> std::io::Result<()> {
        fs::hard_link(from, to)
    }

    /// Sets `name` on `file` as this process can: directly, or as root of a user namespace
    /// of its own (a capability may be set on a file only by someone who could hold it).
    fn set_xattr(file: &Path, name: &str, value: &[u8]) -> bool {
        if rustix::fs::setxattr(file, name, value, rustix::fs::XattrFlags::empty()).is_ok() {
            return true;
        }
        let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
        let mut set = std::process::Command::new("unshare");
        set.args(["-Ur", "setfattr", "-n", name, "-v"])
            .arg(format!("0x{hex}"))
            .arg(file);
        // (Awaited: another test's `reap_orphans` takes any other child.)
        crate::spawn_awaited(|| set.spawn(), |child| Some(child.id()))
            .and_then(|(mut child, _awaited)| child.wait())
            .is_ok_and(|status| status.success())
    }

    /// Equal files of two images are one inode; a file that differs in anything that
    /// matters, or that has an extended attribute, is its own; nothing's bytes or mode change.
    #[test]
    fn shared_files_are_one_where_everything_matches() {
        let (dir, _) = sandbox("shared-same");
        let (a, b, index) = (dir.join("a"), dir.join("b"), dir.join("shared"));
        let both = [
            ("bin/tool", "tool", 0o755, 100),
            ("etc/conf", "conf", 0o644, 100),
            ("empty", "", 0o644, 100),
            ("setuid", "s", 0o4755, 100),
            ("all-bits", "s", 0o7755, 100),
        ];
        for (path, bytes, mode, mtime) in both {
            put(&a, path, bytes, mode, mtime);
            put(&b, path, bytes, mode, mtime);
        }
        // The same within one image too.
        put(&a, "bin/tool-too", "tool", 0o755, 100);
        // One thing apart, each.
        let apart = [
            ("bytes", ("one", 0o644, 100), ("two", 0o644, 100)),
            ("mode", ("m", 0o644, 100), ("m", 0o640, 100)),
            ("setuid-bit", ("s", 0o4755, 100), ("s", 0o755, 100)),
            ("setgid-bit", ("s", 0o2755, 100), ("s", 0o755, 100)),
            ("sticky-bit", ("s", 0o1755, 100), ("s", 0o755, 100)),
            ("changed", ("t", 0o644, 100), ("t", 0o644, 200)),
        ];
        for (path, (x, xm, xt), (y, ym, yt)) in apart {
            put(&a, path, x, xm, xt);
            put(&b, path, y, ym, yt);
        }
        // Equal in all of it, but for an extended attribute: never shared, not even with each other.
        let mut capable = true;
        for root in [&a, &b] {
            assert!(set_xattr(&put(root, "user-x", "x", 0o644, 100), "user.x", b"1"));
            // VFS_CAP_REVISION_2, effective, CAP_NET_RAW permitted.
            let cap = [1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            capable &= set_xattr(&put(root, "capable", "c", 0o755, 100), "security.capability", &cap);
        }
        if !capable {
            eprintln!("could not set security.capability here; user.x was tried");
        }
        fs::create_dir_all(a.join("dir")).unwrap();
        std::os::unix::fs::symlink("bin/tool", a.join("link")).unwrap();
        std::os::unix::fs::symlink("bin/tool", b.join("link")).unwrap();
        let look = |root: &Path| -> Vec<_> {
            let mut all = Vec::new();
            for path in ["bin/tool", "etc/conf", "empty", "setuid", "all-bits", "bytes", "mode"] {
                let meta = fs::symlink_metadata(root.join(path)).unwrap();
                all.push((path, fs::read(root.join(path)).unwrap(), meta.mode(), meta.mtime()));
            }
            all
        };
        let before = (look(&a), look(&b));

        share(&a, &index, hard_link);
        share(&b, &index, hard_link);

        assert_eq!((look(&a), look(&b)), before, "a shared file changed");
        for (path, ..) in both {
            assert_eq!(ino(&a.join(path)), ino(&b.join(path)), "{path} is two files");
        }
        assert_eq!(ino(&a.join("bin/tool")), ino(&a.join("bin/tool-too")));
        assert_eq!(links(&a.join("bin/tool")), 4, "two images, one index entry");
        for (path, ..) in apart {
            assert_ne!(ino(&a.join(path)), ino(&b.join(path)), "{path} is one file");
        }
        // (Where no capability could be set, `capable` is a plain file like any other.)
        for path in ["user-x", "capable"].into_iter().take(1 + usize::from(capable)) {
            assert_ne!(ino(&a.join(path)), ino(&b.join(path)), "{path} is one file");
            assert_eq!(links(&a.join(path)), 1, "{path} went into the index");
        }
        assert!(a.join("link").is_symlink() && a.join("dir").is_dir());
        // Two files apart in owner are two names in the index: their own files.
        let differ = |uid, gid| shared_name("ab", (0o644, uid, gid, 100, 0, 1));
        assert!(differ(0, 0) != differ(1, 0) && differ(0, 0) != differ(0, 1));
        if nix::unistd::getuid().is_root() {
            let (x, y) = (put(&a, "owner", "o", 0o644, 100), put(&b, "owner", "o", 0o644, 100));
            std::os::unix::fs::chown(&y, Some(1), None).unwrap();
            let (u, v) = (put(&a, "group", "g", 0o644, 100), put(&b, "group", "g", 0o644, 100));
            std::os::unix::fs::chown(&v, None, Some(1)).unwrap();
            share(&a, &index, hard_link);
            share(&b, &index, hard_link);
            assert!(ino(&x) != ino(&y) && ino(&u) != ino(&v));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A link that cannot be made (too many links already, another file system) leaves the
    /// file as it was, and nothing of the attempt behind.
    #[test]
    fn shared_files_stay_plain_where_no_link_can_be_made() {
        fn too_many(_: &Path, _: &Path) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(nix::libc::EMLINK))
        }
        fn elsewhere(_: &Path, _: &Path) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(nix::libc::EXDEV))
        }
        /// Into the index, yes; out of it, no.
        fn not_out(from: &Path, to: &Path) -> std::io::Result<()> {
            match to
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with('.'))
            {
                true => too_many(from, to),
                false => fs::hard_link(from, to),
            }
        }
        let (dir, _) = sandbox("shared-plain");
        for (n, link) in [too_many as fn(&Path, &Path) -> _, elsewhere, not_out]
            .into_iter()
            .enumerate()
        {
            let (a, b, index) = (
                dir.join(format!("a{n}")),
                dir.join(format!("b{n}")),
                dir.join(format!("i{n}")),
            );
            let files = [put(&a, "f", "same", 0o755, 1), put(&b, "f", "same", 0o755, 1)];
            share(&a, &index, link);
            share(&b, &index, link);
            assert_ne!(ino(&files[0]), ino(&files[1]), "{n}");
            for file in &files {
                assert_eq!(fs::read_to_string(file).unwrap(), "same", "{n}");
                assert_eq!(fs::symlink_metadata(file).unwrap().mode() & 0o7777, 0o755);
            }
            assert_eq!(
                fs::read_dir(&b).unwrap().count(),
                1,
                "{n}: a scratch name was left behind"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Many files alike in one tree, shared on several threads at once and in more than one
    /// round: each is whole and all are one, with one entry (whichever thread made it, the
    /// others were linked to it), and nothing else is left in the tree or the index.
    #[test]
    fn shared_files_alike_in_one_tree_are_one() {
        let (dir, _) = sandbox("shared-alike");
        let (tree, index) = (dir.join("tree"), dir.join("shared"));
        let files: Vec<PathBuf> = (0..5000)
            .map(|n| put(&tree, &format!("d{}/f{n}", n % 7), "alike", 0o644, 100))
            .collect();
        share(&tree, &index, hard_link);
        assert_eq!(entries(&index).len(), 1, "{:?}", entries(&index));
        for file in &files {
            assert_eq!(ino(file), ino(&files[0]));
            assert_eq!(fs::read_to_string(file).unwrap(), "alike");
        }
        assert_eq!(links(&files[0]), 5001);
        let names = |dir: &Path| fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name());
        assert_eq!(names(&index).count(), 2, "the lock and the entry");
        for n in 0..7 {
            let within = tree.join(format!("d{n}"));
            assert!(names(&within).all(|name| name.to_string_lossy().starts_with('f')));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Sharing runs on the finished tree: what a lower layer had and a later one replaced
    /// never reaches the index, and an image unpacked later shares what is left.
    #[test]
    fn shared_files_are_shared_once_the_tree_is_finished() {
        let (dir, _) = sandbox("shared-finished");
        let index = dir.join("shared");
        let lower = layer(&dir, "1.tar", &[E::File("a", "first"), E::File("b", "kept")]);
        let upper = layer(&dir, "2.tar", &[E::File("a", "second")]);
        let one = [(lower, TAR.to_string()), (upper, TAR.to_string())];
        unpack_image(&one, &dir.join("s1"), &dir.join("one"), Some(&index), Budget::IMAGE).unwrap();
        assert_eq!(entries(&index).len(), 2, "{:?}", entries(&index));
        for name in entries(&index) {
            assert_ne!(fs::read_to_string(index.join(name)).unwrap(), "first");
        }
        let again = layer(&dir, "3.tar", &[E::File("a", "second"), E::File("b", "kept")]);
        let two = [(again, TAR.to_string())];
        unpack_image(&two, &dir.join("s2"), &dir.join("two"), Some(&index), Budget::IMAGE).unwrap();
        for file in ["rootfs/a", "rootfs/b"] {
            assert_eq!(ino(&dir.join("one").join(file)), ino(&dir.join("two").join(file)));
        }
        assert_eq!(fs::read_to_string(dir.join("two/rootfs/a")).unwrap(), "second");
        assert_eq!(entries(&index).len(), 2);
        // Unpacked with no index, nothing is shared.
        unpack_image(&two, &dir.join("s3"), &dir.join("three"), None, Budget::IMAGE).unwrap();
        assert_eq!(links(&dir.join("three/rootfs/a")), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Removing an image leaves the other's files whole; the sweep then removes what only the
    /// index still holds, and waits for an unpack that is sharing.
    #[test]
    fn shared_files_outlive_an_image_and_the_sweep_takes_what_is_left() {
        let (dir, _) = sandbox("shared-sweep");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let index = dir.join("store/shared");
        let images = dir.join("store/images");
        let common = layer(
            &dir,
            "common.tar",
            &[E::File("lib", "library"), E::File("etc", "settings")],
        );
        let own = layer(&dir, "own.tar", &[E::File("only-a", "mine")]);
        let a = [(common.clone(), TAR.to_string()), (own, TAR.to_string())];
        let b = [(common, TAR.to_string())];
        unpack_image(&a, &images.join("sa"), &images.join("a"), Some(&index), Budget::IMAGE).unwrap();
        unpack_image(&b, &images.join("sb"), &images.join("b"), Some(&index), Budget::IMAGE).unwrap();
        assert_eq!(entries(&index).len(), 3);
        assert_eq!(store.sweep_shared().unwrap(), 0, "the sweep took what images still use");

        fs::remove_dir_all(images.join("a")).unwrap();
        assert_eq!(fs::read_to_string(images.join("b/rootfs/lib")).unwrap(), "library");
        assert_eq!(fs::read_to_string(images.join("b/rootfs/etc")).unwrap(), "settings");
        assert_eq!(links(&images.join("b/rootfs/lib")), 2);
        assert_eq!(store.sweep_shared().unwrap(), 1, "only-a's entry was kept");
        assert_eq!(entries(&index).len(), 2);
        assert_eq!(fs::read_to_string(images.join("b/rootfs/lib")).unwrap(), "library");

        // The sweep waits for the lock an unpack holds while it shares.
        let held = lock(&index).unwrap();
        let sweeping = std::thread::spawn({
            let index = index.clone();
            move || sweep(&index)
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(!sweeping.is_finished(), "the sweep ran while an unpack was sharing");
        drop(held);
        assert_eq!(sweeping.join().unwrap().unwrap().0, 0);

        fs::remove_dir_all(images.join("b")).unwrap();
        assert_eq!(store.sweep_shared().unwrap(), 2);
        assert!(entries(&index).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    thread_local! {
        /// The index, and the files that check the cut entry before the repair that is
        /// running now (see `meet`), in order.
        static MEETING: std::cell::RefCell<(PathBuf, std::collections::VecDeque<PathBuf>)> =
            const { std::cell::RefCell::new((PathBuf::new(), std::collections::VecDeque::new())) };
    }

    /// The `Link` of the tests that meet a cut entry at once. A repair's scratch link is the
    /// point after its check of the entry and before its rename: there the next file of
    /// MEETING shares first, nested, as another thread would at that point. So every file
    /// checks the cut entry before any repair lands; the outermost repair lands last.
    fn meet(from: &Path, to: &Path) -> std::io::Result<()> {
        if to
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with('.'))
        {
            let next = MEETING.with(|m| {
                let mut m = m.borrow_mut();
                let index = m.0.clone();
                m.1.pop_front().map(|other| (other, index))
            });
            if let Some((other, index)) = next {
                share_one(&other, &index, meet, &mut vec![0; 64 << 10]);
            }
        }
        fs::hard_link(from, to)
    }

    /// `count` files of one body, alike in all of `Same`, and the index entry they share cut
    /// short to three bytes: what a stopped unpack leaves.
    fn cut_entry_for(dir: &Path, count: usize) -> (PathBuf, PathBuf, Vec<PathBuf>) {
        let index = dir.join("shared");
        fs::create_dir_all(&index).unwrap();
        let when = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let files: Vec<PathBuf> = (0..count)
            .map(|n| {
                let file = dir.join(format!("file-{n}"));
                fs::write(&file, "file 1").unwrap();
                File::options()
                    .write(true)
                    .open(&file)
                    .unwrap()
                    .set_modified(when)
                    .unwrap();
                fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
                file
            })
            .collect();
        let (ours, hex) = fingerprint(&files[0], &mut vec![0; 64 << 10]).unwrap();
        let cut = index.join(shared_name(&hex, same(&ours)));
        fs::write(&cut, "fil").unwrap();
        (index, cut, files)
    }

    /// Two files of one body meet their cut entry at once: each checks it before either
    /// repairs it. Both repair it in turn, so the two stay two files, each whole, and the
    /// entry is the first one's (it repaired last).
    #[test]
    fn a_cut_short_entry_met_by_two_files_before_either_repairs_it_leaves_two_files_each_whole() {
        let (dir, _) = sandbox("cut-met-two");
        let (index, cut, files) = cut_entry_for(&dir, 2);
        let (p, q) = (&files[0], &files[1]);
        MEETING.with(|m| *m.borrow_mut() = (index.clone(), [q.clone()].into()));
        share_one(p, &index, meet, &mut vec![0; 64 << 10]);
        for file in [p, q] {
            assert_eq!(fs::read_to_string(file).unwrap(), "file 1");
        }
        assert_ne!(ino(p), ino(q), "two files that met the cut entry are one inode");
        assert_eq!(ino(&cut), ino(p), "the entry is not the file that repaired it last");
        assert_eq!(entries(&index).len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Four files meet their cut entry at once, as f1 and f151 of two unpacks may: each
    /// checks it before any repairs it, so four inodes, each whole, the entry one of them.
    #[test]
    fn a_cut_short_entry_met_by_four_files_before_any_repairs_it_leaves_four_inodes_each_whole() {
        let (dir, _) = sandbox("cut-met-four");
        let (index, cut, files) = cut_entry_for(&dir, 4);
        MEETING.with(|m| *m.borrow_mut() = (index.clone(), files[1..].iter().cloned().collect()));
        share_one(&files[0], &index, meet, &mut vec![0; 64 << 10]);
        for file in &files {
            assert_eq!(fs::read_to_string(file).unwrap(), "file 1");
        }
        let mut inodes: Vec<u64> = files.iter().map(|file| ino(file)).collect();
        inodes.sort_unstable();
        inodes.dedup();
        assert_eq!(inodes.len(), 4, "four files that met the cut entry");
        assert_eq!(ino(&cut), ino(&files[0]));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Two unpacks at once into one index, which an earlier stop left an entry in that nothing
    /// links and one that is not whole: every file is whole, and equal files are one. (Except
    /// the cut-short entry: f1 and f151 of both unpacks may each find it unusable before any
    /// of them repairs it, and each replace it, as `share_all` says. Those four are up to four
    /// inodes, the entry one of them, each whole; see the two tests above that meet it so.)
    #[test]
    fn shared_files_two_unpacks_at_once_and_stray_entries() {
        let (dir, _) = sandbox("shared-at-once");
        let index = dir.join("shared");
        // What a stop left: the entry for `f0`, nothing else linking it; and `f1`'s, cut short.
        let seed = dir.join("seed");
        unpack_image(
            &[(
                layer(&dir, "seed.tar", &[E::File("f0", "file 0"), E::File("f1", "file 1")]),
                TAR.to_string(),
            )],
            &dir.join("seed-staging"),
            &seed,
            Some(&index),
            Budget::IMAGE,
        )
        .unwrap();
        let stray = ino(&seed.join("rootfs/f0"));
        let cut = index.join(
            entries(&index)
                .into_iter()
                .find(|name| ino(&index.join(name)) == ino(&seed.join("rootfs/f1")))
                .unwrap(),
        );
        fs::remove_dir_all(&seed).unwrap();
        File::options().write(true).open(&cut).unwrap().set_len(3).unwrap();
        let short = ino(&cut);
        // Kept, so the cut entry's inode is not freed, and its number reused by a file of the
        // other unpack, once a repair has replaced it.
        fs::hard_link(&cut, dir.join("cut")).unwrap();

        let bodies: Vec<String> = (0..300).map(|n| format!("file {}", n % 150)).collect();
        let files: Vec<(String, &str)> = bodies
            .iter()
            .enumerate()
            .map(|(n, b)| (format!("f{n}"), b.as_str()))
            .collect();
        let tar: Vec<E> = files.iter().map(|(name, body)| E::File(name, body)).collect();
        let blob = layer(&dir, "many.tar", &tar);
        let unpacks: Vec<_> = ["x", "y"]
            .map(|name| {
                let (blob, dir, index) = (blob.clone(), dir.clone(), index.clone());
                std::thread::spawn(move || {
                    let layers = [(blob, TAR.to_string())];
                    let staging = dir.join(format!("staging-{name}"));
                    unpack_image(&layers, &staging, &dir.join(name), Some(&index), Budget::IMAGE)
                })
            })
            .into();
        for unpack in unpacks {
            unpack.join().unwrap().unwrap();
        }
        let (x, y) = (dir.join("x/rootfs"), dir.join("y/rootfs"));
        for (name, body) in &files {
            for root in [&x, &y] {
                assert_eq!(&fs::read_to_string(root.join(name)).unwrap(), body, "{name}");
            }
        }
        assert_eq!(ino(&x.join("f0")), stray, "the stray entry was not used");
        assert_eq!(ino(&y.join("f150")), stray);
        for root in [&x, &y] {
            assert_ne!(ino(&root.join("f1")), short, "linked to an entry cut short");
        }
        // Whichever of the four repaired the entry last, it is whole.
        assert_eq!(fs::read_to_string(&cut).unwrap(), "file 1");
        for n in 1..150 {
            let four = [
                x.join(format!("f{n}")),
                x.join(format!("f{}", n + 150)),
                y.join(format!("f{n}")),
                y.join(format!("f{}", n + 150)),
            ]
            .map(|path| ino(&path));
            if n == 1 {
                let mut distinct = four.to_vec();
                distinct.sort_unstable();
                distinct.dedup();
                assert!(distinct.len() <= 4, "f1: {four:?}");
                assert!(distinct.contains(&ino(&cut)), "f1: the entry is none of the four");
            } else {
                assert!(four.iter().all(|&i| i == four[0]), "f{n}");
            }
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// T-0175's trial, on this machine: three images of one base, unpacked as they would be
    /// with and without sharing. Prints the disk they take (each inode counted once), the
    /// middle of three unpack times, and the machine's load; fails if the disk falls by less
    /// than a tenth. Pulls from mirror.gcr.io; nothing else is asked.
    #[tokio::test]
    async fn shared_files_measured() {
        if std::env::var_os("KITH_E2E").is_none() {
            eprintln!("skipped: set KITH_E2E=1 to run");
            return;
        }
        let references = [
            "mirror.gcr.io/library/nginx:1.27-alpine",
            "mirror.gcr.io/library/nginx:1.27-alpine-perl",
            "mirror.gcr.io/library/nginx:1.27-alpine-otel",
        ];
        let (dir, _) = sandbox("shared-measured");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let client = oci_client::Client::try_from(oci_client::client::ClientConfig::default()).unwrap();
        let mut images = Vec::new();
        for reference in references {
            store.pull(reference, PullPolicy::Always).await.unwrap();
            let (manifest, _) = client
                .pull_image_manifest(&reference.parse().unwrap(), &RegistryAuth::Anonymous)
                .await
                .unwrap();
            let layers: Vec<(PathBuf, String)> = manifest
                .layers
                .iter()
                .map(|l| {
                    (
                        dir.join("store/blobs/sha256").join(sha256_hex(&l.digest).unwrap()),
                        l.media_type.clone(),
                    )
                })
                .collect();
            images.push(layers);
        }
        let load = || {
            fs::read_to_string("/proc/loadavg")
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        eprintln!(
            "load before: {} ({} cores)",
            load(),
            std::thread::available_parallelism().map_or(0, |n| n.get())
        );
        let mut times: [Vec<Duration>; 2] = [Vec::new(), Vec::new()];
        let mut disk = [0u64; 2];
        // Taken in turns, so a change in the machine's load falls on both alike.
        for round in 0..3 {
            for (shared, time) in times.iter_mut().enumerate() {
                let at = dir.join(format!("run-{round}-{shared}"));
                let index = at.join("shared");
                let started = std::time::Instant::now();
                for (n, layers) in images.iter().enumerate() {
                    let target = at.join(format!("image-{n}"));
                    let staging = at.join(format!("staging-{n}"));
                    unpack_image(
                        layers,
                        &staging,
                        &target,
                        (shared == 1).then_some(&*index),
                        Budget::IMAGE,
                    )
                    .unwrap();
                }
                time.push(started.elapsed());
                let mut seen = std::collections::HashSet::new();
                let mut bytes = 0;
                let mut todo = vec![at.clone()];
                while let Some(path) = todo.pop() {
                    let meta = fs::symlink_metadata(&path).unwrap();
                    if seen.insert((meta.dev(), meta.ino())) {
                        bytes += meta.blocks() * 512;
                    }
                    if meta.is_dir() {
                        todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                    }
                }
                disk[shared] = bytes;
                fs::remove_dir_all(&at).unwrap();
            }
        }
        eprintln!("load after: {}", load());
        for time in &mut times {
            time.sort();
        }
        let (before, after) = (times[0][1], times[1][1]);
        let mb = |bytes: u64| bytes as f64 / 1e6;
        eprintln!(
            "disk: {:.1} MB -> {:.1} MB ({:+.1}%)",
            mb(disk[0]),
            mb(disk[1]),
            100.0 * (disk[1] as f64 / disk[0] as f64 - 1.0)
        );
        eprintln!(
            "unpack, middle of three: {before:?} -> {after:?} ({:+.1}%); all: {:?}",
            100.0 * (after.as_secs_f64() / before.as_secs_f64() - 1.0),
            times
        );
        assert!(disk[1] * 10 <= disk[0] * 9, "the disk fell by less than a tenth");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Stores an image as a pull would: each layer a blob named by its character repeated (as
    /// if fetched a day ago), the image unpacked as `manifest`'s, and `reference` noted as
    /// resolving to it. Its digest.
    fn stored(store: &ImageStore, reference: &str, manifest: char, layers: &[(char, &[E])]) -> String {
        let blobs = store.root.join("blobs/sha256");
        let layers: Vec<(PathBuf, String)> = layers
            .iter()
            .map(|(c, entries)| (layer(&blobs, &c.to_string().repeat(64), entries), TAR.to_string()))
            .collect();
        let (hex, images) = (manifest.to_string().repeat(64), store.root.join("images"));
        let staging = images.join(format!("{hex}.unpacking-test"));
        let index = store.root.join(SHARED);
        unpack_image(&layers, &staging, &images.join(&hex), Some(&index), Budget::IMAGE).unwrap();
        for (blob, _) in &layers {
            written(blob, 86400);
        }
        let digest = format!("sha256:{hex}");
        let note = serde_json::json!({ "digest": digest, "entrypoint": [], "cmd": [], "env": [], "user": null });
        fs::write(store.ref_file(&reference.parse().unwrap()).unwrap(), note.to_string()).unwrap();
        digest
    }

    fn marker(store: &ImageStore, digest: &str) -> PathBuf {
        let hex = sha256_hex(digest).unwrap();
        store.root.join("images").join(hex).join("config.json")
    }

    /// The image `digest` was last used `secs` ago.
    fn aged(store: &ImageStore, digest: &str, secs: u64) {
        written(&marker(store, digest), secs);
    }

    /// The file `path` was last written `secs` ago.
    fn written(path: &Path, secs: u64) {
        let file = File::options().write(true).open(path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(secs))
            .unwrap();
    }

    /// No floor: each image's time is when it was last used.
    const EVER: SystemTime = SystemTime::UNIX_EPOCH;

    fn since(store: &ImageStore, digest: &str) -> SystemTime {
        fs::metadata(marker(store, digest)).unwrap().modified().unwrap()
    }

    fn digests(unused: &[(String, SystemTime)]) -> Vec<&str> {
        unused.iter().map(|(digest, _)| digest.as_str()).collect()
    }

    /// An image nothing uses goes whole: its tree, the layer only it named and the shared file
    /// only it linked. A layer and a shared file another image has stay, and that image whole.
    #[test]
    fn image_removal_takes_an_unused_image_whole_with_what_only_it_named() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-removal");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let common: &[E] = &[E::File("lib", "library")];
        let a = stored(
            &store,
            "a:1",
            'a',
            &[('1', common), ('2', &[E::File("only-a", "mine")])],
        );
        let b = stored(&store, "b:1", 'b', &[('1', common)]);
        let blob = |c: char| store.root.join("blobs/sha256").join(c.to_string().repeat(64));
        let (index, images) = (store.root.join(SHARED), store.root.join("images"));
        assert_eq!(entries(&index).len(), 2);
        aged(&store, &a, 3600);
        assert_eq!(
            digests(&store.unused(&[], EVER).unwrap()),
            [a.as_str(), b.as_str()],
            "oldest first"
        );
        let refs = store.root.join("refs");
        assert_eq!(fs::read_dir(&refs).unwrap().count(), 2);
        let own = fs::metadata(blob('2')).unwrap().blocks() * 512;

        let hour = SystemTime::now() - Duration::from_secs(60);
        let freed = store
            .remove_image(&a, hour)
            .unwrap()
            .expect("an image past its time was kept");
        assert!(freed > own, "{freed} bytes freed, less than its own layer's {own}");
        assert!(!images.join(sha256_hex(&a).unwrap()).exists());
        assert!(
            store.cached(&"a:1".parse().unwrap()).unwrap().is_none(),
            "a start would take what is gone"
        );
        assert_eq!(fs::read_dir(&refs).unwrap().count(), 1, "its note stayed");
        assert_eq!(
            store.noted(&"b:1".parse().unwrap()).unwrap(),
            sha256_hex(&b).ok().map(String::from)
        );
        assert!(!blob('2').exists(), "the layer only it named stayed");
        assert!(blob('1').exists(), "the layer the other image names went");
        assert_eq!(entries(&index).len(), 1, "the shared file only it linked stayed");
        let lib = images.join(sha256_hex(&b).unwrap()).join("rootfs/lib");
        assert_eq!(fs::read_to_string(&lib).unwrap(), "library");
        assert_eq!(links(&lib), 2);
        assert_eq!(digests(&store.unused(&[], EVER).unwrap()), [b.as_str()]);

        let later = SystemTime::now() + Duration::from_secs(60);
        assert!(store.remove_image(&b, later).unwrap().is_some());
        assert!(!blob('1').exists() && entries(&index).is_empty());
        let mut left: Vec<_> = fs::read_dir(&images)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        left.sort();
        assert_eq!(left, [".lock"], "the removal left something in images/");
        assert_eq!(fs::read_dir(&refs).unwrap().count(), 0, "a note stayed");
        assert_eq!(
            store.remove_image(&b, later).unwrap(),
            None,
            "a second removal found something"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Played as kithd's serving part once it is taken: `blobs` and `refs` are its own to write, and root
    /// removes from them. A link there leads root nowhere, and nothing but a note is read as one.
    #[test]
    fn image_removal_follows_no_link_and_reads_no_more_than_a_note() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-links");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let file: &[E] = &[E::File("f", "file")];
        let (a, b) = (
            stored(&store, "a:1", 'a', &[('1', file)]),
            stored(&store, "b:1", 'b', &[('2', file)]),
        );
        let later = SystemTime::now() + Duration::from_secs(60);
        // Files of the node's with the names of layers and of notes, where a link leads.
        let out = dir.join("out");
        fs::create_dir(&out).unwrap();
        let layer = out.join("9".repeat(64));
        fs::write(&layer, "the node's").unwrap();
        fs::write(out.join("note"), format!(r#"{{"digest":"{a}"}}"#)).unwrap();
        let refs = store.root.join("refs");
        // First a note that is a pipe (a read of it would wait), one past any size, and a link to one.
        nix::unistd::mkfifo(&refs.join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        File::create(refs.join("big")).unwrap().set_len(1 << 40).unwrap();
        std::os::unix::fs::symlink(out.join("note"), refs.join("link")).unwrap();
        assert!(store.remove_image(&a, later).unwrap().is_some());
        for name in ["pipe", "big", "link"] {
            assert!(
                fs::symlink_metadata(refs.join(name)).is_ok(),
                "{name} was taken for a note"
            );
        }
        // Then the directories themselves.
        for name in ["refs", "blobs/sha256"] {
            fs::rename(store.root.join(name), dir.join("was")).unwrap();
            fs::remove_dir_all(dir.join("was")).unwrap();
            std::os::unix::fs::symlink(&out, store.root.join(name)).unwrap();
        }
        fs::write(out.join("note"), format!(r#"{{"digest":"{b}"}}"#)).unwrap();
        assert!(store.remove_image(&b, later).unwrap().is_some());
        assert_eq!(store.tidy(Some(later)), 0);
        assert!(layer.exists() && out.join("note").exists(), "removed through a link");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An image a unit's reference resolves to, or a container's bundle names, is in use, and
    /// marked used now; one used since `before` stays, and so does every image while a pull
    /// holds the store. An image of a kithd from before layers were noted goes with no layer.
    #[test]
    fn image_removal_keeps_what_is_in_use_or_within_grace() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-kept");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let file: &[E] = &[E::File("f", "file")];
        let a = stored(&store, "a:1", 'a', &[('1', file)]);
        let b = stored(&store, "b:1", 'b', &[('2', file)]);
        let c = stored(&store, "c:1", 'c', &[('3', file)]);
        for digest in [&a, &b, &c] {
            aged(&store, digest, 86400);
        }
        // c runs, under a tag that names another image since.
        let rootfs = store.root.join("images").join(sha256_hex(&c).unwrap()).join("rootfs");
        fs::create_dir_all(store.root.join("containers/x")).unwrap();
        let bundle = serde_json::json!({ "root": { "path": rootfs } }).to_string();
        fs::write(store.root.join("containers/x/config.json"), bundle).unwrap();
        fs::create_dir_all(store.root.join("containers/half-made")).unwrap();
        let now = SystemTime::now();
        let unused = store.unused(&["b:1".into(), "not a reference!".into()], EVER).unwrap();
        assert_eq!(digests(&unused), [a.as_str()]);
        let minute = now - Duration::from_secs(60);
        assert!(
            since(&store, &b) > minute && since(&store, &c) > minute,
            "in use, not marked used"
        );
        assert!(since(&store, &a) < minute, "unused, marked used");

        assert_eq!(store.remove_image(&b, now - Duration::from_secs(3600)).unwrap(), None);
        assert!(marker(&store, &b).exists(), "an image used within its grace went");
        let pulling = store.images_lock().unwrap();
        pulling.lock_shared().unwrap();
        assert_eq!(store.remove_image(&a, now).unwrap(), None, "removed under a pull");
        assert!(marker(&store, &a).exists());
        drop(pulling);

        // Unpacked by a kithd from before: what layers it was made of is not known.
        let old = "d".repeat(64);
        fs::create_dir_all(store.root.join("images").join(&old).join("rootfs")).unwrap();
        fs::write(store.root.join("images").join(&old).join("config.json"), "{}").unwrap();
        aged(&store, &format!("sha256:{old}"), 3600);
        assert!(store.remove_image(&a, now).unwrap().is_some());
        let blob = |c: char| store.root.join("blobs/sha256").join(c.to_string().repeat(64));
        assert!(
            blob('1').exists(),
            "a layer went that an image of unknown layers may name"
        );
        assert!(store.remove_image(&format!("sha256:{old}"), now).unwrap().is_some());
        // Every image left says its layers: the one none of them names goes with it.
        assert!(!blob('1').exists() && blob('2').exists() && blob('3').exists());
        assert!(store.remove_image("sha256:../../etc", now).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A removal that stops halfway has taken the image out of `images/` first: no start takes
    /// what is left of it, and the next look (`tidy`) removes the rest, not the store's opening.
    #[test]
    fn image_removal_cut_halfway_leaves_no_half_image() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-cut");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let entries: &[E] = &[E::Dir("stuck", 0o755), E::File("stuck/f", "x"), E::File("g", "y")];
        let a = stored(&store, "a:1", 'a', &[('1', entries)]);
        let images = store.root.join("images");
        let stuck = images.join(sha256_hex(&a).unwrap()).join("rootfs/stuck");
        fs::set_permissions(&stuck, fs::Permissions::from_mode(0o500)).unwrap();
        // (Root removes from it all the same: then the removal just ends.)
        let holds = fs::write(stuck.join("probe"), "").is_err();
        let removed = store.remove_image(&a, SystemTime::now() + Duration::from_secs(60));
        let aside: Vec<PathBuf> = fs::read_dir(&images)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|path| path.to_string_lossy().contains(".removing-"))
            .collect();
        assert_eq!(
            (removed.is_err(), aside.len()),
            (holds, usize::from(holds)),
            "{removed:?}"
        );
        assert!(!marker(&store, &a).exists() && !stuck.exists());
        assert!(
            store.cached(&"a:1".parse().unwrap()).unwrap().is_none(),
            "a start would take half an image"
        );
        assert!(store.unused(&[], EVER).unwrap().is_empty());
        for left in &aside {
            fs::set_permissions(left.join("rootfs/stuck"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let store = ImageStore::new(&store.root).unwrap();
        assert!(aside.iter().all(|left| left.exists()), "the start was held removing it");
        // (A look that takes no layer, as with no grace, all the same.)
        store.tidy(None);
        assert!(aside.iter().all(|left| !left.exists()), "the next look left it");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// No image is unused from before the floor (kithd's start: a store from before, or the
    /// time it was down), whenever it was last used; one used since keeps its own time.
    #[test]
    fn image_removal_counts_no_image_unused_from_before_the_floor() {
        let (dir, _) = sandbox("image-floor");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let a = stored(&store, "a:1", 'a', &[('1', &[E::File("f", "file")])]);
        let b = stored(&store, "b:1", 'b', &[('2', &[E::File("f", "file")])]);
        aged(&store, &a, 30 * 86400);
        aged(&store, &b, 60);
        let start = SystemTime::now() - Duration::from_secs(3600);
        let unused = store.unused(&[], start).unwrap();
        assert_eq!(digests(&unused), [a.as_str(), b.as_str()]);
        assert_eq!(unused[0].1, start, "unused since it was unpacked, a month ago");
        assert_eq!(unused[1].1, since(&store, &b), "used since the start, not by its time");
        assert!(since(&store, &a) < start, "a look marked it used");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The layers no image names go at each look (an image from before layers were noted, a
    /// removal cut between its rename and its layers), once as old as an image must be to go,
    /// but not while an image of unknown layers is here, nor under a pull, nor with no grace;
    /// nor one a pull cut short fetched lately, nor what is not a layer, nor the cluster's own
    /// blobs beside the store, which the node's registry serves its Images from.
    #[test]
    fn image_removal_takes_the_layers_no_image_names() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-unnamed");
        let store = ImageStore::new(dir.join("state/runtime")).unwrap();
        let a = stored(&store, "a:1", 'a', &[('1', &[E::File("f", "file")])]);
        let blobs = store.root.join("blobs/sha256");
        let blob = |c: char| blobs.join(c.to_string().repeat(64));
        fs::write(blob('9'), "a layer of a removal cut short").unwrap();
        written(&blob('9'), 3600);
        fs::write(blob('7'), "a layer of a pull cut short").unwrap();
        let cut = Some(SystemTime::now() - Duration::from_secs(120));
        let partial = blobs.join(format!("{}.partial-1", "8".repeat(64)));
        fs::write(&partial, "a pull's").unwrap();
        // `<state>/blobs`: the Blobs the node's registry serves.
        let cluster = dir.join("state/blobs");
        fs::create_dir_all(&cluster).unwrap();
        fs::write(cluster.join("9".repeat(62)), "an Image's layer").unwrap();
        fs::write(dir.join("state/blobs").join("9".repeat(64)), "named like a layer").unwrap();

        let old = store.root.join("images").join("d".repeat(64));
        fs::create_dir_all(old.join("rootfs")).unwrap();
        fs::write(old.join("config.json"), "{}").unwrap();
        assert_eq!(store.tidy(cut), 0);
        assert!(blob('9').exists(), "went while an image of unknown layers is here");
        fs::remove_dir_all(&old).unwrap();

        let pulling = store.images_lock().unwrap();
        pulling.lock_shared().unwrap();
        assert_eq!(store.tidy(cut), 0);
        assert!(blob('9').exists(), "went under a pull");
        drop(pulling);
        assert_eq!(store.tidy(None), 0);
        assert!(blob('9').exists(), "went with no grace");

        assert!(store.tidy(cut) > 0);
        assert!(!blob('9').exists(), "a layer no image names stayed");
        assert!(blob('7').exists(), "a layer fetched lately went");
        assert!(blob('1').exists() && marker(&store, &a).exists());
        assert!(partial.exists());
        assert_eq!(
            fs::read_dir(&cluster).unwrap().count(),
            2,
            "the cluster's blobs were touched"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A pull answered from the store marks the image used; an image removed is pulled again
    /// in full, its layer fetched and unpacked anew.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // (a test on one thread: nothing else waits on it but forks)
    async fn image_removal_an_image_removed_is_pulled_again() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-pulled-again");
        let registry = Registry::start(false);
        let digest = registry.publish("1", "/bin/one");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let first = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        aged(&store, &digest, 3600);
        let cached = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        assert!(cached.from_cache);
        let minute = SystemTime::now() - Duration::from_secs(60);
        assert!(
            since(&store, &digest) > minute,
            "a pull from the store did not mark it used"
        );
        aged(&store, &digest, 3600);
        for blob in fs::read_dir(store.root.join("blobs/sha256")).unwrap() {
            written(&blob.unwrap().path(), 3600);
        }
        assert!(store.remove_image(&digest, minute).unwrap().is_some());
        assert!(!first.rootfs.exists());
        let again = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        assert!(!again.from_cache);
        assert_eq!(again.downloaded, 1, "its layer was not fetched again");
        assert_eq!(fs::read_to_string(again.rootfs.join("bin/hello")).unwrap(), "hello");
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A registry on 127.0.0.1 that answers each connection on a thread of its own, so layers can
    /// be asked for side by side. A blob is held `delay` before it is sent; `peak` is the most
    /// held at once.
    /// What a path of the registry answers: how long to hold it, and its body.
    type Served = Arc<Mutex<std::collections::HashMap<String, (Duration, Vec<u8>)>>>;

    struct Layers {
        port: u16,
        files: Served,
        live: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        blobs: Arc<AtomicUsize>,
        stop: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Layers {
        fn start() -> Layers {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let me = Layers {
                port: listener.local_addr().unwrap().port(),
                files: Arc::default(),
                live: Arc::default(),
                peak: Arc::default(),
                blobs: Arc::default(),
                stop: Arc::default(),
            };
            let (files, live, peak, blobs, stop) = (
                me.files.clone(),
                me.live.clone(),
                me.peak.clone(),
                me.blobs.clone(),
                me.stop.clone(),
            );
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let Ok((mut tcp, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                    let (files, live, peak, blobs) = (files.clone(), live.clone(), peak.clone(), blobs.clone());
                    std::thread::spawn(move || {
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                            match tcp.read(&mut byte) {
                                Ok(1) => head.push(byte[0]),
                                _ => return,
                            }
                        }
                        let head = String::from_utf8_lossy(&head).into_owned();
                        let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                        let found = files.lock().unwrap().get(&path).cloned();
                        let (status, delay, body) = match (path.as_str(), found) {
                            ("/v2/", _) => ("200 OK", Duration::ZERO, b"{}".to_vec()),
                            (_, Some((delay, body))) => ("200 OK", delay, body),
                            _ => ("404 Not Found", Duration::ZERO, b"{}".to_vec()),
                        };
                        let blob = path.contains("/blobs/") && !delay.is_zero();
                        if blob {
                            blobs.fetch_add(1, Ordering::SeqCst);
                            peak.fetch_max(live.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                            std::thread::sleep(delay);
                            live.fetch_sub(1, Ordering::SeqCst);
                        }
                        let reply = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nDocker-Content-Digest: {}\r\nConnection: close\r\n\r\n",
                            body.len(),
                            sha(&body)
                        );
                        let _ = tcp.write_all(reply.as_bytes());
                        let _ = tcp.write_all(&body);
                    });
                }
            });
            me
        }

        /// Publishes `team/hello:tag` of `layers` (each a body and how long its blob is held); a
        /// layer named in `corrupt` is served as other bytes of its length.
        fn publish(&self, tag: &str, layers: &[(&[u8], u64)], corrupt: &[usize]) {
            let mut files = self.files.lock().unwrap();
            let mut put = |name: String, delay: u64, body: Vec<u8>| {
                files.insert(format!("/v2/team/hello/{name}"), (Duration::from_millis(delay), body));
            };
            let config =
                br#"{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[]}}"#;
            put(format!("blobs/{}", sha(config)), 0, config.to_vec());
            let mut described = Vec::new();
            for (at, (body, delay)) in layers.iter().enumerate() {
                let sent = if corrupt.contains(&at) {
                    vec![b'x'; body.len()]
                } else {
                    body.to_vec()
                };
                put(format!("blobs/{}", sha(body)), *delay, sent);
                described.push(format!(
                    r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{}","size":{}}}"#,
                    sha(body),
                    body.len()
                ));
            }
            let manifest = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{}]}}"#,
                sha(config),
                config.len(),
                described.join(",")
            );
            put(format!("manifests/{tag}"), 0, manifest.into_bytes());
        }
    }

    impl Drop for Layers {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    /// What unpacks in these tests: the layer files read in order into `seen`, and an image made empty.
    fn unpacking(
        store: &ImageStore,
        seen: &Arc<Mutex<Vec<Vec<u8>>>>,
    ) -> impl Fn(String, String, Vec<File>) -> Unpacking {
        let (root, seen) = (store.root.clone(), seen.clone());
        move |digest, _, files| {
            for mut file in files {
                let mut body = Vec::new();
                file.read_to_end(&mut body).unwrap();
                seen.lock().unwrap().push(body);
            }
            let dir = root.join("images").join(sha256_hex(&digest).unwrap());
            fs::create_dir_all(dir.join("rootfs")).unwrap();
            fs::write(dir.join("config.json"), "{}").unwrap();
            Box::pin(async { Ok(()) })
        }
    }

    /// Layers are fetched side by side, four at most, and unpacked in the image's order.
    #[tokio::test]
    async fn pull_layers_parallel_four_at_once_and_unpacked_in_order() {
        let (dir, _) = sandbox("pull-layers-parallel");
        let registry = Layers::start();
        let bodies: Vec<Vec<u8>> = (0..6).map(|n| format!("layer number {n}").into_bytes()).collect();
        let layers: Vec<(&[u8], u64)> = bodies.iter().map(|b| (b.as_slice(), 300)).collect();
        registry.publish("1", &layers, &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let seen = Arc::default();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let image = store
            .pull_with(&reference, PullPolicy::Always, &[], &unpacking(&store, &seen))
            .await
            .unwrap();
        assert_eq!(image.downloaded, 6);
        // The layers were in flight side by side: the peak is the proof, not how long the pull took.
        assert_eq!(registry.peak.load(Ordering::SeqCst), LAYERS_AT_ONCE, "layers at once");
        assert_eq!(*seen.lock().unwrap(), bodies, "unpacked out of order");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer that fails stops the others, and no layer is stored half: the one that failed, and
    /// those still arriving, leave no file; those that were not begun are not asked for.
    #[tokio::test]
    async fn pull_layers_parallel_a_failed_layer_stops_the_rest_and_leaves_no_partial() {
        let (dir, _) = sandbox("pull-layers-failed");
        let registry = Layers::start();
        let bodies: Vec<Vec<u8>> = (0..6).map(|n| format!("layer number {n}").into_bytes()).collect();
        // The second is bad once it arrives (at 100 ms); the rest are still arriving then (at 3 s).
        let layers: Vec<(&[u8], u64)> = bodies
            .iter()
            .enumerate()
            .map(|(at, b)| (b.as_slice(), if at == 1 { 100 } else { 3000 }))
            .collect();
        registry.publish("1", &layers, &[1]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let seen = Arc::default();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let started = std::time::Instant::now();
        let failed = store
            .pull_with(&reference, PullPolicy::Always, &[], &unpacking(&store, &seen))
            .await;
        assert!(failed.is_err(), "a corrupt layer was taken");
        assert!(started.elapsed() < Duration::from_millis(2500), "waited for the rest");
        assert!(seen.lock().unwrap().is_empty(), "unpacked");
        let left: Vec<_> = fs::read_dir(dir.join("store/blobs/sha256")).unwrap().collect();
        assert!(left.is_empty(), "files left: {left:?}");
        assert!(
            registry.blobs.load(Ordering::SeqCst) <= LAYERS_AT_ONCE,
            "layers past the four were asked for"
        );
        assert!(
            store.pull_progress(&reference).is_none(),
            "a failed pull is still listed"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// While layers are fetched the pull says how many of them and how many bytes are done, those
    /// the store had already counted from the start; when it ends, it says nothing.
    #[tokio::test]
    async fn pull_progress_says_layers_and_bytes_while_it_fetches() {
        let (dir, _) = sandbox("pull-progress");
        let registry = Layers::start();
        let (a, b, c, d): (&[u8], &[u8], &[u8], &[u8]) = (b"aaaaaaaaaa", b"bbbbbbbbbbbb", b"cccc", b"dddddd");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let seen = Arc::default();
        let (first, second) = (
            format!("127.0.0.1:{}/team/hello:1", registry.port),
            format!("127.0.0.1:{}/team/hello:2", registry.port),
        );
        registry.publish("1", &[(a, 10), (b, 10)], &[]);
        registry.publish("2", &[(a, 10), (b, 10), (c, 200), (d, 400)], &[]);
        assert!(store.pull_progress(&first).is_none(), "no pull yet");
        store
            .pull_with(&first, PullPolicy::Always, &[], &unpacking(&store, &seen))
            .await
            .unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        let unpack = unpacking(&store, &seen);
        let (image, said) = tokio::join!(
            async {
                let image = store.pull_with(&second, PullPolicy::Always, &[], &unpack).await;
                done.store(true, Ordering::SeqCst);
                image
            },
            async {
                let mut said = Vec::new();
                while !done.load(Ordering::SeqCst) {
                    said.extend(store.pull_progress(&second));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                said
            }
        );
        assert_eq!(image.unwrap().downloaded, 2);
        let total = (a.len() + b.len() + c.len() + d.len()) as u64;
        let (first_said, last_said) = (said.first().unwrap(), said.last().unwrap());
        assert_eq!((first_said.layers, first_said.layers_total), (2, 4), "{said:?}");
        assert_eq!(first_said.bytes_total, total);
        assert!(
            first_said.bytes >= (a.len() + b.len()) as u64,
            "stored layers were not counted: {said:?}"
        );
        assert!(
            said.iter().any(|p| p.layers == 3 && p.bytes == total - d.len() as u64),
            "{said:?}"
        );
        // The last look may come just before the last layer is renamed into place.
        assert!(
            last_said.layers >= 3 && last_said.bytes >= total - d.len() as u64,
            "{said:?}"
        );
        assert!(
            said.iter().all(|p| p.layers_total == 4 && p.bytes_total == total),
            "{said:?}"
        );
        assert!(
            said.windows(2)
                .all(|w| w[0].layers <= w[1].layers && w[0].bytes <= w[1].bytes),
            "{said:?}"
        );
        assert!(store.pull_progress(&second).is_none(), "an ended pull is still listed");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A digest an image lists twice is not counted done before it is fetched: its two entries
    /// count together once it is stored.
    #[tokio::test]
    async fn pull_progress_a_digest_listed_twice_is_done_when_stored() {
        let (dir, _) = sandbox("pull-progress-twice");
        let registry = Layers::start();
        let (a, c): (&[u8], &[u8]) = (b"aaaaaaaaaa", b"cccccccccccc");
        registry.publish("3", &[(a, 300), (a, 300), (c, 700)], &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let seen = Arc::default();
        let reference = format!("127.0.0.1:{}/team/hello:3", registry.port);
        let done = std::sync::atomic::AtomicBool::new(false);
        let unpack = unpacking(&store, &seen);
        let (image, said) = tokio::join!(
            async {
                let image = store.pull_with(&reference, PullPolicy::Always, &[], &unpack).await;
                done.store(true, Ordering::SeqCst);
                image
            },
            async {
                let mut said = Vec::new();
                while !done.load(Ordering::SeqCst) {
                    said.extend(store.pull_progress(&reference));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                said
            }
        );
        assert_eq!(image.unwrap().downloaded, 2);
        let first = said.first().unwrap();
        assert_eq!((first.layers, first.layers_total), (0, 3), "{said:?}");
        assert!(first.bytes < 2 * a.len() as u64, "{said:?}");
        assert!(said.iter().all(|p| p.layers != 1), "{said:?}");
        assert!(said.iter().any(|p| p.layers == 2), "{said:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The index lock, likewise: a sweep after an unpack is not held up by a forked child.
    #[test]
    fn index_lock_a_forked_child_does_not_keep_it_held() {
        let (dir, _) = sandbox("index-lock-forked");
        let index = dir.join("index");
        let held = lock(&index).unwrap();
        let mut sleep = std::process::Command::new("sleep");
        sleep
            .arg("30")
            .stdin(std::process::Stdio::from(held.try_clone().unwrap()));
        let (mut child, _awaited) = crate::spawn_awaited(|| sleep.spawn(), |child| Some(child.id())).unwrap();
        drop(sleep);
        drop(held);
        let again = File::open(index.join(".lock")).unwrap();
        let got = again.try_lock();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(got.is_ok(), "the index lock stayed held by the child's copy");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A child forked while the lock is held keeps a copy of its descriptor (here as its
    /// stdin); the lock belongs to the open file, so releasing it must not wait for that copy
    /// to close, or a removal started right after is told "busy" for nothing.
    #[test]
    fn image_lock_a_forked_child_does_not_keep_it_held() {
        let (dir, _) = sandbox("image-lock-forked");
        let store = ImageStore::new(dir.join("store")).unwrap();
        for shared in [false, true] {
            let held = store.images_lock().unwrap();
            if shared {
                held.lock_shared().unwrap();
            } else {
                held.lock().unwrap();
            }
            let mut sleep = std::process::Command::new("sleep");
            sleep
                .arg("30")
                .stdin(std::process::Stdio::from(held.try_clone().unwrap()));
            let (mut child, _awaited) = crate::spawn_awaited(|| sleep.spawn(), |child| Some(child.id())).unwrap();
            drop(sleep);
            drop(held);
            let again = store.images_lock().unwrap();
            let got = again.try_lock();
            child.kill().unwrap();
            child.wait().unwrap();
            assert!(
                got.is_ok(),
                "the lock stayed held by the child's copy (shared: {shared})"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
