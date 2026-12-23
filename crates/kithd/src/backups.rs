//! Backups: a Volume's directory as an archive, kept somewhere else, every so often.
//!
//! POST /v1/backups/NS/NAME/restore[?at=SECONDS]   the backup back into its (empty) volume
//!
//! A `Backup` names a Volume, how often (`every: 24h`) and how many to keep. The node the
//! volume is on makes a tar of its directory when one is due and keeps it as a blob (so
//! other nodes hold it too: [`crate::blobs`]), or sends it to the S3 bucket the Backup
//! names. `status.backups` lists them, oldest first: `{at, size, blob | object}`, and `since` for
//! one that holds only what changed since the whole one made at that time, `encrypted: true` for one
//! made with a passphrase. What is in those files is `backups/file.rs`'s to say.
//!
//! The archive is of the directory as it is while it is read: what a crash at that moment
//! would have left. (A snapshot first needs a filesystem that has them.)

use crate::Shared;
use crate::access::Caller;
use crate::api::{ApiError, permit};
use crate::blobs::Incoming;
use crate::volumes::Dir;
use axum::Json;
use axum::extract::{Extension, Path as UrlPath, Query, State};
use futures_util::StreamExt;
use kith_api::kinds::{BACKUP_MIN_EVERY, BackupSpec, S3, SecretSpec, Verb, every};
use kith_api::store::{Error, Store};
use kith_store::Command;
use serde_json::{Value, json};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

mod file;

/// How often a node looks for a backup that is due.
const ROUND: Duration = Duration::from_secs(10);
/// How many are kept, when the Backup does not say.
const KEEP: usize = 7;
/// A backup that failed is tried again after this long, or after `every` if that is less.
const AGAIN: u64 = 600;
/// A backup refused for the size of its archive is tried again after `every`, or after this long
/// when it has none: the archive is read and hashed whole each time, so it is not made often.
const OVERSIZE: u64 = 6 * 3600;
/// A bucket that says nothing for this long is given up on.
const QUIET: Duration = Duration::from_secs(60);

/// A backup to make now.
#[derive(Debug)]
struct Job {
    key: String,
    namespace: String,
    name: String,
    dir: Dir,
    spec: BackupSpec,
    /// Those there are, oldest first.
    backups: Vec<Value>,
    /// Whether the last try was refused for the size of its archive (what its status says).
    oversize: bool,
}

/// A new Backup starts with one copy. After a gap, make at most one
/// catch-up copy. Bound the search even after a long shutdown.
fn scheduled(text: &str, since: u64, now: u64) -> bool {
    if since / 60 >= now / 60 {
        return false;
    }
    let Ok(schedule) = kith_api::cron::Schedule::parse(text) else {
        return false;
    };
    let start = (since / 60 + 1).max((now / 60).saturating_sub(8 * 1440));
    (start..=now / 60).rev().any(|minute| schedule.due(minute * 60))
}

/// The Backups of volumes on `me` that are due between the two instants of `since` and are not made, for
/// `why`: each with the fields that say so, as a try that failed.
pub fn undone(store: &Store, me: &str, since: (u64, u64), why: &str) -> Vec<(String, Value)> {
    let (checked, now) = since;
    let said = |job: Job| (job.key, refused_fields(why, false, now, job.oversize));
    due_after(store, me, checked, now).into_iter().map(said).collect()
}

/// The Backups of volumes on `me` that are due at `now`.
fn due_after(store: &Store, me: &str, checked: u64, now: u64) -> Vec<Job> {
    let job = |backup: &kith_api::Resource| {
        let spec: BackupSpec = serde_json::from_value(backup.spec.clone()).ok()?;
        let namespace = backup.metadata.namespace.clone().unwrap_or_else(|| "default".into());
        let status = backup.status.as_ref().unwrap_or(&Value::Null);
        let backups = status["backups"].as_array();
        let last = backups
            .and_then(|entries| entries.last())
            .and_then(|last| last["at"].as_u64());
        // (A newest copy whose Blob is gone is made again, as images are: at once, unless a try
        // failed in the last AGAIN.)
        // (Nor can one be restored when the whole copy it was made against is gone.)
        let gone = backups.is_some_and(|entries| {
            let last = entries.last();
            last.is_some_and(|last| !can_restore(store, &namespace, entries, last))
        });
        let tried = status["tried"].as_u64();
        let oversize = status["oversize"] == true;
        let since = tried.max(last);
        let requested = status["asked"]
            .as_u64()
            .is_some_and(|asked| Some(asked) > since && asked <= now);
        // Apply the same minimum to an older stored interval, including retries of large archives.
        let wait = spec
            .every
            .as_deref()
            .and_then(every)
            .map(|wait| wait.max(BACKUP_MIN_EVERY));
        // (The wait after a try that failed, for both reasons it is due: again in AGAIN, or sooner by
        // `every`. One refused for its size waits `every`, or OVERSIZE: its archive is made whole.)
        let again = if oversize {
            wait.unwrap_or(OVERSIZE)
        } else {
            wait.unwrap_or(AGAIN).min(AGAIN)
        };
        let ready = requested
            || (gone && tried.is_none_or(|tried| now.saturating_sub(tried) >= again))
            || since.is_none_or(|since| {
                if tried > last {
                    now.saturating_sub(since) >= again
                } else if let Some(wait) = wait {
                    now.saturating_sub(since) >= wait
                } else {
                    // (Whole minutes, so that an hourly schedule stays hourly. An instant the minimum
                    // holds back is not lost: rounds before it has passed do not move `checked` past
                    // it, so it is scanned from the last copy once the minimum has passed.)
                    let minutes = (now / 60).saturating_sub(since / 60);
                    let from = if checked.saturating_sub(since) >= BACKUP_MIN_EVERY {
                        checked
                    } else {
                        since
                    };
                    minutes >= BACKUP_MIN_EVERY / 60
                        && spec.schedule.as_deref().is_some_and(|text| scheduled(text, from, now))
                }
            });
        if !ready {
            return None;
        }
        let dir = crate::volumes::dir(store, &namespace, &spec.volume).filter(|dir| dir.node == me)?;
        Some(Job {
            key: backup.key(),
            namespace,
            name: backup.metadata.name.clone(),
            dir,
            spec,
            backups: backups.cloned().unwrap_or_default(),
            oversize: status["oversize"] == true,
        })
    };
    store.list(Some("Backup")).filter_map(job).collect()
}

/// `backups` with `new` at its end and no more than `keep` of them: (kept, let go). One let
/// go whose blob a kept one has too (nothing changed between them) is not in the second. A whole
/// copy that a kept one was made against stays, however many that makes.
fn kept(mut backups: Vec<Value>, new: Value, keep: usize) -> (Vec<Value>, Vec<Value>) {
    backups.push(new);
    let over = backups.len().saturating_sub(keep.max(1));
    let last = backups.split_off(over);
    let wanted = |old: &Value| {
        let mut since = last.iter().filter_map(made_since);
        since.any(|at| old["at"].as_u64() == Some(at))
    };
    let (mut kept, mut gone): (Vec<_>, Vec<_>) = backups.into_iter().partition(wanted);
    kept.extend(last);
    gone.retain(|old| !held(&kept, old));
    (kept, gone)
}

/// Whether one of `kept` is the same Blob as `old`.
fn held(kept: &[Value], old: &Value) -> bool {
    !old["blob"].is_null() && kept.iter().any(|kept| kept["blob"] == old["blob"])
}

/// When the whole copy was made that the entry `backup` holds the changes since; none if it is whole.
fn made_since(backup: &Value) -> Option<u64> {
    backup["since"].as_u64()
}

/// Whether what the entry `backup` of `backups` needs for a restore is there, as far as the store
/// knows: its Blob, and that of the whole copy it was made against. (What is in a bucket is not known.)
fn can_restore(store: &Store, namespace: &str, backups: &[Value], backup: &Value) -> bool {
    let there = |entry: &Value| {
        let blob = entry["blob"].as_str();
        blob.is_none_or(|blob| store.get(&format!("Blob/{namespace}/{blob}")).is_some())
    };
    let whole = |at: u64| backups.iter().find(|entry| entry["at"].as_u64() == Some(at));
    there(backup) && made_since(backup).is_none_or(|at| whole(at).is_some_and(there))
}

/// `dir` as a tar in the blob store at `blobs`: the blob's name and size.
///
/// Whatever runs in the volume can change it while it is read, so nothing in it is reached
/// by a path the volume could turn elsewhere: every directory is held open and its entries
/// are opened from that handle, never through a link. A link is kept as the link it is
/// (what it points at is not this volume's to read); an entry that became a link while it
/// was looked at is left out. Entries go in by name, so the same files make the same blob.
pub(crate) fn archive(dir: &Path, blobs: &Path) -> Result<(String, u64), String> {
    let failed = |e: std::io::Error| format!("archiving {}: {e}", dir.display());
    let packed = Incoming::new(blobs).and_then(|blob| stream(dir, blob));
    packed.map_err(failed)?.keep(None)
}

/// `dir` as a tar written to `out`, as [`archive`] says: what it was written to, once all
/// of it is. Every file is in it at its full length: an image's layer, a download and a
/// replica's copy are read by others, an older kithd among them.
pub(crate) fn stream<W: std::io::Write>(dir: &Path, out: W) -> std::io::Result<W> {
    stream_as(dir, out, false)
}

/// [`stream`], where `sparse` says that a file with holes goes in as a GNU sparse entry: its
/// data, and a map of where it goes. The holes are not read, sent or kept.
fn stream_as<W: std::io::Write>(dir: &Path, out: W, sparse: bool) -> std::io::Result<W> {
    let mut tar = tar::Builder::new(out);
    let root = std::fs::File::open(dir)?;
    let mut header = tar::Header::new_gnu();
    header.set_metadata(&root.metadata()?);
    tar.append_data(&mut header, ".", std::io::empty())?;
    pack(&mut tar, &root, Path::new("."), sparse)?;
    tar.into_inner()
}

/// `name` in the directory `dir` is open at, as a path through that handle.
pub(crate) fn within(dir: &std::fs::File, name: &std::ffi::OsStr) -> PathBuf {
    use std::os::fd::AsRawFd;
    Path::new("/proc/self/fd").join(dir.as_raw_fd().to_string()).join(name)
}

/// Open `name` in `dir`: not if it is a link, and without waiting on a pipe put there.
pub(crate) fn open_in(dir: &std::fs::File, name: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
    use nix::fcntl::OFlag;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY;
    let mut open = std::fs::OpenOptions::new();
    open.read(true).custom_flags(flags.bits()).open(within(dir, name))
}

/// How many directories deep an archive goes.
// ponytail: a directory inside another is a call inside another and one more open file,
// and a volume's own program can nest them without end (a held directory has no longest
// path), so the walk stops here and the archive fails with these words. Walk with a list
// of its own instead if a real volume is ever deeper.
pub(crate) const DEEPEST: usize = 128;

/// Every entry of the directory `dir` is open at into `tar`, under `at`.
fn pack<W: std::io::Write>(
    tar: &mut tar::Builder<W>,
    dir: &std::fs::File,
    at: &Path,
    sparse: bool,
) -> std::io::Result<()> {
    // (As an unpack counts: `.` is no directory down, so what a restore takes is packed again.)
    let down = at
        .components()
        .filter(|part| matches!(part, std::path::Component::Normal(_)));
    if down.count() > DEEPEST {
        let said = format!("{} is more than {DEEPEST} directories deep", at.display());
        return Err(std::io::Error::other(said));
    }
    let listed = std::fs::read_dir(within(dir, ".".as_ref()))?;
    let mut names = listed
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    for name in names {
        // (One that is gone since it was listed is no part of the archive.)
        if let Ok(seen) = std::fs::symlink_metadata(within(dir, &name)) {
            put(tar, dir, &name, &at.join(&name), &seen, sparse)?;
        }
    }
    Ok(())
}

/// What opening an entry says when it is no longer the file or directory it was: a link
/// now, gone, or a socket.
const SWAPPED: [nix::errno::Errno; 3] = [
    nix::errno::Errno::ELOOP,
    nix::errno::Errno::ENOENT,
    nix::errno::Errno::ENXIO,
];

/// `name` in `dir` into `tar` as `path`. `seen` is what it looked like a moment ago, and
/// decides only how it is opened: what is written is what was opened.
fn put<W: std::io::Write>(
    tar: &mut tar::Builder<W>,
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    path: &Path,
    seen: &std::fs::Metadata,
    sparse: bool,
) -> std::io::Result<()> {
    let mut header = tar::Header::new_gnu();
    if seen.file_type().is_symlink() {
        if let Ok(to) = std::fs::read_link(within(dir, name)) {
            header.set_metadata(seen);
            tar.append_link(&mut header, path, to)?;
        }
    } else if seen.is_dir() || seen.is_file() {
        // (A link put there since, or gone since: nothing of it goes in. Anything else
        // that keeps a file from being read is an archive that was not made.)
        let file = match open_in(dir, name) {
            Ok(file) => file,
            Err(e) if SWAPPED.iter().any(|gone| e.raw_os_error() == Some(*gone as i32)) => return Ok(()),
            Err(e) => return Err(std::io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        };
        let found = file.metadata()?;
        header.set_metadata(&found);
        if found.is_dir() {
            tar.append_data(&mut header, path, std::io::empty())?;
            pack(tar, &file, path, sparse)?;
        } else if found.is_file()
            && sparse
            && let Some(runs) = data_runs(&file, &found)
        {
            let maps = sparse_header(&mut header, &runs, found.len())?;
            let data = std::io::Read::chain(&maps[..], Runs::new(file, runs));
            tar.append_data(&mut header, path, data)?;
        } else if found.is_file() {
            // (As long as it was a moment ago, whether it grows or is cut short meanwhile:
            // an entry of another length than its header says breaks every entry after it.)
            let whole = std::io::Read::chain(file, std::io::repeat(0));
            tar.append_data(&mut header, path, std::io::Read::take(whole, found.len()))?;
        }
    }
    // (Pipes, sockets and devices are no part of an archive, and are never opened.)
    Ok(())
}

/// The most runs of data a sparse entry's map lists. The maps are part of the entry's headers,
/// and [`Metered`] reads no more than [`HEADERS`] of those: 21 runs in 512 bytes.
const RUNS: usize = 10_000;

/// Where `file` has data, as (offset, length) in order; none when it has no hole. The holes
/// between more than [`RUNS`] runs are read as data, the smallest first.
fn data_runs(file: &std::fs::File, found: &std::fs::Metadata) -> Option<Vec<(u64, u64)>> {
    use rustix::fs::{SeekFrom, seek};
    use std::os::unix::fs::MetadataExt;
    let len = found.len();
    // (Nearly every file: all of it takes room on the disk.)
    if found.blocks().saturating_mul(512) >= len {
        return None;
    }
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut at = 0;
    while at < len {
        let start = match seek(file, SeekFrom::Data(at)) {
            Ok(start) => start,
            Err(rustix::io::Errno::NXIO) => break,
            // (A filesystem that cannot say: read whole.)
            Err(_) => return None,
        };
        let end = seek(file, SeekFrom::Hole(start)).ok()?;
        if start < at || end <= start {
            return None;
        }
        // (A tar is in blocks of 512 bytes, so each run is, but one that ends where the file does.)
        let (from, to) = (start / 512 * 512, end.next_multiple_of(512).min(len));
        match runs.last_mut() {
            Some(last) if from <= last.0 + last.1 => last.1 = to.max(last.0 + last.1) - last.0,
            _ if from < to => runs.push((from, to - from)),
            _ => {}
        }
        at = end;
    }
    let mut small = BLOCK;
    while runs.len() > RUNS {
        small *= 2;
        runs = runs.into_iter().fold(Vec::new(), |mut kept: Vec<(u64, u64)>, run| {
            match kept.last_mut() {
                Some(last) if run.0 - (last.0 + last.1) < small => last.1 = run.0 + run.1 - last.0,
                _ => kept.push(run),
            }
            kept
        });
    }
    (runs.iter().map(|run| run.1).sum::<u64>() < len).then_some(runs)
}

/// `header` made that of a GNU sparse entry `len` bytes long with data at `runs`: the maps that
/// go after it, for the runs it has no room for.
fn sparse_header(header: &mut tar::Header, runs: &[(u64, u64)], len: u64) -> std::io::Result<Vec<u8>> {
    let mut listed = runs.to_vec();
    // (A hole at the end is said by an empty run there, as GNU tar says it.)
    if listed.last().is_none_or(|last| last.0 + last.1 < len) {
        listed.push((len, 0));
    }
    let write = |slots: &mut [tar::GnuSparseHeader], runs: &[(u64, u64)]| {
        for (slot, run) in slots.iter_mut().zip(runs) {
            slot.set_offset(run.0);
            slot.set_length(run.1);
        }
    };
    header.set_entry_type(tar::EntryType::GNUSparse);
    header.set_size(runs.iter().map(|run| run.1).sum());
    let gnu = header
        .as_gnu_mut()
        .ok_or_else(|| std::io::Error::other("no GNU header"))?;
    gnu.set_real_size(len);
    let (first, rest) = listed.split_at(listed.len().min(gnu.sparse.len()));
    write(&mut gnu.sparse, first);
    gnu.set_is_extended(!rest.is_empty());
    let (mut maps, last) = (Vec::new(), rest.len().div_ceil(21));
    for (at, runs) in rest.chunks(21).enumerate() {
        let mut map = tar::GnuExtSparseHeader::new();
        write(map.sparse_mut(), runs);
        map.set_is_extended(at + 1 < last);
        maps.extend_from_slice(map.as_bytes());
    }
    Ok(maps)
}

/// The data of `file` at `runs`, one after the other. It is as long as the runs say, whatever
/// becomes of the file meanwhile: what is not there any more reads as zeros.
struct Runs {
    file: std::fs::File,
    runs: std::vec::IntoIter<(u64, u64)>,
    /// What is left of the run being read.
    now: (u64, u64),
}

impl Runs {
    fn new(file: std::fs::File, runs: Vec<(u64, u64)>) -> Self {
        Self {
            file,
            runs: runs.into_iter(),
            now: (0, 0),
        }
    }
}

impl std::io::Read for Runs {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.now.1 == 0 {
            match self.runs.next() {
                Some(run) => self.now = run,
                None => return Ok(0),
            }
        }
        let want = usize::try_from(self.now.1).unwrap_or(usize::MAX).min(buf.len());
        let mut got = std::os::unix::fs::FileExt::read_at(&self.file, &mut buf[..want], self.now.0)?;
        if got == 0 {
            buf[..want].fill(0);
            got = want;
        }
        self.now = (self.now.0 + got as u64, self.now.1 - got as u64);
        Ok(got)
    }
}

/// What a Volume that says its size may be sent, as an archive: the size, doubled (a tar
/// spends 512 bytes on a header and pads each file to 512) and a megabyte. What the archive
/// unpacks to is counted by [`unpack_beside`], which is what fills the disk: this stops a
/// download that never ends. (No size: no end.)
pub(crate) fn download_cap(size: u64) -> u64 {
    size.saturating_mul(2).saturating_add(1 << 20)
}

/// What `answer` sends into `incoming`, as long as it is no more than `most` bytes: more
/// is an error, said before a byte is taken when the length is said, and as soon as the
/// last byte that may come has.
pub(crate) async fn receive(
    answer: &mut reqwest::Response,
    incoming: &mut Incoming,
    quiet: Duration,
    most: u64,
) -> Result<(), String> {
    let over = || format!("it sends more than {most} bytes, more than the Volume may hold");
    if answer.content_length().is_some_and(|length| length > most) {
        return Err(over());
    }
    let mut got = 0u64;
    loop {
        let chunk = tokio::time::timeout(quiet, answer.chunk()).await;
        let chunk = chunk.map_err(|_| format!("nothing came for {} s", quiet.as_secs()))?;
        let Some(chunk) = chunk.map_err(|e| e.to_string())? else {
            return Ok(());
        };
        got += chunk.len() as u64;
        if got > most {
            return Err(over());
        }
        incoming.write(&chunk).map_err(|e| e.to_string())?;
    }
}

/// A volume replacement works beside the volume. Hold its parent through unpack, cleanup,
/// installation and rollback. Only single names are passed to mkdirat and renameat.
pub(crate) struct Destination {
    parent: std::os::fd::OwnedFd,
    pub(crate) path: PathBuf,
}

impl Destination {
    pub(crate) fn open(dir: &Path) -> std::io::Result<Self> {
        use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
        let name = dir
            .file_name()
            .ok_or_else(|| std::io::Error::other("a directory with no name"))?;
        let parent = openat2(
            CWD,
            dir.parent().unwrap(),
            OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::RDONLY,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        let path = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(name);
        Ok(Self { parent, path })
    }

    /// The name under the held parent must still refer to the directory the root part checked.
    pub(crate) fn for_volume(dir: &crate::volumes::VolumeDir) -> Result<Self, String> {
        use std::os::unix::fs::MetadataExt;
        let why = |e: std::io::Error| format!("opening {} for replacement: {e}", dir.real().display());
        let target = Self::open(dir.real()).map_err(why)?;
        let held = std::fs::metadata(dir.held()).map_err(why)?;
        let at = std::fs::symlink_metadata(&target.path).map_err(why)?;
        if (held.dev(), held.ino()) != (at.dev(), at.ino()) {
            return Err(format!("{} changed before replacement", dir.real().display()));
        }
        Ok(target)
    }

    pub(crate) fn empty(&self) -> std::io::Result<bool> {
        let dir = open_dir(&self.path)?;
        let held = format!("/proc/self/fd/{}", dir.as_raw_fd());
        Ok(std::fs::read_dir(held)?.next().transpose()?.is_none())
    }

    pub(crate) fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        let parent = Some(self.parent.as_raw_fd());
        fn name(p: &Path) -> std::io::Result<&std::ffi::OsStr> {
            p.file_name()
                .ok_or_else(|| std::io::Error::other("a directory with no name"))
        }
        Ok(nix::fcntl::renameat(parent, name(from)?, parent, name(to)?)?)
    }
}

/// The tar at `archive` into `dir`, empty unless replacement was requested. Unpacked beside it and
/// moved into its place when all of it is there: a restore that fails leaves `dir` as it was.
/// `cap`: how many bytes it may unpack to (see [`unpack_beside`]).
fn unpack(archive: &Path, dir: &Destination, cap: u64, replace: bool) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("restoring into {}: {e}", dir.path.display());
    let full = || "the volume has files in it: a backup is restored into an empty volume".to_string();
    if !dir.empty().map_err(failed)? && !replace {
        return Err(full());
    }
    // (An archive may come from a bucket others can write: nothing in it becomes a program
    // that runs as its owner.)
    let beside = unpack_beside(archive, dir, 0o6000, cap)?;
    if !replace {
        return into_place(&beside, dir);
    }
    // Exchange complete directories in the held parent. A failed exchange
    // leaves the old tree in place. On success it is the one beside us.
    use rustix::fs::{RenameFlags, renameat_with};
    let moved = renameat_with(
        &dir.parent,
        beside.file_name().expect("a sibling"),
        &dir.parent,
        dir.path.file_name().expect("a volume"),
        RenameFlags::EXCHANGE,
    );
    remove_unpacked(&beside);
    moved.map_err(|e| failed(e.into()))
}

/// The directory `beside` moved to `dir`, which must still be empty. It is renamed over
/// `dir`, with nothing removed first: a move that fails leaves `dir` there as it was, its mode
/// and owner too, and `beside` goes.
fn into_place(beside: &Path, dir: &Destination) -> Result<(), String> {
    let moved = dir.rename(beside, &dir.path).map_err(|e| {
        // (A rename takes the place of an empty directory only.)
        let full = [nix::errno::Errno::ENOTEMPTY, nix::errno::Errno::EEXIST];
        if full.iter().any(|full| e.raw_os_error() == Some(*full as i32)) {
            "the volume has files in it: a backup is restored into an empty volume".to_string()
        } else {
            format!("restoring into {}: {e}", dir.path.display())
        }
    });
    if moved.is_err() {
        remove_unpacked(beside);
    }
    moved
}

/// Where a backup's file is while it is restored.
enum Held {
    /// A blob of this node's.
    Blob(PathBuf),
    /// A download, gone once this is dropped: it is not a blob of the store.
    Download(Box<Incoming>),
}

impl Held {
    fn path(&self) -> &Path {
        match self {
            Held::Blob(path) => path,
            Held::Download(file) => file.path(),
        }
    }

    /// The file, if it is the one that was made: the one with the hash its entry says. An older copy,
    /// or another Backup's under the same passphrase, would restore as well as this one.
    async fn that_was_made(self, entry: &Value) -> Result<Held, String> {
        let Some(made) = entry["blob"].as_str().or(entry["hash"].as_str()) else {
            // (An object an older kithd sent: nothing says which bytes it was.)
            return Ok(self);
        };
        let name = match &self {
            Held::Download(file) => file.name(),
            Held::Blob(path) => {
                let path = path.clone();
                let read = tokio::task::spawn_blocking(move || crate::blobs::name_of(&path)).await;
                read.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?
            }
        };
        match name == made {
            true => Ok(self),
            false => Err(format!(
                "the file of the backup made at {} is not the one that was made then: it was changed, or another is in \
                 its place",
                entry["at"]
            )),
        }
    }
}

/// The object `object` of `bucket` downloaded into `blobs`: of a volume of at most `cap` bytes.
async fn download(bucket: &Bucket, object: &str, blobs: &Path, cap: u64) -> Result<Held, String> {
    let mut answer = s3(bucket, reqwest::Method::GET, object, None).await?;
    let mut incoming = Incoming::new(blobs).map_err(|e| e.to_string())?;
    let said = |e: String| format!("the bucket: {e}");
    receive(&mut answer, &mut incoming, QUIET, download_cap(cap))
        .await
        .map_err(said)?;
    Ok(Held::Download(Box::new(incoming)))
}

/// The backup in `file` restored into `dir` (see [`unpack`]), to at most `cap` bytes: `base` is the
/// whole copy it was made against, if it was; with each, whether it was made encrypted. What is
/// made on the way is in `blobs`, and it and the downloads are gone when the unpack is done or
/// refused.
async fn put_back(
    (file, base): ((Held, bool), Option<(Held, bool)>),
    passphrases: Vec<String>,
    blobs: &Path,
    dir: Destination,
    cap: u64,
    replace: bool,
) -> Result<(), String> {
    let blobs = blobs.to_path_buf();
    let unpacked = tokio::task::spawn_blocking(move || {
        let base = base.as_ref().map(|(base, encrypted)| (base.path(), *encrypted));
        file::read(
            (file.0.path(), file.1),
            base,
            &passphrases,
            &blobs,
            download_cap(cap),
            |archive| unpack(archive, &dir, cap, replace),
        )
    });
    unpacked.await.map_err(|e| e.to_string())?
}

/// What a file, a directory or a link takes of a disk at least, and the unit an unpack counts in.
const BLOCK: u64 = 4096;

/// The tar at `archive` unpacked into a new directory beside `dir`: where it is. Nothing is
/// left there if it fails, nor what an unpack that was killed left.
///
/// `cap` is how many bytes it may unpack to (a Volume with no size: `u64::MAX`). Each entry
/// counts at the size it unpacks to rounded up to `BLOCK` and at least that (a directory, a
/// link and an empty file take a block), before it is unpacked, and the one that passes `cap`
/// is the error. A GNU sparse entry says its whole length (the tar crate gives that as
/// `size()`, and unpacks it as a hole that takes next to no disk): it counts whole, as
/// what runs in the Volume may fill it.
pub(crate) fn unpack_beside(archive: &Path, dir: &Destination, mask: u32, cap: u64) -> Result<PathBuf, String> {
    let failed = |e: std::io::Error| format!("unpacking for {}: {e}", dir.path.display());
    let beside = beside(&dir.path).ok_or_else(|| failed(std::io::Error::other("a directory with no name")))?;
    remove_unpacked(&beside);
    nix::sys::stat::mkdirat(
        Some(dir.parent.as_raw_fd()),
        beside.file_name().unwrap(),
        nix::sys::stat::Mode::from_bits_truncate(0o777), // As create_dir, subject to the process umask.
    )
    .map_err(|e| failed(e.into()))?;
    let unpacked = open_dir(&beside).and_then(|fd| {
        let to = format!("/proc/self/fd/{}", fd.as_raw_fd());
        unpack_to(archive, Path::new(&to), mask, cap)
    });
    if unpacked.is_err() {
        remove_unpacked(&beside);
    }
    unpacked.map(|_| beside).map_err(failed)
}

/// Where [`unpack_beside`] unpacks for `dir`: `.NAME.restoring` in the same directory. A
/// Volume's own directory is named for it, and a name starts with a letter or a digit, so
/// this is no other Volume's (`x.restoring` beside `x` can be); only a `kith-system`
/// Volume, whose path is the admin's to name, could be given one like it.
fn beside(dir: &Path) -> Option<PathBuf> {
    let mut name = std::ffi::OsString::from(".");
    name.push(dir.file_name()?);
    name.push(".restoring");
    Some(dir.with_file_name(name))
}

/// What an unpack left at `beside` removed, its directories first opened to their owner
/// (one the archive shut, with files in it, cannot be emptied otherwise where kithd is not
/// root): the most directories it held open at once. No link is followed: a directory is
/// opened only where it is one. The walk holds the directories it is inside of, each open
/// with its listing read through it and each one in it opened through it, to [`DEEPEST`]
/// below `beside`; one deeper is left to the removal, which empties it where its owner may.
pub(crate) fn remove_unpacked(beside: &Path) -> usize {
    use std::os::unix::fs::PermissionsExt;
    let open = |path: &Path| {
        let dir = open_dir(path).ok()?;
        let mode = dir.metadata().ok()?.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = dir.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777 | 0o700));
        }
        let listing = std::fs::read_dir(within(&dir, ".".as_ref())).ok()?;
        Some((dir, listing))
    };
    let (mut inside, mut most) = (Vec::from_iter(open(beside)), 0);
    loop {
        let held = inside.len();
        most = most.max(held);
        let Some((dir, listing)) = inside.last_mut() else { break };
        let Some(entry) = listing.next() else {
            inside.pop();
            continue;
        };
        if held <= DEEPEST
            && let Ok(entry) = entry
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && let Some(under) = open(&within(dir, &entry.file_name()))
        {
            inside.push(under);
        }
    }
    // (One left here fails the next unpack for the same Volume: said once, here.)
    match crate::controller::storage::remove_tree(beside, &|| false) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            eprintln!("kithd: {} was not removed: {e}", beside.display());
        }
        _ => {}
    }
    most
}

/// The directory at `path` open, not through a link in its place.
pub(crate) fn open_dir(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_DIRECTORY;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits())
        .open(path)
}

/// The archive that [`unpack_to`] reads, which counts what the tar crate reads of it while
/// it finds the next entry (its header, and a long name, PAX header or sparse map it reads
/// whole) and refuses more than [`HEADERS`].
struct Metered {
    file: std::fs::File,
    /// How long the archive is: what an entry skips goes no further.
    len: u64,
    /// What was read since the last entry was asked for; none while an entry is unpacked.
    read: std::rc::Rc<std::cell::Cell<Option<u64>>>,
}

/// The most an entry's headers may take, read: a path is 4 KiB at most.
const HEADERS: u64 = 256 * 1024;

impl std::io::Read for Metered {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let got = self.file.read(buf)?;
        // The tar crate adds each map block after a GNU sparse header to where the next entry
        // starts, unchecked, and reads them while it finds the entry (before kithd has the
        // entry): a header of 512 bytes, type `S`, with its is-extended byte (482) set is
        // refused here when its data is longer than the archive, or that sum could wrap. (The
        // maps count as headers, so there are no more than HEADERS of them. A long name's data
        // block that looks so is refused too: a path of over 482 bytes, with an `S` at byte 156.)
        let stated = |buf: &[u8]| tar::Header::from_byte_slice(buf).entry_size().unwrap_or(u64::MAX);
        if self.read.get().is_some()
            && got == 512
            && buf[156] == b'S'
            && buf[482] != 0
            && stated(&buf[..512]) > self.len
        {
            let name = buf[..100].split(|b| *b == 0).next().unwrap_or_default();
            return Err(std::io::Error::other(format!(
                "{} is a sparse entry with an extended sparse map, which is not restored",
                String::from_utf8_lossy(name).escape_debug()
            )));
        }
        if let Some(read) = self.read.get() {
            let read = read.saturating_add(got as u64);
            if read > HEADERS {
                return Err(std::io::Error::other(format!(
                    "an entry has headers of more than {HEADERS} bytes (a long name, a PAX header or a sparse map)"
                )));
            }
            self.read.set(Some(read));
        }
        Ok(got)
    }
}

impl std::io::Seek for Metered {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        // (Past the end, a read would find nothing, which the tar crate takes for the
        // archive's end: the archive is cut short, and refused.)
        match self.file.seek(to)? {
            at if at > self.len => Err(std::io::Error::other("the archive ends inside an entry")),
            at => Ok(at),
        }
    }
}

/// A directory an unpack is inside of, as the archive says it: given its mode and time when
/// the archive leaves it.
struct Inside {
    /// Where, under the directory unpacked to.
    path: PathBuf,
    mode: Option<u32>,
    time: Option<std::time::SystemTime>,
}

/// The tar at `archive` unpacked into `to`, which is canonical, as [`unpack_beside`] says:
/// the most directories it held at once.
///
/// (The tar crate lets no entry out of where it unpacks: no `..`, no absolute path, no way
/// through a link.) Each directory is made when it comes, open to its owner until the archive
/// leaves it, and then given its mode and time: an archive in depth-first order (kith's own,
/// GNU tar's) leaves a directory once all that is in it is there, so a mode that shuts it
/// does not shut out what is in it, and the time it is given stays. The directories held are
/// those the archive is inside of, as many as it is deep and no more than [`DEEPEST`].
fn unpack_to(archive: &Path, to: &Path, mask: u32, cap: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::PermissionsExt;
    let read = std::rc::Rc::new(std::cell::Cell::new(None));
    let file = std::fs::File::open(archive)?;
    let len = file.metadata()?.len();
    let mut tar = tar::Archive::new(Metered {
        file,
        len,
        read: read.clone(),
    });
    tar.set_preserve_permissions(true);
    tar.set_preserve_mtime(true);
    tar.set_mask(mask);
    // (Whose each file is, where kithd may say: as root, which it is on a node.)
    tar.set_preserve_ownerships(std::fs::metadata("/proc/self").is_ok_and(|me| {
        use std::os::unix::fs::MetadataExt;
        me.uid() == 0
    }));
    let (mut held, mut inside, mut most) = (0u64, Vec::<Inside>::new(), 0);
    // (With seek: what an entry leaves unread is skipped, not read and counted.)
    let mut entries = tar.entries_with_seek()?;
    loop {
        read.set(Some(0));
        let Some(entry) = entries.next() else { break };
        read.set(None);
        let mut entry = entry?;
        // (In blocks, as the disk has it: a directory, a link and a file of a byte take 4 KiB.)
        held = held.saturating_add(entry.size().div_ceil(BLOCK).max(1).saturating_mul(BLOCK));
        if held > cap {
            return Err(std::io::Error::other(format!(
                "the archive unpacks to more than {cap} bytes, more than the Volume may hold"
            )));
        }
        // (Where it goes, as the tar crate reads it: `.` and `/` are nothing, and an entry
        // with `..` is not unpacked at all.)
        let path = entry
            .path()?
            .components()
            .try_fold(PathBuf::new(), |path, part| match part {
                std::path::Component::Normal(part) => Some(path.join(part)),
                std::path::Component::ParentDir => None,
                _ => Some(path),
            });
        let Some(path) = path.filter(|path| !path.as_os_str().is_empty()) else {
            entry.unpack_in(to)?;
            continue;
        };
        while inside
            .last()
            .is_some_and(|dir| path == dir.path || !path.starts_with(&dir.path))
        {
            close(to, inside.pop().expect("there is one"))?;
        }
        // (Those held are the ones it is in: as many as its path has parts, at most. A file
        // is in one fewer, which the tar crate makes where the archive did not: as deep, too.
        // A directory is also what the tar crate makes of an old header's name that ends in
        // `/`, unless it is a link.)
        let kind = entry.header().entry_type();
        let is_dir = kind.is_dir()
            || (!kind.is_hard_link()
                && !kind.is_symlink()
                && entry.header().as_ustar().is_none()
                && entry.path_bytes().ends_with(b"/"));
        if path.components().count() - usize::from(!is_dir) > DEEPEST {
            let said = format!("{} is more than {DEEPEST} directories deep", path.display());
            return Err(std::io::Error::other(said));
        }
        if entry.unpack_in(to)? && is_dir {
            let mode = entry.header().mode().ok().map(|mode| mode & 0o7777 & !mask);
            if mode.is_some_and(|mode| mode & 0o700 != 0o700) {
                // (Made a moment ago by the tar crate, as a directory: opened as one, and not
                // through a link in its place, whatever the crate makes of one there.)
                let open = std::fs::Permissions::from_mode(mode.unwrap_or(0) | 0o700);
                open_dir(&to.join(&path))?.set_permissions(open)?;
            }
            let time = entry.header().mtime().ok();
            // (A time past what the clock holds, which a base-256 header can say, is no time.)
            let time = time.and_then(|at| std::time::UNIX_EPOCH.checked_add(Duration::from_secs(at)));
            inside.push(Inside { path, mode, time });
            most = most.max(inside.len());
        }
    }
    while let Some(dir) = inside.pop() {
        close(to, dir)?;
    }
    Ok(most)
}

/// `dir`, under `to`, given its mode and time: only where its path still leads to it, with
/// no link on the way, and through no link in its place.
fn close(to: &Path, dir: Inside) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let at = to.join(&dir.path);
    if at.canonicalize()? != to.canonicalize()?.join(&dir.path) {
        return Ok(());
    }
    let file = open_dir(&at)?;
    if let Some(time) = dir.time {
        file.set_times(std::fs::FileTimes::new().set_accessed(time).set_modified(time))?;
    }
    if let Some(mode) = dir.mode {
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

// ---- S3 ----

/// A bucket and who to be there.
struct Bucket {
    /// `https://host[:port]`
    endpoint: String,
    bucket: String,
    region: String,
    prefix: String,
    access: String,
    secret: String,
    /// The cluster's mesh, which no bucket is on.
    mesh: Option<std::net::Ipv6Addr>,
    /// (A test's bucket is on this machine.)
    anywhere: bool,
}

/// The bucket `s3` names, with the keys in its Secret (`accessKey`, `secretKey`).
fn bucket(shared: &Shared, namespace: &str, s3: &S3) -> Result<Bucket, String> {
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let key = format!("Secret/{namespace}/{}", s3.secret);
    let secret = state.store.get(&key).ok_or(format!("{key} is not there"))?;
    let secret: SecretSpec = serde_json::from_value(secret.spec.clone()).map_err(|e| e.to_string())?;
    let field = |name: &str| secret.data.get(name).cloned().ok_or(format!("{key} has no {name}"));
    Ok(Bucket {
        endpoint: s3.endpoint.trim_end_matches('/').to_string(),
        bucket: s3.bucket.clone(),
        region: s3.region.clone().unwrap_or_else(|| "us-east-1".into()),
        prefix: s3.prefix.clone().unwrap_or_default(),
        access: field("accessKey")?,
        secret: field("secretKey")?,
        mesh: shared
            .cluster
            .as_ref()
            .map(|cluster| crate::mesh::prefix(&cluster.me.ca)),
        anywhere: cfg!(test),
    })
}

/// May a bucket be at `address`? Whoever may write a Backup names the endpoint kithd then
/// talks to, as the node: not this machine, not a link-local address (where a cloud's
/// metadata service is) and not the cluster's own mesh. An address on the LAN may: that is
/// where a NAS is.
fn outside(address: std::net::IpAddr, mesh: Option<std::net::Ipv6Addr>) -> bool {
    use std::net::IpAddr;
    match address.to_canonical() {
        IpAddr::V4(at) => {
            !(at.is_loopback() || at.is_link_local() || at.is_unspecified() || at.is_multicast() || at.is_broadcast())
        }
        IpAddr::V6(at) => {
            let local = at.is_loopback() || at.is_unspecified() || at.is_multicast() || at.is_unicast_link_local();
            !local && mesh.is_none_or(|mesh| mesh.octets()[..6] != at.octets()[..6])
        }
    }
}

/// Seconds since 1970 as S3 wants a time: `20130524T000000Z`.
fn stamp(at: u64) -> String {
    let (days, rest) = ((at / 86400) as i64, at % 86400);
    // (Days to a date, after Howard Hinnant's `civil_from_days`.)
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// The `Authorization` of a request to S3 (AWS Signature Version 4). `headers`: every header
/// that is signed, names in lower case and in order; `path` needs no escaping (ours do not).
fn authorization(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    payload: &str,
    stamp: &str,
    bucket: &Bucket,
) -> String {
    use ring::{digest, hmac};
    let hex = crate::pki::hex;
    let sign = |key: &[u8], text: &str| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text.as_bytes());
    let names: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
    let names = names.join(";");
    let lines: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{}\n", value.trim()))
        .collect();
    let request = format!("{method}\n{path}\n\n{lines}\n{names}\n{payload}");
    let day = &stamp[..8];
    let scope = format!("{day}/{}/s3/aws4_request", bucket.region);
    let request = hex(digest::digest(&digest::SHA256, request.as_bytes()).as_ref());
    let text = format!("AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{request}");
    let mut key = sign(format!("AWS4{}", bucket.secret).as_bytes(), day);
    for part in [bucket.region.as_str(), "s3", "aws4_request"] {
        key = sign(key.as_ref(), part);
    }
    let signature = hex(sign(key.as_ref(), &text).as_ref());
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
        bucket.access
    )
}

/// One request for `object` in the bucket, and its answer where that is no error.
async fn s3(
    bucket: &Bucket,
    method: reqwest::Method,
    object: &str,
    body: Option<(reqwest::Body, u64)>,
) -> Result<reqwest::Response, String> {
    let said = format!("{} {object} in bucket {}", method.as_str(), bucket.bucket);
    let answer = s3_answer(bucket, method, object, body).await?;
    answer.error_for_status().map_err(|e| format!("{said}: {e}"))
}

/// One request for `object` in the bucket (path style: `endpoint/bucket/object`), whatever is answered.
async fn s3_answer(
    bucket: &Bucket,
    method: reqwest::Method,
    object: &str,
    body: Option<(reqwest::Body, u64)>,
) -> Result<reqwest::Response, String> {
    let said = |e: reqwest::Error| format!("{} {object} in bucket {}: {e}", method.as_str(), bucket.bucket);
    let _ = rustls::crypto::ring::default_provider().install_default();
    let path = format!("/{}/{object}", bucket.bucket);
    let url = reqwest::Url::parse(&format!("{}{path}", bucket.endpoint)).map_err(|e| e.to_string())?;
    let name = url.host_str().unwrap_or_default().trim_matches(['[', ']']).to_string();
    let host = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    // Looked up here, checked, and the connection made to what was checked: a name cannot
    // say one address now and another when the request is sent. No redirect is followed.
    let port = url.port_or_known_default().unwrap_or(443);
    let found = tokio::net::lookup_host((name.as_str(), port)).await;
    let found: Vec<std::net::SocketAddr> = found.map_err(|e| format!("looking up {name}: {e}"))?.collect();
    let refused = found
        .iter()
        .find(|at| !bucket.anywhere && !outside(at.ip(), bucket.mesh));
    if let Some(at) = refused {
        return Err(format!(
            "{name} is at {}: a bucket is not on this machine, a link-local address or the mesh",
            at.ip()
        ));
    }
    let at = *found.first().ok_or(format!("{name} has no address"))?;
    // ponytail: a client a request; they are minutes apart. Keep one when they are not.
    let client = reqwest::Client::builder()
        .connect_timeout(QUIET)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&name, at)
        .build()
        .map_err(said)?;
    let stamp = stamp(kith_api::store::now());
    // (The body is not hashed into the signature: it is as long as a volume, and goes over TLS.)
    let payload = "UNSIGNED-PAYLOAD";
    let headers = [
        ("host", host.as_str()),
        ("x-amz-content-sha256", payload),
        ("x-amz-date", stamp.as_str()),
    ];
    let authorization = authorization(method.as_str(), &path, &headers, payload, &stamp, bucket);
    let mut request = client
        .request(method.clone(), url)
        .header("x-amz-content-sha256", payload)
        .header("x-amz-date", &stamp)
        .header("authorization", authorization);
    // How long until the answer starts: a minute, and what the body takes at 100 kB/s or better.
    let mut patience = QUIET;
    if let Some((body, size)) = body {
        patience += Duration::from_secs(size / 100_000);
        request = request.header("content-length", size).body(body);
    }
    let slow = |_| {
        format!(
            "{} {object} in bucket {}: no answer in {} s",
            method.as_str(),
            bucket.bucket,
            patience.as_secs()
        )
    };
    let answer = tokio::time::timeout(patience, request.send()).await.map_err(slow)?;
    answer.map_err(said)
}

// ---- Making them ----

/// Multiple archives can read at once. A restore must have the node to itself.
static BUSY: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

fn parallel<F: Future>(work: impl Iterator<Item = F>) -> impl futures_util::Stream<Item = F::Output> {
    futures_util::stream::iter(work)
        .map(|make| async move {
            let _read = BUSY.read().await;
            make.await
        })
        .buffer_unordered(3)
}

/// The most one PUT to S3 takes: 5 GiB on AWS. A bigger archive is refused, by name, rather than
/// sent and refused there (a multipart upload is not made yet).
const SINGLE_PUT: u64 = 5 << 30;

/// Why a backup was not made: what it says, and whether the archive is too big for its store
/// (a retry will not fix that for a long while).
#[derive(Debug)]
struct Refused {
    why: String,
    oversize: bool,
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Refused { why, oversize: false }
    }
}

/// The most one PUT takes at `endpoint`, if it is held to one: AWS refuses more than 5 GiB.
/// Another store may take more, so it is not held to that.
fn single_put_limit(endpoint: &str) -> Option<u64> {
    let host = reqwest::Url::parse(endpoint).ok()?.host_str()?.to_ascii_lowercase();
    let aws = host == "amazonaws.com" || host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn");
    aws.then_some(SINGLE_PUT)
}

/// The status fields of a Backup that was made: its copies. `oversize` is sent only when it has to
/// be cleared (it was true), so an older leader that does not know the field accepts the rest.
pub(crate) fn made_fields(kept: Vec<Value>, was_oversize: bool) -> Value {
    let mut fields = json!({ "backups": kept, "message": null, "tried": null });
    if was_oversize {
        fields["oversize"] = Value::Null;
    }
    fields
}

/// The status fields of a Backup whose archive was not made: `oversize` is sent when the archive is
/// too big for its store, and cleared when it was and is not.
pub(crate) fn refused_fields(why: &str, oversize: bool, now: u64, was_oversize: bool) -> Value {
    let mut fields = json!({ "message": why, "tried": now });
    if oversize {
        fields["oversize"] = true.into();
    } else if was_oversize {
        fields["oversize"] = Value::Null;
    }
    fields
}

/// The status fields of a Backup whose status could not be written with its own: the failure, and
/// (when it was refused for its size before) that the mark is cleared.
pub(crate) fn patch_failed_fields(why: &str, now: u64, was_oversize: bool) -> Value {
    let mut fields = json!({ "message": why, "tried": now });
    if was_oversize {
        fields["oversize"] = Value::Null;
    }
    fields
}

/// Writes the status of a Backup whose own Patch was refused or failed, through `submit`: first with the
/// fields of [`patch_failed_fields`]; when that is refused and it named `oversize` (a leader built before
/// the field refuses the whole Patch), with `message` and `tried` alone, which every build takes. `false`
/// when neither landed.
async fn write_failed<T, E, Fut>(
    why: &str,
    now: u64,
    clears_oversize: bool,
    mut submit: impl FnMut(Value) -> Fut,
) -> bool
where
    Fut: Future<Output = std::result::Result<T, E>>,
{
    if submit(patch_failed_fields(why, now, clears_oversize)).await.is_ok() {
        return true;
    }
    clears_oversize && submit(patch_failed_fields(why, now, false)).await.is_ok()
}

/// The fields of a status Patch with `oversize` taken out: what a leader built before the field takes.
fn without_oversize(fields: &Value) -> Value {
    let mut fields = fields.clone();
    if let Some(object) = fields.as_object_mut() {
        object.remove("oversize");
    }
    fields
}

/// The reason a Backup's status says when its Patch was not written: the archive's own reason when it was
/// not made (the status write is not the reason it failed), else the write's own error.
fn failure_reason(refusal: Option<&str>, write_error: &str) -> String {
    refusal.map_or_else(|| write_error.to_string(), str::to_string)
}

/// Writes a Backup's status after its Patch `fields` was refused or failed with `write_error` (`refusal`:
/// the archive's own reason, when it was not made). First the same fields without `oversize`, when they
/// named it: a leader built before the field refuses the whole Patch, and this one takes the copy or the
/// refusal. Then the failure, as [`write_failed`] says it, with `oversize` cleared only when `clears_oversize`.
/// `false` when nothing landed.
async fn write_after_refusal<T, E, Fut>(
    fields: &Value,
    refused: bool,
    refusal: Option<&str>,
    write_error: &str,
    now: u64,
    clears_oversize: bool,
    mut submit: impl FnMut(Value) -> Fut,
) -> bool
where
    Fut: Future<Output = std::result::Result<T, E>>,
{
    if fields.get("oversize").is_some() {
        // (A leader built before the field refuses the Patch that names it: that refusal alone drops the field.
        // Any other failure sends the same fields again, so a mark set now is not lost.)
        let again = match refused {
            true => without_oversize(fields),
            false => fields.clone(),
        };
        if submit(again).await.is_ok() {
            return true;
        }
    }
    let why = failure_reason(refusal, write_error);
    write_failed(&why, now, clears_oversize, submit).await
}

/// Sends the archive `blob` of `size` bytes as `object` in one PUT, unless it is over `limit`:
/// refused before any PUT is sent. The tag the bucket gave the object, if it gives them.
async fn upload(
    bucket: &Bucket,
    blobs: &Path,
    blob: &str,
    object: &str,
    size: u64,
    limit: Option<u64>,
) -> Result<Option<String>, Refused> {
    if let Some(why) = too_big_for_one_put(size, limit) {
        return Err(Refused { why, oversize: true });
    }
    let file = std::fs::File::open(blobs.join(blob)).map_err(|e| e.to_string())?;
    let body = reqwest::Body::wrap_stream(crate::blobs::chunks(file));
    let answer = s3(bucket, reqwest::Method::PUT, object, Some((body, size))).await?;
    Ok(tag_of(&answer))
}

/// The tag of an object: the bucket gives another to other bytes.
fn tag_of(answer: &reqwest::Response) -> Option<String> {
    let tag = answer.headers().get(reqwest::header::ETAG)?.to_str().ok()?;
    (!tag.is_empty() && tag.len() <= 200).then(|| tag.to_string())
}

/// Whether the file of `entry` is where it was put, with the bytes that were put there. A Blob's are
/// read: its name is their hash. The bucket is asked how long its object is and for its tag, which
/// is noted when it is sent; from a bucket that gives no tags the object is read, but where it was
/// `just_sent`: there its length will do. One with another tag is read too: some buckets answer with
/// another than they gave at the PUT, and our own hash says which it is. The tag to note then, if
/// it is what was sent: the next look needs no reading.
async fn is_there(
    shared: &Shared,
    namespace: &str,
    bucket: Option<&Bucket>,
    entry: &Value,
    just_sent: bool,
) -> Result<Option<String>, Unseen> {
    let (blobs, size) = (crate::blobs::dir(shared), entry["size"].as_u64().unwrap_or_default());
    if let Some(blob) = entry["blob"].as_str() {
        let file = crate::blobs::here(shared, &format!("Blob/{namespace}/{blob}")).await?;
        return Ok(Held::Blob(file).that_was_made(entry).await.map(|_| None)?);
    }
    let (Some(bucket), Some(object)) = (bucket, entry["object"].as_str()) else {
        return Err("it is in no place that is known".to_string().into());
    };
    if entry["hash"].is_null() {
        return Err("it was sent by an older kithd, which noted no hash of it"
            .to_string()
            .into());
    }
    let seen = s3_answer(bucket, reqwest::Method::HEAD, object, None).await?;
    let gone = seen.status() == reqwest::StatusCode::NOT_FOUND;
    let seen = seen.error_for_status().map_err(|e| Unseen {
        why: format!("HEAD {object} in bucket {}: {e}", bucket.bucket),
        not_there: gone,
    })?;
    let length = seen.headers().get(reqwest::header::CONTENT_LENGTH);
    let length = length.and_then(|length| length.to_str().ok()?.parse::<u64>().ok());
    if length != Some(size) {
        return Err(Unseen {
            why: format!(
                "the bucket has {} bytes for {object}, not the {size} it was sent",
                length.map_or("no number of".to_string(), |length| length.to_string())
            ),
            not_there: length.is_some(),
        });
    }
    match (entry["tag"].as_str(), tag_of(&seen)) {
        (Some(sent), Some(now)) if sent == now => Ok(None),
        (None, _) | (_, None) if just_sent => Ok(None),
        (_, now) => {
            let file = download(bucket, object, &blobs, size).await?;
            match file.that_was_made(entry).await {
                Ok(_) => Ok(now),
                Err(why) => Err(Unseen { why, not_there: true }),
            }
        }
    }
}

/// Why the file of an entry was not seen where it was put.
#[derive(Debug, PartialEq)]
struct Unseen {
    why: String,
    /// It is known not to be there: the bucket has no such object, or one of another length or with other
    /// bytes. Else it could not be told: the bucket lets nobody look, or says too little.
    not_there: bool,
}

impl From<String> for Unseen {
    fn from(why: String) -> Unseen {
        Unseen { why, not_there: false }
    }
}

/// `backups`, and apart from them the entries that cannot be restored, as the store no longer has a
/// Blob they need: they must not take a place from one that can.
fn restorable(store: &Store, namespace: &str, backups: Vec<Value>) -> (Vec<Value>, Vec<Value>) {
    let can = |entry: &Value| can_restore(store, namespace, &backups, entry);
    backups.iter().cloned().partition(can)
}

/// Why an archive of `size` bytes is not sent to S3 in one PUT of at most `limit`, if it is not.
fn too_big_for_one_put(size: u64, limit: Option<u64>) -> Option<String> {
    let limit = limit?;
    (size > limit).then(|| {
        format!("the archive is {size} bytes, and one PUT to S3 takes at most {limit} bytes: a multipart upload is not made yet")
    })
}

/// The passphrases in the Secret that `encryptedWith` names: `passphrase`, which new backups are
/// made with, first; then every other key that starts so, which open what was made before it
/// changed. With them, the Secret and its revision: another one is another passphrase.
fn passphrases(store: &Store, namespace: &str, spec: &BackupSpec) -> Result<(Vec<String>, String), String> {
    let Some(name) = &spec.encrypted_with else {
        return Ok((Vec::new(), String::new()));
    };
    let key = format!("Secret/{namespace}/{name}");
    let there = store.get(&key).ok_or(format!("{key} is not there"))?;
    let secret: SecretSpec = serde_json::from_value(there.spec.clone()).map_err(|e| e.to_string())?;
    let first = secret
        .data
        .get("passphrase")
        .ok_or(format!("{key} has no passphrase"))?;
    if first.chars().count() < crate::age::SHORTEST {
        return Err(format!(
            "{key}: a passphrase has {} characters or more: whoever has the archive can try as many as they like",
            crate::age::SHORTEST
        ));
    }
    if first.chars().any(char::is_control) {
        return Err(format!(
            "{key}: the passphrase has a line end or another character nobody can type, so `age -d` could not be given \
             it: write it on one line, in quotes"
        ));
    }
    let older = secret
        .data
        .iter()
        .filter(|(key, _)| key.starts_with("passphrase") && *key != "passphrase");
    let all = std::iter::once(first).chain(older.map(|(_, value)| value));
    let said = format!("{key} {}", there.metadata.revision.unwrap_or_default());
    Ok((all.cloned().collect(), said))
}

/// Where this node keeps the pieces of the last whole archive of each incremental Backup.
const PIECES: &str = "backup-pieces";

/// How long changes are kept against one whole copy: all of them are lost with it.
const WHOLE_AGAIN: u64 = 30 * 86_400;

/// The archive that the changes of a backup made `now` are kept against: the last whole one, if it
/// went where this one goes and is not too old. (`backups`: those that can be restored.)
fn against<'a>(backups: &'a [Value], spec: &BackupSpec, now: u64) -> Option<(u64, &'a Value)> {
    let whole = backups.iter().rev().find(|entry| made_since(entry).is_none())?;
    let at = whole["at"].as_u64()?;
    let fits = whole["object"].is_string() == spec.s3.is_some() && now.saturating_sub(at) < WHOLE_AGAIN;
    fits.then_some((at, whole))
}

/// What the list of the pieces of the archive made `at` is kept under: with the Secret it was
/// encrypted with (`under`), since a restore needs one passphrase for both files or has to have
/// kept the other; and with the bucket it went to, since a restore looks for both files in one.
fn pieces_name(at: u64, under: &str, spec: &BackupSpec) -> String {
    let bucket = spec.s3.as_ref().map(|s3| (&s3.endpoint, &s3.bucket));
    format!("{at} {under} {bucket:?}")
}

/// Removes the lists of the Backups that are not incremental here any more.
fn settle(state: &Path, kept: &std::collections::BTreeSet<PathBuf>) {
    for namespace in std::fs::read_dir(state.join(PIECES)).into_iter().flatten().flatten() {
        for entry in std::fs::read_dir(namespace.path()).into_iter().flatten().flatten() {
            if !kept.contains(&entry.path()) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        // (Only if it is empty now.)
        let _ = std::fs::remove_dir(namespace.path());
    }
}

/// The lists [`settle`] keeps: of the incremental Backups of volumes on `me`.
fn pieces_kept(store: &Store, state: &Path, me: &str) -> std::collections::BTreeSet<PathBuf> {
    let path = |backup: &kith_api::Resource| {
        let namespace = backup.metadata.namespace.as_deref().unwrap_or("default");
        let volume = backup.spec["volume"].as_str()?;
        let here = crate::volumes::dir(store, namespace, volume)?.node == me;
        let wanted = here && backup.spec["incremental"] == true;
        wanted.then(|| state.join(PIECES).join(namespace).join(&backup.metadata.name))
    };
    store.list(Some("Backup")).filter_map(path).collect()
}

/// One backup of `job`: what `status.backups` says of it. (Where a look at the whole copy it leans on
/// found its bytes under another tag, that is noted in the job's entry of it.)
async fn make(shared: &Shared, state: &Path, job: &mut Job, at: u64) -> Result<Value, Refused> {
    // (Before the volume is read: a Secret that is not there fails at once, every time.)
    let bucket = job
        .spec
        .s3
        .as_ref()
        .map(|s3| bucket(shared, &job.namespace, s3))
        .transpose()?;
    let (secrets, under, there) = {
        let held = shared.store.lock().expect("a handler panicked holding the store");
        let (secrets, under) = passphrases(&held.store, &job.namespace, &job.spec)?;
        let (there, _) = restorable(&held.store, &job.namespace, job.backups.clone());
        (secrets, under, there)
    };
    let from = crate::root_part::volume(state, &job.dir)?;
    let blobs = crate::blobs::dir(shared);
    let into = blobs.clone();
    // (Not of an encrypted Volume: the list, hashes of what is in it, is on this node's own disk.)
    let list = state.join(PIECES).join(&job.namespace).join(&job.name);
    let incremental = job.spec.incremental == Some(true) && !job.dir.encrypted;
    let spec = job.spec.clone();
    let whole = against(&there, &spec, at).filter(|_| incremental);
    let mut known = whole.and_then(|(at, _)| crate::delta::recall(&list, &pieces_name(at, &under, &spec)));
    // (What changed is worth nothing without the whole copy, and a bucket's own rules may have
    // taken that away: it is looked for before anything is made against it.)
    let mut why_whole = None;
    if let (Some((at, whole)), Some(_)) = (whole, &known) {
        match is_there(shared, &job.namespace, bucket.as_ref(), whole, false).await {
            Ok(None) => {}
            Ok(Some(tag)) => {
                let its = job.backups.iter_mut().find(|entry| entry["at"].as_u64() == Some(at));
                if let Some(entry) = its {
                    entry["tag"] = tag.into();
                }
            }
            Err(why) => {
                let why = format!(
                    "made whole, as the last whole copy (made at {at}) cannot be relied on: {}",
                    why.why
                );
                eprintln!("kithd: backup {}: {why}", job.key);
                (known, why_whole) = (None, Some(why));
            }
        }
    }
    let archived = tokio::task::spawn_blocking(move || {
        let since = incremental.then_some(known);
        let made = file::make(from.held(), &into, secrets.first().map(String::as_str), since)?;
        // (Before the store lists the archive: one it never lists is no archive to make another against.)
        if incremental && !made.partial {
            let kept = std::fs::create_dir_all(list.parent().expect("a namespace's"))
                .and_then(|()| crate::delta::remember(&list, &pieces_name(at, &under, &spec), &made.pieces));
            if let Err(e) = kept {
                eprintln!("kithd: {}: the next backup will be whole: {e}", list.display());
            }
        }
        Ok::<_, String>(made)
    });
    let made = archived.await.map_err(|e| e.to_string())??;
    let (blob, size) = (made.blob, made.size);
    let since = whole.map(|(at, _)| at).filter(|_| made.partial);
    let said = |mut entry: Value| {
        if let Some(since) = since {
            entry["since"] = since.into();
        }
        if job.spec.encrypted_with.is_some() {
            entry["encrypted"] = true.into();
        }
        if let Some(why) = &why_whole {
            entry["message"] = why.as_str().into();
        }
        entry
    };
    let Some(bucket) = bucket else {
        // (The same bytes as a Blob that is there: it is that Blob, whoever made it, with its copies
        // raised to what this Backup asks where this node may raise it.)
        let node = job.dir.node.as_str();
        let refused = crate::blobs::write_wanted(shared, |store| {
            let wanted = crate::blobs::wanted(
                store,
                node,
                &job.namespace,
                &blob,
                size,
                crate::blobs::BACKUP,
                job.spec.copies,
            )?;
            Ok(vec![wanted])
        })
        .await?;
        let mut entry = said(json!({ "at": at, "size": size, "blob": blob }));
        if !refused.is_empty() {
            let copies = crate::blobs::copies_message(&refused);
            entry["message"] = match (&why_whole, copies.as_str()) {
                (Some(why), Some(copies)) => format!("{why}; {copies}").into(),
                _ => copies,
            };
        }
        return Ok(entry);
    };
    // (The file is no Blob's: the blob store removes it in ten minutes.)
    let object = format!(
        "{}{}/{}-{}.tar{}{}",
        bucket.prefix,
        job.namespace,
        job.name,
        stamp(at),
        if since.is_some() { ".changes" } else { "" },
        if job.spec.encrypted_with.is_some() { ".age" } else { "" }
    );
    let limit = single_put_limit(&bucket.endpoint);
    let tag = upload(&bucket, &blobs, &blob, &object, size, limit).await?;
    let mut entry = said(json!({ "at": at, "size": size, "object": object, "hash": blob }));
    if let Some(tag) = tag {
        entry["tag"] = tag.into();
    }
    // (Before anything older goes: what changed is seen to be there, and so is a new whole copy, for with
    // the last one goes all that was made against it. A whole one that the bucket will not say anything of
    // stands on its own, on the word it gave when it took it, as a plain Backup's does.)
    let seen = match job.spec.incremental == Some(true) {
        true => is_there(shared, &job.namespace, Some(&bucket), &entry, since.is_none()).await,
        false => Ok(None),
    };
    if let Ok(Some(tag)) = &seen {
        entry["tag"] = tag.as_str().into();
    }
    if let Err(unseen) = seen {
        if since.is_none() && !unseen.not_there {
            let why = format!("sent, but not seen in the bucket: {}", unseen.why);
            entry["message"] = match entry["message"].as_str() {
                Some(said) => format!("{said}; {why}").into(),
                None => why.into(),
            };
            return Ok(entry);
        }
        // (What is there of it is listed nowhere from now on: it does not stay. And where the bucket did not
        // keep what it took, the next try, which sends as much again, is a long while off, as one too big is.
        // One that could only not be looked at is tried again as after any failure.)
        let mut why = format!(
            "{object} was sent, and is not in the bucket as it was sent: {}",
            unseen.why
        );
        if let Err(e) = s3(&bucket, reqwest::Method::DELETE, &object, None).await {
            why = format!("{why}; nor was it removed: {e}");
        }
        return Err(Refused {
            why,
            oversize: unseen.not_there,
        });
    }
    Ok(entry)
}

/// Does a Backup or an Image of `namespace` other than `but` still list `blob`? (The same
/// bytes are one blob, whichever of them made it first.)
pub(crate) fn listed(store: &Store, namespace: &str, but: &str, blob: &str) -> bool {
    let lists = |other: &kith_api::Resource| {
        let Some(status) = &other.status else { return false };
        let backups = status["backups"].as_array().into_iter().flatten();
        let pieces = status["blobs"].as_object().into_iter().flatten();
        backups.into_iter().any(|entry| entry["blob"] == blob) || pieces.into_iter().any(|(_, piece)| piece == blob)
    };
    let others = store.list(Some("Backup")).chain(store.list(Some("Image")));
    others
        .filter(|other| other.key() != but)
        .filter(|other| other.metadata.namespace.as_deref().unwrap_or("default") == namespace)
        .any(lists)
}

/// Lets go of a backup that is no longer kept. (What fails here is left behind, and said.)
/// Only a Blob a backup made is deleted, not one an Image made or one put by hand. (So when
/// an image adopts a backup's identical bytes, one Blob under one name made by whichever
/// came first, a Blob the image made is not deleted here when the backup lets go of it: the
/// leader lets go of it ten minutes after no Image or Backup lists it, see `images::released`.)
async fn forget(shared: &Shared, job: &Job, old: &Value) -> Result<(), String> {
    if let Some(blob) = old["blob"].as_str() {
        let key = format!("Blob/{}/{blob}", job.namespace);
        // Only a Blob a backup made, and that no other Backup has too (the same volume
        // backed up daily and weekly, with nothing changed, is one blob).
        let ours = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            let made = state
                .store
                .get(&key)
                .is_some_and(|blob| crate::blobs::made_by(blob, crate::blobs::BACKUP));
            made && !listed(&state.store, &job.namespace, &job.key, blob)
        };
        if !ours {
            return Ok(());
        }
        return match shared.submit_node(Command::Delete { key }).await {
            Ok(_) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e.to_string()),
        };
    }
    let (Some(object), Some(s3_spec)) = (old["object"].as_str(), &job.spec.s3) else {
        return Ok(());
    };
    let bucket = bucket(shared, &job.namespace, s3_spec)?;
    s3(&bucket, reqwest::Method::DELETE, object, None).await.map(drop)
}

/// Makes the backups that are due of the volumes on this node.
pub async fn run(shared: Arc<Shared>, state: PathBuf, mut stopping: watch::Receiver<bool>) {
    let me = shared.members.me().to_string();
    // After the initial catch-up, examine only newly elapsed minutes.
    let mut checked = 0;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(ROUND) => {}
            _ = stopping.changed() => return,
        }
        let now = kith_api::store::now();
        let (jobs, lists) = {
            let held = shared.store.lock().expect("a handler panicked holding the store");
            let jobs = due_after(&held.store, &me, checked, now);
            // (Looked at when there is something to do, and at the start.)
            let look = checked == 0 || !jobs.is_empty();
            (jobs, look.then(|| pieces_kept(&held.store, &state, &me)))
        };
        if let Some(lists) = lists {
            settle(&state, &lists);
        }
        checked = now;
        let work = parallel(jobs.into_iter().map(|mut job| async {
            let made = make(&shared, &state, &mut job, now).await;
            (job, made)
        }));
        futures_util::pin_mut!(work);
        let mut expired = Vec::new();
        while let Some((mut job, made)) = work.next().await {
            let mut remove = Vec::new();
            let refusal = made.as_ref().err().map(|e| e.why.clone());
            // (Refused for its size again: the mark stays set, as it was, and is not cleared by the failure.)
            let size = made.as_ref().err().is_some_and(|e| e.oversize);
            let fields = match made {
                Ok(new) => {
                    let keep = job.spec.keep.map_or(KEEP, |keep| keep as usize);
                    // (An entry whose Blob is gone cannot be restored: it takes no place from one that can.)
                    let (backups, lost) = {
                        let held = shared.store.lock().expect("a handler panicked holding the store");
                        restorable(&held.store, &job.namespace, std::mem::take(&mut job.backups))
                    };
                    let (kept, gone) = kept(backups, new, keep);
                    // (What is left of those that cannot be restored goes too: nothing lists it from now on.)
                    remove = gone;
                    remove.extend(lost.into_iter().filter(|old| !held(&kept, old)));
                    eprintln!("kithd: backup {} made ({} kept)", job.key, kept.len());
                    made_fields(kept, job.oversize)
                }
                Err(e) => {
                    eprintln!("kithd: backup {} was not made: {}", job.key, e.why);
                    refused_fields(&e.why, e.oversize, now, job.oversize)
                }
            };
            let statuses = vec![(job.key.clone(), fields.as_object().expect("an object").clone())];
            if let Err(e) = shared.submit(Command::Patch { statuses }).await {
                eprintln!("kithd: backup {}: its status was not written: {e}", job.key);
                // (Refused whole, as a worker's that names a blob another node made is: said
                // on it and tried again later, not made anew each round. The reason said is the
                // archive's own when it was not made, not the refusal of the status.)
                let refused = matches!(e, kith_api::store::Error::Invalid(_));
                let written = write_after_refusal(
                    &fields,
                    refused,
                    refusal.as_deref(),
                    &e.to_string(),
                    now,
                    job.oversize && !size,
                    |body| {
                        let statuses = vec![(job.key.clone(), body.as_object().expect("an object").clone())];
                        shared.submit(Command::Patch { statuses })
                    },
                )
                .await;
                if !written {
                    checked = 0;
                }
            } else if !remove.is_empty() {
                expired.push((job, remove));
            }
        }
        // A concurrent archive can be identical to a copy another Backup
        // just released. Publish the whole round before checking references.
        for (job, gone) in expired {
            for old in &gone {
                if let Err(e) = forget(&shared, &job, old).await {
                    let message = format!("an old backup was not removed: {e}");
                    let fields = serde_json::Map::from_iter([("message".into(), message.into())]);
                    let statuses = vec![(job.key.clone(), fields)];
                    drop(shared.submit(Command::Patch { statuses }).await);
                }
            }
        }
    }
}

// ---- Restoring ----

#[derive(serde::Deserialize)]
pub struct Restore {
    /// Which: the `at` of one in `status.backups`. None: the last.
    at: Option<u64>,
    #[serde(default)]
    replace: bool,
    #[serde(skip)]
    into: Option<String>,
}

/// Give alternate destinations a distinct path. An old daemon ignores
/// unknown query fields and could otherwise restore to the source.
#[derive(serde::Deserialize)]
pub struct RestorePath {
    namespace: String,
    name: String,
    into: Option<String>,
}

impl Restore {
    fn target(&self, store: &Store, namespace: &str, original: &str) -> Result<(Dir, u64), String> {
        let name = self.into.as_deref().unwrap_or(original);
        kith_api::check_name(name)?;
        let dir = crate::volumes::dir(store, namespace, name)
            .ok_or_else(|| format!("there is no Volume {name} to restore into"))?;
        let cap = crate::volumes::size(store, namespace, name).unwrap_or(u64::MAX);
        Ok((dir, cap))
    }

    fn path(&self, at: u64) -> String {
        let mut path = match &self.into {
            Some(volume) => format!("restore-to/{volume}?at={at}"),
            None => format!("restore?at={at}"),
        };
        if self.replace {
            path.push_str("&replace=true");
        }
        path
    }
}

/// `POST /v1/backups/NS/NAME/restore`: a backup back into its volume, on the volume's node.
pub async fn restore(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    UrlPath(RestorePath { namespace, name, into }): UrlPath<RestorePath>,
    Query(mut which): Query<Restore>,
) -> Result<Json<Value>, ApiError> {
    which.into = into;
    let both = [
        ("Backup".to_string(), Some(namespace.clone())),
        ("Volume".into(), Some(namespace.clone())),
    ];
    permit(&shared, &caller, Verb::Apply, |_| both.to_vec())?;
    let key = format!("Backup/{namespace}/{name}");
    let invalid = |why: String| ApiError::Store(Error::Invalid(why));
    let io = |why: String| ApiError::Store(Error::Io(why));
    let me = shared.members.me();
    let (spec, dir, entry, whole, secrets, address, cap) = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let backup = state
            .store
            .get(&key)
            .ok_or_else(|| ApiError::Store(Error::NotFound(key.clone())))?;
        let spec: BackupSpec = serde_json::from_value(backup.spec.clone()).map_err(|e| invalid(e.to_string()))?;
        let (dir, cap) = which.target(&state.store, &namespace, &spec.volume).map_err(invalid)?;
        let backups = backup.status.as_ref().and_then(|status| status["backups"].as_array());
        let made = |at: u64| {
            let mut backups = backups.into_iter().flatten();
            backups.find(|entry| entry["at"].as_u64() == Some(at)).cloned()
        };
        let entry = match which.at {
            Some(at) => made(at),
            None => backups.and_then(|backups| backups.last()).cloned(),
        };
        let entry = entry.ok_or_else(|| invalid(format!("{key} has no such backup")))?;
        // (The whole copy it was made against, if it was; an error when that is not listed.)
        let whole = made_since(&entry)
            .map(|at| made(at).ok_or_else(|| format!("the whole copy made at {at}, which it needs, is gone")));
        let secrets = passphrases(&state.store, &namespace, &spec);
        let there = state.store.get(&format!("Node/{}", dir.node));
        let address = there.and_then(crate::view::Upstream::of);
        (spec, dir, entry, whole, secrets, address, cap)
    };
    let what = vec![format!("{key} at {} into Volume/{namespace}/{}", entry["at"], dir.name)];
    // (Asked by a node, it was sent here as the node that has the volume: never sent on again.)
    if caller.node().is_some() && dir.node != me {
        return Err(invalid(format!("node {} has that volume, not this node", dir.node)));
    }
    // The volume is another node's: it is asked, for the caller (whom it checks as this node did).
    if dir.node != me {
        let (Some(cluster), Some(there)) = (&shared.cluster, address) else {
            return Err(io(format!("node {} that has the volume has no address yet", dir.node)));
        };
        // (A signed restore goes on as it came: its signature covers the path and body it was made
        // for, so nothing is added to them. Unsigned, the node that has the volume is told the backup
        // this node chose.)
        let carried = match crate::access_sign::current() {
            None => None,
            Some(signed) => match signed.relay {
                Some(relay) => Some(relay),
                None => return Err(invalid("a signed restore cannot be passed on as it came".into())),
            },
        };
        let url = match &carried {
            Some(relay) => format!("https://{}{}", there.address, relay.path),
            None => format!(
                "https://{}/v1/backups/{namespace}/{name}/{}",
                there.address,
                which.path(
                    entry["at"]
                        .as_u64()
                        .ok_or_else(|| invalid("the backup has no time".into()))?
                )
            ),
        };
        // (The node that has the volume, and no other at its address.)
        let client = cluster.to(&there).map_err(io)?;
        // (As long as a volume takes to unpack, and no longer than an hour.)
        let asked = client.post(url).timeout(Duration::from_secs(3600));
        let asked = match carried {
            Some(relay) => asked.body(relay.body),
            None => asked,
        };
        let asked = crate::access_sign::pass_on(asked.header(crate::access::FOR, caller.to_string()));
        let asked = asked.send().await;
        let failed = |e: reqwest::Error| {
            io(format!(
                "asking node {} to restore: {}",
                dir.node,
                crate::cluster::why(&e)
            ))
        };
        let answer = asked.map_err(failed)?;
        let (fine, status) = (answer.status().is_success(), answer.status());
        let said: Value = answer.json().await.map_err(failed)?;
        let outcome = if fine {
            Ok(())
        } else {
            Err(said["error"]
                .as_str()
                .map_or(format!("node {} answered {status}", dir.node), String::from))
        };
        shared.audit.record(&caller, "restore", what, outcome.clone());
        return outcome.map(|()| Json(said)).map_err(invalid);
    }
    let restored = async {
        let _alone = BUSY.write().await;
        let state = shared.logs.parent().ok_or("kithd has no state directory")?;
        let into = crate::root_part::restore(state, &dir)?;
        let into = Destination::for_volume(&into)?;
        let blobs = crate::blobs::dir(&shared);
        let fetch = |entry: Value| {
            let (shared, namespace, spec, blobs) = (&shared, &namespace, &spec, &blobs);
            async move {
                let file: Held = match (entry["blob"].as_str(), entry["object"].as_str(), &spec.s3) {
                    (Some(blob), _, _) => {
                        let blob = crate::blobs::here(shared, &format!("Blob/{namespace}/{blob}")).await?;
                        Held::Blob(blob)
                    }
                    (None, Some(object), Some(s3_spec)) => {
                        download(&bucket(shared, namespace, s3_spec)?, object, blobs, cap).await?
                    }
                    _ => return Err("the backup says neither which blob nor which object it is".to_string()),
                };
                Ok((file.that_was_made(&entry).await?, entry["encrypted"] == true))
            }
        };
        let base = match &whole {
            Some(whole) => Some(fetch(whole.clone()?).await?),
            None => None,
        };
        let files = (fetch(entry.clone()).await?, base);
        let (secrets, lacking) = match secrets {
            Ok((secrets, _)) => (secrets, None),
            Err(why) => (Vec::new(), Some(why)),
        };
        put_back(files, secrets, &blobs, into, cap, which.replace)
            .await
            .map_err(|e| match lacking {
                Some(why) => format!("{e} ({why})"),
                None => e,
            })
    };
    let restored: Result<(), String> = restored.await;
    shared.audit.record(&caller, "restore", what, restored.clone());
    restored.map_err(invalid)?;
    Ok(Json(json!({ "restored": entry, "volume": dir.name, "node": dir.node })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn due(store: &Store, me: &str, now: u64) -> Vec<Job> {
        due_after(store, me, 0, now)
    }

    fn unpack(archive: &Path, dir: &Path, cap: u64) -> Result<(), String> {
        let target = Destination::open(dir).map_err(|e| e.to_string())?;
        super::unpack(archive, &target, cap, false)
    }

    /// `dir` as a Backup archives it, with no passphrase and nothing to compare it with.
    fn archive_sparse(dir: &Path, blobs: &Path) -> Result<(String, u64), String> {
        file::make(dir, blobs, None, None).map(|made| (made.blob, made.size))
    }

    /// The object `object` of `bucket` restored, as a restore does with one that is whole.
    async fn from_bucket(
        bucket: &Bucket,
        object: &str,
        blobs: &Path,
        dir: Destination,
        cap: u64,
        replace: bool,
    ) -> Result<(), String> {
        let file = download(bucket, object, blobs, cap).await?;
        put_back(((file, false), None), Vec::new(), blobs, dir, cap, replace).await
    }

    fn temp(name: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::new(&format!("kith-backup-{name}"))
    }

    #[test]
    fn restore_into_a_dir_swapped_for_a_link_is_refused() {
        let root = temp("moved-parent");
        let (from, blobs, parent) = (root.join("from"), root.join("blobs"), root.join("parent"));
        let (outside, into) = (root.join("outside"), parent.join("volume"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::write(from.join("file"), "restored").unwrap();
        let (name, _) = archive(&from, &blobs).unwrap();
        std::fs::create_dir_all(&into).unwrap();
        let volume = crate::volumes::VolumeDir::from_parts(open_dir(&into).unwrap().into(), into.clone());
        assert!(Destination::for_volume(&volume).is_ok());
        std::fs::create_dir_all(outside.join("volume")).unwrap();
        std::fs::rename(&parent, root.join("moved")).unwrap();
        std::os::unix::fs::symlink(&outside, &parent).unwrap();
        let restored = unpack(&blobs.join(name), &into, u64::MAX);
        assert!(!outside.join("volume/file").exists());
        assert!(restored.is_err());
        assert!(Destination::for_volume(&volume).is_err());
        // An ordinary replacement directory is not the one the root part held, either.
        std::fs::remove_file(&parent).unwrap();
        std::fs::create_dir_all(&into).unwrap();
        assert!(Destination::for_volume(&volume).is_err());
    }

    #[test]
    fn restore_rename_goes_to_the_held_parent_not_the_path() {
        let root = temp("rename-parent");
        let (parent, moved, outside) = (root.join("parent"), root.join("moved"), root.join("outside"));
        for folder in [&parent, &outside] {
            std::fs::create_dir_all(folder.join("v")).unwrap();
            std::fs::create_dir_all(folder.join(".v.restoring")).unwrap();
            std::fs::write(folder.join(".v.restoring/file"), "copy").unwrap();
        }
        let into = Destination::open(&parent.join("v")).unwrap();
        let ready = beside(&into.path).unwrap();
        std::fs::rename(&parent, &moved).unwrap();
        std::os::unix::fs::symlink(&outside, &parent).unwrap();
        into_place(&ready, &into).unwrap();
        assert!(moved.join("v/file").exists());
        assert!(outside.join(".v.restoring/file").exists());
        assert!(!outside.join("v/file").exists());
    }

    #[test]
    fn restore_replace_swaps_only_a_complete_archive() {
        let root = temp("replace-full");
        let (from, blobs, dir) = (root.join("from"), root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::create_dir_all(dir.join("old")).unwrap();
        std::fs::write(dir.join("old/kept"), b"old").unwrap();
        std::fs::write(from.join("new"), b"new").unwrap();
        let tar = blobs.join(archive(&from, &blobs).unwrap().0);
        let dest = Destination::open(&dir).unwrap();
        let scratch = beside(&dest.path).unwrap();
        assert!(super::unpack(&tar, &dest, u64::MAX, false).is_err());
        assert!(super::unpack(&tar, &dest, 1, true).is_err());
        assert_eq!(std::fs::read(dir.join("old/kept")).unwrap(), b"old");
        assert!(!scratch.exists());
        super::unpack(&tar, &dest, u64::MAX, true).unwrap();
        assert!(!dir.join("old").exists());
        assert_eq!(std::fs::read(dir.join("new")).unwrap(), b"new");
        assert!(!scratch.exists());
    }

    #[test]
    fn restore_into_uses_the_selected_volumes_node_size_and_namespace() {
        let mut store = store(json!({}));
        store
            .apply(
                serde_json::from_value(json!({
                    "apiVersion":"kith.dev/v1","kind":"Volume","metadata":{"name":"spare"},
                    "spec":{"node":"b","path":"target","size":"2Mi"}
                }))
                .unwrap(),
            )
            .unwrap();
        let which = Restore {
            at: None,
            into: Some("spare".into()),
            replace: true,
        };
        let (dir, cap) = which.target(&store, "default", "data").unwrap();
        assert_eq!(
            (dir.name.as_str(), dir.node.as_str(), cap),
            ("spare", "b", 2 * 1024 * 1024)
        );
        assert!(which.target(&store, "other", "data").is_err());
        assert_eq!(which.path(54), "restore-to/spare?at=54&replace=true");
        let plain = Restore {
            at: None,
            into: None,
            replace: false,
        };
        assert_eq!(plain.target(&store, "default", "data").unwrap().0.node, "a");
        assert_eq!(plain.path(54), "restore?at=54");
    }

    /// Had by each test that restores, and by the one that counts how many run at a time: [`BUSY`] is the
    /// whole process's, so a restore in another test holds back what that one counts.
    static RESTORES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn backups_due_together_run_three_at_a_time_and_stop_for_a_restore() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _alone = RESTORES.lock().await;
        let running = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let work = parallel((0..7).map(|_| async {
            let n = running.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(n, Ordering::SeqCst);
            assert!(BUSY.try_write().is_err());
            tokio::task::yield_now().await;
            running.fetch_sub(1, Ordering::SeqCst);
        }));
        assert_eq!(work.collect::<Vec<_>>().await.len(), 7);
        assert_eq!(peak.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_backup_archive_restores_byte_for_byte_and_only_into_an_empty_volume() {
        let root = temp("archive");
        let (from, blobs, into) = (root.join("from"), root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(from.join("deep/er")).unwrap();
        std::fs::create_dir_all(&into).unwrap();
        std::fs::write(from.join("a"), b"one").unwrap();
        std::fs::write(from.join("deep/er/b"), vec![7u8; 100_000]).unwrap();
        std::fs::set_permissions(from.join("a"), std::fs::Permissions::from_mode(0o640)).unwrap();
        // A link out of the volume is kept as the link it is; what it points at is not read.
        std::os::unix::fs::symlink("/etc/hostname", from.join("link")).unwrap();

        let (name, size) = archive(&from, &blobs).unwrap();
        assert!(crate::blobs::named(&name) && size > 100_000);
        let default_mode = std::fs::metadata(&into).unwrap().permissions().mode();
        unpack(&blobs.join(&name), &into, u64::MAX).unwrap();
        assert_eq!(std::fs::metadata(&into).unwrap().permissions().mode(), default_mode);
        assert_eq!(std::fs::read(into.join("a")).unwrap(), b"one");
        assert_eq!(std::fs::read(into.join("deep/er/b")).unwrap(), vec![7u8; 100_000]);
        assert_eq!(
            std::fs::metadata(into.join("a")).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            std::fs::read_link(into.join("link")).unwrap(),
            Path::new("/etc/hostname")
        );

        // Not over what is there.
        let refused = unpack(&blobs.join(&name), &into, u64::MAX).unwrap_err();
        assert!(refused.contains("restored into an empty volume"), "{refused}");
    }

    /// What a workload does to its volume while the node archives it: a directory or a
    /// file swapped for a link out of the volume. The walk holds each directory open and
    /// opens nothing through a link, so the link is left out and never followed.
    #[test]
    fn archive_follows_no_link_put_in_its_way() {
        let root = temp("swap");
        let (from, blobs, outside) = (root.join("from"), root.join("blobs"), root.join("outside"));
        std::fs::create_dir_all(from.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(from.join("sub/inner"), b"the volume's own").unwrap();
        std::fs::write(from.join("file"), b"the volume's own").unwrap();
        std::fs::write(outside.join("secret"), b"the node's").unwrap();
        let held = std::fs::File::open(&from).unwrap();
        let seen = |name: &str| std::fs::symlink_metadata(from.join(name)).unwrap();
        let (was_dir, was_file) = (seen("sub"), seen("file"));
        let sub = open_in(&held, "sub".as_ref()).unwrap();

        // Swapped after they were looked at, and after `sub` was walked into.
        std::fs::rename(from.join("sub"), root.join("moved")).unwrap();
        std::os::unix::fs::symlink(&outside, from.join("sub")).unwrap();
        std::fs::remove_file(from.join("file")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), from.join("file")).unwrap();
        assert!(open_in(&held, "sub".as_ref()).is_err() && open_in(&held, "file".as_ref()).is_err());

        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        put(&mut tar, &held, "sub".as_ref(), Path::new("./sub"), &was_dir, false).unwrap();
        put(&mut tar, &held, "file".as_ref(), Path::new("./file"), &was_file, false).unwrap();
        // The directory that was walked into is still the volume's, wherever its name points now.
        pack(&mut tar, &sub, Path::new("./walked"), false).unwrap();
        let (name, _) = tar.into_inner().unwrap().keep(None).unwrap();
        let mut packed = tar::Archive::new(std::fs::File::open(blobs.join(name)).unwrap());
        let mut found = Vec::new();
        for entry in packed.entries().unwrap() {
            let mut entry = entry.unwrap();
            let mut text = String::new();
            std::io::Read::read_to_string(&mut entry, &mut text).unwrap();
            found.push((entry.path().unwrap().display().to_string(), text));
        }
        assert_eq!(found, [("walked/inner".to_string(), "the volume's own".to_string())]);

        // As it is now, links and all: each link is kept as a link, and nothing it names is read.
        let (name, _) = archive(&from, &blobs).unwrap();
        let mut packed = tar::Archive::new(std::fs::File::open(blobs.join(name)).unwrap());
        let kinds: Vec<_> = packed
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.path().unwrap().display().to_string(),
                    entry.header().entry_type().is_symlink(),
                    entry.size(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                (".".to_string(), false, 0),
                ("file".to_string(), true, 0),
                ("sub".to_string(), true, 0)
            ]
        );

        // Directories without end are not walked without end.
        let deep = root.join("deep");
        std::fs::create_dir_all(deep.join("d/".repeat(DEEPEST + 1))).unwrap();
        let said = archive(&deep, &blobs).unwrap_err();
        assert!(said.contains("more than 128 directories deep"), "{said}");
        std::fs::create_dir_all(root.join("fits").join("d/".repeat(DEEPEST - 1))).unwrap();
        archive(&root.join("fits"), &blobs).unwrap();

        // A file that cannot be read is an archive that is not made, not one without it.
        // (Root reads whatever the mode: nothing to see there.)
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(root.join("fits/shut"), b"x").unwrap();
        std::fs::set_permissions(root.join("fits/shut"), std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(root.join("fits/shut")).is_err() {
            let said = archive(&root.join("fits"), &blobs).unwrap_err();
            assert!(said.contains("shut: "), "{said}");
        }
    }

    #[test]
    fn a_backup_archive_cannot_write_outside_the_volume() {
        let root = temp("escape");
        let (blobs, into) = (root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(&into).unwrap();
        // An archive nobody made with kith: an entry that names a path above the volume.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        let path = b"../escaped";
        header.as_old_mut().name[..path.len()].copy_from_slice(path);
        header.set_cksum();
        tar.append(&header, &b"out!"[..]).unwrap();
        let (name, _) = tar.into_inner().unwrap().keep(None).unwrap();
        let _ = unpack(&blobs.join(name), &into, u64::MAX);
        assert!(!root.join("escaped").exists());
    }

    fn store(status: Value) -> Store {
        let mut store = Store::default();
        let resources = [
            json!({ "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "data" },
                    "spec": { "node": "a", "path": "d" } }),
            json!({ "apiVersion": "kith.dev/v1", "kind": "Backup", "metadata": { "name": "nightly" },
                    "spec": { "volume": "data", "every": "1h", "keep": 2 } }),
            json!({ "apiVersion": "kith.dev/v1", "kind": "Backup", "metadata": { "name": "of-nothing" },
                    "spec": { "volume": "none", "every": "1h" } }),
            json!({ "apiVersion": "kith.dev/v1", "kind": "Blob", "metadata": { "name": "x", "namespace": "default" },
                    "spec": { "size": 1 } }),
        ];
        let resources = resources
            .into_iter()
            .map(|r| serde_json::from_value(r).unwrap())
            .collect();
        kith_store::run(&mut store, Command::Apply { resources, at: 0 }).unwrap();
        let statuses = vec![(
            "Backup/default/nightly".to_string(),
            status.as_object().unwrap().clone(),
        )];
        kith_store::run(&mut store, Command::Patch { statuses }).unwrap();
        store
    }

    #[test]
    fn a_backup_is_due_on_its_volumes_node_when_its_time_has_come() {
        let never = store(json!({}));
        let due_on = |store: &Store, node: &str, now: u64| due(store, node, now).len();
        // None yet: due at once, on the node that has the volume and no other.
        assert_eq!((due_on(&never, "a", 5), due_on(&never, "b", 5)), (1, 0));
        assert_eq!(due(&never, "a", 5)[0].key, "Backup/default/nightly");
        let made = store(json!({ "backups": [{ "at": 1000, "blob": "x", "size": 1 }] }));
        assert_eq!((due_on(&made, "a", 4599), due_on(&made, "a", 4600)), (0, 1));
        // One that failed is tried again in ten minutes, not in an hour and not at once.
        let failed = store(json!({ "backups": [{ "at": 1000, "blob": "x", "size": 1 }], "tried": 4600 }));
        assert_eq!((due_on(&failed, "a", 5199), due_on(&failed, "a", 5200)), (0, 1));
    }

    #[test]
    fn a_backup_whose_newest_blob_is_gone_is_made_again_at_once_unless_just_tried() {
        // The newest copy names a Blob the store does not have: due, as images are.
        let lost = store(json!({ "backups": [{ "at": 1000, "blob": "gone", "size": 1 }] }));
        assert_eq!(due(&lost, "a", 1000).len(), 1);
        assert!(due(&lost, "b", 1000).is_empty());
        // Its Blob is there: nothing to do until the hour is up.
        let there = store(json!({ "backups": [{ "at": 1000, "blob": "x", "size": 1 }] }));
        assert!(due(&there, "a", 1000).is_empty());
        // An S3 object is never looked for in the blob store.
        let object = store(json!({ "backups": [{ "at": 1000, "object": "d/n-1.tar", "size": 1 }] }));
        assert!(due(&object, "a", 1000).is_empty());
        // A try that failed is not repeated for ten minutes, then is.
        let tried = store(json!({ "backups": [{ "at": 1000, "blob": "gone", "size": 1 }], "tried": 1000 }));
        assert!(due(&tried, "a", 1599).is_empty());
        assert_eq!(due(&tried, "a", 1600).len(), 1);
    }

    #[test]
    fn an_archive_over_what_one_s3_put_takes_is_refused_by_name_before_it_is_sent() {
        assert_eq!(too_big_for_one_put(5, Some(5)), None);
        assert_eq!(too_big_for_one_put(6, None), None, "an endpoint not held to a limit");
        let why = too_big_for_one_put(6, Some(5)).expect("refused");
        assert!(why.contains("6 bytes") && why.contains("5 bytes"), "{why}");
    }

    #[test]
    fn a_backup_refused_for_its_size_waits_its_every_not_ten_minutes() {
        let refused =
            store(json!({ "backups": [{ "at": 1000, "blob": "x", "size": 1 }], "tried": 2000, "oversize": true }));
        assert!(due(&refused, "a", 2000 + 3599).is_empty());
        assert_eq!(due(&refused, "a", 2000 + 3600).len(), 1);
        // Any other failure is tried again in ten minutes, as before.
        let other = store(json!({ "backups": [{ "at": 1000, "blob": "x", "size": 1 }], "tried": 2000 }));
        assert_eq!(due(&other, "a", 2600).len(), 1);
        // The same wait when the newest copy's Blob is gone: a refused archive is not read again sooner.
        let gone =
            store(json!({ "backups": [{ "at": 1000, "blob": "gone", "size": 1 }], "tried": 2000, "oversize": true }));
        assert!(due(&gone, "a", 2000 + 3599).is_empty());
        assert_eq!(due(&gone, "a", 2000 + 3600).len(), 1);
    }

    #[test]
    fn single_put_limit_is_held_to_on_aws_only() {
        assert_eq!(single_put_limit("https://s3.us-east-1.amazonaws.com"), Some(5 << 30));
        assert_eq!(single_put_limit("https://bucket.s3.amazonaws.com:443"), Some(5 << 30));
        assert_eq!(single_put_limit("https://s3.example.org"), None);
        assert_eq!(single_put_limit("https://minio.lan:9000"), None);
        assert_eq!(single_put_limit("https://amazonaws.com.evil.example"), None);
        assert_eq!(
            single_put_limit("https://s3.cn-north-1.amazonaws.com.cn"),
            Some(5 << 30)
        );
        assert_eq!(
            single_put_limit("https://bucket.s3.amazonaws.com.cn:443"),
            Some(5 << 30)
        );
        assert_eq!(single_put_limit("https://amazonaws.com.cn.evil.example"), None);
    }

    #[test]
    fn a_dead_entry_does_not_push_out_the_good_copy_it_keeps_a_place_from() {
        let store = store(json!({}));
        // The newest copy's Blob is gone; the good one before it must stay with the new one (keep 2).
        let entries = vec![
            json!({ "at": 1, "blob": "x", "size": 1 }),
            json!({ "at": 2, "blob": "gone", "size": 1 }),
        ];
        let (live, _) = restorable(&store, "default", entries);
        let (now_kept, gone) = kept(live, json!({ "at": 3, "blob": "y", "size": 1 }), 2);
        let ats: Vec<u64> = now_kept.iter().map(|e| e["at"].as_u64().unwrap()).collect();
        assert_eq!(ats, [1, 3]);
        assert!(gone.is_empty(), "the good copy is let go: {gone:?}");
    }

    /// An older leader refuses a whole Patch that names `oversize` (the field it does not know). When the
    /// mark was set, the failed-status write must still land: first with `oversize` cleared, then with
    /// `message` and `tried` alone, which every build takes. Otherwise `tried` is never stored and the
    /// archive is made again each round (T-1762 review, K-14).
    #[tokio::test]
    async fn a_failed_backup_status_lands_past_an_older_leader_that_refuses_oversize() {
        let sent = std::sync::Mutex::new(Vec::new());
        let landed = write_failed("the archive is too big", 2000, true, |fields: Value| {
            let older_leader_refuses = fields.get("oversize").is_some();
            sent.lock().unwrap().push(fields);
            async move { if older_leader_refuses { Err("refused") } else { Ok(()) } }
        })
        .await;
        let sent = sent.into_inner().unwrap();
        assert!(landed, "{sent:?}");
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[1], json!({ "message": "the archive is too big", "tried": 2000 }));
    }

    /// A made copy whose status Patch an older leader refused (it named `oversize`) lands without the field:
    /// the copy is listed, not made again (K-43 review). A refusal for size again keeps its reason and leaves
    /// the mark as it was, so it is not cleared (the archive is still too big).
    #[tokio::test]
    async fn a_status_the_older_leader_refused_for_oversize_lands_without_it() {
        let made = json!({
            "backups": [{ "at": 1, "blob": "x", "size": 1 }],
            "message": null,
            "tried": null,
            "oversize": null
        });
        let sent = std::sync::Mutex::new(Vec::new());
        let landed = write_after_refusal(&made, true, None, "refused", 2000, true, |body: Value| {
            let older_leader_refuses = body.get("oversize").is_some();
            sent.lock().unwrap().push(body);
            async move { if older_leader_refuses { Err("refused") } else { Ok(()) } }
        })
        .await;
        assert!(landed);
        assert_eq!(
            sent.into_inner().unwrap(),
            vec![json!({ "backups": [{ "at": 1, "blob": "x", "size": 1 }], "message": null, "tried": null })]
        );

        let too_big = json!({ "message": "the archive is too big", "tried": 2000, "oversize": true });
        let sent = std::sync::Mutex::new(Vec::new());
        let landed = write_after_refusal(
            &too_big,
            true,
            Some("the archive is too big"),
            "refused",
            2000,
            false,
            |body: Value| {
                let older_leader_refuses = body.get("oversize").is_some();
                sent.lock().unwrap().push(body);
                async move { if older_leader_refuses { Err("refused") } else { Ok(()) } }
            },
        )
        .await;
        assert!(landed);
        assert_eq!(
            sent.into_inner().unwrap(),
            vec![json!({ "message": "the archive is too big", "tried": 2000 })]
        );
    }

    /// Only a refusal of the status drops `oversize`: any other failure sends the same fields again, so a mark
    /// set by this Patch lands (K-43 review).
    #[tokio::test]
    async fn a_failure_other_than_a_refusal_resends_the_mark() {
        let fields = json!({ "message": null, "tried": 2000, "oversize": true });
        let sent = std::sync::Mutex::new(Vec::new());
        let landed = write_after_refusal(&fields, false, None, "timed out", 2000, false, |body: Value| {
            sent.lock().unwrap().push(body);
            async { Ok::<(), &str>(()) }
        })
        .await;
        assert!(landed);
        assert_eq!(sent.into_inner().unwrap(), vec![fields]);
    }

    /// The reason a status says is the archive's own when it was not made, and the write's otherwise.
    #[test]
    fn a_status_says_the_archives_reason_when_it_was_not_made() {
        assert_eq!(failure_reason(Some("too big"), "the write failed"), "too big");
        assert_eq!(failure_reason(None, "the write failed"), "the write failed");
        let fields = json!({ "message": "m", "tried": 1, "oversize": true, "backups": [] });
        assert_eq!(
            without_oversize(&fields),
            json!({ "message": "m", "tried": 1, "backups": [] })
        );
    }

    #[tokio::test]
    async fn a_failed_backup_status_is_written_once_when_the_leader_takes_it() {
        let sent = std::sync::Mutex::new(Vec::new());
        let landed = write_failed("the archive is too big", 2000, false, |fields: Value| {
            sent.lock().unwrap().push(fields);
            async { Ok::<(), &str>(()) }
        })
        .await;
        assert!(landed);
        assert_eq!(
            sent.into_inner().unwrap(),
            vec![json!({ "message": "the archive is too big", "tried": 2000 })]
        );
    }

    #[tokio::test]
    async fn an_archive_over_the_limit_is_refused_before_any_put_and_another_store_is_not_held_to_it() {
        let (bucket, objects) = fake_s3().await;
        let blobs = temp("upload");
        std::fs::write(blobs.join("blob"), vec![7u8; 100]).unwrap();
        let refused = upload(&bucket, &blobs, "blob", "k/n-1.tar", 100, Some(10))
            .await
            .unwrap_err();
        assert!(refused.oversize, "{refused:?}");
        assert!(
            refused.why.contains("100 bytes") && refused.why.contains("10 bytes"),
            "{}",
            refused.why
        );
        assert!(objects.lock().unwrap().is_empty(), "a PUT was sent");
        upload(&bucket, &blobs, "blob", "k/n-1.tar", 100, None).await.unwrap();
        assert_eq!(
            objects.lock().unwrap().get("/examplebucket/k/n-1.tar").map(Vec::len),
            Some(100)
        );
    }

    #[test]
    fn backups_asked_now_runs_once_even_after_a_failure() {
        let job = |asked: u64, tried: u64, made: u64| {
            store(json!({
                "asked":asked,"tried":tried,"backups":[{"at":made}]
            }))
        };
        let pending = job(1100, 1099, 1000);
        assert_eq!(due(&pending, "a", 1100).len(), 1);
        assert!(due(&pending, "b", 1100).is_empty());
        assert!(due(&pending, "a", 1099).is_empty());
        assert!(due(&job(1100, 1100, 1000), "a", 1101).is_empty());
        assert!(due(&job(1100, 1099, 1100), "a", 1101).is_empty());
    }

    #[test]
    fn backups_schedule_an_idle_month_does_not_force_an_extra_copy() {
        // Jan 1 to Jan 11 is ten days without a matching tick.
        assert!(!scheduled("0 0 1 * *", 0, 10 * 86400));
        assert!(scheduled("0 0 1 * *", 0, 31 * 86400 + 59));
        assert!(!scheduled("0 0 1 * *", 31 * 86400, 31 * 86400 + 59));
    }

    /// A Backup stored with an `every` under an hour (an older version took it), or a schedule that
    /// fires every minute, is still run no more often than an hour: one archive of a volume at a
    /// time on a node is not a loop that holds the others back.
    #[test]
    fn a_backup_stored_too_often_is_run_no_more_than_hourly() {
        let stored = |spec: Value| {
            let mut store = store(json!({"backups":[{"at":100}]}));
            let mut backup = store.get("Backup/default/nightly").unwrap().clone();
            backup.spec = spec;
            store.apply(backup).unwrap();
            store
        };
        let fast = stored(json!({"volume":"data","every":"1s"}));
        assert!(due(&fast, "a", 100 + 60).is_empty(), "every second is an hour's wait");
        assert_eq!(due(&fast, "a", 100 + BACKUP_MIN_EVERY).len(), 1);
        // An old interval also must not re-create an oversized archive every second.
        let mut refused = fast;
        refused
            .set_status("Backup/default/nightly", Some(json!({"tried":100,"oversize":true})))
            .unwrap();
        assert!(
            due(&refused, "a", 100 + 60).is_empty(),
            "a failed large archive still waits an hour"
        );
        assert_eq!(due(&refused, "a", 100 + BACKUP_MIN_EVERY).len(), 1);
        let minutely = stored(json!({"volume":"data","schedule":"* * * * *"}));
        assert!(
            due(&minutely, "a", 100 + 60).is_empty(),
            "a schedule runs once an hour at most"
        );
        assert_eq!(due(&minutely, "a", 100 + BACKUP_MIN_EVERY).len(), 1);
    }

    /// A schedule's instant that falls inside the minimum since the last copy is delayed until the
    /// minimum has passed, not lost. Rounds are ten seconds apart, `checked` moving as `run` moves
    /// it, and each copy made becomes the last one. An hourly schedule stays hourly; a daily one
    /// still runs after a copy made by hand.
    #[test]
    fn a_schedule_held_back_by_the_minimum_is_delayed_not_lost() {
        let rounds = |mut store: Store, from: u64, to: u64| -> Vec<u64> {
            let (mut checked, mut made) = (0, Vec::new());
            for now in (from..to).step_by(10) {
                let jobs = due_after(&store, "a", checked, now);
                checked = now;
                if !jobs.is_empty() {
                    made.push(now);
                    let status = json!({ "backups": [{ "at": now }] });
                    store.set_status("Backup/default/nightly", Some(status)).unwrap();
                }
            }
            made
        };
        let scheduled_as = |status: Value, schedule: &str| {
            let mut store = store(status);
            let mut backup = store.get("Backup/default/nightly").unwrap().clone();
            backup.spec = json!({"volume":"data","schedule":schedule});
            store.apply(backup).unwrap();
            store
        };
        // The last copy at 11:00:07; rounds on the 3 s grid, so 12:00:03 is 3596 s after it.
        let hourly = scheduled_as(json!({"backups":[{"at":39607}]}), "0 * * * *");
        assert_eq!(rounds(hourly, 39613, 46820), vec![43203, 46803]);
        // A manual copy at 02:30; the 03:00 copy is held back until 03:30, then made.
        let daily = scheduled_as(json!({"backups":[{"at":9000}]}), "0 3 * * *");
        assert_eq!(rounds(daily, 9003, 12700), vec![12603]);
    }

    #[test]
    fn backups_schedule_uses_utc_minutes_and_catches_up_once() {
        let scheduled = |status| {
            let mut store = store(status);
            let mut b = store.get("Backup/default/nightly").unwrap().clone();
            b.spec = json!({"volume":"data","schedule":"0 3 * * *"});
            store.apply(b).unwrap();
            store
        };
        let at = 3 * 3600;
        let before = scheduled(json!({"backups":[{"at":60}]}));
        assert!(due(&before, "a", at - 1).is_empty());
        assert_eq!(due(&before, "a", at).len(), 1);
        assert_eq!(due(&before, "a", at + 61).len(), 1);
        assert!(due_after(&before, "a", at, at + 61).is_empty());
        assert_eq!(due_after(&before, "a", at - 1, at + 61).len(), 1);
        let made = scheduled(json!({"backups":[{"at":at+1}]}));
        assert!(due(&made, "a", at + 59).is_empty());
        assert!(due(&made, "a", at - 5).is_empty());
        assert_eq!(due(&made, "a", at + 86400).len(), 1);
        let failed = scheduled(json!({"tried":at}));
        assert!(due(&failed, "a", at + AGAIN - 1).is_empty());
        assert_eq!(due(&failed, "a", at + AGAIN).len(), 1);
    }

    #[test]
    fn a_backup_blob_another_backup_lists_is_not_let_go() {
        let both = store(json!({ "backups": [{ "at": 1, "blob": "same", "size": 1 }] }));
        assert!(listed(&both, "default", "Backup/default/of-nothing", "same"));
        // Not its own listing, not another namespace's, not another blob.
        assert!(!listed(&both, "default", "Backup/default/nightly", "same"));
        assert!(!listed(&both, "other", "Backup/other/x", "same"));
        assert!(!listed(&both, "default", "Backup/default/of-nothing", "else"));
    }

    #[test]
    fn a_restored_backup_has_no_setuid_program_and_a_failed_one_leaves_the_volume_empty() {
        let root = temp("mask");
        let (from, blobs, into) = (root.join("from"), root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::create_dir_all(&into).unwrap();
        std::fs::write(from.join("tool"), b"#!/bin/sh").unwrap();
        std::fs::set_permissions(from.join("tool"), std::fs::Permissions::from_mode(0o6755)).unwrap();
        let (name, _) = archive(&from, &blobs).unwrap();
        unpack(&blobs.join(&name), &into, u64::MAX).unwrap();
        assert_eq!(
            std::fs::metadata(into.join("tool")).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        // Not an archive at all: nothing is left in the volume, which can be restored into again.
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(root.join("junk"), vec![0xffu8; 4096]).unwrap();
        assert!(unpack(&root.join("junk"), &empty, u64::MAX).is_err());
        assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
        assert!(!root.join(".empty.restoring").exists());
        unpack(&blobs.join(&name), &empty, u64::MAX).unwrap();
    }

    #[test]
    fn backups_beyond_keep_are_let_go_but_never_a_blob_a_kept_one_has() {
        let entry = |at: u64, blob: &str| json!({ "at": at, "blob": blob, "size": 1 });
        let (kept2, gone) = kept(vec![entry(1, "a"), entry(2, "b")], entry(3, "c"), 2);
        assert_eq!((kept2, gone), (vec![entry(2, "b"), entry(3, "c")], vec![entry(1, "a")]));
        // Nothing changed in the volume: the same blob, which stays for the one that is kept.
        let (kept1, gone) = kept(vec![entry(1, "a")], entry(2, "a"), 1);
        assert_eq!((kept1, gone), (vec![entry(2, "a")], vec![]));
        assert_eq!(kept(vec![], entry(1, "a"), 0).0.len(), 1);
    }

    fn example() -> Bucket {
        Bucket {
            endpoint: String::new(),
            bucket: "examplebucket".into(),
            region: "us-east-1".into(),
            prefix: String::new(),
            access: "AKIAIOSFODNN7EXAMPLE".into(), // pragma: allowlist secret
            secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(), // pragma: allowlist secret
            mesh: None,
            anywhere: true,
        }
    }

    #[test]
    fn an_s3_signature_is_the_one_amazons_own_example_has() {
        // "Example: GET Object" of Amazon's "Signature Calculations for the Authorization Header".
        assert_eq!(stamp(1_369_353_600), "20130524T000000Z");
        // (The store's clock is in seconds, which is what a stamp is made of.)
        assert!(stamp(kith_api::store::now()).as_str() > "2025");
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let headers = [
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", empty),
            ("x-amz-date", "20130524T000000Z"),
        ];
        let signed = authorization("GET", "/test.txt", &headers, empty, "20130524T000000Z", &example());
        assert_eq!(
            signed,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41" // pragma: allowlist secret
        );
        assert_eq!(stamp(951_782_400 + 86399), "20000229T235959Z");
    }

    #[test]
    fn an_s3_bucket_is_not_this_machine_a_link_local_address_or_the_mesh() {
        let mesh: std::net::Ipv6Addr = "fd12:3456:789a::".parse().unwrap();
        let may = |at: &str| outside(at.parse().unwrap(), Some(mesh));
        for at in ["192.168.1.20", "10.0.0.5", "93.184.216.34", "2001:db8::1", "fd00:1::1"] {
            assert!(may(at), "{at}");
        }
        let not = [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ];
        for at in not
            .into_iter()
            .chain(["::ffff:169.254.169.254", "fd12:3456:789a:1::1", "224.0.0.1"])
        {
            assert!(!may(at), "{at}");
        }
    }

    #[tokio::test]
    async fn an_s3_request_to_this_machine_is_refused_before_anything_is_sent() {
        let mut bucket = example();
        (bucket.endpoint, bucket.anywhere) = ("https://localhost:1".into(), false);
        let refused = s3(&bucket, reqwest::Method::DELETE, "x.tar", None).await.unwrap_err();
        assert!(refused.contains("a bucket is not on this machine"), "{refused}");
    }

    /// What a bucket would do, on 127.0.0.1: keeps what is put, gives it back, forgets it,
    /// and takes nothing whose signature is not the one its own sum comes to.
    async fn fake_s3() -> (
        Bucket,
        Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>>,
    ) {
        use axum::http::{HeaderMap, Method, StatusCode, Uri};
        let kept = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut bucket = example();
        bucket.endpoint = format!("http://127.0.0.1:{port}");
        let objects = kept.clone();
        let serve = move |method: Method, uri: Uri, headers: HeaderMap, body: axum::body::Bytes| {
            let objects = objects.clone();
            async move {
                let header = |name: &str| {
                    headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string()
                };
                let (host, payload, date) = (header("host"), header("x-amz-content-sha256"), header("x-amz-date"));
                let signed = [
                    ("host", host.as_str()),
                    ("x-amz-content-sha256", payload.as_str()),
                    ("x-amz-date", date.as_str()),
                ];
                let mut bucket = example();
                bucket.endpoint = String::new();
                // (And nothing dated long ago: a real bucket takes a request of the last minutes only.)
                if date.as_str() < "2025"
                    || header("authorization")
                        != authorization(method.as_str(), uri.path(), &signed, &payload, &date, &bucket)
                {
                    return (StatusCode::FORBIDDEN, HeaderMap::new(), Vec::new());
                }
                // (A bucket gives an object a tag, another to other bytes: this one, but in `untagged`.)
                let told = |bytes: &[u8]| {
                    let mut told = HeaderMap::new();
                    if !uri.path().starts_with("/untagged/") {
                        told.insert("etag", format!("\"{}\"", blake3::hash(bytes)).parse().unwrap());
                    }
                    told
                };
                let mut objects = objects.lock().unwrap();
                match method {
                    // (For a test: one that says yes and keeps nothing, or half of it, or lets nobody look.)
                    Method::PUT if objects.contains_key("loses") => return (StatusCode::OK, told(&body), Vec::new()),
                    Method::PUT if objects.contains_key("halves") => {
                        objects.insert(uri.path().to_string(), body[..body.len() / 2].to_vec());
                        return (StatusCode::OK, told(&body), Vec::new());
                    }
                    // (Or keeps other bytes, as many; or answers with another tag than it gave.)
                    Method::PUT if objects.contains_key("swaps") => {
                        let mut other = body.to_vec();
                        *other.last_mut().unwrap() ^= 1;
                        objects.insert(uri.path().to_string(), other);
                        return (StatusCode::OK, told(&body), Vec::new());
                    }
                    Method::HEAD if objects.contains_key("busy") && uri.path().contains(".changes") => {
                        return (StatusCode::SERVICE_UNAVAILABLE, HeaderMap::new(), Vec::new());
                    }
                    Method::HEAD if objects.contains_key("retags") => {
                        let Some(found) = objects.get(uri.path()) else {
                            return (StatusCode::NOT_FOUND, HeaderMap::new(), Vec::new());
                        };
                        let mut told = HeaderMap::new();
                        told.insert("etag", format!("\"another-{}\"", blake3::hash(found)).parse().unwrap());
                        told.insert("content-length", found.len().into());
                        return (StatusCode::OK, told, Vec::new());
                    }
                    Method::HEAD if objects.contains_key("shut") => {
                        return (StatusCode::FORBIDDEN, HeaderMap::new(), Vec::new());
                    }
                    Method::PUT => {
                        objects.insert(uri.path().to_string(), body.to_vec());
                        return (StatusCode::OK, told(&body), Vec::new());
                    }
                    Method::DELETE => drop(objects.remove(uri.path())),
                    _ => {
                        return objects.get(uri.path()).map_or(
                            (StatusCode::NOT_FOUND, HeaderMap::new(), Vec::new()),
                            |found| {
                                let mut told = told(found);
                                told.insert("content-length", found.len().into());
                                (StatusCode::OK, told, found.clone())
                            },
                        );
                    }
                }
                (StatusCode::OK, HeaderMap::new(), Vec::new())
            }
        };
        let app = axum::Router::new()
            .fallback(serve)
            .layer(axum::extract::DefaultBodyLimit::disable());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (bucket, kept)
    }

    /// A tar of files of these sizes (`/` in a name makes a directory of what is before it).
    fn tar_of(blobs: &Path, files: &[(&str, usize)]) -> PathBuf {
        let mut tar = tar::Builder::new(Incoming::new(blobs).unwrap());
        for (name, size) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(*size as u64);
            header.set_mode(0o644);
            tar.append_data(&mut header, name, &vec![9u8; *size][..]).unwrap();
        }
        blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0)
    }

    /// A tar with one GNU sparse entry `hole`: 512 bytes of data at the end of `real` bytes
    /// that say they are all there.
    fn sparse_tar(blobs: &Path, real: u64) -> PathBuf {
        let mut tar = tar::Builder::new(Incoming::new(blobs).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNUSparse);
        header.set_mode(0o644);
        header.set_size(512);
        let gnu = header.as_gnu_mut().unwrap();
        gnu.set_real_size(real);
        gnu.sparse[0].set_offset(real - 512);
        gnu.sparse[0].set_length(512);
        let path = b"hole";
        header.as_old_mut().name[..path.len()].copy_from_slice(path);
        header.set_cksum();
        tar.append(&header, &[7u8; 512][..]).unwrap();
        blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0)
    }

    #[test]
    fn restore_capped_stops_where_the_archive_unpacks_past_the_volumes_size() {
        let root = temp("capped");
        let (blobs, into) = (root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(&into).unwrap();
        // (Each file counts in blocks of 4 KiB: 61,440 bytes.)
        let archive = tar_of(&blobs, &[("a", 60_000), ("b/c", 60_000)]);
        // Over by a byte: an error, the volume empty and nothing beside it.
        let refused = unpack(&archive, &into, 122_879).unwrap_err();
        assert!(refused.contains("more than 122879 bytes"), "{refused}");
        assert_eq!(std::fs::read_dir(&into).unwrap().count(), 0);
        assert!(!root.join(".into.restoring").exists());
        // As much as it may hold: restored. (A volume with no size is `u64::MAX`.)
        unpack(&archive, &into, 122_880).unwrap();
        assert_eq!(std::fs::metadata(into.join("b/c")).unwrap().len(), 60_000);
        // What a killed kithd left beside the volume does not count, and is gone.
        let empty = root.join("empty");
        std::fs::create_dir_all(root.join(".empty.restoring")).unwrap();
        std::fs::write(root.join(".empty.restoring/junk"), vec![0u8; 5000]).unwrap();
        std::fs::create_dir_all(&empty).unwrap();
        unpack(&archive, &empty, u64::MAX).unwrap();
        assert!(!root.join(".empty.restoring").exists());
    }

    #[test]
    fn unpack_meters_an_entry_that_says_it_is_larger_than_its_bytes() {
        // Real: the tar crate gives a GNU sparse entry its whole length as `size()`, and
        // unpacks it as a hole (a file of that length that takes next to no disk), so
        // the meter counts what an archive of the volume afterwards reads, not the tar's bytes.
        let root = temp("sparse");
        let (blobs, into) = (root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(&into).unwrap();
        let real = 64 << 20;
        let archive = sparse_tar(&blobs, real);
        assert!(std::fs::metadata(&archive).unwrap().len() < 4096);
        let refused = unpack(&archive, &into, 1 << 20).unwrap_err();
        assert!(refused.contains("more than 1048576 bytes"), "{refused}");
        assert_eq!(std::fs::read_dir(&into).unwrap().count(), 0);
        assert!(!root.join(".into.restoring").exists());
        unpack(&archive, &into, real).unwrap();
        assert_eq!(std::fs::metadata(into.join("hole")).unwrap().len(), real);
    }

    #[test]
    fn unpack_meters_in_blocks_what_a_directory_or_a_file_of_a_byte_takes() {
        // 300 directories and 300 files of one byte are a few KB of tar, and 600 blocks on a disk.
        let root = temp("blocks");
        let (blobs, into) = (root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(&into).unwrap();
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        for n in 0..300 {
            let mut dir = tar::Header::new_gnu();
            dir.set_entry_type(tar::EntryType::Directory);
            dir.set_size(0);
            dir.set_mode(0o755);
            tar.append_data(&mut dir, format!("d{n}/"), &[][..]).unwrap();
            let mut file = tar::Header::new_gnu();
            file.set_size(1);
            file.set_mode(0o644);
            tar.append_data(&mut file, format!("d{n}/f"), &[1u8][..]).unwrap();
        }
        let archive = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        let refused = unpack(&archive, &into, 1 << 20).unwrap_err();
        assert!(refused.contains("more than 1048576 bytes"), "{refused}");
        assert_eq!(std::fs::read_dir(&into).unwrap().count(), 0);
        assert!(!root.join(".into.restoring").exists());
        unpack(&archive, &into, 4 << 20).unwrap();
        assert_eq!(std::fs::metadata(into.join("d299/f")).unwrap().len(), 1);
    }

    /// A directory entry of a tar, of this mode.
    fn dir_entry<W: std::io::Write>(tar: &mut tar::Builder<W>, path: &str, mode: u32) {
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        dir.set_mode(mode);
        tar.append_data(&mut dir, path, &[][..]).unwrap();
    }

    #[test]
    fn unpack_holds_no_more_directories_than_the_archive_is_deep() {
        let root = temp("wide");
        let (blobs, to) = (root.join("blobs"), root.join("to"));
        std::fs::create_dir_all(&to).unwrap();
        let to = to.canonicalize().unwrap();
        // Ten thousand side by side: one held at a time.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        for n in 0..10_000 {
            dir_entry(&mut tar, &format!("d{n}/"), 0o755);
        }
        let wide = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        let most = unpack_to(&wide, &to, 0, u64::MAX).unwrap();
        assert!(most <= 2, "{most}");
        assert!(to.join("d9999").is_dir());
        // Kith's own, five deep: five.
        let from = root.join("from");
        std::fs::create_dir_all(from.join("a/b/c/d/e")).unwrap();
        std::fs::create_dir_all(from.join("z")).unwrap();
        let (name, _) = archive(&from, &blobs).unwrap();
        let again = root.join("again");
        std::fs::create_dir_all(&again).unwrap();
        assert_eq!(
            unpack_to(&blobs.join(name), &again.canonicalize().unwrap(), 0, u64::MAX).unwrap(),
            5
        );
        // Deeper than an archive kith makes: refused.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        let mut path = String::new();
        for _ in 0..=DEEPEST {
            path.push_str("d/");
            dir_entry(&mut tar, &path, 0o755);
        }
        let deepest = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        let deep = root.join("deep");
        std::fs::create_dir_all(&deep).unwrap();
        let said = unpack_to(&deepest, &deep.canonicalize().unwrap(), 0, u64::MAX).unwrap_err();
        assert!(said.to_string().contains("more than 128 directories deep"), "{said}");
        // One entry 200 deep, with none of the 199 above it said: refused as well.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        dir_entry(&mut tar, &"e/".repeat(200), 0o755);
        let one = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        let deep = root.join("deeper");
        std::fs::create_dir_all(&deep).unwrap();
        let said = unpack_to(&one, &deep.canonicalize().unwrap(), 0, u64::MAX).unwrap_err();
        assert!(said.to_string().contains("more than 128 directories deep"), "{said}");
        // A file in 128: unpacked; in 129 (the tar crate would make them): refused.
        for (dirs, fits) in [(DEEPEST, true), (DEEPEST + 1, false)] {
            let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
            let mut file = tar::Header::new_gnu();
            file.set_size(1);
            file.set_mode(0o644);
            tar.append_data(&mut file, format!("{}f", "f/".repeat(dirs)), &[1u8][..])
                .unwrap();
            let filed = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
            let deep = root.join(format!("file{dirs}"));
            std::fs::create_dir_all(&deep).unwrap();
            let unpacked = unpack_to(&filed, &deep.canonicalize().unwrap(), 0, u64::MAX);
            assert_eq!(unpacked.is_ok(), fits, "{dirs}: {unpacked:?}");
            // What a restore takes, the Volume's next backup packs again.
            if fits {
                archive(&deep, &blobs).unwrap();
            }
        }
        // An old header's name that ends in `/` is a directory to the tar crate, whatever
        // its type: as deep as one, and held as one (shut, with a file in it after).
        for (dirs, fits) in [(DEEPEST, true), (DEEPEST + 1, false)] {
            let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
            let mut old = tar::Header::new_gnu();
            old.set_entry_type(tar::EntryType::Regular);
            old.set_size(0);
            old.set_mode(0o755);
            for depth in 1..dirs {
                tar.append_data(&mut old, "o/".repeat(depth), &[][..]).unwrap();
            }
            old.set_mode(0o500);
            tar.append_data(&mut old, "o/".repeat(dirs), &[][..]).unwrap();
            let mut file = tar::Header::new_gnu();
            file.set_size(1);
            file.set_mode(0o644);
            tar.append_data(&mut file, format!("{}f", "o/".repeat(dirs)), &[1u8][..])
                .unwrap();
            let olds = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
            let deep = root.join(format!("old{dirs}"));
            std::fs::create_dir_all(&deep).unwrap();
            let unpacked = unpack_to(&olds, &deep.canonicalize().unwrap(), 0, u64::MAX);
            let deeper = |e: &std::io::Error| e.to_string().contains("more than 128 directories deep");
            assert!(
                if fits {
                    unpacked.is_ok()
                } else {
                    unpacked.as_ref().is_err_and(deeper)
                },
                "{dirs}: {unpacked:?}"
            );
            if fits {
                let last = deep.join("o/".repeat(dirs));
                let mode = std::fs::metadata(&last).unwrap().permissions().mode();
                assert_eq!(mode & 0o7777, 0o500);
                assert_eq!(std::fs::read(last.join("f")).unwrap(), [1]);
                std::fs::set_permissions(&last, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        // A directory's time past what the clock holds: unpacked, with no time given.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        let mut late = tar::Header::new_gnu();
        late.set_entry_type(tar::EntryType::Directory);
        late.set_size(0);
        late.set_mode(0o755);
        late.set_mtime(u64::MAX);
        tar.append_data(&mut late, "late/", &[][..]).unwrap();
        let latest = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        let later = root.join("later");
        std::fs::create_dir_all(&later).unwrap();
        unpack_to(&latest, &later.canonicalize().unwrap(), 0, u64::MAX).unwrap();
        assert!(later.join("late").is_dir());
    }

    #[test]
    fn unpack_gives_each_directory_its_mode_owner_and_time_in_a_depth_first_archive() {
        use std::os::unix::fs::MetadataExt;
        let root = temp("modes");
        let (from, blobs, into) = (root.join("from"), root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(from.join("deep/er/est")).unwrap();
        std::fs::create_dir_all(from.join("shut")).unwrap();
        std::fs::create_dir_all(&into).unwrap();
        std::fs::write(from.join("deep/er/est/f"), b"x").unwrap();
        // Read-only for its owner, with a file in it.
        std::fs::write(from.join("shut/in"), b"kept").unwrap();
        let dirs = [
            ("deep/er/est", 0o700, 3_000_000),
            ("deep/er", 0o711, 2_000_000),
            ("deep", 0o750, 1_000_000),
            ("shut", 0o500, 4_000_000),
        ];
        let at = |secs: u64| std::time::UNIX_EPOCH + Duration::from_secs(secs);
        for (path, mode, time) in dirs {
            std::fs::File::open(from.join(path))
                .unwrap()
                .set_modified(at(time))
                .unwrap();
            std::fs::set_permissions(from.join(path), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let (name, _) = archive(&from, &blobs).unwrap();
        unpack(&blobs.join(name), &into, u64::MAX).unwrap();
        for (path, mode, time) in dirs {
            let (was, is) = (
                std::fs::metadata(from.join(path)).unwrap(),
                std::fs::metadata(into.join(path)).unwrap(),
            );
            assert_eq!(is.mode() & 0o7777, mode, "{path}");
            assert_eq!(is.modified().unwrap(), at(time), "{path}");
            assert_eq!((is.uid(), is.gid()), (was.uid(), was.gid()), "{path}");
        }
        assert_eq!(std::fs::read(into.join("shut/in")).unwrap(), b"kept");
        for shut in [from.join("shut"), into.join("shut")] {
            std::fs::set_permissions(shut, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    /// The mode and time of what is outside the directory an unpack is in.
    fn mode_and_time(path: &Path) -> (u32, std::time::SystemTime) {
        let seen = std::fs::metadata(path).unwrap();
        (seen.permissions().mode() & 0o7777, seen.modified().unwrap())
    }

    #[test]
    fn unpack_link_put_where_a_directory_was_gets_no_mode_or_time_outside() {
        let root = temp("relink");
        let (blobs, outside) = (root.join("blobs"), root.join("outside"));
        std::fs::create_dir_all(outside.join("d")).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(outside.join("d"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let before = (mode_and_time(&outside), mode_and_time(&outside.join("d")));
        // An archive that makes a directory and later puts a link where it was, or where
        // one above it was: refused by the tar crate, or unpacked; either way nothing outside changes.
        let link = |tar: &mut tar::Builder<Incoming>, path: &str| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            tar.append_link(&mut header, path, &outside).unwrap();
        };
        for (dirs, at) in [(&["d/"][..], "d"), (&["e/", "e/d/"][..], "e")] {
            let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
            for dir in dirs {
                dir_entry(&mut tar, dir, 0o777);
            }
            link(&mut tar, at);
            let archive = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
            let into = root.join(format!("into-{at}"));
            std::fs::create_dir_all(&into).unwrap();
            let _ = unpack(&archive, &into, u64::MAX);
            assert_eq!((mode_and_time(&outside), mode_and_time(&outside.join("d"))), before);
        }
        // A link first, then a directory entry of its name that is shut to its owner (the
        // one the unpack opens again): refused, and what the link names keeps its mode.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        link(&mut tar, "d");
        dir_entry(&mut tar, "d/", 0o500);
        let archive = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        let into = root.join("into-first");
        std::fs::create_dir_all(&into).unwrap();
        assert!(unpack(&archive, &into, u64::MAX).is_err());
        assert_eq!((mode_and_time(&outside), mode_and_time(&outside.join("d"))), before);
        // Where the tar crate's own refusal is not what stops it: a directory the unpack is in,
        // swapped for a link before it is given its mode and time, is left as it is.
        let to = root.join("to");
        std::fs::create_dir_all(to.join("x")).unwrap();
        std::os::unix::fs::symlink(&outside, to.join("d")).unwrap();
        std::os::unix::fs::symlink(&outside, to.join("x/up")).unwrap();
        let to = to.canonicalize().unwrap();
        for path in ["d", "x/up/d"] {
            let swapped = Inside {
                path: PathBuf::from(path),
                mode: Some(0o777),
                time: Some(std::time::UNIX_EPOCH),
            };
            close(&to, swapped).unwrap();
        }
        assert_eq!((mode_and_time(&outside), mode_and_time(&outside.join("d"))), before);
    }

    #[test]
    fn restore_that_cannot_move_into_place_leaves_the_volumes_directory_as_it_was() {
        use std::os::unix::fs::MetadataExt;
        let root = temp("move");
        let (beside, dir) = (root.join(".v.restoring"), root.join("v"));
        std::fs::create_dir_all(beside.join("restored")).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o701)).unwrap();
        let inode = std::fs::metadata(&dir).unwrap().ino();
        // What the Volume's workload wrote meanwhile: the move fails, and nothing was removed first.
        std::fs::write(dir.join("late"), b"its own").unwrap();
        let refused = into_place(&beside, &Destination::open(&dir).unwrap()).unwrap_err();
        assert!(refused.contains("restored into an empty volume"), "{refused}");
        let now = std::fs::metadata(&dir).unwrap();
        assert_eq!((now.ino(), now.mode() & 0o7777), (inode, 0o701));
        assert_eq!(std::fs::read(dir.join("late")).unwrap(), b"its own");
        assert!(!beside.exists());
        // Empty: the unpacked directory is renamed over it.
        std::fs::remove_file(dir.join("late")).unwrap();
        std::fs::create_dir_all(beside.join("restored")).unwrap();
        into_place(&beside, &Destination::open(&dir).unwrap()).unwrap();
        assert!(dir.join("restored").is_dir() && !beside.exists());
    }

    /// What a move that fails on an empty Volume leaves: the Volume's own directory, mode
    /// 0701 and all (the old way removed it first and made it again with kithd's mode).
    #[test]
    fn restore_that_cannot_move_into_an_empty_volume_keeps_its_directory() {
        use std::os::unix::fs::MetadataExt;
        let root = temp("moveempty");
        let (beside, dir) = (root.join(".v.restoring"), root.join("v"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o701)).unwrap();
        let inode = std::fs::metadata(&dir).unwrap().ino();
        // Nothing beside it to move: the rename fails.
        assert!(into_place(&beside, &Destination::open(&dir).unwrap()).is_err());
        let now = std::fs::metadata(&dir).unwrap();
        assert_eq!((now.ino(), now.mode() & 0o7777), (inode, 0o701));
    }

    #[test]
    fn unpack_that_fails_after_a_shut_directory_leaves_nothing_beside() {
        // (Root empties a shut directory anyway: nothing to see there.)
        if std::fs::metadata("/proc/self").is_ok_and(|me| std::os::unix::fs::MetadataExt::uid(&me) == 0) {
            eprintln!("skipped: as root, a shut directory shuts no one out");
            return;
        }
        let root = temp("shutleft");
        let (blobs, dir) = (root.join("blobs"), root.join("v"));
        std::fs::create_dir_all(&dir).unwrap();
        let beside = root.join(".v.restoring");
        // A directory shut to its owner, with a file in it, closed by the file after it
        // (the three take the cap's three blocks); then one more than the cap.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        dir_entry(&mut tar, "shut/", 0o500);
        let mut file = tar::Header::new_gnu();
        file.set_size(5);
        file.set_mode(0o644);
        tar.append_data(&mut file, "shut/in", &b"hello"[..]).unwrap();
        tar.append_data(&mut file, "after", &b"after"[..]).unwrap();
        file.set_size(BLOCK * 4);
        tar.append_data(&mut file, "big", &vec![0u8; BLOCK as usize * 4][..])
            .unwrap();
        let archive = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        assert!(unpack(&archive, &dir, BLOCK * 3).is_err());
        assert!(!beside.exists(), "a shut directory kept what was unpacked");
        // One left from before, shut: the next restore takes its place.
        std::fs::create_dir_all(beside.join("shut")).unwrap();
        std::fs::write(beside.join("shut/in"), b"old").unwrap();
        std::fs::set_permissions(beside.join("shut"), std::fs::Permissions::from_mode(0o500)).unwrap();
        unpack(&archive, &dir, u64::MAX).unwrap();
        assert_eq!(std::fs::read(dir.join("shut/in")).unwrap(), b"hello");
        assert!(!beside.exists());
        std::fs::set_permissions(dir.join("shut"), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn unpack_refuses_headers_longer_than_a_path_and_sizes_that_wrap() {
        let root = temp("headers");
        let blobs = root.join("blobs");
        let to = root.join("to");
        std::fs::create_dir_all(&to).unwrap();
        let to = to.canonicalize().unwrap();
        // A long name a path can have: unpacked.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        let long = format!("{}/{}", "a".repeat(200), "b".repeat(200));
        dir_entry(&mut tar, &format!("{long}/"), 0o755);
        let fine = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        unpack_to(&fine, &to, 0, u64::MAX).unwrap();
        assert!(to.join(&long).is_dir());
        // A long name of a MiB: refused before it is read whole.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        dir_entry(&mut tar, &format!("{}/", "c".repeat(1 << 20)), 0o755);
        let huge = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        let said = unpack_to(&huge, &to, 0, u64::MAX).unwrap_err();
        assert!(said.to_string().contains("headers of more than"), "{said}");
        // A size near 2^64 (base-256): over the cap, not wrapped to nothing.
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        let mut big = tar::Header::new_gnu();
        big.set_size(u64::MAX - 1024);
        big.set_mode(0o644);
        big.set_path("big").unwrap();
        big.set_cksum();
        std::io::Write::write_all(tar.get_mut(), big.as_bytes()).unwrap();
        let wraps = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        let said = unpack_to(&wraps, &to, 0, 1 << 40).unwrap_err();
        assert!(said.to_string().contains("more than the Volume may hold"), "{said}");
        // Cut short where an entry's last block is padded out: refused, not taken for the end.
        // (Written as it is: a tar::Builder would end it with two blocks of zeros.)
        let mut short = Incoming::new(&blobs).unwrap();
        let mut cut = tar::Header::new_gnu();
        cut.set_size(1);
        cut.set_mode(0o644);
        cut.set_path("cut").unwrap();
        cut.set_cksum();
        std::io::Write::write_all(&mut short, cut.as_bytes()).unwrap();
        std::io::Write::write_all(&mut short, b"x").unwrap();
        let short = blobs.join(short.keep(None).unwrap().0);
        let said = unpack_to(&short, &to, 0, u64::MAX).unwrap_err();
        assert!(said.to_string().contains("ends inside an entry"), "{said}");
    }

    /// The file `name` in `dir`, `len` bytes long, with `data` at each of `at` and holes between:
    /// whether this filesystem has holes.
    fn holey(dir: &Path, name: &str, len: u64, at: &[u64], data: &[u8]) -> bool {
        use std::os::unix::fs::{FileExt, MetadataExt};
        std::fs::create_dir_all(dir).unwrap();
        let file = std::fs::File::create(dir.join(name)).unwrap();
        file.set_len(len).unwrap();
        for at in at {
            file.write_all_at(data, *at).unwrap();
        }
        file.metadata().unwrap().blocks() * 512 < len
    }

    /// A VM's disk is mostly holes. Its backup is as big as its data, and a restore gives the
    /// same bytes back with the holes still holes.
    #[test]
    fn a_backup_of_a_sparse_file_takes_its_data_only_and_restores_the_same() {
        use std::os::unix::fs::MetadataExt;
        let root = temp("sparse-files");
        let (from, blobs, into) = (root.join("from"), root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(&into).unwrap();
        let mib = 1u64 << 20;
        // (More runs than a header holds, and than one map after it: four and twenty-one.)
        let many: Vec<u64> = (0..60).map(|run| run * mib).collect();
        holey(&from, "many", 64 * mib, &many, &[7; 5000]);
        holey(&from, "few", 64 * mib, &[mib], &[8; 4096]);
        holey(&from, "ends-in-data", 16 * mib + 100, &[16 * mib], &[9; 100]);
        let holes = holey(&from, "none", 64 * mib, &[], &[]);
        std::fs::write(from.join("plain"), "plain").unwrap();
        std::fs::write(from.join("z-after"), "after").unwrap();
        if !holes {
            return;
        }
        let (name, size) = archive_sparse(&from, &blobs).unwrap();
        assert!(size < 2 * mib, "{size}");
        unpack(&blobs.join(name), &into, u64::MAX).unwrap();
        for file in ["many", "few", "none", "ends-in-data", "plain", "z-after"] {
            let (was, is) = (std::fs::read(from.join(file)), std::fs::read(into.join(file)));
            assert!(was.unwrap() == is.unwrap(), "{file}");
        }
        assert!(std::fs::metadata(into.join("many")).unwrap().blocks() * 512 < 2 * mib);
        // What others read (a layer, a replica's copy, a download) has every byte.
        let (_, whole) = archive(&from, &blobs).unwrap();
        assert!(whole > 200 * mib, "{whole}");
    }

    /// A file with more holes than a map may list goes in too, its smallest holes as data, and
    /// what was cut off a file while it is read is zeros, so that the entry is as long as said.
    #[test]
    fn a_sparse_entry_keeps_to_its_map_however_many_holes_there_are() {
        let root = temp("sparse-many");
        let (from, blobs, into) = (root.join("from"), root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(&into).unwrap();
        let at: Vec<u64> = (0..RUNS as u64 + 500).map(|run| run * 16384).collect();
        if !holey(&from, "disk", at.len() as u64 * 16384, &at, &[5; 4096]) {
            return;
        }
        let file = std::fs::File::open(from.join("disk")).unwrap();
        let runs = data_runs(&file, &file.metadata().unwrap());
        assert!(runs.is_none_or(|runs| runs.len() <= RUNS));
        let (name, _) = archive_sparse(&from, &blobs).unwrap();
        unpack(&blobs.join(name), &into, u64::MAX).unwrap();
        assert!(std::fs::read(from.join("disk")).unwrap() == std::fs::read(into.join("disk")).unwrap());
        let mut read = Vec::new();
        let mut cut = Runs::new(file, vec![(0, 4096), (1 << 40, 512)]);
        std::io::Read::read_to_end(&mut cut, &mut read).unwrap();
        assert_eq!((read.len(), read[0], read[4096]), (4608, 5, 0));
    }

    /// A GNU sparse entry that says it is near 2^64 bytes long, with sparse maps after it
    /// (the tar crate adds 512 to where the next entry starts for each map, unchecked, past
    /// where its length put it): refused by name, as every sparse entry with maps after it is.
    #[test]
    fn unpack_sparse_entry_near_two_to_the_64_fails() {
        let root = temp("sparsewrap");
        let blobs = root.join("blobs");
        let to = root.join("to");
        std::fs::create_dir_all(&to).unwrap();
        let to = to.canonicalize().unwrap();
        let huge = u64::MAX - 2048;
        let mut tar = tar::Builder::new(Incoming::new(&blobs).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNUSparse);
        header.set_mode(0o644);
        header.set_size(huge);
        header.set_path("hole").unwrap();
        let gnu = header.as_gnu_mut().unwrap();
        gnu.set_real_size(huge);
        gnu.sparse[0].set_offset(0);
        gnu.sparse[0].set_length(huge);
        gnu.set_is_extended(true);
        header.set_cksum();
        std::io::Write::write_all(tar.get_mut(), header.as_bytes()).unwrap();
        for more in [true, true, true, false] {
            let mut map = tar::GnuExtSparseHeader::new();
            map.set_is_extended(more);
            std::io::Write::write_all(tar.get_mut(), map.as_bytes()).unwrap();
        }
        std::io::Write::write_all(tar.get_mut(), &[7u8; 4096]).unwrap();
        let archive = blobs.join(tar.into_inner().unwrap().keep(None).unwrap().0);
        // (Refused by kithd before the tar crate adds the maps up: no panic to catch, in a
        // debug or a release build.)
        for cap in [1 << 40, u64::MAX] {
            let said = unpack_to(&archive, &to, 0, cap).unwrap_err();
            assert!(said.to_string().contains("extended sparse map"), "{cap}: {said}");
        }
    }

    /// Restoring `x` leaves alone the directory `x.restoring` beside it (a Volume of that
    /// name, or a system Volume's path), when the restore fails and when it is done.
    #[test]
    fn restore_leaves_a_directory_named_like_its_own_with_restoring_after_it() {
        let root = temp("othername");
        let (blobs, dir, other) = (root.join("blobs"), root.join("x"), root.join("x.restoring"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("data"), b"its own").unwrap();
        let archive = tar_of(&blobs, &[("a", 60_000)]);
        assert!(unpack(&archive, &dir, 4096).is_err());
        assert_eq!(std::fs::read(other.join("data")).unwrap(), b"its own");
        unpack(&archive, &dir, u64::MAX).unwrap();
        assert_eq!(std::fs::read(other.join("data")).unwrap(), b"its own");
        assert!(dir.join("a").is_file() && !root.join(".x.restoring").exists());
    }

    /// Removing what an unpack left holds the directories it is inside of, not each one it
    /// has seen: a thousand side by side are two at once. A shut one is opened and emptied,
    /// and a link is not followed.
    #[test]
    fn remove_unpacked_holds_the_directories_it_is_inside_of() {
        let root = temp("remove");
        let (beside, outside) = (root.join(".v.restoring"), root.join("outside"));
        std::fs::create_dir_all(outside.join("shut")).unwrap();
        std::fs::set_permissions(outside.join("shut"), std::fs::Permissions::from_mode(0o500)).unwrap();
        for n in 0..1000 {
            let side = beside.join(format!("s{n}"));
            std::fs::create_dir_all(&side).unwrap();
            std::fs::write(side.join("f"), b"x").unwrap();
            std::fs::set_permissions(&side, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        std::fs::create_dir_all(beside.join("a/b/c/d/e")).unwrap();
        std::os::unix::fs::symlink(&outside, beside.join("out")).unwrap();
        assert_eq!(remove_unpacked(&beside), 6);
        assert!(!beside.exists());
        assert_eq!(mode_and_time(&outside.join("shut")).0, 0o500);
        // Deeper than an unpack makes: the walk holds no more than that, and the removal
        // takes the rest.
        std::fs::create_dir_all(beside.join("d/".repeat(DEEPEST + 5))).unwrap();
        assert_eq!(remove_unpacked(&beside), DEEPEST + 1);
        assert!(!beside.exists());
        // Nothing there: nothing held.
        assert_eq!(remove_unpacked(&beside), 0);
        std::fs::set_permissions(outside.join("shut"), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// A chain 2,000 directories deep under what an unpack left (more than `remove_dir_all`
    /// holds descriptors for) is freed, and no level is left beside it.
    #[test]
    fn remove_unpacked_deep_chain_is_freed() {
        crate::controller::storage::tests::few_files(
            concat!(module_path!(), "::remove_unpacked_deep_chain_is_freed"),
            || {
                let root = temp("deep-chain");
                let beside = root.join(".v.restoring");
                std::fs::create_dir_all(&beside).unwrap();
                crate::controller::storage::tests::chain(&beside, 2000);
                remove_unpacked(&beside);
                let left: Vec<_> = std::fs::read_dir(&root)
                    .unwrap()
                    .flatten()
                    .map(|e| e.file_name())
                    .collect();
                assert!(left.is_empty(), "{left:?}");
            },
        );
    }

    #[tokio::test]
    async fn restore_from_a_bucket_leaves_no_download_when_it_is_refused_or_done() {
        let root = temp("leftover");
        let (made, blobs) = (root.join("made"), root.join("blobs"));
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (bucket, kept) = fake_s3().await;
        let tar = std::fs::read(tar_of(&made, &[("a", 60_000), ("b/c", 60_000)])).unwrap();
        kept.lock()
            .unwrap()
            .insert("/examplebucket/junk.tar".into(), vec![0xffu8; 4096]);
        kept.lock().unwrap().insert("/examplebucket/good.tar".into(), tar);
        let left = || std::fs::read_dir(&blobs).map_or(0, |files| files.count());
        // Not an archive; over the Volume's size; restored.
        for (object, cap, fine) in [
            ("junk.tar", u64::MAX, false),
            ("good.tar", 4096, false),
            ("good.tar", u64::MAX, true),
        ] {
            let into = root.join(format!("into-{object}-{cap}"));
            std::fs::create_dir_all(&into).unwrap();
            let restored = from_bucket(&bucket, object, &blobs, Destination::open(&into).unwrap(), cap, false).await;
            assert_eq!(restored.is_ok(), fine, "{object} {cap}: {restored:?}");
            assert_eq!(left(), 0, "{object} {cap}");
            assert_eq!(into.join("b/c").exists(), fine);
        }
    }

    /// What a peer or a bucket does that sends without end: `bytes` of them, in chunks and
    /// with no length said first. On 127.0.0.1.
    async fn endless(bytes: usize) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let serve = move || async move {
            let chunks = (0..bytes / 10_000).map(|_| Ok::<_, std::io::Error>(vec![1u8; 10_000]));
            axum::body::Body::from_stream(futures_util::stream::iter(chunks))
        };
        tokio::spawn(async move { axum::serve(listener, axum::Router::new().fallback(serve)).await });
        url
    }

    #[tokio::test]
    async fn restore_capped_stops_a_download_past_the_size_and_leaves_nothing() {
        let root = temp("download");
        let blobs = root.join("blobs");
        // Chunked, no length said: counted as it comes.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut answer = reqwest::get(endless(300_000).await).await.unwrap();
        let mut incoming = Incoming::new(&blobs).unwrap();
        let said = receive(&mut answer, &mut incoming, QUIET, 100_000).await.unwrap_err();
        assert!(said.contains("more than 100000 bytes"), "{said}");
        drop(incoming);
        assert_eq!(std::fs::read_dir(&blobs).unwrap().count(), 0);
        // The same, from a bucket that says its length: refused before a byte is taken.
        let (bucket, kept) = fake_s3().await;
        kept.lock()
            .unwrap()
            .insert("/examplebucket/big.tar".into(), vec![3u8; 300_000]);
        let mut answer = s3(&bucket, reqwest::Method::GET, "big.tar", None).await.unwrap();
        let mut incoming = Incoming::new(&blobs).unwrap();
        let said = receive(&mut answer, &mut incoming, QUIET, 100_000).await.unwrap_err();
        assert!(said.contains("more than 100000 bytes"), "{said}");
        // As much as it may: taken whole.
        let mut answer = s3(&bucket, reqwest::Method::GET, "big.tar", None).await.unwrap();
        receive(&mut answer, &mut incoming, QUIET, 300_000).await.unwrap();
        assert_eq!(incoming.keep(None).unwrap().1, 300_000);
        // A tar's own overhead is let through: the size, doubled and a megabyte.
        assert_eq!(download_cap(100), 1_048_776);
        assert_eq!(download_cap(u64::MAX), u64::MAX);
    }

    /// The whole way, as a node goes it: a whole copy, two of what changed, one after the passphrase
    /// changed (whole again), each listed in the status, and each restored from what the store lists.
    #[tokio::test]
    async fn an_incremental_encrypted_backup_is_made_listed_and_restored() {
        let _alone = RESTORES.lock().await;
        let (shared, _dir) = crate::blobs::shared_with_blobs("backup-incremental", &[]).await;
        shared.write_at(Command::MarkFields).await.unwrap();
        let state = shared.logs.parent().unwrap().to_path_buf();
        let me = shared.members.me().to_string();
        let applied = |resources: Value| {
            let resources = serde_json::from_value(resources).unwrap();
            shared.submit(Command::Apply { resources, at: 1 })
        };
        let resource = |kind: &str, name: &str, spec: Value| {
            json!({ "apiVersion": "kith.dev/v1", "kind": kind,
                    "metadata": { "name": name, "namespace": "default" }, "spec": spec })
        };
        let secret = |data: Value| resource("Secret", "sealed", json!({ "data": data }));
        applied(json!([
            resource("Volume", "data", json!({ "node": me, "path": "data" })),
            resource("Volume", "spare", json!({ "node": me, "path": "spare" })),
            secret(json!({ "passphrase": "the first passphrase of them" })),
            resource(
                "Backup",
                "nightly",
                json!({ "volume": "data", "every": "24h", "keep": 2, "incremental": true, "encryptedWith": "sealed" })
            ),
        ]))
        .await
        .unwrap();
        let key = "Backup/default/nightly";
        let listed = || {
            let held = shared.store.lock().unwrap();
            let status = held.store.get(key).unwrap().status.clone();
            status.map_or(vec![], |status| {
                status["backups"].as_array().cloned().unwrap_or_default()
            })
        };
        let volume = {
            let held = shared.store.lock().unwrap();
            crate::volumes::dir(&held.store, "default", "data").unwrap()
        };
        let files = crate::root_part::volume(&state, &volume).unwrap();
        let mut noise = vec![0; 8 << 20];
        blake3::Hasher::new().finalize_xof().fill(&mut noise);
        std::fs::write(files.held().join("big"), &noise).unwrap();
        // One round of `run` at `at`, after `note` was written.
        let round = async |at: u64| {
            std::fs::write(files.held().join("note"), at.to_string()).unwrap();
            let mut jobs = {
                let held = shared.store.lock().unwrap();
                due_after(&held.store, &me, 0, at)
            };
            let mut job = jobs.pop().expect("one is due");
            assert!(jobs.is_empty());
            let new = make(&shared, &state, &mut job, at).await.unwrap();
            let (there, _) = restorable(&shared.store.lock().unwrap().store, "default", job.backups.clone());
            let (kept, gone) = kept(there, new, job.spec.keep.unwrap() as usize);
            let fields = made_fields(kept, false).as_object().unwrap().clone();
            let statuses = vec![(key.to_string(), fields)];
            shared.submit(Command::Patch { statuses }).await.unwrap();
            for old in &gone {
                forget(&shared, &job, old).await.unwrap();
            }
        };
        let day = 86_400;
        for at in [day, 2 * day, 3 * day] {
            round(at).await;
        }
        let entries = listed();
        let since: Vec<_> = entries
            .iter()
            .map(|entry| (entry["at"].as_u64(), made_since(entry)))
            .collect();
        // (Two are kept, and the whole one both of them need.)
        assert_eq!(
            since,
            [
                (Some(day), None),
                (Some(2 * day), Some(day)),
                (Some(3 * day), Some(day))
            ]
        );
        let sizes: Vec<_> = entries.iter().map(|entry| entry["size"].as_u64().unwrap()).collect();
        assert!(
            sizes[0] > 8 << 20 && sizes[1] < 5 << 20 && sizes[2] < 5 << 20,
            "{sizes:?}"
        );
        // Another passphrase: a whole one, since a restore of the changes would need both.
        applied(json!([secret(
            json!({ "passphrase": "the second passphrase of them" })
        )]))
        .await
        .unwrap();
        round(4 * day).await;
        let entries = listed();
        assert_eq!(made_since(entries.last().unwrap()), None);
        assert_eq!(entries.len(), 3, "the third day's, the whole one it needs, and today's");
        let restore = |at: Option<u64>| {
            let path = RestorePath {
                namespace: "default".into(),
                name: "nightly".into(),
                into: Some("spare".into()),
            };
            let which = Restore {
                at,
                replace: true,
                into: None,
            };
            super::restore(
                State(shared.clone()),
                Extension(Caller::Admin),
                UrlPath(path),
                Query(which),
            )
        };
        let spare = {
            let held = shared.store.lock().unwrap();
            crate::volumes::dir(&held.store, "default", "spare").unwrap()
        };
        let read = |name: &str| {
            let there = crate::root_part::volume(&state, &spare).unwrap();
            std::fs::read(there.held().join(name)).unwrap()
        };
        assert!(restore(None).await.is_ok());
        assert!(read("note") == (4 * day).to_string().into_bytes() && read("big") == noise);
        // What the first passphrase closed opens once it is there under another name.
        assert!(restore(Some(3 * day)).await.is_err());
        let both =
            json!({ "passphrase": "the second passphrase of them", "passphrase-1": "the first passphrase of them" });
        applied(json!([secret(both)])).await.unwrap();
        assert!(restore(Some(3 * day)).await.is_ok());
        assert!(read("note") == (3 * day).to_string().into_bytes() && read("big") == noise);
        // The whole copy's Blob is gone: neither can be restored, so neither takes a place.
        let blob = entries[0]["blob"].as_str().unwrap();
        let key = format!("Blob/default/{blob}");
        shared.submit_node(Command::Delete { key }).await.unwrap();
        let (live, lost) = restorable(&shared.store.lock().unwrap().store, "default", entries);
        // (The Blob of what changed is still there: it is given out to be let go of.)
        assert_eq!((live.len(), lost.len()), (1, 2));
        assert!(lost[1]["since"].is_u64() && lost[1]["blob"].is_string());
        assert!(restore(Some(3 * day)).await.is_err());
        // The list of pieces is this Backup's, for as long as it is an incremental one here.
        let lists = pieces_kept(&shared.store.lock().unwrap().store, &state, &me);
        settle(&state, &lists);
        assert!(lists.len() == 1 && lists.iter().all(|list| list.is_file()));
        settle(&state, &Default::default());
        assert!(!state.join(PIECES).join("default").exists());
    }

    /// A passphrase short enough to try them all is refused, and so is a Secret with none.
    #[test]
    fn a_backups_passphrase_is_long_and_older_ones_come_after_it() {
        let mut store = store(json!({}));
        let spec: BackupSpec =
            serde_json::from_value(json!({ "volume": "data", "every": "1h", "encryptedWith": "sealed" })).unwrap();
        assert!(
            passphrases(&store, "default", &spec)
                .unwrap_err()
                .contains("is not there")
        );
        let mut said = |data: Value| {
            let secret = json!({ "apiVersion": "kith.dev/v1", "kind": "Secret", "metadata": { "name": "sealed" },
                                 "spec": { "data": data } });
            let resources = vec![serde_json::from_value(secret).unwrap()];
            kith_store::run(&mut store, Command::Apply { resources, at: 0 }).unwrap();
            passphrases(&store, "default", &spec)
        };
        assert!(said(json!({ "key": "x" })).unwrap_err().contains("has no passphrase"));
        assert!(
            said(json!({ "passphrase": "short" }))
                .unwrap_err()
                .contains("20 characters")
        );
        // (What YAML's `|` makes of a line: nobody could give it to `age -d`.)
        let said_so = said(json!({ "passphrase": "correct horse battery staple\n" })).unwrap_err();
        assert!(said_so.contains("a line end"), "{said_so}");
        let long = "correct horse battery staple";
        let (all, under) = said(json!({ "a": "other", "passphrase-old": "short", "passphrase": long })).unwrap();
        assert_eq!(all, [long, "short"]);
        assert_ne!(under, said(json!({ "passphrase": long })).unwrap().1);
    }

    /// Changes are made against a whole copy a restore finds: under one passphrase, in one bucket.
    #[test]
    fn a_backup_sent_to_another_bucket_or_under_another_secret_is_made_whole() {
        let spec = |s3: Value| -> BackupSpec {
            serde_json::from_value(json!({ "volume": "data", "every": "1h", "s3": s3 })).unwrap()
        };
        let to = |endpoint: &str, bucket: &str, prefix: &str| {
            spec(json!({ "endpoint": endpoint, "bucket": bucket, "prefix": prefix, "secret": "keys" }))
        };
        let first = pieces_name(7, "s 1", &to("https://a.example", "one", "x/"));
        // (An entry has its object's whole name, so another prefix is no other place.)
        assert_eq!(first, pieces_name(7, "s 1", &to("https://a.example", "one", "y/")));
        for other in [
            pieces_name(8, "s 1", &to("https://a.example", "one", "x/")),
            pieces_name(7, "s 2", &to("https://a.example", "one", "x/")),
            pieces_name(7, "s 1", &to("https://b.example", "one", "x/")),
            pieces_name(7, "s 1", &to("https://a.example", "two", "x/")),
            pieces_name(7, "s 1", &spec(Value::Null)),
        ] {
            assert_ne!(first, other);
        }
    }

    /// Changes are not kept against one whole copy for ever: all of them would be lost with it.
    #[test]
    fn a_backup_is_whole_again_after_thirty_days() {
        let spec: BackupSpec = serde_json::from_value(json!({ "volume": "data", "every": "1h" })).unwrap();
        let there = [
            json!({ "at": 1000, "blob": "a" }),
            json!({ "at": 2000, "blob": "b", "since": 1000 }),
        ];
        let day = 86_400;
        assert_eq!(
            against(&there, &spec, 1000 + 30 * day - 1).map(|(at, _)| at),
            Some(1000)
        );
        assert_eq!(against(&there, &spec, 1000 + 30 * day), None);
    }

    /// The whole way by a bucket, encrypted: what changed is said to be kept only while the whole copy it
    /// needs is there as it was sent; and a restore takes the very files that were made, not others that
    /// open as well.
    #[tokio::test]
    async fn an_incremental_backup_in_a_bucket_leans_on_a_whole_copy_that_is_there() {
        let _alone = RESTORES.lock().await;
        for name in ["examplebucket", "untagged"] {
            let (bucket, objects) = fake_s3().await;
            let (shared, _dir) = crate::blobs::shared_with_blobs(&format!("backup-{name}"), &[]).await;
            let state = shared.logs.parent().unwrap().to_path_buf();
            let me = shared.members.me().to_string();
            let resource = |kind: &str, name: &str, spec: Value| -> kith_api::Resource {
                serde_json::from_value(json!({ "apiVersion": "kith.dev/v1", "kind": kind,
                    "metadata": { "name": name, "namespace": "default" }, "spec": spec }))
                .unwrap()
            };
            let volume = {
                let mut held = shared.store.lock().unwrap();
                let s3 = json!({ "endpoint": bucket.endpoint, "bucket": name, "secret": "keys" });
                for resource in [
                    resource("Volume", "data", json!({ "node": me, "path": "data" })),
                    resource("Volume", "spare", json!({ "node": me, "path": "spare" })),
                    resource(
                        "Secret",
                        "sealed",
                        json!({ "data": { "passphrase": "one passphrase for all of them" } }),
                    ),
                    resource(
                        "Secret",
                        "keys",
                        json!({ "data": { "accessKey": bucket.access, "secretKey": bucket.secret } }),
                    ),
                    // (Put, not applied: the bucket of a test is on this machine, and speaks plain HTTP.)
                    resource(
                        "Backup",
                        "nightly",
                        json!({ "volume": "data", "every": "24h", "keep": 9, "s3": s3,
                                                          "incremental": true, "encryptedWith": "sealed" }),
                    ),
                ] {
                    held.store.put(resource);
                }
                crate::volumes::dir(&held.store, "default", "data").unwrap()
            };
            let files = crate::root_part::volume(&state, &volume).unwrap();
            let mut noise = vec![0; 8 << 20];
            blake3::Hasher::new().finalize_xof().fill(&mut noise);
            std::fs::write(files.held().join("big"), &noise).unwrap();
            let key = "Backup/default/nightly";
            let day = 86_400;
            let round = async |at: u64| {
                std::fs::write(files.held().join("note"), at.to_string()).unwrap();
                let mut job = due_after(&shared.store.lock().unwrap().store, &me, 0, at)
                    .pop()
                    .expect("one is due");
                let new = make(&shared, &state, &mut job, at).await.unwrap();
                let (kept, _) = kept(job.backups.clone(), new.clone(), 9);
                let statuses = vec![(key.to_string(), made_fields(kept, false).as_object().unwrap().clone())];
                shared.submit(Command::Patch { statuses }).await.unwrap();
                new
            };
            let restore = async |at: u64| {
                let path = RestorePath {
                    namespace: "default".into(),
                    name: "nightly".into(),
                    into: Some("spare".into()),
                };
                let which = Restore {
                    at: Some(at),
                    replace: true,
                    into: None,
                };
                let done = super::restore(
                    State(shared.clone()),
                    Extension(Caller::Admin),
                    UrlPath(path),
                    Query(which),
                );
                let done = done.await.map(drop).map_err(|e| match e {
                    ApiError::Store(e) => e.to_string(),
                    _ => "another error".into(),
                });
                let spare = crate::volumes::dir(&shared.store.lock().unwrap().store, "default", "spare").unwrap();
                let there = crate::root_part::volume(&state, &spare).unwrap();
                done.map(|()| {
                    assert!(std::fs::read(there.held().join("big")).unwrap() == noise);
                    std::fs::read_to_string(there.held().join("note")).unwrap()
                })
            };
            let object = |entry: &Value| format!("/{name}/{}", entry["object"].as_str().unwrap());
            let (first, second, third) = (round(day).await, round(2 * day).await, round(3 * day).await);
            assert_eq!(
                (made_since(&first), made_since(&second), made_since(&third)),
                (None, Some(day), Some(day))
            );
            assert!(object(&second).ends_with(".tar.changes.age"), "{second}");
            assert_eq!(first["tag"].is_string(), name != "untagged");
            for at in [day, 2 * day, 3 * day] {
                assert_eq!(restore(at).await, Ok(at.to_string()), "{name}");
            }
            // Two copies change places. Each opens with the passphrase, and is refused as the other.
            let exchange = |a: &str, b: &str| {
                let mut objects = objects.lock().unwrap();
                let (one, other) = (objects[a].clone(), objects[b].clone());
                objects.insert(a.into(), other);
                objects.insert(b.into(), one);
            };
            exchange(&object(&second), &object(&third));
            let said = restore(3 * day).await.unwrap_err();
            assert!(said.contains("is not the one that was made then"), "{said}");
            exchange(&object(&second), &object(&third));
            assert!(restore(3 * day).await.is_ok());
            // Another file of the same length in the place of the whole copy, and then none at all, as a
            // bucket's own rules may do: each time the next backup is whole, says why, and needs no other.
            let whole = objects.lock().unwrap()[&object(&first)].clone();
            let mut other = whole.clone();
            *other.last_mut().unwrap() ^= 1;
            objects.lock().unwrap().insert(object(&first), other);
            let fourth = round(4 * day).await;
            assert_eq!(made_since(&fourth), None);
            let why = fourth["message"].as_str().unwrap();
            assert!(
                why.contains("made whole, as the last whole copy (made at 86400)"),
                "{why}"
            );
            assert_eq!(made_since(&round(5 * day).await), Some(4 * day));
            objects.lock().unwrap().remove(&object(&fourth));
            let sixth = round(6 * day).await;
            assert!(
                made_since(&sixth).is_none() && sixth["message"].as_str().unwrap().contains("404"),
                "{sixth}"
            );
            assert_eq!(restore(6 * day).await, Ok((6 * day).to_string()));
            assert!(restore(5 * day).await.is_err());
            // A bucket that lets nobody look, as with keys that may only write: each copy is whole, once a
            // day, and says so. Nothing is left there that is not listed.
            objects.lock().unwrap().insert("shut".into(), Vec::new());
            for at in [7 * day, 8 * day] {
                let blind = round(at).await;
                assert!(made_since(&blind).is_none() && objects.lock().unwrap().contains_key(&object(&blind)));
                let said = blind["message"].as_str().unwrap();
                assert!(
                    said.contains("cannot be relied on") && said.contains("not seen in the bucket"),
                    "{said}"
                );
            }
            objects.lock().unwrap().remove("shut");
            // One that takes a new whole copy and does not have it, or only half: that is no backup, nothing
            // of it stays, what is listed stays listed, and the next try is not ten minutes off.
            let due_at = |at: u64| due_after(&shared.store.lock().unwrap().store, &me, 0, at).pop();
            objects
                .lock()
                .unwrap()
                .retain(|name, _| !name.contains(&stamp(8 * day)));
            let there: Vec<String> = objects.lock().unwrap().keys().cloned().collect();
            // (Of other bytes, as many, a bucket with no tags says nothing: a restore does.)
            let hows = ["loses", "halves", "swaps"];
            for (n, how) in hows
                .into_iter()
                .take(if name == "untagged" { 2 } else { 3 })
                .enumerate()
            {
                let at = (9 + 2 * n as u64) * day;
                objects.lock().unwrap().insert(how.into(), Vec::new());
                let mut job = due_at(at).expect("one is due");
                let lost = make(&shared, &state, &mut job, at).await.err().unwrap();
                assert!(lost.why.contains("was sent, and is not in the bucket"), "{}", lost.why);
                objects.lock().unwrap().remove(how);
                assert!(
                    there.iter().eq(objects.lock().unwrap().keys()),
                    "{how}: something was left behind"
                );
                let fields = refused_fields(&lost.why, lost.oversize, at, job.oversize);
                let statuses = vec![(key.to_string(), fields.as_object().unwrap().clone())];
                shared.submit(Command::Patch { statuses }).await.unwrap();
                assert!(due_at(at + 601).is_none() && due_at(at + day).is_some(), "{how}");
            }
            // One that answers with another tag than it gave when it took them, for the same bytes: good
            // copies, and the tag it answers with is noted, so what changed can lean on the whole one.
            if name != "untagged" {
                objects.lock().unwrap().insert("retags".into(), Vec::new());
                let whole = round(20 * day).await;
                assert!(
                    made_since(&whole).is_none() && !whole["message"].to_string().contains("not seen"),
                    "{whole}"
                );
                assert!(whole["tag"].as_str().unwrap().contains("another-"), "{whole}");
                let changed = round(21 * day).await;
                assert_eq!(
                    (made_since(&changed), changed["message"].is_null()),
                    (Some(20 * day), true)
                );
                assert_eq!(restore(21 * day).await, Ok((21 * day).to_string()));
                // What changed is sent, and the bucket is too busy to say that it has it: it is removed, and
                // tried again soon, not a day later.
                let there: Vec<String> = objects.lock().unwrap().keys().cloned().collect();
                objects.lock().unwrap().insert("busy".into(), Vec::new());
                let mut job = due_at(22 * day).expect("one is due");
                let busy = make(&shared, &state, &mut job, 22 * day).await.err().unwrap();
                assert!(busy.why.contains("503") && !busy.oversize, "{}", busy.why);
                objects.lock().unwrap().remove("busy");
                assert!(
                    there.iter().eq(objects.lock().unwrap().keys()),
                    "something was left behind"
                );
                // The bucket gives the same bytes another tag later: they are read once, and the tag is noted
                // with the whole copy, which would else be read before each one that leans on it.
                objects.lock().unwrap().remove("retags");
                assert_eq!(made_since(&round(23 * day).await), Some(20 * day));
                let status = shared
                    .store
                    .lock()
                    .unwrap()
                    .store
                    .get(key)
                    .unwrap()
                    .status
                    .clone()
                    .unwrap();
                let listed = status["backups"].as_array().unwrap();
                let whole = listed.iter().find(|entry| entry["at"] == 20 * day).unwrap();
                assert!(!whole["tag"].as_str().unwrap().contains("another-"), "{whole}");
            }
        }
    }

    /// The cluster's own store: a whole copy whose bytes rotted on the disk is not leaned on either.
    #[tokio::test]
    async fn an_incremental_backup_reads_the_whole_copy_it_leans_on() {
        let bytes = blake3::hash(b"whole").to_hex()[..62].to_string();
        let (shared, _dir) = crate::blobs::shared_with_blobs("backup-rot", &[(&bytes, crate::blobs::BACKUP)]).await;
        let file = crate::blobs::dir(&shared).join(&bytes);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let entry = json!({ "at": 1, "size": 5, "blob": bytes });
        std::fs::write(&file, "whole").unwrap();
        assert_eq!(is_there(&shared, "default", None, &entry, false).await, Ok(None));
        std::fs::write(&file, "whol?").unwrap();
        let said = is_there(&shared, "default", None, &entry, false).await.unwrap_err().why;
        assert!(said.contains("is not the one that was made then"), "{said}");
    }

    /// A whole copy goes once no kept one was made against it, and not before.
    #[test]
    fn a_whole_copy_stays_as_long_as_a_kept_one_needs_it() {
        let entry = |at: u64, since: Option<u64>| json!({ "at": at, "blob": format!("b{at}"), "since": since });
        let ats = |entries: &[Value]| entries.iter().map(|e| e["at"].as_u64().unwrap()).collect::<Vec<_>>();
        let there = vec![entry(1, None), entry(2, Some(1)), entry(3, Some(1))];
        let (now, gone) = kept(there, entry(4, None), 2);
        assert_eq!((ats(&now), ats(&gone)), (vec![1, 3, 4], vec![2]));
        let (now, gone) = kept(now, entry(5, Some(4)), 2);
        assert_eq!((ats(&now), ats(&gone)), (vec![4, 5], vec![1, 3]));
        // And one is due at once when the newest needs a whole copy that is gone.
        let status = json!({ "backups": [{ "at": 100, "blob": "gone" }, { "at": 200, "blob": "x", "since": 100 }] });
        assert_eq!(due(&store(status), "a", 300).len(), 1);
        let status = json!({ "backups": [{ "at": 100, "blob": "x" }, { "at": 200, "blob": "x", "since": 100 }] });
        assert_eq!(due(&store(status), "a", 300).len(), 0);
    }

    #[tokio::test]
    async fn a_backup_forget_leaves_a_blob_of_another_maker() {
        use crate::blobs::{BACKUP, IMAGE};
        let (own, theirs, hand) = ("aa".repeat(31), "bb".repeat(31), "cc".repeat(31));
        let blobs = [(&*own, BACKUP), (&*theirs, IMAGE), (&*hand, "mine")];
        let (shared, _dir) = crate::blobs::shared_with_blobs("backup-forget", &blobs).await;
        let job = Job {
            key: "Backup/default/nightly".into(),
            namespace: "default".into(),
            name: "nightly".into(),
            dir: Dir {
                namespace: "default".into(),
                name: "data".into(),
                path: "d".into(),
                node: "n".into(),
                encrypted: false,
            },
            spec: serde_json::from_value(json!({ "volume": "data", "every": "24h" })).unwrap(),
            backups: vec![],
            oversize: false,
        };
        for blob in [&theirs, &hand, &own] {
            forget(&shared, &job, &json!({ "at": 1, "size": 2, "blob": blob }))
                .await
                .unwrap();
        }
        let has = |name: &str| {
            shared
                .store
                .lock()
                .unwrap()
                .store
                .get(&format!("Blob/default/{name}"))
                .is_some()
        };
        assert!(!has(&own), "a backup's own Blob is let go");
        assert!(has(&theirs), "an Image's Blob is not a backup's to delete");
        assert!(has(&hand), "nor is one put by hand");
    }

    #[tokio::test]
    async fn an_s3_bucket_is_sent_the_archive_gives_it_back_and_forgets_it() {
        let (mut bucket, kept) = fake_s3().await;
        let root = temp("s3");
        let bytes = vec![42u8; 300_000];
        std::fs::write(root.join("archive"), &bytes).unwrap();
        let body = || {
            let file = std::fs::File::open(root.join("archive")).unwrap();
            reqwest::Body::wrap_stream(crate::blobs::chunks(file))
        };
        s3(
            &bucket,
            reqwest::Method::PUT,
            "pre/nightly-1.tar",
            Some((body(), 300_000)),
        )
        .await
        .unwrap();
        assert!(kept.lock().unwrap()["/examplebucket/pre/nightly-1.tar"] == bytes);
        let got = s3(&bucket, reqwest::Method::GET, "pre/nightly-1.tar", None)
            .await
            .unwrap();
        assert!(got.bytes().await.unwrap() == bytes[..]);
        s3(&bucket, reqwest::Method::DELETE, "pre/nightly-1.tar", None)
            .await
            .unwrap();
        assert!(kept.lock().unwrap().is_empty());
        // Somebody else's key: refused, and said with the object's name but never the key.
        bucket.secret = "not-the-key".into(); // pragma: allowlist secret
        let refused = s3(&bucket, reqwest::Method::PUT, "x.tar", Some((body(), 300_000)))
            .await
            .unwrap_err();
        assert!(
            refused.contains("x.tar") && refused.contains("403") && !refused.contains("not-the-key"),
            "{refused}"
        );
    }
}
