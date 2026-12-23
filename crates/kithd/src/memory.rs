//! Where kithd keeps what may be on no disk: the files of Secrets, the keys of Identities, and
//! scratch that asks for memory. `/run/kith` on a kith OS machine; for any other kithd a folder of its
//! own, by its state directory:
//!
//! ```text
//! RUNTIME/kith/of/ID/          RUNTIME: /run for root, else the user's runtime directory
//!     state                    the state directory it is of, and which directory that is in
//!     lock                     locked for as long as a kithd runs on that state
//!     replicas/, gone/         see files.rs
//! ```
//!
//! It is one a state directory, as what is in it is named by the Workload: two kithds of one user
//! would else read and remove each other's (T-1842). The same state finds the same folder after a
//! restart. Nothing is given out of a folder but by the process that has its lock: the same path may be
//! two states, in two containers with one runtime directory. On kith OS there is one kithd, and its
//! containers run on while it restarts with what they mount from here, so nothing moves there.
//!
//! It is root's where kithd is two processes (`--split`): the root part makes the folder, has its lock,
//! clears it up and removes it. The serving part names it, by the same state directory, and asks for what
//! is to be in it ([`crate::root_part::more`]).

use std::collections::BTreeMap;
use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

const FOLDERS: &str = "of";
const NOTE: &str = "state";
const LOCK: &str = "lock";
/// How long a start waits for a lock that somebody has for a moment, to see whether it is let go of.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// The folders this process has the lock of, each with it, until [`end`] or the process's own end.
static HELD: Mutex<BTreeMap<PathBuf, File>> = Mutex::new(BTreeMap::new());

fn held_now() -> MutexGuard<'static, BTreeMap<PathBuf, File>> {
    HELD.lock().expect("nothing panics holding the folders")
}

/// Which kithd this is, for where its directory is.
#[derive(Clone, Copy)]
struct Who {
    /// The machine's own, on kith OS ([`crate::init::is_init`]).
    machines: bool,
    /// It is run as root: its root part is, where this is the serving part of one ([`crate::split::root`]).
    root: bool,
    /// This process is that serving part.
    serving: bool,
}

impl Who {
    fn we() -> Who {
        Who {
            machines: crate::init::is_init(),
            root: crate::split::root(),
            serving: crate::split::serving(),
        }
    }

    /// `RUNTIME`, if there is one. (Root's is `/run` whatever its environment says.)
    fn runtime(self) -> Option<PathBuf> {
        match self.root {
            true => Some("/run".into()),
            false => std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        }
    }

    fn dir(self, runtime: &Path, state: &Path) -> PathBuf {
        let kith = runtime.join("kith");
        match self.machines {
            true => kith,
            false => kith.join(FOLDERS).join(id(state)),
        }
    }
}

/// The name of the folder of `state`: not the path itself, which is the user's own business.
fn id(state: &Path) -> String {
    use sha2::Digest;
    let hash = sha2::Sha256::digest(state.as_os_str().as_bytes());
    hash.iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}

/// `RUNTIME/kith`: what every kithd that shares this one's `RUNTIME` has in memory is below it.
pub fn all() -> Option<PathBuf> {
    Some(Who::we().runtime()?.join("kith"))
}

/// Where the directory in memory of the kithd on `state` is, made or not.
pub fn dir(state: &Path) -> Option<PathBuf> {
    let who = Who::we();
    Some(who.dir(&who.runtime()?, state))
}

/// [`dir`], if what is in it is this kithd's to look through and clear up. (The serving part cannot say:
/// it asks the root part for each, which looks.)
pub fn held(state: &Path) -> Option<PathBuf> {
    let (who, dir) = (Who::we(), dir(state)?);
    (who.machines || who.serving || held_now().contains_key(&dir)).then_some(dir)
}

/// [`dir`], made, or why there is none. Not taken on its word: each directory down to it is this
/// user's alone and no link, the last is asked what file system it is, and this process has its lock,
/// or takes it now. A Secret is written to nothing else.
pub fn made(state: &Path) -> Result<PathBuf, String> {
    let who = Who::we();
    let runtime = who
        .runtime()
        .ok_or("no directory in memory here (XDG_RUNTIME_DIR is not set)")?;
    match who {
        Who { serving: true, .. } => Ok(who.dir(&runtime, state)),
        Who { machines: true, .. } => found(who, &runtime, state),
        _ => taken(who, &runtime, state).map_err(|refusal| refusal.why),
    }
}

/// The directory of `state`, made and looked at.
fn found(who: Who, runtime: &Path, state: &Path) -> Result<PathBuf, String> {
    let dir = who.dir(runtime, state);
    let kith = runtime.join("kith");
    let said = |at: &Path, e: io::Error| format!("{}: {e}", at.display());
    // (`kith` is made by others too, a service manager for one, which may leave it open to read. It holds
    // no Secret before this is done.)
    let mut last = ours(&kith, true).map_err(|e| said(&kith, e))?;
    if !who.machines {
        for at in [&kith.join(FOLDERS), &dir] {
            last = ours(at, false).map_err(|e| said(at, e))?;
        }
    }
    in_memory(&last).map_err(|e| said(&dir, e))?;
    Ok(dir)
}

/// Why there is no folder, and whether that may pass while one waits: somebody has it, or removes it now.
struct Refusal {
    why: String,
    passing: bool,
}

/// The folder of `state`, with its lock.
fn taken(who: Who, runtime: &Path, state: &Path) -> Result<PathBuf, Refusal> {
    let mut held = held_now();
    let folder = found(who, runtime, state).map_err(|why| Refusal { why, passing: false })?;
    let refused = |why: String, passing: bool| Refusal {
        why: format!("{}: {why}", folder.display()),
        passing,
    };
    // (Somebody may have removed the folder from under this process: the lock is then of no use.)
    if !held.get(&folder).is_some_and(|lock| is_at(lock, &folder.join(LOCK))) {
        held.remove(&folder);
        match lock(&folder) {
            Ok(Some(lock)) => drop(held.insert(folder.clone(), lock)),
            Ok(None) => {
                let why = "another kithd runs on this state directory: nothing is written beside its Secrets";
                return Err(refused(why.into(), true));
            }
            Err(e) => return Err(refused(e.to_string(), e.kind() == io::ErrorKind::NotFound)),
        }
    }
    note(&folder, state).map_err(|e| refused(e.to_string(), e.kind() == io::ErrorKind::NotFound))?;
    Ok(folder)
}

/// The directory `at`, made if it is not there: one that is this user's and open to nobody else, or an
/// error. `close`: where others may look into it, they are shut out first.
fn ours(at: &Path, close: bool) -> io::Result<File> {
    match DirBuilder::new().mode(0o700).create(at) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let dir = opened(at)?;
    let is = dir.metadata()?;
    if is.uid() != nix::unistd::geteuid().as_raw() {
        return Err(io::Error::other("it is another user's: no Secret is written there"));
    }
    if is.mode() & 0o077 != 0 {
        if !close {
            return Err(io::Error::other(
                "it is open to others (it has to have mode 0700): no Secret is written there",
            ));
        }
        dir.set_permissions(PermissionsExt::from_mode(0o700))?;
    }
    Ok(dir)
}

/// The directory `at` itself: a link to one is an error.
fn opened(at: &Path) -> io::Result<File> {
    let flags = nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW;
    OpenOptions::new().read(true).custom_flags(flags).open(at)
}

fn in_memory(dir: &File) -> io::Result<()> {
    use nix::sys::statfs::{FsType, TMPFS_MAGIC, fstatfs};
    // (What a system that runs from its initramfs has `/run` on, where it has no tmpfs.)
    const RAMFS_MAGIC: FsType = FsType(0x8584_58f6);
    let kind = fstatfs(dir)?.filesystem_type();
    match kind == TMPFS_MAGIC || kind == RAMFS_MAGIC {
        true => Ok(()),
        false => Err(io::Error::other(
            "not in memory: a Secret's files are not written to a disk",
        )),
    }
}

// ---- Whose folder it is ----

/// What a folder's `state` says: the state directory, and the device and inode of the directory it is in.
/// (With that one gone, or another in its place, nothing can be said of what was in it: a disk that is
/// not mounted looks as if all on it were deleted.)
#[derive(Debug, PartialEq)]
struct Note {
    state: PathBuf,
    within: (u64, u64),
}

impl Note {
    fn of(state: &Path) -> io::Result<Note> {
        let within = state.parent().ok_or_else(|| io::Error::other("no state directory"))?;
        let within = std::fs::metadata(within)?;
        Ok(Note {
            state: state.to_path_buf(),
            within: (within.dev(), within.ino()),
        })
    }

    fn read(folder: &Path) -> io::Result<Note> {
        let mut text = Vec::new();
        plain(OpenOptions::new().read(true), &folder.join(NOTE))?
            .take(1 << 16)
            .read_to_end(&mut text)?;
        let odd = || io::Error::other("a folder with no word of whose it is");
        let line = text.iter().position(|byte| *byte == b'\n').ok_or_else(odd)?;
        let within = std::str::from_utf8(&text[..line]).ok().and_then(|line| {
            let (device, inode) = line.split_once(' ')?;
            Some((device.parse().ok()?, inode.parse().ok()?))
        });
        let state = PathBuf::from(std::ffi::OsString::from_vec(text.split_off(line + 1)));
        Ok(Note {
            state,
            within: within.ok_or_else(odd)?,
        })
    }

    /// Whether the state directory was deleted: it itself is not there, in the directory it was in.
    fn deleted(&self) -> bool {
        let Some(within) = self.state.parent() else {
            return false;
        };
        let there = |at: &Path| std::fs::metadata(at).is_ok_and(|is| (is.dev(), is.ino()) == self.within);
        let gone = |at: &Path| std::fs::symlink_metadata(at).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
        // (Looked at on both sides: a disk may be taken away between the two looks.)
        there(within) && gone(&self.state) && there(within)
    }
}

/// A file of a folder, which is no link.
fn plain(how: &mut OpenOptions, at: &Path) -> io::Result<File> {
    how.mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(at)
}

/// Writes down in `folder` that it is that of `state`, where it does not say so yet.
fn note(folder: &Path, state: &Path) -> io::Result<()> {
    let is = Note::of(state)?;
    if Note::read(folder).is_ok_and(|said| said == is) {
        return Ok(());
    }
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let new = folder.join(format!("{NOTE}.{}.{next}", std::process::id()));
    let mut text = format!("{} {}\n", is.within.0, is.within.1).into_bytes();
    text.extend_from_slice(state.as_os_str().as_bytes());
    plain(OpenOptions::new().write(true).create_new(true), &new)?.write_all(&text)?;
    std::fs::rename(&new, folder.join(NOTE))
}

// ---- Who lives in it ----

/// The lock of `folder`, if nobody has it.
fn lock(folder: &Path) -> io::Result<Option<File>> {
    let at = folder.join(LOCK);
    let file = plain(OpenOptions::new().read(true).write(true).create(true), &at)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(e)) => return Err(e),
    }
    // (Whoever had it before may have removed the folder, this file with it.)
    match is_at(&file, &at) {
        true => Ok(Some(file)),
        false => Err(io::ErrorKind::NotFound.into()),
    }
}

/// Whether `file` is what is at `at` now.
fn is_at(file: &File, at: &Path) -> bool {
    let is = |of: io::Result<std::fs::Metadata>| of.ok().map(|of| (of.dev(), of.ino()));
    is(file.metadata()).is_some_and(|this| is(std::fs::symlink_metadata(at)) == Some(this))
}

/// Moves into the folder of `state`, for as long as this kithd runs, and clears away what nobody lives in:
/// the folders of states that were deleted, and what kithds from before there were folders left in
/// the one place they shared. Nothing on kith OS, whose kithd is the machine's. (Where it cannot be had
/// now, [`made`] tries again when it is needed.)
pub fn begin(state: &Path) -> Result<(), String> {
    let who = Who::we();
    let Some(runtime) = who.runtime().filter(|_| !who.machines) else {
        return Ok(());
    };
    let folder = patiently(|| taken(who, &runtime, state))?;
    clear(&runtime.join("kith"), &folder);
    // (Root may be at work beside the machine's own kithd, which has its files there for good.)
    if !(who.root && kith_os()) {
        clear_shared(&runtime.join("kith"));
    }
    Ok(())
}

/// What `attempt` gives, tried for up to [`PATIENCE`] while what refuses it may pass.
fn patiently<T>(mut attempt: impl FnMut() -> Result<T, Refusal>) -> Result<T, String> {
    let until = std::time::Instant::now() + PATIENCE;
    loop {
        match attempt() {
            Ok(done) => return Ok(done),
            Err(refusal) if refusal.passing && std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(refusal) => return Err(refusal.why),
        }
    }
}

/// This kithd ends: the folder of `state` goes, with all that is in it, if this process has it and no unit
/// of the state is left. (One that is has its Secrets mounted from there: the folder is let go of as it is,
/// for the next kithd, which clears it up.)
pub fn end(state: &Path) {
    if let Some(folder) = dir(state) {
        end_of(&folder, state);
    }
}

fn end_of(folder: &Path, state: &Path) {
    // (The lock is let go of last.)
    let Some(_lock) = held_now().remove(folder) else { return };
    if unit_left(state) {
        eprintln!(
            "kithd: {}: its files in memory stay, as a unit is left that may use them",
            folder.display()
        );
        return;
    }
    if let Err(e) = remove(folder) {
        eprintln!("kithd: {}: its files in memory were not removed: {e}", folder.display());
    }
}

/// Whether the runtime has anything of a unit still: each has its place in one of these from before it is
/// made until it was deleted, whoever made it and whether or not it is known here. (What cannot be read is
/// no word that there is none.)
fn unit_left(state: &Path) -> bool {
    ["state", "containers"]
        .iter()
        .any(|units| match std::fs::read_dir(state.join("runtime").join(units)) {
            Ok(mut units) => units.next().is_some(),
            Err(e) => e.kind() != io::ErrorKind::NotFound,
        })
}

/// Is this machine's process 1 kithd itself, as it is on kith OS (keeper.rs)?
fn kith_os() -> bool {
    std::fs::read_to_string("/proc/1/comm").is_ok_and(|name| name.trim_end() == "kithd")
}

/// Removes the tree `path`: through no link, and nothing of another file system.
fn remove(path: &Path) -> io::Result<()> {
    match crate::controller::storage::remove_tree(path, &|| false) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Removes each folder in `kith`, but `own`, that nobody lives in and whose state directory was deleted.
fn clear(kith: &Path, own: &Path) {
    let folders = kith.join(FOLDERS);
    let Ok(device) = opened(&folders).and_then(|dir| dir.metadata()).map(|is| is.dev()) else {
        return;
    };
    for entry in std::fs::read_dir(&folders).into_iter().flatten().flatten() {
        let folder = entry.path();
        let name = entry.file_name();
        let named = name.len() == 16 && name.as_bytes().iter().all(u8::is_ascii_hexdigit);
        if folder == own
            || !named
            || !opened(&folder)
                .and_then(|dir| dir.metadata())
                .is_ok_and(|is| is.dev() == device)
        {
            continue;
        }
        // (Asked once the lock is held: who comes to live there makes its state directory first.)
        let Ok(Some(_lock)) = lock(&folder) else { continue };
        if Note::read(&folder).is_ok_and(|note| note.deleted())
            && let Err(e) = remove(&folder)
        {
            eprintln!("kithd: {}: a folder nobody has a use for: {e}", folder.display());
        }
    }
}

/// Removes what every kithd of this user kept in one place before each had its folder. None that has
/// one writes there again; one from before that still runs beside this one loses its files, as each of
/// them took the others' until now.
fn clear_shared(kith: &Path) {
    for name in [crate::files::REPLICAS, crate::files::GONE] {
        let old = kith.join(name);
        let any = std::fs::read_dir(&old).is_ok_and(|mut entries| entries.next().is_some());
        match remove(&old) {
            Err(e) => eprintln!("kithd: {}: left by an earlier kithd: {e}", old.display()),
            Ok(()) if any => eprintln!(
                "kithd: cleared {}: Secrets' files that kithds of an earlier version kept there for all states \
                 together (one that still runs has to be updated too: its containers' files were there)",
                old.display()
            ),
            Ok(()) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;

    const USER: Who = Who {
        machines: false,
        root: false,
        serving: false,
    };

    /// A runtime directory in memory, and a directory for states: none where this machine has no memory
    /// to give.
    fn places(name: &str) -> Option<(tempdir::Tmp, Scratch)> {
        let Some(runtime) = tempdir::Tmp::new(name) else {
            eprintln!("no directory in memory on this machine: not checked here");
            return None;
        };
        Some((runtime, Scratch::new(&format!("memory-{name}"))))
    }

    /// A directory on a tmpfs, gone when it is dropped.
    mod tempdir {
        use std::path::{Path, PathBuf};

        pub struct Tmp(PathBuf);

        impl Tmp {
            pub fn new(name: &str) -> Option<Tmp> {
                let memory = |dir: &Path| super::opened(dir).and_then(|dir| super::in_memory(&dir)).is_ok();
                let within = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
                let within = [within, Some("/dev/shm".into())]
                    .into_iter()
                    .flatten()
                    .find(|dir| memory(dir))?;
                let dir = within.join(format!("kith-memory-{name}-{}", std::process::id()));
                std::fs::create_dir(&dir).ok()?;
                Some(Tmp(dir))
            }
        }

        impl std::ops::Deref for Tmp {
            type Target = Path;
            fn deref(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for Tmp {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    fn taken(runtime: &Path, state: &Path) -> Result<PathBuf, String> {
        super::taken(USER, runtime, state).map_err(|refusal| refusal.why)
    }

    /// A kithd that was killed: its lock is free, and all it had is there.
    fn killed(folder: &Path) {
        held_now().remove(folder).expect("it was held");
    }

    /// The folder a kithd that was killed left for the state `name`.
    fn left(runtime: &Path, states: &Path, name: &str) -> PathBuf {
        let folder = taken(runtime, &state(states, name)).unwrap();
        killed(&folder);
        folder
    }

    fn state(states: &Path, name: &str) -> PathBuf {
        let state = states.join(name);
        std::fs::create_dir_all(&state).unwrap();
        state
    }

    /// The machine's kithd is where it was, by being that one, whatever else is there; a user's kithd on
    /// the same machine, and a second one of root's, are not.
    #[test]
    fn only_the_machines_kithd_has_the_place_with_no_folder() {
        let (run, user, state) = (
            Path::new("/run"),
            Path::new("/run/user/1000"),
            Path::new("/var/lib/kith"),
        );
        let machines = Who {
            machines: true,
            root: true,
            serving: false,
        };
        assert_eq!(machines.dir(run, state), Path::new("/run/kith"));
        let folder = format!("kith/of/{}", id(state));
        assert_eq!(USER.dir(user, state), user.join(&folder));
        let root = Who {
            machines: false,
            root: true,
            serving: false,
        };
        assert_eq!(root.dir(run, state), run.join(&folder));
        // Its serving part, which is not root, names the very same.
        for (part, whole) in [(root, run.join(&folder)), (machines, run.join("kith"))] {
            let part = Who { serving: true, ..part };
            assert_eq!(part.dir(run, state), whole);
        }
        // (Two states, two folders; and the name does not say which.)
        assert_ne!(id(state), id(Path::new("/var/lib/kith2")));
        assert!(!folder.contains("var") && id(state).len() == 16);
        // This process is no machine's: it is not let in by `/run/kith` being there.
        assert!(!crate::init::is_init());
        assert!(dir(state).is_none_or(|dir| dir.parent().unwrap().ends_with("kith/of")));
    }

    /// The same state finds what it left; the folder says whose it is to its user alone; it goes at an
    /// orderly end, with all in it.
    #[test]
    fn a_folder_is_found_again_after_a_restart_and_gone_after_the_end() {
        let Some((runtime, states)) = places("restart") else {
            return;
        };
        let state = state(&states, "mine");
        let folder = taken(&runtime, &state).unwrap();
        let secret = folder.join("replicas/w_default_web_0/files");
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(secret.join("key"), "x").unwrap();
        let mode = |at: &Path| std::fs::metadata(at).unwrap().mode() & 0o777;
        for private in ["kith", "kith/of"] {
            assert_eq!(mode(&runtime.join(private)), 0o700, "{private}");
        }
        assert_eq!((mode(&folder), mode(&folder.join(NOTE))), (0o700, 0o600));
        killed(&folder);
        assert_eq!(taken(&runtime, &state), Ok(folder.clone()));
        assert!(secret.join("key").exists());
        assert_eq!(Note::read(&folder).unwrap(), Note::of(&state).unwrap());
        end_of(&folder, &state);
        assert!(!folder.exists());
    }

    /// Two kithds with one state path and one runtime directory, each in mounts of its own: whoever comes
    /// second gets no folder and writes nothing, until the first is gone. Then it has it, and clears it up.
    /// What still runs has its Secrets mounted from the folder, whoever was to stop it and did not: a delete
    /// that failed, a serving part that was killed, a unit that no kithd took back.
    #[test]
    fn a_folder_stays_at_the_end_while_a_unit_of_the_state_is_left() {
        let Some((runtime, states)) = places("units-left") else {
            return;
        };
        let state = state(&states, "a");
        for kept in ["state", "containers"] {
            let unit = state.join("runtime").join(kept).join("w_a_b_0-c");
            std::fs::create_dir_all(&unit).unwrap();
            let folder = taken(&runtime, &state).unwrap();
            std::fs::write(folder.join("key"), "in use").unwrap();
            end_of(&folder, &state);
            assert_eq!(std::fs::read_to_string(folder.join("key")).unwrap(), "in use", "{kept}");
            // (Let go of, for the next kithd: it takes the unit back or stops it.)
            assert_eq!(taken(&runtime, &state), Ok(folder.clone()));
            std::fs::remove_dir(&unit).unwrap();
            end_of(&folder, &state);
            assert!(!folder.exists(), "{kept}");
        }
    }

    #[test]
    fn a_folder_another_kithd_has_is_given_to_nobody() {
        let Some((runtime, states)) = places("two") else { return };
        let state = state(&states, "data");
        let folder = left(&runtime, &states, "data");
        let theirs = lock(&folder).unwrap().expect("it is free");
        std::fs::write(folder.join("theirs"), "x").unwrap();
        let before = || {
            let mut names: Vec<_> = std::fs::read_dir(&folder)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let was = before();
        let said = taken(&runtime, &state).unwrap_err();
        assert!(said.contains("another kithd runs on this state directory"), "{said}");
        assert_eq!(before(), was);
        assert!(!held_now().contains_key(&folder));
        // (A start waits for it, as it may be about to end; not for what no waiting mends.)
        let tries = |refused: &dyn Fn() -> Result<PathBuf, Refusal>| {
            let (began, mut tries) = (std::time::Instant::now(), 0);
            let done = patiently(|| {
                tries += 1;
                // (Long enough to see that it waits: then it is given up as one that lasts.)
                refused().map_err(|refusal| Refusal {
                    passing: refusal.passing && tries < 3,
                    ..refusal
                })
            });
            assert!(done.is_err() && began.elapsed() < PATIENCE);
            tries
        };
        assert_eq!(tries(&|| super::taken(USER, &runtime, &state)), 3);
        std::fs::set_permissions(&folder, PermissionsExt::from_mode(0o750)).unwrap();
        assert_eq!(tries(&|| super::taken(USER, &runtime, &state)), 1);
        std::fs::set_permissions(&folder, PermissionsExt::from_mode(0o700)).unwrap();
        // (It ends: that takes nothing of the first's.)
        end_of(&folder, &state);
        assert!(folder.join("theirs").exists());
        drop(theirs);
        assert_eq!(taken(&runtime, &state), Ok(folder.clone()));
        // Its folder is removed from under it: it makes another, locked again.
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(taken(&runtime, &state), Ok(folder.clone()));
        assert!(lock(&folder).unwrap().is_none());
        end_of(&folder, &state);
        assert!(!folder.exists());
    }

    /// A link, a directory somebody opened to others, and one on a disk get no Secret.
    #[test]
    fn a_folder_that_is_not_this_users_alone_is_refused() {
        let Some((runtime, states)) = places("refused") else {
            return;
        };
        let state = state(&states, "mine");
        let folder = found(USER, &runtime, &state).unwrap();
        std::fs::set_permissions(&folder, PermissionsExt::from_mode(0o750)).unwrap();
        let said = found(USER, &runtime, &state).unwrap_err();
        assert!(said.contains("open to others"), "{said}");
        std::fs::remove_dir_all(&folder).unwrap();
        let elsewhere = states.join("elsewhere");
        DirBuilder::new().mode(0o700).create(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &folder).unwrap();
        assert!(found(USER, &runtime, &state).is_err());
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        // (`kith` itself is shut to others where it was made open, as a service manager makes it.)
        std::fs::remove_file(&folder).unwrap();
        std::fs::set_permissions(runtime.join("kith"), PermissionsExt::from_mode(0o755)).unwrap();
        found(USER, &runtime, &state).unwrap();
        assert_eq!(std::fs::metadata(runtime.join("kith")).unwrap().mode() & 0o777, 0o700);
        if in_memory(&opened(&states).unwrap()).is_err() {
            let said = found(USER, &states, &state).unwrap_err();
            assert!(said.contains("not in memory"), "{said}");
        }
    }

    /// What is cleared away at a start: a folder whose state directory was deleted, with nobody in it.
    /// Not one of a state that is there, that a kithd runs on still, that cannot be looked at, or
    /// that is on a disk nobody can see now.
    #[test]
    fn only_a_folder_nobody_lives_in_of_a_deleted_state_is_cleared_away() {
        let Some((runtime, states)) = places("clear") else {
            return;
        };
        let kith = runtime.join("kith");
        let folder = |name: &str| left(&runtime, &states, name);
        let own = folder("own");
        let (there, deleted) = (folder("there"), folder("deleted"));
        std::fs::remove_dir(states.join("deleted")).unwrap();
        // (Moved away from under it while it runs.)
        let lived = taken(&runtime, &state(&states, "lived")).unwrap();
        std::fs::rename(states.join("lived"), states.join("moved")).unwrap();
        // (On a disk that is not mounted now: the directory it is mounted at is there, and is another.)
        let unmounted = folder("disk/state");
        std::fs::rename(states.join("disk"), states.join("away")).unwrap();
        std::fs::create_dir(states.join("disk")).unwrap();
        // (In a directory that is gone itself, or that lets nobody look.)
        let within_gone = folder("whole/state");
        std::fs::remove_dir_all(states.join("whole")).unwrap();
        let shut = folder("shut/state");
        std::fs::set_permissions(states.join("shut"), PermissionsExt::from_mode(0o000)).unwrap();
        // Outside the folder, reached by a link in it.
        let outside = states.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("kept"), "x").unwrap();
        std::fs::create_dir(deleted.join("replicas")).unwrap();
        std::os::unix::fs::symlink(&outside, deleted.join("replicas/link")).unwrap();
        std::fs::create_dir(kith.join("of/not-a-folder")).unwrap();
        clear(&kith, &own);
        std::fs::set_permissions(states.join("shut"), PermissionsExt::from_mode(0o700)).unwrap();
        assert!(!deleted.exists(), "its state was deleted");
        assert!(outside.join("kept").exists(), "no link is followed");
        for (kept, why) in [
            (&own, "its own"),
            (&there, "its state is there"),
            (&lived, "a kithd runs on it"),
            (&unmounted, "its disk is away"),
            (&within_gone, "nothing can be said of it"),
            (&shut, "it cannot be looked at"),
            (&kith.join("of/not-a-folder"), "it is no folder of a state"),
        ] {
            assert!(kept.exists(), "{why}");
        }
        // Once that kithd is gone too, so is its state.
        killed(&lived);
        clear(&kith, &own);
        assert!(!lived.exists());
    }

    /// What the kithds from before shared goes, and only that.
    #[test]
    fn a_start_clears_the_place_that_was_shared() {
        let Some((runtime, states)) = places("shared") else {
            return;
        };
        let state = state(&states, "mine");
        let folder = taken(&runtime, &state).unwrap();
        assert!(lock(&folder).unwrap().is_none(), "it is lived in");
        let kith = runtime.join("kith");
        for old in ["replicas/w_default_web_0", "gone/x.1"] {
            std::fs::create_dir_all(kith.join(old)).unwrap();
            std::fs::write(kith.join(old).join("key"), "x").unwrap();
        }
        std::fs::write(kith.join("kithd.sock"), "").unwrap();
        clear_shared(&kith);
        assert!(!kith.join("replicas").exists() && !kith.join("gone").exists());
        assert!(kith.join("kithd.sock").exists() && folder.join(NOTE).exists());
        end_of(&folder, &state);
    }
}
