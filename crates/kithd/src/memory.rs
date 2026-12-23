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
//! restart. On kith OS there is one kithd, and its containers run on while it restarts with what they
//! mount from here, so nothing moves there.

use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const FOLDERS: &str = "of";
const NOTE: &str = "state";
const LOCK: &str = "lock";
/// How long a start waits for a lock that somebody has for a moment, to see whether it is let go of.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// Which kithd this is, for where its directory is.
#[derive(Clone, Copy)]
struct Who {
    /// The machine's own, on kith OS ([`crate::init::is_init`]).
    machines: bool,
    root: bool,
}

impl Who {
    fn we() -> Who {
        Who {
            machines: crate::init::is_init(),
            root: nix::unistd::getuid().is_root(),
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

/// Where the directory in memory of the kithd on `state` is, made or not.
pub fn dir(state: &Path) -> Option<PathBuf> {
    let who = Who::we();
    Some(who.dir(&who.runtime()?, state))
}

/// [`dir`], made, or why there is none. Not taken on its word: each directory down to it is this
/// user's alone and no link, and the last is asked what file system it is. A Secret is written to
/// nothing else.
pub fn made(state: &Path) -> Result<PathBuf, String> {
    let who = Who::we();
    let runtime = who
        .runtime()
        .ok_or("no directory in memory here (XDG_RUNTIME_DIR is not set)")?;
    made_in(who, &runtime, state)
}

fn made_in(who: Who, runtime: &Path, state: &Path) -> Result<PathBuf, String> {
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
    if !who.machines {
        note(&dir, state).map_err(|e| said(&dir, e))?;
    }
    Ok(dir)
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

/// The folder of a kithd that runs. It is let go of when this is dropped, and gone after [`Living::end`].
pub struct Living {
    folder: PathBuf,
    _lock: File,
}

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
    let (is, held) = (std::fs::symlink_metadata(&at)?, file.metadata()?);
    let same = (is.dev(), is.ino()) == (held.dev(), held.ino());
    same.then_some(file)
        .map(Some)
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// Moves into the folder of `state`, for as long as this kithd runs, and clears away what nobody lives in:
/// the folders of states that were deleted, and what kithds from before there were folders left in
/// the one place they shared. Nothing on kith OS, whose kithd is the machine's.
pub fn begin(state: &Path) -> Result<Option<Living>, String> {
    let who = Who::we();
    let Some(runtime) = who.runtime().filter(|_| !who.machines) else {
        return Ok(None);
    };
    let living = live(who, &runtime, state)?;
    clear(&runtime.join("kith"), &living.folder);
    // (Root may be at work beside the machine's own kithd, which has its files there for good.)
    if !(who.root && kith_os()) {
        clear_shared(&runtime.join("kith"));
    }
    Ok(Some(living))
}

fn live(who: Who, runtime: &Path, state: &Path) -> Result<Living, String> {
    let until = std::time::Instant::now() + PATIENCE;
    loop {
        let folder = made_in(who, runtime, state)?;
        let why = match lock(&folder) {
            Ok(Some(lock)) => return Ok(Living { folder, _lock: lock }),
            Ok(None) => "another kithd runs on this state directory".to_string(),
            Err(e) => e.to_string(),
        };
        if std::time::Instant::now() >= until {
            return Err(format!("{}: {why}", folder.display()));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

impl Living {
    /// Nothing runs any more: the folder goes, and all that is in it.
    pub fn end(self) {
        if let Err(e) = remove(&self.folder) {
            eprintln!(
                "kithd: {}: its files in memory were not removed: {e}",
                self.folder.display()
            );
        }
    }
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
        if let Err(e) = remove(&old) {
            eprintln!("kithd: {}: left by an earlier kithd: {e}", old.display());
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
        };
        assert_eq!(machines.dir(run, state), Path::new("/run/kith"));
        let folder = format!("kith/of/{}", id(state));
        assert_eq!(USER.dir(user, state), user.join(&folder));
        let root = Who {
            machines: false,
            root: true,
        };
        assert_eq!(root.dir(run, state), run.join(&folder));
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
        let first = live(USER, &runtime, &state).unwrap();
        let secret = first.folder.join("replicas/w_default_web_0/files");
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(secret.join("key"), "x").unwrap();
        let mode = |at: &Path| std::fs::metadata(at).unwrap().mode() & 0o777;
        for private in ["kith", "kith/of"] {
            assert_eq!(mode(&runtime.join(private)), 0o700, "{private}");
        }
        assert_eq!((mode(&first.folder), mode(&first.folder.join(NOTE))), (0o700, 0o600));
        // (Killed: nothing is removed.)
        let folder = first.folder.clone();
        drop(first);
        let again = live(USER, &runtime, &state).unwrap();
        assert!(again.folder == folder && secret.join("key").exists());
        assert_eq!(Note::read(&folder).unwrap(), Note::of(&state).unwrap());
        again.end();
        assert!(!folder.exists());
    }

    /// A link, a directory somebody opened to others, and one on a disk get no Secret.
    #[test]
    fn a_folder_that_is_not_this_users_alone_is_refused() {
        let Some((runtime, states)) = places("refused") else {
            return;
        };
        let state = state(&states, "mine");
        let folder = made_in(USER, &runtime, &state).unwrap();
        std::fs::set_permissions(&folder, PermissionsExt::from_mode(0o750)).unwrap();
        let said = made_in(USER, &runtime, &state).unwrap_err();
        assert!(said.contains("open to others"), "{said}");
        std::fs::remove_dir_all(&folder).unwrap();
        let elsewhere = states.join("elsewhere");
        DirBuilder::new().mode(0o700).create(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &folder).unwrap();
        assert!(made_in(USER, &runtime, &state).is_err());
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        // (`kith` itself is shut to others where it was made open, as a service manager makes it.)
        std::fs::remove_file(&folder).unwrap();
        std::fs::set_permissions(runtime.join("kith"), PermissionsExt::from_mode(0o755)).unwrap();
        made_in(USER, &runtime, &state).unwrap();
        assert_eq!(std::fs::metadata(runtime.join("kith")).unwrap().mode() & 0o777, 0o700);
        if in_memory(&opened(&states).unwrap()).is_err() {
            let said = made_in(USER, &states, &state).unwrap_err();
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
        let folder = |name: &str| made_in(USER, &runtime, &state(&states, name)).unwrap();
        let own = folder("own");
        let (there, deleted) = (folder("there"), folder("deleted"));
        std::fs::remove_dir(states.join("deleted")).unwrap();
        // (Moved away from under it while it runs.)
        let lived = live(USER, &runtime, &state(&states, "lived")).unwrap();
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
            (&lived.folder, "a kithd runs on it"),
            (&unmounted, "its disk is away"),
            (&within_gone, "nothing can be said of it"),
            (&shut, "it cannot be looked at"),
            (&kith.join("of/not-a-folder"), "it is no folder of a state"),
        ] {
            assert!(kept.exists(), "{why}");
        }
        // Once that kithd is gone too, so is its state.
        drop(lived);
        let left = made_in(USER, &runtime, &states.join("own")).unwrap();
        clear(&kith, &left);
        assert!(!kith.join("of").join(id(&states.join("lived"))).exists());
    }

    /// One state has one kithd in its folder; what the kithds from before shared goes, and only that.
    #[test]
    fn a_start_clears_the_place_that_was_shared_and_waits_for_its_own() {
        let Some((runtime, states)) = places("shared") else {
            return;
        };
        let state = state(&states, "mine");
        let living = live(USER, &runtime, &state).unwrap();
        assert!(lock(&living.folder).unwrap().is_none(), "it is lived in");
        let kith = runtime.join("kith");
        for old in ["replicas/w_default_web_0", "gone/x.1"] {
            std::fs::create_dir_all(kith.join(old)).unwrap();
            std::fs::write(kith.join(old).join("key"), "x").unwrap();
        }
        std::fs::write(kith.join("kithd.sock"), "").unwrap();
        clear_shared(&kith);
        assert!(!kith.join("replicas").exists() && !kith.join("gone").exists());
        assert!(kith.join("kithd.sock").exists() && living.folder.join(NOTE).exists());
    }
}
