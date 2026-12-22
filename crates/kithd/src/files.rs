//! What a replica mounts that is no Volume: the keys of a ConfigMap or a Secret as files,
//! and empty directories of its own. Each replica has one directory for them on the state
//! disk and one in memory (a Secret's files, and a scratch that asks), and both go when
//! the replica does.
//!
//! They are root's: a serving part that is a process of its own (`--split`) asks the root part for
//! each, by the replica's name and the container's (`root_part::more`), and gets the path to mount.

use crate::by_fd;
use crate::root_part::more::{self, More, Replica};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Under which every replica's directory is, in `state` and in [`memory`].
pub(crate) const REPLICAS: &str = "replicas";
/// The link the files of a mounted map are read through: renamed over, so they change at once.
const DATA: &str = "..data";

/// A directory of this machine's memory for kithd, or why there is none: `/run/kith` where
/// kithd is root, the user's runtime directory where it is not. Not taken on its word: it
/// is asked what file system it is, and a Secret is not written to one with a disk under it.
pub fn memory() -> Result<PathBuf, String> {
    let dir = memory_dir().ok_or("no directory in memory here (XDG_RUNTIME_DIR is not set)")?;
    if crate::split::serving() {
        return Ok(dir);
    }
    in_memory(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

/// Where [`memory`] is, made or not.
pub fn memory_dir() -> Option<PathBuf> {
    let base = match crate::split::root() {
        true => Some(PathBuf::from("/run")),
        false => std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
    };
    Some(base?.join("kith"))
}

fn in_memory(dir: &Path) -> io::Result<()> {
    use nix::sys::statfs::{FsType, TMPFS_MAGIC, statfs};
    // (What a system that runs from its initramfs has `/run` on, where it has no tmpfs.)
    const RAMFS_MAGIC: FsType = FsType(0x8584_58f6);
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700))?;
    let kind = statfs(dir)?.filesystem_type();
    match kind == TMPFS_MAGIC || kind == RAMFS_MAGIC {
        true => Ok(()),
        false => Err(io::Error::other(
            "not in memory: a Secret's files are not written to a disk",
        )),
    }
}

/// The directory of the replica `replica` (its pod's id) under `base`, kithd's alone.
pub fn of(base: &Path, replica: &str) -> io::Result<PathBuf> {
    let dir = base.join(REPLICAS).join(replica);
    // (Made with what is asked for in it.)
    if crate::split::serving() {
        return Ok(dir);
    }
    std::fs::create_dir_all(&dir)?;
    for dir in [dir.parent().unwrap_or(&dir), &dir] {
        std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700))?;
    }
    Ok(dir)
}

/// An empty directory of the replica's own, made if it is not there: one that any user of its
/// containers may write, or (`private`) its container's user's alone, whose the runtime makes it
/// before the container starts ([`kith_runtime::Mount::private`]).
pub fn scratch(base: &Path, replica: &str, name: &str, private: bool) -> io::Result<PathBuf> {
    if crate::split::serving() {
        let ask = More::Scratch {
            replica: replica.into(),
            name: name.into(),
            memory: Some(base) == memory_dir().as_deref(),
            private,
        };
        return more::path(ask).map_err(io::Error::other);
    }
    let dir = of(base, replica)?.join("scratch").join(name);
    std::fs::create_dir_all(&dir)?;
    // (Whoever its containers are: nobody else reaches it, under directories that are kithd's alone.)
    let mode = if private { 0o700 } else { 0o1777 };
    std::fs::set_permissions(&dir, PermissionsExt::from_mode(mode))?;
    // (One that was private is kithd's again: nobody else's to change, and given whole if it is made
    // private once more.)
    let (me, has) = (nix::unistd::geteuid().as_raw(), std::fs::metadata(&dir)?);
    if !private && has.uid() != me {
        let group = nix::unistd::getegid().as_raw();
        std::os::unix::fs::chown(&dir, Some(me), Some(group))?;
    }
    Ok(dir)
}

/// Write `files` (a path inside to its content) into `dir`, as the whole of what it
/// holds: into a new directory beside the last, which a link (`..data`) is then renamed
/// to name, so whoever reads sees all of the old or all of the new. They are made the
/// user's that `dir` is (the container's, once it was given to it).
///
/// Each step is taken from the open directory before it and no link is followed: the directory is its
/// container's user's, who must not come to choose where root writes, whatever it has mounted.
pub fn write(dir: &Path, files: &BTreeMap<String, String>, mode: u32) -> io::Result<()> {
    if crate::split::serving() {
        return replica_of(dir)
            .and_then(|at| more::write(at, files, mode).map_err(io::Error::other))
            .map(drop);
    }
    // Asked again here, where it is written: a key is a name anyone may have given.
    for path in files.keys() {
        kith_api::kinds::inside("a file", path).map_err(io::Error::other)?;
    }
    std::fs::create_dir_all(dir)?;
    let dir = by_fd::open(dir)?;
    let (uid, gid) = dir.metadata().map(|has| (has.uid(), has.gid()))?;
    let own = |file: &File| match by_fd::own(file, Some(uid), Some(gid)) {
        // (Where kithd is not root everything is its user's, the container's one user.)
        Err(e) if e.kind() != io::ErrorKind::PermissionDenied => Err(e),
        _ => Ok(()),
    };
    let link = |to: &Path, name: &str| -> io::Result<()> {
        std::os::unix::fs::symlink(to, by_fd::within(&dir, name)?)?;
        own(&by_fd::at(&dir, name)?)
    };
    let last = std::fs::read_link(by_fd::within(&dir, DATA)?).ok();
    let number = |name: &PathBuf| name.to_str()?.strip_prefix("..")?.parse::<u64>().ok();
    let new = format!("..{}", last.as_ref().and_then(number).unwrap_or(0) + 1);
    // (Left by a write that was cut short.)
    let _ = std::fs::remove_dir_all(by_fd::within(&dir, &new)?);
    std::fs::create_dir(by_fd::within(&dir, &new)?)?;
    let data = by_fd::dir(&dir, &new)?;
    own(&data)?;
    for (path, content) in files {
        let mut steps: Vec<&str> = path.split('/').filter(|step| !matches!(*step, "" | ".")).collect();
        let name = steps.pop().ok_or_else(|| io::Error::other("a file with no name"))?;
        let mut at = data.try_clone()?;
        for step in steps {
            at = by_fd::made(&at, step)?;
            own(&at)?;
        }
        let mut file = by_fd::new(&at, name, 0o600)?;
        file.write_all(content.as_bytes())?;
        by_fd::mode(&file, mode)?;
        own(&file)?;
    }
    let _ = std::fs::remove_file(by_fd::within(&dir, "..new")?);
    link(Path::new(&new), "..new")?;
    std::fs::rename(by_fd::within(&dir, "..new")?, by_fd::within(&dir, DATA)?)?;
    // What is at the top: a link per file or directory there, through `..data`.
    let tops: BTreeSet<&str> = files.keys().filter_map(|path| path.split('/').next()).collect();
    for name in by_fd::names(&dir)? {
        let at = by_fd::within(&dir, &name)?;
        let name = name.to_string_lossy();
        if name == DATA || name == new.as_str() {
            continue;
        }
        if name.starts_with("..") {
            let _ = std::fs::remove_dir_all(at);
        } else if !tops.contains(&*name) {
            let _ = std::fs::remove_file(at);
        }
    }
    for top in tops {
        if std::fs::symlink_metadata(by_fd::within(&dir, top)?).is_err() {
            link(&Path::new(DATA).join(top), top)?;
        }
    }
    Ok(())
}

/// Which directory of a replica's files `dir` is (`BASE/replicas/REPLICA/files/CONTAINER/NAME`), as it is
/// asked of the root part.
fn replica_of(dir: &Path) -> io::Result<Replica> {
    let of = |base: &Path| -> Option<Vec<String>> {
        let rest = dir.strip_prefix(base.join(REPLICAS)).ok()?;
        Some(rest.iter().map(|part| part.to_string_lossy().into_owned()).collect())
    };
    let memory = memory_dir().and_then(|memory| of(&memory));
    let state = crate::split::told().and_then(|told| of(&told.state));
    match (memory.is_some(), memory.or(state).as_deref()) {
        (memory, Some([replica, files, container, name])) if files == "files" => Ok(Replica {
            replica: replica.clone(),
            container: container.clone(),
            name: name.clone(),
            memory,
        }),
        _ => Err(io::Error::other(format!("{} is no replica's files", dir.display()))),
    }
}

/// The file `path` of what [`write`] put in `dir`, as it is now: for mounting it alone.
pub fn one(dir: &Path, path: &str) -> io::Result<PathBuf> {
    kith_api::kinds::inside("subPath", path).map_err(io::Error::other)?;
    if crate::split::serving() {
        let (at, path) = (replica_of(dir)?, path.to_string());
        return more::path(More::File { at, path }).map_err(io::Error::other);
    }
    let file = dir.join(std::fs::read_link(dir.join(DATA))?).join(path);
    match std::fs::symlink_metadata(&file)?.is_file() {
        true => Ok(file),
        false => Err(io::Error::other("not a file")),
    }
}

/// Under which, beside the replicas, the directories set aside (see [`set_aside`]) wait to be removed.
/// `sweep` does not walk it, and only [`remove_gone`] empties it.
pub(crate) const GONE: &str = "gone";

/// Moves `path`, a replica's or a pod's directory (`base/replicas/NAME`, `base/pods/ID`), to the
/// `gone` directory of its `base`, under a name not there yet: a rename, quick whatever is in it,
/// on the same file system. Its removal is [`remove_gone`]'s, in a job of its own.
pub fn set_aside(path: &Path) -> io::Result<()> {
    let base = path
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other(format!("{} is not under a base", path.display())))?;
    let gone = base.join(GONE);
    std::fs::create_dir_all(&gone)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::fs::rename(path, gone.join(format!("{name}.{nanos}")))
}

/// Whether the root part said that something waits to be removed, and what it was told stays, last.
static PENDING: AtomicBool = AtomicBool::new(false);
static KEPT: std::sync::Mutex<Option<BTreeSet<String>>> = std::sync::Mutex::new(None);

/// Something was set aside by the root part, beside what a sweep asked.
pub fn pend() {
    PENDING.store(true, Ordering::Relaxed);
}

/// Whether any directory is set aside, under one of `bases`, and not removed yet.
pub fn gone_pending(bases: &[&Path]) -> bool {
    if crate::split::serving() {
        return PENDING.load(Ordering::Relaxed);
    }
    bases
        .iter()
        .any(|base| std::fs::read_dir(base.join(GONE)).is_ok_and(|mut entries| entries.next().is_some()))
}

/// Set aside the directory of every replica that is not in `keep`, under each of `bases` (see
/// [`set_aside`]): the removal is [`remove_gone`]'s, so a sweep never waits on a tree.
pub fn sweep(bases: &[&Path], keep: &BTreeSet<String>) {
    if crate::split::serving() {
        let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
        // (Asked when it is another set than the last, and while something waits.)
        if kept.as_ref() == Some(keep) && !PENDING.load(Ordering::Relaxed) {
            return;
        }
        let ask = More::ReplicasKeep { replicas: keep.clone() };
        match more::yes(ask) {
            Ok(pending) => {
                PENDING.store(pending, Ordering::Relaxed);
                *kept = Some(keep.clone());
            }
            Err(e) => {
                eprintln!("kithd: setting aside the files of replicas that are gone: {e}");
                *kept = None;
            }
        }
        return;
    }
    for base in bases {
        let all: Vec<_> = std::fs::read_dir(base.join(REPLICAS))
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        for entry in all {
            if keep.contains(&*entry.file_name().to_string_lossy()) {
                continue;
            }
            if let Err(e) = set_aside(&entry.path()) {
                eprintln!("kithd: setting aside {}: {e}", entry.path().display());
            }
        }
    }
}

/// Removes every directory set aside under `base` (`gone`), till `halted` says so: a tree a
/// container wrote is not walked down and up (it may be deeper than there are descriptors), and
/// the limit of its project (on a disk that keeps them) is cleared once nothing is left in it. A
/// kithd that stopped midway leaves what it had not removed here, for the next one to remove.
/// Returns whether an error left one behind (it is tried again, after a tick: see the controller).
pub fn remove_gone(base: &Path, halted: &dyn Fn() -> bool) -> bool {
    if crate::split::serving() {
        // (Both bases at once, asked with the first.)
        if Some(base) == memory_dir().as_deref() || halted() {
            return false;
        }
        let failed = more::yes(More::RemoveGone).unwrap_or_else(|e| {
            eprintln!("kithd: removing what was set aside: {e}");
            true
        });
        PENDING.store(failed, Ordering::Relaxed);
        return failed;
    }
    let mut failed = false;
    for entry in std::fs::read_dir(base.join(GONE)).into_iter().flatten().flatten() {
        if halted() {
            return failed;
        }
        let path = entry.path();
        let id = kith_dm_sys::project(&path).map_or(0, |(id, _)| id);
        match crate::controller::storage::remove_tree(&path, halted) {
            // (Gone already: a level of the removal itself, say, listed and then removed.)
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                said().remove(&path);
            }
            Err(e) => {
                failed = true;
                // (Said once: a tree that stays is tried again each time, and each try would say it.)
                if said().insert(path.clone()) {
                    eprintln!("kithd: removing {}: {e}: tried again later", path.display());
                }
            }
            Ok(_) => {
                said().remove(&path);
                // (A container's root may be left in it a while: then the limit stays, and the
                // next pod given the id sets its own first.)
                if id != 0 && kith_dm_sys::project_usage(base, id).is_ok_and(|(bytes, files)| bytes + files == 0) {
                    let _ = kith_dm_sys::set_project_limit(base, id, 0, 0);
                }
            }
        }
    }
    failed
}

/// The paths whose removal failed and was said (see [`remove_gone`]).
static SAID: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());

fn said() -> std::sync::MutexGuard<'static, BTreeSet<PathBuf>> {
    SAID.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Played against a container that has the directory to write: all the while root writes there, it puts
    /// a link where the new files are to go. What is written is in the directory or nowhere.
    #[test]
    fn a_link_put_there_while_the_files_are_written_leads_root_nowhere() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let base = crate::scratch::Scratch::new("kith-files-race");
        let (dir, out) = (base.join("map"), base.join("out"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(out.join("conf.d")).unwrap();
        let files: BTreeMap<String, String> = ["a", "conf.d/site"].map(|name| (name.into(), "x".into())).into();
        let over = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !over.load(Ordering::Relaxed) {
                    for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name.starts_with("..") && name != DATA && !name.starts_with("..was") {
                            let _ = std::fs::rename(entry.path(), dir.join("..was"));
                            let _ = std::os::unix::fs::symlink(&out, entry.path());
                            let _ = std::fs::remove_dir_all(dir.join("..was"));
                        }
                    }
                }
            });
            for _ in 0..2000 {
                // (That it fails is the container's doing, and its loss.)
                let _ = write(&dir, &files, 0o444);
            }
            over.store(true, Ordering::Relaxed);
        });
        let left: Vec<_> = std::fs::read_dir(&out).unwrap().flatten().map(|e| e.path()).collect();
        assert_eq!(left, [out.join("conf.d")], "written through a link");
        assert_eq!(
            std::fs::read_dir(out.join("conf.d")).unwrap().count(),
            0,
            "written through a link"
        );
    }

    /// A gone replica's directory with a chain 2,000 directories deep a container made in its
    /// scratch is freed, with no level left beside it, and a kept replica's is not touched.
    #[test]
    fn a_deep_chain_in_a_gone_replicas_files_is_freed() {
        crate::controller::storage::tests::few_files(
            concat!(module_path!(), "::a_deep_chain_in_a_gone_replicas_files_is_freed"),
            || {
                let base = crate::scratch::Scratch::new("kith-files-deep");
                let _ = crate::controller::storage::remove_tree(&base, &|| false);
                for replica in ["w_default_web_0", "w_default_web_1"] {
                    let made = scratch(&base, replica, "cache", false).unwrap();
                    crate::controller::storage::tests::chain(&made, 2000);
                }
                sweep(&[&base], &BTreeSet::from(["w_default_web_1".to_string()]));
                remove_gone(&base, &|| false);
                let left: Vec<_> = std::fs::read_dir(base.join(REPLICAS))
                    .unwrap()
                    .flatten()
                    .map(|e| e.file_name())
                    .collect();
                let kept =
                    crate::controller::storage::tests::deep(&base.join(REPLICAS).join("w_default_web_1/scratch/cache"));
                let _ = crate::controller::storage::remove_tree(&base, &|| false);
                assert!(!base.exists(), "{} is left behind", base.display());
                assert_eq!(left, ["w_default_web_1"], "{left:?}");
                assert_eq!(kept, 2000);
            },
        );
    }

    /// A gone replica's directory is set aside beside the replicas by the sweep, which does not
    /// remove it: `remove_gone` does, from its own job, and a kept replica is not touched.
    #[test]
    fn a_gone_replicas_removal_runs_apart_from_the_sweep() {
        let base = crate::scratch::Scratch::new("kith-files-aside");
        let _ = crate::controller::storage::remove_tree(&base, &|| false);
        for replica in ["w_default_web_0", "w_default_web_1"] {
            let made = scratch(&base, replica, "cache", false).unwrap();
            std::fs::write(made.join("file"), "x").unwrap();
        }
        sweep(&[&base], &BTreeSet::from(["w_default_web_1".to_string()]));
        assert!(!base.join(REPLICAS).join("w_default_web_0").exists());
        assert!(gone_pending(&[&base]));
        let set_aside: Vec<_> = std::fs::read_dir(base.join(GONE)).unwrap().flatten().collect();
        assert_eq!(set_aside.len(), 1, "one directory set aside");
        assert!(
            set_aside[0].path().join("scratch/cache/file").exists(),
            "the sweep removed what it set aside"
        );
        assert!(base.join(REPLICAS).join("w_default_web_1/scratch/cache/file").exists());
        remove_gone(&base, &|| false);
        assert!(!gone_pending(&[&base]));
        assert!(base.join(REPLICAS).join("w_default_web_1/scratch/cache/file").exists());
        let _ = crate::controller::storage::remove_tree(&base, &|| false);
    }

    /// An entry of `gone` that cannot be removed (a directory with a file in it that may not be
    /// deleted, its owner not allowed to write there) is reported as a failure, and each try says
    /// it once; when it can be removed, the next try reports none, and it is gone.
    #[test]
    fn a_gone_entry_that_cannot_be_removed_is_reported_as_a_failure() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            return; // root removes in a read-only directory
        }
        let base = crate::scratch::Scratch::new("kith-files-stuck");
        let _ = crate::controller::storage::remove_tree(&base, &|| false);
        let stuck = base.join(GONE).join("w_default_web_0.1");
        std::fs::create_dir_all(stuck.join("inner")).unwrap();
        std::fs::write(stuck.join("inner/file"), "x").unwrap();
        // (`remove_tree` opens up what its owner may not read or write, so the entry is stuck by the
        // directory it is in: without write in `gone/`, it cannot be taken out of it.)
        std::fs::set_permissions(base.join(GONE), PermissionsExt::from_mode(0o500)).unwrap();
        assert!(
            remove_gone(&base, &|| false),
            "a stuck entry is not reported as a failure"
        );
        assert!(remove_gone(&base, &|| false), "the same failure is reported again");
        std::fs::set_permissions(base.join(GONE), PermissionsExt::from_mode(0o700)).unwrap();
        assert!(!remove_gone(&base, &|| false), "a removed entry is still reported");
        assert!(!stuck.exists(), "the entry is still there");
        let _ = crate::controller::storage::remove_tree(&base, &|| false);
    }

    fn map(files: &[(&str, &str)]) -> BTreeMap<String, String> {
        files
            .iter()
            .map(|(path, content)| (path.to_string(), content.to_string()))
            .collect()
    }

    /// A mounted map is replaced whole: its files are read through one link, what is no
    /// longer in it is gone, and nothing of the directory before is left behind.
    #[test]
    fn a_maps_files_are_replaced_whole_and_never_written_outside() {
        let base = crate::scratch::Scratch::new("kith-files");
        let dir = of(&base, "w_default_web_0").unwrap().join("files/web/0");
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
        write(
            &dir,
            &map(&[("index", "one"), ("conf.d/site", "a"), ("gone", "x")]),
            0o440,
        )
        .unwrap();
        assert_eq!(
            (read("index"), read("conf.d/site")),
            (Some("one".into()), Some("a".into()))
        );
        let mode = |name: &str| std::fs::metadata(dir.join(name)).unwrap().mode() & 0o7777;
        assert_eq!(mode("index"), 0o440);
        assert!(std::fs::symlink_metadata(dir.join("index")).unwrap().is_symlink());
        assert_eq!(one(&dir, "conf.d/site").unwrap(), dir.join("..1/conf.d/site"));
        assert!(one(&dir, "conf.d").is_err() && one(&dir, "../x").is_err() && one(&dir, "none").is_err());

        write(&dir, &map(&[("index", "two"), ("new", "n")]), 0o444).unwrap();
        assert_eq!(
            (read("index"), read("new"), read("gone"), read("conf.d/site")),
            (Some("two".into()), Some("n".into()), None, None)
        );
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["..2", "..data", "index", "new"]);

        // A key is not a way out of the directory, and what was there stays.
        for bad in ["../out", "/etc/out", "a/../../out", "..data"] {
            assert!(write(&dir, &map(&[(bad, "x")]), 0o444).is_err(), "{bad}");
        }
        assert!(!base.join("out").exists() && !dir.join("../out").exists());
        assert_eq!(read("index"), Some("two".into()));

        // A scratch is anyone's to write, under directories that are kithd's alone; and
        // all of a replica's goes with it.
        let made = scratch(&base, "w_default_web_0", "cache", false).unwrap();
        assert_eq!(std::fs::metadata(&made).unwrap().mode() & 0o7777, 0o1777);
        assert_eq!(std::fs::metadata(base.join(REPLICAS)).unwrap().mode() & 0o777, 0o700);
        // A private one is its owner's alone. It is opened to anyone, and closed again, as the
        // template says, and what is in it stays.
        let mode = |dir: &Path| std::fs::metadata(dir).unwrap().mode() & 0o7777;
        let home = scratch(&base, "w_default_web_0", "home", true).unwrap();
        assert_eq!(mode(&home), 0o700);
        std::fs::write(home.join("kept"), "x").unwrap();
        for (private, wanted) in [(true, 0o700), (false, 0o1777), (true, 0o700)] {
            assert_eq!(scratch(&base, "w_default_web_0", "home", private).unwrap(), home);
            assert_eq!(mode(&home), wanted, "private: {private}");
        }
        assert!(home.join("kept").exists());
        scratch(&base, "w_default_web_1", "cache", false).unwrap();
        sweep(&[&base], &BTreeSet::from(["w_default_web_1".to_string()]));
        assert!(
            !base.join(REPLICAS).join("w_default_web_0").exists()
                && base.join(REPLICAS).join("w_default_web_1").exists()
        );
    }

    /// A Secret's files are written where the kernel says there is no disk, or not at all.
    #[test]
    fn a_directory_on_a_disk_is_not_memory() {
        // (Where this was built: a disk, unless someone builds in memory.)
        let disk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp/kith-not-memory");
        let kind = |dir: &Path| nix::sys::statfs::statfs(dir).map(|fs| fs.filesystem_type());
        std::fs::create_dir_all(&disk).unwrap();
        if kind(&disk).unwrap() != nix::sys::statfs::TMPFS_MAGIC {
            let refused = in_memory(&disk).unwrap_err().to_string();
            assert!(refused.starts_with("not in memory"), "{refused}");
        }
        let Ok(dir) = memory() else {
            return eprintln!("no directory in memory on this machine: not checked here");
        };
        assert!(in_memory(&dir).is_ok());
    }
}
