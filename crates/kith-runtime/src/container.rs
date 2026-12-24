//! Running one container from an [`Image`].
//!
//! # Clone
//!
//! libcontainer 0.7 starts a container's intermediate process (`youki:[1:INTER]`) with a raw
//! `clone3` (`process/fork.rs`), which skips the handlers a C library's `fork` runs to put its
//! allocator and locks right. Called from a process with other threads, the clone's child starts
//! with whatever lock another thread held at that instant, and waits for it forever: the create
//! never returns, and a create after it that takes the same lock waits too. Seen on 2026-11-19
//! as `create_error_names_what_failed_beneath` holding `cargo test --workspace`, and with
//! `create_from_many_threads` (8 threads, 48 creates), which made 13 of its 48 before its
//! watchdog on the unfixed code (and passed a run in three).
//!
//! The evidence is the stuck process itself: asleep at no CPU, one voluntary context switch,
//! its `/proc/PID/status` showing no capabilities (`CapEff` 0), so it had not yet entered its
//! user namespace. The rootless id-mapping exchange with the parent happens after that (in
//! `setup_userns`), so it is not what it waited on; before it the process only reads the spec,
//! makes its cgroup manager and logs, which take the allocator's lock. (Its stack and
//! `wchan` are not readable by the parent: a rootless process is not dumpable, and `wchan` is
//! hidden on a hardened kernel.)
//!
//! kithd is exposed the same way: its serving part calls `root.create` from async tasks
//! (`controller.rs`), which is `root_part.rs`'s `Runtime::create` in kithd's own process (the
//! root part is not a second one), on a tokio worker among the others. So [`Runtime::create`]
//! makes the container in a child of `fork` (`kith_dm_sys::fork_start`), which has one thread and
//! the allocator put right by `fork`, and reads the result from the state libcontainer saved.
//! The container's init process is then a child of that child, and of this process (a child
//! subreaper, see [`Runtime::new`]) once it has ended, so [`Handle::wait`] is as before. The
//! helper is registered as awaited ([`spawn_awaited`]) while it is forked, so that
//! [`reap_orphans`] leaves it to the create.
//!
//! [`enter`] makes a process in a running container the same way, in a child of `fork`, whose
//! one extra step is a `setns` into the user namespace that owns the container's pid namespace
//! (found with `NS_GET_USERNS`, and only when it is not the child's own), because libcontainer's
//! tenant joins every namespace but that one, and a rootless process may join the others only
//! from inside it; kithd's own process never does, and an ioctl that fails is a refusal.
// ponytail: `fork` puts right the allocator's lock only. The child does take locks of tracing's
// (a subscriber is made and set, and its first events register their call sites), of the
// environment and of stderr, and another thread of this process may hold one at the fork. A
// create makes its subscriber before the fork under `FORKING`, which keeps kith's own off the
// registry's write lock then; any other holder leaves the child waiting, and the parent's
// deadline (`HELPER_DEADLINE`) kills it and fails the create, which sweeps what it half made. A
// request-per-process re-exec would have none of it, at the price of sending the image and unit
// across.

use crate::{Context, Image, ImageStore, Result, devfilter, err};
use caps::CapSet;
use libcgroups::common::{CgroupManager, ControllerOpt};
use libcontainer::container::builder::ContainerBuilder;
use libcontainer::container::{Container, ContainerStatus};
use libcontainer::syscall::syscall::SyscallType;
use libcontainer::workload::default::DefaultExecutor;
use libcontainer::workload::{Executor, ExecutorError, ExecutorSetEnvsError, ExecutorValidationError};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use oci_spec::runtime::{
    Capability, LinuxCapabilitiesBuilder, LinuxCpuBuilder, LinuxDevice, LinuxDeviceBuilder, LinuxDeviceCgroup,
    LinuxDeviceCgroupBuilder, LinuxDeviceType, LinuxMemoryBuilder, LinuxResources, LinuxResourcesBuilder, MountBuilder,
    RootBuilder, Spec, UserBuilder,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// First argument of the helper an exec unit starts as (see [`exec_shim`]).
const SHIM: &str = "--kith-exec-unit";
pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Call this first thing in `main` of the program that owns a [`Runtime`].
///
/// [`Runtime::exec`] starts that program again as a helper: it waits until its cgroup
/// and limits are in place, then becomes the unit's command. That way the command
/// never runs a single instruction outside its cgroup, and no shell is needed.
/// Returns at once when the process is not such a helper.
pub fn exec_shim() {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(SHIM)) {
        return;
    }
    // One byte means go. End of input without it: the parent gave up or died.
    let mut go = [0u8];
    if !matches!(std::io::Read::read(&mut std::io::stdin(), &mut go), Ok(1)) {
        std::process::exit(125);
    }
    let Some(command) = args.next() else {
        std::process::exit(127);
    };
    let e = Command::new(&command).args(args).stdin(Stdio::null()).exec();
    eprintln!("{}: {e}", command.to_string_lossy());
    std::process::exit(127);
}

/// A container's open-file limits given kithd's hard one: soft 1024, as containerd gives (most
/// programs size their tables from the soft limit), and hard kithd's own so an app can raise
/// its soft one; the soft one is never above the hard one.
pub fn container_nofile(hard: u64) -> (u64, u64) {
    (hard.min(1024), hard)
}

/// The open-file limit (both soft and hard) a process entered into a container is given: the one its
/// container was made with, but never above kithd's own hard limit, which a process that is not
/// root cannot raise (T-1397: a stored one above it failed every enter once kithd's was lowered).
fn tenant_nofile(stored: u64, kithd_hard: u64) -> u64 {
    stored.min(kithd_hard)
}

/// Saves `spec` as the bundle's config.json, whole or not at all: it is written beside it as
/// config.json.new, fsynced, and renamed over it, then the directory is fsynced (`take_range` reads
/// a config.json that is torn as a bundle that names no range, T-1207). A failed write removes the
/// new file and leaves the config.json there was as it was, so a plug can be retried.
fn save_spec(bundle: &Path, spec: &Spec) -> Result<()> {
    let (new, live) = (bundle.join("config.json.new"), bundle.join("config.json"));
    let written = spec
        .save(&new)
        .ctx("writing its config")
        .and_then(|()| {
            File::open(&new)
                .and_then(|file| file.sync_all())
                .ctx("writing its config")
        })
        .and_then(|()| fs::rename(&new, &live).ctx("writing its config"));
    if let Err(e) = written {
        let _ = fs::remove_file(&new);
        return Err(e);
    }
    File::open(bundle)
        .and_then(|dir| dir.sync_all())
        .ctx("writing its config")
}

pub struct Runtime {
    root: PathBuf,
    /// Where the cgroups of this runtime's units go: `kith-ID` below it (see [`Runtime::unit_cgroup`]).
    cgroup_parent: String,
    /// The delegated parent a rootless runtime's units were under before each runtime had a cgroup
    /// of its own (T-1337): where a unit it recorded may still be (see [`Runtime::unit_cgroup`]).
    legacy_parent: Option<String>,
    pub images: ImageStore,
    /// The program [`Runtime::exec`] starts as its helper: this one, which must call [`exec_shim`].
    pub shim: PathBuf,
    /// Where each unit started is written down, for a kithd started again to take it back
    /// ([`Runtime::adopt`]): set under a keeper (kith OS), where units outlive kithd.
    pub records: Option<PathBuf>,
    /// The group that may write a container's output files beside the user they are given to: of who
    /// opens them again for the next run and cuts them to their size, where that is another process
    /// than this one and no root.
    pub output_group: Option<u32>,
    /// Set once a create of a writable root, where kithd is not root, failed for the kernel's
    /// refusal of the overlay: every later one is read-only, without trying it again.
    overlay_refused: AtomicBool,
}

/// What a unit's status says when its root is read-only because this kernel does not mount an
/// overlay in a user namespace: where a writable root is asked of a kithd that is not root.
const ROOT_READ_ONLY: &str =
    "root is read-only: this kernel does not mount overlay in a user namespace (kithd is not root)";

/// What to run. Everything is already resolved: the controller turns a
/// `Workload`'s container (quantities, secrets, config maps) into this.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Unit {
    /// Replaces the image's entrypoint when not empty.
    pub command: Vec<String>,
    /// Replaces the image's default arguments when not empty.
    pub args: Vec<String>,
    /// Added to, and overriding, the image's environment.
    pub env: Vec<(String, String)>,
    pub working_dir: Option<String>,
    pub memory_bytes: Option<u64>,
    /// Thousandths of a CPU: 500 is half a core.
    pub cpu_millis: Option<u64>,
    /// Host device nodes the container is given (and allowed in its cgroup), e.g. `/dev/dri/card0`.
    /// An exec unit ignores them: it sees all of `/dev` already.
    pub devices: Vec<PathBuf>,
    /// Ceilings on GPU memory: a region of the dmem cgroup controller (`drm/0000:03:00.0/vram`)
    /// and the bytes the container may have of it. Where this kithd's cgroups have no dmem
    /// controller to give, there is none, and a line says so.
    pub dmem: Vec<(String, u64)>,
    /// Host directories bound into the container. An exec unit gets none: it has no mount namespace.
    pub mounts: Vec<Mount>,
    /// The user (and group) the container's process is: `None` is the image's own, or 65534
    /// where the image names none. An exec unit ignores it: it is kithd's user.
    pub user: Option<u32>,
    /// Not started if the user it would be is root, whoever says so (`user`, or its image).
    pub non_root: bool,
    /// Not started if it would be the node's root: root, where kithd is root, with no range
    /// of ids of its own (see `shifts`). Root of its own range is not the node's.
    pub no_node_root: bool,
    /// Capabilities it starts without, of those it would have: `all`, or names as Linux
    /// has them without `CAP_` (`NET_RAW`).
    pub drop: Vec<String>,
    /// No filter on its system calls. An exec unit has none either way.
    pub unconfined: bool,
    /// Calls the filter refuses that this container may make: names of [`crate::REFUSED`].
    pub allow: Vec<String>,
    /// It may make user namespaces of its own (a sandbox inside it: bubblewrap): the calls
    /// of [`NESTED`] go through, and its `/proc` hides nothing, without which no `/proc`
    /// can be mounted inside. Refused where it would be the node's root.
    pub nested: bool,
    /// Its `/sys/fs/cgroup` is read-write, and its cgroup's directory and the files that
    /// make a child of it and move a process into one are its user's ([`delegate`]), so a
    /// program in it (a runtime for containers of its own) can make cgroups below its own.
    /// Not the cgroup's limits: they stay the node's, on the parent. A unit an older kithd wrote
    /// has none: it is not delegated.
    #[serde(default)]
    pub delegated_cgroup: bool,
    /// As any container runtime runs an image with nothing said: it is the user its image
    /// names (root where it names none), and root has what such a runtime gives root
    /// ([`ROOTS`]). Without it, only `user` makes a container root.
    pub as_image: bool,
    /// The root file system is the container's own to write: what it writes is kept
    /// beside it, never in the image, and goes when it is deleted. Without it the root is
    /// the image, read-only. Where kithd is not root and the kernel refuses the overlay that
    /// holds it, the root is read-only instead, and the handle's `note` says so.
    pub writable: bool,
    /// The network namespace it is put in (a pod's), by path. Without one: the host's.
    pub netns: Option<PathBuf>,
    /// What it is called (a pod's containers are all called as the pod is). Without it: its id.
    pub hostname: Option<String>,
    /// It is the node's own users where kithd is root, as a NodeWorkload is: no user namespace
    /// of its own (see `shifts`).
    pub host_users: bool,
    /// The project its writable root's layers are put in (ext4's, `chattr -p`), whose quota
    /// holds what it writes there at the write: its pod's. `None`: they keep their parent's.
    pub project: Option<u32>,
    /// The namespace of the resource that made it: a tenant, whose starts share what the root
    /// part gives a volume's owner with (see `GiveSlots`: half at most). Empty: none is named.
    #[serde(default)]
    pub namespace: String,
    /// What an exec unit's command finds open under the numbers they have here (`/proc/self/fd/N`): files
    /// that were judged as they were opened, and are not looked for by their names again. A container has
    /// none. Not on the wire: a number means something in this process alone.
    #[serde(skip)]
    pub files: Vec<Held>,
}

/// How many ids a container's user namespace has where kithd is root: 0 to 65535, all an
/// image's files may name.
const RANGE: u32 = 65536;
/// How many ranges of [`RANGE`] the node's ids have for containers: all below 2^31 but the
/// first, which is the node's own users'.
const RANGES: u32 = 32767;
/// Where a container's image and volumes are mounted id-mapped before it is made, in a mount
/// namespace that is the making thread's alone (see [`stage`]).
const STAGE: &str = "/run/kith-stage";

/// The ranges in use under each bundles directory, kept in memory after one scan of its
/// bundles (the directory stays the record: a new process scans it again).
static RANGES_IN_USE: std::sync::Mutex<BTreeMap<PathBuf, InUse>> = std::sync::Mutex::new(BTreeMap::new());

/// Loads of a bundle's config.json by `look`, counted by the tests.
#[cfg(test)]
static LOADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(Default)]
struct InUse {
    scanned: bool,
    /// Each range's first id, with the names of the bundles that have it: those on disk, and
    /// those being made. (Only a range's first id is looked at: every range is RANGE long from
    /// a multiple of RANGE, so two that overlap start at the same id.)
    held: BTreeMap<u32, BTreeSet<OsString>>,
    /// The bundles whose config.json is there (or cannot be looked at) and does not load: it may
    /// name any range, so none is given while one is. Looked at again at each take, only these.
    unreadable: BTreeSet<OsString>,
}

impl InUse {
    /// What bundle `name` under `bundles` says now. (One being made has no config.json yet: its
    /// range, if it has one, is held by its take. Its file comes whole, by a rename: see `create`.)
    fn look(&mut self, bundles: &Path, name: OsString) {
        let config = bundles.join(&name).join("config.json");
        let spec = match fs::metadata(&config) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
            Ok(_) => {
                #[cfg(test)]
                LOADS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Spec::load(&config).ok().map(Some)
            }
            Err(_) => None,
        };
        let Some(spec) = spec else {
            self.unreadable.insert(name);
            return;
        };
        self.unreadable.remove(&name);
        let maps = spec.and_then(|spec| spec.linux().as_ref().and_then(|linux| linux.uid_mappings().clone()));
        for map in maps.iter().flatten() {
            self.held.entry(map.host_id()).or_default().insert(name.clone());
        }
    }

    /// Bundle `name` is gone: so are its ranges (one a bundle of another name has stays).
    fn forget(&mut self, name: &OsStr) {
        self.unreadable.remove(name);
        self.held.retain(|_, names| {
            names.remove(name);
            !names.is_empty()
        });
    }
}

fn in_use() -> std::sync::MutexGuard<'static, BTreeMap<PathBuf, InUse>> {
    RANGES_IN_USE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The range of ids of container `name`, until its bundle is removed (by [`remove_bundle`]), or
/// until this is dropped if the bundle was never made. Dropped with its bundle on the disk, it
/// is held: the bundle names it.
struct Range(u32, PathBuf, OsString);

impl Drop for Range {
    fn drop(&mut self) {
        // (A bundle there, whole or not, may name it: held, until the bundle is removed.)
        if matches!(fs::symlink_metadata(self.1.join(&self.2)), Err(e) if e.kind() == io::ErrorKind::NotFound)
            && let Some(held) = in_use().get_mut(&self.1)
        {
            let (base, name) = (self.0, &self.2);
            if let Some(names) = held.held.get_mut(&base) {
                names.remove(name);
                if names.is_empty() {
                    held.held.remove(&base);
                }
            }
        }
    }
}

/// Removes the bundle directory `bundle`, and frees its ranges once it is gone.
fn remove_bundle(bundle: &Path) -> io::Result<()> {
    let removed = fs::remove_dir_all(bundle);
    let gone = matches!(fs::symlink_metadata(bundle), Err(e) if e.kind() == io::ErrorKind::NotFound);
    if let (true, Some(parent), Some(name)) = (gone, bundle.parent(), bundle.file_name())
        && let Some(held) = in_use().get_mut(parent)
    {
        held.forget(name);
    }
    removed
}

/// The lowest range of ids no container has: not one that a bundle under `bundles` maps, nor
/// one being taken, for the container `name`. The bundles are all looked at once, at the first
/// take for `bundles` in this process; after it the ranges in use are kept in memory, taken at
/// each take and freed where a bundle is removed (so a take costs no reading of every bundle:
/// n creates would read n^2/2). What is in use at that scan is what the bundles say, so it
/// holds over a restart of kithd. A bundle whose config.json is there (or cannot be looked at)
/// and does not load may name any: none is given while it is.
fn take_range(bundles: &Path, name: &str) -> Result<Range> {
    let mut all = in_use();
    let used = all.entry(bundles.to_path_buf()).or_default();
    if used.scanned {
        for name in used.unreadable.clone() {
            used.look(bundles, name);
        }
    } else {
        for entry in fs::read_dir(bundles).ctx("listing containers")? {
            used.look(bundles, entry.ctx("listing containers")?.file_name());
        }
        used.scanned = true;
    }
    if let Some(bad) = used.unreadable.first() {
        return err(format!(
            "{} does not load, and may name a range of ids: no container is given one until it is removed",
            bundles.join(bad).join("config.json").display()
        ));
    }
    let Some(base) = (1..=RANGES)
        .map(|k| k * RANGE)
        .find(|base| !used.held.contains_key(base))
    else {
        return err("every range of ids on this node is a container's");
    };
    used.held.entry(base).or_default().insert(name.into());
    Ok(Range(base, bundles.to_path_buf(), name.into()))
}

/// Whether a container gets a user namespace of its own where kithd is root: one with a network
/// of its own (a pod's), where a port under 1024 is anyone's. Not one on the node's network: a
/// port it serves is under 1024 as often as not, and no capability of a user namespace reaches
/// the node's network, so it would need the node's ports to be anyone's. Not one that keeps the
/// node's users; not one given device nodes (the node's, whose owners are the node's users); and
/// not one with its image or a volume on a file system that takes no id-mapped mount (NFS: a
/// volume of another node). Those are what they were before: their users are the node's.
/// `Err` names the path that keeps a pod so, which its unit alone would not.
fn shifts<'a>(image: &'a Image, unit: &'a Unit) -> std::result::Result<bool, &'a Path> {
    if !unit.devices.is_empty() || unit.netns.is_none() || unit.host_users {
        return Ok(false);
    }
    unmappable(image, unit).map_or(Ok(true), Err)
}

/// The first of a container's image root and volumes on a file system that takes no id-mapped
/// mount, if one is.
fn unmappable<'a>(image: &'a Image, unit: &'a Unit) -> Option<&'a Path> {
    use nix::sys::statfs::{BTRFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, FsType, TMPFS_MAGIC, statfs};
    // XFS's number, which nix leaves out where libc is musl.
    let xfs = FsType(0x5846_5342 as _);
    let kinds = [EXT4_SUPER_MAGIC, TMPFS_MAGIC, xfs, BTRFS_SUPER_MAGIC];
    let mappable = |path: &Path| statfs(path).is_ok_and(|fs| kinds.contains(&fs.filesystem_type()));
    if !mappable(&image.rootfs) {
        return Some(&image.rootfs);
    }
    // (A held volume is asked of by its descriptor: what is at its path now is not it.)
    let volume = unit.mounts.iter().find(|volume| !mappable(&volume.source()));
    volume.map(|volume| volume.host.as_path())
}

/// Mounts, in the calling thread's own mount namespace, what a container whose ids start at
/// `base` is made of: its image at `STAGE/root` and each of its volumes at `STAGE/v<n>`,
/// id-mapped to its range (a file of the image's root is its root's, and one a volume's user
/// owns on disk is that user's in it), and its bundle at `STAGE/bundle`. The container's mount
/// namespace is made as a copy of this one; the node's never has them, and they go with it.
///
/// A volume that comes held ([`Mount::held`]) is cloned from its descriptor, and never opened by
/// its path: see [`clone_held`].
fn stage(image: &Image, unit: &Unit, bundle: &Path, base: u32) -> io::Result<()> {
    use kith_dm_sys::{NODEV, NOSUID, RDONLY, mount_mapped};
    use nix::mount::{MsFlags, mount};
    let mut held = clone_held(unit)?;
    let stage = unshare_stage()?;
    let users = kith_dm_sys::user_namespace(base, RANGE)?;
    fs::create_dir(stage.join("root"))?;
    // (Writable until the container's root is made read-only, after its mount points are made
    // in it, as they are in an image that is not mapped; under an overlay, never written.)
    let image_only = if unit.writable { RDONLY } else { 0 };
    mount_mapped(&image.rootfs, &stage.join("root"), users.as_fd(), image_only | NODEV)?;
    if unit.writable {
        fs::create_dir(stage.join("bundle"))?;
        mount(
            Some(bundle),
            &stage.join("bundle"),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )?;
    }
    for (n, volume) in unit.mounts.iter().enumerate() {
        let at = stage.join(format!("v{n}"));
        let only = if volume.read_only { RDONLY } else { 0 };
        if let Some((tree, is_dir)) = held[n].take() {
            mountpoint(&at, is_dir)?;
            kith_dm_sys::mount_tree(tree.as_fd(), &at, Some(users.as_fd()), NOSUID | NODEV | only)?;
            continue;
        }
        let Some(part) = &volume.part else {
            match fs::metadata(&volume.host)?.is_dir() {
                true => fs::create_dir(&at)?,
                false => drop(File::create(&at)?),
            }
            mount_mapped(&volume.host, &at, users.as_fd(), NOSUID | NODEV | only)?;
            continue;
        };
        let opened = kith_dm_sys::beneath(&volume.host, part)
            .map_err(|e| io::Error::new(e.kind(), format!("subPath `{part}` of {}: {e}", volume.host.display())))?;
        match File::from(opened.try_clone()?).metadata()?.is_dir() {
            true => fs::create_dir(&at)?,
            false => drop(File::create(&at)?),
        }
        kith_dm_sys::mount_mapped_fd(opened.as_fd(), &at, users.as_fd(), NOSUID | NODEV | only)?;
    }
    // Its network is joined here, by the thread it is made from: from inside its own user
    // namespace it may not join one the node's root made.
    if let Some(netns) = &unit.netns {
        nix::sched::setns(File::open(netns)?, nix::sched::CloneFlags::CLONE_NEWNET)?;
    }
    Ok(())
}

/// [`stage`] for a container that keeps the node's users (no ranges to map to): only its held
/// volumes are staged, each at `STAGE/v<n>` as it is, for the spec to bind from there.
fn stage_held(unit: &Unit) -> io::Result<()> {
    let mut held = clone_held(unit)?;
    let stage = unshare_stage()?;
    for (n, tree) in held.iter_mut().enumerate() {
        if let Some((tree, is_dir)) = tree.take() {
            let at = stage.join(format!("v{n}"));
            mountpoint(&at, is_dir)?;
            kith_dm_sys::mount_tree(tree.as_fd(), &at, None, 0)?;
        }
    }
    Ok(())
}

/// The calling thread's mount namespace made its own, with a tmpfs at `STAGE` in it.
fn unshare_stage() -> io::Result<&'static Path> {
    use nix::mount::{MsFlags, mount};
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNS)?;
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )?;
    let stage = Path::new(STAGE);
    fs::create_dir_all(stage)?;
    // (Its root may pass through, to what is its own: nothing else of the node's is on the way.)
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    mount(Some("tmpfs"), stage, Some("tmpfs"), flags, Some("mode=0711"))?;
    Ok(stage)
}

/// Where a mount is made: a directory, or an empty file for one that is a file.
fn mountpoint(at: &Path, is_dir: bool) -> io::Result<()> {
    match is_dir {
        true => fs::create_dir(at),
        false => File::create(at).map(drop),
    }
}

/// What each held volume of `unit` (the part of it, if it has one) is as a tree of its own, and
/// whether it is a directory: `None` for a volume that is not held. Taken before the thread's
/// mount namespace is unshared: a descriptor opened in the node's is not one a bind made in
/// another namespace may name, and a detached tree is one that goes where it is moved. The part
/// is opened beneath the held directory, with no link followed.
fn clone_held(unit: &Unit) -> io::Result<Vec<Option<(OwnedFd, bool)>>> {
    let one = |volume: &Mount| -> io::Result<Option<(OwnedFd, bool)>> {
        let Some(held) = &volume.held else { return Ok(None) };
        let part;
        let from = match &volume.part {
            None => held.fd(),
            Some(name) => {
                part = kith_dm_sys::beneath(&held.path(), name).map_err(|e| {
                    io::Error::new(e.kind(), format!("subPath `{name}` of {}: {e}", volume.host.display()))
                })?;
                part.as_fd()
            }
        };
        let is_dir = File::from(from.try_clone_to_owned()?).metadata()?.is_dir();
        Ok(Some((kith_dm_sys::clone_tree(from)?, is_dir)))
    };
    unit.mounts.iter().map(one).collect()
}

/// The words of the refusal of a `no_node_root` unit that would be root, by which whoever
/// set it knows the refusal for its own.
pub const NODE_ROOT: &str = "would be the node's root";

/// What root keeps in a container that is `as_image`, where kithd is root: what Docker and
/// containerd give by default. Nothing in it reaches out of the container's namespaces.
pub const ROOTS: [Capability; 14] = [
    Capability::Chown,
    Capability::DacOverride,
    Capability::Fsetid,
    Capability::Fowner,
    Capability::Mknod,
    Capability::NetRaw,
    Capability::Setgid,
    Capability::Setuid,
    Capability::Setfcap,
    Capability::Setpcap,
    Capability::NetBindService,
    Capability::SysChroot,
    Capability::Kill,
    Capability::AuditWrite,
];

/// A host directory bound into a container: where it is, where the container sees it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Mount {
    /// An absolute path on the host.
    pub host: PathBuf,
    /// An absolute path in the container, not `/` nor under `/proc`, `/sys` or `/dev`.
    pub container: String,
    pub read_only: bool,
    /// A directory (or a file) kith made for this: where kithd is root and the
    /// container's user is not, it is made that user's, with all that is in it, unless it
    /// is theirs already.
    pub give: bool,
    /// With `give`: a folder that is the container's user's alone (a private scratch). It is given
    /// to a user who is root too: a folder another user had is closed to a root that has not the
    /// capabilities to pass a mode by, as a container of the node's own users has not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// Only this part of `host` (a subPath: `data`, `a/b`), made if it is not there. `host`
    /// is the container's to write, links included, so the part is opened beneath it with no
    /// link followed and mounted as opened ([`kith_dm_sys::beneath`]): only where the
    /// container has users of its own, as an id-mapped mount; elsewhere it is not created.
    pub part: Option<String>,
    /// The directory `host` is, held open by whoever took it beneath its root. Where it is set
    /// the runtime mounts, binds and gives what the descriptor is and never names `host` again
    /// (a path of a Volume is the tenant's to re-point: a link put there between the check and
    /// the use would be a host directory bound, or given, as root). `host` is then only what
    /// names it in a message. Not serialized: it crosses a socket as a descriptor.
    #[serde(skip)]
    pub held: Option<Held>,
}

/// A directory held open, shared by the clones of the [`Mount`] it is in.
#[derive(Debug, Clone)]
pub struct Held(std::sync::Arc<OwnedFd>);

impl Held {
    pub fn new(fd: OwnedFd) -> Held {
        Held(std::sync::Arc::new(fd))
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// The directory as a path of this process only: it names what the descriptor is, whatever
    /// is at the place it was taken.
    fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }

    /// What is held, whatever it is: it may be one file.
    fn metadata(&self) -> io::Result<fs::Metadata> {
        File::from(self.0.try_clone()?).metadata()
    }

    fn is_dir(&self) -> io::Result<bool> {
        Ok(self.metadata()?.is_dir())
    }

    /// The directory opened again for reading (the descriptor held may be `O_PATH`, which reads
    /// nothing): the same directory, as a `/proc` link of a descriptor leads to its own.
    fn reopen(&self) -> io::Result<File> {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY)
            .open(self.path())
    }
}

impl PartialEq for Held {
    fn eq(&self, other: &Held) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Mount {
    /// What names the directory for a use that takes a path (a file system's kind): the held
    /// descriptor's, else `host`.
    fn source(&self) -> PathBuf {
        self.held.as_ref().map_or_else(|| self.host.clone(), Held::path)
    }
}

/// A unit an earlier kithd left running, found by [`Runtime::cleanup_but`]: its cgroup still has
/// processes, so it keeps its id and its device nodes (`devices`: none for an exec unit) until
/// they are gone. `handle` deletes it once they are.
pub struct Left {
    pub id: String,
    pub devices: Vec<PathBuf>,
    pub handle: Handle,
}

/// A created container or exec unit. Dropping it does not stop it; call [`Handle::delete`].
pub struct Handle {
    /// `None` for an exec unit.
    container: Option<Container>,
    /// An exec unit's helper waits on this for the word to go.
    go: Option<std::process::ChildStdin>,
    pid: Pid,
    /// Its exit status has been collected; the pid may belong to something else by now.
    reaped: bool,
    bundle: PathBuf,
    /// Path of the container's cgroup under `/sys/fs/cgroup`.
    pub cgroup: PathBuf,
    /// The first of the node's ids its user namespace maps from 0, where it has one of its own.
    range: Option<u32>,
    /// Taken back from a kithd before this one ([`Runtime::adopt`]): its main is no child of
    /// this process, and is known by its start time; how it ended, by what process 1 wrote.
    adopted: Option<u64>,
    /// How it runs differently from what it asked, for its unit's status: its root is read-only
    /// ([`ROOT_READ_ONLY`]) where the kernel refused the overlay its writable root asked for.
    pub note: Option<&'static str>,
}

impl Drop for Runtime {
    /// A non-root runtime's own cgroup goes with it once no unit is left in it (`rmdir` refuses a cgroup
    /// that still has one, and a unit's own cgroup goes when the unit does). A root's `/kith` stays.
    fn drop(&mut self) {
        if self.legacy_parent.is_some() {
            let _ = fs::remove_dir(Path::new("/sys/fs/cgroup").join(self.cgroup_parent.trim_start_matches('/')));
        }
    }
}

impl Runtime {
    /// A runtime keeping images, bundles and container state under `root`.
    ///
    /// Makes the calling process a child subreaper, so containers stay its
    /// children and [`Handle::wait`] can collect their exit codes.
    pub fn new(root: impl Into<PathBuf>) -> Result<Runtime> {
        let root = root.into();
        let images = ImageStore::new(&root)?;
        // (Its user's alone: what containers wrote in their own layers is in the first, open to anyone as
        // they left it, and another user may come this far, kithd's serving part.)
        for name in ["containers", "state"] {
            let dir = root.join(name);
            fs::create_dir_all(&dir)
                .and_then(|()| fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)))
                .ctx("creating the runtime directory")?;
        }
        sweep_scratch(&root).ctx("creating the runtime directory")?;
        nix::sys::prctl::set_child_subreaper(true).ctx("becoming a child subreaper")?;
        let delegated = cgroup_parent()?;
        let (cgroup_parent, legacy_parent) = if nix::unistd::getuid().is_root() {
            (delegated, None)
        } else {
            (runtime_cgroup(&delegated, &root), Some(delegated))
        };
        Ok(Runtime {
            root,
            cgroup_parent,
            legacy_parent,
            images,
            // Not `current_exe()`: after an upgrade replaces the file, that names a path that is gone.
            shim: "/proc/self/exe".into(),
            records: None,
            output_group: None,
            overlay_refused: AtomicBool::new(false),
        })
    }

    /// Whether the cgroups of its containers have the dmem controller (it is handed down to
    /// them here, as far as this process may): where they have not, a GPU share is no ceiling.
    pub fn gives_dmem(&self) -> bool {
        hand_down_dmem(Path::new("/sys/fs/cgroup"), &self.cgroup_parent)
    }

    /// Why no container can start here, said once at start; `None` where one can (root's
    /// kithd, on kith OS, makes `/kith` itself and is not asked).
    pub fn cgroup_problem(&self) -> Option<String> {
        if nix::unistd::getuid().is_root() {
            return None;
        }
        probe(Path::new("/sys/fs/cgroup"), &self.cgroup_parent)
    }

    /// Kill and remove every container a previous owner of `root` left behind,
    /// e.g. after a crash. Returns how many were removed.
    pub fn cleanup(&self) -> Result<usize> {
        self.sweep_left(Path::new("/sys/fs/cgroup"), &BTreeSet::new())
            .map(|(removed, _)| removed)
    }

    /// [`Runtime::cleanup`], but the units of `kept` (taken back by [`Runtime::adopt`]) stay. Gives
    /// back, beside the count, each unit kept because its cgroup still has processes.
    pub fn cleanup_but(&self, kept: &BTreeSet<String>) -> Result<(usize, Vec<Left>)> {
        self.sweep_left(Path::new("/sys/fs/cgroup"), kept)
    }

    /// Write down the unit `id` just started, with `mark` (what it was started as, for kithd to
    /// tell whether it is still what is wanted): its main's pid and start time. Nothing is
    /// written without [`Runtime::records`].
    pub fn record(&self, id: &str, handle: &Handle, mark: &str) {
        let (Some(dir), Some(start)) = (&self.records, started(handle.pid)) else {
            return;
        };
        let written =
            fs::create_dir_all(dir).and_then(|()| fs::write(dir.join(id), format!("{} {start} {mark}\n", handle.pid)));
        if let Err(e) = written {
            eprintln!("kith: writing down the unit {id}: {e}");
        }
    }

    /// The units a kithd before this one started and wrote down that still run, by id, each
    /// with its mark: one whose main has the pid and start time written, in the unit's own
    /// cgroup. A record of none is removed; one taken back stays as it is, so a kithd that ends
    /// before it is through takes nothing less back the next time (a unit started again writes
    /// its own over it). A unit not taken back is swept by [`Runtime::cleanup_but`].
    pub fn adopt(&self) -> BTreeMap<String, (Handle, String)> {
        let mut taken = BTreeMap::new();
        let Some(dir) = &self.records else { return taken };
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let (path, id) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
            let text = fs::read_to_string(&path).unwrap_or_default();
            let gone = || {
                let _ = fs::remove_file(&path);
            };
            let mut words = text.trim_end().splitn(3, ' ');
            let (Some(pid), Some(start), mark) = (
                words.next().and_then(|w| w.parse::<i32>().ok()),
                words.next().and_then(|w| w.parse::<u64>().ok()),
                words.next().unwrap_or_default(),
            ) else {
                gone();
                continue;
            };
            let cgroup = self.unit_cgroup(Path::new("/sys/fs/cgroup"), &id);
            let in_its_cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).is_ok_and(|own| {
                own.lines().any(|line| {
                    line.strip_prefix("0::")
                        .is_some_and(|at| at == cgroup || at.starts_with(&format!("{cgroup}/")))
                })
            });
            let runs = started(Pid::from_raw(pid)) == Some(start) && in_its_cgroup;
            // Or it ended while no kithd ran, and process 1 wrote down how (its pid and its start
            // time both): taken back as ended, so a Job's unit is not run again.
            let ended = || ended(Pid::from_raw(pid)).is_some_and(|(_, at)| at == start);
            if pid <= 1 || !(runs || ended()) {
                let why = match started(Pid::from_raw(pid)) {
                    None => "it ended, and how was not written down".to_string(),
                    Some(at) if at != start => "its pid is another process's".to_string(),
                    Some(_) => {
                        let own = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
                        format!("it is in {}, not {cgroup}", own.trim())
                    }
                };
                eprintln!("kith: {id}: not taken back: {why}");
                gone();
                continue;
            }
            let (state, bundle) = (self.root.join("state").join(&id), self.bundle_of(&id));
            // An exec unit's state is an empty directory, its marker (see `exec`); a container
            // whose state does not load is not taken.
            let container = match state.join("state.json").exists() {
                true => match Container::load(state) {
                    Ok(container) => Some(container),
                    Err(_) => {
                        gone();
                        continue;
                    }
                },
                false => None,
            };
            let range = container.as_ref().and_then(|_| {
                let spec = Spec::load(bundle.join("config.json")).ok()?;
                let maps = spec.linux().as_ref()?.uid_mappings().clone()?;
                maps.first().map(|map| map.host_id())
            });
            let handle = Handle {
                container,
                go: None,
                pid: Pid::from_raw(pid),
                reaped: false,
                bundle,
                cgroup: Path::new("/sys/fs/cgroup").join(cgroup.trim_start_matches('/')),
                range,
                adopted: Some(start),
                note: None,
            };
            taken.insert(id, (handle, mark.to_string()));
        }
        taken
    }

    /// Kill each container a kithd before this one made and never started, and remove its record
    /// from `records`: its first process holds a copy of every file that kithd had open, its
    /// listening sockets too, until it starts, which it never will. So it goes before this kithd
    /// listens, and is not taken back (its slot starts it again). Says how many there were.
    pub fn stop_unstarted(&self, records: &Path) -> usize {
        let mut stopped = 0;
        for entry in fs::read_dir(self.root.join("state")).into_iter().flatten().flatten() {
            if let Ok(mut container) = Container::load(entry.path())
                && container.status() == ContainerStatus::Created
                && container.kill(nix::sys::signal::Signal::SIGKILL, true).is_ok()
            {
                let _ = fs::remove_file(records.join(entry.file_name()));
                stopped += 1;
            }
        }
        stopped
    }

    /// What the unit `id` leaves to delete: its bundle, or for an exec unit (it has none) its
    /// marker in `state` (see `exec`).
    fn bundle_of(&self, id: &str) -> PathBuf {
        let bundle = self.root.join("containers").join(id);
        match bundle.exists() {
            true => bundle,
            false => self.root.join("state").join(id),
        }
    }

    /// Makes this runtime's own cgroup, if it is not there: the one its units go in (see [`runtime_cgroup`]).
    fn ensure_cgroup(&self) {
        if self.legacy_parent.is_some() {
            make_runtime_cgroup(&self.cgroup_parent);
        }
    }

    /// Clears the last run of the id `id` before its unit is made (see [`clear_kept`]): with its state and
    /// bundle, the cgroups it may be in are looked at and removed, its own and the one an older kithd left.
    /// Says the cgroup the unit goes in: its own, never the older one again.
    fn clear_last_run(&self, sys: &Path, id: &str, state: &Path, bundle: &Path) -> Result<String> {
        let own = format!("{}/kith-{id}", self.cgroup_parent);
        let cgroups: Vec<String> = std::iter::once(own.clone()).chain(self.legacy_unit(sys, id)).collect();
        let dirs: Vec<PathBuf> = cgroups.iter().map(|c| sys.join(c.trim_start_matches('/'))).collect();
        clear_kept(state, bundle, &dirs, || {
            // clear_kept has checked the whole subtree for processes, including an older
            // runtime's unit. Empty delegated children would still block removal.
            for (cgroup, dir) in cgroups.iter().zip(&dirs) {
                prune_children(dir);
                let _ = manager(cgroup).remove();
            }
        })?;
        Ok(own)
    }

    /// The cgroup of the unit `id` (a container or an exec unit) as a path from the cgroup mount `sys`:
    /// the one an older kithd left it in ([`Runtime::legacy_unit`]), or else `kith-ID` below this
    /// runtime's `cgroup_parent`.
    fn unit_cgroup(&self, sys: &Path, id: &str) -> String {
        self.legacy_unit(sys, id)
            .unwrap_or_else(|| format!("{}/kith-{id}", self.cgroup_parent))
    }

    /// The cgroup an older kithd started for the unit `id` directly under the delegated parent (before each
    /// runtime had a cgroup of its own, T-1337), where this runtime still has it: it is recorded here (its
    /// state is there), its bundle names that cgroup as its `cgroupsPath`, the cgroup is there, and this
    /// runtime's own is not. Then it is adopted, swept and deleted as any other unit, and no other
    /// runtime's unit is reached.
    fn legacy_unit(&self, sys: &Path, id: &str) -> Option<String> {
        let old = format!("{}/kith-{id}", self.legacy_parent.as_ref()?);
        let own = format!("{}/kith-{id}", self.cgroup_parent);
        let there = |cgroup: &str| sys.join(cgroup.trim_start_matches('/')).is_dir();
        if !self.root.join("state").join(id).exists() || !there(&old) || there(&own) {
            return None;
        }
        // A container's bundle names its cgroup. An exec unit has no bundle, only its marker in `state`,
        // which names none: its old cgroup is the one it is in, and it is kept while that has processes.
        let bundle = self.root.join("containers").join(id);
        if !bundle.exists() {
            return Some(old);
        }
        let named = Spec::load(bundle.join("config.json"))
            .ok()
            .and_then(|spec| spec.linux().as_ref()?.cgroups_path().clone());
        (named.as_deref() == Some(Path::new(&old))).then_some(old)
    }

    /// [`Runtime::cleanup`], with the cgroups asked about under `sys`. What is left is each id
    /// with state, and each bundle with none: a container being made when kithd stopped, whose
    /// config.json may be empty after a power cut (and so give no range: see `take_range`).
    fn sweep_left(&self, sys: &Path, kept: &BTreeSet<String>) -> Result<(usize, Vec<Left>)> {
        self.sweep_left_in(sys, kept, SWEEP)
    }

    /// [`Runtime::sweep_left`], waiting for what does not end at once for `patience` in all: past it each
    /// is still killed, and is kept if it has not ended by then.
    fn sweep_left_in(
        &self,
        sys: &Path,
        kept: &BTreeSet<String>,
        patience: std::time::Duration,
    ) -> Result<(usize, Vec<Left>)> {
        let until = std::time::Instant::now() + patience;
        let (states, bundles) = (self.root.join("state"), self.root.join("containers"));
        let mut left = BTreeSet::new();
        for dir in [&states, &bundles] {
            for entry in fs::read_dir(dir).ctx("listing old containers")?.flatten() {
                left.insert(entry.file_name());
            }
        }
        let (mut removed, mut stuck) = (0, Vec::new());
        for name in left.into_iter().filter(|name| !kept.contains(&*name.to_string_lossy())) {
            let state = states.join(&name);
            let cgroup = self.unit_cgroup(sys, &name.to_string_lossy());
            let path = sys.join(cgroup.trim_start_matches('/'));
            let swept = sweep(&state, &bundles.join(&name), &path, || {
                // (Ends it first, then prunes the tenant's cgroups that block its removal.)
                end_subtree_in(
                    &path,
                    END.min(until.saturating_duration_since(std::time::Instant::now())),
                );
                // State we cannot load (or none) is removed along with the bundle.
                if let Ok(mut container) = Container::load(state.clone())
                    && let Err(e) = container.delete(true)
                {
                    eprintln!(
                        "kith: deleting the container {} left behind: {e}",
                        name.to_string_lossy()
                    );
                }
                // An exec unit has no container state, only its cgroup.
                let _ = manager(&cgroup).remove();
            });
            removed += usize::from(swept);
            if swept {
                continue;
            }
            // Kept: the handle lets kithd delete it once its processes are gone, and the device
            // nodes its bundle gave it say what it may still hold open.
            let bundle = self.bundle_of(&name.to_string_lossy());
            let spec = Spec::load(bundle.join("config.json")).ok();
            let devices = spec.as_ref().and_then(|spec| spec.linux().as_ref()?.devices().as_ref());
            stuck.push(Left {
                id: name.to_string_lossy().into_owned(),
                devices: devices.into_iter().flatten().map(|node| node.path().clone()).collect(),
                handle: Handle {
                    container: Container::load(state).ok(),
                    go: None,
                    // (Not its main's: that is not known, and nothing is waited for or signalled by it.)
                    pid: Pid::from_raw(0),
                    reaped: true,
                    bundle,
                    cgroup: path,
                    range: None,
                    adopted: None,
                    note: None,
                },
            });
        }
        Ok((removed, stuck))
    }

    /// Create the container `id`: namespaces and cgroup are set up and the
    /// process is ready, but it does not run until [`Handle::start`].
    ///
    /// Where kithd is not root, a writable root is an overlay first. Where the kernel refuses that
    /// (linux-hardened does, in a user namespace), the root is read-only, for this runtime from then
    /// on, and the handle's `note` says so.
    // ponytail: the image's rootfs is shared read-only, with tmpfs on /tmp and /run, and
    // the host's network, unless the unit says otherwise (`writable`, `netns`). What a
    // writable root holds is on the state's disk with no limit of its own.
    pub fn create(&self, id: &str, image: &Image, unit: &Unit, stdout: File, stderr: File) -> Result<Handle> {
        let unrefused = AtomicBool::new(false);
        if !(unit.writable && !nix::unistd::getuid().is_root()) {
            return self.create_once(id, image, unit, stdout, stderr, &unrefused);
        }
        if self.overlay_refused.load(Ordering::Relaxed) {
            return self.create_read_only(id, image, unit, stdout, stderr);
        }
        let what = format!("creating container `{id}`");
        let (out, errs) = (stdout.try_clone().ctx(&what)?, stderr.try_clone().ctx(&what)?);
        let refused = AtomicBool::new(false);
        match self.create_once(id, image, unit, stdout, stderr, &refused) {
            // (Remembered only once the read-only retry has made the unit: a retry that fails too
            // says both, and the next create tries the overlay again.)
            Err(e) if refused.load(Ordering::Relaxed) => match self.create_read_only(id, image, unit, out, errs) {
                Ok(handle) => {
                    self.overlay_refused.store(true, Ordering::Relaxed);
                    Ok(handle)
                }
                Err(retry) => err(format!(
                    "{what}: the kernel refuses the overlay root ({e}), and the read-only root it fell back to failed too: {retry}"
                )),
            },
            done => done,
        }
    }

    /// [`Runtime::create`] with the root read-only, which is said in the log and in the handle.
    fn create_read_only(&self, id: &str, image: &Image, unit: &Unit, stdout: File, stderr: File) -> Result<Handle> {
        eprintln!("kith: container `{id}`: {ROOT_READ_ONLY}");
        let read_only = Unit {
            writable: false,
            ..unit.clone()
        };
        let mut handle = self.create_once(id, image, &read_only, stdout, stderr, &AtomicBool::new(false))?;
        handle.note = Some(ROOT_READ_ONLY);
        Ok(handle)
    }

    /// One attempt at the create. `refused` is set when the attempt failed for the kernel refusing
    /// the overlay root, as its init log says.
    fn create_once(
        &self,
        id: &str,
        image: &Image,
        unit: &Unit,
        stdout: File,
        stderr: File,
        refused: &AtomicBool,
    ) -> Result<Handle> {
        crate::timeline::mark("create");
        let what = format!("creating container `{id}`");
        let bundle = self.root.join("containers").join(id);

        // Validate the id before it is used as a directory name.
        ContainerBuilder::new(id.into(), SyscallType::Linux)
            .validate_id()
            .ctx(&what)?;
        let state = self.root.join("state").join(id);
        self.ensure_cgroup();
        let cgroup = self
            .clear_last_run(Path::new("/sys/fs/cgroup"), id, &state, &bundle)
            .ctx(&what)?;
        let (uid, gid) = (nix::unistd::getuid(), nix::unistd::getgid());
        let range = match uid.is_root().then(|| shifts(image, unit)) {
            Some(Ok(true)) => Some(take_range(&self.root.join("containers"), id).ctx(&what)?),
            // (Not its Workload's choice, and its status says only `hostUsers`: said here too.)
            Some(Err(path)) => {
                eprintln!(
                    "kith: container `{id}` keeps the node's users, not a range of its own: {} is on a file system that takes no id-mapped mount",
                    path.display()
                );
                None
            }
            Some(Ok(false)) | None => None,
        };
        let shift = range.as_ref().map(|range| range.0);
        // (A part of a volume is mounted as opened, beneath it: only an id-mapped mount does,
        // and a bind by path would follow what the container left there.)
        if let Some(volume) = unit
            .mounts
            .iter()
            .find(|volume| volume.part.is_some() && shift.is_none())
        {
            return crate::err(format!(
                "{what}: subPath of {}: a part of a volume is mounted only for a container with users of its own (not one that keeps the node's users: a NodeWorkload, the host's network, devices, a volume on a file system that takes no id-mapped mount, or kithd not root)",
                volume.container
            ));
        }
        let mut limited = std::borrow::Cow::Borrowed(unit);
        if !unit.dmem.is_empty() && !hand_down_dmem(Path::new("/sys/fs/cgroup"), &self.cgroup_parent) {
            eprintln!(
                "kith: container `{id}`: its GPU share is not a ceiling here: {}'s cgroup has no dmem controller to give",
                self.cgroup_parent
            );
            limited.to_mut().dmem.clear();
        }
        let unit = &*limited;
        // (A held volume of a container that keeps the node's users is bound from its own
        // clone too: see `stage_held`.)
        let staged_held = uid.is_root() && shift.is_none() && unit.mounts.iter().any(|volume| volume.held.is_some());
        let spec = spec_shifted(id, image, unit, &cgroup, &bundle, (uid, gid), shift).ctx(&what)?;
        // (The spec names a user only where kithd is root: see `spec_shifted`.)
        let user = spec.process().as_ref().map(|process| process.user());
        if let Some(user) = user.filter(|user| uid.is_root() || user.uid() != 0 || shift.is_some()) {
            // Its output is its own: an image that writes its log to /dev/stdout by name
            // opens the file again, and may only if it is its user's (the node's id of it).
            let base = shift.unwrap_or(0);
            for output in [&stdout, &stderr] {
                let (user, group) = (base + user.uid(), base + user.gid());
                give_output(output, user, group, self.output_group).ctx(&what)?;
            }
            // (A volume is its user's on disk as it is in the container: an id-mapped mount
            // shows its owners as they are. A new one is root's until given.)
            give_volumes(id, unit, user.uid(), user.gid())?;
        }
        fs::create_dir_all(&bundle).ctx(&what)?;
        let build = || {
            if unit.writable {
                fs::create_dir(bundle.join("upper")).ctx(&what)?;
                fs::create_dir(bundle.join("work")).ctx(&what)?;
                // (Its own layer is its root's: the first id of its range.)
                for layer in shift.iter().flat_map(|_| ["upper", "work"]) {
                    std::os::unix::fs::chown(bundle.join(layer), shift, shift).ctx(&what)?;
                }
                // (Before any process: all it writes there, a copy-up too, is its pod's.)
                for (layer, project) in unit.project.iter().flat_map(|p| [("upper", *p), ("work", *p)]) {
                    kith_dm_sys::set_project(&bundle.join(layer), project, true)
                        .ctx(format!("{what}: putting its {layer} in its pod's project"))?;
                }
            }
            // (From here the bundle names its range: no other container takes it. Written beside
            // it, on the disk, and renamed, so `take_range` never reads half of one.)
            save_spec(&bundle, &spec).ctx(&what)?;
            crate::timeline::mark("spec");
            if let Some(base) = shift {
                stage(image, unit, &bundle, base).ctx(format!("{what}: mounting its image and volumes id-mapped"))?;
            } else if staged_held {
                stage_held(unit).ctx(format!("{what}: mounting its volumes from their descriptors"))?;
            }
            let builder = ContainerBuilder::new(id.into(), SyscallType::Linux)
                .with_root_path(self.root.join("state"))
                .ctx(&what)?
                // Never the caller's stdin: a container must not read kithd's terminal.
                .with_stdin(File::open("/dev/null").ctx(&what)?)
                .with_stdout(stdout)
                .with_stderr(stderr)
                .with_executor(Entry)
                .as_init(&bundle)
                .with_systemd(false)
                .with_detach(true);
            // (Where the bind is by path: see `still_held`.)
            if !uid.is_root() {
                still_held(unit).ctx(&what)?;
            }
            // In a child of `fork`, with one thread: see the module doc's "Clone".
            let log = bundle.join("init.log");
            let said = {
                // (The subscriber is made, and the helper forked, with no other create's
                // subscriber half made: see [`FORKING`]. A reader's panic cannot spoil it.)
                let forking = FORKING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let dispatch = init_dispatch(&log)?;
                // Registered as awaited while it is forked: `reap_orphans` would otherwise
                // collect the helper first, and this would never learn how it ended.
                let (forked, _awaited) = spawn_awaited(
                    || {
                        kith_dm_sys::fork_start(|| {
                            crate::timeline::mark("fork");
                            let built = logged_build(dispatch, &log, refused, || builder.build());
                            crate::timeline::mark("built");
                            // First byte: 0 made, 1 failed, 2 failed for the kernel's refusal of the overlay.
                            let mut said = vec![match (&built, refused.load(Ordering::Relaxed)) {
                                (Ok(_), _) => 0,
                                (Err(_), false) => 1,
                                (Err(_), true) => 2,
                            }];
                            said.extend(built.err().map(|e| e.to_string()).unwrap_or_default().into_bytes());
                            said
                        })
                    },
                    |forked| u32::try_from(forked.pid()).ok(),
                )
                .ctx(&what)?;
                drop(forking);
                // A helper that hangs (a lock of this process held at the fork that it takes)
                // is killed at the deadline; the error then sweeps what it half made.
                forked.collect(HELPER_DEADLINE).ctx(&what)?
            };
            match said.split_first() {
                Some((0, _)) => {}
                Some((refusal, text)) => {
                    refused.store(*refusal == 2, Ordering::Relaxed);
                    return err(format!("{what}: {}", String::from_utf8_lossy(text)));
                }
                None => return err(format!("{what}: the process making it ended before it said how")),
            }
            crate::timeline::mark("collected");
            let container = Container::load(state.clone()).ctx(&what)?;
            match container.pid() {
                Some(pid) => Ok((container, pid)),
                None => err(format!("{what}: no process was created")),
            }
        };
        let cgroup_dir = Path::new("/sys/fs/cgroup").join(cgroup.trim_start_matches('/'));
        let built = match shift {
            None if !staged_held => build(),
            // (In a thread of its own, whose mount namespace `stage` makes its own: the
            // container's is made from the thread's, and the node's stays as it was.)
            _ => std::thread::scope(|scope| scope.spawn(build).join())
                .unwrap_or_else(|_| err(format!("{what}: its making panicked"))),
        };
        if built.is_err() {
            // Nothing half-made stays behind to block the next attempt, unless a process of it
            // outlives its cgroup's kill: then, as with a delete, its state and bundle (its range)
            // stay until it is gone.
            sweep(&state, &bundle, &cgroup_dir, || {
                end_cgroup(&cgroup);
                let _ = manager(&cgroup).remove();
            });
        }
        let (container, pid) = built?;
        let handle = Handle {
            container: Some(container),
            go: None,
            pid,
            reaped: false,
            bundle,
            cgroup: cgroup_dir,
            range: shift,
            adopted: None,
            note: None,
        };
        // Before its program runs: the devices it may open, and no other. (Where kithd is
        // root; elsewhere the container is a user namespace, which makes no device node.)
        if nix::unistd::getuid().is_root()
            && let Err(e) = devfilter::attach(&handle.cgroup, &allowed(&spec))
        {
            handle.discard(&state);
            return Err(e).ctx(&what);
        }
        // (Where kithd is not root there is no owner to hand the cgroup to: the container's user is
        // inside the namespace it made. The caps are written all the same.)
        if unit.delegated_cgroup {
            let owner = delegation(unit, uid.is_root(), user.map(|u| (u.uid(), u.gid())), shift);
            if let Err(e) = delegate(&handle.cgroup, owner) {
                handle.discard(&state);
                return Err(e).ctx(format!("{what}: delegating its cgroup"));
            }
        }
        match handle.no_swap(unit, &what) {
            Ok(()) => {
                crate::timeline::mark("made");
                Ok(handle)
            }
            Err(e) => {
                handle.discard(&state);
                Err(e)
            }
        }
    }

    /// Create the exec unit `id`: `unit.command` as a plain process of this host (its
    /// files, its network, our user) in its own cgroup with the unit's limits. Like a
    /// container it does not run until [`Handle::start`].
    pub fn exec(&self, id: &str, unit: &Unit, stdout: File, stderr: File) -> Result<Handle> {
        let what = format!("creating exec unit `{id}`");
        ContainerBuilder::new(id.into(), SyscallType::Linux)
            .validate_id()
            .ctx(&what)?;
        let Some((command, args)) = unit.command.split_first() else {
            return err(format!("{what}: no command was given"));
        };
        let limits = resources(unit).ctx(&what)?;
        // Marks the id as taken, and tells `cleanup` about the cgroup after a crash. Its marker is
        // its state and its bundle: a kept id (see `discard_leftovers`) is taken only once it is gone.
        let marker = self.root.join("state").join(id);
        self.ensure_cgroup();
        let cgroup = self
            .clear_last_run(Path::new("/sys/fs/cgroup"), id, &marker, &marker)
            .ctx(&what)?;
        fs::create_dir(&marker).ctx(&what)?;
        let mut starts = Command::new(&self.shim);
        starts
            .arg(SHIM)
            .arg(command)
            .args(args)
            .args(&unit.args)
            .env_clear()
            .env("PATH", DEFAULT_PATH)
            .envs(unit.env.iter().cloned())
            .current_dir(unit.working_dir.as_deref().unwrap_or("/"))
            .stdin(Stdio::piped())
            .stdout(stdout)
            .stderr(stderr);
        if !unit.files.is_empty() {
            let files: Vec<BorrowedFd> = unit.files.iter().map(Held::fd).collect();
            kith_dm_sys::leave_open(&mut starts, &files);
        }
        let mut child = match starts.spawn() {
            Ok(child) => child,
            Err(e) => {
                let _ = fs::remove_dir(&marker);
                return Err(e).ctx(&what);
            }
        };
        // From here the handle owns the process: std's `Child` neither kills nor reaps on drop.
        let handle = Handle {
            container: None,
            go: child.stdin.take(),
            pid: Pid::from_raw(child.id() as i32),
            reaped: false,
            bundle: marker.clone(),
            cgroup: Path::new("/sys/fs/cgroup").join(cgroup.trim_start_matches('/')),
            range: None,
            adopted: None,
            note: None,
        };
        let manager = manager(&cgroup);
        let options = ControllerOpt {
            resources: &limits,
            disable_oom_killer: false,
            oom_score_adj: None,
            freezer_state: None,
        };
        // Creates the cgroup with the helper in it; the helper has not run the command yet.
        let confined = manager
            .add_task(handle.pid)
            .and_then(|()| manager.apply(&options))
            .ctx(&what);
        match confined.and_then(|()| handle.no_swap(unit, &what)) {
            Ok(()) => Ok(handle),
            Err(e) => {
                handle.discard(&marker);
                Err(e)
            }
        }
    }
}

/// A process [`enter`] started in a running container: its three ends of the pipes it runs on
/// (each one `take`n by whoever drives it), and its exit status to [`Entered::wait`] for. One
/// that was asked a terminal ([`Options::tty`]) has the master of it in `tty` instead, to read
/// what it writes, write what it reads and size (see [`kith_dm_sys::set_window`]).
pub struct Entered {
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
    pub tty: Option<File>,
    pid: Pid,
    /// Its status was taken by `wait`: its pid is free for another process, and is not signalled.
    reaped: AtomicBool,
    _awaited: Awaited,
    /// The private child of the container's cgroup this process joined.
    entry: Option<EntryCgroup>,
    /// It is the child of another process, which is asked for all of the above ([`Entered::far`]).
    far: Option<Box<dyn Far>>,
}

/// A process another process of this machine entered a container with, as that one is asked of it.
pub trait Far: Send + Sync {
    /// It and all it started end.
    fn end(&self);
    /// Its terminal went away.
    fn hangup(&self);
    /// Blocks until it ends, as [`Entered::wait`].
    fn wait(&self) -> std::result::Result<i32, String>;
}

/// A process nobody holds any more is ended: one whose handler was cancelled before it took the
/// pipes would otherwise run on, outside every cap. (A no-op once `wait` has its status.)
impl Drop for Entered {
    fn drop(&mut self) {
        self.kill();
    }
}

impl Entered {
    /// A process of this host, on the ends [`enter_with`] gives one (a session of its own, with its
    /// terminal the controlling one): for the tests of what drives an `Entered`, with no container.
    #[cfg(feature = "host")]
    pub fn on_host(argv: &[&str], tty: Option<(u16, u16)>) -> Result<Entered> {
        let what = format!("running {argv:?} on the host");
        let ends = ends(tty).ctx(&what)?;
        let [stdin, stdout, stderr] = ends.child;
        let mut command = Command::new("setsid");
        command.args(tty.map(|_| "--ctty")).args(argv);
        command
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        let (child, awaited) = spawn_awaited(|| command.spawn(), |child| Some(child.id())).ctx(&what)?;
        let pid = Pid::from_raw(child.id() as i32);
        Ok(Entered {
            stdin: ends.stdin,
            stdout: ends.stdout,
            stderr: ends.stderr,
            tty: ends.tty,
            pid,
            reaped: AtomicBool::new(false),
            _awaited: awaited,
            entry: None,
            far: None,
        })
    }

    /// One that runs elsewhere: `ends` are its input, output, error and terminal here, and `far`
    /// is asked of the process itself.
    pub fn far(ends: [Option<File>; 4], far: Box<dyn Far>) -> Entered {
        let [stdin, stdout, stderr, tty] = ends;
        Entered {
            stdin,
            stdout,
            stderr,
            tty,
            pid: Pid::from_raw(0),
            reaped: AtomicBool::new(false),
            _awaited: Awaited(0),
            entry: None,
            far: Some(far),
        }
    }

    pub fn pid(&self) -> i32 {
        self.pid.as_raw()
    }

    /// End a live session and its descendants, including children with their
    /// own process group. Never signal a pid whose status was already taken.
    pub fn kill(&self) {
        if !self.reaped.load(Ordering::SeqCst) {
            self.disconnect();
        }
    }

    /// A terminal hangup may have ended the shell before the session closes.
    /// Its private cgroup still belongs to this entry until it is dropped.
    pub fn disconnect(&self) {
        if let Some(far) = &self.far {
            return far.end();
        }
        if let Some(group) = &self.entry
            && kill_cgroup(group.path()).is_ok()
        {
            return;
        }
        if !self.reaped.load(Ordering::SeqCst) {
            let sigkill = nix::sys::signal::Signal::SIGKILL;
            let _ = nix::sys::signal::kill(Pid::from_raw(-self.pid.as_raw()), sigkill);
            let _ = nix::sys::signal::kill(self.pid, sigkill);
        }
    }

    /// Says goodbye to it as a terminal that went away does: SIGHUP to its process group, which a
    /// shell passes on to its jobs. (One that holds it off is for `kill`; same guard as there.)
    pub fn hangup(&self) {
        if let Some(far) = &self.far {
            return far.hangup();
        }
        if !self.reaped.load(Ordering::SeqCst) {
            let _ = nix::sys::signal::kill(Pid::from_raw(-self.pid.as_raw()), nix::sys::signal::Signal::SIGHUP);
        }
    }

    /// Blocks until it ends: its exit code, or 128 + the signal that killed it.
    pub fn wait(&self) -> Result<i32> {
        if let Some(far) = &self.far {
            let code = far.wait().map_err(crate::Error)?;
            self.reaped.store(true, Ordering::SeqCst);
            return Ok(code);
        }
        loop {
            match waitpid(self.pid, None) {
                Err(nix::errno::Errno::EINTR) => {}
                Ok(WaitStatus::Exited(_, code)) => {
                    self.reaped.store(true, Ordering::SeqCst);
                    return Ok(code);
                }
                Ok(WaitStatus::Signaled(_, signal, _)) => {
                    self.reaped.store(true, Ordering::SeqCst);
                    return Ok(128 + signal as i32);
                }
                other => return err(format!("waiting for the process: {other:?}")),
            }
        }
    }
}

/// The process of an init's spec: one without it has no user to enter as, and is refused rather
/// than entered as root in `/`.
fn init_process(spec: &oci_spec::runtime::Spec) -> std::result::Result<&oci_spec::runtime::Process, String> {
    spec.process()
        .as_ref()
        .ok_or_else(|| "its spec has no process".to_string())
}

/// What the scratch directories of [`enter`] are named under the runtime directory (swept by
/// [`Runtime::new`]: a kithd killed in an enter leaves one).
const SCRATCH: &str = "enter-scratch-";

/// The pid and start time (see [`started`]) of the process that made the scratch directory `name`
/// (`enter-scratch-PID-START-N`, see [`Scratch::new`]), or None for a name it cannot have.
fn scratch_owner(name: &str) -> Option<(u32, u64)> {
    let mut parts = name.strip_prefix(SCRATCH)?.split('-');
    let pid = parts.next()?.parse::<u32>().ok()?;
    let start = parts.next()?.parse::<u64>().ok()?;
    parts.next()?.parse::<u64>().ok()?;
    parts.next().is_none().then_some((pid, start))
}

/// Removes the scratch directories under `root` that no enter in progress can be using. One is kept
/// when the process that made it is still running, as the same process (its start time, not only its
/// pid, so a pid reused by a later kithd does not keep it) and runs this same program: the enter of a
/// kithd beside this one, or this one's own. Any other, a name no [`Scratch::new`] made included, is
/// left by a kithd that ended, and is removed (T-1395: before, every one was, a live enter's included).
fn sweep_scratch(root: &Path) -> io::Result<()> {
    let ours = fs::read_link("/proc/self/exe").ok();
    for entry in fs::read_dir(root)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(SCRATCH) {
            continue;
        }
        let in_use = scratch_owner(&name).is_some_and(|(pid, start)| {
            started(Pid::from_raw(pid as i32)) == Some(start)
                && ours.is_some()
                && fs::read_link(format!("/proc/{pid}/exe")).ok() == ours
        });
        if !in_use {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    Ok(())
}

/// The init's `spec` for a tenant to be validated against: the same but for the groups of its
/// user (a user namespace refuses them, and the tenant is given its own), and a root path that
/// is relative to the init's `bundle` made absolute (the copy is kept somewhere else).
/// Namespaces, capabilities and the seccomp filter are not touched: the tenant joins the init's.
///
/// A root at `STAGE/root` (a shifted pod's: mounted in the init's own mount namespace, which the
/// node never sees) is not a path libcontainer can canonicalize from here, and it fails the
/// tenant ("oci spec error") before anything runs. The tenant joins the init's mount namespace
/// and never pivots into the root it is told, so it is told `/`.
fn scratch_spec(spec: &Spec, bundle: &Path) -> Spec {
    let mut copy = spec.clone();
    if let Some(mut process) = copy.process().clone() {
        let mut user = process.user().clone();
        user.set_additional_gids(None);
        process.set_user(user);
        copy.set_process(Some(process));
    }
    if let Some(mut root) = copy.root().clone() {
        if root.path().is_relative() {
            root.set_path(bundle.join(root.path()));
        }
        // (Exactly the image's root `STAGE/root`, not any path beneath `STAGE`: a volume's is
        // not the root, and a root named there by another path is left as it is.)
        if root.path() == &Path::new(STAGE).join("root") {
            root.set_path("/".into());
        }
        copy.set_root(Some(root));
    }
    copy
}

/// `e` and each error under it, as one line: libcontainer's top errors are a few words ("oci spec
/// error") and the cause is what says what is wrong.
fn with_sources(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut cause = e.source();
    while let Some(inner) = cause {
        text.push_str(&format!(": {inner}"));
        cause = inner.source();
    }
    text
}

/// The innermost cause of `e` (or `e` itself when it has none): the one line that says what is
/// wrong, which is all a caller of `enter` is told (see [`refusal`]).
fn last_cause(e: &dyn std::error::Error) -> String {
    let mut last = e.to_string();
    let mut cause = e.source();
    while let Some(inner) = cause {
        last = inner.to_string();
        cause = inner.source();
    }
    last
}

/// What `enter` says of a process it could not start, from the helper's payload: its innermost cause
/// and the whole chain (the init's log included), NUL-separated. The caller is told the cause, with
/// the scratch directory `scratch` (kithd's own, and in the path of what it names) replaced by a
/// fixed word; the node logs the whole, so nothing is lost there. Returns `(whole, told)`.
fn refusal(payload: &[u8], scratch: &str) -> (String, String) {
    let text = String::from_utf8_lossy(payload).into_owned();
    let (told, whole) = text.split_once('\0').unwrap_or((text.as_str(), text.as_str()));
    let told = if scratch.is_empty() {
        told.to_string()
    } else {
        told.replace(scratch, "the scratch directory")
    };
    (whole.to_string(), told)
}

/// Writes `bytes` as the new file `name` in `dir`: created exclusively, mode 0600, and never through a
/// link planted at its name (`O_EXCL` refuses one, and `O_NOFOLLOW` says so for the one that is
/// there). Used for every file of a scratch directory.
fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(dir.join(name))?;
    file.write_all(bytes)
}

/// A private copy of an init's state.json and config.json for a tenant's libcontainer to read
/// (see [`scratch_spec`]): a directory of this process's user, mode 0700, with the container's
/// directory in it. Removed when dropped, and so on every way `enter` ends.
struct Scratch(PathBuf);

impl Scratch {
    /// A new one under `runtime`, named so that none exists: a name taken (by a link too) is not
    /// opened, another is tried.
    fn new(runtime: &Path, id: &str, state: &libcontainer::container::State, spec: &Spec) -> io::Result<Scratch> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let pid = std::process::id();
        // (The start time tells this process from a later one given the same pid: see `sweep_scratch`.)
        let start = started(Pid::from_raw(pid as i32)).unwrap_or(0);
        let mut last = None;
        for _ in 0..16 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            match Scratch::at(runtime.join(format!("{SCRATCH}{pid}-{start}-{n}")), id, state, spec) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
                made => return made,
            }
        }
        Err(last.expect("sixteen tries"))
    }

    /// One at `dir`, which must not exist (`mkdir` and `O_EXCL` follow no link, and the 0700
    /// directory is nobody else's to put a link in).
    fn at(dir: PathBuf, id: &str, state: &libcontainer::container::State, spec: &Spec) -> io::Result<Scratch> {
        use std::os::unix::fs::DirBuilderExt;
        let made = |path: &Path| fs::DirBuilder::new().mode(0o700).create(path);
        made(&dir)?;
        let scratch = Scratch(dir); // (from here a failure removes what was made)
        let inner = scratch.0.join(id);
        made(&inner)?;
        let mut state = state.clone();
        let bundle = std::mem::replace(&mut state.bundle, inner.clone());
        write_private(&inner, "state.json", &serde_json::to_vec(&state)?)?;
        write_private(
            &inner,
            "config.json",
            &serde_json::to_vec(&scratch_spec(spec, &bundle))?,
        )?;
        Ok(scratch)
    }

    /// The directory libcontainer is told is its runtime's (the one holding the container's).
    fn root(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // (A copy left behind holds the init's env, so a failed removal is said, not dropped.)
        if let Err(e) = fs::remove_dir_all(&self.0)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("kithd: cannot remove {}: {e}", self.0.display());
        }
    }
}

/// Run `argv` in the running container `id` of the runtime kept under `root` (the `root` of
/// [`Runtime::new`]): in its pid, mount, net and other namespaces, as its init's user, with its
/// capabilities and its seccomp filter, and in its cgroup. What it reads and writes is the pipes
/// of the [`Entered`] it returns. Nothing is run if the container is not running, and a program
/// the image lacks is an error here, not a process that ends 127.
///
/// A tenant is made by libcontainer in a child of `fork`, as a create is (see the module doc's
/// "Clone"); it is a child of this process once that ends, and is held as awaited until
/// [`Entered`] is gone, so [`reap_orphans`] leaves its exit status to `wait`.
// ponytail: the caller says the container is one this node made; nothing here checks that.
pub fn enter(root: &Path, id: &str, argv: &[String]) -> Result<Entered> {
    enter_with(root, id, argv, Options::default())
}

/// What a process [`enter_with`] is asked beyond its program.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Options {
    /// A terminal (a pty of this many rows and columns) in place of the three pipes: the process
    /// leads a session of its own with the terminal as its controlling one.
    pub tty: Option<(u16, u16)>,
    /// Root of the container's own user namespace, not its init's user. Refused where that root
    /// would be the node's (see [`own_root`]).
    pub root: bool,
    /// How long to wait, at most, for the container's init to exec its program, where that is
    /// shorter than the 10 s it is given ([`EXEC_WAIT`]). It bounds that wait alone: the helper that
    /// enters the container has [`HELPER_DEADLINE`], and waits its turn to fork before that.
    pub wait: Option<std::time::Duration>,
}

impl Options {
    fn exec_wait(&self) -> std::time::Duration {
        self.wait.map_or(EXEC_WAIT, |wait| wait.min(EXEC_WAIT))
    }
}

/// The node's id of the user the container's uid 0 is, if that is neither the node's root nor the
/// user this process is: `Err` says why it is not. A container with no user namespace of its own
/// has the node's users; a rootless one maps its 0 to the one user kithd is, which owns kithd's
/// own state.
fn own_root(spec: &Spec) -> std::result::Result<u32, String> {
    let maps = spec.linux().as_ref().and_then(|linux| linux.uid_mappings().as_ref());
    let host = maps.and_then(|maps| maps.iter().find(|m| m.container_id() == 0 && m.size() > 0));
    let rootless = spec
        .annotations()
        .as_ref()
        .is_some_and(|notes| notes.contains_key(BECOMES));
    match host.map(|m| m.host_id()) {
        None => Err("it has no user namespace of its own: uid 0 there would be the node's root".into()),
        Some(host) if host == 0 || host == nix::unistd::geteuid().as_raw() || rootless => Err(format!(
            "its uid 0 is the node's user {host}, the one kithd runs as: that is not a root of the machine's own"
        )),
        Some(host) => Ok(host),
    }
}

/// The ends a process runs on: its own three, and the ones its driver keeps.
struct Ends {
    child: [OwnedFd; 3],
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
    tty: Option<File>,
}

fn ends(tty: Option<(u16, u16)>) -> io::Result<Ends> {
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    if let Some((rows, cols)) = tty {
        let size = nix::pty::Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let pty = nix::pty::openpty(Some(&size), None::<&nix::sys::termios::Termios>)?;
        for end in [&pty.master, &pty.slave] {
            fcntl(end.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        }
        return Ok(Ends {
            child: [pty.slave.try_clone()?, pty.slave.try_clone()?, pty.slave],
            stdin: None,
            stdout: None,
            stderr: None,
            tty: Some(File::from(pty.master)),
        });
    }
    let pipe = || nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC);
    let ((stdin, to_stdin), (from_stdout, stdout), (from_stderr, stderr)) = (pipe()?, pipe()?, pipe()?);
    Ok(Ends {
        child: [stdin, stdout, stderr],
        stdin: Some(File::from(to_stdin)),
        stdout: Some(File::from(from_stdout)),
        stderr: Some(File::from(from_stderr)),
        tty: None,
    })
}

/// How long `enter` waits for an init to exec its program (see [`await_exec`]).
const EXEC_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Waits, for at most `wait`, until the init at `pid` (which started at `start`, as [`started`]
/// read it) has exec'd its program. Until then the init is not dumpable: its exe and namespace files
/// are refused to this process (EACCES, and not for a root kithd), so a refusal is "not yet". Its exe
/// is this binary's until it execs (libcontainer's init is a fork of it), and the program's file after.
/// Gone, or another process now, is an error, as is a wait that runs out.
fn await_exec(pid: i32, start: u64, wait: std::time::Duration) -> std::result::Result<(), String> {
    let own = fs::metadata("/proc/self/exe").map_err(|e| format!("this binary cannot be read: {e}"))?;
    let own = (own.dev(), own.ino());
    let until = std::time::Instant::now() + wait;
    loop {
        if started(Pid::from_raw(pid)) != Some(start) {
            return Err("it is not running".into());
        }
        match fs::metadata(format!("/proc/{pid}/exe")) {
            Ok(exe) if (exe.dev(), exe.ino()) != own => return Ok(()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(_) => return Err("it is not running".into()),
        }
        if std::time::Instant::now() >= until {
            return Err(format!("its program has not started after {} seconds", wait.as_secs()));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// [`enter`] with `options`.
pub fn enter_with(root: &Path, id: &str, argv: &[String], options: Options) -> Result<Entered> {
    let what = format!("running a process in container `{id}`");
    if argv.is_empty() {
        return err(format!("{what}: no program to run"));
    }
    ContainerBuilder::new(id.into(), SyscallType::Linux)
        .validate_id()
        .ctx(&what)?;
    let container = Container::load(root.join("state").join(id)).ctx(&what)?;
    // libcontainer's tenant takes no user, groups or working directory of its init's (left
    // unsaid they are root, no groups and `/`), and its own open-file limit is 1024 soft and
    // hard, set before it opens the namespace files while it holds every descriptor of this
    // process (EMFILE), and one the program can never raise. So it is given its init's process,
    // with `argv` and the soft open-file limit at the hard one (`Entry` lowers it, as an init's).
    let mut made = oci_spec::runtime::Spec::load(container.bundle().join("config.json")).ctx(&what)?;
    if options.root {
        own_root(&made).map_err(|why| crate::Error(format!("{what}: --root is refused: {why}")))?;
    }
    if options.tty.is_some() {
        // (Said in the copy the tenant reads, for `Entry` to take its terminal as the controlling one.)
        let mut notes = made.annotations().clone().unwrap_or_default();
        notes.insert(TTY.into(), "1".into());
        made.set_annotations(Some(notes));
    }
    let Ends {
        child: [stdin, stdout, stderr],
        stdin: to_stdin,
        stdout: from_stdout,
        stderr: from_stderr,
        tty,
    } = ends(options.tty).ctx(&what)?;
    let mut process = init_process(&made).ctx(&what)?.clone();
    process.set_args(Some(argv.to_vec()));
    if options.root {
        let mut who = process.user().clone();
        who.set_uid(0);
        who.set_gid(0);
        who.set_additional_gids(None);
        process.set_user(who);
    }
    if let Some(limits) = process.rlimits().clone() {
        let (_, ours) = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE).ctx(&what)?;
        let limits = limits.into_iter().map(|limit| {
            if limit.typ() != oci_spec::runtime::PosixRlimitType::RlimitNofile {
                return Ok(limit);
            }
            let hard = tenant_nofile(limit.hard(), ours);
            oci_spec::runtime::PosixRlimitBuilder::default()
                .typ(limit.typ())
                .soft(hard)
                .hard(hard)
                .build()
        });
        process.set_rlimits(Some(limits.collect::<std::result::Result<_, _>>().ctx(&what)?));
    }
    // libcontainer checks the init's spec again, in the user namespace the helper joins below,
    // and refuses `additionalGids` there (CVE-2014-8989: a user that may not drop its groups
    // may not name them). So it is given a private copy of the init's state and spec without
    // them; the tenant's own process (above) keeps them.
    let scratch = Scratch::new(root, id, &container.state, &made).ctx(&what)?;
    // (In the scratch directory, which is this process's alone, and removed with it.)
    let tenant = scratch.root().join("process.json");
    write_private(
        scratch.root(),
        "process.json",
        &serde_json::to_vec(&process).ctx(&what)?,
    )
    .ctx(&what)?;
    // The builder joins this child before the program can fork. It remains
    // inside the container's limits even when the program starts a new session.
    let entry = match made.linux().as_ref().and_then(|linux| linux.cgroups_path().clone()) {
        Some(path) => {
            let dir = Path::new("/sys/fs/cgroup").join(path.strip_prefix("/").unwrap_or(&path));
            entry_cgroup(&dir).ctx(&what)?
        }
        None => None,
    };
    let sub = entry
        .as_ref()
        .and_then(|entry| entry.path().file_name())
        .map(|name| name.to_string_lossy().into_owned());
    let builder = ContainerBuilder::new(id.into(), SyscallType::Linux)
        .with_root_path(scratch.root())
        .ctx(&what)?
        .with_stdin(stdin)
        .with_stdout(stdout)
        .with_stderr(stderr)
        // (The same entry as its init's: the filter and the user its image says.)
        .with_executor(Entry)
        .as_tenant()
        .with_sub_cgroup(sub)
        .with_process(Some(tenant));
    // libcontainer's tenant joins every namespace of its init but the user one, so a process
    // without the rights over the container's other namespaces (a rootless kithd) is refused
    // the first of them. The helper that makes it joins the user namespace that owns the
    // container's pid namespace first (not its init's own: that may be one the image's user
    // made inside it, see `Entry`), when that is not this process's: a single-threaded process
    // may, which the helper is.
    let init = container
        .pid()
        .ok_or(crate::Error(format!("{what}: it is not running")))?;
    // (Read before the wait, so that it is the process the pid named then: the state keeps no start time.)
    let start = started(init).ok_or(crate::Error(format!("{what}: it is not running")))?;
    await_exec(init.as_raw(), start, options.exec_wait()).map_err(|why| crate::Error(format!("{what}: {why}")))?;
    let pidns = File::open(format!("/proc/{init}/ns/pid")).ctx(&what)?;
    // (Once the namespaces are open: a pid reused since its start time was read is another process.)
    if started(init) != Some(start) {
        return err(format!("{what}: it is not running"));
    }
    // (Refused by name when the kernel will not say: entering without its user namespace is no fallback.)
    let owner = kith_dm_sys::owner_userns(&pidns).ctx(format!(
        "{what}: refused, the user namespace that owns its pid namespace is not found"
    ))?;
    let own = File::open("/proc/self/ns/user").ctx(&what)?;
    let user = (own.metadata().ctx(&what)?.ino() != owner.metadata().ctx(&what)?.ino()).then_some(owner);
    let log = root.join(format!("enter-{}.log", nix::unistd::gettid()));
    // FORKING first, then the list, as a create takes them: held the other way round, one thread
    // holding each and waiting for the other, they wait for ever.
    let forking = FORKING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let dispatch = init_dispatch(&log)?;
    // (Held until the tenant is listed: it is no orphan the reaper may take before that.)
    let mut awaited = AWAITED.lock().expect("nothing panics holding the list");
    let said = {
        let forked = kith_dm_sys::fork_start(|| {
            let refused = AtomicBool::new(false);
            // (The innermost cause of the build's error, which is what the caller is told; the
            // whole chain goes with it for the node's log. See `refusal`.)
            let mut last = None;
            let built = || {
                if let Some(user) = &user {
                    nix::sched::setns(user, nix::sched::CloneFlags::CLONE_NEWUSER).map_err(|e| {
                        let why = format!("joining its user namespace: {e}");
                        last = Some(why.clone());
                        why
                    })?;
                }
                builder.build().map_err(|e| {
                    last = Some(last_cause(&e));
                    with_sources(&e)
                })
            };
            match logged_build(dispatch, &log, &refused, built) {
                Ok(pid) => [&[0][..], &pid.as_raw().to_le_bytes()].concat(),
                Err(e) => {
                    let whole = e.to_string();
                    let told = last.unwrap_or_else(|| whole.clone());
                    [&[1][..], format!("{told}\0{whole}").as_bytes()].concat()
                }
            }
        })
        .ctx(&what)?;
        drop(forking);
        forked.collect(HELPER_DEADLINE).ctx(&what)
    };
    // (The tenant has read the copy by now, or failed to: nothing of it is needed past this.)
    let scratch_dir = scratch.root().display().to_string();
    drop(scratch);
    let (pid, entry) = finish_entry(entry, said, &what, &scratch_dir)?;
    awaited.push(pid.as_raw());
    Ok(Entered {
        stdin: to_stdin,
        stdout: from_stdout,
        stderr: from_stderr,
        tty,
        pid,
        reaped: AtomicBool::new(false),
        _awaited: Awaited(pid.as_raw()),
        entry,
        far: None,
    })
}

/// A failed or timed out helper can leave a running process before it has told us
/// the pid. Only hand off its cgroup once the reply names the process to wait for.
fn finish_entry(
    entry: Option<EntryCgroup>,
    reply: Result<Vec<u8>>,
    what: &str,
    scratch: &str,
) -> Result<(Pid, Option<EntryCgroup>)> {
    let pid = reply.and_then(|said| match said.split_first() {
        Some((0, pid)) if pid.len() == 4 => Ok(Pid::from_raw(i32::from_le_bytes(pid.try_into().expect("four bytes")))),
        Some((_, payload)) => {
            let (whole, told) = refusal(payload, scratch);
            eprintln!("kith: {what}: {whole}");
            err(format!("{what}: {told}"))
        }
        None => err(format!("{what}: the process making it ended before it said how")),
    });
    if pid.is_err()
        && let Some(group) = &entry
    {
        let _ = kill_cgroup(group.path());
    }
    Ok((pid?, entry))
}

/// Held while libcontainer starts a container: it reaches the notify socket by changing the
/// process's working directory and back, so two at once on different threads would connect in
/// each other's directory. (A create does the same in a child of its own: see the module doc.)
// ponytail: one lock for every start; a start takes milliseconds, so it holds while pods start
// one at a time.
static CWD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The children someone waits for besides the handles' (see [`spawn_awaited`]).
static AWAITED: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());

/// A child whose exit status is its starter's to collect, for as long as this lives.
pub struct Awaited(i32);

impl Drop for Awaited {
    fn drop(&mut self) {
        let mut awaited = AWAITED.lock().expect("nothing panics holding the list");
        awaited.retain(|pid| *pid != self.0);
    }
}

/// Start a child (`spawn`, whose process is `pid`) that [`reap_orphans`] leaves to its
/// starter: without this the reaper may collect it first, and its starter never learns
/// how it ended.
pub fn spawn_awaited<C>(
    spawn: impl FnOnce() -> std::io::Result<C>,
    pid: impl Fn(&C) -> Option<u32>,
) -> std::io::Result<(C, Awaited)> {
    let mut awaited = AWAITED.lock().expect("nothing panics holding the list");
    let child = spawn()?;
    let pid = pid(&child).and_then(|pid| i32::try_from(pid).ok()).unwrap_or(0);
    awaited.push(pid);
    Ok((child, Awaited(pid)))
}

/// Collect the children nobody waits for. As a subreaper this process inherits
/// whatever an exec unit forked and left behind; unreaped, each stays a zombie.
///
/// `mains` are the processes of the handles still held ([`Handle::pid`]): their
/// exit status belongs to [`Handle::try_wait`], so call this after trying those.
pub fn reap_orphans(mains: &[i32]) {
    use nix::sys::wait::{Id, WaitPidFlag, waitid};
    // (Held throughout: nothing is started and taken from its starter in between. A start holds it
    // while its helper answers, up to HELPER_DEADLINE: a sweep that finds it taken is left to the next
    // call rather than blocking the caller, the controller's tick, for that long.)
    let awaited = match AWAITED.try_lock() {
        Err(std::sync::TryLockError::WouldBlock) => return,
        held => held.expect("nothing panics holding the list"),
    };
    // WNOWAIT looks without taking, so a handle's status is never taken from it.
    let peek = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
    while let Ok(Some(pid)) = waitid(Id::All, peek).map(|status| status.pid()) {
        if mains.contains(&pid.as_raw()) || awaited.contains(&pid.as_raw()) {
            break; // its handle collects it; whatever queues behind it waits for the next call
        }
        let _ = waitpid(pid, None);
    }
}

/// The idle class of a unit (`tune`): `memory_high` is the memory amount it was given, if any.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Idle {
    pub memory_high: Option<u64>,
}

/// The most the kernel takes for `cpu.weight` and `io.weight` (the default is 100): a unit with
/// a guarantee goes before everything else on the node when they want the same CPU or disk.
const TOP_WEIGHT: u32 = 10_000;

/// Say in a running unit's cgroup (`Handle::cgroup`) what it is guaranteed and how much CPU it
/// may use: `guaranteed` bytes of memory that are not reclaimed from it, with the top weights
/// (none: no guarantee, the default weights), and `cpu_millis` thousandths of a CPU (none: no
/// limit). What could not be written is returned in plain words, and the rest is written
/// anyway: a kernel or a cgroup without the io controller still gives the memory and the CPU.
///
/// An `idle` unit (a template that says `priority: idle`) also gets `cpu.idle` 1 (the kernel's
/// SCHED_IDLE for the whole cgroup: it runs only on CPU nothing else wants), the lowest
/// `io.weight`, and `memory.high` where it has a memory amount, so its memory is reclaimed first.
/// A normal unit is written none of these.
pub fn tune(cgroup: &Path, guaranteed: Option<u64>, cpu_millis: Option<u64>, idle: Option<Idle>) -> Vec<String> {
    let weight = match (idle, guaranteed) {
        (Some(_), _) => 1,
        (None, Some(_)) => TOP_WEIGHT,
        (None, None) => 100,
    };
    let cpu = cpu_millis.map_or("max".to_string(), |millis| {
        millis.max(10).saturating_mul(100).to_string()
    });
    let mut files = vec![
        ("memory.min", guaranteed.unwrap_or(0).to_string()),
        ("io.weight", format!("default {weight}")),
        ("cpu.max", format!("{cpu} 100000")),
    ];
    if let Some(idle) = idle {
        // No cpu.weight: the kernel gives an idle group the minimum itself, and refuses (EINVAL)
        // every write of it once cpu.idle is 1, which a second tune of the same unit would hit.
        files.push(("cpu.idle", "1".into()));
        files.extend(idle.memory_high.map(|bytes| ("memory.high", bytes.to_string())));
    } else {
        files.push(("cpu.weight", weight.to_string()));
    }
    let write = |(file, value): &(&str, String)| {
        let done = fs::write(cgroup.join(file), value);
        done.err().map(|e| format!("{file} = {value}: {e}"))
    };
    files.iter().filter_map(write).collect()
}

fn manager(cgroup: &str) -> libcgroups::v2::manager::Manager {
    libcgroups::v2::manager::Manager::new("/sys/fs/cgroup".into(), cgroup.into()).expect("joining two absolute paths")
}

/// The device rules of a container's spec: each one device it was given (`device_nodes`).
fn allowed(spec: &Spec) -> Vec<LinuxDeviceCgroup> {
    let limits = spec.linux().as_ref().and_then(|linux| linux.resources().as_ref());
    limits.and_then(|limits| limits.devices().clone()).unwrap_or_default()
}

/// Change `made` so that the node's `path` is the character device numbered `device`, or
/// (with none) no device of the container's: its nodes and its rules, which are returned.
/// What a path was is read from `made`, which is kithd's own: the node in the container's
/// `/dev` is the container's to rename, and to put another in the place of.
fn regrant(made: &mut Spec, path: &Path, device: Option<u64>) -> Result<Vec<LinuxDeviceCgroup>> {
    let mut linux = made.linux().clone().unwrap_or_default();
    let mut nodes = linux.devices().clone().unwrap_or_default();
    let mut allowed = allowed(made);
    let was = |node: &LinuxDevice| node.path() == path;
    for node in nodes.iter().filter(|node| was(node)) {
        allowed.retain(|rule| (rule.major(), rule.minor()) != (Some(node.major()), Some(node.minor())));
    }
    nodes.retain(|node| !was(node));
    if let Some(device) = device {
        let (major, minor) = (
            nix::sys::stat::major(device) as i64,
            nix::sys::stat::minor(device) as i64,
        );
        let node = LinuxDeviceBuilder::default().path(path).typ(LinuxDeviceType::C);
        nodes.push(node.major(major).minor(minor).build().ctx("a device node")?);
        let rule = LinuxDeviceCgroupBuilder::default().allow(true).typ(LinuxDeviceType::C);
        allowed.push(
            rule.major(major)
                .minor(minor)
                .access("rw")
                .build()
                .ctx("a device rule")?,
        );
    }
    let mut limits = linux.resources().clone().unwrap_or_default();
    limits.set_devices(Some(allowed.clone()));
    linux.set_resources(Some(limits));
    linux.set_devices(Some(nodes));
    made.set_linux(Some(linux));
    Ok(allowed)
}

/// Is `path` a node of a kind that comes and goes while a unit runs (an input device: a
/// controller plugged in)? A unit that has one is made those that come later in its `/dev`
/// as it runs ([`Handle::plug`]).
pub fn plugged(path: &Path) -> bool {
    path.starts_with("/dev/input")
}

impl Handle {
    /// The directory of the container's own `/dev` that `path` (a node under `/dev`) lies
    /// in, and the node's name there. Opened a name at a time and through no link: what
    /// the container put in its `/dev` leads nowhere else.
    fn in_dev(&self, path: &Path) -> Result<(fs::File, PathBuf)> {
        use std::os::fd::AsRawFd;
        let what = format!("{} in the container", path.display());
        let inside = path
            .strip_prefix("/")
            .ok()
            .filter(|_| plugged(path) && self.container.is_some());
        let (Some(parent), Some(name)) = (inside.and_then(Path::parent), inside.and_then(Path::file_name)) else {
            return err(format!("{what}: not a node that is given to a running container"));
        };
        let dir = |path: String| {
            let flags = nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW;
            kith_dm_sys::open_path(Path::new(&path), flags).map(fs::File::from)
        };
        // (The one link followed is the kernel's own, to the container's root.)
        let root = fs::File::open(format!("/proc/{}/root/.", self.pid)).ctx(&what)?;
        let mut at = root;
        for part in parent.components() {
            let part = part.as_os_str().to_string_lossy();
            at = dir(format!("/proc/self/fd/{}/{part}", at.as_raw_fd())).ctx(&what)?;
        }
        Ok((at, PathBuf::from(name)))
    }

    /// Give the running container the device node at `path` (one that is [`plugged`]): made
    /// in its `/dev` as its user's own, as those it started with were. Where kithd is not
    /// root nothing can be made there: an error, and the unit is started over for it.
    pub fn plug(&self, path: &Path) -> Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let what = format!("giving the container {}", path.display());
        let meta = fs::metadata(path).ctx(&what)?;
        if fs::canonicalize(path).ctx(&what)? != path || !meta.file_type().is_char_device() {
            return err(format!("{what}: not a character device node under /dev"));
        }
        let made = oci_spec::runtime::Spec::load(self.bundle.join("config.json")).ctx(&what)?;
        let owner = made
            .process()
            .as_ref()
            .map(|process| (process.user().uid(), process.user().gid()));
        let (dir, name) = self.in_dev(path)?;
        let node = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
        let mode = nix::sys::stat::Mode::from_bits_truncate(meta.mode() & 0o777);
        self.allow(made, path, Some(meta.rdev())).ctx(&what)?;
        match nix::sys::stat::mknod(&node, nix::sys::stat::SFlag::S_IFCHR, mode, meta.rdev()) {
            // (There already: the one it had when it started.)
            Err(nix::errno::Errno::EEXIST) => return Ok(()),
            made => made.ctx(&what)?,
        }
        if let Some((user, group)) = owner {
            std::os::unix::fs::lchown(&node, Some(user), Some(group)).ctx(&what)?;
        }
        Ok(())
    }

    /// Take the node at `path` out of the running container's `/dev`: its device is gone.
    pub fn unplug(&self, path: &Path) -> Result<()> {
        use std::os::fd::AsRawFd;
        let what = format!("taking {} from the container", path.display());
        let (dir, name) = self.in_dev(path)?;
        let node = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
        // (Its number is some other device's the next time one is plugged in.)
        let made = oci_spec::runtime::Spec::load(self.bundle.join("config.json")).ctx(&what)?;
        self.allow(made, path, None).ctx(&what)?;
        match fs::remove_file(node) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).ctx(what),
            _ => Ok(()),
        }
    }

    /// Let the container read and write the character device numbered `device` that is
    /// `path` on the node, or, with none, no longer the one that was: in its cgroup's
    /// filter (where kithd is root, as `create` attaches it), and in the spec it was made
    /// from (`made`), which is what the next change starts from.
    fn allow(&self, mut made: Spec, path: &Path, device: Option<u64>) -> Result<()> {
        let allowed = regrant(&mut made, path, device)?;
        // (Where kithd is root, as in create; elsewhere the container has no filter to change.)
        if nix::unistd::getuid().is_root() {
            devfilter::attach(&self.cgroup, &allowed)?;
        }
        save_spec(&self.bundle, &made).ctx("keeping the container's device rules")
    }

    /// A memory limit that swap could stretch is no limit. The OCI resources cannot say
    /// "no swap" (libcgroups reads 0 as "leave it"), so it is written here.
    fn no_swap(&self, unit: &Unit, what: &str) -> Result<()> {
        if unit.memory_bytes.is_some() {
            match fs::write(self.cgroup.join("memory.swap.max"), "0") {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e).ctx(format!("{what}: turning swap off"));
                }
                _ => {} // No such file: this kernel does no swap accounting.
            }
        }
        Ok(())
    }

    /// Drop a handle whose unit is never handed out: see [`discard_leftovers`].
    fn discard(self, state: &Path) {
        discard_leftovers(state, self.delete());
    }

    /// The process id of the container's init, or of the exec unit's command.
    pub fn pid(&self) -> i32 {
        self.pid.as_raw()
    }

    /// The first of the node's ids its user namespace maps 0 to: `None` where its users are
    /// the node's (an exec unit, a container where kithd is not root, or one `shifts` keeps so).
    pub fn range(&self) -> Option<u32> {
        self.range
    }

    /// Where a container's writes to its root land: `None` for an exec unit. A read-only root
    /// never makes the directory.
    pub fn upper(&self) -> Option<PathBuf> {
        self.container.as_ref().map(|_| self.bundle.join("upper"))
    }

    pub fn start(&mut self) -> Result<()> {
        match &mut self.container {
            Some(container) => {
                let _cwd = CWD.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                crate::timeline::mark("go");
                let started = container.start().ctx("starting the container");
                crate::timeline::mark("running");
                started
            }
            None => {
                let go = self.go.take().ok_or(crate::Error("it was started before".into()))?;
                std::io::Write::write_all(&mut &go, b"1").ctx("starting the exec unit")
            }
        }
    }

    /// Block until the container's process exits. Returns its exit code, or
    /// 128 + the signal number if a signal killed it (137 for the OOM killer).
    pub fn wait(&mut self) -> Result<i32> {
        if self.adopted.is_some() {
            // ponytail: looked at every 50 ms (it is no child of ours to wait for); a pidfd if it matters.
            loop {
                if let Some(code) = self.try_wait()? {
                    return Ok(code);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        loop {
            match waitpid(self.pid, None) {
                Err(nix::errno::Errno::EINTR) => {}
                Ok(WaitStatus::Exited(_, code)) => break self.reaped(code),
                Ok(WaitStatus::Signaled(_, signal, _)) => break self.reaped(128 + signal as i32),
                other => return err(format!("waiting for the container: {other:?}")),
            }
        }
    }

    /// Like [`Handle::wait`], but returns `None` at once if it is still running.
    pub fn try_wait(&mut self) -> Result<Option<i32>> {
        if let Some(start) = self.adopted {
            if self.reaped {
                return err("its exit was collected before");
            }
            // A zombie still has its start time: process 1 writes how it ended before it reaps.
            if started(self.pid) == Some(start) {
                return Ok(None);
            }
            let code = ended(self.pid).filter(|(_, at)| *at == start).map(|(code, _)| code);
            let _ = fs::remove_file(Path::new(crate::EXITS).join(self.pid.to_string()));
            // (None written: it ended while no keeper was there to see it.)
            return self.reaped(code.unwrap_or(255)).map(Some);
        }
        let flags = Some(nix::sys::wait::WaitPidFlag::WNOHANG);
        match waitpid(self.pid, flags).ctx("checking on the container")? {
            WaitStatus::StillAlive => Ok(None),
            WaitStatus::Exited(_, code) => self.reaped(code).map(Some),
            WaitStatus::Signaled(_, signal, _) => self.reaped(128 + signal as i32).map(Some),
            other => err(format!("unexpected wait status {other:?}")),
        }
    }

    fn reaped(&mut self, code: i32) -> Result<i32> {
        self.reaped = true;
        Ok(code)
    }

    /// Whether its exit status has been collected: then `pid` is no longer a zombie to reap.
    pub fn is_reaped(&self) -> bool {
        self.reaped
    }

    pub fn kill(&mut self) -> Result<()> {
        match &mut self.container {
            Some(container) => container
                .kill(nix::sys::signal::Signal::SIGKILL, true)
                .ctx("killing the container"),
            // Everything in the cgroup, whatever the command has forked.
            None => kill_cgroup(&self.cgroup).ctx("killing the exec unit"),
        }
    }

    /// Kill it if it still runs, then remove its cgroup, state and bundle. A failure while the
    /// unit still has processes gives the handle back, and keeps the bundle (see [`Undeleted`]).
    pub fn delete(mut self) -> std::result::Result<(), Undeleted> {
        // A helper still waiting for the word to go ends when its input does.
        drop(self.go.take());
        end_subtree(&self.cgroup); // (ends the cgroup and its tenants first; then prunes what blocks its removal)
        let deleted = match &mut self.container {
            Some(container) => container.delete(true).ctx("deleting the container"),
            None => {
                let cgroup = self.cgroup.strip_prefix("/sys/fs/cgroup").unwrap_or(&self.cgroup);
                manager(&format!("/{}", cgroup.display()))
                    .remove()
                    .ctx("deleting the exec unit")
            }
        };
        self.finish(deleted)
    }

    /// What a delete leaves once its removal was tried with `deleted`.
    fn finish(self, deleted: Result<()>) -> std::result::Result<(), Undeleted> {
        match deleted {
            Err(error) if has_processes(&self.cgroup) => Err(Undeleted {
                error,
                handle: Some(Box::new(self)),
            }),
            deleted => {
                // It was killed just now: collect it, or it stays a zombie for as long as we live.
                // Not for ever: an init does not end while a tenant it left is a zombie in its pid
                // namespace, and what takes that one (`reap_orphans`) runs after the delete that waits.
                // ponytail: a second of waiting at most; past it `reap_orphans` collects the init,
                // as it does any orphan, and a process with no reaper keeps a zombie until it ends.
                if deleted.is_ok() && !self.reaped && self.adopted.is_none() {
                    let until = std::time::Instant::now() + std::time::Duration::from_secs(1);
                    let flags = Some(nix::sys::wait::WaitPidFlag::WNOHANG);
                    while matches!(
                        waitpid(self.pid, flags),
                        Ok(WaitStatus::StillAlive) | Err(nix::errno::Errno::EINTR)
                    ) && std::time::Instant::now() < until
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
                let removed = remove_bundle(&self.bundle).ctx("deleting the container");
                deleted.and(removed).map_err(|error| Undeleted { error, handle: None })
            }
        }
    }
}

/// A [`Handle::delete`] that failed. `handle` is the unit's handle back while its cgroup still
/// has processes: the unit is not gone, and it can be asked again. `None` means the processes
/// are gone and only the cleanup failed: nothing of the unit runs.
pub struct Undeleted {
    pub error: crate::Error,
    pub handle: Option<Box<Handle>>,
}

/// What a discarded unit leaves: a failed delete with processes left keeps its state (the
/// id stays taken), for the next start's cleanup to find and remove; with them gone, the
/// state goes too, as a delete always removed it.
fn discard_leftovers(state: &Path, deleted: std::result::Result<(), Undeleted>) {
    if let Err(gone) = deleted {
        eprintln!("kith: {}", gone.error);
        if gone.handle.is_none() {
            let _ = fs::remove_dir_all(state);
        }
    }
}

/// Clears the kept id `state` (see [`discard_leftovers`]) before a unit takes it: once its cgroup
/// has no processes, the empty cgroup, state and bundle go. While processes remain nothing is removed
/// and the id is refused. The check comes first: removing a cgroup kills what is in it.
fn clear_kept(state: &Path, bundle: &Path, cgroups: &[PathBuf], remove_cgroups: impl FnOnce()) -> Result<()> {
    if !state.exists() {
        return Ok(());
    }
    if cgroups.iter().any(|cgroup| has_processes(cgroup)) {
        return err(format!(
            "the last run of this id still has processes: it can be run again once they are gone ({})",
            state.display()
        ));
    }
    remove_cgroups();
    let _ = fs::remove_dir_all(state);
    let _ = remove_bundle(bundle);
    Ok(())
}

/// When process `pid` started (field 22 of its stat, in clock ticks since the machine did): with
/// its pid, what tells it from a later process given the same pid. `None` once it is reaped.
pub fn started(pid: Pid) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.split(' ').nth(19)?.parse().ok()
}

/// A test helper: the handle of the process `pid` (started at `start`, as [`started`] tells), as a kithd
/// that ran before left it running, so that a test can ask what [`Handle::try_wait`] says of it. Not a
/// handle to use: its bundle and cgroup are empty.
#[doc(hidden)]
pub fn adopted_for_test(pid: i32, start: u64) -> Handle {
    Handle {
        container: None,
        go: None,
        pid: Pid::from_raw(pid),
        reaped: false,
        bundle: PathBuf::new(),
        cgroup: PathBuf::new(),
        range: None,
        adopted: Some(start),
        note: None,
    }
}

/// How the process `pid` ended, as process 1 wrote it down ([`crate::EXITS`]): its code and
/// its start time, which tells it from another process given the same pid after it.
fn ended(pid: Pid) -> Option<(i32, u64)> {
    let text = fs::read_to_string(Path::new(crate::EXITS).join(pid.to_string())).ok()?;
    let (code, start) = text.trim().split_once(' ')?;
    Some((code.parse().ok()?, start.parse().ok()?))
}

/// What [`Runtime::cleanup`] does with a unit left behind (and a failed create with its own): `kill` it, then remove its `state` and
/// `bundle`, unless its `cgroup` still has processes. Then both stay, as [`Handle::delete`] keeps
/// them, and so its id and its range of ids (named by its bundle) stay taken until they are gone;
/// it is said, and `false` returned.
fn sweep(state: &Path, bundle: &Path, cgroup: &Path, kill: impl FnOnce()) -> bool {
    kill();
    if has_processes(cgroup) {
        eprintln!(
            "kith: {} still has processes after it was killed: kept, with its range of ids, until they are gone",
            state.display()
        );
        return false;
    }
    let _ = fs::remove_dir_all(state);
    let _ = remove_bundle(bundle);
    true
}

/// Kills and removes the cgroups below `dir`, deepest first: what a tenant of a delegated cgroup
/// (`cgroupDelegation`) made, which blocks the removal of `dir` (libcgroups' remove is one `rmdir`:
/// EBUSY while a child is). Best effort: what cannot be removed stays, and `dir`'s removal says so.
/// A link is not followed; `cgroup.kill` is written where it is, never made.
// ponytail: a rmdir of a cgroup whose processes are still dying is retried for half a second at most.
fn prune_children(dir: &Path) {
    use std::io::Write;
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let path = entry.path();
        if let Ok(mut kill) = fs::OpenOptions::new().write(true).open(path.join("cgroup.kill")) {
            let _ = kill.write_all(b"1");
        }
        prune_children(&path);
        for _ in 0..50 {
            match fs::remove_dir(&path) {
                Err(e) if e.raw_os_error() == Some(nix::libc::EBUSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                _ => break,
            }
        }
    }
}

/// [`end_subtree`] of the cgroup `cgroup` (as `/kith/kith-ID`, below the cgroup mount).
fn end_cgroup(cgroup: &str) -> bool {
    end_subtree(&Path::new("/sys/fs/cgroup").join(cgroup.trim_start_matches('/')))
}

/// Whether a cgroup still has processes, its child cgroups' included (`populated` in `cgroup.events`,
/// which a unit's `nested` cgroups set too). A cgroup that is gone has none; one whose events cannot be
/// read may have some. Without `cgroup.events` its own `cgroup.procs` says.
fn has_processes(cgroup: &Path) -> bool {
    match fs::read_to_string(cgroup.join("cgroup.events")) {
        Ok(events) => events.lines().any(|line| line.trim() == "populated 1"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::read_to_string(cgroup.join("cgroup.procs")) {
            Ok(procs) => !procs.trim().is_empty(),
            Err(e) => e.kind() != io::ErrorKind::NotFound,
        },
        Err(_) => true,
    }
}

/// Where container cgroups go: `/kith` as root; otherwise next to our own
/// cgroup, in the subtree systemd delegated to this user.
fn cgroup_parent() -> Result<String> {
    if nix::unistd::getuid().is_root() {
        return Ok("/kith".into());
    }
    let own = fs::read_to_string("/proc/self/cgroup").ctx("reading /proc/self/cgroup")?;
    // (Writable by us, not just mounted rw: a root cgroup of a namespace that was delegated to our user.)
    let writable = nix::unistd::access("/sys/fs/cgroup/cgroup.subtree_control", nix::unistd::AccessFlags::W_OK).is_ok();
    let parent = parent_of_own(&own, writable)?;
    #[cfg(test)]
    let parent = test_parent(Path::new("/sys/fs/cgroup"), &parent);
    Ok(parent)
}

/// The cgroup a rootless runtime at `root` puts its units in: a child of the delegated `parent`, named
/// from a hash of `root`'s canonical path (the same for the same runtime on every start), made now (see
/// [`make_runtime_cgroup`]). So two runtimes of one user never share a unit's `kith-ID` cgroup, and one
/// of them cleaning up never ends the other's unit of the same id (T-1337).
///
/// `cpu.idle` ranks a unit among the units of its own runtime, as root's units rank among those of
/// `/kith`: this cgroup is one group beside the user's own processes, at its normal weight.
fn runtime_cgroup(parent: &str, root: &Path) -> String {
    let child = runtime_child(parent, root);
    make_runtime_cgroup(&child);
    child
}

/// Makes the runtime's cgroup `child` if it is not there, with the controllers of its parent handed down
/// to it. Best effort: where it cannot be made, the units' own creation says so.
fn make_runtime_cgroup(child: &str) {
    let dir = Path::new("/sys/fs/cgroup").join(child.trim_start_matches('/'));
    match fs::create_dir(&dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            eprintln!("kith: making the cgroup {} for its units: {e}", dir.display());
        }
        _ => hand_down_controllers(&dir),
    }
}

/// The path of the cgroup [`runtime_cgroup`] makes for the runtime at `root` (not made here).
fn runtime_child(parent: &str, root: &Path) -> String {
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let hash = crate::keyless::hex(&crate::keyless::sha256(canonical.as_os_str().as_encoded_bytes()));
    format!("{parent}/runtime-{}", &hash[..16])
}

/// Hands the controllers its parent has to the cgroup `dir`, so the cgroups under it have them: as far
/// as this process may, one by one (a controller it may not give is left out).
fn hand_down_controllers(dir: &Path) {
    let given = fs::read_to_string(dir.join("cgroup.controllers")).unwrap_or_default();
    for controller in given.split_whitespace() {
        let _ = fs::write(dir.join("cgroup.subtree_control"), format!("+{controller}"));
    }
}

/// Tests only (T-1185): this process's own child of the delegated parent, so two test runs at once
/// (a merge gate and a builder's) never share a container's `kith-ID` cgroup and kill each other's
/// containers. Its controllers are handed down one by one; empty ones of ended runs are removed
/// here, since a test run has no end to remove its own at.
#[cfg(test)]
fn test_parent(root: &Path, parent: &str) -> String {
    let dir = root.join(parent.trim_start_matches('/'));
    for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if let Some(pid) = name.to_str().and_then(|n| n.strip_prefix("kith-test-"))
            && !Path::new("/proc").join(pid).exists()
        {
            // (Its runtimes' cgroups, empty once their units are gone, go first; a unit still in one is kept.)
            for child in fs::read_dir(entry.path()).into_iter().flatten().flatten() {
                let _ = fs::remove_dir(child.path());
            }
            let _ = fs::remove_dir(entry.path()); // (refused while it has containers: left)
        }
    }
    let name = format!("kith-test-{}", std::process::id());
    match fs::create_dir(dir.join(&name)) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return parent.to_string(), // (as before)
        _ => {}
    }
    hand_down_controllers(&dir.join(&name));
    format!("{parent}/{name}")
}

/// Whether [`Runtime::new`] can find a cgroup to put containers in here (the same question as
/// `cgroup_parent`, so a test that needs one can skip where it has none, as in a kith Job).
#[doc(hidden)]
pub fn has_delegated_cgroup() -> bool {
    cgroup_parent().is_ok()
}

/// Whether a test that needs a delegated cgroup is skipped, because there is none here. It is
/// noted (see [`skip_note`]); under `KITH_REQUIRE_CGROUP=1` that is a failure instead.
pub fn skip_without_cgroup() -> bool {
    if has_delegated_cgroup() {
        return false;
    }
    skip_note("no delegated cgroup here");
    true
}

/// Notes a skip of a test that needed a cgroup and did not get one. Under `KITH_REQUIRE_CGROUP=1` (CI's
/// user scope, where the cgroup is there) it panics: the test is then not skipped, it fails.
pub fn skip_note(why: &str) {
    assert!(
        !cgroup_skips_fail(std::env::var_os("KITH_REQUIRE_CGROUP").as_deref()),
        "KITH_REQUIRE_CGROUP=1: a cgroup-dependent test must not skip, but it did: {why}"
    );
    // Straight to stderr: the harness captures eprintln! and drops a passing test's output.
    let _ = writeln!(io::stderr(), "::warning title=SKIP::SKIP (not a pass): {why}");
}

/// Whether a skip for a missing cgroup is a failure, given the value of `KITH_REQUIRE_CGROUP`.
fn cgroup_skips_fail(require: Option<&OsStr>) -> bool {
    require == Some(OsStr::new("1"))
}

/// A kithd in a container with `cgroupDelegation` starts in the namespace's root cgroup, which holds
/// its own processes; the kernel lets a cgroup with processes enable no controllers for its
/// children. So it first moves its processes into a child cgroup of its own, then enables every
/// controller the root has (T-1352). Nothing is done unless its own cgroup (`own`, its
/// `/proc/self/cgroup`) is the namespace root (`0::/`), `root`'s `cgroup.subtree_control` is one it
/// may write, and `root` holds processes. Returns whether it moved them.
pub fn leave_delegated_root(root: &Path, own: &str) -> io::Result<bool> {
    leave_with(
        root,
        own,
        |procs, pid| fs::write(procs, pid),
        |control, controller| fs::write(control, format!("+{controller}")),
    )
}

/// The child of a namespace's root that a kithd leaves it for (`/kithd` from the root's point of view).
const LEFT_ROOT: &str = "kithd";

/// [`leave_delegated_root`] with the write that moves one pid as `move_pid` (the child's `cgroup.procs`
/// and the pid) and the write that enables one controller as `enable` (the root's `cgroup.subtree_control`
/// and the controller), for the tests. The real root cgroup of a machine has no `cgroup.events` (a
/// namespace's root does), and is never left: nothing is made or moved there. A pid that exits as it is
/// moved (ESRCH) is passed over. Each round moves the pids the root holds, up to 8 rounds; a pid already
/// tried is not tried again, so one that comes back to the root is an error, not a loop. Every controller
/// is tried: one the kernel refuses does not keep the others off.
fn leave_with(
    root: &Path,
    own: &str,
    mut move_pid: impl FnMut(&Path, &str) -> io::Result<()>,
    mut enable: impl FnMut(&Path, &str) -> io::Result<()>,
) -> io::Result<bool> {
    if !own.lines().any(|line| line == "0::/") || !root.join("cgroup.events").exists() {
        return Ok(false);
    }
    let control = root.join("cgroup.subtree_control");
    if nix::unistd::access(&control, nix::unistd::AccessFlags::W_OK).is_err() {
        return Ok(false);
    }
    if fs::read_to_string(root.join("cgroup.procs"))?.trim().is_empty() {
        return Ok(false);
    }
    let child = root.join(LEFT_ROOT);
    match fs::create_dir(&child) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let mut tried = std::collections::BTreeSet::new();
    for _ in 0..8 {
        let procs = fs::read_to_string(root.join("cgroup.procs"))?;
        let fresh: Vec<String> = procs
            .split_whitespace()
            .filter(|pid| !tried.contains(*pid))
            .map(String::from)
            .collect();
        if fresh.is_empty() {
            let controllers = fs::read_to_string(root.join("cgroup.controllers"))?;
            let mut refused = Vec::new();
            for controller in controllers.split_whitespace() {
                if let Err(e) = enable(&control, controller) {
                    refused.push(format!("+{controller}: {e}"));
                }
            }
            if refused.is_empty() {
                return Ok(true);
            }
            return Err(io::Error::other(format!(
                "the root refused to enable {}",
                refused.join(", ")
            )));
        }
        for pid in fresh {
            match move_pid(&child.join("cgroup.procs"), &pid) {
                Err(e) if e.raw_os_error() == Some(nix::libc::ESRCH) => {}
                Err(e) => return Err(e),
                Ok(()) => {}
            }
            tried.insert(pid);
        }
    }
    Err(io::Error::other(
        "processes keep appearing in the root: its controllers are not enabled",
    ))
}

/// End the processes of this cgroup. On kernels without cgroup.kill, signal the
/// listed processes individually. That fallback cannot cover a concurrent fork.
pub fn kill_cgroup(dir: &Path) -> io::Result<()> {
    use std::io::Write;
    if fs::OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.kill"))
        .and_then(|mut file| file.write_all(b"1"))
        .is_ok()
    {
        return Ok(());
    }
    let procs = match fs::read_to_string(dir.join("cgroup.procs")) {
        Ok(procs) => procs,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !dir.try_exists()? => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut failed = None;
    for pid in procs
        .lines()
        .filter_map(|line| line.trim().parse::<i32>().ok())
        .filter(|pid| *pid > 1)
    {
        match nix::sys::signal::kill(Pid::from_raw(pid), nix::sys::signal::Signal::SIGKILL) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
            Err(e) => failed = Some(io::Error::from(e)),
        }
    }
    failed.map_or(Ok(()), Err)
}

/// A child cgroup that an entry joins (see [`entry_cgroup`]). Removed when the entry that holds it
/// ends; while a process is still in it the removal is refused, and the next entry in that cgroup
/// removes it then (or the container's delete prunes it).
struct EntryCgroup(PathBuf);

impl EntryCgroup {
    fn path(&self) -> &Path {
        &self.0
    }
}

/// The entry cgroups that are held now, by path: [`entry_cgroup`] never removes one of them.
static HELD_ENTRIES: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

impl Drop for EntryCgroup {
    fn drop(&mut self) {
        let mut held = HELD_ENTRIES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        held.remove(&self.0);
        let _ = fs::remove_dir(&self.0);
    }
}

/// Every entry on cgroup v2 gets a child. With controllers enabled it is
/// required even to start the tenant. Without a delegated cgroup the process
/// group is the only available boundary.
/// Sweep abandoned entry groups before hitting the descendant cap. The
/// kernel refuses to remove populated groups. Hold the lock through creation
/// so another entry cannot remove an empty group before the caller joins it.
fn entry_cgroup(dir: &Path) -> io::Result<Option<EntryCgroup>> {
    let control = match fs::read_to_string(dir.join("cgroup.subtree_control")) {
        Ok(control) => control,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!("entry-{}-{n}", std::process::id()));
    let mut held = HELD_ENTRIES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    for old in fs::read_dir(dir).into_iter().flatten().flatten() {
        let old = old.path();
        if old
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("entry-"))
            && !held.contains(&old)
        {
            let _ = fs::remove_dir(&old);
        }
    }
    match fs::create_dir(&path) {
        Ok(()) => {
            held.insert(path.clone());
            Ok(Some(EntryCgroup(path)))
        }
        Err(e)
            if control.trim().is_empty()
                && !nix::unistd::geteuid().is_root()
                && matches!(
                    e.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
                ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Ends the cgroup `dir` and every cgroup below it, then removes the ones below it that tenants made
/// (they block `dir`'s own removal: libcgroups' remove is one rmdir, EBUSY while a child is there). In
/// that order, so nothing is pruned while a tenant can still make one: `cgroup.kill` covers the
/// descendants, and the wait is for `dir` to have no process (up to 2 s). If processes remain nothing
/// below `dir` is removed, and `false` says so; the caller's own removal says what is left.
fn end_subtree(dir: &Path) -> bool {
    end_subtree_in(dir, END)
}

/// How long a unit's processes are waited for once they are killed.
const END: std::time::Duration = std::time::Duration::from_secs(2);
/// The same for all together that an earlier run left, at a start. (Many on a disk that is gone end late or
/// never: kithd serves nothing until this is over, and deletes those that are kept later.)
const SWEEP: std::time::Duration = std::time::Duration::from_secs(20);

/// [`end_subtree`], waiting for `patience`.
fn end_subtree_in(dir: &Path, patience: std::time::Duration) -> bool {
    let _ = fs::write(dir.join("cgroup.kill"), "1");
    let until = std::time::Instant::now() + patience;
    while has_processes(dir) && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if has_processes(dir) {
        return false;
    }
    prune_children(dir);
    true
}

/// Whether the cgroup2 mount in `mountinfo` (the text of `/proc/self/mountinfo`) has `nsdelegate`: the
/// kernel then keeps a delegated cgroup's limit files out of its user's reach, which a rootless kithd's
/// containers rely on. Another filesystem's options do not count.
fn mounts_nsdelegate(mountinfo: &str) -> bool {
    mountinfo.lines().any(|line| {
        let Some((_, after)) = line.split_once(" - ") else {
            return false;
        };
        let mut fields = after.split(' ');
        let fstype = fields.next();
        let _source = fields.next();
        let options = fields.next().unwrap_or_default();
        fstype == Some("cgroup2") && options.split(',').any(|option| option == "nsdelegate")
    })
}

/// Whether this kithd's cgroup2 mount says `nsdelegate` (unknown counts as no).
fn nsdelegate_here() -> bool {
    fs::read_to_string("/proc/self/mountinfo").is_ok_and(|text| mounts_nsdelegate(&text))
}

/// The directory (under the cgroup mount) that holds the cgroups of the units the runtime at `root`
/// starts (`kith-ID` each), where [`Runtime::new`] puts them; for what reads their usage. None where
/// there is no delegated cgroup.
pub fn units_cgroup_dir(root: &Path) -> Option<PathBuf> {
    let parent = cgroup_parent().ok()?;
    let parent = if nix::unistd::getuid().is_root() {
        parent
    } else {
        runtime_child(&parent, root)
    };
    Some(Path::new("/sys/fs/cgroup").join(parent.trim_start_matches('/')))
}

/// The directory (under the cgroup mount) that the delegated cgroup of this user holds: the parent of
/// every runtime's cgroup, where the runs of kithd are made ([`leaf_cgroup`]). None where there is none.
pub fn delegated_cgroup_dir() -> Option<PathBuf> {
    let parent = cgroup_parent().ok()?;
    Some(Path::new("/sys/fs/cgroup").join(parent.trim_start_matches('/')))
}

/// The delegated parent of the cgroup `/proc/self/cgroup` (`proc`) names: its parent, unless that is
/// the root, which no user was given. In a cgroup namespace (a container with `cgroupDelegation`) the
/// own cgroup reads `/`: that is the delegated one itself, if the mount is writable there
/// (`root_writable`), and the parent is then `""` (so `{parent}/kith-ID` is `/kith-ID`).
fn parent_of_own(proc: &str, root_writable: bool) -> Result<String> {
    let own = proc.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("/");
    // (After `leave_with` moved it out of the root, the own cgroup is the root's child `/kithd`: the
    // same root, so the parent is it too.)
    let left = format!("/{LEFT_ROOT}");
    match Path::new(own).parent() {
        None if root_writable && proc.lines().any(|l| l == "0::/") => Ok(String::new()),
        Some(_) if root_writable && own == left => Ok(String::new()),
        Some(parent) if parent != Path::new("/") => Ok(parent.display().to_string()),
        _ => err("no delegated cgroup: run kith inside a systemd user session or scope"),
    }
}

/// A new cgroup called `name` next to where container cgroups go ([`cgroup_parent`]), made now:
/// its path. An error where none can be made (no cgroup v2, no delegation). The caller moves
/// processes in through `cgroup.procs`, ends them with `cgroup.kill` and removes it when empty.
pub fn leaf_cgroup(name: &str) -> Result<PathBuf> {
    let parent = Path::new("/sys/fs/cgroup").join(cgroup_parent()?.trim_start_matches('/'));
    let leaf = parent.join(name);
    fs::create_dir_all(&parent).ctx("making the cgroup parent")?;
    fs::create_dir(&leaf).ctx("making a cgroup")?;
    Ok(leaf)
}

/// What to tell the person when a cgroup cannot be made in `parent` (below `root`, the cgroup
/// mount): a mkdir and an rmdir of an empty one. `None` where it can be made.
fn probe(root: &Path, parent: &str) -> Option<String> {
    let dir = root
        .join(parent.trim_start_matches('/'))
        .join(format!("kith-probe-{}", std::process::id()));
    let _ = fs::remove_dir(&dir); // a stale one of a process that had our number
    if let Err(e) = fs::create_dir(&dir) {
        return Some(format!(
            "cannot make a cgroup in {}: {e}; containers will not start (the API still works). \
             A kithd that is not root needs the user's own cgroup (a login's or a system service's is \
             not): run it in the user's systemd with `systemd-run --user --scope kithd`",
            dir.parent().unwrap_or(&dir).display()
        ));
    }
    let _ = fs::remove_dir(&dir);
    None
}

/// Processes and threads one container may have.
const MAX_PIDS: i64 = 4096;

/// Who a container's process is where neither its template nor its image says.
pub(crate) const NOBODY: u32 = 65534;

/// The lines of the image's own `/etc/FILE`, split at the colons. Never through a link:
/// an image says where its own files are, not where the host's are.
fn listed(image: &Image, file: &str) -> Vec<Vec<String>> {
    let etc = image.rootfs.join("etc");
    let is = |path: &Path, dir: bool| {
        fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() == dir && !meta.is_symlink())
    };
    if !is(&etc, true) || !is(&etc.join(file), false) {
        return Vec::new();
    }
    let text = fs::read_to_string(etc.join(file)).unwrap_or_default();
    let fields = |line: &str| line.split(':').map(String::from).collect();
    text.lines().map(fields).collect()
}

/// The user and group a container's process is: the template's, else the image's own
/// (a number, or a name of its `/etc/passwd`), else nobody. User 0 only when the
/// template says so: an image that asks for it gets nobody.
fn who(image: &Image, unit: &Unit, shifted: bool) -> std::result::Result<(u32, u32), String> {
    let number = |text: &str| text.parse::<u32>().ok().filter(|id| *id != u32::MAX);
    if let Some(user) = unit.user {
        let user = number(&user.to_string()).ok_or(format!("{user} is not a user"))?;
        return Ok((user, user));
    }
    let Some(said) = image.user.as_deref().filter(|said| !said.is_empty()) else {
        return Ok(if unit.as_image { (0, 0) } else { (NOBODY, NOBODY) });
    };
    let (user, group) = said
        .split_once(':')
        .map_or((said, None), |(user, group)| (user, Some(group)));
    // name:x:uid:gid:…
    let users = listed(image, "passwd");
    let entry = users
        .iter()
        .find(|line| line.len() > 3 && (line[0] == user || line[2] == user));
    let uid = number(user).or_else(|| entry.and_then(|line| number(&line[2])));
    let uid = uid.ok_or(format!(
        "the image's user `{user}` is not in its /etc/passwd: say runAsUser"
    ))?;
    let gid = match group {
        // (A pod's numeric user that the passwd does not name is in group 0, as a container runtime
        // puts it, but only where the pod has a user namespace: there group 0 is an unprivileged id
        // of the node's. Without one, group 0 is the node's root group, so the user keeps its own.)
        None if entry.is_none() && unit.as_image && shifted => 0,
        None => entry.and_then(|line| number(&line[3])).unwrap_or(uid),
        Some(group) => {
            let groups = listed(image, "group");
            let entry = groups.iter().find(|line| line.len() > 2 && line[0] == group);
            let gid = number(group).or_else(|| entry.and_then(|line| number(&line[2])));
            gid.ok_or(format!(
                "the image's group `{group}` is not in its /etc/group: say runAsUser"
            ))?
        }
    };
    // An image makes its container neither root nor of root's group (which, where there
    // is no user namespace, is the node's own): `runAsUser: 0` is how a template says so.
    Ok(match (uid, gid) {
        both if unit.as_image => both,
        (0, _) => (NOBODY, NOBODY),
        (uid, 0) => (uid, uid),
        both => both,
    })
}

/// Where the spec says who the process becomes in a namespace of its own (`USER:GROUP`).
const BECOMES: &str = "dev.kith.becomes";

/// Where the spec says which refused system calls the container is allowed back (names with
/// spaces between), or that it has no filter.
const CALLS: &str = "dev.kith.seccomp";
/// Where the copy of the spec a tenant reads says that its stdio is a terminal, which is to be
/// the controlling one of the session it leads.
const TTY: &str = "dev.kith.tty";
/// The refused calls a sandbox makes to build namespaces of its own and a root inside them:
/// those for namespaces, and all those that mount (bubblewrap sets a mount's flags with
/// `mount_setattr`, and takes "not permitted" for an answer where "no such call" would do).
pub(crate) const NESTED: &[&str] = &[
    "unshare",
    "setns",
    "clone",
    "clone3",
    "mount",
    "umount2",
    "pivot_root",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
];
const UNCONFINED: &str = "unconfined";

/// What happens in a container's first process right before the image's program takes its place.
#[derive(Clone)]
struct Entry;

impl Executor for Entry {
    fn exec(&self, spec: &Spec) -> std::result::Result<(), ExecutorError> {
        // A terminal (a tenant's: its init has none) is this session's, so a shell has job control
        // and the hangup of its master and the size of its window reach it. Before the filter below.
        if spec.annotations().as_ref().is_some_and(|notes| notes.contains_key(TTY)) {
            kith_dm_sys::controlling_tty(std::io::stdin().as_fd())
                .map_err(|e| ExecutorError::Other(format!("its terminal: {e}")))?;
        }
        let said = spec.annotations().as_ref().and_then(|notes| notes.get(BECOMES));
        if let Some((user, group)) = said.and_then(|said| said.split_once(':')) {
            // Without root there is one user to map, and libcontainer needs it to be 0 while
            // it sets up. So the program gets a user namespace inside that one, where the
            // same one user is the one it is meant to be, and no 0 exists.
            // (Said on the unit's own stderr too: that is where its operator looks.)
            let failed = |what: &str, e: &dyn std::fmt::Display| {
                let said = format!("kith: the container's user {user}:{group}: {what}: {e}\n");
                // (write(2) on fd 2, not std's `Stderr`: a sibling thread's `eprintln!` holds
                // std's lock across our fork, and the child would wait on it for good.)
                let _ = nix::unistd::write(std::io::stderr(), said.as_bytes());
                ExecutorError::Other(format!("{what}: {e}"))
            };
            nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER).map_err(|e| failed("a user namespace", &e))?;
            // (A process that changed who it is has files in /proc that only root may
            // write, until it says it may be looked at again.)
            nix::sys::prctl::set_dumpable(true).map_err(|e| failed("its own /proc files", &e))?;
            let wrote = |file: &str, text: String| fs::write(file, text).map_err(|e| failed(file, &e));
            wrote("/proc/self/uid_map", format!("{user} 0 1"))?;
            wrote("/proc/self/setgroups", "deny".into())?;
            wrote("/proc/self/gid_map", format!("{group} 0 1"))?;
            // A new namespace starts with every capability in it: none outlives this.
            for set in [
                CapSet::Bounding,
                CapSet::Inheritable,
                CapSet::Effective,
                CapSet::Permitted,
            ] {
                caps::clear(None, set).map_err(|e| failed("dropping capabilities", &e))?;
            }
        }
        // The program's open-file limits (the spec says soft = hard so that the setup has room,
        // see `spec`): lowered here, not sooner, since the inherited descriptors stay open until
        // the exec and a soft 1024 fails the writes above. (No privilege needed, no fd opened.)
        let nofile = spec
            .process()
            .as_ref()
            .and_then(|process| process.rlimits().as_ref())
            .and_then(|limits| {
                limits
                    .iter()
                    .find(|limit| limit.typ() == oci_spec::runtime::PosixRlimitType::RlimitNofile)
            });
        if let Some(limit) = nofile {
            let (soft, hard) = container_nofile(limit.hard());
            nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE, soft, hard).map_err(|e| {
                let _ = nix::unistd::write(
                    std::io::stderr(),
                    format!("kith: the open-file limit: {e}\n").as_bytes(),
                );
                ExecutorError::Other(format!("the open-file limit: {e}"))
            })?;
        }
        // Last, once nothing above needs a call it refuses. (Not said, the filter is whole.)
        let said = spec.annotations().as_ref().and_then(|notes| notes.get(CALLS));
        if said.map(String::as_str) != Some(UNCONFINED) {
            let allowed: Vec<String> = said
                .iter()
                .flat_map(|said| said.split_whitespace())
                .map(String::from)
                .collect();
            // (The node's users are those of a container with no user namespace of its own.)
            let linux = spec.linux().as_ref();
            let node_users = linux.and_then(|linux| linux.uid_mappings().as_ref()).is_none();
            crate::seccomp::filters(&allowed, node_users)
                .and_then(|filters| crate::seccomp::install(&filters))
                .map_err(|e| {
                    let _ = nix::unistd::write(std::io::stderr(), format!("kith: {e}\n").as_bytes());
                    ExecutorError::Other(e)
                })?;
        }
        DefaultExecutor {}.exec(spec)
    }

    fn validate(&self, spec: &Spec) -> std::result::Result<(), ExecutorValidationError> {
        DefaultExecutor {}.validate(spec)
    }

    /// The default does this through `std::env`, whose lock a forked child can hold for good
    /// (see `kith_dm_sys::replace_environ`): this child is the only thread it has.
    fn setup_envs(
        &self,
        envs: std::collections::HashMap<String, String>,
    ) -> std::result::Result<(), ExecutorSetEnvsError> {
        let vars: Vec<(String, String)> = envs.into_iter().collect();
        kith_dm_sys::replace_environ(&vars).map_err(|e| ExecutorSetEnvsError::Other(e.to_string()))
    }
}

/// `output` made the user's and group's `user` and `group`; or the user's and `keeper`'s, who may then
/// write it too (its mode is of who made it: after the change of owner, which takes bits off).
fn give_output(output: &File, user: u32, group: u32, keeper: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::os::unix::fs::fchown(output, Some(user), Some(keeper.unwrap_or(group)))?;
    match keeper {
        Some(_) => {
            let mode = output.metadata()?.permissions().mode();
            output.set_permissions(std::fs::Permissions::from_mode(mode | 0o060))
        }
        None => Ok(()),
    }
}

/// How many entries a volume has at least, for giving it to be a walk that others wait for.
const LONG: usize = 256;

/// Whether to give `unit` its volumes takes long enough to be done before it is made, by [`give`]: one
/// that is not its user's yet, or is looked through at each start, and has more than a few entries.
/// (Only what to do first is chosen by this: a container that has the volume may change it meanwhile.)
pub fn gives_long(image: &Image, unit: &Unit) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let root = nix::unistd::getuid().is_root();
    if !root || !unit.mounts.iter().any(|volume| volume.give) {
        return Ok(false);
    }
    let (user, _) = who(image, unit, shifts(image, unit) == Ok(true)).map_err(crate::Error)?;
    let long = |volume: &Mount| {
        let at = volume.source();
        let theirs = fs::metadata(&at).is_ok_and(|meta| meta.uid() == user);
        gives(volume, user, root) && (!theirs || volume.private) && more_than(&at, LONG)
    };
    Ok(unit.mounts.iter().any(long))
}

/// Whether `dir` has more than `most` entries in it, all told.
fn more_than(dir: &Path, most: usize) -> bool {
    let (mut seen, mut left) = (0, vec![dir.to_path_buf()]);
    while let Some(dir) = left.pop() {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            seen += 1;
            if seen > most {
                return true;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                left.push(entry.path());
            }
        }
    }
    false
}

/// What [`Runtime::create`] does first for the container `id`, on its own: its volumes given to its user
/// (see [`gives_long`]). A create of the same unit then has nothing of that left to do.
pub fn give(id: &str, image: &Image, unit: &Unit) -> Result<()> {
    let (user, group) = who(image, unit, shifts(image, unit) == Ok(true)).map_err(crate::Error)?;
    give_volumes(id, unit, user, group)
}

fn give_volumes(id: &str, unit: &Unit, user: u32, group: u32) -> Result<()> {
    let root = nix::unistd::getuid().is_root();
    for volume in unit.mounts.iter().filter(|volume| gives(volume, user, root)) {
        let left = give_volume(volume, &unit.namespace, user, group).ctx(format!(
            "creating container `{id}`: giving {} to user {user}",
            volume.host.display()
        ))?;
        if left > 0 {
            eprintln!(
                "kith: container `{id}`: {left} files of {} have another name or changed while given, and were \
                 not given to user {user}: no later start gives them, and the workload may find them not its own",
                volume.host.display()
            );
        }
    }
    Ok(())
}

/// Whether a mount is made the container's user's before it starts: one kith made for it, for a user
/// who is not root (who can write what is anyone's), or for whoever it is where it is private.
fn gives(volume: &Mount, uid: u32, root: bool) -> bool {
    volume.give && (uid != 0 || (volume.private && root))
}

/// Gives a volume to a user: all of it, when its directory is not theirs already (a new
/// volume, one written by root before containers had users, one restored, one whose
/// workload changed its user).
///
/// Each directory is opened as an entry of the one that holds it and never through a link, and
/// each other entry is opened as one, with no link followed, and given by that descriptor once it is
/// seen what it is: a program writing the volume meanwhile cannot have something
/// outside it given away. A volume that is held ([`Mount::held`]) starts from its descriptor,
/// and its path is never named; one that is not, from its path.
//
// ponytail: a walk of the whole volume when its user changes, and two workloads with two
// users on one volume walk it at every start. (A container's range of ids never walks one:
// its volumes are id-mapped, see `stage`.) A mount that maps the volume's owner to the
// container's user, when a volume is big enough for that to hurt.
fn give_volume(volume: &Mount, namespace: &str, uid: u32, gid: u32) -> io::Result<u32> {
    let given = match &volume.held {
        Some(held) => match held.is_dir()? {
            true => give_fd(held.reopen()?, namespace, uid, gid),
            // (One file of a map, mounted alone.)
            false => give_file(held, uid, gid),
        },
        None => give_path(&volume.host, namespace, uid, gid),
    };
    // (Named, so a start that failed on it says which volume.)
    given.map_err(|e| io::Error::new(e.kind(), format!("giving the volume {}: {e}", volume.host.display())))
}

/// Refuses a held volume whose path is no longer the directory held: where kithd is not root
/// there is no clone to bind from (`stage_held` needs the mount namespace and privilege of
/// root), so the bind source is `host`, which the container's init opens in its own namespaces.
/// This is the check made just before that init is forked, on the device and inode of the
/// descriptor and of what the path is now (a link is not followed, so one put there is no match).
///
/// What stays: a tenant that swaps `host` for a link in the time between this check and the
/// init's bind is bound to what the link names. The init is in a user namespace of kithd's own
/// user, so that bind reaches only what that user can reach: a tenant that can do this is
/// bound to a directory of kithd's user and no more, and nothing is raised (a kithd that is
/// root has no such window: it binds from a clone of the descriptor).
//
// ponytail: a check, not a bind from the descriptor: the init takes a path in its own
// namespaces, and a clone of the tree cannot be mounted into the mount namespace it makes.
fn still_held(unit: &Unit) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    for volume in unit.mounts.iter() {
        let Some(held) = &volume.held else { continue };
        let (held, named) = (held.metadata()?, fs::symlink_metadata(&volume.host)?);
        if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
            return Err(io::Error::other(format!(
                "{} is no longer the directory it was taken as: it was changed after it was opened",
                volume.host.display()
            )));
        }
    }
    Ok(())
}

/// The most directories a volume is given through: a tree deeper is refused whole. A walk holds
/// one descriptor for each directory it is inside (its listing is that descriptor), so one
/// costs at most this many and one more, whatever the tree is wide. The walks of a process
/// together are bounded by [`GiveSlots`], each by this.
const GIVE_DEEP: u32 = 128;

/// What one walk takes from the process's descriptors, whatever its tree: one for each of
/// [`GIVE_DEEP`] directories and the top, and one to spare.
const GIVE_COST: usize = GIVE_DEEP as usize + 2;

/// How long a give waits for descriptors another start's give holds before only it fails.
const GIVE_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// What one give's walk may spend. `time` is for its changes, and starts with the first one; `crossing`
/// is the bound on the whole walk, which the entries already right cross too (so a walk of a tree that
/// is right already, or of one that holds its namespace's slots, cannot run without limit); `entries` is
/// how many entries it may change. Past any of them the give fails, and the walk (idempotent) is done
/// again by the next start, which goes on from where the last got to: each try makes its first change,
/// unless looking at the entries before it takes all of `crossing`. No start gets further then, and the
/// give says so (see [`Budget::crossed`]).
#[derive(Clone, Copy)]
struct GiveLimit {
    time: std::time::Duration,
    crossing: std::time::Duration,
    entries: u64,
}

const GIVE_LIMIT: GiveLimit = GiveLimit {
    time: std::time::Duration::from_secs(300),
    crossing: std::time::Duration::from_secs(900),
    entries: 1 << 24,
};

/// A count of descriptors the gives of this process may hold together: a walk takes its
/// [`GIVE_COST`] before it opens one and returns it when it is done, so no number of starts, deep
/// trees or slow ones, can run the root part out of descriptors. A give that finds it short
/// waits for another to finish, up to a limit, and then fails alone.
///
/// One namespace holds at most half of it (its share), so ONE hog waits on its own share and the
/// other half is there for the rest. Two namespaces can still hold the whole pool between them,
/// and then a third waits (30 s, then fails alone).
///
/// ponytail: a give holds its slots for its whole walk, so a slow volume (a network file system)
/// holds its namespace's share as long as it is walked, and starts of that namespace past it wait
/// (30 s, then fail, and the volume is walked again by the next start: the walk is idempotent).
/// If that ever bites, give the slots back between directories and take them again. The 30 s wait
/// is a sync Condvar wait, and it runs on the blocking pool (kithd's `blocking_create`, T-1274),
/// not inside the controller's async start.
struct GiveSlots {
    total: usize,
    /// The descriptors held, all together and for each namespace; and the line of the gives waiting
    /// for them, per namespace, first come first (each a number of its own, from `tickets`).
    held: std::sync::Mutex<GiveCounts>,
    freed: std::sync::Condvar,
    tickets: std::sync::atomic::AtomicU64,
}

/// What [`GiveSlots`] holds, under its lock.
#[derive(Default)]
struct GiveCounts {
    all: usize,
    each: std::collections::HashMap<String, usize>,
    line: std::collections::HashMap<String, std::collections::VecDeque<u64>>,
}

/// The descriptors a take holds, given back on drop (a walk that fails or panics included).
struct GiveHeld<'a> {
    slots: &'a GiveSlots,
    namespace: String,
}

impl GiveSlots {
    fn new(total: usize) -> Self {
        // (At least one walk's worth: a smaller total would refuse every give.)
        Self {
            total: total.max(GIVE_COST),
            held: std::sync::Mutex::new(Default::default()),
            freed: std::sync::Condvar::new(),
            tickets: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// What one namespace may hold: half, and never less than one walk.
    fn share(&self) -> usize {
        (self.total / 2).max(GIVE_COST)
    }

    /// Whether a give of `namespace` must wait: the pool is out of room, or the namespace is at its share.
    fn blocked(&self, held: &GiveCounts, namespace: &str) -> bool {
        held.all + GIVE_COST > self.total || held.each.get(namespace).copied().unwrap_or(0) + GIVE_COST > self.share()
    }

    /// `GIVE_COST` for a give of `namespace`, waiting `wait` at most. The gives of one namespace are
    /// served first come first: a give takes its slots when it is first in the namespace's line and
    /// room is there, and one that gives up leaves the line.
    fn take(&self, namespace: &str, wait: std::time::Duration) -> io::Result<GiveHeld<'_>> {
        use std::sync::atomic::Ordering;
        let ticket = self.tickets.fetch_add(1, Ordering::Relaxed);
        // (A walk that panicked left the counts whole, so a poisoned lock is still a good one.)
        let mut held = self.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        held.line.entry(namespace.into()).or_default().push_back(ticket);
        let turn = |held: &GiveCounts| {
            held.line.get(namespace).and_then(|line| line.front()) == Some(&ticket) && !self.blocked(held, namespace)
        };
        let (mut held, _) = self
            .freed
            .wait_timeout_while(held, wait, |held| !turn(held))
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let served = turn(&held);
        if let Some(line) = held.line.get_mut(namespace) {
            line.retain(|waiting| *waiting != ticket);
            if line.is_empty() {
                held.line.remove(namespace);
            }
        }
        if !served {
            // (Left the line: the next of it may be first now.)
            self.freed.notify_all();
            return Err(io::Error::other(format!(
                "no descriptors to give the volume with after {wait:?}: the starts giving volumes hold them"
            )));
        }
        held.all += GIVE_COST;
        *held.each.entry(namespace.into()).or_insert(0) += GIVE_COST;
        self.freed.notify_all();
        Ok(GiveHeld {
            slots: self,
            namespace: namespace.into(),
        })
    }
}

impl Drop for GiveHeld<'_> {
    fn drop(&mut self) {
        let mut held = self.slots.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        held.all -= GIVE_COST;
        if let Some(mine) = held.each.get_mut(&self.namespace) {
            *mine -= GIVE_COST;
            if *mine == 0 {
                held.each.remove(&self.namespace);
            }
        }
        drop(held);
        self.slots.freed.notify_all();
    }
}

/// The process's slots: half its soft limit of descriptors, at most 8192 (each walk also keeps a
/// listing buffer for every directory it is inside), so the rest stays for everything else.
/// (The limit is read at the first give, after kithd has raised its soft one to the hard one,
/// 65536 at most: `raise_nofile`, T-1075. The root part is a thread of kithd; a root part that is
/// a process of its own must raise its own first, or the pool is half of what it started with.)
fn give_slots() -> &'static GiveSlots {
    static SLOTS: std::sync::OnceLock<GiveSlots> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| {
        let soft = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)
            .map(|(soft, _)| soft)
            .unwrap_or(1024);
        GiveSlots::new(usize::try_from(soft / 2).unwrap_or(usize::MAX).min(8192))
    })
}

/// Who a `cgroupDelegation` unit's cgroup is handed to, as the node's ids (the container's user, shifted
/// by its range): `None` where it is not asked for, where kithd is not root (the cgroup is its own
/// user's already, the container's user being inside the namespace it made), or the unit has no user.
fn delegation(unit: &Unit, root: bool, user: Option<(u32, u32)>, shift: Option<u32>) -> Option<(u32, u32)> {
    let (uid, gid) = user.filter(|_| unit.delegated_cgroup && root)?;
    Some((shift.unwrap_or(0) + uid, shift.unwrap_or(0) + gid))
}

/// What a tenant of a delegated cgroup may make below it: this many cgroups in all, this deep. The
/// limits are the cgroup's own (`cgroup.max.descendants`, `cgroup.max.depth`) and stay root's.
const DELEGATED_DESCENDANTS: u32 = 64;
const DELEGATED_DEPTH: u32 = 8;

/// Hands a container's cgroup directory, and the three files a user of it writes to make a child
/// cgroup and move into it (`cgroup.procs`, `cgroup.subtree_control`, `cgroup.threads`), to the
/// node's `uid` and `gid` of its user: the kernel lets a user who owns these move its own
/// processes into a cgroup below, and never above. The limits (`memory.max`…) stay root's, and
/// so do the caps on how many cgroups it may make and how deep ([`DELEGATED_DESCENDANTS`],
/// [`DELEGATED_DEPTH`]), set first. A file that is not there is an error: the cgroup was not made
/// as a cgroup 2 makes one.
fn delegate(dir: &Path, owner: Option<(u32, u32)>) -> io::Result<()> {
    for (name, cap) in [
        ("cgroup.max.descendants", DELEGATED_DESCENDANTS),
        ("cgroup.max.depth", DELEGATED_DEPTH),
    ] {
        let path = dir.join(name);
        fs::write(&path, cap.to_string()).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    }
    // (A rootless kithd has no owner to give to: its ids are its own, and the container's user is
    // inside the namespace it made.)
    let Some((uid, gid)) = owner else {
        return Ok(());
    };
    for name in ["", "cgroup.procs", "cgroup.subtree_control", "cgroup.threads"] {
        let path = dir.join(name);
        std::os::unix::fs::lchown(&path, Some(uid), Some(gid))
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    }
    Ok(())
}

/// [`give_volume`] for one file that is held: as a file of a volume, not given where it has another name.
fn give_file(file: &Held, uid: u32, gid: u32) -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    if file.metadata()?.nlink() > 1 {
        return Ok(1);
    }
    std::os::unix::fs::chown(file.path(), Some(uid), Some(gid))?;
    Ok(0)
}

/// [`give_volume`] for a directory named by path (a volume that is not held, one file of a map).
fn give_path(dir: &Path, namespace: &str, uid: u32, gid: u32) -> io::Result<u32> {
    use std::os::unix::fs::OpenOptionsExt;
    // (One file of a map, mounted alone.)
    if fs::symlink_metadata(dir)?.is_file() {
        let file = kith_dm_sys::open_path(dir, nix::libc::O_NOFOLLOW)?;
        std::os::unix::fs::chown(format!("/proc/self/fd/{}", file.as_raw_fd()), Some(uid), Some(gid))?;
        return Ok(0);
    }
    let flags = nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW;
    give_fd(
        fs::OpenOptions::new().read(true).custom_flags(flags).open(dir)?,
        namespace,
        uid,
        gid,
    )
}

/// [`give_volume`] for the directory `top` is open on, holding at most [`GIVE_DEEP`] and one
/// descriptors at once, out of the process's [`give_slots`]: how many files it did not give (see
/// below).
///
/// A file with another name too is not given, in this directory or in one outside it (a volume is
/// one file system, so a link a program made to a file of the node's is one of these): what is
/// written beside it must not change its owner. Nor is one that a program put another in the place of
/// while it was being given. The workload may then find such a file not its own, and the count is what
/// the caller says of it. An entry that is gone by then is not counted.
///
/// While entries are being changed the top directory belongs to nobody a container runs as (see
/// [`Budget::mark`]), so a give that was cut short, whoever it was for, is walked again by the next
/// start: finished, or undone when the user was set back.
fn give_fd(top: File, namespace: &str, uid: u32, gid: u32) -> io::Result<u32> {
    give_fd_in(give_slots(), GIVE_WAIT, namespace, top, uid, gid)
}

/// [`give_fd`] with its slots and how long it waits for them named.
fn give_fd_in(
    slots: &GiveSlots,
    wait: std::time::Duration,
    namespace: &str,
    top: File,
    uid: u32,
    gid: u32,
) -> io::Result<u32> {
    give_fd_with(slots, wait, GIVE_LIMIT, namespace, top, uid, gid)
}

/// The rest of the walk of [`give_fd_in`], with its `limit` named: what it may spend before it fails.
fn give_fd_with(
    slots: &GiveSlots,
    wait: std::time::Duration,
    limit: GiveLimit,
    namespace: &str,
    top: File,
    uid: u32,
    gid: u32,
) -> io::Result<u32> {
    use nix::dir::Dir;
    use nix::fcntl::OFlag;
    use nix::sys::stat::{FileStat, Mode, SFlag, fstat, fstatat};
    use nix::unistd::{Gid, Uid, fchownat};
    use std::ffi::CStr;
    use std::os::fd::RawFd;
    use std::os::unix::fs::MetadataExt;
    fn kind(seen: &FileStat) -> SFlag {
        SFlag::from_bits_truncate(seen.st_mode) & SFlag::S_IFMT
    }
    /// Whether a file has no name but the one it was looked at by, or is a link (which is given as the
    /// link it is, whatever other names it has).
    fn alone(seen: &FileStat) -> bool {
        kind(seen) == SFlag::S_IFLNK || seen.st_nlink <= 1
    }
    /// What the entry `name` of the directory `at` is, and, for one to change, itself: a descriptor of the
    /// very file that is looked at, which is what is then given. It is opened, and its names are counted,
    /// between two looks at the entry that found that same file there with no other name: a file with a
    /// name outside the volume, which a program puts in the entry's place and takes away again, is not
    /// taken for one of the volume's alone. `None`: another file was there at every look.
    fn look(at: RawFd, name: &CStr, to: (u32, u32)) -> io::Result<Option<(FileStat, Option<OwnedFd>)>> {
        const LOOKS: usize = 8;
        let named = || fstatat(Some(at), name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW);
        for _ in 0..LOOKS {
            let seen = named()?;
            if kind(&seen) == SFlag::S_IFDIR || (seen.st_uid, seen.st_gid) == to || !alone(&seen) {
                return Ok(Some((seen, None)));
            }
            let file = kith_dm_sys::open_entry(at, name)?;
            let (held, again) = (fstat(file.as_raw_fd())?, named()?);
            let same = |other: &FileStat| (other.st_dev, other.st_ino) == (held.st_dev, held.st_ino);
            if same(&seen) && same(&again) && alone(&held) && alone(&again) {
                return Ok(Some((held, Some(file))));
            }
        }
        Ok(None)
    }
    const DIRECTORY: OFlag = OFlag::O_RDONLY
        .union(OFlag::O_DIRECTORY)
        .union(OFlag::O_NOFOLLOW)
        .union(OFlag::O_CLOEXEC);
    /// An error for a tree more than `deeper` directories deep. It reads the listings alone, whose entries
    /// say which are directories, so it looks at no file and changes nothing.
    fn shallow(mut dir: Dir, to: (u32, u32), deeper: u32, budget: &mut Budget) -> io::Result<()> {
        let at = dir.as_raw_fd();
        for entry in dir.iter() {
            let Some(entry) = there(entry)? else { break };
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            budget.visit()?;
            let directory = match entry.file_type() {
                Some(listed) => listed == nix::dir::Type::Directory,
                // (A file system that does not say it in its listing.)
                None => there(fstatat(Some(at), name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW))?
                    .is_some_and(|seen| kind(&seen) == SFlag::S_IFDIR),
            };
            if !directory {
                continue;
            }
            if deeper == 0 {
                return Err(too_deep(to));
            }
            match Dir::openat(Some(at), name, DIRECTORY, Mode::empty()) {
                Ok(sub) => shallow(sub, to, deeper - 1, budget)?,
                // (Gone, or something else by now: the walk sees what it is.)
                Err(nix::errno::Errno::ENOENT | nix::errno::Errno::ENOTDIR | nix::errno::Errno::ELOOP) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    /// One directory, streamed: each entry is given (or its directory entered) as it is read, with
    /// nothing of the listing kept, so a directory of any width costs a walk no memory of its own.
    /// The directory's descriptor is its listing too (`fdopendir`), so a walk holds one
    /// descriptor for each directory it is inside and never a second.
    ///
    /// What is charged: an entry already owned as it is wanted is only looked at (a stat), and a
    /// hard link is left as it is; a change (a chown of a file, a link or a directory) is charged.
    fn walk(
        mut dir: Dir,
        (uid, gid): (u32, u32),
        deeper: u32,
        skipped: &mut u32,
        budget: &mut Budget,
    ) -> io::Result<()> {
        let at = dir.as_raw_fd();
        for entry in dir.iter() {
            // (The directory itself was removed, and so holds nothing more.)
            let Some(entry) = there(entry)? else { break };
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            budget.visit()?;
            // (Its type now, from the directory that holds it: what a program swapped it for
            // since it was listed is what is seen. One that is gone by now is nobody's to give.)
            let Some(looked) = there(look(at, name, (uid, gid)))? else {
                continue;
            };
            let Some((seen, file)) = looked else {
                *skipped += 1;
                continue;
            };
            let kind = kind(&seen);
            if kind == SFlag::S_IFDIR {
                if deeper == 0 {
                    return Err(too_deep((uid, gid)));
                }
                // (Opened as an entry of this directory and never through a link.)
                if let Some(sub) = there(Dir::openat(Some(at), name, DIRECTORY, Mode::empty()))? {
                    walk(sub, (uid, gid), deeper - 1, skipped, budget)?;
                }
            } else if alone(&seen) {
                // (A link is given as the link it is, and no more. One owned as it is wanted already
                // is only looked at.)
                if let Some(file) = file {
                    budget.change()?;
                    let own = |uid, gid| {
                        let (uid, gid) = (Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)));
                        fchownat(Some(file.as_raw_fd()), "", uid, gid, nix::fcntl::AtFlags::AT_EMPTY_PATH)
                    };
                    own(uid, gid)?;
                    // (A rename over a file takes a link off it before the entry is another's, so one with
                    // a name outside can look alone for that moment. The change waited for such a rename
                    // to end: what the entry is now says it, and the file is given back.)
                    if !fstatat(Some(at), name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW)
                        .is_ok_and(|now| alone(&now) && (now.st_dev, now.st_ino) == (seen.st_dev, seen.st_ino))
                    {
                        own(seen.st_uid, seen.st_gid)?;
                        // (One that has no name left at all is gone, and not left.)
                        if fstat(file.as_raw_fd())?.st_nlink > 0 {
                            *skipped += 1;
                        }
                    }
                }
            } else {
                // (A hard link is left as it is, and costs nothing.)
                *skipped += 1;
            }
        }
        // (Last, the top of all included: a walk that was cut short is done again. One owned as it is
        // wanted already is not changed, and costs nothing.)
        let own = fstat(at)?;
        if (own.st_uid, own.st_gid) != (uid, gid) {
            budget.change()?;
            nix::unistd::fchown(at, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))?;
        }
        Ok(())
    }
    let has = top.metadata()?;
    // (One wanted by the very owner that marks a give under way says nothing by its top: it is always
    // walked. Only a folder private to an image's `0:65534` is.)
    if (has.uid(), has.gid()) == (uid, gid) && (uid, gid) != MARK {
        return Ok(0);
    }
    // (Taken before the walk opens a directory of its own, given back when it is done.)
    let _held = slots.take(namespace, wait)?;
    let mut skipped = 0;
    let dir = Dir::from(top)?;
    let mut budget = Budget {
        top: dir.as_raw_fd(),
        to: (uid, gid),
        until: None,
        time: limit.time,
        crossing: std::time::Instant::now() + limit.crossing,
        bound: limit.crossing,
        entries: limit.entries,
        visits: 0,
    };
    budget.crossed()?;
    // (Its depth before anything is changed: a tree too deep stays the user's it is, who can go on with
    // it. The listing is one descriptor more than the top's, and closed before the walk opens a file.)
    let listing = Dir::openat(Some(dir.as_raw_fd()), ".", DIRECTORY, Mode::empty())?;
    shallow(listing, (uid, gid), GIVE_DEEP, &mut budget)?;
    walk(dir, (uid, gid), GIVE_DEEP, &mut skipped, &mut budget)?;
    Ok(skipped)
}

/// Who the top directory of a volume is while it is being given (see [`Budget::mark`]).
const MARK: (u32, u32) = (0, NOBODY);

/// What an entry or a directory gave, or `None` for one that is gone: a program removed it since it was
/// listed, and nothing of it is left to give.
fn there<T, E: Into<io::Error>>(found: std::result::Result<T, E>) -> io::Result<Option<T>> {
    match found.map_err(Into::into) {
        Ok(found) => Ok(Some(found)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn too_deep(to: (u32, u32)) -> io::Error {
    io::Error::other(format!(
        "directories more than {GIVE_DEEP} deep: no start gives it, {}",
        by_hand(to)
    ))
}

/// What one walk may still spend (see [`GiveLimit`]). The time of its changes starts with the first one
/// (which is always made), and the bound on the whole walk is checked at the start, at each change, and
/// every 256 entries looked at, so a tree of entries already right stops at it too.
struct Budget {
    /// The top directory (open for as long as the walk is), and who the volume is given to.
    top: std::os::fd::RawFd,
    to: (u32, u32),
    until: Option<std::time::Instant>,
    time: std::time::Duration,
    crossing: std::time::Instant,
    /// How long after the start `crossing` is, to say it.
    bound: std::time::Duration,
    entries: u64,
    visits: u64,
}

fn past_its_budget(what: &str) -> io::Error {
    io::Error::other(format!(
        "the walk is past its budget ({what}): the next start walks it again"
    ))
}

/// What an admin does with a volume that no start can give.
fn by_hand((uid, gid): (u32, u32)) -> String {
    format!("so change the owner of all of it to {uid}:{gid} by hand, its top directory last")
}

impl Budget {
    /// An entry looked at, which is no change: the bound on the walk is checked every 256 of them.
    fn visit(&mut self) -> io::Result<()> {
        self.visits += 1;
        match self.visits % 256 {
            0 => self.crossed(),
            _ => Ok(()),
        }
    }

    /// The bound on the whole walk: what crossing the entries already right is held to. Where it passes
    /// before the first change, the next start would come no further, so none is promised.
    fn crossed(&self) -> io::Result<()> {
        if std::time::Instant::now() < self.crossing {
            return Ok(());
        }
        if self.until.is_some() {
            return Err(past_its_budget("its time, crossing the entries already right"));
        }
        Err(io::Error::other(format!(
            "the walk is past its budget ({} s went by with nothing to change found yet): no later start gets \
             further, {}",
            self.bound.as_secs(),
            by_hand(self.to)
        )))
    }

    /// Makes the top directory root's, with the group `nobody`, before the first change below it. It is
    /// given last and is what the next start looks at, so a walk that is cut short is then never taken
    /// for one that was done, nor for one not begun, whoever that start is for ([`MARK`] is no user's a
    /// volume is given to, and a folder private to that very user is always walked).
    //
    // An owner, and not an attribute beside it: every file system a volume is on keeps one, no program
    // in a container can take it off, and a kithd from before this reads it right (as not given yet).
    fn mark(&self) -> io::Result<()> {
        // (Only root gives a volume to another user. Where kithd is not root, all is its own user's.)
        if !nix::unistd::geteuid().is_root() {
            return Ok(());
        }
        nix::unistd::fchown(self.top, Some(MARK.0.into()), Some(MARK.1.into()))?;
        Ok(())
    }

    /// A change: the time of the changes (from the first one, which is always made), then one of the
    /// entries the walk may change.
    fn change(&mut self) -> io::Result<()> {
        self.crossed()?;
        let now = std::time::Instant::now();
        if self.until.is_some_and(|until| now >= until) {
            return Err(past_its_budget("its time for changes"));
        }
        if self.entries == 0 {
            return Err(past_its_budget("its entries"));
        }
        if self.until.is_none() {
            self.mark()?;
            self.until = Some(now + self.time);
        }
        self.entries -= 1;
        Ok(())
    }
}

#[cfg(test)]
fn spec(
    id: &str,
    image: &Image,
    unit: &Unit,
    cgroup: &str,
    bundle: &Path,
) -> std::result::Result<Spec, Box<dyn std::error::Error>> {
    spec_of(
        id,
        image,
        unit,
        cgroup,
        bundle,
        nix::unistd::getuid(),
        nix::unistd::getgid(),
    )
}

/// [`spec_shifted`], for a container whose users are kithd's (no range of its own).
#[cfg(test)]
fn spec_of(
    id: &str,
    image: &Image,
    unit: &Unit,
    cgroup: &str,
    bundle: &Path,
    uid: nix::unistd::Uid,
    gid: nix::unistd::Gid,
) -> std::result::Result<Spec, Box<dyn std::error::Error>> {
    spec_shifted(id, image, unit, cgroup, bundle, (uid, gid), None)
}

/// Whether a failed create is the kernel refusing an overlay root: the init process logs the mount it
/// could not make, which names the overlay in its debug form (`typ: Some("overlay")`), and the errno
/// it got (`Nix(EPERM)`).
fn refuses_overlay(said: &str) -> bool {
    said.contains("\"overlay\"") && said.contains("EPERM")
}

/// Most of what an init process logged that a failed create's error says.
const LOG_BYTES: usize = 2048;

/// Most of what an init process logged that is kept to be read: the whole of it is looked at for
/// an overlay's refusal, which may come after a long first event.
const LOG_KEPT: usize = 64 << 10;

/// Runs `build` with the error-level events of the container's init process kept at `log`, and
/// for a failure says what they were beside it. libcontainer's parent sees only the top error's
/// text ("failed to prepare rootfs"); the cause is logged by the child, which inherits this
/// subscriber through its fork. `refused` is set when the whole log says the kernel refused the
/// overlay root ([`refuses_overlay`]). `dispatch` is [`init_dispatch`] of the same `log`, made
/// beforehand: making one takes tracing's registry lock, which `create_once` must not have
/// another thread hold when it forks.
fn logged_build<T, E: std::fmt::Display>(
    dispatch: tracing::Dispatch,
    log: &Path,
    refused: &AtomicBool,
    build: impl FnOnce() -> std::result::Result<T, E>,
) -> Result<T> {
    // (No lock on the working directory: `create_once` runs this in a child of its own.)
    let built = tracing::dispatcher::with_default(&dispatch, build);
    drop(dispatch);
    let logged = fs::read(log).unwrap_or_default();
    let _ = fs::remove_file(log);
    match built {
        Ok(value) => Ok(value),
        Err(e) if logged.is_empty() => err(e.to_string()),
        Err(e) => {
            refused.store(refuses_overlay(&String::from_utf8_lossy(&logged)), Ordering::Relaxed);
            let said = String::from_utf8_lossy(&logged[..logged.len().min(LOG_BYTES)]);
            err(format!(
                "{e}; its init process logged: {}",
                said.trim_end().replace('\n', "; ")
            ))
        }
    }
}

/// The subscriber [`logged_build`] runs under, writing to a new file at `log`.
fn init_dispatch(log: &Path) -> Result<tracing::Dispatch> {
    let file = File::create(log).ctx("its init log")?;
    Ok(tracing::Dispatch::new(InitLog(Mutex::new(file))))
}

/// Held by a create from making its subscriber (which takes tracing's registry lock for
/// writing) until its helper is forked, so no other create's making of one is half done at a
/// fork: the helper would inherit that lock held, and wait for it forever.
// ponytail: this keeps kith's own subscribers apart; another crate's, or a first event of a
// call site on another thread, may still hold a lock of tracing's at a fork. The helper's
// deadline ends that wait.
pub(crate) static FORKING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// How long a create waits for its helper (the process that makes the container) before it
/// kills it. A create takes milliseconds to seconds; this only bounds a helper that hangs.
const HELPER_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// Writes the error-level events it is given, one line each, until the file holds [`LOG_KEPT`].
struct InitLog(Mutex<File>);

impl tracing::Subscriber for InitLog {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        *meta.level() == tracing::Level::ERROR
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = Line(String::new());
        event.record(&mut line);
        if let Ok(mut file) = self.0.lock() {
            // (Cut at the room left, so the file holds no more than `LOG_KEPT` however long an event is.)
            let line = format!("{}\n", line.0);
            let used = file.metadata().map_or(LOG_KEPT, |m| m.len() as usize);
            let _ = file.write_all(&line.as_bytes()[..LOG_KEPT.saturating_sub(used).min(line.len())]);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// An event as one line: its message, then each field as `name=value`.
struct Line(String);

impl tracing::field::Visit for Line {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0.push_str(&format!("{value:?}"));
        } else {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        }
    }
}

/// The container's spec, for a kithd that is the user `kithd`, where `shift` is the first id
/// of the range its user namespace maps (where kithd is root, and `shifts` says so).
fn spec_shifted(
    id: &str,
    image: &Image,
    unit: &Unit,
    cgroup: &str,
    bundle: &Path,
    (uid, gid): (nix::unistd::Uid, nix::unistd::Gid),
    shift: Option<u32>,
) -> std::result::Result<Spec, Box<dyn std::error::Error>> {
    // Who the process is. Where kithd is root it is that user of its own range of the node's
    // ids (its root is not the node's), or, where it keeps the node's users, that user of the
    // node with nothing root has. Where kithd is not root, the container is a user namespace
    // whose one user is kithd's own, and the program is given a second one inside (`Entry`).
    let shift = shift.filter(|_| uid.is_root());
    let (user, group) = who(image, unit, shift.is_some())?;
    if unit.non_root && user == 0 {
        return Err("runAsNonRoot: this container would be root (its image names no other user, or names root): say who with runAsUser".into());
    }
    if unit.no_node_root && (user == 0 || group == 0) && uid.is_root() && shift.is_none() {
        let which = if user == 0 { "user" } else { "group" };
        return Err(format!("this container {NODE_ROOT}: its {which} is root's and it keeps the node's users (it has a device, the node's network, `hostUsers`, or its image or a volume is on a file system that takes no id-mapped mount): say who with runAsUser").into());
    }
    let mut spec = match shift {
        _ if !uid.is_root() => Spec::rootless(uid.as_raw(), gid.as_raw()),
        None => Spec::default(),
        // (What a user namespace mounts: the node's /sys bound in, as it may mount no other.)
        Some(base) => {
            if user >= RANGE || group >= RANGE {
                let why = format!("user {user} (group {group}) is past the {RANGE} ids a container has here");
                return Err(why.into());
            }
            let mut spec = Spec::rootless(base, base);
            let map = oci_spec::runtime::LinuxIdMappingBuilder::default()
                .container_id(0u32)
                .host_id(base)
                .size(RANGE)
                .build()?;
            let mut linux = spec.linux().clone().unwrap_or_default();
            linux.set_uid_mappings(Some(vec![map]));
            linux.set_gid_mappings(Some(vec![map]));
            spec.set_linux(Some(linux));
            spec
        }
    };
    // With `/proc` as the kernel has it, the node's root could write the node's settings
    // (`/proc/sys` asks who you are, not what you may): only another user is given that.
    if unit.nested && uid.is_root() && shift.is_none() && user == 0 {
        let why = "userNamespaces: this container is the node's root (runAsUser 0, or its image's user), who is not given a /proc that hides nothing: name another user";
        return Err(why.into());
    }
    // The node's root owns every cgroup of the node already: a read-write cgroup mount would be its own.
    if unit.delegated_cgroup && uid.is_root() && shift.is_none() && user == 0 {
        let why = "cgroupDelegation: this container is the node's root (runAsUser 0, or its image's user), who is given no cgroup of its own to write: name another user";
        return Err(why.into());
    }
    // A rootless kithd hands no owner over: its containers' limits stay out of their reach only by the
    // mount's `nsdelegate`, which is refused here where the cgroup2 mount does not say it (T-1050 review).
    if unit.delegated_cgroup && !uid.is_root() && !nsdelegate_here() {
        let why = "cgroupDelegation: this kithd is not root, and cgroup2 is not mounted with nsdelegate: the limits of a delegated cgroup would be its container's to raise";
        return Err(why.into());
    }
    let calls = if unit.unconfined {
        UNCONFINED.to_string()
    } else {
        let nested = NESTED.iter().filter(|_| unit.nested).map(|call| call.to_string());
        let allow: Vec<String> = unit.allow.iter().cloned().chain(nested).collect();
        // (Made here once to find a wrong name before anything is started.)
        crate::seccomp::filters(&allow, false)?;
        allow.join(" ")
    };
    let mut notes = std::collections::HashMap::from([(CALLS.to_string(), calls)]);
    if !uid.is_root() && user != 0 {
        notes.insert(BECOMES.to_string(), format!("{user}:{group}"));
    }
    spec.set_annotations(Some(notes));
    // No network namespace of its own: the host's network, or the one it is given (which one
    // with a range of ids has from the thread that makes it: see `stage`).
    let network = oci_spec::runtime::LinuxNamespaceType::Network;
    let mut linux = spec.linux().clone().unwrap_or_default();
    let mut namespaces = linux.namespaces().clone().unwrap_or_default();
    namespaces.retain(|ns| ns.typ() != network);
    if let Some(netns) = unit.netns.as_ref().filter(|_| shift.is_none()) {
        let given = oci_spec::runtime::LinuxNamespaceBuilder::default().typ(network);
        namespaces.push(given.path(netns).build()?);
    }
    linux.set_namespaces(Some(namespaces));
    spec.set_linux(Some(linux));
    // (A range's image is its id-mapped mount, made by `stage`; so are its own layer and volumes.)
    let staged = |name: &str| Path::new(STAGE).join(name);
    let image_root = shift.map_or(image.rootfs.clone(), |_| staged("root"));
    // (A writable root is an overlay of the image, where kithd is not root too; where the kernel
    // refuses that, `create` asks for the unit read-only.)
    let rootfs = RootBuilder::default().path(&image_root).readonly(!unit.writable);
    spec.set_root(Some(rootfs.build()?));
    // Linux refuses hostnames over 64 bytes; ids are ASCII (validated by the caller).
    let hostname = unit.hostname.as_deref().unwrap_or(id);
    spec.set_hostname(Some(hostname.chars().take(63).collect()));

    // Like Kubernetes: `command` replaces the entrypoint and drops the image's
    // default arguments; `args` alone keeps the entrypoint.
    let mut args = if unit.command.is_empty() {
        image.entrypoint.clone()
    } else {
        unit.command.clone()
    };
    match (unit.args.is_empty(), unit.command.is_empty()) {
        (false, _) => args.extend(unit.args.iter().cloned()),
        (true, true) => args.extend(image.cmd.iter().cloned()),
        (true, false) => {}
    }
    if args.is_empty() {
        return Err("nothing to run: the image has no entrypoint and no command was given".into());
    }
    let mut env: Vec<String> = image.env.clone();
    for (name, value) in &unit.env {
        env.retain(|e| e.split_once('=').is_none_or(|(n, _)| n != name));
        env.push(format!("{name}={value}"));
    }
    if !env.iter().any(|e| e.starts_with("PATH=")) {
        env.push(format!("PATH={DEFAULT_PATH}"));
    }
    let mut process = spec.process().clone().unwrap_or_default();
    process.set_args(Some(args));
    process.set_env(Some(env));
    process.set_cwd(
        unit.working_dir
            .clone()
            .or(image.working_dir.clone())
            .unwrap_or("/".into())
            .into(),
    );
    process.set_terminal(Some(false));
    // The open-file limit: the spec's default is 1024 soft and hard, which an app cannot raise.
    // Said as kithd's hard one, soft too: libcontainer sets it before it makes the init, which
    // holds every descriptor of the process that creates it until late in its setup (kithd's,
    // a thousand and more), so a soft 1024 there fails its opens. `Entry` lowers the soft one
    // to `container_nofile`'s right before the program runs.
    let hard = match nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE) {
        Ok((_, hard)) => {
            // (The kernel refuses a hard limit above fs.nr_open: an unlimited one is capped to it.)
            let cap = fs::read_to_string("/proc/sys/fs/nr_open")
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok())
                .unwrap_or(u64::MAX);
            hard.min(cap)
        }
        Err(_) => 1024,
    };
    process.set_rlimits(Some(vec![
        oci_spec::runtime::PosixRlimitBuilder::default()
            .typ(oci_spec::runtime::PosixRlimitType::RlimitNofile)
            .soft(hard)
            .hard(hard)
            .build()?,
    ]));
    let root = uid.is_root();
    if root {
        // (Its group said once more as the whole list of its groups: with no list,
        // libcontainer leaves the process in kithd's own.)
        let groups = vec![group];
        process.set_user(
            UserBuilder::default()
                .uid(user)
                .gid(group)
                .additional_gids(groups)
                .build()?,
        );
    }
    // Never a way to more than it starts with; and it starts with no capability at all
    // unless it is the namespace's root, who keeps the three a container is given.
    process.set_no_new_privileges(Some(true));
    if user != 0 {
        // (Without root one is left until `Entry` has made the second namespace: the kernel
        // lets a namespace's user 0 be mapped only by who could set file capabilities.
        // The new namespace's are all dropped there, and this one counts for nothing in it.)
        //
        // Where kithd is root, a user of the node keeps one, through every exec: ports under
        // 1024 are what a server is for, and nothing else of root's comes with it. Not one
        // that may nest: bubblewrap does not start as a user who has a capability and is not
        // root (it takes itself for a setuid program set up wrongly).
        let kept = || match root {
            true if unit.nested => HashSet::new(),
            true => HashSet::from([Capability::NetBindService]),
            false => HashSet::from([Capability::Setfcap]),
        };
        let passed = || if root { kept() } else { HashSet::new() };
        let caps = LinuxCapabilitiesBuilder::default().bounding(kept()).effective(kept());
        let caps = caps.permitted(kept()).inheritable(passed()).ambient(passed());
        process.set_capabilities(Some(caps.build()?));
    } else if root && unit.as_image {
        let kept = || HashSet::from(ROOTS);
        let caps = LinuxCapabilitiesBuilder::default().bounding(kept()).effective(kept());
        let caps = caps
            .permitted(kept())
            .inheritable(HashSet::new())
            .ambient(HashSet::new());
        process.set_capabilities(Some(caps.build()?));
    }
    // What it was told to start without, of whatever it would have had. (Not the one a
    // user who is not root is left with where kithd is not root: that one is how its own
    // namespace is made, and is gone before its program starts.)
    if !unit.drop.is_empty() && (root || user == 0) {
        let named = |cap: &Capability| {
            let name = cap.to_string();
            let name = name.strip_prefix("CAP_").unwrap_or(&name);
            unit.drop.iter().any(|dropped| dropped == "all" || dropped == name)
        };
        let left = |caps: &Option<HashSet<Capability>>| -> HashSet<Capability> {
            caps.iter().flatten().filter(|cap| !named(cap)).copied().collect()
        };
        if let Some(has) = process.capabilities().clone() {
            let caps = LinuxCapabilitiesBuilder::default()
                .bounding(left(has.bounding()))
                .effective(left(has.effective()))
                .permitted(left(has.permitted()))
                .inheritable(left(has.inheritable()))
                .ambient(left(has.ambient()));
            process.set_capabilities(Some(caps.build()?));
        }
    }
    spec.set_process(Some(process));

    let tmpfs = |at: &str| -> std::result::Result<oci_spec::runtime::Mount, Box<dyn std::error::Error>> {
        let options = ["nosuid", "nodev", "mode=1777"].map(String::from).to_vec();
        Ok(MountBuilder::default()
            .destination(at)
            .typ("tmpfs")
            .source("tmpfs")
            .options(options)
            .build()?)
    };
    let mut mounts = spec.mounts().clone().unwrap_or_default();
    if unit.writable {
        // The first mount, on the root itself: the image below, the container's own layer
        // over it, and everything after is mounted on the two together. (It is made in the
        // container's mount namespace, and goes with it.)
        let held = shift.map_or(bundle.to_path_buf(), |_| staged("bundle"));
        let layer = |name: &str| held.join(name).display().to_string();
        let mut options = vec![
            format!("lowerdir={}", image_root.display()),
            format!("upperdir={}", layer("upper")),
            format!("workdir={}", layer("work")),
        ];
        if shift.is_some() || !root {
            // (What a user namespace may write its bookkeeping in: a range's, or kithd's own
            // where kithd is not root, which is a user namespace too.)
            options.push("userxattr".into());
        }
        let over = MountBuilder::default().destination("/").typ("overlay");
        mounts.insert(0, over.source("overlay").options(options).build()?);
    }
    mounts.push(tmpfs("/tmp")?);
    mounts.push(tmpfs("/run")?);
    // The container shares the host's network, so it needs the host's resolver (unless it
    // is given a file of its own there).
    let own = |volume: &Mount| volume.container == "/etc/resolv.conf";
    if Path::new("/etc/resolv.conf").exists() && !unit.mounts.iter().any(own) {
        let options = ["rbind", "ro"].map(String::from).to_vec();
        let resolv = MountBuilder::default().destination("/etc/resolv.conf").typ("bind");
        mounts.push(resolv.source("/etc/resolv.conf").options(options).build()?);
    }
    for (n, volume) in unit.mounts.iter().enumerate() {
        check_mount(volume)?;
        // Not over a mount the container already has (/tmp, /run, its resolv.conf, another volume).
        if mounts.iter().any(|m| m.destination() == Path::new(&volume.container)) {
            return Err(format!("volume path `{}` in the container is already a mount", volume.container).into());
        }
        let mut options = ["rbind", "nosuid", "nodev"].map(String::from).to_vec();
        if volume.read_only {
            options.push("ro".into());
        }
        let bind = MountBuilder::default().destination(&volume.container).typ("bind");
        // (A held volume is bound from its own clone in `STAGE`, never from its path: see
        // `stage_held`. Where kithd is not root a path is the one it has.)
        let staged_volume = shift.is_some() || (root && volume.held.is_some());
        let source = if staged_volume {
            staged(&format!("v{n}"))
        } else {
            volume.host.clone()
        };
        mounts.push(bind.source(source).options(options).build()?);
    }
    if unit.delegated_cgroup {
        // (Read-only by default; the user it is delegated to may then write what `delegate` gave.)
        for mount in mounts
            .iter_mut()
            .filter(|m| m.destination() == Path::new("/sys/fs/cgroup"))
        {
            let mut options = mount.options().clone().unwrap_or_default();
            options.retain(|option| option != "ro");
            options.push("rw".into());
            mount.set_options(Some(options));
        }
    }
    spec.set_mounts(Some(mounts));

    let mut linux = spec.linux().clone().unwrap_or_default();
    linux.set_cgroups_path(Some(cgroup.into()));
    if unit.nested {
        // (A `/proc` with anything mounted over a part of it is not one the kernel lets a
        // namespace made inside mount again.)
        linux.set_masked_paths(Some(Vec::new()));
        linux.set_readonly_paths(Some(Vec::new()));
    }
    let mut limits = resources(unit)?;
    // (Made as the container's user's own where kithd is root; where it is not, a node is the
    // host's own, bound in, and opens for whoever kithd's user could open it.)
    let (nodes, allowed) = device_nodes(&unit.devices, root.then_some((user, group)))?;
    if !nodes.is_empty() {
        linux.set_devices(Some(nodes));
        limits.set_devices(Some(allowed));
    }
    linux.set_resources(Some(limits));
    spec.set_linux(Some(linux));
    Ok(spec)
}

/// Whether a volume may be bound where it says: an absolute path of the container's with no `..`,
/// that is not the root and not the kernel's own `/proc`, `/sys` or `/dev`, which a bind over
/// would hide or replace; the host side must be absolute too.
fn check_mount(volume: &Mount) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::path::Component;
    let at = Path::new(&volume.container);
    let parts: Vec<Component> = at.components().collect();
    let plain = volume.container.starts_with('/') && parts.len() > 1;
    let up = parts.contains(&Component::ParentDir);
    let kernel = ["/proc", "/sys", "/dev"].iter().any(|own| at.starts_with(own));
    if !plain || up || kernel {
        let at = &volume.container;
        return Err(format!(
            "volume path `{at}` in the container must be absolute, with no `..`, and not `/` or under /proc, /sys or /dev"
        )
        .into());
    }
    if !volume.host.is_absolute() {
        return Err(format!(
            "volume directory `{}` on the host must be an absolute path",
            volume.host.display()
        )
        .into());
    }
    Ok(())
}

/// The device nodes at `paths` as the container sees them (made in its `/dev`, or bound there
/// when rootless) and the cgroup rules that let it read and write them. A path that is not
/// there, or is not a character device, is an error: the unit is not made without it.
///
/// An exec unit is not given these: it runs on the host and sees all of `/dev` already.
fn device_nodes(
    paths: &[PathBuf],
    owner: Option<(u32, u32)>,
) -> std::result::Result<(Vec<LinuxDevice>, Vec<LinuxDeviceCgroup>), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let (mut nodes, mut allowed) = (Vec::new(), Vec::new());
    for path in paths {
        // Not the machine's memory and I/O ports, nor its TPM, whatever a Device says.
        let name = path.to_str().unwrap_or_default();
        if ["/dev/mem", "/dev/kmem", "/dev/port"].contains(&name) || name.starts_with("/dev/tpm") {
            return Err(format!("{name} is given to no pod").into());
        }
        // Device nodes live in `/dev`: a path from a resource is not trusted to point elsewhere,
        // by `..` or by a link (`/dev/disk/by-id/…`, `/dev/stdin`): it must be its own real path.
        let real = fs::canonicalize(path).map_err(|e| format!("device {}: {e}", path.display()))?;
        if !path.starts_with("/dev") || real != *path {
            return Err(format!("{} is not a device node under /dev", path.display()).into());
        }
        let meta = fs::metadata(path).map_err(|e| format!("device {}: {e}", path.display()))?;
        // A character device only: a disk is not handed out this way (that is a Volume's part).
        if !meta.file_type().is_char_device() {
            return Err(format!("{} is not a character device node", path.display()).into());
        }
        let kind = LinuxDeviceType::C;
        let (major, minor) = (
            i64::try_from(nix::sys::stat::major(meta.rdev()))?,
            i64::try_from(nix::sys::stat::minor(meta.rdev()))?,
        );
        let node = LinuxDeviceBuilder::default()
            .path(path)
            .typ(kind)
            .major(major)
            .minor(minor);
        let node = match owner {
            Some((user, group)) => node.uid(user).gid(group),
            None => node,
        };
        nodes.push(node.file_mode(meta.mode() & 0o777).build()?);
        let rule = LinuxDeviceCgroupBuilder::default().allow(true).typ(kind);
        allowed.push(rule.major(major).minor(minor).access("rw").build()?);
    }
    Ok((nodes, allowed))
}

/// The cgroup limits of a unit.
fn resources(unit: &Unit) -> std::result::Result<LinuxResources, Box<dyn std::error::Error>> {
    // ponytail: one fixed ceiling against fork bombs; make it a Unit field when a workload needs more.
    let pids = oci_spec::runtime::LinuxPidsBuilder::default().limit(MAX_PIDS).build()?;
    let mut resources = LinuxResourcesBuilder::default().pids(pids);
    if let Some(bytes) = unit.memory_bytes {
        if bytes == 0 {
            return Err("a memory limit of 0 leaves nothing to run in".into());
        }
        resources = resources.memory(LinuxMemoryBuilder::default().limit(i64::try_from(bytes)?).build()?);
    }
    if let Some(millis) = unit.cpu_millis {
        // 1000 millis = one full 100 ms period. The kernel wants at least 1 ms of it, and 0 would mean no limit.
        if millis < 10 {
            return Err(format!("a cpu limit of {millis}m is too small: the least is 10m").into());
        }
        let quota = i64::try_from(millis.saturating_mul(100))?;
        resources = resources.cpu(LinuxCpuBuilder::default().quota(quota).period(100_000u64).build()?);
    }
    if !unit.dmem.is_empty() {
        let lines: Vec<String> = unit
            .dmem
            .iter()
            .map(|(region, bytes)| format!("{region} {bytes}"))
            .collect();
        resources = resources.unified(std::collections::HashMap::from([(
            "dmem.max".to_string(),
            lines.join("\n"),
        )]));
    }
    Ok(resources.build()?)
}

/// Gives the dmem controller down from `root` (the cgroup mount) to the cgroups made in `parent`,
/// as far as this process may: whether `parent`'s children have it.
fn hand_down_dmem(root: &Path, parent: &str) -> bool {
    // (Root's `/kith` may not be made yet: it is what its first container would make.)
    let _ = fs::create_dir_all(root.join(parent.trim_start_matches('/')));
    let mut dir = root.to_path_buf();
    let parts = Path::new(parent)
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)));
    for part in std::iter::once(None).chain(parts.map(Some)) {
        dir.extend(part);
        // (Refused where it is not ours to give, or a cgroup above has it not: then it is not there.)
        let _ = fs::write(dir.join("cgroup.subtree_control"), "+dmem");
    }
    let given = fs::read_to_string(dir.join("cgroup.subtree_control")).unwrap_or_default();
    given.split_whitespace().any(|controller| controller == "dmem")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Held by a test that takes ranges: those being taken are the process's, and a test that
    /// asks which is the lowest free must not meet another's.
    static RANGE_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// (To this user and one of its groups: any other takes root.)
    #[test]
    fn the_output_of_a_container_may_be_written_by_who_keeps_it_as_well() {
        use nix::unistd::{Gid, Uid};
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let path = std::env::temp_dir().join(format!("kith-output-{}", std::process::id()));
        let (uid, gid) = (Uid::current().as_raw(), Gid::current().as_raw());
        for (keeper, mode) in [(None, 0o600), (Some(gid), 0o660)] {
            let _ = fs::remove_file(&path);
            let made = fs::OpenOptions::new()
                .append(true)
                .create_new(true)
                .mode(0o600)
                .open(&path);
            let output = made.unwrap();
            give_output(&output, uid, gid, keeper).unwrap();
            assert_eq!(
                output.metadata().unwrap().permissions().mode() & 0o777,
                mode,
                "{keeper:?}"
            );
        }
        fs::remove_file(&path).unwrap();
    }

    /// The skip reason for a create that failed with `said`, if the host's cgroup (a CI runner's may take no
    /// pids limit) is why; None for any other failure, which the test must assert on. Noted by [`skip_note`].
    fn cgroup_skip(said: &str) -> Option<String> {
        said.contains("cgroup error")
            .then(|| format!("this host's cgroup takes no container ({said})"))
    }

    /// Writes the skip line straight to stderr: `eprintln!` is captured by the harness and a
    /// passing test's output is dropped, which is how a skip went unseen.
    fn report_skip(line: &str) {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "{line}");
    }

    /// A create a runner's cgroup refuses (no pids limit) is a skip the CI log shows, not a silent
    /// pass: the line is a GitHub `::warning` annotation, written past the test harness's capture.
    /// Where a test needs a cgroup to put containers in and there is none (a kith Job has no delegated
    /// one), it says so and returns: `false` means skip.
    fn delegated_or_skip() -> bool {
        !skip_without_cgroup()
    }

    /// Under `KITH_REQUIRE_CGROUP=1` a skip for a missing cgroup is a failure; otherwise it is a
    /// note. (The public skip is the one the cgroup-dependent tests call.)
    #[test]
    fn a_cgroup_skip_is_a_failure_only_under_require() {
        assert!(cgroup_skips_fail(Some(OsStr::new("1"))));
        for not in [None, Some(OsStr::new("0")), Some(OsStr::new(""))] {
            assert!(!cgroup_skips_fail(not), "{not:?}");
        }
    }

    /// A root has `/kith`; a user has the parent of its own cgroup unless that is the root: a path
    /// directly under the root, or the root itself, is no delegation and is an error, not a panic.
    #[test]
    fn cgroup_parent_is_none_without_a_delegated_one() {
        assert_eq!(
            parent_of_own("0::/user.slice/user-1000.slice/session-1.scope\n", false).unwrap(),
            "/user.slice/user-1000.slice"
        );
        // (A hybrid host: v1 lines first, then the v2 one.)
        assert_eq!(
            parent_of_own("1:name=x:/a/b\n0::/user.slice/a.slice/b.scope\n", false).unwrap(),
            "/user.slice/a.slice"
        );
        for no in ["0::/\n", "0::/kith-job\n", "", "1:name=x:/a/b\n"] {
            let said = parent_of_own(no, false).unwrap_err().to_string();
            assert!(said.contains("no delegated cgroup"), "{no:?}: {said}");
        }
    }

    /// In a cgroup namespace of a container with `cgroupDelegation` the own cgroup is `0::/`: the
    /// delegated one itself, its parent is it (`""`), provided the mount is writable there (T-1050).
    #[test]
    fn cgroup_parent_in_a_delegated_namespace_is_its_root() {
        assert_eq!(parent_of_own("0::/\n", true).unwrap(), "");
        assert_eq!(format!("{}/kith-x", parent_of_own("0::/\n", true).unwrap()), "/kith-x");
        // (Not by what it reads alone: a read-only mount, a missing line or a cgroup below it is as before.)
        assert!(parent_of_own("0::/\n", false).is_err());
        assert!(parent_of_own("", true).is_err());
        assert!(parent_of_own("1:name=x:/\n", true).is_err());
        assert!(parent_of_own("0::/kith-job\n", true).is_err());
    }

    /// A cgroup under a delegated one that its tenant made does not block the removal: its children
    /// go deepest first, and a file that is not a cgroup's (`cgroup.kill` is written only where
    /// it is) is not made. A link is not followed.
    #[test]
    fn prune_children_removes_the_tenants_cgroups() {
        let top = std::env::temp_dir().join(format!("kith-prune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        fs::create_dir_all(top.join("a/b/c")).unwrap();
        fs::create_dir_all(top.join("d")).unwrap();
        let outside = std::env::temp_dir().join(format!("kith-prune-out-{}", std::process::id()));
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, top.join("link")).unwrap();
        prune_children(&top);
        for gone in ["a", "d"] {
            assert!(!top.join(gone).exists(), "{gone}");
        }
        assert!(
            top.exists() && outside.exists(),
            "the cgroup itself, and what a link names, stay"
        );
        assert!(!top.join("cgroup.kill").exists(), "kill is written, never created");
        prune_children(&top.join("none")); // (a cgroup that is gone has no children)
        let _ = fs::remove_dir_all(&top);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn pids_limit_skip_is_reported_only_for_a_cgroup_refusal() {
        let line = cgroup_skip("failed to create: cgroup error: no pids").expect("a cgroup refusal skips");
        assert!(line.contains("takes no container"), "{line}");
        assert!(line.contains("no pids"), "the cause is in the line: {line}");
        assert!(cgroup_skip("failed to prepare rootfs").is_none());
        assert!(cgroup_skip("").is_none());
    }

    #[test]
    fn device_nodes_refuse_mem_kmem_port_and_tpm() {
        for path in ["/dev/mem", "/dev/kmem", "/dev/port", "/dev/tpm0", "/dev/tpmrm0"] {
            let err = device_nodes(&[PathBuf::from(path)], None).unwrap_err().to_string();
            assert!(err.contains("is given to no pod"), "{path}: {err}");
        }
        // (One that is not: refused only for want of the node, if this machine has none.)
        let err = device_nodes(&[PathBuf::from("/dev/memory")], None).map(|_| ());
        assert!(err.is_err_and(|e| !e.to_string().contains("is given to no pod")));
    }

    /// A GPU share is a line of the cgroup's `dmem.max` per region, where the parent's cgroup
    /// gives its children the dmem controller.
    #[test]
    fn a_gpu_share_is_a_dmem_max_line() {
        let unit = Unit {
            dmem: vec![
                ("drm/0000:04:00.0/vram".into(), 1 << 28),
                ("nvidia/00000000:01:00.0/vidmem".into(), 1 << 30),
            ],
            ..Unit::default()
        };
        let unified = resources(&unit).unwrap().unified().clone().unwrap();
        assert_eq!(
            unified["dmem.max"],
            "drm/0000:04:00.0/vram 268435456\nnvidia/00000000:01:00.0/vidmem 1073741824"
        );
        assert!(resources(&Unit::default()).unwrap().unified().is_none());
        // (Files that cannot be written: as a cgroup's are when it is not ours to change.)
        let root = std::env::temp_dir().join(format!("kith-dmem-{}", std::process::id()));
        for (dir, has) in [("", "cpu memory dmem"), ("kith", "cpu dmem"), ("bare", "cpu memory")] {
            let file = root.join(dir).join("cgroup.subtree_control");
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, has).unwrap();
            fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o444)).unwrap();
        }
        assert!(hand_down_dmem(&root, "/kith"));
        assert!(!hand_down_dmem(&root, "/bare"));
        assert!(!hand_down_dmem(&root, "/none"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn spec_limits_and_namespaces() {
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let unit = |cpu| Unit {
            cpu_millis: cpu,
            memory_bytes: Some(1 << 20),
            ..Unit::default()
        };
        assert!(
            spec("a", &image, &unit(Some(0)), "/kith/a", Path::new("/b")).is_err(),
            "0 would mean unlimited"
        );
        assert!(spec("a", &image, &unit(Some(9)), "/kith/a", Path::new("/b")).is_err());
        let no_memory = Unit {
            memory_bytes: Some(0),
            ..Unit::default()
        };
        assert!(spec("a", &image, &no_memory, "/kith/a", Path::new("/b")).is_err());

        let made = spec(&"x".repeat(100), &image, &unit(Some(500)), "/kith/a", Path::new("/b")).unwrap();
        assert_eq!(made.hostname().as_ref().unwrap().len(), 63);
        // (The open-file limit: kithd's hard one, soft too, never the spec's 1024 and 1024: the init
        // holds kithd's descriptors through its setup, and `Entry` lowers the soft one to 1024 only
        // right before the program runs.)
        let (_, hard) = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE).unwrap();
        let cap = fs::read_to_string("/proc/sys/fs/nr_open")
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap();
        let process = made.process().as_ref().unwrap();
        let limits = process.rlimits().as_ref().unwrap();
        assert_eq!(limits.len(), 1);
        assert_eq!(
            (limits[0].soft(), limits[0].hard()),
            (hard.min(cap), hard.min(cap)),
            "a container's open-file limits"
        );
        let linux = made.linux().as_ref().unwrap();
        let namespaces = linux.namespaces().as_ref().unwrap();
        assert!(
            namespaces
                .iter()
                .all(|ns| ns.typ() != oci_spec::runtime::LinuxNamespaceType::Network)
        );
        let resources = linux.resources().as_ref().unwrap();
        assert_eq!(resources.cpu().as_ref().unwrap().quota(), Some(50_000));
        assert_eq!(resources.pids().as_ref().unwrap().limit(), MAX_PIDS);
        assert_eq!(resources.memory().as_ref().unwrap().limit(), Some(1 << 20));
        assert!(
            linux.devices().as_ref().is_none_or(Vec::is_empty),
            "no claim, no device"
        );
    }

    /// A container that may make user namespaces: the calls a sandbox makes go through its
    /// filter beside those it named, and its `/proc` hides nothing; any other keeps both.
    #[test]
    fn a_container_that_may_nest_has_the_calls_and_a_whole_proc() {
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            user: Some("1000".into()),
            ..Image::default()
        };
        let made = |unit: &Unit| spec("a", &image, unit, "/kith/a", Path::new("/b")).unwrap();
        let calls = |spec: &Spec| spec.annotations().as_ref().unwrap()[CALLS].clone();
        let plain = made(&Unit::default());
        let hidden = plain
            .linux()
            .as_ref()
            .unwrap()
            .masked_paths()
            .clone()
            .unwrap_or_default();
        assert!(hidden.iter().any(|path| path == "/proc/kcore"), "{hidden:?}");
        assert_eq!(calls(&plain), "");
        let nested = made(&Unit {
            nested: true,
            allow: vec!["ptrace".into()],
            ..Unit::default()
        });
        let linux = nested.linux().as_ref().unwrap();
        assert_eq!(linux.masked_paths().as_deref(), Some(&[][..]));
        assert_eq!(linux.readonly_paths().as_deref(), Some(&[][..]));
        assert_eq!(
            calls(&nested),
            "ptrace unshare setns clone clone3 mount umount2 pivot_root open_tree move_mount fsopen fsconfig fsmount fspick mount_setattr"
        );
        assert_eq!(nested.process().as_ref().unwrap().no_new_privileges(), Some(true));
    }

    /// A container the cgroup of which is delegated has `/sys/fs/cgroup` read-write; any other keeps it
    /// read-only, whatever else it asks (`nested` does not open it).
    #[test]
    fn delegated_cgroup_mounts_cgroup_rw() {
        use nix::unistd::{Gid, Uid};

        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            user: Some("1000".into()),
            ..Image::default()
        };
        // Construct the node-root case even on a rootless test runner. The container
        // still runs as uid 1000. A rootless daemon has a separate mount requirement.
        let make = |unit: &Unit, id| {
            spec_of(
                "a",
                &image,
                unit,
                "/kith/a",
                Path::new("/b"),
                Uid::from_raw(id),
                Gid::from_raw(id),
            )
        };
        let options = |unit: &Unit| {
            let made = make(unit, 0).unwrap();
            let all = made.mounts().clone().unwrap();
            let found = all.iter().filter(|m| m.destination() == Path::new("/sys/fs/cgroup"));
            let found = found.collect::<Vec<_>>();
            assert_eq!(found.len(), 1, "one cgroup mount");
            assert_eq!(found[0].typ().as_deref(), Some("cgroup"));
            found[0].options().clone().unwrap()
        };
        let plain = options(&Unit::default());
        assert!(plain.iter().any(|o| o == "ro"), "{plain:?}");
        let nested = options(&Unit {
            nested: true,
            ..Unit::default()
        });
        assert!(nested.iter().any(|o| o == "ro"), "{nested:?}");
        let asks = Unit {
            delegated_cgroup: true,
            ..Unit::default()
        };
        let delegated = options(&asks);
        assert!(!delegated.iter().any(|o| o == "ro"), "{delegated:?}");
        assert!(delegated.iter().any(|o| o == "rw"), "{delegated:?}");
        // The rest of its options stay as they were.
        assert!(delegated.iter().any(|o| o == "nosuid") && delegated.iter().any(|o| o == "nodev"));
        if nsdelegate_here() {
            make(&asks, 1000).unwrap();
        } else {
            let why = make(&asks, 1000).unwrap_err();
            assert!(why.to_string().contains("nsdelegate"), "{why}");
        }
    }

    /// What `create` hands the cgroup to: the container's user shifted by its range, only for a
    /// unit that asks, only where kithd is root (and so, with a range, never as a root of the node's).
    #[test]
    fn delegation_names_the_owners_create_hands_to() {
        let asks = Unit {
            delegated_cgroup: true,
            ..Unit::default()
        };
        assert_eq!(
            delegation(&asks, true, Some((1000, 100)), Some(65536)),
            Some((66536, 65636))
        );
        assert_eq!(delegation(&asks, true, Some((1000, 100)), None), Some((1000, 100)));
        assert_eq!(delegation(&asks, false, Some((1000, 100)), None), None);
        assert_eq!(delegation(&asks, true, None, None), None);
        assert_eq!(delegation(&Unit::default(), true, Some((1000, 100)), None), None);
    }

    /// The directory of the container's cgroup and the three files that move a process into it,
    /// make a child of it and move threads, are the container's user's; nothing else of it is.
    #[test]
    fn delegate_hands_the_files() {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-delegate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let files = ["cgroup.procs", "cgroup.subtree_control", "cgroup.threads", "memory.max"];
        for file in files.into_iter().chain(["cgroup.max.descendants", "cgroup.max.depth"]) {
            fs::write(dir.join(file), "").unwrap();
        }
        delegate(&dir, Some((uid, other))).unwrap();
        let group = |name: &str| fs::metadata(dir.join(name)).unwrap().gid();
        assert_eq!(fs::metadata(&dir).unwrap().gid(), other);
        for file in ["cgroup.procs", "cgroup.subtree_control", "cgroup.threads"] {
            assert_eq!(group(file), other, "{file}");
        }
        // Its limits stay the node's: the user may not raise them, nor the caps on its cgroups.
        for file in ["memory.max", "cgroup.max.descendants", "cgroup.max.depth"] {
            assert_eq!(group(file), gid, "{file}");
        }
        assert_eq!(fs::read_to_string(dir.join("cgroup.max.descendants")).unwrap(), "64");
        assert_eq!(fs::read_to_string(dir.join("cgroup.max.depth")).unwrap(), "8");
        // A cgroup that has no such file is not delegated, and says which.
        fs::remove_file(dir.join("cgroup.threads")).unwrap();
        let said = delegate(&dir, Some((uid, other))).unwrap_err().to_string();
        assert!(said.contains("cgroup.threads"), "{said}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A kithd at the root of its delegated namespace moves its processes into a child cgroup and
    /// enables the root's controllers; where it is not that root, the root has no processes, or the
    /// root is not writable to it, nothing is made (T-1352). A plain directory stands for the
    /// cgroup, so the last write of each file shows: the order is the code's (the VM row shows the kernel's).
    #[test]
    fn delegated_root_moves_its_processes_then_enables_controllers() {
        let root = std::env::temp_dir().join(format!("kith-leave-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // (A namespace's root is a cgroup of its own: it has `cgroup.events`, which the real root lacks.)
        let fresh = |procs: &str| {
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("cgroup.procs"), procs).unwrap();
            fs::write(root.join("cgroup.events"), "populated 1\n").unwrap();
            fs::write(root.join("cgroup.controllers"), "cpu memory io").unwrap();
            fs::write(root.join("cgroup.subtree_control"), "").unwrap();
        };
        let namespace_root = "0::/\n";
        fresh("100\n200\n");
        assert!(leave_delegated_root(&root, namespace_root).unwrap());
        assert_eq!(fs::read_to_string(root.join("kithd/cgroup.procs")).unwrap(), "200");
        assert_eq!(fs::read_to_string(root.join("cgroup.subtree_control")).unwrap(), "+io");
        // Not the namespace's root: its own cgroup is a child of it, so nothing is moved.
        fresh("100\n");
        assert!(!leave_delegated_root(&root, "0::/kith/a\n").unwrap());
        assert!(!root.join("kithd").exists());
        // Nothing to move: no processes in the root.
        fresh("");
        assert!(!leave_delegated_root(&root, namespace_root).unwrap());
        assert!(!root.join("kithd").exists());
        assert_eq!(fs::read_to_string(root.join("cgroup.subtree_control")).unwrap(), "");
        let _ = fs::remove_dir_all(&root);
    }

    /// The two steps of T-1352 in their order: the move, and then `/kithd` is the cgroup the process is
    /// in, which `cgroup_parent` must take as the namespace's root (not refuse) where its root is writable.
    #[test]
    fn cgroup_parent_after_the_move_is_the_namespace_root() {
        let root = std::env::temp_dir().join(format!("kith-after-move-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("cgroup.procs"), "100\n").unwrap();
        fs::write(root.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(root.join("cgroup.controllers"), "cpu memory").unwrap();
        fs::write(root.join("cgroup.subtree_control"), "").unwrap();
        assert!(leave_delegated_root(&root, "0::/\n").unwrap());
        let after = "0::/kithd\n";
        assert_eq!(parent_of_own(after, true).unwrap(), "");
        assert!(
            parent_of_own(after, false).is_err(),
            "without a writable root it is still refused"
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// The real root cgroup of a machine has no `cgroup.events`, and a kithd there (no systemd, or
    /// process 1 itself) moves nothing and makes nothing: it is not a namespace's root (T-1352 review).
    #[test]
    fn leave_does_nothing_in_the_real_root_cgroup() {
        let root = std::env::temp_dir().join(format!("kith-real-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("cgroup.procs"), "1\n2\n100\n").unwrap();
        fs::write(root.join("cgroup.controllers"), "cpu memory").unwrap();
        fs::write(root.join("cgroup.subtree_control"), "").unwrap();
        assert!(!leave_delegated_root(&root, "0::/\n").unwrap());
        assert!(!root.join("kithd").exists(), "nothing is made");
        assert_eq!(
            fs::read_to_string(root.join("cgroup.procs")).unwrap(),
            "1\n2\n100\n",
            "nothing is moved"
        );
        assert_eq!(fs::read_to_string(root.join("cgroup.subtree_control")).unwrap(), "");
        let _ = fs::remove_dir_all(&root);
    }

    /// A process that exits as it is moved (ESRCH) is passed over; the others still move, and the
    /// controllers are enabled all the same (T-1352 review).
    #[test]
    fn leave_passes_over_a_process_that_exits_as_it_is_moved() {
        let root = std::env::temp_dir().join(format!("kith-esrch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("cgroup.procs"), "100\n200\n").unwrap();
        fs::write(root.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(root.join("cgroup.controllers"), "cpu memory").unwrap();
        fs::write(root.join("cgroup.subtree_control"), "").unwrap();
        let mut moved = Vec::new();
        let done = leave_with(
            &root,
            "0::/\n",
            |child, pid| {
                if pid == "100" {
                    return Err(io::Error::from_raw_os_error(nix::libc::ESRCH));
                }
                moved.push(pid.to_string());
                fs::write(child, pid)
            },
            |control, controller| fs::write(control, format!("+{controller}")),
        )
        .unwrap();
        assert!(done);
        assert_eq!(moved, ["200"]);
        assert_eq!(
            fs::read_to_string(root.join("cgroup.subtree_control")).unwrap(),
            "+memory"
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// A controller the root refuses to enable does not keep the ones after it off: each is tried, and
    /// the refusal is what is returned (K-23 review, the `?` on the first write stopped the rest).
    #[test]
    fn leave_tries_every_controller_when_the_root_refuses_one() {
        let root = std::env::temp_dir().join(format!("kith-ctl-refused-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("cgroup.procs"), "100\n").unwrap();
        fs::write(root.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(root.join("cgroup.controllers"), "cpu memory pids").unwrap();
        fs::write(root.join("cgroup.subtree_control"), "").unwrap();
        let procs = root.join("cgroup.procs");
        let mut tried = Vec::new();
        let result = leave_with(
            &root,
            "0::/\n",
            |_, _| {
                fs::write(&procs, "").unwrap(); // (the kernel takes a moved pid out of the root)
                Ok(())
            },
            |_, controller| {
                tried.push(controller.to_string());
                if controller == "cpu" {
                    return Err(io::Error::from_raw_os_error(nix::libc::EBUSY));
                }
                Ok(())
            },
        );
        assert_eq!(tried, ["cpu", "memory", "pids"]);
        let text = result.unwrap_err().to_string();
        assert!(text.contains("+cpu"), "{text}");
        let _ = fs::remove_dir_all(&root);
    }

    /// A session owns its child both before and after delegation.
    #[test]
    fn entry_joins_a_child_with_or_without_enabled_controllers() {
        let dir = std::env::temp_dir().join(format!("kith-entry-cg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(
            entry_cgroup(&dir).unwrap().is_none(),
            "no subtree_control: nothing to join below"
        );
        fs::write(dir.join("cgroup.subtree_control"), "").unwrap();
        let child = entry_cgroup(&dir)
            .unwrap()
            .expect("an exec session needs its own cgroup even with no controllers");
        let stale = dir.join("entry-0-0");
        fs::create_dir(&stale).unwrap();
        let next = entry_cgroup(&dir).unwrap().unwrap();
        assert!(child.path().is_dir(), "an active entry must survive a sweep");
        assert!(
            !stale.exists(),
            "empty leftovers count against the cap even without controllers"
        );
        drop(next);
        drop(child);
        fs::write(dir.join("cgroup.subtree_control"), "+memory\n").unwrap();
        let entry = entry_cgroup(&dir).unwrap().expect("a child is made");
        let child = entry.path().to_path_buf();
        assert!(child.is_dir() && child.starts_with(&dir));
        drop(entry);
        assert!(!child.exists(), "the child goes when the entry ends");
        let _ = fs::remove_dir_all(&dir);
    }

    /// An entry that ended while a process was still in its child left that child behind. The next entry
    /// removes such a leftover once it is empty; one the kernel refuses (a file stands in for a populated
    /// cgroup's refused rmdir) stays until it is. A held entry is never removed by another entry's sweep.
    /// Left alone, leftovers count against the container's 64-descendant cap for good (K-23 review).
    #[test]
    fn entry_sweeps_the_leftovers_of_ended_entries_it_can() {
        let dir = std::env::temp_dir().join(format!("kith-entry-left-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup.subtree_control"), "+memory\n").unwrap();
        fs::create_dir(dir.join("entry-1-0")).unwrap();
        fs::create_dir(dir.join("entry-1-1")).unwrap();
        fs::write(dir.join("entry-1-1").join("cgroup.procs"), "").unwrap();
        fs::create_dir(dir.join("other")).unwrap();
        let first = entry_cgroup(&dir).unwrap().expect("a child is made");
        assert!(!dir.join("entry-1-0").exists(), "an empty leftover is removed");
        assert!(
            dir.join("entry-1-1").exists(),
            "a leftover that is still populated stays"
        );
        assert!(dir.join("other").exists(), "only entry-* children are swept");
        let second = entry_cgroup(&dir).unwrap().expect("a child is made");
        assert!(first.path().exists(), "a held entry is not swept by another entry");
        fs::remove_file(dir.join("entry-1-1").join("cgroup.procs")).unwrap();
        let third = entry_cgroup(&dir).unwrap().expect("a child is made");
        assert!(
            !dir.join("entry-1-1").exists(),
            "a leftover that is empty now goes at the next entry"
        );
        let (held, gone) = (second.path().to_path_buf(), third.path().to_path_buf());
        drop((first, second, third));
        assert!(!held.exists() && !gone.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Entering a container whose cgroup has controllers enabled for its children works: as a nested
    /// kithd leaves it (T-1352), its init is in a child, and the entry joins a child of its own (the
    /// kernel refuses a process in the container's cgroup then, EBUSY).
    #[test]
    fn enter_works_after_the_containers_cgroup_enables_controllers() {
        if !delegated_or_skip() {
            return;
        }
        let root = std::env::temp_dir().join(format!("kith-enter-ctl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        host_rootfs(&root.join("rootfs"), &["sleep", "true"]);
        let image = Image {
            rootfs: root.join("rootfs"),
            entrypoint: vec!["/bin/sleep".into(), "300".into()],
            ..Image::default()
        };
        let (out, err) = (
            File::create(root.join("out")).unwrap(),
            File::create(root.join("err")).unwrap(),
        );
        let mut handle = match runtime.create("enter2", &image, &Unit::default(), out, err) {
            Err(e) if cgroup_skip(&e.to_string()).is_some() => {
                let _ = fs::remove_dir_all(&root);
                return report_skip(&cgroup_skip(&e.to_string()).unwrap());
            }
            made => made.unwrap(),
        };
        handle.start().unwrap();
        let cgroup = handle.cgroup.clone();
        let controllers = fs::read_to_string(cgroup.join("cgroup.controllers")).unwrap_or_default();
        if controllers.trim().is_empty() {
            report_skip("skipped: the container's cgroup has no controllers to enable");
        } else {
            fs::create_dir(cgroup.join("inner")).unwrap();
            fs::write(cgroup.join("inner/cgroup.procs"), handle.pid().to_string()).unwrap();
            for controller in controllers.split_whitespace() {
                fs::write(cgroup.join("cgroup.subtree_control"), format!("+{controller}")).unwrap();
            }
            let entered = enter(&root.join("runtime"), "enter2", &["/bin/true".into()])
                .expect("an entry once the cgroup enables controllers");
            assert_eq!(entered.wait().unwrap(), 0);
        }
        let _ = handle.kill();
        let _ = handle.delete();
        let _ = fs::remove_dir_all(&root);
    }

    /// A delegated cgroup is ended before its children are pruned: its `cgroup.kill` covers them, and
    /// a cgroup that stays populated keeps its children, which are pruned only once it is empty.
    #[test]
    fn end_subtree_kills_then_prunes_only_an_empty_cgroup() {
        let dir = std::env::temp_dir().join(format!("kith-end-subtree-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tenant")).unwrap();
        fs::write(dir.join("cgroup.events"), "populated 0\n").unwrap();
        fs::write(dir.join("cgroup.kill"), "").unwrap();
        assert!(end_subtree(&dir));
        assert_eq!(
            fs::read_to_string(dir.join("cgroup.kill")).unwrap(),
            "1",
            "the kill is written first"
        );
        assert!(!dir.join("tenant").exists(), "pruned once empty");
        fs::create_dir_all(dir.join("kept")).unwrap();
        fs::write(dir.join("cgroup.events"), "populated 1\n").unwrap();
        assert!(!end_subtree(&dir), "still populated: not pruned");
        assert!(dir.join("kept").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A rootless kithd has no owner to give a container's cgroup to, but writes the caps on its
    /// descendants and depth all the same.
    #[test]
    fn delegate_without_an_owner_writes_the_caps() {
        let dir = std::env::temp_dir().join(format!("kith-caps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup.max.descendants"), "").unwrap();
        fs::write(dir.join("cgroup.max.depth"), "").unwrap();
        delegate(&dir, None).unwrap();
        assert_eq!(fs::read_to_string(dir.join("cgroup.max.descendants")).unwrap(), "64");
        assert_eq!(fs::read_to_string(dir.join("cgroup.max.depth")).unwrap(), "8");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Only the cgroup2 mount's own options say `nsdelegate` (the kernel then keeps the limits from a
    /// delegated container's own files); another filesystem with that word does not.
    #[test]
    fn nsdelegate_is_read_from_the_cgroup2_mount() {
        let with =
            "36 25 0:31 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot\n";
        let without = "36 25 0:31 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw,memory_recursiveprot\n";
        let v1 = "37 25 0:32 / /sys/fs/cgroup/memory rw shared:5 - cgroup cgroup rw,nsdelegate\n";
        assert!(mounts_nsdelegate(with));
        assert!(!mounts_nsdelegate(without));
        assert!(!mounts_nsdelegate(v1));
        assert!(!mounts_nsdelegate(""));
    }

    #[test]
    fn a_device_is_in_the_spec_and_in_the_cgroups_allow_list() {
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let with = |path: &str| Unit {
            devices: vec![path.into()],
            ..Unit::default()
        };
        // /dev/null is the character device 1:3.
        let made = spec("a", &image, &with("/dev/null"), "/kith/a", Path::new("/b")).unwrap();
        let linux = made.linux().as_ref().unwrap();
        let [node] = &linux.devices().as_ref().unwrap()[..] else {
            panic!("one device node")
        };
        assert_eq!(node.path(), Path::new("/dev/null"));
        assert_eq!(node.typ(), oci_spec::runtime::LinuxDeviceType::C);
        assert_eq!((node.major(), node.minor()), (1, 3));
        let allowed = linux.resources().as_ref().unwrap().devices().clone().unwrap();
        let rule = allowed.last().expect("an allow rule");
        assert_eq!(
            (rule.allow(), rule.access().as_deref(), rule.major(), rule.minor()),
            (true, Some("rw"), Some(1), Some(3))
        );
        assert_eq!(rule.typ(), Some(oci_spec::runtime::LinuxDeviceType::C));
        assert!(plugged(Path::new("/dev/input/event7")) && !plugged(Path::new("/dev/dri/card0")));
        // One plugged in later is a node and a rule more. Taken away, it goes by the node's
        // own name for it: what the container has made of its `/dev` since is not asked.
        let mut later = made.clone();
        let has = |rules: &[LinuxDeviceCgroup], major, minor| {
            let is = |rule: &LinuxDeviceCgroup| (rule.major(), rule.minor()) == (Some(major), Some(minor));
            rules.iter().any(is)
        };
        let pad = Path::new("/dev/input/event5");
        let with_pad = regrant(&mut later, pad, Some(nix::sys::stat::makedev(13, 69))).unwrap();
        assert_eq!(with_pad.len(), allowed.len() + 1);
        assert!(has(&with_pad, 13, 69) && has(&with_pad, 1, 3));
        assert_eq!(super::allowed(&later), with_pad);
        assert_eq!(later.linux().as_ref().unwrap().devices().as_ref().unwrap().len(), 2);
        let without = regrant(&mut later, pad, None).unwrap();
        assert!(!has(&without, 13, 69) && has(&without, 1, 3));
        assert_eq!((&without, super::allowed(&later)), (&allowed, allowed.clone()));
        // One it never had: nothing is taken.
        assert_eq!(
            regrant(&mut later, Path::new("/dev/input/event9"), None).unwrap(),
            allowed
        );
        // Missing, or not a device node: the unit is not created, and the reason says which.
        let missing = spec(
            "a",
            &image,
            &with("/dev/kith-no-such-device"),
            "/kith/a",
            Path::new("/b"),
        )
        .unwrap_err();
        assert!(missing.to_string().contains("/dev/kith-no-such-device"), "{missing}");
        let file = spec("a", &image, &with("/etc"), "/kith/a", Path::new("/b"));
        assert!(file.unwrap_err().to_string().contains("not a device node"));
        for out in ["/dev/../dev/null", "/dev/fd", "/dev/shm"] {
            let refused = spec("a", &image, &with(out), "/kith/a", Path::new("/b"))
                .unwrap_err()
                .to_string();
            assert!(refused.contains("device node"), "{out}: {refused}");
        }
    }

    #[test]
    fn a_guarantee_and_a_cpu_limit_are_written_to_the_cgroup_and_a_refused_file_is_said() {
        let cgroup = std::env::temp_dir().join(format!("kith-tune-guarantee-{}", std::process::id()));
        fs::create_dir_all(&cgroup).unwrap();
        let read = |file: &str| fs::read_to_string(cgroup.join(file)).unwrap();
        assert!(tune(&cgroup, Some(4 << 30), None, None).is_empty());
        assert_eq!(read("memory.min"), "4294967296");
        assert_eq!(
            (read("cpu.weight"), read("io.weight")),
            ("10000".into(), "default 10000".into())
        );
        assert_eq!(read("cpu.max"), "max 100000");
        // Held back to a twentieth of a CPU, with no guarantee: the defaults, and the limit.
        assert!(tune(&cgroup, None, Some(50), None).is_empty());
        assert_eq!((read("memory.min"), read("cpu.weight")), ("0".into(), "100".into()));
        assert_eq!(read("cpu.max"), "5000 100000");
        // A file the kernel will not take (here: a directory in its place) is named; the others are written.
        fs::remove_file(cgroup.join("io.weight")).unwrap();
        fs::create_dir(cgroup.join("io.weight")).unwrap();
        let said = tune(&cgroup, Some(1), Some(500), None);
        assert!(said.len() == 1 && said[0].starts_with("io.weight"), "{said:?}");
        assert_eq!(
            (read("memory.min"), read("cpu.max")),
            ("1".into(), "50000 100000".into())
        );
        let _ = fs::remove_dir_all(cgroup);
    }

    #[test]
    fn idle_class_writes_cpu_idle_the_lowest_io_weight_and_memory_high() {
        let cgroup = std::env::temp_dir().join(format!("kith-tune-idle-{}", std::process::id()));
        fs::create_dir_all(&cgroup).unwrap();
        let read = |file: &str| fs::read_to_string(cgroup.join(file)).unwrap();
        // A normal unit's files are as they were: nothing of the idle class is written.
        assert!(tune(&cgroup, None, None, None).is_empty());
        for file in ["cpu.idle", "memory.high"] {
            assert!(!cgroup.join(file).exists(), "{file} written for a normal unit");
        }
        assert_eq!(read("io.weight"), "default 100");
        // An idle group refuses every write of cpu.weight (EINVAL), so an idle unit is never written it.
        fs::remove_file(cgroup.join("cpu.weight")).unwrap();
        // Idle, with a memory amount: reclaimed from at that amount.
        assert!(
            tune(
                &cgroup,
                None,
                None,
                Some(Idle {
                    memory_high: Some(64 << 20)
                })
            )
            .is_empty()
        );
        assert_eq!(
            (read("cpu.idle"), read("io.weight"), read("memory.high")),
            ("1".into(), "default 1".into(), "67108864".into())
        );
        // Idle with none: no memory.high is written (the one from before stays as it was).
        fs::remove_file(cgroup.join("memory.high")).unwrap();
        assert!(tune(&cgroup, None, None, Some(Idle { memory_high: None })).is_empty());
        assert!(!cgroup.join("memory.high").exists());
        assert_eq!((read("cpu.idle"), read("io.weight")), ("1".into(), "default 1".into()));
        // Tuned again (a seat's change): still no cpu.weight.
        assert!(tune(&cgroup, Some(1 << 20), Some(500), Some(Idle { memory_high: None })).is_empty());
        assert!(!cgroup.join("cpu.weight").exists());
        let _ = fs::remove_dir_all(cgroup);
    }

    fn mounted(mounts: Vec<Mount>) -> std::result::Result<Spec, Box<dyn std::error::Error>> {
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        spec(
            "a",
            &image,
            &Unit {
                mounts,
                ..Unit::default()
            },
            "/kith/a",
            Path::new("/b"),
        )
    }

    fn bind(host: &str, at: &str, read_only: bool) -> Mount {
        Mount {
            host: host.into(),
            container: at.into(),
            read_only,
            give: false,
            private: false,
            part: None,
            held: None,
        }
    }

    /// What the README says every container gets is what the spec says, with nothing asked
    /// for: where kithd is root, and where it is a user.
    #[test]
    fn hardened_is_what_a_plain_unit_gets() {
        use nix::unistd::{Gid, Uid};
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let asked = Unit {
            user: Some(0),
            ..Unit::default()
        };
        let sets = |process: &oci_spec::runtime::Process| {
            let caps = process.capabilities().clone().unwrap();
            let sorted = |set: &Option<HashSet<Capability>>| {
                let mut names: Vec<String> = set.iter().flatten().map(|cap| format!("{cap:?}")).collect();
                names.sort();
                names.join(" ")
            };
            [
                caps.bounding(),
                caps.effective(),
                caps.permitted(),
                caps.inheritable(),
                caps.ambient(),
            ]
            .map(sorted)
        };
        let becomes = |made: &Spec| {
            made.annotations()
                .as_ref()
                .and_then(|notes| notes.get(BECOMES).cloned())
        };
        for (root, kithd) in [(true, 0), (false, 1000)] {
            let (uid, gid) = (Uid::from_raw(kithd), Gid::from_raw(kithd));
            let made = spec_of("a", &image, &Unit::default(), "/kith/a", Path::new("/b"), uid, gid).unwrap();
            let process = made.process().as_ref().unwrap();
            assert_eq!(process.no_new_privileges(), Some(true));
            assert_eq!(made.root().as_ref().unwrap().readonly(), Some(true));
            assert_eq!(made.annotations().as_ref().unwrap()[CALLS], "", "the whole filter");
            let user = process.user();
            if root {
                // That user of the node, in no group of kithd's, with the one capability
                // that outlives its start: the one for ports under 1024.
                assert_eq!((user.uid(), user.gid(), becomes(&made)), (NOBODY, NOBODY, None));
                assert_eq!(user.additional_gids(), &Some(vec![NOBODY]));
                assert_eq!(sets(process), ["NetBindService"; 5]);
            } else {
                // The namespace's one user until `Entry` makes it nobody; what it holds
                // meanwhile is for that step, and is not passed on to a program.
                assert_eq!((user.uid(), becomes(&made)), (0, Some(format!("{NOBODY}:{NOBODY}"))));
                assert_eq!(sets(process), ["Setfcap", "Setfcap", "Setfcap", "", ""]);
            }
            // Root when the template says so, and only then: it keeps what a container is given.
            let made = spec_of("a", &image, &asked, "/kith/a", Path::new("/b"), uid, gid).unwrap();
            let process = made.process().as_ref().unwrap();
            assert_eq!((process.user().uid(), process.no_new_privileges()), (0, Some(true)));
            assert_eq!(becomes(&made), None, "no second namespace for root");
            assert_eq!(sets(process)[0], "AuditWrite Kill NetBindService");
        }
        // What it is told to start without is in none of its sets; what makes the
        // namespace of a user who is not root is not its to drop, and is not passed on.
        let (root, user) = (Uid::from_raw(0), Uid::from_raw(1000));
        let dropping = |unit: &Unit, drop: &[&str], uid: Uid| {
            let drop = drop.iter().map(|name| name.to_string()).collect();
            let unit = Unit { drop, ..unit.clone() };
            let made = spec_of(
                "a",
                &image,
                &unit,
                "/kith/a",
                Path::new("/b"),
                uid,
                Gid::from_raw(uid.as_raw()),
            );
            sets(made.unwrap().process().as_ref().unwrap())
        };
        assert_eq!(
            dropping(&asked, &["KILL", "SYS_ADMIN"], root)[..3],
            ["AuditWrite NetBindService"; 3]
        );
        assert_eq!(dropping(&asked, &["all"], root), [""; 5]);
        assert_eq!(dropping(&asked, &["all"], user), [""; 5]);
        assert_eq!(dropping(&Unit::default(), &["NET_BIND_SERVICE"], root), [""; 5]);
        assert_eq!(dropping(&Unit::default(), &["all"], user)[0], "Setfcap");
        let pod = Unit {
            as_image: true,
            ..Unit::default()
        };
        let left = dropping(&pod, &["NET_RAW", "MKNOD"], root);
        assert!(
            left[0].contains("Chown") && !left[0].contains("NetRaw") && !left[0].contains("Mknod"),
            "{left:?}"
        );
        // And a container that would be root is not made where it is told not to be one.
        for (unit, is_root) in [(&asked, true), (&pod, true), (&Unit::default(), false)] {
            let unit = Unit {
                non_root: true,
                ..unit.clone()
            };
            let made = spec_of("a", &image, &unit, "/kith/a", Path::new("/b"), root, Gid::from_raw(0));
            assert_eq!(made.is_err(), is_root);
            assert!(made.err().is_none_or(|e| e.to_string().starts_with("runAsNonRoot")));
        }
        // And where the node takes no root of its own: root is refused only where it would
        // be the node's (kithd is root and the container has no range of its own).
        let nobody = Uid::from_raw(1000);
        for (kithd, shift, refused) in [(root, None, true), (root, Some(100_000), false), (nobody, None, false)] {
            let unit = Unit {
                no_node_root: true,
                ..pod.clone()
            };
            let made = spec_shifted(
                "a",
                &image,
                &unit,
                "/kith/a",
                Path::new("/b"),
                (kithd, Gid::from_raw(0)),
                shift,
            );
            assert_eq!(made.is_err(), refused, "{kithd} {shift:?}");
            assert!(made.err().is_none_or(|e| e.to_string().contains(NODE_ROOT)));
        }
        let user = Unit {
            no_node_root: true,
            ..Unit::default()
        };
        assert!(spec_of("a", &image, &user, "/kith/a", Path::new("/b"), root, Gid::from_raw(0)).is_ok());
        // Nor of root's group: a pod takes its image's `1001:0` as it is, and with the node's
        // users that is the node's group 0. With a range of its own, or told who to be, it is made.
        let grouped = Image {
            user: Some("1001:0".into()),
            ..image.clone()
        };
        let unit = Unit {
            no_node_root: true,
            user: None,
            ..pod.clone()
        };
        let made = |unit: &Unit, shift| {
            spec_shifted(
                "a",
                &grouped,
                unit,
                "/kith/a",
                Path::new("/b"),
                (root, Gid::from_raw(0)),
                shift,
            )
        };
        let refused = made(&unit, None).unwrap_err().to_string();
        assert!(
            refused.contains(NODE_ROOT) && refused.contains("its group is root's"),
            "{refused}"
        );
        assert!(made(&unit, Some(100_000)).is_ok());
        let told = Unit {
            user: Some(1001),
            ..unit.clone()
        };
        assert!(made(&told, None).is_ok());
        // No filter, or some of it, only as the unit says.
        let (uid, gid) = (Uid::from_raw(0), Gid::from_raw(0));
        let unit = Unit {
            unconfined: true,
            ..Unit::default()
        };
        let made = spec_of("a", &image, &unit, "/kith/a", Path::new("/b"), uid, gid).unwrap();
        assert_eq!(made.annotations().as_ref().unwrap()[CALLS], UNCONFINED);
        let unit = Unit {
            allow: vec!["ptrace".into(), "unshare".into()],
            ..Unit::default()
        };
        let made = spec_of("a", &image, &unit, "/kith/a", Path::new("/b"), uid, gid).unwrap();
        assert_eq!(made.annotations().as_ref().unwrap()[CALLS], "ptrace unshare");
        let unit = Unit {
            allow: vec![UNCONFINED.into()],
            ..Unit::default()
        };
        let said = spec_of("a", &image, &unit, "/kith/a", Path::new("/b"), uid, gid)
            .unwrap_err()
            .to_string();
        assert!(said.contains("`unconfined` is not a call the filter refuses"), "{said}");
    }

    /// A volume is given whole, and nothing a link in it names is: not a file outside, not
    /// what is under a directory outside. (Run as a user with a second group: only root
    /// can give files to another user, and a group of one's own is what a test can give.)
    #[test]
    fn hardened_volume_is_given_whole_and_no_link_is_followed() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let (uid, gid) = (nix::unistd::getuid().as_raw(), nix::unistd::getgid().as_raw());
        let groups = nix::unistd::getgroups().unwrap();
        let Some(other) = groups.iter().map(|group| group.as_raw()).find(|group| *group != gid) else {
            return eprintln!("skipped: this user has one group, so nothing can be given");
        };
        let dir = std::env::temp_dir().join(format!("kith-give-{}", std::process::id()));
        let (volume, outside) = (dir.join("volume"), dir.join("outside"));
        fs::create_dir_all(volume.join("a/b")).unwrap();
        fs::create_dir_all(outside.join("deep")).unwrap();
        for file in ["volume/top", "volume/a/b/file", "outside/file", "outside/deep/file"] {
            fs::write(dir.join(file), "x").unwrap();
        }
        symlink(outside.join("file"), volume.join("a/to-file")).unwrap();
        symlink(&outside, volume.join("a/to-dir")).unwrap();
        let group = |path: &str| fs::symlink_metadata(dir.join(path)).unwrap().gid();

        give_path(&volume, "", uid, other).unwrap();
        for given in [
            "volume",
            "volume/top",
            "volume/a",
            "volume/a/b",
            "volume/a/b/file",
            "volume/a/to-file",
        ] {
            assert_eq!(group(given), other, "{given}");
        }
        for kept in ["outside", "outside/file", "outside/deep", "outside/deep/file"] {
            assert_eq!(group(kept), gid, "{kept}");
        }
        // Theirs already: nothing is walked (what is under it is as it was left).
        nix::unistd::chown(&volume.join("a/b/file"), None, Some(gid.into())).unwrap();
        give_path(&volume, "", uid, other).unwrap();
        assert_eq!(group("volume/a/b/file"), gid);
        // A volume that is itself a link is not a volume.
        assert!(give_path(&volume.join("a/to-dir"), "", uid, other).is_err());
        assert_eq!(group("outside"), gid);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A volume held open, as the controller makes one: `host` names it in a message only.
    fn held_mount(dir: &Path, at: &str, path_only: bool) -> Mount {
        let file = match path_only {
            true => kith_dm_sys::open_path(dir, nix::libc::O_DIRECTORY).unwrap(),
            false => fs::File::open(dir).unwrap().into(),
        };
        Mount {
            give: true,
            private: false,
            held: Some(Held::new(file)),
            ..bind(dir.to_str().unwrap(), at, false)
        }
    }

    /// A second group of this user, to give files to (only root can give them to another user);
    /// `None`, with a line, for a user with one.
    fn second_group() -> Option<(u32, u32, u32)> {
        let (uid, gid) = (nix::unistd::getuid().as_raw(), nix::unistd::getgid().as_raw());
        let other = nix::unistd::getgroups()
            .unwrap()
            .iter()
            .map(|g| g.as_raw())
            .find(|g| *g != gid);
        if other.is_none() {
            report_skip("skipped: this user has one group, so nothing can be given");
        }
        other.map(|other| (uid, gid, other))
    }

    /// A volume that is held is given from its descriptor, whatever its path became: a link
    /// put there after it was opened, even to a directory of the node's, is given nothing, nor
    /// is what is below it.
    #[test]
    fn held_volume_swapped_for_a_symlink_is_given_as_opened() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-held-swap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (volume, outside, moved) = (dir.join("volume"), dir.join("outside"), dir.join("moved"));
        fs::create_dir_all(volume.join("sub")).unwrap();
        fs::create_dir_all(outside.join("sub")).unwrap();
        for file in ["volume/sub/f", "outside/f", "outside/sub/f"] {
            fs::write(dir.join(file), "x").unwrap();
        }
        for path_only in [false, true] {
            let mount = held_mount(&volume, "/data", path_only);
            // The swap, after the descriptor was taken and before the use.
            fs::rename(&volume, &moved).unwrap();
            symlink(&outside, &volume).unwrap();

            give_volume(&mount, "", uid, other).unwrap();
            let group = |path: &str| fs::symlink_metadata(dir.join(path)).unwrap().gid();
            for given in ["moved", "moved/sub", "moved/sub/f"] {
                assert_eq!(group(given), other, "{given} (path only: {path_only})");
            }
            for kept in ["outside", "outside/f", "outside/sub", "outside/sub/f"] {
                assert_eq!(group(kept), gid, "{kept} (path only: {path_only})");
            }
            // And what a unit's own questions of it are asked of it, not of the link.
            assert_eq!(
                mount.source().metadata().unwrap().ino(),
                fs::metadata(&moved).unwrap().ino()
            );

            fs::remove_file(&volume).unwrap();
            fs::rename(&moved, &volume).unwrap();
            nix::unistd::chown(&volume, None, Some(gid.into())).unwrap();
            nix::unistd::chown(&volume.join("sub"), None, Some(gid.into())).unwrap();
            nix::unistd::chown(&volume.join("sub/f"), None, Some(gid.into())).unwrap();
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A program swapping the volume's directory for a link and back, over and over, while it is
    /// given: nothing of the directory it is swapped for is ever given.
    #[test]
    fn held_volume_swap_thread_never_reaches_what_it_is_swapped_for() {
        use std::os::unix::fs::{MetadataExt, symlink};
        use std::sync::atomic::AtomicBool;
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-held-thread-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (volume, outside, moved) = (dir.join("volume"), dir.join("outside"), dir.join("moved"));
        fs::create_dir_all(&volume).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("f"), "x").unwrap();
        fs::write(volume.join("f"), "x").unwrap();
        let mount = held_mount(&volume, "/data", false);
        // The held directory is moved off its name once, and the name is a link and a
        // directory in turn (made in a hurry, as a program would).
        fs::rename(&volume, &moved).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let _ = symlink(&outside, &volume);
                    let _ = fs::remove_file(&volume);
                    let _ = fs::create_dir(&volume);
                    let _ = fs::remove_dir(&volume);
                }
            });
            for round in 0..200 {
                // (Given back to the group it had, then given again.)
                nix::unistd::chown(&moved, None, Some(gid.into())).unwrap();
                nix::unistd::chown(&moved.join("f"), None, Some(gid.into())).unwrap();
                give_volume(&mount, "", uid, other).unwrap();
                assert_eq!(fs::metadata(moved.join("f")).unwrap().gid(), other, "round {round}");
                for kept in [&outside, &outside.join("f")] {
                    assert_eq!(
                        fs::metadata(kept).unwrap().gid(),
                        gid,
                        "round {round}: {}",
                        kept.display()
                    );
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A held volume is bound from its own clone beneath `STAGE`, where kithd is root, whether or
    /// not it has a range of ids of its own; never by its path, which is what a program may have
    /// swapped. Where kithd is not root, no such clone can be made, and the path is the bind's.
    #[test]
    fn held_volume_is_bound_from_its_clone_and_never_its_path() {
        use nix::unistd::{Gid, Uid};
        let dir = std::env::temp_dir().join(format!("kith-held-bind-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let unit = Unit {
            mounts: vec![bind("/srv/plain", "/plain", false), held_mount(&dir, "/data", false)],
            ..Unit::default()
        };
        let source = |spec: &Spec, at: &str| {
            let mounts = spec.mounts().clone().unwrap();
            let found = mounts.iter().find(|m| m.destination() == Path::new(at)).unwrap();
            found.source().clone().unwrap()
        };
        let root = (Uid::from_raw(0), Gid::from_raw(0));
        let user = (Uid::from_raw(1000), Gid::from_raw(1000));
        for (ids, shift) in [(root, None), (root, Some(100_000)), (user, None)] {
            let made = spec_shifted("a", &image, &unit, "/kith/a", Path::new("/b"), ids, shift).unwrap();
            let (plain, data) = (source(&made, "/plain"), source(&made, "/data"));
            let staged = ids == root;
            assert_eq!(
                data,
                if staged {
                    Path::new(STAGE).join("v1")
                } else {
                    dir.clone()
                },
                "{ids:?} {shift:?}"
            );
            assert_eq!(
                plain,
                if shift.is_some() {
                    Path::new(STAGE).join("v0")
                } else {
                    PathBuf::from("/srv/plain")
                },
                "{ids:?} {shift:?}"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Where kithd is not root a held volume is bound by its path, so a path that is not the
    /// directory held is refused before the bind: a link put there, and the directory moved off.
    #[test]
    fn held_volume_by_path_is_refused_when_its_path_was_swapped() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("kith-held-still-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (volume, outside, moved) = (dir.join("volume"), dir.join("outside"), dir.join("moved"));
        fs::create_dir_all(&volume).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let unit = Unit {
            mounts: vec![bind("/srv/plain", "/plain", false), held_mount(&volume, "/data", false)],
            ..Unit::default()
        };
        still_held(&unit).unwrap();
        fs::rename(&volume, &moved).unwrap();
        symlink(&outside, &volume).unwrap();
        let said = still_held(&unit).unwrap_err().to_string();
        assert!(said.contains("no longer the directory"), "{said}");
        // A directory of the same name that is another one is no more the one held.
        fs::remove_file(&volume).unwrap();
        fs::create_dir(&volume).unwrap();
        assert!(still_held(&unit).is_err());
        // And nothing there at all.
        fs::remove_dir(&volume).unwrap();
        assert!(still_held(&unit).is_err());
        fs::rename(&moved, &volume).unwrap();
        still_held(&unit).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A create by a kithd that is not root, of a unit whose held volume's path was swapped for a
    /// link after it was opened, fails and names it; the same create with the path intact gets as
    /// far as the rootfs it cannot mount (it is a file).
    #[test]
    fn create_by_a_user_refuses_a_held_volume_swapped_for_a_link() {
        use std::os::unix::fs::symlink;
        if nix::unistd::getuid().is_root() || !delegated_or_skip() {
            return;
        }
        let root = std::env::temp_dir().join(format!("kith-create-held-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        let rootfs = root.join("rootfs-is-a-file");
        fs::create_dir_all(&root).unwrap();
        fs::write(&rootfs, "").unwrap();
        let (volume, outside, moved) = (root.join("volume"), root.join("outside"), root.join("moved"));
        fs::create_dir_all(&volume).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let image = Image {
            rootfs,
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let unit = Unit {
            mounts: vec![held_mount(&volume, "/data", false)],
            ..Unit::default()
        };
        let create = |id: &str| {
            let (out, err) = (
                File::create(root.join(format!("{id}.out"))).unwrap(),
                File::create(root.join(format!("{id}.err"))).unwrap(),
            );
            runtime.create(id, &image, &unit, out, err).err().map(|e| e.to_string())
        };
        let intact = create("intact").expect("a rootfs that is a file makes no container");
        if cgroup_skip(&intact).is_some() {
            let _ = fs::remove_dir_all(&root);
            return skip_note(&intact);
        }
        assert!(!intact.contains("no longer the directory"), "{intact}");
        fs::rename(&volume, &moved).unwrap();
        symlink(&outside, &volume).unwrap();
        let said = create("swapped").expect("a swapped volume makes no container");
        assert!(said.contains("no longer the directory"), "{said}");
        let _ = fs::remove_dir_all(&root);
    }

    /// A tree 128 directories deep is given, one 129 deep is refused cleanly, and a refused walk
    /// leaves no descriptor open.
    #[test]
    fn give_nofollow_bounds_the_depth_and_the_descriptors_it_holds() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-deep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let nested = |levels: usize| dir.join(vec!["d"; levels].join("/"));
        let open = |path: &Path| {
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_DIRECTORY)
                .open(path)
                .unwrap()
        };
        fs::create_dir_all(nested(128)).unwrap();
        assert_eq!(give_fd(open(&dir), "", uid, other).unwrap(), 0);
        assert_eq!(fs::metadata(nested(128)).unwrap().gid(), other);

        // One level more is refused, and says so.
        fs::create_dir_all(nested(129)).unwrap();
        nix::unistd::chown(&dir, None, Some(gid.into())).unwrap();
        let said = give_fd(open(&dir), "", uid, other).unwrap_err().to_string();
        assert!(said.contains("128 deep"), "{said}");
        // Nothing of it is left open: the same tree is walked again and again (a leak of the
        // descriptors of a failed walk would show as the process running out of them).
        let limit = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)
            .unwrap()
            .0;
        for _ in 0..(limit / 100).min(2000) {
            assert!(give_fd(open(&dir), "", uid, other).is_err());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Walks that run at once do not fail one another: each holds its own descriptors, at most one
    /// for a directory it is inside, and the process's slots make the rest wait. Sixteen volumes
    /// of the deepest tree given together, each several times, all succeed.
    #[test]
    fn give_nofollow_walks_at_once_do_not_fail_each_other() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-many-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        const WALKS: usize = 16;
        for walk in 0..WALKS {
            fs::create_dir_all(dir.join(format!("v{walk}")).join(vec!["d"; 128].join("/"))).unwrap();
        }
        let open = |path: &Path| {
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_DIRECTORY)
                .open(path)
                .unwrap()
        };
        std::thread::scope(|scope| {
            let walks: Vec<_> = (0..WALKS)
                .map(|walk| {
                    let (dir, open) = (&dir, &open);
                    scope.spawn(move || {
                        let volume = dir.join(format!("v{walk}"));
                        for round in 0..4 {
                            // (Given back to the group it had, then given again.)
                            let (to, from) = if round % 2 == 0 { (other, gid) } else { (gid, other) };
                            nix::unistd::chown(&volume, None, Some(from.into())).unwrap();
                            give_fd(open(&volume), "", uid, to).unwrap();
                        }
                    })
                })
                .collect();
            for walk in walks {
                walk.join().expect("a walk failed");
            }
        });
        for walk in 0..WALKS {
            assert_eq!(fs::metadata(dir.join(format!("v{walk}"))).unwrap().gid(), gid);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// More gives than the slots hold at once all finish, by waiting for one another: with room
    /// for a single walk, eight of the deepest tree given together are done one after the other.
    #[test]
    fn give_nofollow_gives_over_the_slots_wait_and_all_finish() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let Some((uid, _, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-queue-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        const WALKS: usize = 8;
        for walk in 0..WALKS {
            fs::create_dir_all(dir.join(format!("v{walk}")).join(vec!["d"; 128].join("/"))).unwrap();
        }
        let slots = GiveSlots::new(GIVE_COST);
        std::thread::scope(|scope| {
            let walks: Vec<_> = (0..WALKS)
                .map(|walk| {
                    let (dir, slots) = (&dir, &slots);
                    scope.spawn(move || {
                        let flags = nix::libc::O_DIRECTORY;
                        let open = fs::OpenOptions::new()
                            .read(true)
                            .custom_flags(flags)
                            .open(dir.join(format!("v{walk}")))
                            .unwrap();
                        give_fd_in(slots, std::time::Duration::from_secs(120), "", open, uid, other).unwrap();
                    })
                })
                .collect();
            for walk in walks {
                walk.join().expect("a give failed instead of waiting");
            }
        });
        for walk in 0..WALKS {
            let volume = dir.join(format!("v{walk}"));
            assert_eq!(fs::metadata(&volume).unwrap().gid(), other);
            assert_eq!(
                fs::metadata(volume.join(vec!["d"; 128].join("/"))).unwrap().gid(),
                other
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A give that cannot get its slots within the time it waits fails alone, with a plain error,
    /// and the slots are whole again when the holder lets go.
    #[test]
    fn give_nofollow_a_give_that_waits_too_long_fails_alone() {
        use std::os::unix::fs::MetadataExt;
        let short = std::time::Duration::from_millis(100);
        let slots = GiveSlots::new(GIVE_COST);
        let held = slots.take("", short).unwrap();
        let said = slots.take("", short).err().expect("no slot was free").to_string();
        assert!(said.contains("no descriptors to give the volume with"), "{said}");
        // (A total smaller than one walk is made one walk: it never refuses every give.)
        assert!(GiveSlots::new(1).take("", short).is_ok());
        let Some((uid, _, other)) = second_group() else {
            drop(held);
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-late-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("a")).unwrap();
        let open = || fs::OpenOptions::new().read(true).open(&dir).unwrap();
        let said = give_fd_in(&slots, short, "", open(), uid, other)
            .unwrap_err()
            .to_string();
        assert!(said.contains("no descriptors to give the volume with"), "{said}");
        // (Nothing was given, nothing opened.)
        assert_ne!(fs::metadata(dir.join("a")).unwrap().gid(), other);
        drop(held);
        assert_eq!(give_fd_in(&slots, short, "", open(), uid, other).unwrap(), 0);
        assert_eq!(fs::metadata(dir.join("a")).unwrap().gid(), other);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A walk past its entry budget, or past its time, fails naming the budget, and gives its slots
    /// back: the same tree is given at once with room (the next start walks it again).
    #[test]
    fn give_nofollow_a_walk_past_its_budget_fails_and_returns_its_slots() {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, _, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-budget-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["a", "b", "c"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let slots = GiveSlots::new(GIVE_COST);
        let short = std::time::Duration::from_millis(100);
        let open = || fs::OpenOptions::new().read(true).open(&dir).unwrap();
        // Three entries, two allowed.
        let few = GiveLimit {
            time: std::time::Duration::from_secs(60),
            crossing: std::time::Duration::from_secs(900),
            entries: 2,
        };
        let said = give_fd_with(&slots, short, few, "", open(), uid, other)
            .unwrap_err()
            .to_string();
        assert!(said.contains("past its budget"), "{said}");
        assert_eq!(
            slots.held.lock().unwrap().all,
            0,
            "a walk past its budget kept its slots"
        );
        // (What the walk got to before it ran out is given: the next start goes on from there.)
        // Out of time at the second change: the first is made, as each try makes its first change.
        let late = GiveLimit {
            time: std::time::Duration::ZERO,
            crossing: std::time::Duration::from_secs(900),
            entries: u64::MAX,
        };
        let said = give_fd_with(&slots, short, late, "", open(), uid, other)
            .unwrap_err()
            .to_string();
        assert!(said.contains("past its budget"), "{said}");
        assert_eq!(slots.held.lock().unwrap().all, 0);
        // With the limit it has, the same tree is given.
        assert_eq!(
            give_fd_with(&slots, short, GIVE_LIMIT, "", open(), uid, other).unwrap(),
            0
        );
        assert_eq!(fs::metadata(dir.join("a")).unwrap().gid(), other);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Entries already owned as they are wanted cost no budget, so a walk that ran out is done again
    /// and gets further: with room for one entry to change, a tree whose other entries are given
    /// already is given. (The directory's own `.` and `..` are no entries of the budget.)
    #[test]
    fn give_nofollow_entries_already_owned_as_wanted_cost_no_budget() {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, _, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-owned-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for sub in ["a", "b", "c"] {
            fs::write(dir.join(sub), "x").unwrap();
        }
        for sub in ["a", "b"] {
            nix::unistd::chown(&dir.join(sub), None, Some(other.into())).unwrap();
        }
        let slots = GiveSlots::new(GIVE_COST);
        let short = std::time::Duration::from_millis(100);
        let open = || fs::OpenOptions::new().read(true).open(&dir).unwrap();
        // (`c` and the top directory are the changes: the two already right cost nothing.)
        let two = GiveLimit {
            time: std::time::Duration::from_secs(60),
            crossing: std::time::Duration::from_secs(900),
            entries: 2,
        };
        assert_eq!(give_fd_with(&slots, short, two, "", open(), uid, other).unwrap(), 0);
        assert_eq!(
            fs::metadata(dir.join("c")).unwrap().gid(),
            other,
            "the entry to change is not given"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The gives of one namespace that wait for the pool are served in the order they came: each
    /// takes the slots the one before it gave back.
    #[test]
    fn give_waiters_of_one_namespace_are_served_in_order() {
        use std::sync::{Arc, Mutex};
        let slots = Arc::new(GiveSlots::new(GIVE_COST));
        let long = std::time::Duration::from_secs(60);
        let holder = slots.take("ns", long).unwrap();
        let served = Arc::new(Mutex::new(Vec::new()));
        let mut waiting = Vec::new();
        for n in 0..3 {
            let (slots, served) = (slots.clone(), served.clone());
            waiting.push(std::thread::spawn(move || {
                let held = slots.take("ns", long).unwrap();
                served.lock().unwrap().push(n);
                drop(held);
            }));
            // (Each one is in line before the next comes.)
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        drop(holder);
        for thread in waiting {
            thread.join().unwrap();
        }
        assert_eq!(*served.lock().unwrap(), vec![0, 1, 2]);
        assert_eq!(slots.held.lock().unwrap().all, 0);
    }

    /// Whether this process is root over a range of users, as a kithd that is root is, so that it can
    /// give to one user and to another. Where it is not, the test `name` is run again in a user
    /// namespace where it is, and must pass there; `false` in the run that is not.
    fn as_root(name: &str) -> bool {
        if nix::unistd::getuid().is_root() {
            return true;
        }
        let unshare = |program: &OsStr, args: &[&str]| {
            let mut command = Command::new("unshare");
            command.args(["-Ur", "--map-auto"]).arg(program).args(args);
            command.output()
        };
        if !unshare(OsStr::new("true"), &[]).is_ok_and(|ran| ran.status.success()) {
            report_skip("skipped: no user namespace with a range of users here (unshare -Ur --map-auto)");
            return false;
        }
        let me = std::env::current_exe().unwrap();
        let ran = unshare(me.as_os_str(), &["--exact", &this_test(name)]).unwrap();
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success() && said.contains("1 passed"),
            "{name} failed as root of a user namespace: {said}"
        );
        false
    }

    /// Everything in `dir` and itself, with who owns it.
    fn owners(dir: &Path) -> Vec<(String, u32, u32)> {
        let mut all: Vec<_> = fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()).collect();
        all.push(dir.to_path_buf());
        all.sort();
        all.iter()
            .map(|path| (path.display().to_string(), fs::symlink_metadata(path).unwrap()))
            .map(|(path, has)| (path, has.uid(), has.gid()))
            .collect()
    }

    /// A give that is cut short leaves the volume neither user's, so the next start gives all of it,
    /// whoever that start is for: the user it was being taken from (the change was undone), the one it
    /// was being given to, and root (a private folder's).
    #[test]
    fn give_that_was_cut_short_is_undone_or_finished_by_the_next_start() {
        if !as_root("give_that_was_cut_short_is_undone_or_finished_by_the_next_start") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("kith-give-cut-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for name in ["a", "b", "c", "d"] {
            fs::write(dir.join(name), "x").unwrap();
        }
        let slots = GiveSlots::new(GIVE_COST);
        let give = |entries: u64, uid: u32| {
            let limit = GiveLimit { entries, ..GIVE_LIMIT };
            let open = fs::OpenOptions::new().read(true).open(&dir).unwrap();
            give_fd_with(&slots, std::time::Duration::from_millis(100), limit, "", open, uid, uid)
        };
        let all = |uid: u32| owners(&dir).iter().all(|(_, u, g)| (*u, *g) == (uid, uid));
        assert_eq!(give(u64::MAX, 1000).unwrap(), 0);
        for (from, to, next) in [
            (1000, 2000, 1000),
            (1000, 2000, 2000),
            (2000, 0, 2000),
            (2000, 0, 0),
            (0, 1000, 0),
        ] {
            assert!(all(from), "{:?}", owners(&dir));
            let said = give(2, to).unwrap_err().to_string();
            assert!(said.contains("past its budget"), "{said}");
            assert_eq!(give(u64::MAX, next).unwrap(), 0);
            assert!(
                all(next),
                "{from} to {to}, cut short, then given to {next}: {:?}",
                owners(&dir)
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A tree too deep to be given is found so before anything of it is changed: it stays the user's it
    /// was, whose next start goes on with it as if nothing had been asked.
    #[test]
    fn give_of_a_tree_too_deep_changes_nothing_and_the_old_user_still_starts() {
        if !as_root("give_of_a_tree_too_deep_changes_nothing_and_the_old_user_still_starts") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("kith-give-toodeep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // (Files made before the directory and after it: the listing has some of them before it, whether
        // it gives the newest first, as a tmpfs does, or the oldest.)
        for n in 0..64 {
            if n == 32 {
                fs::create_dir(dir.join("d")).unwrap();
            }
            fs::write(dir.join(format!("file{n}")), "x").unwrap();
        }
        give_path(&dir, "", 1000, 1000).unwrap();
        fs::create_dir_all(dir.join(vec!["d"; 129].join("/"))).unwrap();
        let before = owners(&dir);
        let said = give_path(&dir, "", 2000, 2000).unwrap_err().to_string();
        assert!(
            said.contains("128 deep") && said.contains("2000:2000 by hand"),
            "{said}"
        );
        assert_eq!(owners(&dir), before);
        assert_eq!(
            give_path(&dir, "", 1000, 1000).unwrap(),
            0,
            "the old user does not start"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A folder private to the very owner that marks a give under way is walked at each start: its top
    /// says nothing of whether the give before was done.
    #[test]
    fn give_to_the_owner_that_is_the_mark_is_finished_by_the_next_start() {
        if !as_root("give_to_the_owner_that_is_the_mark_is_finished_by_the_next_start") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("kith-give-mark-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for name in ["a", "b", "c", "d"] {
            fs::write(dir.join(name), "x").unwrap();
        }
        let slots = GiveSlots::new(GIVE_COST);
        let short = std::time::Duration::from_millis(100);
        // (Cut short on its way to that owner, and on its way to another.)
        for (uid, gid) in [MARK, (2000, 2000)] {
            give_path(&dir, "", 1000, 1000).unwrap();
            let open = fs::OpenOptions::new().read(true).open(&dir).unwrap();
            let few = GiveLimit {
                entries: 2,
                ..GIVE_LIMIT
            };
            assert!(give_fd_with(&slots, short, few, "", open, uid, gid).is_err());
            assert_eq!(give_path(&dir, "", MARK.0, MARK.1).unwrap(), 0);
            let all = owners(&dir);
            assert!(all.iter().all(|(_, u, g)| (*u, *g) == MARK), "{all:?}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Files and directories that a program makes and removes while the volume is given do not fail the
    /// give: what is gone when it is looked at is nobody's to give.
    #[test]
    fn give_nofollow_passes_over_what_is_removed_meanwhile() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-gone-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let stop = AtomicBool::new(false);
        let failed = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    for n in 0..16 {
                        fs::write(dir.join(format!("file{n}")), "x").unwrap();
                        fs::create_dir_all(dir.join(format!("dir{n}/sub"))).unwrap();
                    }
                    for n in 0..16 {
                        fs::remove_file(dir.join(format!("file{n}"))).unwrap();
                        fs::remove_dir(dir.join(format!("dir{n}/sub"))).unwrap();
                        fs::remove_dir(dir.join(format!("dir{n}"))).unwrap();
                    }
                }
            });
            let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
            let mut failed = None;
            while std::time::Instant::now() < until && failed.is_none() {
                nix::unistd::chown(&dir, None, Some(gid.into())).unwrap();
                failed = give_path(&dir, "", uid, other).err();
            }
            stop.store(true, Ordering::Relaxed);
            failed
        });
        fs::remove_dir_all(&dir).unwrap();
        assert!(failed.is_none(), "{failed:?}");
    }

    /// A walk that found nothing to change in all the time it has is one no later start gets further
    /// with: the error says that, and what to do, and does not promise the next start. One that changed
    /// something says the next start goes on.
    #[test]
    fn give_that_no_start_can_finish_says_so_and_what_to_do() {
        let budget = |until| Budget {
            top: -1,
            to: (1000, 1001),
            until,
            time: std::time::Duration::from_secs(300),
            crossing: std::time::Instant::now(),
            bound: std::time::Duration::from_secs(900),
            entries: 1,
            visits: 0,
        };
        let stuck = budget(None).change().unwrap_err().to_string();
        assert!(
            stuck.contains("900 s") && stuck.contains("no later start gets further"),
            "{stuck}"
        );
        assert!(stuck.contains("1000:1001 by hand, its top directory last"), "{stuck}");
        assert!(!stuck.contains("the next start walks it again"), "{stuck}");
        let later = budget(Some(std::time::Instant::now()));
        let later = later.crossed().unwrap_err().to_string();
        assert!(later.contains("the next start walks it again"), "{later}");
        assert!(!later.contains("by hand"), "{later}");
    }

    /// The bound on the walk is looked at every 256 entries that are right already, not only at a change.
    #[test]
    fn give_looks_at_the_crossing_bound_every_256_entries() {
        let mut crossing = Budget {
            top: -1,
            to: (1000, 1000),
            until: None,
            time: std::time::Duration::from_secs(300),
            crossing: std::time::Instant::now(),
            bound: std::time::Duration::from_secs(900),
            entries: 1,
            visits: 0,
        };
        for entry in 1..256 {
            assert!(crossing.visit().is_ok(), "entry {entry}");
        }
        assert!(crossing.visit().is_err(), "the 256th entry");
    }

    /// The file whose names are counted is the file that is given: one with a name outside the volume,
    /// put in an entry's place between the look and the change, is not. In each round a program moves its
    /// one name for such a file over the entry, and then another file over that, somewhere in a give. (The
    /// name is made anew only between rounds: nothing in a volume can make one for a file outside it.)
    #[test]
    fn give_nofollow_a_linked_file_renamed_over_an_entry_is_not_given() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-swap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (volume, outside) = (dir.join("volume"), dir.join("outside"));
        let (linked, fresh, entry) = (dir.join("linked"), dir.join("fresh"), volume.join("entry"));
        fs::create_dir_all(&volume).unwrap();
        fs::write(&outside, "the node's").unwrap();
        let (stop, turn) = (AtomicBool::new(false), std::sync::Barrier::new(2));
        let (mut rounds, mut given) = (0, false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for round in 0_u32.. {
                    turn.wait();
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    for _ in 0..(round % 64) * 16 {
                        std::hint::spin_loop();
                    }
                    fs::rename(&linked, &entry).unwrap();
                    fs::rename(&fresh, &entry).unwrap();
                    turn.wait();
                }
            });
            let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while std::time::Instant::now() < until && !given {
                fs::hard_link(&outside, &linked).unwrap();
                for file in [&fresh, &entry] {
                    let _ = fs::remove_file(file);
                    fs::write(file, "x").unwrap();
                }
                nix::unistd::chown(&volume, None, Some(gid.into())).unwrap();
                turn.wait();
                let gave = give_path(&volume, "", uid, other);
                turn.wait();
                gave.unwrap();
                rounds += 1;
                given = fs::metadata(&outside).unwrap().gid() == other;
            }
            stop.store(true, Ordering::Relaxed);
            turn.wait();
        });
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            !given,
            "a file with a name outside the volume was given (round {rounds})"
        );
    }

    /// What is made the container's user's: what kith made for it, where that user is not root; and a
    /// private folder whoever the user is, where kithd is root and can.
    #[test]
    fn a_private_folder_is_given_to_a_root_user_too() {
        for (give, private, uid, root, wanted) in [
            (true, false, 1000, true, true),
            (true, false, 0, true, false),
            (true, true, 1000, true, true),
            (true, true, 0, true, true),
            (true, true, 0, false, false),
            (false, false, 1000, true, false),
        ] {
            let mount = Mount {
                give,
                private,
                ..bind("/tmp", "/home/w", false)
            };
            let said = gives(&mount, uid, root);
            assert_eq!(said, wanted, "give {give}, private {private}, user {uid}, root {root}");
        }
    }

    /// `enter` waits for a container's program no longer than its caller has: here one that is made and
    /// never started, whose init is still this binary.
    #[test]
    fn enter_waits_for_the_program_no_longer_than_its_caller_has() {
        if !delegated_or_skip() {
            return;
        }
        let root = std::env::temp_dir().join(format!("kith-enter-wait-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        host_rootfs(&root.join("rootfs"), &["sleep", "true"]);
        let image = Image {
            rootfs: root.join("rootfs"),
            entrypoint: vec!["/bin/sleep".into(), "300".into()],
            ..Image::default()
        };
        let (out, err) = (
            File::create(root.join("out")).unwrap(),
            File::create(root.join("err")).unwrap(),
        );
        let mut handle = match runtime.create("enterwait1", &image, &Unit::default(), out, err) {
            Err(e) if cgroup_skip(&e.to_string()).is_some() => {
                let _ = fs::remove_dir_all(&root);
                return report_skip(&cgroup_skip(&e.to_string()).unwrap());
            }
            made => made.unwrap(),
        };
        let options = Options {
            wait: Some(std::time::Duration::from_secs(1)),
            ..Options::default()
        };
        let begun = std::time::Instant::now();
        let said = enter_with(&root.join("runtime"), "enterwait1", &["/bin/true".into()], options)
            .err()
            .map(|e| e.to_string());
        let took = begun.elapsed();
        let _ = handle.kill();
        let _ = handle.delete();
        let _ = fs::remove_dir_all(&root);
        let said = said.expect("a container that was never started was entered");
        assert!(said.contains("not started after 1 seconds"), "{said}");
        assert!(took < std::time::Duration::from_secs(8), "{took:?}");
    }

    /// A tree whose entries are right already still stops at the bound on the whole walk: a bound that
    /// has passed stops it at once (its top is wrong, so the walk is made), and with the bound it has the
    /// same tree is given.
    #[test]
    fn give_nofollow_a_tree_all_right_stops_at_the_crossing_bound() {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, _, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-crossing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for sub in ["a", "b"] {
            fs::write(dir.join(sub), "x").unwrap();
            nix::unistd::chown(&dir.join(sub), None, Some(other.into())).unwrap();
        }
        let slots = GiveSlots::new(GIVE_COST);
        let short = std::time::Duration::from_millis(100);
        let open = || fs::OpenOptions::new().read(true).open(&dir).unwrap();
        let passed = GiveLimit {
            time: std::time::Duration::from_secs(60),
            crossing: std::time::Duration::ZERO,
            entries: u64::MAX,
        };
        let said = give_fd_with(&slots, short, passed, "", open(), uid, other)
            .unwrap_err()
            .to_string();
        assert!(said.contains("past its budget"), "{said}");
        assert_eq!(
            slots.held.lock().unwrap().all,
            0,
            "a walk past its bound kept its slots"
        );
        assert_eq!(
            give_fd_with(&slots, short, GIVE_LIMIT, "", open(), uid, other).unwrap(),
            0
        );
        assert_eq!(fs::metadata(&dir).unwrap().gid(), other);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A give repeated under a very short limit finishes in a bounded number of tries: each try makes
    /// its first change, so a tree with five changes to make (four files and the top) is given in five.
    #[test]
    fn give_nofollow_repeated_under_a_very_short_limit_finishes_in_bounded_tries() {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, _, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-short-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for sub in ["a", "b", "c", "d"] {
            fs::write(dir.join(sub), "x").unwrap();
        }
        let slots = GiveSlots::new(GIVE_COST);
        let short = std::time::Duration::from_millis(100);
        let shortest = GiveLimit {
            time: std::time::Duration::ZERO,
            crossing: std::time::Duration::from_secs(900),
            entries: u64::MAX,
        };
        let mut tries = 0;
        loop {
            tries += 1;
            let open = fs::OpenOptions::new().read(true).open(&dir).unwrap();
            match give_fd_with(&slots, short, shortest, "", open, uid, other) {
                Ok(_) => break,
                Err(e) if tries < 16 => assert!(e.to_string().contains("past its budget"), "{e}"),
                Err(e) => panic!("still not given after {tries} tries: {e}"),
            }
        }
        assert!(tries <= 5, "{tries} tries for five changes");
        for sub in ["a", "b", "c", "d"] {
            assert_eq!(fs::metadata(dir.join(sub)).unwrap().gid(), other, "{sub}");
        }
        assert_eq!(fs::metadata(&dir).unwrap().gid(), other);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A hard link is left as it is and costs no budget: with room for one change (the top directory),
    /// a tree whose two names of a hard link are not given is given, and the link is counted as left.
    #[test]
    fn give_nofollow_hard_links_cost_no_budget() {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, _, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-links-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a"), "x").unwrap();
        fs::hard_link(dir.join("a"), dir.join("b")).unwrap();
        let slots = GiveSlots::new(GIVE_COST);
        let short = std::time::Duration::from_millis(100);
        let one = GiveLimit {
            time: std::time::Duration::from_secs(60),
            crossing: std::time::Duration::from_secs(900),
            entries: 1,
        };
        let open = fs::OpenOptions::new().read(true).open(&dir).unwrap();
        assert_eq!(give_fd_with(&slots, short, one, "", open, uid, other).unwrap(), 2);
        assert_eq!(fs::metadata(&dir).unwrap().gid(), other);
        assert_ne!(fs::metadata(dir.join("a")).unwrap().gid(), other, "a link was given");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// One namespace holding its whole share (half the pool) cannot stop another's give: its own
    /// next give waits and times out, and the other namespace's gives finish, here with real walks
    /// while the first namespace's slots are held. Counts are whole again after.
    #[test]
    fn give_nofollow_a_namespace_at_its_share_leaves_the_rest_to_the_others() {
        use std::os::unix::fs::MetadataExt;
        let short = std::time::Duration::from_millis(100);
        // (Room for four walks: a share is two.)
        let slots = GiveSlots::new(4 * GIVE_COST);
        assert_eq!(slots.share(), 2 * GIVE_COST);
        let greedy = [slots.take("big", short).unwrap(), slots.take("big", short).unwrap()];
        let said = slots
            .take("big", short)
            .err()
            .expect("a third slot of one namespace")
            .to_string();
        assert!(said.contains("no descriptors to give the volume with"), "{said}");
        // (The others have the other half, between them and whatever they ask.)
        let small = [slots.take("small", short).unwrap(), slots.take("other", short).unwrap()];
        assert!(slots.take("third", short).is_err(), "the pool is full");
        drop(small);
        let Some((uid, _, other)) = second_group() else {
            drop(greedy);
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-share-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("a")).unwrap();
        let open = || fs::OpenOptions::new().read(true).open(&dir).unwrap();
        // (A give of a namespace that has none of its own held, while "big" holds all it may.)
        assert_eq!(give_fd_in(&slots, short, "small", open(), uid, other).unwrap(), 0);
        assert_eq!(fs::metadata(dir.join("a")).unwrap().gid(), other);
        // (And "big" gets its own back when one of its walks is done.)
        let [first, second] = greedy;
        drop(first);
        drop(slots.take("big", short).unwrap());
        drop(second);
        assert_eq!(slots.held.lock().unwrap().all, 0);
        assert!(slots.held.lock().unwrap().each.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A directory with very many subdirectories is walked as it is read: every one is given, and
    /// the walk keeps no list of them (the only memory a level has is the directory's own listing
    /// buffer), so a tenant's width cannot grow the root part.
    #[test]
    fn give_nofollow_a_wide_level_is_given_as_it_is_read() {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, _, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-wide-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        const WIDE: usize = 20_000;
        fs::create_dir_all(&dir).unwrap();
        for sub in 0..WIDE {
            fs::create_dir(dir.join(format!("{sub}"))).unwrap();
        }
        let open = fs::OpenOptions::new().read(true).open(&dir).unwrap();
        assert_eq!(give_fd(open, "", uid, other).unwrap(), 0);
        for sub in [0, WIDE / 2, WIDE - 1] {
            assert_eq!(fs::metadata(dir.join(format!("{sub}"))).unwrap().gid(), other);
        }
        assert_eq!(fs::metadata(&dir).unwrap().gid(), other);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A volume with files that have another name too says how many it left: the count is what
    /// the create logs.
    #[test]
    fn give_nofollow_counts_the_files_it_leaves() {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-count-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (volume, outside) = (dir.join("volume"), dir.join("outside"));
        fs::create_dir_all(volume.join("a")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("one"), "x").unwrap();
        fs::write(outside.join("two"), "x").unwrap();
        fs::write(volume.join("own"), "x").unwrap();
        fs::hard_link(outside.join("one"), volume.join("hard")).unwrap();
        fs::hard_link(outside.join("two"), volume.join("a/hard")).unwrap();
        assert_eq!(
            give_volume(&held_mount(&volume, "/data", false), "", uid, other).unwrap(),
            2
        );
        assert_eq!(fs::metadata(outside.join("one")).unwrap().gid(), gid);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A volume that is held is cloned from its descriptor, a volume that is not is not cloned:
    /// nothing is taken from a path here.
    #[test]
    fn held_volume_clones_only_what_is_held() {
        let unit = Unit {
            mounts: vec![bind("/srv/plain", "/plain", false)],
            ..Unit::default()
        };
        assert!(clone_held(&unit).unwrap().iter().all(Option::is_none));
    }

    /// A link in the volume is given as a link (not what it names, a file or a directory), and
    /// a file that has a second name is not given: a name made outside the volume for a file of
    /// the node's is how a program would have that given away.
    #[test]
    fn give_nofollow_gives_a_link_as_a_link_and_leaves_a_hardlinked_file() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-nofollow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (volume, outside) = (dir.join("volume"), dir.join("outside"));
        fs::create_dir_all(volume.join("a")).unwrap();
        fs::create_dir_all(outside.join("deep")).unwrap();
        for file in ["volume/a/own", "outside/file", "outside/deep/file"] {
            fs::write(dir.join(file), "x").unwrap();
        }
        symlink(outside.join("file"), volume.join("a/to-file")).unwrap();
        symlink(&outside, volume.join("a/to-dir")).unwrap();
        symlink("/proc/self/fd/0", volume.join("to-proc")).unwrap();
        fs::hard_link(outside.join("file"), volume.join("a/hard")).unwrap();
        let group = |path: &str| fs::symlink_metadata(dir.join(path)).unwrap().gid();

        give_volume(&held_mount(&volume, "/data", false), "", uid, other).unwrap();
        for given in [
            "volume",
            "volume/a",
            "volume/a/own",
            "volume/a/to-file",
            "volume/a/to-dir",
            "volume/to-proc",
        ] {
            assert_eq!(group(given), other, "{given}");
        }
        for kept in [
            "outside",
            "outside/file",
            "outside/deep",
            "outside/deep/file",
            "volume/a/hard",
        ] {
            assert_eq!(group(kept), gid, "{kept}");
        }
        assert_eq!(fs::metadata(outside.join("file")).unwrap().nlink(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An entry swapped for a link after the directory was listed, in the walk of it, is given as
    /// a link; what it names is not: the walk is under the descriptor of each directory.
    #[test]
    fn give_nofollow_entry_that_is_a_directory_no_longer_is_not_entered() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let Some((uid, gid, other)) = second_group() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kith-give-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (volume, outside) = (dir.join("volume"), dir.join("outside"));
        fs::create_dir_all(volume.join("d")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("file"), "x").unwrap();
        // `d` is a link to a directory, not a directory: it is not entered.
        fs::remove_dir(volume.join("d")).unwrap();
        symlink(&outside, volume.join("d")).unwrap();
        give_volume(&held_mount(&volume, "/data", false), "", uid, other).unwrap();
        assert_eq!(fs::metadata(outside.join("file")).unwrap().gid(), gid);
        assert_eq!(fs::metadata(&outside).unwrap().gid(), gid);
        assert_eq!(fs::symlink_metadata(volume.join("d")).unwrap().gid(), other);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The user is the template's, else the image's (by number, or by name from the image's
    /// own files and never the host's), else nobody; an image cannot ask for 0.
    #[test]
    fn hardened_user_is_the_templates_then_the_images_then_nobody() {
        let dir = std::env::temp_dir().join(format!("kith-who-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(
            dir.join("etc/passwd"),
            "root:x:0:0::/:/bin/sh\napp:x:1000:1001::/:/bin/sh\nsvc:x:1002:0::/:/bin/sh\n",
        )
        .unwrap();
        fs::write(dir.join("etc/group"), "root:x:0:\nstaff:x:50:\n").unwrap();
        let image = |user: Option<&str>| Image {
            rootfs: dir.clone(),
            user: user.map(String::from),
            ..Image::default()
        };
        let of = |user: Option<&str>| who(&image(user), &Unit::default(), false);
        assert_eq!(of(None), Ok((NOBODY, NOBODY)));
        assert_eq!(of(Some("")), Ok((NOBODY, NOBODY)));
        assert_eq!(of(Some("app")), Ok((1000, 1001)));
        assert_eq!(
            of(Some("1000")),
            Ok((1000, 1001)),
            "a number the image lists has its group"
        );
        assert_eq!(of(Some("2000")), Ok((2000, 2000)));
        assert_eq!(of(Some("app:staff")), Ok((1000, 50)));
        assert_eq!(of(Some("2000:3000")), Ok((2000, 3000)));
        assert_eq!(of(Some("root")), Ok((NOBODY, NOBODY)));
        assert_eq!(of(Some("0:0")), Ok((NOBODY, NOBODY)));
        // Nor root's group: on kith OS it would be the node's own group 0.
        assert_eq!(of(Some("1000:0")), Ok((1000, 1000)));
        assert_eq!(of(Some("app:root")), Ok((1000, 1000)));
        assert_eq!(of(Some("svc")), Ok((1002, 1002)));
        assert!(of(Some("nobody-here")).unwrap_err().contains("not in its /etc/passwd"));
        assert!(of(Some("app:nogroup")).unwrap_err().contains("not in its /etc/group"));
        assert!(of(Some("4294967295")).is_err());
        let said = Unit {
            user: Some(7),
            ..Unit::default()
        };
        assert_eq!(who(&image(Some("app")), &said, false), Ok((7, 7)));
        assert_eq!(
            who(
                &image(Some("app")),
                &Unit {
                    user: Some(0),
                    ..Unit::default()
                },
                false
            ),
            Ok((0, 0))
        );
        // A pod (as_image) whose numeric user the passwd does not name: group 0 where it has a user
        // namespace, its own id where it has none, and a container that is not a pod keeps its id.
        let pod = Unit {
            as_image: true,
            ..Unit::default()
        };
        let unlisted = image(Some("2000"));
        assert_eq!(who(&unlisted, &pod, true), Ok((2000, 0)));
        assert_eq!(who(&unlisted, &pod, false), Ok((2000, 2000)));
        assert_eq!(who(&unlisted, &Unit::default(), true), Ok((2000, 2000)));
        // Where the passwd names it, its own group is still the one it lists.
        assert_eq!(who(&image(Some("app")), &pod, true), Ok((1000, 1001)));
        // A passwd that is a link (to the host's, say) is not read.
        fs::remove_file(dir.join("etc/passwd")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.join("etc/passwd")).unwrap();
        assert!(of(Some("root")).is_err() && of(Some("daemon")).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A pod's container: its root an overlay of its own over the image, the first thing
    /// mounted; the network namespace it is given; the user its image says, root included,
    /// and root with what a container runtime gives root, where kithd is root.
    #[test]
    fn a_pods_container_writes_its_root_joins_its_network_and_is_its_images_user() {
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            rootfs: "/images/x/rootfs".into(),
            ..Image::default()
        };
        let unit = Unit {
            as_image: true,
            writable: true,
            netns: Some("/proc/1/fd/9".into()),
            ..Unit::default()
        };
        let (uid, gid) = (nix::unistd::Uid::from_raw(0), nix::unistd::Gid::from_raw(0));
        let made = spec_of("a", &image, &unit, "/kith/a", Path::new("/b"), uid, gid).unwrap();
        assert_eq!(made.root().as_ref().unwrap().readonly(), Some(false));
        let first = &made.mounts().as_ref().unwrap()[0];
        assert_eq!(
            (first.destination().to_str(), first.typ().as_deref()),
            (Some("/"), Some("overlay"))
        );
        assert_eq!(
            first.options().as_ref().unwrap(),
            &["lowerdir=/images/x/rootfs", "upperdir=/b/upper", "workdir=/b/work"]
        );
        let namespaces = made.linux().as_ref().unwrap().namespaces().clone().unwrap();
        let network = oci_spec::runtime::LinuxNamespaceType::Network;
        let joined: Vec<_> = namespaces.iter().filter(|ns| ns.typ() == network).collect();
        assert_eq!(joined.len(), 1);
        assert_eq!(joined[0].path().as_deref(), Some(Path::new("/proc/1/fd/9")));
        let process = made.process().as_ref().unwrap();
        assert_eq!(process.user().uid(), 0);
        assert_eq!(process.no_new_privileges(), Some(true));
        let caps = process.capabilities().as_ref().unwrap();
        assert_eq!(caps.bounding(), &Some(HashSet::from(ROOTS)));
        assert_eq!(caps.ambient(), &Some(HashSet::new()));
        // An image that names a user: that one, with its group, and nothing of root's but ports.
        let named = Image {
            user: Some("101:0".into()),
            ..image.clone()
        };
        let made = spec_of("a", &named, &unit, "/kith/a", Path::new("/b"), uid, gid).unwrap();
        let process = made.process().as_ref().unwrap();
        assert_eq!((process.user().uid(), process.user().gid()), (101, 0));
        let kept = Some(HashSet::from([Capability::NetBindService]));
        assert_eq!(process.capabilities().as_ref().unwrap().bounding(), &kept);
        // Where kithd is not root, its writable root is an overlay too, with userxattr (what a
        // user namespace may write its bookkeeping in): kithd's own user is the one the overlay
        // is mounted for.
        let (uid, gid) = (nix::unistd::Uid::from_raw(1000), nix::unistd::Gid::from_raw(1000));
        let made = spec_of("a", &image, &unit, "/kith/a", Path::new("/b"), uid, gid).unwrap();
        assert_eq!(made.root().as_ref().unwrap().readonly(), Some(false));
        let first = &made.mounts().as_ref().unwrap()[0];
        assert_eq!(
            (first.destination().to_str(), first.typ().as_deref()),
            (Some("/"), Some("overlay"))
        );
        assert_eq!(
            first.options().as_ref().unwrap(),
            &[
                "lowerdir=/images/x/rootfs",
                "upperdir=/b/upper",
                "workdir=/b/work",
                "userxattr"
            ]
        );
        // Where the kernel refuses that overlay (`ROOT_READ_ONLY`), the image is the root, read-only,
        // and the pod still runs: its tmpfs /tmp and /run are what it writes.
        let refused = Unit {
            writable: false,
            ..unit.clone()
        };
        let made = spec_of("a", &image, &refused, "/kith/a", Path::new("/b"), uid, gid).unwrap();
        assert_eq!(made.root().as_ref().unwrap().readonly(), Some(true));
        assert!(
            made.mounts()
                .as_ref()
                .unwrap()
                .iter()
                .all(|m| m.typ().as_deref() != Some("overlay"))
        );
        let tmp = made
            .mounts()
            .as_ref()
            .unwrap()
            .iter()
            .any(|m| m.destination() == Path::new("/tmp"));
        assert!(tmp);
        // Without any of it: as before.
        let made = spec_of("a", &image, &Unit::default(), "/kith/a", Path::new("/b"), uid, gid).unwrap();
        assert_eq!(made.root().as_ref().unwrap().readonly(), Some(true));
        assert!(
            made.mounts()
                .as_ref()
                .unwrap()
                .iter()
                .all(|m| m.typ().as_deref() != Some("overlay"))
        );
    }

    /// A container's /tmp is a fresh tmpfs over the image's own: sticky, with no suid and no
    /// devices, wherever kithd runs. A pod (`as_image`) whose image names no user is user 0 of
    /// its own namespace where kithd is not root: its doc says "root included", and this pins
    /// that, so a change to the default shows here.
    #[test]
    fn tmp_is_a_fresh_tmpfs_and_a_pod_without_an_image_user_is_root() {
        use nix::unistd::{Gid, Uid};
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let pod = Unit {
            as_image: true,
            ..Unit::default()
        };
        for kithd in [0, 1000] {
            let (uid, gid) = (Uid::from_raw(kithd), Gid::from_raw(kithd));
            for unit in [Unit::default(), pod.clone()] {
                let made = spec_of("a", &image, &unit, "/kith/a", Path::new("/b"), uid, gid).unwrap();
                let mounts = made.mounts().clone().unwrap();
                let tmp: Vec<_> = mounts.iter().filter(|m| m.destination() == Path::new("/tmp")).collect();
                assert_eq!(tmp.len(), 1, "one /tmp, mounted over the image's own");
                assert_eq!(tmp[0].typ().as_deref(), Some("tmpfs"));
                assert_eq!(tmp[0].options().as_ref().unwrap(), &["nosuid", "nodev", "mode=1777"]);
            }
            let made = spec_of("a", &image, &pod, "/kith/a", Path::new("/b"), uid, gid).unwrap();
            let user = made.process().as_ref().unwrap().user();
            assert_eq!(
                (user.uid(), user.gid()),
                (0, 0),
                "a pod whose image names no user is root"
            );
        }
    }

    #[test]
    fn a_volume_is_a_bind_mount_in_the_spec_and_read_only_when_asked() {
        let made = mounted(vec![bind("/srv/data", "/data", false), bind("/srv/ro", "/ro/x", true)]).unwrap();
        let all = made.mounts().clone().unwrap();
        let at = |dest: &str| all.iter().find(|m| m.destination() == Path::new(dest)).cloned();
        let data = at("/data").expect("the volume is mounted");
        assert_eq!(data.typ().as_deref(), Some("bind"));
        assert_eq!(data.source().as_deref(), Some(Path::new("/srv/data")));
        let options = data.options().clone().unwrap();
        assert_eq!(options, ["rbind", "nosuid", "nodev"]);
        let ro = at("/ro/x").unwrap().options().clone().unwrap();
        assert_eq!(ro, ["rbind", "nosuid", "nodev", "ro"]);
        // No volume, no extra mount.
        let none = mounted(vec![]).unwrap().mounts().clone().unwrap();
        assert!(none.iter().all(|m| m.destination() != Path::new("/data")));
    }

    #[test]
    fn a_volume_path_in_the_container_that_would_hide_the_system_is_refused() {
        for at in [
            "data", "", "/", "/proc", "/proc/1", "/sys", "/sys/fs", "/dev", "/dev/shm", "/a/../b", "/a/..",
        ] {
            let why = mounted(vec![bind("/srv/data", at, false)]).unwrap_err().to_string();
            assert!(
                why.contains("volume") && why.contains(&format!("`{at}`")),
                "{at:?}: {why}"
            );
        }
        // A name that only starts like one of them is fine.
        assert!(mounted(vec![bind("/srv/data", "/processing", false)]).is_ok());
        // A host path that is not absolute would be taken as relative to the runtime's directory.
        assert!(mounted(vec![bind("srv/data", "/data", false)]).is_err());
        // Nor over a mount the container already has, nor twice on one path.
        assert!(mounted(vec![bind("/srv/data", "/tmp", false)]).is_err());
        assert!(mounted(vec![bind("/srv/a", "/data", false), bind("/srv/b", "/data", false)]).is_err());
    }

    /// A failed delete hands the handle back only while the unit's cgroup still has processes:
    /// then the bundle stays too. A failure with the processes gone holds nothing back.
    #[test]
    fn failed_delete_keeps_the_handle_only_while_processes_remain() {
        let root = std::env::temp_dir().join(format!("kith-failed-delete-{}", std::process::id()));
        let (bundle, cgroup) = (root.join("bundle"), root.join("cgroup"));
        let fresh = |procs: Option<&str>| {
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&bundle).unwrap();
            fs::create_dir_all(&cgroup).unwrap();
            if let Some(procs) = procs {
                fs::write(cgroup.join("cgroup.procs"), procs).unwrap();
            }
            Handle {
                container: None,
                go: None,
                pid: Pid::from_raw(0),
                reaped: true,
                bundle: bundle.clone(),
                cgroup: cgroup.clone(),
                range: None,
                adopted: None,
                note: None,
            }
        };
        // Processes still listed: the handle comes back and the bundle is kept.
        let still = fresh(Some("4242\n")).finish(err("removing the cgroup"));
        let still = still.expect_err("a unit with processes is not gone");
        assert!(still.handle.is_some() && bundle.exists(), "{}", still.error);
        // Only the cleanup failed (no processes): nothing is held back, and the bundle goes.
        let cleanup = fresh(Some("")).finish(err("removing the cgroup"));
        let cleanup = cleanup.expect_err("the removal failed");
        assert!(cleanup.handle.is_none() && !bundle.exists(), "{}", cleanup.error);
        // A cgroup that is gone has no processes either; a deleted unit is deleted.
        let gone = fresh(None).finish(Ok(()));
        assert!(gone.is_ok() && !bundle.exists());
        let _ = fs::remove_dir_all(&root);
    }

    /// A unit that is never handed out keeps its state while processes remain, so the next
    /// start's cleanup finds them; once they are gone, the state goes with the bundle.
    #[test]
    fn a_discarded_unit_keeps_its_state_only_while_processes_remain() {
        let root = std::env::temp_dir().join(format!("kith-discarded-{}", std::process::id()));
        let (state, bundle, cgroup) = (root.join("state"), root.join("bundle"), root.join("cgroup"));
        let fresh = |procs: &str| {
            let _ = fs::remove_dir_all(&root);
            for dir in [&state, &bundle, &cgroup] {
                fs::create_dir_all(dir).unwrap();
            }
            fs::write(cgroup.join("cgroup.procs"), procs).unwrap();
            Handle {
                container: None,
                go: None,
                pid: Pid::from_raw(0),
                reaped: true,
                bundle: bundle.clone(),
                cgroup: cgroup.clone(),
                range: None,
                adopted: None,
                note: None,
            }
        };
        discard_leftovers(&state, fresh("4242\n").finish(err("removing the cgroup")));
        assert!(state.exists() && bundle.exists(), "the processes are still there");
        discard_leftovers(&state, fresh("").finish(err("removing the cgroup")));
        assert!(!state.exists() && !bundle.exists(), "only the cleanup failed");
        let _ = fs::remove_dir_all(&root);
    }

    /// A temporary directory, removed when it is dropped (the end of the test that holds it).
    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A bundle with a config.json for `allow` to change, and the handle that changes it, under a
    /// temporary directory of its own named for `name` (kithd is not root in these tests). The directory
    /// is held by the caller, and removed with it.
    fn allow_fixture(name: &str) -> (TempDir, PathBuf, Handle) {
        let root = TempDir(std::env::temp_dir().join(format!("kith-allow-{name}-{}", std::process::id())));
        let (bundle, cgroup) = (root.0.join("bundle"), root.0.join("cgroup"));
        let _ = fs::remove_dir_all(&root.0);
        fs::create_dir_all(&bundle).unwrap();
        fs::create_dir_all(&cgroup).unwrap();
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let made = spec("a", &image, &Unit::default(), "/kith/a", Path::new("/b")).unwrap();
        made.save(bundle.join("config.json")).unwrap();
        let handle = Handle {
            container: None,
            go: None,
            pid: Pid::from_raw(0),
            reaped: true,
            bundle: bundle.clone(),
            cgroup,
            range: None,
            adopted: None,
            note: None,
        };
        (root, bundle, handle)
    }

    /// A grant whose config.json cannot be written is an error, and the config.json there was stays
    /// whole and loads (T-1529, found by reading `allow`: it saved over the live file, so a failed
    /// write tore it). Here `config.json.new` is a directory, so the write cannot be made.
    #[test]
    fn allow_that_cannot_write_keeps_the_config_it_had() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let (_root, bundle, handle) = allow_fixture("cannot-write");
        let before = Spec::load(bundle.join("config.json")).unwrap();
        fs::create_dir(bundle.join("config.json.new")).unwrap();
        let null = nix::sys::stat::makedev(1, 3);
        let refused = handle.allow(before, Path::new("/dev/null"), Some(null));
        assert!(refused.is_err(), "a config.json that cannot be written is an error");
        let after = Spec::load(bundle.join("config.json")).expect("the config.json it had still loads");
        let nodes = after.linux().as_ref().unwrap().devices().clone().unwrap_or_default();
        assert!(
            nodes.iter().all(|node| node.path() != Path::new("/dev/null")),
            "the failed grant is not in it: {nodes:?}"
        );
    }

    /// A reader of config.json never sees it torn while grants and takings are saved (T-1529): every
    /// load parses, and no config.json.new is left behind.
    #[test]
    fn allow_saves_are_whole_for_a_reader_at_every_moment() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let (_root, bundle, handle) = allow_fixture("whole");
        let config = bundle.join("config.json");
        let done = AtomicBool::new(false);
        let null = nix::sys::stat::makedev(1, 3);
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    Spec::load(&config).expect("a load while a grant is saved parses");
                }
            });
            for n in 0..200 {
                let spec = Spec::load(&config).unwrap();
                handle
                    .allow(spec, Path::new("/dev/null"), (n % 2 == 0).then_some(null))
                    .unwrap();
            }
            done.store(true, Ordering::Relaxed);
            reader.join().unwrap();
        });
        assert!(!bundle.join("config.json.new").exists(), "no temp file is left behind");
    }

    /// Where kithd is not root there is no device filter to put on the cgroup, so `allow` puts none
    /// and does not fail for want of one; the spec the bundle keeps still takes the grant and its
    /// taking back.
    #[test]
    fn allow_without_root_changes_the_spec_and_attaches_no_filter() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let root = std::env::temp_dir().join(format!("kith-allow-{}", std::process::id()));
        let (bundle, cgroup) = (root.join("bundle"), root.join("cgroup"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&bundle).unwrap();
        fs::create_dir_all(&cgroup).unwrap();
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let made = spec("a", &image, &Unit::default(), "/kith/a", Path::new("/b")).unwrap();
        made.save(bundle.join("config.json")).unwrap();
        let handle = Handle {
            container: None,
            go: None,
            pid: Pid::from_raw(0),
            reaped: true,
            bundle: bundle.clone(),
            cgroup: cgroup.clone(),
            range: None,
            adopted: None,
            note: None,
        };
        let saved = || Spec::load(bundle.join("config.json")).unwrap();
        let nodes = || saved().linux().as_ref().unwrap().devices().clone().unwrap_or_default();
        let rules = || {
            let limits = saved().linux().as_ref().unwrap().resources().clone().unwrap();
            limits.devices().clone().unwrap_or_default()
        };
        // (/dev/null is the character device 1:3.)
        let null =
            |nodes: &[oci_spec::runtime::LinuxDevice]| nodes.iter().any(|node| node.path() == Path::new("/dev/null"));
        handle
            .allow(saved(), Path::new("/dev/null"), Some(nix::sys::stat::makedev(1, 3)))
            .expect("without root no filter is attached, and the spec is saved");
        assert!(null(&nodes()), "the grant is in the spec: {:?}", nodes());
        assert!(
            rules()
                .iter()
                .any(|rule| (rule.major(), rule.minor()) == (Some(1), Some(3))),
            "and its rule: {:?}",
            rules()
        );
        handle
            .allow(saved(), Path::new("/dev/null"), None)
            .expect("taking it back is saved too");
        assert!(!null(&nodes()), "the grant is gone from the spec: {:?}", nodes());
        assert!(
            rules()
                .iter()
                .all(|rule| (rule.major(), rule.minor()) != (Some(1), Some(3))),
            "and its rule: {:?}",
            rules()
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// A kept id is refused by `create` and `exec` (through `clear_kept`, which both call before
    /// they take the id) while its last run has processes: nothing of it is removed. Once they are
    /// gone the id is cleared and can be taken.
    #[test]
    fn create_refuses_a_kept_id() {
        let root = std::env::temp_dir().join(format!("kith-kept-id-{}", std::process::id()));
        let (state, bundle, cgroup) = (root.join("state"), root.join("bundle"), root.join("cgroup"));
        let fresh = |procs: &str| {
            let _ = fs::remove_dir_all(&root);
            for dir in [&state, &bundle, &cgroup] {
                fs::create_dir_all(dir).unwrap();
            }
            fs::write(cgroup.join("cgroup.procs"), procs).unwrap();
        };
        fresh("4242\n");
        let refused = clear_kept(&state, &bundle, std::slice::from_ref(&cgroup), || {
            panic!("a cgroup with processes is not removed")
        });
        assert!(refused.is_err(), "the processes are still there");
        assert!(state.exists() && bundle.exists(), "nothing of a live run is removed");
        fresh("");
        assert!(clear_kept(&state, &bundle, std::slice::from_ref(&cgroup), || {}).is_ok());
        assert!(
            !state.exists() && !bundle.exists(),
            "its last run is gone: the id is free"
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// A create that fails inside libcontainer says what failed beneath its top: libcontainer
    /// reports only "failed to prepare rootfs" to kithd, and the error that named the path is
    /// in the log its init process wrote, which the unit's failure must carry.
    #[test]
    fn create_error_names_what_failed_beneath() {
        if !delegated_or_skip() {
            return;
        }
        let root = std::env::temp_dir().join(format!("kith-create-error-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        // A rootfs that is a file: its path is there for the parent to canonicalize, and the
        // init process fails to mount under it.
        let rootfs = root.join("rootfs-is-a-file");
        fs::write(&rootfs, "").unwrap();
        let image = Image {
            rootfs: rootfs.clone(),
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let (out, err) = (
            File::create(root.join("out")).unwrap(),
            File::create(root.join("err")).unwrap(),
        );
        let said = runtime
            .create("broken", &image, &Unit::default(), out, err)
            .err()
            .expect("a rootfs that is a file makes no container")
            .to_string();
        // (A CI runner's cgroup may take no pids limit: the create fails before the rootfs.)
        if cgroup_skip(&said).is_some() {
            let _ = fs::remove_dir_all(&root);
            return skip_note(&said);
        }
        assert!(said.contains("failed to prepare rootfs"), "{said}");
        assert!(
            said.contains("rootfs-is-a-file"),
            "the path that failed is not in: {said}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// A container's first process sets its environment without the lock Rust's std keeps on it:
    /// `Command::spawn` of any other thread holds that lock across its fork, so a child forked
    /// then holds it for good, and std's `remove_var` waits for it forever (the 60 s stalls of
    /// `create`). The children here run `setup_envs` while other threads spawn processes
    /// without pause; each must end with exactly the spec's environment, within the deadline.
    #[test]
    fn setup_envs_does_not_wait_for_the_environment_lock() {
        // (No other test forks meanwhile, or its child holds what the test has open: the spawns
        // here are many, and an image test whose lock they hold finds it taken.)
        let _forking = FORKING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spawners: Vec<_> = (0..4)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = std::process::Command::new("/bin/true").status();
                    }
                })
            })
            .collect();
        let mut failed = None;
        for _ in 0..150 {
            // (Awaited, as a create's helper is: another test's `reap_orphans` takes any child.)
            let (forked, _awaited) = spawn_awaited(
                || {
                    kith_dm_sys::fork_start(|| {
                        let spec = std::collections::HashMap::from([("ONLY".to_string(), "1".to_string())]);
                        if Entry.setup_envs(spec).is_err() {
                            return b"error".to_vec();
                        }
                        // (A read of std's lock: one a spawning thread holds is shared, so it never waits.)
                        std::env::vars()
                            .map(|(k, v)| format!("{k}={v}\n"))
                            .collect::<String>()
                            .into_bytes()
                    })
                },
                |forked| u32::try_from(forked.pid()).ok(),
            )
            .unwrap();
            match forked.collect(std::time::Duration::from_secs(10)) {
                Ok(said) if said == b"ONLY=1\n" => {}
                other => {
                    failed = Some(format!("{other:?}"));
                    break;
                }
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for spawner in spawners {
            spawner.join().unwrap();
        }
        assert!(
            failed.is_none(),
            "a child did not end with the spec's environment: {failed:?}"
        );
    }

    /// Creates from many threads of one process (as kithd's are, from its tokio workers) all return:
    /// libcontainer clones its intermediate process with a raw `clone3`, which a thread of this
    /// process may have caught holding a lock, and that child then waits for it forever. Each create
    /// fails the same way (the rootfs is a file), so the test needs no image: only that every one
    /// of them says so within the watchdog.
    #[test]
    fn create_from_many_threads() {
        if !delegated_or_skip() {
            return;
        }
        const THREADS: usize = 8;
        const EACH: usize = 6;
        let root = std::env::temp_dir().join(format!("kith-create-threads-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = std::sync::Arc::new(Runtime::new(root.join("runtime")).unwrap());
        let rootfs = root.join("rootfs-is-a-file");
        fs::write(&rootfs, "").unwrap();
        let image = std::sync::Arc::new(Image {
            rootfs,
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        });
        let (sender, receiver) = std::sync::mpsc::channel();
        for thread in 0..THREADS {
            let (runtime, image, sender, root) = (runtime.clone(), image.clone(), sender.clone(), root.clone());
            std::thread::spawn(move || {
                for n in 0..EACH {
                    // the pid keeps two runs of this test (two lanes) off one cgroup
                    let id = format!("many-{}-{thread}-{n}", std::process::id());
                    let (out, err) = (
                        File::create(root.join(format!("{id}.out"))).unwrap(),
                        File::create(root.join(format!("{id}.err"))).unwrap(),
                    );
                    let said = runtime
                        .create(&id, &image, &Unit::default(), out, err)
                        .err()
                        .map(|e| e.to_string());
                    let _ = sender.send(said);
                }
            });
        }
        drop(sender);
        let watchdog = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let mut said = Vec::new();
        while said.len() < THREADS * EACH {
            let left = watchdog.saturating_duration_since(std::time::Instant::now());
            match receiver.recv_timeout(left) {
                Ok(one) => said.push(one),
                Err(e) => panic!(
                    "only {} of {} creates returned within 120 s ({e}): one is stuck",
                    said.len(),
                    THREADS * EACH
                ),
            }
        }
        // (A runner's cgroup may take no pids limit: every create fails before the rootfs.)
        if let Some(said) = said.iter().flatten().find(|said| cgroup_skip(said).is_some()) {
            let _ = fs::remove_dir_all(&root);
            return skip_note(said);
        }
        for said in &said {
            let said = said.as_deref().expect("a rootfs that is a file makes no container");
            assert!(said.contains("failed to prepare rootfs"), "{said}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// A container made from a thread that blocks SIGINT, SIGTERM and SIGCHLD (as kithd's tokio
    /// threads do, from the keeper's mask) runs its process with nothing blocked: libcontainer
    /// resets no mask, and a pod that has SIGTERM blocked never hears `kith stop`; nor does it
    /// ignore SIGPIPE, which Rust's runtime sets in this process. (Read from the init process's
    /// own status, which the program keeps when it execs.)
    #[test]
    fn container_starts_with_no_signal_blocked() {
        if !delegated_or_skip() {
            return;
        }
        let root = std::env::temp_dir().join(format!("kith-sigblk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        let rootfs = root.join("rootfs");
        for dir in ["dev", "etc", "proc", "run", "sys", "tmp", "bin"] {
            fs::create_dir_all(rootfs.join(dir)).unwrap();
        }
        fs::copy("/bin/true", rootfs.join("bin/true")).unwrap();
        let image = Image {
            rootfs,
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let (out, err) = (
            File::create(root.join("out")).unwrap(),
            File::create(root.join("err")).unwrap(),
        );
        let made = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // (This thread's mask only.)
                    use nix::sys::signal::{SigSet, SigmaskHow, Signal, pthread_sigmask};
                    let mut set = SigSet::empty();
                    for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGCHLD] {
                        set.add(signal);
                    }
                    pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&set), None).unwrap();
                    runtime.create("sigblk", &image, &Unit::default(), out, err)
                })
                .join()
                .unwrap()
        });
        let handle = match made {
            Err(e) if cgroup_skip(&e.to_string()).is_some() => {
                let _ = fs::remove_dir_all(&root);
                return skip_note(&e.to_string());
            }
            made => made.unwrap(),
        };
        let status = fs::read_to_string(format!("/proc/{}/status", handle.pid())).unwrap();
        let blocked = status
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"))
            .map(str::trim);
        let ignored = status
            .lines()
            .find_map(|line| line.strip_prefix("SigIgn:"))
            .map(|hex| u64::from_str_radix(hex.trim(), 16).unwrap());
        handle.discard(&root.join("runtime/state/sigblk"));
        let _ = fs::remove_dir_all(&root);
        assert_eq!(
            blocked,
            Some("0000000000000000"),
            "the container's process blocks signals"
        );
        // (Rust's runtime ignores SIGPIPE in this process, and an ignored signal survives the exec:
        // bit 13, 0x1000.)
        assert_eq!(
            ignored.map(|ignored| ignored & 0x1000),
            Some(0),
            "the container's process ignores SIGPIPE: {ignored:x?}"
        );
    }

    /// A process that holds many files (kithd with ~1,010 open, or this suite while its give walks
    /// run) still starts a container and enters one: youki's init and a tenant's intermediate keep
    /// every inherited descriptor until late in their setup, so an open-file limit of 1024 set
    /// before that fails their opens (BrokenChannel or "io error" at create, EMFILE at enter).
    /// Both programs still run with soft 1024 and kithd's hard limit.
    #[test]
    fn a_container_starts_while_this_process_holds_many_files() {
        use nix::sys::resource::{Resource, getrlimit, setrlimit};
        if !delegated_or_skip() {
            return;
        }
        let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        if hard < 4096 {
            return report_skip("skipped: this process's hard open-file limit is under 4096");
        }
        // (Put back when the test ends however it ends: the other tests of this process run with it.)
        struct Restore(u64, u64);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = setrlimit(Resource::RLIMIT_NOFILE, self.0, self.1);
            }
        }
        let _restore = Restore(soft, hard);
        setrlimit(Resource::RLIMIT_NOFILE, hard, hard).unwrap();
        let cap = fs::read_to_string("/proc/sys/fs/nr_open")
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap();
        let want = container_nofile(hard.min(cap));
        let hold = || -> Vec<File> { (0..1100).map(|_| File::open("/dev/null").unwrap()).collect() };
        // The program of `pid` ran (an Entry that failed leaves a zombie `youki:[2:INIT]`), and
        // its open-file limits.
        let ran = |pid: i32| {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let comm = || fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            while comm().trim() != "sleep" && std::time::Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let limits = fs::read_to_string(format!("/proc/{pid}/limits")).unwrap_or_default();
            let line = limits
                .lines()
                .find(|l| l.starts_with("Max open files"))
                .unwrap_or_default();
            let numbers: Vec<u64> = line.split_whitespace().filter_map(|w| w.parse().ok()).collect();
            (comm().trim().to_string(), numbers)
        };
        let root = std::env::temp_dir().join(format!("kith-manyfiles-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        host_rootfs(&root.join("rootfs"), &["sleep"]);
        let image = Image {
            rootfs: root.join("rootfs"),
            entrypoint: vec!["/bin/sleep".into(), "300".into()],
            ..Image::default()
        };
        let (out, err) = (
            File::create(root.join("out")).unwrap(),
            File::create(root.join("err")).unwrap(),
        );
        let held = hold();
        let made = runtime.create("manyfiles", &image, &Unit::default(), out, err);
        let mut handle = match made {
            Err(e) if cgroup_skip(&e.to_string()).is_some() => {
                let _ = fs::remove_dir_all(&root);
                return skip_note(&e.to_string());
            }
            Err(e) => {
                let _ = fs::remove_dir_all(&root);
                panic!("a create while 1100 files are held: {e}");
            }
            Ok(handle) => handle,
        };
        let started = handle.start();
        drop(held);
        let init = ran(handle.pid());
        let said = fs::read_to_string(root.join("err")).unwrap_or_default();
        let held = hold();
        let entered = enter(&root.join("runtime"), "manyfiles", &["/bin/sleep".into(), "30".into()]);
        drop(held);
        let tenant = entered
            .as_ref()
            .map(|entered| ran(entered.pid()))
            .map_err(|e| e.to_string());
        drop(entered);
        handle.discard(&root.join("runtime/state/manyfiles"));
        let _ = fs::remove_dir_all(&root);
        started.unwrap();
        assert_eq!(init, ("sleep".into(), vec![want.0, want.1]), "the init: {said}");
        assert_eq!(said, "", "the init's stderr");
        assert_eq!(tenant, Ok(("sleep".into(), vec![want.0, want.1])), "the tenant");
    }

    /// A rootfs of this host's own programs: each of `bins` under `/bin`, and the libraries
    /// `ldd` names for it at the same paths.
    fn host_rootfs(rootfs: &Path, bins: &[&str]) {
        for dir in [
            "dev", "etc", "proc", "run", "sys", "tmp", "bin", "lib", "lib64", "usr/lib",
        ] {
            fs::create_dir_all(rootfs.join(dir)).unwrap();
        }
        for bin in bins {
            let from = Path::new("/usr/bin").join(bin);
            fs::copy(&from, rootfs.join("bin").join(bin)).unwrap();
            // (Awaited: another test's `reap_orphans` takes any other child.)
            let mut ldd = Command::new("ldd");
            ldd.arg(&from).stdout(std::process::Stdio::piped());
            let (ldd, _awaited) = spawn_awaited(|| ldd.spawn(), |child| Some(child.id())).unwrap();
            let listed = ldd.wait_with_output().unwrap();
            for lib in String::from_utf8_lossy(&listed.stdout)
                .lines()
                .filter_map(|line| line.split_whitespace().find(|word| word.starts_with('/')))
            {
                let to = rootfs.join(lib.trim_start_matches('/'));
                fs::create_dir_all(to.parent().unwrap()).unwrap();
                let _ = fs::copy(lib, to);
            }
        }
    }

    #[test]
    fn enter_failure_after_start_ends_only_the_entry_group() {
        let dir = std::env::temp_dir().join(format!("kith-entry-failed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup.subtree_control"), "").unwrap();
        fs::write(dir.join("cgroup.kill"), "0").unwrap();
        for reply in [err("helper timed out"), Ok(vec![]), Ok(vec![1, b'x'])] {
            let group = entry_cgroup(&dir).unwrap().unwrap();
            let marker = group.path().join("cgroup.kill");
            fs::write(&marker, "0").unwrap();
            assert!(finish_entry(Some(group), reply, "test", "").is_err());
            assert_eq!(fs::read_to_string(marker).unwrap(), "1");
            assert_eq!(fs::read_to_string(dir.join("cgroup.kill")).unwrap(), "0");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn kill_cgroup_uses_the_kernel_file_or_falls_back_to_listed_processes() {
        use std::os::unix::process::ExitStatusExt;
        let dir = std::env::temp_dir().join(format!("kith-entry-kill-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let kill = dir.join("cgroup.kill");
        fs::write(&kill, "0").unwrap();
        kill_cgroup(&dir).unwrap();
        assert_eq!(fs::read_to_string(&kill).unwrap(), "1");
        fs::remove_file(&kill).unwrap();
        assert!(kill_cgroup(&dir).is_err(), "the group's process list is missing");
        let mut sleep = Command::new("sleep");
        sleep.arg("5");
        let (mut child, _awaited) = spawn_awaited(|| sleep.spawn(), |child| Some(child.id())).unwrap();
        fs::write(dir.join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
        kill_cgroup(&dir).unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(9));
        assert!(!kill.exists());
        fs::remove_dir_all(&dir).unwrap();
        kill_cgroup(&dir).unwrap();
    }

    /// Use a real container and check only its entry cgroup. One child of the shell
    /// starts a new session, so a signal to the shell's process group would miss it.
    #[test]
    fn enter_children_are_killed_on_disconnect() {
        if !nix::unistd::geteuid().is_root() {
            return report_skip("enter_children_are_killed needs a root host");
        }
        let root = std::env::temp_dir().join(format!("kith-enter-tree-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let state = root.join("runtime");
        let runtime = Runtime::new(state.clone()).unwrap();
        host_rootfs(&root.join("rootfs"), &["sleep", "sh", "setsid"]);
        let image = Image {
            rootfs: root.join("rootfs"),
            entrypoint: vec!["/bin/sleep".into(), "300".into()],
            ..Image::default()
        };
        let out = File::create(root.join("out")).unwrap();
        let err = File::create(root.join("err")).unwrap();
        let mut handle = runtime
            .create("enter-tree", &image, &Unit::default(), out, err)
            .unwrap();
        handle.start().unwrap();
        let argv = ["/bin/sh", "-c", "/bin/setsid /bin/sleep 300 & /bin/sleep 300 & wait"].map(String::from);
        let entry = enter(&state, "enter-tree", &argv).unwrap();
        let waited = |ready: &dyn Fn() -> bool| {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !ready() && std::time::Instant::now() < end {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ready()
        };
        let child = entry.entry.as_ref().map(|group| group.path().to_path_buf());
        let started = child.as_ref().is_some_and(|group| {
            waited(&|| {
                let procs = fs::read_to_string(group.join("cgroup.procs")).unwrap_or_default();
                procs.lines().count() >= 3
                    && procs.lines().filter_map(|p| p.parse::<i32>().ok()).any(|pid| {
                        let pid = Pid::from_raw(pid);
                        pid != entry.pid && nix::unistd::getsid(Some(pid)) == Ok(pid)
                    })
            })
        });
        entry.kill();
        entry.wait().unwrap();
        let gone = child.as_ref().is_some_and(|group| waited(&|| !has_processes(group)));
        drop(entry);
        let init_alive = handle.try_wait().unwrap().is_none();
        let _ = handle.kill();
        let _ = handle.wait();
        let _ = handle.delete();
        let _ = fs::remove_dir_all(&root);
        assert!(
            started,
            "expected both children in a private entry cgroup, including a new session leader"
        );
        assert!(gone, "the disconnected session still has processes");
        assert!(init_alive, "the container's init must stay up");
    }

    /// A process entered into a running container runs in its pid and mount namespaces (it sees
    /// the container's own init as pid 1, and the image's files), takes input and gives output
    /// by the pipes it is handed, and its exit status is the one `wait` returns; a program the
    /// image lacks is an error, not a hang.
    #[test]
    fn enter_runs_a_process_in_the_containers_namespaces() {
        if !delegated_or_skip() {
            return;
        }
        use std::io::Read;
        let root = std::env::temp_dir().join(format!("kith-enter-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        host_rootfs(&root.join("rootfs"), &["sleep", "sh", "cat"]);
        let image = Image {
            rootfs: root.join("rootfs"),
            entrypoint: vec!["/bin/sleep".into(), "300".into()],
            ..Image::default()
        };
        let (out, err) = (
            File::create(root.join("out")).unwrap(),
            File::create(root.join("err")).unwrap(),
        );
        let mut handle = match runtime.create("enter1", &image, &Unit::default(), out, err) {
            Err(e) if cgroup_skip(&e.to_string()).is_some() => {
                let _ = fs::remove_dir_all(&root);
                return skip_note(&e.to_string());
            }
            made => made.unwrap(),
        };
        handle.start().unwrap();
        let state = root.join("runtime");
        // A create takes FORKING and then the awaited list; so `enter` must too, and never hold
        // the list while it waits for FORKING (two threads, one holding each, wait for ever).
        // Here a thread is held at FORKING, and the list must be free while it waits.
        let forking = FORKING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let waiting = std::thread::spawn({
            let state = state.clone();
            move || enter(&state, "enter1", &["/bin/cat".into()]).map(drop)
        });
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < until
            && !fs::read_dir(&state)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with(SCRATCH))
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // (Past the scratch copy, the next thing `enter` does is take its locks.)
        std::thread::sleep(std::time::Duration::from_millis(200));
        // (A sweep or a start on another test's thread may hold the list for a moment: retry.)
        let list_free = (0..100).any(|_| {
            AWAITED.try_lock().is_ok() || {
                std::thread::sleep(std::time::Duration::from_millis(10));
                false
            }
        });
        drop(forking);
        let _ = waiting.join();
        assert!(
            list_free,
            "enter holds the awaited list while it waits for FORKING: a create holding FORKING waits for the list, and neither goes on"
        );
        let run = |argv: &[&str], input: &str| {
            let argv: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
            let mut entered = enter(&state, "enter1", &argv)?;
            let mut stdin = entered.stdin.take().unwrap();
            stdin.write_all(input.as_bytes()).unwrap();
            drop(stdin);
            let (mut out, mut err) = (String::new(), String::new());
            entered.stdout.take().unwrap().read_to_string(&mut out).unwrap();
            entered.stderr.take().unwrap().read_to_string(&mut err).unwrap();
            Ok::<_, crate::Error>((out, err, entered.wait()?))
        };
        let seen = run(&["/bin/cat", "/proc/1/cmdline"], "");
        let echoed = run(&["/bin/sh", "-c", "cat; echo oops >&2; exit 7"], "hello");
        // The user, capabilities and seccomp filter of the process are the container init's own, not
        // those of the helper that joined its user namespace to make it.
        let mine = |pid: &str| {
            let said = run(&["/bin/cat", &format!("/proc/{pid}/status")], "").unwrap().0;
            let keep = [
                "Uid:",
                "Gid:",
                "CapInh:",
                "CapPrm:",
                "CapEff:",
                "CapBnd:",
                "CapAmb:",
                "NoNewPrivs:",
                "Seccomp:",
            ];
            said.lines()
                .filter(|l| keep.iter().any(|k| l.starts_with(k)))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let (tenant, init) = (mine("self"), mine("1"));
        let missing = run(&["/bin/nothing"], "").map(|_| ());
        // One dropped unwaited is ended (zombie or gone: its parent here has not reaped it).
        let dropped = enter(&state, "enter1", &["/bin/sleep".into(), "300".into()]).map(|entered| {
            let pid = entered.pid();
            drop(entered);
            let ended = || match fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => stat
                    .rsplit(')')
                    .next()
                    .is_some_and(|rest| rest.trim_start().starts_with('Z')),
                Err(_) => true,
            };
            let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !ended() && std::time::Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            ended()
        });
        // One killed takes what it started with it: `sh -c 'sleep 300; true'` has a sleep to end too.
        let tree = enter(
            &state,
            "enter1",
            &["/bin/sh".into(), "-c".into(), "sleep 300; true".into()],
        )
        .map(|entered| {
            let ppid = |pid: i32| {
                let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
                stat.rsplit(')').next()?.split_whitespace().nth(1)?.parse::<i32>().ok()
            };
            let ended = |pid: i32| match fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => stat
                    .rsplit(')')
                    .next()
                    .is_some_and(|rest| rest.trim_start().starts_with('Z')),
                Err(_) => true,
            };
            let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut child = None;
            while child.is_none() && std::time::Instant::now() < until {
                child = fs::read_dir("/proc")
                    .unwrap()
                    .flatten()
                    .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
                    .find(|p| ppid(*p) == Some(entered.pid()));
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            entered.kill();
            let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while child.is_some_and(|c| !ended(c)) && std::time::Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            child.is_some_and(ended)
        });
        let _ = handle.kill();
        // (A process that failed to start is left a zombie in the container's pid namespace, which
        // its init waits for before it ends: kithd's reaper takes it, here the test does.)
        while let Ok(None) = handle.try_wait() {
            reap_orphans(&[handle.pid()]);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = handle.delete();
        let _ = fs::remove_dir_all(&root);
        let (out, _, code) = seen.unwrap();
        assert!(
            out.starts_with("/bin/sleep"),
            "pid 1 of the container is its init: {out:?}"
        );
        assert_eq!(code, 0);
        assert_eq!(echoed.unwrap(), ("hello".into(), "oops\n".into(), 7));
        assert!(missing.is_err(), "a program the image lacks");
        assert!(
            dropped.unwrap(),
            "a process dropped with no one to wait for it is ended"
        );
        assert!(tree.unwrap(), "a process killed takes its children with it");
        assert_eq!(tenant, init, "the tenant has its init's user, capabilities and filter");
        assert!(
            init.iter().any(|l| l.starts_with("Seccomp:") && l.ends_with('2')),
            "{init:?}"
        );
        assert!(init.len() >= 9, "{init:?}");
    }

    /// The environment variable that makes this test binary a child of an await test, and its mode.
    const AWAIT_CHILD: &str = "KITH_TEST_AWAIT_CHILD";

    /// The name of the test `name` as `--exact` takes it, in this module.
    fn this_test(name: &str) -> String {
        format!("{}::{name}", module_path!().split_once("::").unwrap().1)
    }

    /// The child of an await test: this test binary, run as the test `name` alone, its stdin the gate.
    fn await_child(name: &str, mode: &str) -> std::process::Child {
        let mut again = Command::new(std::env::current_exe().unwrap());
        again
            .args(["--exact", &this_test(name)])
            .env(AWAIT_CHILD, mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::null());
        // (Awaited to this process's end: another test's `reap_orphans` takes any other child.)
        let (child, awaited) = spawn_awaited(|| again.spawn(), |child| Some(child.id())).unwrap();
        std::mem::forget(awaited);
        child
    }

    /// What the child of an await test does, by its mode: `hold` makes itself not dumpable (as the init is
    /// until its exec) and waits for its gate, then execs `sleep`; `stall` waits for its gate and exits; `exit`
    /// exits at once.
    fn await_child_body(mode: &str) -> ! {
        let mut byte = [0u8; 1];
        match mode {
            "hold" => {
                nix::sys::prctl::set_dumpable(false).unwrap();
                let _ = io::Read::read(&mut io::stdin(), &mut byte);
                let err = std::os::unix::process::CommandExt::exec(Command::new("/bin/sleep").arg("30"));
                panic!("exec of sleep failed: {err}");
            }
            "stall" => {
                let _ = io::Read::read(&mut io::stdin(), &mut byte);
                std::process::exit(0)
            }
            _ => std::process::exit(0),
        }
    }

    /// `await_exec` holds while the init is not dumpable (its exe and namespaces are refused to this
    /// process, so the refusal is "not yet"), and returns once it has exec'd its program.
    #[test]
    fn await_exec_holds_until_the_child_has_exec_d_its_program() {
        if let Ok(mode) = std::env::var(AWAIT_CHILD) {
            await_child_body(&mode);
        }
        // (Not for a root kithd: root may read a non-dumpable process, so there is no refusal to wait for.)
        if nix::unistd::Uid::effective().is_root() {
            eprintln!("skipped: root reads a non-dumpable process's exe");
            return;
        }
        let own = fs::metadata("/proc/self/exe").unwrap();
        let mut child = await_child("await_exec_holds_until_the_child_has_exec_d_its_program", "hold");
        let pid = child.id() as i32;
        let start = started(Pid::from_raw(pid)).unwrap();
        let mut gate = child.stdin.take().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            fs::metadata(format!("/proc/{pid}/exe")).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied),
            "a non-dumpable child refuses its exe to this process"
        );
        let waiter = std::thread::spawn(move || await_exec(pid, start, std::time::Duration::from_secs(10)));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!waiter.is_finished(), "it held on while the child was not dumpable");
        io::Write::write_all(&mut gate, b"x").unwrap();
        let held = waiter.join().unwrap();
        assert!(held.is_ok(), "{held:?}");
        let exe = fs::metadata(format!("/proc/{pid}/exe")).unwrap();
        assert_ne!((exe.dev(), exe.ino()), (own.dev(), own.ino()), "it held until the exec");
        let _ = child.kill();
        let _ = child.wait();
    }

    /// `await_exec` says why it stops: a process that has exited, and a pid whose process is another one
    /// (the start time differs), are "not running", at once.
    #[test]
    fn await_exec_says_when_the_init_has_exited_or_is_another_process() {
        if let Ok(mode) = std::env::var(AWAIT_CHILD) {
            await_child_body(&mode);
        }
        let mut child = await_child("await_exec_says_when_the_init_has_exited_or_is_another_process", "exit");
        let pid = child.id() as i32;
        let start = started(Pid::from_raw(pid)).unwrap();
        let at = std::time::Instant::now();
        let ended = await_exec(pid, start, std::time::Duration::from_secs(5));
        assert_eq!(ended, Err("it is not running".to_string()));
        let other = await_exec(pid, start.wrapping_add(1), std::time::Duration::from_secs(5));
        assert_eq!(other, Err("it is not running".to_string()));
        assert!(
            at.elapsed() < std::time::Duration::from_secs(4),
            "it gave up at once: {:?}",
            at.elapsed()
        );
        let _ = child.wait();
    }

    /// A program that never starts is a plain error after the wait, not a silent carry on.
    #[test]
    fn await_exec_gives_up_with_its_reason_when_the_program_never_starts() {
        if let Ok(mode) = std::env::var(AWAIT_CHILD) {
            await_child_body(&mode);
        }
        let mut child = await_child(
            "await_exec_gives_up_with_its_reason_when_the_program_never_starts",
            "stall",
        );
        let pid = child.id() as i32;
        let start = started(Pid::from_raw(pid)).unwrap();
        let at = std::time::Instant::now();
        let gave_up = await_exec(pid, start, std::time::Duration::from_secs(1));
        assert_eq!(gave_up, Err("its program has not started after 1 seconds".to_string()));
        assert!(at.elapsed() >= std::time::Duration::from_secs(1), "{:?}", at.elapsed());
        let _ = child.kill();
        let _ = child.wait();
    }

    /// A delete does not block on an init that cannot end yet: while a tenant it left is a zombie in
    /// its pid namespace, the init waits for that zombie to be taken, and what takes it (kithd's
    /// `reap_orphans`, at the end of the pass whose stop is waiting for this delete) never runs.
    #[test]
    fn delete_does_not_wait_for_an_init_held_by_a_tenants_zombie() {
        if !delegated_or_skip() {
            return;
        }
        let root = std::env::temp_dir().join(format!("kith-enter-del-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        host_rootfs(&root.join("rootfs"), &["sleep", "true"]);
        let image = Image {
            rootfs: root.join("rootfs"),
            entrypoint: vec!["/bin/sleep".into(), "300".into()],
            ..Image::default()
        };
        let (out, err) = (
            File::create(root.join("out")).unwrap(),
            File::create(root.join("err")).unwrap(),
        );
        let mut handle = match runtime.create("enterdel1", &image, &Unit::default(), out, err) {
            Err(e) if cgroup_skip(&e.to_string()).is_some() => {
                let _ = fs::remove_dir_all(&root);
                return report_skip(&cgroup_skip(&e.to_string()).unwrap());
            }
            made => made.unwrap(),
        };
        handle.start().unwrap();
        // (No wait here: `enter` waits for the init's exec itself, which is the thing this test is about.)
        // A tenant that ended, with no one to take its status: a zombie of the init's pid namespace.
        let tenant = enter(&root.join("runtime"), "enterdel1", &["/bin/true".into()]).unwrap();
        let pid = tenant.pid();
        let zombie = || {
            fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|stat| stat.rsplit(')').next().is_some_and(|r| r.trim_start().starts_with('Z')))
        };
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !zombie() && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(zombie(), "the tenant ended and is waiting to be taken");
        drop(tenant);
        let (done, said) = std::sync::mpsc::channel();
        let deleting = std::thread::spawn(move || done.send(handle.delete().is_ok()));
        let finished = said.recv_timeout(std::time::Duration::from_secs(15));
        // (What kithd's reaper does next: the init ends once the zombie is taken.)
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !deleting.is_finished() && std::time::Instant::now() < until {
            reap_orphans(&[]);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        reap_orphans(&[]);
        let _ = fs::remove_dir_all(&root);
        assert!(
            finished.is_ok(),
            "the delete waited for an init that the reaper after it was to free"
        );
    }

    /// An init's spec as a root kithd writes it: a user with its group said once more, and the
    /// namespaces, capabilities and seccomp filter a tenant must have as well.
    fn init_spec_with_groups() -> Spec {
        let mut spec = oci_spec::runtime::Spec::default();
        let user = UserBuilder::default()
            .uid(1234u32)
            .gid(5678u32)
            .additional_gids(vec![5678u32]);
        let mut process = spec.process().clone().unwrap();
        process.set_user(user.build().unwrap());
        process.set_no_new_privileges(Some(true));
        spec.set_process(Some(process));
        let mut linux = spec.linux().clone().unwrap_or_default();
        let filter = oci_spec::runtime::LinuxSeccompBuilder::default()
            .default_action(oci_spec::runtime::LinuxSeccompAction::ScmpActErrno)
            .build()
            .unwrap();
        linux.set_seccomp(Some(filter));
        spec.set_linux(Some(linux));
        spec.set_root(Some(RootBuilder::default().path("rootfs").build().unwrap()));
        spec
    }

    /// The copy a tenant is validated against differs from the init's spec in the one field that
    /// a user namespace refuses (`process.user.additionalGids`): its namespaces, capabilities,
    /// seccomp filter and the rest are the init's own, and a relative root stays where it was.
    #[test]
    fn enter_scratch_spec_drops_only_additional_gids() {
        let init = init_spec_with_groups();
        let copy = scratch_spec(&init, Path::new("/bundle"));
        let user = copy.process().as_ref().unwrap().user();
        assert_eq!((user.uid(), user.gid(), user.additional_gids()), (1234, 5678, &None));
        // Put the one field back and the copy is the init's spec, but for the root's path.
        let (mut back, mut same) = (copy.clone(), init.clone());
        let mut process = back.process().clone().unwrap();
        process.set_user(init.process().as_ref().unwrap().user().clone());
        back.set_process(Some(process));
        assert_eq!(back.root().as_ref().unwrap().path(), Path::new("/bundle/rootfs"));
        same.set_root(back.root().clone());
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(&same).unwrap()
        );
        let (a, b) = (copy.linux().as_ref().unwrap(), init.linux().as_ref().unwrap());
        assert_eq!(a.namespaces(), b.namespaces());
        assert_eq!(a.seccomp(), b.seccomp());
        assert!(a.seccomp().is_some());
        let caps = |spec: &Spec| spec.process().as_ref().unwrap().capabilities().clone();
        assert_eq!(caps(&copy), caps(&init));
    }

    /// A shifted pod's init has its root at `STAGE/root`, a mount only its own mount namespace has:
    /// libcontainer's tenant canonicalizes the root of the spec it loads (`canonicalize_rootfs`)
    /// from the node, and failed on it with "oci spec error". The copy names a root that is there.
    #[test]
    fn enter_scratch_spec_has_a_root_the_node_can_canonicalize() {
        let mut init = init_spec_with_groups();
        let root = RootBuilder::default()
            .path(Path::new(STAGE).join("root"))
            .readonly(true);
        init.set_root(Some(root.build().unwrap()));
        let bundle = std::env::temp_dir();
        assert!(
            init.clone().canonicalize_rootfs(&bundle).is_err(),
            "the failure this is for"
        );
        let mut copy = scratch_spec(&init, &bundle);
        copy.canonicalize_rootfs(&bundle).unwrap();
        assert_eq!(copy.root().as_ref().unwrap().path(), Path::new("/"));
        assert_eq!(copy.root().as_ref().unwrap().readonly(), Some(true));
    }

    /// What libcontainer's top error leaves out is said: the cause of an "oci spec error".
    #[test]
    fn enter_error_says_its_causes() {
        let cause = Spec::load(std::env::temp_dir().join("kith-no-such-config.json")).unwrap_err();
        let top = libcontainer::error::LibcontainerError::from(cause);
        let said = with_sources(&top);
        assert!(said.starts_with("oci spec error: "), "{said}");
        assert!(
            said.contains("kith-no-such-config.json") || said.to_lowercase().contains("no such file"),
            "{said}"
        );
    }

    /// What a caller of `enter` is told of a refusal is its innermost cause, and never the scratch
    /// directory's path (kithd's, T-1557); the node's log keeps the whole chain. The cause here is a
    /// real one, from a config that is not there under a scratch directory.
    #[test]
    fn enter_refusal_tells_the_last_cause_and_no_scratch_path() {
        #[derive(Debug)]
        struct Outer(std::io::Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "oci spec error")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let scratch = std::env::temp_dir().join("enter-scratch-4242-7");
        let inner = scratch.join("c").join("config.json");
        let cause = Outer(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no such file: {}", inner.display()),
        ));
        let whole = with_sources(&cause);
        let payload = format!("{}\0{whole}", last_cause(&cause));
        let (logged, told) = refusal(payload.as_bytes(), &scratch.display().to_string());
        assert_eq!(logged, whole, "the node's log keeps the whole chain");
        assert_eq!(told, "no such file: the scratch directory/c/config.json");
    }

    /// A tenant's open-file limit is the stored one, and never above kithd's hard limit, which a process
    /// that is not root cannot raise (T-1397), in either direction.
    #[test]
    fn tenant_nofile_is_the_stored_limit_but_no_higher_than_kithds() {
        assert_eq!(
            tenant_nofile(4096, 65536),
            4096,
            "a stored limit kithd can hold is kept"
        );
        assert_eq!(
            tenant_nofile(65536, 4096),
            4096,
            "a stored one above kithd's is cut to it"
        );
        assert_eq!(tenant_nofile(1024, 1024), 1024);
    }

    /// A file of a scratch directory is written new, 0600, and never through a link planted at its name:
    /// the link is refused and its target left alone. process.json is written this way (T-1397).
    #[test]
    fn scratch_files_are_written_new_private_and_never_through_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kith-private-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let elsewhere = dir.join("elsewhere");
        fs::write(&elsewhere, b"untouched").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("process.json")).unwrap();
        assert!(
            write_private(&dir, "process.json", b"{}").is_err(),
            "a planted link is refused"
        );
        assert_eq!(fs::read(&elsewhere).unwrap(), b"untouched");
        write_private(&dir, "state.json", b"{}").unwrap();
        let mode = fs::metadata(dir.join("state.json")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The sweep of the runtime's directory keeps the scratch directory of an enter in progress (this
    /// process's own, by its start time too) and removes one a pid that is gone left, one a later process
    /// given this pid left (the same pid, another start time: a kithd that ended), one with a name no
    /// scratch has, and leaves what is not a scratch directory alone (T-1395: it removed every one).
    #[test]
    fn scratch_sweep_keeps_a_live_enter_and_removes_the_rest() {
        let root = TempDir(std::env::temp_dir().join(format!("kith-sweep-{}", std::process::id())));
        let _ = fs::remove_dir_all(&root.0);
        fs::create_dir_all(&root.0).unwrap();
        let state = libcontainer::container::State {
            id: "c".into(),
            bundle: "/old/bundle".into(),
            ..Default::default()
        };
        let init = init_spec_with_groups();
        let live = Scratch::new(&root.0, "c", &state, &init).unwrap();
        let live_dir = live.root().to_path_buf();
        let dead = root.0.join("enter-scratch-4000000000-1-0");
        fs::create_dir_all(dead.join("c")).unwrap();
        let reused = root.0.join(format!("enter-scratch-{}-1-0", std::process::id()));
        fs::create_dir_all(&reused).unwrap();
        let stale = root.0.join("enter-scratch-not-a-name");
        fs::create_dir_all(&stale).unwrap();
        let other = root.0.join("not-a-scratch");
        fs::create_dir_all(&other).unwrap();
        sweep_scratch(&root.0).unwrap();
        assert!(live_dir.exists(), "a live enter's directory is kept");
        assert!(!dead.exists(), "a dead pid's directory is removed");
        assert!(
            !reused.exists(),
            "a pid reused by a process that started later does not keep it"
        );
        assert!(!stale.exists(), "a name no scratch has is removed");
        assert!(other.exists(), "what is not a scratch directory is left alone");
        drop(live);
        assert!(!live_dir.exists(), "its own directory goes when it is dropped");
    }

    /// Two enters at once get two scratch directories, each removed when its enter is done (T-1395).
    #[test]
    fn concurrent_scratch_dirs_are_distinct_and_removed_on_drop() {
        let root = std::env::temp_dir().join(format!("kith-concurrent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let state = libcontainer::container::State {
            id: "c".into(),
            bundle: "/old/bundle".into(),
            ..Default::default()
        };
        let init = init_spec_with_groups();
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| Scratch::new(&root, "c", &state, &init).unwrap());
            let b = scope.spawn(|| Scratch::new(&root, "c", &state, &init).unwrap());
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a.root(), b.root(), "two directories, not one");
        let (pa, pb) = (a.root().to_path_buf(), b.root().to_path_buf());
        drop(a);
        drop(b);
        assert!(!pa.exists() && !pb.exists(), "both are removed");
        let _ = fs::remove_dir_all(&root);
    }

    /// An enter of a process with no process of its own (none in its spec) gets a copy with none
    /// (`scratch_spec` does not make one up).
    #[test]
    fn scratch_spec_with_no_process_has_none() {
        let mut init = init_spec_with_groups();
        init.set_process(None);
        assert!(scratch_spec(&init, &std::env::temp_dir()).process().is_none());
    }

    /// Only the image's root `STAGE/root` is told `/` (T-1557: a prefix match rewrote any root under
    /// `STAGE`); another root there stays as it is.
    #[test]
    fn enter_scratch_spec_keeps_a_root_that_is_not_the_images() {
        let mut init = init_spec_with_groups();
        let other = Path::new(STAGE).join("other");
        init.set_root(Some(
            RootBuilder::default()
                .path(other.clone())
                .readonly(true)
                .build()
                .unwrap(),
        ));
        let copy = scratch_spec(&init, &std::env::temp_dir());
        assert_eq!(copy.root().as_ref().unwrap().path(), other.as_path());
    }

    /// The scratch directory is private to this process's user (0700, its own), holds the copied
    /// state.json (naming the copy as the bundle) and config.json and nothing else, never follows
    /// a link (one planted at its name is refused and its target left alone), and is gone when
    /// dropped.
    #[test]
    fn enter_scratch_dir_is_private_complete_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("kith-scratch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (planted, elsewhere) = (root.join("planted"), root.join("elsewhere"));
        fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &planted).unwrap();
        let state = libcontainer::container::State {
            id: "c".into(),
            bundle: "/old/bundle".into(),
            ..Default::default()
        };
        let init = init_spec_with_groups();
        assert!(
            Scratch::at(planted.clone(), "c", &state, &init).is_err(),
            "a link is not followed"
        );
        assert_eq!(
            fs::read_dir(&elsewhere).unwrap().count(),
            0,
            "nothing was made through it"
        );

        let scratch = Scratch::new(&root, "c", &state, &init).unwrap();
        let dir = scratch.root().to_path_buf();
        let meta = fs::symlink_metadata(&dir).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
        assert_eq!(meta.uid(), nix::unistd::geteuid().as_raw());
        let inner = dir.join("c");
        assert_eq!(fs::metadata(&inner).unwrap().permissions().mode() & 0o7777, 0o700);
        let mut names: Vec<_> = fs::read_dir(&inner)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["config.json", "state.json"]);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "only the container's directory");
        let loaded = Container::load(dir.join("c"));
        // (Its pid is not one: the status is refreshed to stopped, the rest is what was copied.)
        let loaded = loaded.unwrap();
        assert_eq!(loaded.bundle(), &inner);
        let config = Spec::load(inner.join("config.json")).unwrap();
        assert_eq!(config.process().as_ref().unwrap().user().additional_gids(), &None);
        drop(scratch);
        assert!(!dir.exists(), "removed with its guard");
        let _ = fs::remove_dir_all(&root);
    }

    /// Nothing of the scratch copy is left in the runtime directory when `enter` is done with a
    /// container, whether the process started or the program was one the image lacks.
    #[test]
    fn enter_scratch_is_removed_whether_the_tenant_starts_or_not() {
        if !delegated_or_skip() {
            return;
        }
        let root = std::env::temp_dir().join(format!("kith-enter-scratch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        host_rootfs(&root.join("rootfs"), &["sleep", "cat"]);
        let image = Image {
            rootfs: root.join("rootfs"),
            entrypoint: vec!["/bin/sleep".into(), "300".into()],
            ..Image::default()
        };
        let (out, err) = (
            File::create(root.join("out")).unwrap(),
            File::create(root.join("err")).unwrap(),
        );
        let mut handle = match runtime.create("scratch1", &image, &Unit::default(), out, err) {
            Err(e) if cgroup_skip(&e.to_string()).is_some() => {
                let _ = fs::remove_dir_all(&root);
                return skip_note(&e.to_string());
            }
            made => made.unwrap(),
        };
        handle.start().unwrap();
        let state = root.join("runtime");
        let left = || {
            fs::read_dir(&state)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(SCRATCH))
                .count()
        };
        // (Under load the first enter can race the init's own start: a few tries.)
        let started = (0..5).any(|attempt| {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            let ok = enter(&state, "scratch1", &["/bin/cat".into(), "/proc/1/cmdline".into()]);
            ok.map(|entered| entered.wait()).is_ok()
        });
        let missing = enter(&state, "scratch1", &["/bin/nothing".into()]).is_err();
        let not_running = enter(&state, "nothing-here", &["/bin/cat".into()]).is_err();
        let counted = left();
        let _ = handle.kill();
        while let Ok(None) = handle.try_wait() {
            reap_orphans(&[handle.pid()]);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = handle.delete();
        let _ = fs::remove_dir_all(&root);
        assert!(started, "the tenant never entered the running container");
        assert!(missing, "a program the image lacks was not refused");
        assert!(not_running, "entering a container that does not run was not refused");
        assert_eq!(counted, 0, "no scratch copy left behind");
    }

    /// A scratch directory a stopped kithd left (it was killed in an `enter`) is swept by the
    /// next runtime on that directory.
    #[test]
    fn enter_scratch_left_by_a_dead_kithd_is_swept() {
        if !delegated_or_skip() {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("kith-scratch-swept-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(format!("{SCRATCH}stale/c"))).unwrap();
        fs::write(root.join(format!("{SCRATCH}stale/c/state.json")), "{}").unwrap();
        fs::write(root.join("enter-1.log"), "").unwrap();
        let mode = |dir: &str| fs::metadata(root.join(dir)).unwrap().permissions().mode() & 0o7777;
        // (As kithd made it before: open to every user of the machine.)
        fs::create_dir_all(root.join("containers")).unwrap();
        fs::set_permissions(root.join("containers"), fs::Permissions::from_mode(0o755)).unwrap();
        let _runtime = Runtime::new(&root).unwrap();
        assert_eq!((mode("containers"), mode("state")), (0o700, 0o700));
        assert!(!root.join(format!("{SCRATCH}stale")).exists());
        assert!(
            root.join("enter-1.log").exists(),
            "what is not a scratch directory stays"
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// An init whose spec has no process is refused: there is no user to enter as.
    #[test]
    fn enter_refuses_an_init_with_no_process_in_its_spec() {
        let mut spec = oci_spec::runtime::Spec::default();
        assert!(init_process(&spec).is_ok());
        spec.set_process(None);
        assert_eq!(init_process(&spec).unwrap_err(), "its spec has no process");
    }

    /// A process entered into a container whose unit has a user and a working directory runs as
    /// that user, with its groups, in that directory: the init's own, not root in "/". (Root only:
    /// a non-root runtime gives the init no user of its own to compare.)
    #[test]
    fn enter_runs_as_the_inits_user_groups_and_directory() {
        use std::io::Read;
        if !nix::unistd::getuid().is_root() {
            return report_skip("not root: the init's user is not set by the runtime");
        }
        let root = std::env::temp_dir().join(format!("kith-enter-user-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        host_rootfs(&root.join("rootfs"), &["sleep", "sh", "cat"]);
        fs::create_dir_all(root.join("rootfs/work")).unwrap();
        let image = Image {
            rootfs: root.join("rootfs"),
            entrypoint: vec!["/bin/sleep".into(), "300".into()],
            ..Image::default()
        };
        let unit = Unit {
            user: Some(1234),
            working_dir: Some("/work".into()),
            ..Unit::default()
        };
        let (out, err) = (
            File::create(root.join("out")).unwrap(),
            File::create(root.join("err")).unwrap(),
        );
        let mut handle = match runtime.create("enter2", &image, &unit, out, err) {
            Err(e) if cgroup_skip(&e.to_string()).is_some() => {
                let _ = fs::remove_dir_all(&root);
                return skip_note(&e.to_string());
            }
            made => made.unwrap(),
        };
        handle.start().unwrap();
        let state = root.join("runtime");
        let run = |argv: &[&str]| {
            let argv: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
            let mut entered = enter(&state, "enter2", &argv)?;
            drop(entered.stdin.take());
            let mut out = String::new();
            entered.stdout.take().unwrap().read_to_string(&mut out).unwrap();
            Ok::<_, crate::Error>((out, entered.wait()?))
        };
        let mine = |pid: &str| {
            let said = run(&["/bin/cat", &format!("/proc/{pid}/status")]).unwrap().0;
            said.lines()
                .filter(|l| ["Uid:", "Gid:", "Groups:"].iter().any(|k| l.starts_with(k)))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let (tenant, init) = (mine("self"), mine("1"));
        let cwd = run(&["/bin/sh", "-c", "pwd"]);
        let _ = handle.kill();
        while let Ok(None) = handle.try_wait() {
            reap_orphans(&[handle.pid()]);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = handle.delete();
        let _ = fs::remove_dir_all(&root);
        assert_eq!(tenant, init, "the tenant has its init's uid, gid and groups");
        assert!(
            init.iter().any(|l| l.starts_with("Uid:") && l.contains("1234")),
            "the init is the unit's user: {init:?}"
        );
        assert_eq!(cwd.unwrap().0.trim(), "/work", "the init's working directory");
    }

    /// Only the overlay's EPERM is the kernel refusing the overlay root: the other failures of a
    /// create, and EPERM of another mount, are not, and stay errors.
    #[test]
    fn refused_overlay_is_the_only_failure_that_makes_the_root_read_only() {
        // The text a create of this host's overlay root gets (its init process's log, after the top error).
        let refused = r#"failed to prepare rootfs; its init process logged: failed to mount Mount { destination: "/", typ: Some("overlay"), source: Some("overlay"), options: Some(["lowerdir=/r", "upperdir=/b/upper"]) }: syscall; failed to prepare rootfs err=Mount(Syscall(Nix(EPERM)))"#;
        assert!(refuses_overlay(refused));
        let other_mount = r#"failed to prepare rootfs; its init process logged: failed to mount Mount { destination: "/proc", typ: Some("proc") }: syscall; err=Mount(Syscall(Nix(EPERM)))"#;
        assert!(!refuses_overlay(other_mount));
        let missing = r#"failed to prepare rootfs; its init process logged: failed to mount Mount { destination: "/", typ: Some("overlay") }: syscall; err=Mount(Syscall(Nix(ENOENT)))"#;
        assert!(!refuses_overlay(missing));
        assert!(!refuses_overlay("failed to prepare rootfs"));
    }

    /// The overlay's refusal is found in the whole log, not only the part of it an error says: a
    /// first event longer than the error's cut, with the refusal after it, still makes the root
    /// read-only on a retry.
    #[test]
    fn create_error_sees_an_overlay_refusal_past_a_long_first_event() {
        let log = std::env::temp_dir().join(format!("kith-init-log-long-{}", std::process::id()));
        let refused = AtomicBool::new(false);
        let built = logged_build(init_dispatch(&log).unwrap(), &log, &refused, || {
            tracing::error!("{}", "a long first event ".repeat(200));
            tracing::error!("failed to mount {}: Nix(EPERM)", r#"Mount { typ: Some("overlay") }"#);
            Err::<(), _>("failed to prepare rootfs")
        });
        assert!(built.is_err());
        assert!(refused.load(Ordering::Relaxed), "the overlay's refusal is not seen");
    }

    /// Where kithd is not root, a writable unit's root is an overlay first; where the kernel refuses
    /// that, the unit runs with a read-only root and says so, and this runtime does not try the
    /// overlay again. Where the kernel allows it, neither happens. Either way the unit is made.
    /// (It exercises the fallback only on a kernel that refuses overlay in a user namespace, as
    /// this host's hardened kernel does; on one that allows it, it checks the overlay is what is made.)
    #[test]
    fn a_rootless_writable_root_is_read_only_only_where_the_kernel_refuses_overlay() {
        if nix::unistd::getuid().is_root() || !delegated_or_skip() {
            return;
        }
        let root = std::env::temp_dir().join(format!("kith-overlay-refused-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime::new(root.join("runtime")).unwrap();
        // The directories a read-only root needs for its mounts: the image's own, not the pod's.
        let rootfs = root.join("rootfs");
        for dir in ["dev", "etc", "proc", "run", "sys", "tmp", "bin"] {
            fs::create_dir_all(rootfs.join(dir)).unwrap();
        }
        // (Only found, not run: the init process checks the entrypoint is there.)
        fs::copy("/bin/true", rootfs.join("bin/true")).unwrap();
        let image = Image {
            rootfs: rootfs.clone(),
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let unit = Unit {
            writable: true,
            ..Unit::default()
        };
        let files = || {
            (
                File::create(root.join("out")).unwrap(),
                File::create(root.join("err")).unwrap(),
            )
        };
        let (out, err) = files();
        let first = match runtime.create("a", &image, &unit, out, err) {
            Err(e) if cgroup_skip(&e.to_string()).is_some() => {
                let _ = fs::remove_dir_all(&root);
                return skip_note(&e.to_string());
            }
            made => made.unwrap(),
        };
        let refused = runtime.overlay_refused.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            first.note.is_some(),
            refused,
            "the note is there where the overlay is refused, and only then"
        );
        if refused {
            assert_eq!(first.note, Some(ROOT_READ_ONLY));
            assert!(
                !root.join("runtime/containers/a/upper").exists(),
                "a read-only root makes no upper layer"
            );
        }
        // Once refused, the next create does not try the overlay: it is read-only from the start.
        let (out, err) = files();
        let second = runtime.create("b", &image, &unit, out, err).unwrap();
        assert_eq!(second.note.is_some(), refused);
        first.discard(&root.join("runtime/state/a"));
        second.discard(&root.join("runtime/state/b"));
        let _ = fs::remove_dir_all(&root);
    }

    /// A record says a unit's pid, its start time and its mark; a kithd after takes back none
    /// whose pid ended, started at another time, is process 1 or is outside the unit's cgroup
    /// (this test's own process is in no kith- cgroup), and removes each record it did not take.
    #[test]
    fn adopt_takes_no_unit_but_its_own_and_removes_the_records_it_did_not_take() {
        let root = std::env::temp_dir().join(format!("kith-adopt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let records = root.join("units");
        let runtime = Runtime {
            root: root.clone(),
            cgroup_parent: format!("/kith-test-adopt-{}", std::process::id()),
            legacy_parent: None,
            images: ImageStore::new(root.join("images")).unwrap(),
            shim: "/proc/self/exe".into(),
            records: Some(records.clone()),
            output_group: None,
            overlay_refused: AtomicBool::new(false),
        };
        let own = Pid::this();
        let start = started(own).expect("this process's start time");
        let handle = Handle {
            container: None,
            go: None,
            pid: own,
            reaped: true,
            bundle: root.join("containers/own"),
            cgroup: root.join("cgroup"),
            range: None,
            adopted: None,
            note: None,
        };
        runtime.record("own", &handle, "m1");
        assert_eq!(
            fs::read_to_string(records.join("own")).unwrap(),
            format!("{own} {start} m1\n")
        );
        for (id, text) in [
            ("late", format!("{own} {} m", start + 1)),
            ("first", format!("1 {start} m")),
            ("gone", "999999999 1 m".into()),
            ("torn", "12".into()),
        ] {
            fs::write(records.join(id), text).unwrap();
        }
        assert!(runtime.adopt().is_empty());
        assert_eq!(
            fs::read_dir(&records).unwrap().count(),
            0,
            "a record not taken is removed"
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// A unit's processes may sit in its child cgroups (`nested`): `populated` in `cgroup.events`
    /// counts them, where its own `cgroup.procs` is empty.
    #[test]
    fn has_processes_counts_child_cgroups() {
        let cgroup = std::env::temp_dir().join(format!("kith-populated-{}", std::process::id()));
        let _ = fs::remove_dir_all(&cgroup);
        fs::create_dir_all(&cgroup).unwrap();
        fs::write(cgroup.join("cgroup.procs"), "").unwrap();
        fs::write(cgroup.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        assert!(has_processes(&cgroup), "a child cgroup has processes");
        fs::write(cgroup.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert!(!has_processes(&cgroup), "nothing is left in it or below");
        let _ = fs::remove_dir_all(&cgroup);
        assert!(!has_processes(&cgroup), "a cgroup that is gone has none");
    }

    /// A parent we can make a cgroup in: nothing is said and nothing is left behind. One we
    /// cannot (here a path below a file, which fails for root too): the path, the error, that
    /// containers will not start, and the command that runs kithd in the user's systemd.
    #[test]
    fn cgroup_probe_says_where_a_cgroup_cannot_be_made() {
        let root = std::env::temp_dir().join(format!("kith-cgroup-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("user.slice")).unwrap();
        assert_eq!(probe(&root, "/user.slice"), None);
        assert_eq!(
            fs::read_dir(root.join("user.slice")).unwrap().count(),
            0,
            "no cgroup left behind"
        );

        fs::write(root.join("file"), "").unwrap();
        let said = probe(&root, "/file").expect("a file has no cgroups below it");
        for part in [
            root.join("file").to_str().unwrap(),
            "Not a directory",
            "containers will not start",
            "systemd-run --user --scope kithd",
        ] {
            assert!(said.contains(part), "`{part}` is not in: {said}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Where kithd is root and the container has a range: its 65536 ids are the range's, its
    /// root is the image mounted id-mapped (no owner of it changed), each volume is its own
    /// id-mapped mount, and its users are what they would be without the range.
    #[test]
    fn idmapped_a_containers_ids_are_its_range_and_its_image_and_volumes_are_mapped() {
        let (uid, gid) = (nix::unistd::Uid::from_raw(0), nix::unistd::Gid::from_raw(0));
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            rootfs: "/images/x/rootfs".into(),
            ..Image::default()
        };
        let unit = Unit {
            as_image: true,
            writable: true,
            mounts: vec![bind("/srv/data", "/data", false), bind("/srv/ro", "/ro", true)],
            ..Unit::default()
        };
        let base = 3 * RANGE;
        let made = spec_shifted("a", &image, &unit, "/kith/a", Path::new("/b"), (uid, gid), Some(base)).unwrap();
        let linux = made.linux().as_ref().unwrap();
        for maps in [linux.uid_mappings(), linux.gid_mappings()] {
            let maps = maps.as_ref().unwrap();
            assert_eq!(maps.len(), 1);
            assert_eq!(
                (maps[0].container_id(), maps[0].host_id(), maps[0].size()),
                (0, base, RANGE)
            );
        }
        let user = oci_spec::runtime::LinuxNamespaceType::User;
        assert!(linux.namespaces().as_ref().unwrap().iter().any(|ns| ns.typ() == user));
        assert_eq!(
            made.root().as_ref().unwrap().path(),
            Path::new(STAGE).join("root").as_path()
        );
        let mounts = made.mounts().as_ref().unwrap();
        assert_eq!(
            mounts[0].options().as_ref().unwrap(),
            &[
                "lowerdir=/run/kith-stage/root",
                "upperdir=/run/kith-stage/bundle/upper",
                "workdir=/run/kith-stage/bundle/work",
                "userxattr"
            ]
        );
        let source = |at: &str| {
            let found = mounts.iter().find(|m| m.destination() == Path::new(at)).unwrap();
            found.source().clone().unwrap()
        };
        assert_eq!(source("/data"), Path::new("/run/kith-stage/v0"));
        assert_eq!(source("/ro"), Path::new("/run/kith-stage/v1"));
        // Its root is the range's first id, with what a runtime gives root: none of it the node's.
        let process = made.process().as_ref().unwrap();
        assert_eq!((process.user().uid(), process.user().gid()), (0, 0));
        assert_eq!(
            process.capabilities().as_ref().unwrap().bounding(),
            &Some(HashSet::from(ROOTS))
        );
        // A root that is not the node's may have a /proc that hides nothing.
        let nested = Unit {
            nested: true,
            user: Some(0),
            ..Unit::default()
        };
        assert!(spec_shifted("a", &image, &nested, "/kith/a", Path::new("/b"), (uid, gid), Some(base)).is_ok());
        assert!(spec_shifted("a", &image, &nested, "/kith/a", Path::new("/b"), (uid, gid), None).is_err());
        // So does a delegated cgroup: of root's own range, not the node's.
        let delegated = Unit {
            delegated_cgroup: true,
            user: Some(0),
            ..Unit::default()
        };
        assert!(
            spec_shifted(
                "a",
                &image,
                &delegated,
                "/kith/a",
                Path::new("/b"),
                (uid, gid),
                Some(base)
            )
            .is_ok()
        );
        let said = spec_shifted("a", &image, &delegated, "/kith/a", Path::new("/b"), (uid, gid), None);
        assert!(said.unwrap_err().to_string().contains("cgroupDelegation"));
        // A user past the range has no id in it: refused, never the node's.
        let far = Unit {
            user: Some(RANGE + 4),
            ..Unit::default()
        };
        let said = spec_shifted("a", &image, &far, "/kith/a", Path::new("/b"), (uid, gid), Some(base));
        assert!(said.unwrap_err().to_string().contains("past the 65536 ids"));
        // Where kithd is not root a range means nothing: one user, its own.
        let (me, us) = (nix::unistd::Uid::from_raw(1000), nix::unistd::Gid::from_raw(1000));
        let made = spec_shifted("a", &image, &unit, "/kith/a", Path::new("/b"), (me, us), Some(base)).unwrap();
        let maps = made.linux().as_ref().unwrap().uid_mappings().clone().unwrap();
        assert_eq!((maps[0].host_id(), maps[0].size()), (1000, 1));
        assert_eq!(made.root().as_ref().unwrap().path(), Path::new("/images/x/rootfs"));
    }

    /// `--root` is refused where the container's uid 0 is the node's root, kithd's own user, or
    /// a rootless container's one user (`BECOMES` set), and given where it is another user's.
    #[test]
    fn own_root_refuses_the_nodes_root_and_kithds_user() {
        let spec = |host: Option<u32>, rootless: bool| {
            let mut spec = Spec::default();
            let mut linux = spec.linux().clone().unwrap_or_default();
            let maps = host.map(|host| {
                let map = oci_spec::runtime::LinuxIdMappingBuilder::default()
                    .container_id(0u32)
                    .host_id(host)
                    .size(65536u32)
                    .build()
                    .unwrap();
                vec![map]
            });
            linux.set_uid_mappings(maps);
            spec.set_linux(Some(linux));
            let notes = rootless.then(|| std::collections::HashMap::from([(BECOMES.to_string(), "1:1".to_string())]));
            spec.set_annotations(notes);
            spec
        };
        let me = nix::unistd::geteuid().as_raw();
        let other = if me == 4_000_000 { 4_000_001 } else { 4_000_000 };
        assert!(own_root(&spec(None, false)).unwrap_err().contains("no user namespace"));
        assert!(own_root(&spec(Some(0), false)).unwrap_err().contains("node's user 0"));
        assert!(
            own_root(&spec(Some(me), false))
                .unwrap_err()
                .contains("the one kithd runs as")
        );
        assert!(
            own_root(&spec(Some(other), true)).is_err(),
            "rootless: its 0 is kithd's user"
        );
        assert_eq!(own_root(&spec(Some(other), false)), Ok(other));
    }

    /// Two containers never share a range: one being made holds its own until its bundle names
    /// it, a bundle's names it until the bundle goes (also over a restart), and a freed one is
    /// taken again.
    #[test]
    fn idmapped_two_containers_never_share_a_range() {
        let _taking = RANGE_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let bundles = std::env::temp_dir().join(format!("kith-ranges-{}", std::process::id()));
        let _ = fs::remove_dir_all(&bundles);
        fs::create_dir_all(bundles.join("exec-unit")).unwrap();
        let first = take_range(&bundles, "a").unwrap();
        let second = take_range(&bundles, "b").unwrap();
        assert_ne!(first.0, second.0);
        assert!(
            first.0 >= RANGE && second.0 >= RANGE,
            "the node's own first range is never given"
        );
        // The first is now named by its bundle, and no longer held: still not given again.
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let root = (nix::unistd::Uid::from_raw(0), nix::unistd::Gid::from_raw(0));
        let spec = spec_shifted(
            "a",
            &image,
            &Unit::default(),
            "/kith/a",
            Path::new("/b"),
            root,
            Some(first.0),
        );
        fs::create_dir_all(bundles.join("a")).unwrap();
        spec.unwrap().save(bundles.join("a").join("config.json")).unwrap();
        let named = first.0;
        drop(first);
        let third = take_range(&bundles, "c").unwrap();
        assert!(third.0 != named && third.0 != second.0);
        // Its bundle gone, its range is free again.
        remove_bundle(&bundles.join("a")).unwrap();
        let fourth = take_range(&bundles, "d").unwrap();
        assert_eq!(fourth.0, named);
        let _ = fs::remove_dir_all(&bundles);
    }

    /// A container left behind whose processes outlive its kill (`cleanup`'s `sweep`) keeps its
    /// state and bundle, so its range is not given again while its user namespace has processes;
    /// once they are gone, both go and the range is free.
    #[test]
    fn idmapped_a_bundle_kept_by_a_failed_delete_holds_its_range() {
        let _taking = RANGE_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kith-swept-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (state, bundles, cgroup) = (root.join("state/a"), root.join("containers"), root.join("cgroup"));
        for dir in [&state, &bundles.join("a"), &cgroup] {
            fs::create_dir_all(dir).unwrap();
        }
        let held = take_range(&bundles, "a").unwrap();
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let root_ids = (nix::unistd::Uid::from_raw(0), nix::unistd::Gid::from_raw(0));
        let spec = spec_shifted(
            "a",
            &image,
            &Unit::default(),
            "/kith/a",
            Path::new("/b"),
            root_ids,
            Some(held.0),
        );
        spec.unwrap().save(bundles.join("a/config.json")).unwrap();
        let named = held.0;
        drop(held);
        fs::write(cgroup.join("cgroup.events"), "populated 1\n").unwrap();
        let mut killed = false;
        assert!(!sweep(&state, &bundles.join("a"), &cgroup, || killed = true));
        assert!(
            killed && state.exists() && bundles.join("a").exists(),
            "a unit that still runs is kept"
        );
        let taken: Vec<Range> = (0..3)
            .map(|n| take_range(&bundles, &format!("n{n}")).unwrap())
            .collect();
        assert!(
            taken.iter().all(|range| range.0 != named),
            "its range is not given again"
        );
        fs::write(cgroup.join("cgroup.events"), "populated 0\n").unwrap();
        assert!(sweep(&state, &bundles.join("a"), &cgroup, || {}));
        assert!(
            !state.exists() && !bundles.join("a").exists(),
            "gone once nothing of it runs"
        );
        assert_eq!(take_range(&bundles, "z").unwrap().0, named, "and its range is free");
        let _ = fs::remove_dir_all(&root);
    }

    /// A bundle whose config.json does not load may name a range: no range is given while it is
    /// there, and the refusal names it. One with no config.json (being made) names none.
    #[test]
    fn idmapped_an_unreadable_bundle_takes_no_range_from_anyone() {
        let _taking = RANGE_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let bundles = std::env::temp_dir().join(format!("kith-unreadable-{}", std::process::id()));
        let _ = fs::remove_dir_all(&bundles);
        fs::create_dir_all(bundles.join("making")).unwrap();
        // (Its config.json cannot be looked at, here as it is under no directory: as unreadable.)
        fs::write(bundles.join("stray"), "").unwrap();
        fs::create_dir_all(bundles.join("torn")).unwrap();
        fs::write(bundles.join("torn/config.json"), "{\"ociVersion\":").unwrap();
        let refused = take_range(&bundles, "x")
            .err()
            .expect("no range while a bundle's config.json cannot be looked at");
        assert!(refused.to_string().contains("stray"), "{refused}");
        // Looked at again at each take, those only: still refused while one is there, and
        // given once they are gone (removed by the runtime or by hand).
        fs::remove_file(bundles.join("stray")).unwrap();
        let refused = take_range(&bundles, "x")
            .err()
            .expect("no range while a bundle cannot be read");
        assert!(refused.to_string().contains("torn"), "{refused}");
        remove_bundle(&bundles.join("torn")).unwrap();
        assert!(take_range(&bundles, "x").is_ok(), "one with no config.json names none");
        let _ = fs::remove_dir_all(&bundles);
    }

    /// What was scanned once is kept: n takes with n bundles on disk load each bundle's
    /// config.json once, not once per take. The ranges the bundles name are not given.
    #[test]
    fn idmapped_takes_load_each_bundle_once() {
        let _taking = RANGE_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let bundles = std::env::temp_dir().join(format!("kith-loads-{}", std::process::id()));
        let _ = fs::remove_dir_all(&bundles);
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let root = (nix::unistd::Uid::from_raw(0), nix::unistd::Gid::from_raw(0));
        for k in 1..=50u32 {
            let (name, dir) = (format!("old{k}"), bundles.join(format!("old{k}")));
            fs::create_dir_all(&dir).unwrap();
            let spec = spec_shifted(&name, &image, &Unit::default(), "/kith/x", &dir, root, Some(k * RANGE));
            spec.unwrap().save(dir.join("config.json")).unwrap();
        }
        let before = LOADS.load(std::sync::atomic::Ordering::SeqCst);
        let taken: Vec<Range> = (0..50)
            .map(|n| take_range(&bundles, &format!("new{n}")).unwrap())
            .collect();
        let loads = LOADS.load(std::sync::atomic::Ordering::SeqCst) - before;
        assert!(loads <= 50, "{loads} loads for 50 bundles");
        let bases: BTreeSet<u32> = taken.iter().map(|range| range.0).collect();
        assert_eq!(
            bases,
            (51..=100).map(|k| k * RANGE).collect(),
            "none a bundle's, none twice"
        );
        let _ = fs::remove_dir_all(&bundles);
    }

    /// A range is free once its bundle is removed, by each way the runtime removes one: a
    /// delete, a sweep (a cleanup's, a failed create's), and the clearing of a kept id.
    #[test]
    fn idmapped_a_range_is_free_once_its_bundle_is_removed_by_any_path() {
        let _taking = RANGE_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kith-freed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (bundles, cgroup) = (root.join("containers"), root.join("cgroup"));
        fs::create_dir_all(&cgroup).unwrap();
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let ids = (nix::unistd::Uid::from_raw(0), nix::unistd::Gid::from_raw(0));
        // A bundle of each name, as create makes one: its range taken, its config.json written.
        let make = |name: &str| {
            let dir = bundles.join(name);
            fs::create_dir_all(&dir).unwrap();
            let range = take_range(&bundles, name).unwrap();
            let spec = spec_shifted(name, &image, &Unit::default(), "/kith/x", &dir, ids, Some(range.0));
            spec.unwrap().save(dir.join("config.json")).unwrap();
            range.0
        };
        let handle = |name: &str| Handle {
            container: None,
            go: None,
            pid: Pid::from_raw(0),
            reaped: true,
            bundle: bundles.join(name),
            cgroup: cgroup.clone(),
            range: None,
            adopted: None,
            note: None,
        };
        let state = root.join("state");
        fs::create_dir_all(&state).unwrap();
        let runtime = Runtime {
            root: root.clone(),
            cgroup_parent: format!("/kith-test-freed-{}", std::process::id()),
            legacy_parent: None,
            images: ImageStore::new(root.join("images")).unwrap(),
            shim: "/proc/self/exe".into(),
            records: None,
            output_group: None,
            overlay_refused: AtomicBool::new(false),
        };
        // (Each is made as the lowest free range, so the one a take gives after its removal is the same.)
        let freed = |name: &str, remove: &dyn Fn()| {
            let base = make(name);
            remove();
            let next = take_range(&bundles, "next").unwrap();
            assert_eq!(next.0, base, "{name}: its range is free");
        };
        freed("delete", &|| assert!(handle("delete").finish(Ok(())).is_ok()));
        freed("sweep", &|| {
            assert!(sweep(&state.join("sweep"), &bundles.join("sweep"), &cgroup, || {}))
        });
        freed("clear", &|| {
            fs::create_dir_all(state.join("clear")).unwrap();
            clear_kept(
                &state.join("clear"),
                &bundles.join("clear"),
                std::slice::from_ref(&cgroup),
                || {},
            )
            .unwrap();
        });
        freed("clean", &|| {
            assert_eq!(runtime.sweep_left(&root.join("sys"), &BTreeSet::new()).unwrap().0, 1)
        });
        // And a range whose bundle stays (a unit with processes left) is not.
        let kept = make("kept");
        fs::write(cgroup.join("cgroup.events"), "populated 1\n").unwrap();
        assert!(!sweep(&state.join("kept"), &bundles.join("kept"), &cgroup, || {}));
        assert_ne!(take_range(&bundles, "next").unwrap().0, kept);
        let _ = fs::remove_dir_all(&root);
    }

    /// What keeps a container's users the node's: the node's network (its ports under 1024 are
    /// the node's root's), devices, a NodeWorkload, or a file system that takes no id-mapped
    /// mount. A pod, with a network of its own, otherwise gets a range, and joins its network
    /// from the thread it is made from rather than by the spec.
    #[test]
    fn idmapped_only_where_every_file_system_takes_it() {
        let here = std::env::temp_dir().join(format!("kith-shifts-{}", std::process::id()));
        fs::create_dir_all(&here).unwrap();
        let image = Image {
            rootfs: here.clone(),
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let mapped = nix::sys::statfs::statfs(&here).unwrap().filesystem_type();
        let takes = [
            nix::sys::statfs::EXT4_SUPER_MAGIC,
            nix::sys::statfs::TMPFS_MAGIC,
            nix::sys::statfs::XFS_SUPER_MAGIC,
            nix::sys::statfs::BTRFS_SUPER_MAGIC,
        ];
        let pod = || Unit {
            netns: Some("/proc/1/ns/net".into()),
            ..Unit::default()
        };
        assert_eq!(shifts(&image, &pod()) == Ok(true), takes.contains(&mapped));
        let kept = [
            Unit::default(),
            Unit {
                devices: vec!["/dev/dri/card0".into()],
                ..pod()
            },
            Unit {
                host_users: true,
                ..pod()
            },
        ];
        let root = (nix::unistd::Uid::from_raw(0), nix::unistd::Gid::from_raw(0));
        let network = oci_spec::runtime::LinuxNamespaceType::Network;
        let joins = |shift: Option<u32>| {
            let spec = spec_shifted("a", &image, &pod(), "/kith/a", Path::new("/b"), root, shift).unwrap();
            let namespaces = spec.linux().clone().unwrap().namespaces().clone().unwrap();
            namespaces.iter().any(|ns| ns.typ() == network)
        };
        assert!(joins(None) && !joins(Some(RANGE)));
        for unit in kept {
            assert_eq!(shifts(&image, &unit), Ok(false), "{unit:?}");
        }
        // A pod kept so by a file system, not by its own unit, is told which path it was.
        // (/proc is no file system an id-mapped mount takes, as NFS is not.)
        let on_proc = Unit {
            mounts: vec![bind("/proc", "/x", true)],
            ..pod()
        };
        assert_eq!(shifts(&image, &on_proc), Err(Path::new("/proc")));
        let elsewhere = Image {
            rootfs: "/proc".into(),
            ..image.clone()
        };
        assert_eq!(shifts(&elsewhere, &pod()), Err(Path::new("/proc")));
        assert_eq!(shifts(&elsewhere, &Unit::default()), Ok(false), "its unit says first");
        let _ = fs::remove_dir_all(&here);
    }

    /// A bundle with no state (a container being made when kithd stopped: its config.json may be
    /// empty after a power cut, and then no range is given) is removed by `cleanup` unless its
    /// cgroup has processes; only what was removed is counted.
    #[test]
    fn idmapped_a_bundle_left_with_no_state_is_swept_unless_its_cgroup_runs() {
        let _taking = RANGE_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kith-unmade-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // (A parent under the node's /sys/fs/cgroup that is not there: nothing of the node's is
        // killed; the cgroups asked about are `sys`'s.)
        let parent = format!("/kith-test-unmade-{}", std::process::id());
        let runtime = Runtime {
            root: root.clone(),
            cgroup_parent: parent.clone(),
            legacy_parent: None,
            images: ImageStore::new(root.join("images")).unwrap(),
            shim: "/proc/self/exe".into(),
            records: None,
            output_group: None,
            overlay_refused: AtomicBool::new(false),
        };
        fs::create_dir_all(root.join("state")).unwrap();
        for name in ["torn", "running"] {
            fs::create_dir_all(root.join("containers").join(name)).unwrap();
            fs::write(root.join("containers").join(name).join("config.json"), "").unwrap();
        }
        let sys = root.join("sys");
        let running = sys.join(parent.trim_start_matches('/')).join("kith-running");
        fs::create_dir_all(&running).unwrap();
        fs::write(running.join("cgroup.events"), "populated 1\n").unwrap();
        assert!(take_range(&root.join("containers"), "x").is_err());
        assert_eq!(
            runtime.sweep_left(&sys, &BTreeSet::new()).unwrap().0,
            1,
            "only what was removed is counted"
        );
        assert!(!root.join("containers/torn").exists(), "nothing of it ran: gone");
        assert!(
            root.join("containers/running").exists(),
            "its cgroup has processes: kept"
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// Two rootless runtimes of one user, with the same unit id, keep their cgroups apart: one of them
    /// cleaning up leaves the other's unit running (T-1337: both had the one `kith-ID` cgroup, so the
    /// sweep of one ended the other's container).
    #[test]
    fn two_runtimes_of_one_user_keep_a_unit_of_one_id_apart() {
        if nix::unistd::getuid().is_root() || !delegated_or_skip() {
            return;
        }
        let base = std::env::temp_dir().join(format!("kith-two-runtimes-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let a = Runtime::new(base.join("a")).unwrap();
        let b = Runtime::new(base.join("b")).unwrap();
        assert_ne!(a.cgroup_parent, b.cgroup_parent, "each runtime has a cgroup of its own");
        let dir = |rt: &Runtime| {
            Path::new("/sys/fs/cgroup").join(format!("{}/kith-same", rt.cgroup_parent).trim_start_matches('/'))
        };
        let (dir_a, dir_b) = (dir(&a), dir(&b));
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let mut sleep = std::process::Command::new("sleep");
        sleep.arg("60");
        let (mut alive, _awaited) = spawn_awaited(|| sleep.spawn(), |child| Some(child.id())).unwrap();
        fs::write(dir_a.join("cgroup.procs"), alive.id().to_string()).unwrap();
        // The unit b recorded under that id: its state and bundle, and an empty cgroup.
        fs::create_dir_all(base.join("b/state/same")).unwrap();
        fs::create_dir_all(base.join("b/containers/same")).unwrap();
        b.cleanup().unwrap();
        let still_running = alive.try_wait().unwrap().is_none();
        let _ = alive.kill();
        let _ = alive.wait();
        assert!(still_running, "a's unit's process is not ended by b's cleanup");
        assert!(dir_a.is_dir(), "a's unit's cgroup is not removed by b");
        let _ = fs::remove_dir(&dir_a);
        let _ = fs::remove_dir(&dir_b);
        let _ = fs::remove_dir_all(&base);
    }

    /// A unit an older kithd started directly under the delegated parent is found there, and swept or kept
    /// where it is, while this runtime records it and its bundle names that cgroup; a unit whose bundle
    /// names another cgroup, or which is not recorded here, is its own (T-1337: upgrading a kithd must not
    /// orphan the containers it started, and must not reach another runtime's unit of the same id).
    #[test]
    fn a_unit_an_older_kithd_started_is_found_where_it_is_while_recorded() {
        let root = TempDir(std::env::temp_dir().join(format!("kith-legacy-{}", std::process::id())));
        let parent = format!("/kith-test-legacy-{}", std::process::id());
        let runtime = Runtime {
            root: root.0.clone(),
            cgroup_parent: format!("{parent}/runtime-0123456789abcdef"),
            legacy_parent: Some(parent.clone()),
            images: ImageStore::new(root.0.join("images")).unwrap(),
            shim: "/proc/self/exe".into(),
            records: None,
            output_group: None,
            overlay_refused: AtomicBool::new(false),
        };
        fs::create_dir_all(root.0.join("state")).unwrap();
        let sys = root.0.join("sys");
        let old = sys.join(parent.trim_start_matches('/')).join("kith-old");
        fs::create_dir_all(&old).unwrap();
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let bundle = root.0.join("containers/old");
        fs::create_dir_all(&bundle).unwrap();
        let made = spec("old", &image, &Unit::default(), &format!("{parent}/kith-old"), &bundle).unwrap();
        made.save(bundle.join("config.json")).unwrap();
        let own = |id: &str| format!("{parent}/runtime-0123456789abcdef/kith-{id}");
        assert_eq!(
            runtime.unit_cgroup(&sys, "old"),
            own("old"),
            "not recorded here: its own"
        );
        fs::create_dir_all(root.0.join("state/old")).unwrap();
        assert_eq!(
            runtime.unit_cgroup(&sys, "old"),
            format!("{parent}/kith-old"),
            "recorded, named, and there"
        );
        // Another unit: its bundle names its own cgroup, so the old one there is not its.
        let other = root.0.join("containers/other");
        fs::create_dir_all(&other).unwrap();
        let made = spec("other", &image, &Unit::default(), &own("other"), &other).unwrap();
        made.save(other.join("config.json")).unwrap();
        fs::create_dir_all(sys.join(parent.trim_start_matches('/')).join("kith-other")).unwrap();
        fs::create_dir_all(root.0.join("state/other")).unwrap();
        assert_eq!(
            runtime.unit_cgroup(&sys, "other"),
            own("other"),
            "its bundle names its own cgroup"
        );
        assert_eq!(
            runtime.unit_cgroup(&sys, "new"),
            own("new"),
            "with no cgroup there: its own"
        );
        // Kept while its processes run, with the cgroup it is in.
        fs::write(old.join("cgroup.events"), "populated 1\n").unwrap();
        let (removed, left) = runtime.sweep_left(&sys, &BTreeSet::new()).unwrap();
        assert_eq!(
            removed, 1,
            "the other unit has no cgroup: removed; the old one has processes: kept"
        );
        let kept: Vec<_> = left.iter().filter(|unit| unit.id == "old").collect();
        let [kept] = &kept[..] else {
            panic!("the old unit is kept, got {}", left.len())
        };
        assert_eq!(
            kept.handle.cgroup,
            sys.join(parent.trim_start_matches('/')).join("kith-old")
        );
    }

    /// An exec unit has no bundle, only its marker in `state`. One an older kithd left under the delegated
    /// parent is found by its marker, kept while its processes run, and a new copy is not started over it
    /// (review: it was taken for a unit with no cgroup, and swept or run again).
    #[test]
    fn a_legacy_exec_unit_is_found_by_its_marker_and_kept_while_it_runs() {
        let root = TempDir(std::env::temp_dir().join(format!("kith-legacy-exec-{}", std::process::id())));
        let parent = format!("/kith-test-legacy-exec-{}", std::process::id());
        let runtime = Runtime {
            root: root.0.clone(),
            cgroup_parent: format!("{parent}/runtime-0123456789abcdef"),
            legacy_parent: Some(parent.clone()),
            images: ImageStore::new(root.0.join("images")).unwrap(),
            shim: "/proc/self/exe".into(),
            records: None,
            output_group: None,
            overlay_refused: AtomicBool::new(false),
        };
        let state = root.0.join("state/exec");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(root.0.join("containers")).unwrap();
        let sys = root.0.join("sys");
        let old = sys.join(parent.trim_start_matches('/')).join("kith-exec");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("cgroup.events"), "populated 1\n").unwrap();
        assert_eq!(
            runtime.unit_cgroup(&sys, "exec"),
            format!("{parent}/kith-exec"),
            "found by its marker"
        );
        let (removed, left) = runtime.sweep_left(&sys, &BTreeSet::new()).unwrap();
        assert_eq!(removed, 0, "kept while its processes run");
        let [kept] = &left[..] else {
            panic!("the exec unit is kept, got {}", left.len())
        };
        assert_eq!(kept.handle.cgroup, old);
        let bundle = root.0.join("containers/exec");
        assert!(
            runtime.clear_last_run(&sys, "exec", &state, &bundle).is_err(),
            "a new copy is not started over the old one"
        );
        // The old runtime could also have left an empty subtree in a delegated cgroup.
        let child = old.join("tenant");
        fs::create_dir(&child).unwrap();
        fs::write(old.join("cgroup.events"), "populated 0\n").unwrap();
        runtime.clear_last_run(&sys, "exec", &state, &bundle).unwrap();
        assert!(!child.exists(), "empty descendants must not block reuse");
        assert!(!state.exists());
    }

    /// A unit left behind whose cgroup still has processes is given back, with the device nodes
    /// its bundle gave it and a handle that deletes it once they are gone (an earlier kithd's
    /// stuck unit holds its id and its devices till then); one that is gone is not.
    #[test]
    fn sweep_keeps_a_unit_with_processes_and_the_devices_it_had() {
        let _taking = RANGE_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kith-left-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let parent = format!("/kith-test-left-{}", std::process::id());
        let runtime = Runtime {
            root: root.clone(),
            cgroup_parent: parent.clone(),
            legacy_parent: None,
            images: ImageStore::new(root.join("images")).unwrap(),
            shim: "/proc/self/exe".into(),
            records: None,
            output_group: None,
            overlay_refused: AtomicBool::new(false),
        };
        let image = Image {
            entrypoint: vec!["/bin/true".into()],
            ..Image::default()
        };
        let gpu = Unit {
            devices: vec!["/dev/null".into()],
            ..Unit::default()
        };
        fs::create_dir_all(root.join("state")).unwrap();
        for name in ["stuck", "gone"] {
            let bundle = root.join("containers").join(name);
            fs::create_dir_all(&bundle).unwrap();
            let made = spec(name, &image, &gpu, &format!("/kith/{name}"), &bundle).unwrap();
            made.save(bundle.join("config.json")).unwrap();
        }
        let sys = root.join("sys");
        let cgroup = |name: &str| sys.join(parent.trim_start_matches('/')).join(format!("kith-{name}"));
        fs::create_dir_all(cgroup("stuck")).unwrap();
        fs::write(cgroup("stuck").join("cgroup.events"), "populated 1\n").unwrap();
        let (removed, left) = runtime.sweep_left(&sys, &BTreeSet::new()).unwrap();
        assert_eq!(removed, 1, "only what was removed is counted");
        let [kept] = &left[..] else {
            panic!("one unit kept, got {}", left.len())
        };
        assert_eq!(kept.id, "stuck");
        assert_eq!(kept.devices, vec![PathBuf::from("/dev/null")]);
        assert_eq!(kept.handle.cgroup, cgroup("stuck"));
        assert!(!root.join("containers/gone").exists());
        // A removal that fails while it has processes gives the handle back, bundle kept; once
        // they are gone the handle deletes it, and its bundle with it.
        let [kept] = <[Left; 1]>::try_from(left).ok().unwrap();
        let Err(Undeleted { handle: Some(busy), .. }) = kept.handle.finish(err("busy")) else {
            panic!("populated: the handle comes back")
        };
        assert!(root.join("containers/stuck").exists());
        fs::write(cgroup("stuck").join("cgroup.events"), "populated 0\n").unwrap();
        assert!(busy.delete().is_ok());
        assert!(!root.join("containers/stuck").exists());
        let _ = fs::remove_dir_all(&root);
    }

    /// Many units whose processes do not end have one time for all of them, and each is killed: a start
    /// that waited for each in turn was over a minute late, and its serving part gave it up.
    #[test]
    fn sweep_waits_for_all_that_an_earlier_run_left_together() {
        let _taking = RANGE_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kith-left-many-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime = Runtime {
            root: root.clone(),
            cgroup_parent: format!("/kith-test-left-many-{}", std::process::id()),
            legacy_parent: None,
            images: ImageStore::new(root.join("images")).unwrap(),
            shim: "/proc/self/exe".into(),
            records: None,
            output_group: None,
            overlay_refused: AtomicBool::new(false),
        };
        let sys = root.join("sys");
        fs::create_dir_all(root.join("containers")).unwrap();
        let names = ["a", "b", "c", "d"];
        let cgroup = |name: &str| sys.join(runtime.unit_cgroup(&sys, name).trim_start_matches('/'));
        for name in names {
            fs::create_dir_all(root.join("state").join(name)).unwrap();
            fs::create_dir_all(cgroup(name)).unwrap();
            fs::write(cgroup(name).join("cgroup.events"), "populated 1\n").unwrap();
        }
        let began = std::time::Instant::now();
        let patience = std::time::Duration::from_millis(300);
        let (removed, left) = runtime.sweep_left_in(&sys, &BTreeSet::new(), patience).unwrap();
        assert!(began.elapsed() < END, "waited for each: {:?}", began.elapsed());
        assert_eq!((removed, left.len()), (0, names.len()));
        for name in names {
            assert_eq!(fs::read_to_string(cgroup(name).join("cgroup.kill")).unwrap(), "1");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// An exec unit's marker is its bundle (`state/<id>`, no `containers/<id>`): a kept one's
    /// handle deletes that, not a bundle it never had.
    #[test]
    fn sweep_keeps_an_exec_unit_and_deletes_its_marker() {
        let _taking = RANGE_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kith-left-exec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let parent = format!("/kith-test-left-exec-{}", std::process::id());
        let runtime = Runtime {
            root: root.clone(),
            cgroup_parent: parent.clone(),
            legacy_parent: None,
            images: ImageStore::new(root.join("images")).unwrap(),
            shim: "/proc/self/exe".into(),
            records: None,
            output_group: None,
            overlay_refused: AtomicBool::new(false),
        };
        fs::create_dir_all(root.join("state/job")).unwrap();
        fs::create_dir_all(root.join("containers")).unwrap();
        let sys = root.join("sys");
        let cgroup = sys.join(parent.trim_start_matches('/')).join("kith-job");
        fs::create_dir_all(&cgroup).unwrap();
        fs::write(cgroup.join("cgroup.events"), "populated 1\n").unwrap();
        let (_, left) = runtime.sweep_left(&sys, &BTreeSet::new()).unwrap();
        let [kept] = <[Left; 1]>::try_from(left).ok().unwrap();
        assert!(kept.devices.is_empty());
        fs::write(cgroup.join("cgroup.events"), "populated 0\n").unwrap();
        assert!(kept.handle.delete().is_ok(), "the marker is there to remove");
        assert!(!root.join("state/job").exists());
        let _ = fs::remove_dir_all(&root);
    }
}

/// The rule of a kept cgroup's removal (kith-rules): over every order of processes forking, moving
/// into a child cgroup, exiting, and of kithd's sweep and clear, the kept id's state and bundle are
/// removed only when no process of its cgroup, child cgroups included, is left. The model is a tree
/// on disk (what `has_processes` reads); the kernel's rule for a removal (refused while processes or
/// child cgroups are there) is in the closures the product calls are given.
#[cfg(test)]
mod rules {
    use super::*;
    use kith_rules::explore;
    use std::cell::{Cell, RefCell};

    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    enum Place {
        Root,
        Child,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    enum Life {
        Alive,
        /// Sent SIGKILL, not yet exited: still in its cgroup.
        Dying,
    }

    #[derive(Clone, PartialEq, Eq, Hash, Debug)]
    struct Tree {
        /// The container's cgroup, and whether it has a child cgroup (made by a process in it).
        cgroup: bool,
        child: bool,
        /// The live processes: pid, where it is, and whether it was killed. An exited one is gone.
        procs: Vec<(u8, Place, Life)>,
        /// The kept id's state and bundle directories.
        state: bool,
        bundle: bool,
        /// Set when a step removed the state, the bundle or the cgroup while a process was left in it.
        freed: bool,
    }

    /// Lays `t` out as the files `has_processes` and the removals look at.
    fn materialize(t: &Tree, base: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let _ = fs::remove_dir_all(base);
        let (state, bundle, cgroup) = (base.join("state"), base.join("bundle"), base.join("cgroup"));
        if t.state {
            fs::create_dir_all(&state).unwrap();
        }
        if t.bundle {
            fs::create_dir_all(&bundle).unwrap();
        }
        if t.cgroup {
            fs::create_dir_all(&cgroup).unwrap();
            let pids = |place: Place| -> String {
                let mine: Vec<String> = t
                    .procs
                    .iter()
                    .filter(|p| p.1 == place)
                    .map(|p| p.0.to_string())
                    .collect();
                mine.iter().map(|pid| format!("{pid}\n")).collect()
            };
            fs::write(cgroup.join("cgroup.procs"), pids(Place::Root)).unwrap();
            // (The kernel's `populated` counts the processes of the child cgroups too.)
            let populated = u8::from(!t.procs.is_empty());
            fs::write(cgroup.join("cgroup.events"), format!("populated {populated}\n")).unwrap();
            if t.child {
                let kid = cgroup.join("kid");
                fs::create_dir_all(&kid).unwrap();
                fs::write(kid.join("cgroup.procs"), pids(Place::Child)).unwrap();
                fs::write(
                    kid.join("cgroup.events"),
                    format!("populated {}\n", u8::from(t.procs.iter().any(|p| p.1 == Place::Child))),
                )
                .unwrap();
            }
        }
        (state, bundle, cgroup)
    }

    /// The tree after a product call that ran with `procs` (as its kill left them) and `cgroup_gone` (the
    /// kernel's removal took the cgroup): the state and bundle are read from the disk, as the call left them.
    fn after(
        before: &Tree,
        procs: Vec<(u8, Place, Life)>,
        cgroup_gone: bool,
        paths: &(PathBuf, PathBuf, PathBuf),
    ) -> Tree {
        let mut next = Tree {
            cgroup: before.cgroup && !cgroup_gone,
            child: before.child && !cgroup_gone,
            procs,
            state: paths.0.exists(),
            bundle: paths.1.exists(),
            freed: before.freed,
        };
        // Removing a state, a bundle or a cgroup while a process is in it is the violation.
        let left = !next.procs.is_empty();
        next.freed |=
            left && (before.state && !next.state || before.bundle && !next.bundle || before.cgroup && !next.cgroup);
        next
    }

    fn successors(t: &Tree, base: &Path) -> Vec<(&'static str, Tree)> {
        let mut out = Vec::new();
        let alive_in = |place: Place| t.procs.iter().any(|p| p.1 == place && p.2 == Life::Alive);
        // A process forks into its own cgroup, a child cgroup is made by one in the root, and one moves into it.
        if t.procs.len() < 3 && t.procs.iter().any(|p| p.2 == Life::Alive) {
            let place = t.procs.iter().find(|p| p.2 == Life::Alive).map_or(Place::Root, |p| p.1);
            let mut next = t.clone();
            let pid = t.procs.iter().map(|p| p.0).max().unwrap_or(0) + 1;
            next.procs.push((pid, place, Life::Alive));
            out.push(("a process forks", next));
        }
        if t.cgroup && !t.child && alive_in(Place::Root) {
            out.push((
                "a process makes a child cgroup",
                Tree {
                    child: true,
                    ..t.clone()
                },
            ));
        }
        if t.child && alive_in(Place::Root) {
            let mut next = t.clone();
            let at = next
                .procs
                .iter()
                .position(|p| p.1 == Place::Root && p.2 == Life::Alive)
                .unwrap();
            next.procs[at].1 = Place::Child;
            out.push(("a process moves into the child cgroup", next));
        }
        for at in 0..t.procs.len() {
            let mut next = t.clone();
            next.procs.remove(at);
            out.push(("a process exits", next));
        }
        // kithd's sweep of this id, and its clear before a unit takes the id: each as the product calls it.
        let paths = materialize(t, base);
        let killed = RefCell::new(t.procs.clone());
        let removed = Cell::new(false);
        let swept = sweep(&paths.0, &paths.1, &paths.2, || {
            // SIGKILL to what is in the cgroup, then the kernel's removal (refused while anything is left).
            for p in killed.borrow_mut().iter_mut() {
                p.2 = Life::Dying;
            }
            if killed.borrow().is_empty() && !t.child {
                removed.set(true);
                let _ = fs::remove_dir_all(&paths.2);
            }
        });
        let procs = killed.borrow().clone();
        let sweep_next = after(t, procs.clone(), removed.get(), &paths);
        out.push((
            if swept {
                "sweep removes the id"
            } else {
                "sweep keeps the id"
            },
            sweep_next,
        ));

        let paths = materialize(t, base);
        let removed = Cell::new(false);
        let cleared = clear_kept(&paths.0, &paths.1, std::slice::from_ref(&paths.2), || {
            // The kernel's removal of an empty cgroup: refused while a process or a child is there.
            if t.procs.is_empty() && !t.child {
                removed.set(true);
                let _ = fs::remove_dir_all(&paths.2);
            }
        });
        let clear_next = after(t, t.procs.clone(), removed.get(), &paths);
        out.push((
            if cleared.is_ok() {
                "clear frees the id"
            } else {
                "clear refuses"
            },
            clear_next,
        ));
        out.into_iter().map(|(step, next)| (step, canonical(next))).collect()
    }

    /// The same tree whatever the order its processes were started in: sorted, and numbered from one.
    fn canonical(mut t: Tree) -> Tree {
        t.procs.sort_by_key(|p| (p.1 == Place::Child, p.2 == Life::Dying, p.0));
        for (at, proc) in t.procs.iter_mut().enumerate() {
            proc.0 = at as u8 + 1;
        }
        t
    }

    #[test]
    fn a_kept_cgroup_is_removed_only_after_its_last_process_exits() {
        let base = std::env::temp_dir().join(format!("kith-cgroup-rule-{}", std::process::id()));
        let init = Tree {
            cgroup: true,
            child: false,
            procs: vec![(1, Place::Root, Life::Alive)],
            state: true,
            bundle: true,
            freed: false,
        };
        let states = explore(
            "a kept cgroup is removed only after its last process exits",
            init,
            |t| successors(t, &base),
            |t| match t.freed {
                false => Ok(()),
                true => Err("the id's state, bundle or cgroup was removed while a process was in it".into()),
            },
            50_000,
        );
        let _ = fs::remove_dir_all(&base);
        eprintln!("cgroup rule: {states} states");
        assert!(states > 20, "the model reached only {states} states");
    }
}
