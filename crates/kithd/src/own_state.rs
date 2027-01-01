//! kithd's own state is given to no workload (T-1847; docs/adr-privilege.md, "kithd's own state"): not
//! as a Volume's directory, not as a mount, not as a VM's file or disk, whoever signed for it. It
//! holds the cluster's keys and every Secret, so whoever reads it is the cluster.
//!
//! What is asked for is opened first, and what is judged is what was opened: its place is the mount
//! it is on (`fdinfo`) and its path inside that file system (`mountinfo`), never the text it was asked
//! by. A link, a `..` and a bind mount of the state under another name all come out as the state.
//! Refused is the state, what is in it and what contains it, and a block device that is the one it is
//! on, under it or made of it, or a snapshot of it. What is mounted in the state directory is kithd's as the
//! rest of it is. What cannot be told is refused.
//!
//! Only the node's own policy lifts it (`--node-policy own-state`, or `own-state=NAME` for a directory in it
//! that is the owner's and not kithd's: on kith OS there is no other disk to put a machine's kernel on). What kithd makes in its state for
//! a workload (its Volumes, scratch, a map's files) is not asked of here: those places are the ones
//! `root_part::source` lists.
//!
//! What this does not see: a file system stacked on the state (overlay, FUSE, an NFS export mounted
//! back), and another name (a hard link) that root gave a file of it. And a process that is the
//! node's root (an exec unit, `POST /v1/run`) reads the state without being given it.

use crate::policy::Policy;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// A device's major and minor.
type Dev = (u64, u64);

/// kithd's own directories on this node, and where the kernel lists its devices.
pub struct Own {
    /// The state directory first.
    dirs: Vec<PathBuf>,
    sys: PathBuf,
    /// The disk is kithd's whole (kith OS): its other partitions hold the system and the node's config,
    /// the policy among it.
    whole: bool,
}

/// One line of `/proc/self/mountinfo`.
#[derive(Debug)]
struct Mount {
    parent: u64,
    dev: Dev,
    /// The directory of the file system that is mounted.
    root: PathBuf,
    /// Where it is mounted.
    at: PathBuf,
    kind: String,
    source: PathBuf,
}

type Mounts = BTreeMap<u64, Mount>;

/// Where a thing is: its mount, and its path in the file system of that mount.
#[derive(Debug, Clone, PartialEq)]
struct Place {
    mount: u64,
    dev: Dev,
    path: PathBuf,
}

/// What the kernel puts for a space, a tab, a line break and a backslash in a path (`\040`).
fn plain(field: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&byte, after)) = rest.split_first() {
        let octal = after
            .get(..3)
            .filter(|digits| byte == b'\\' && digits.iter().all(|d| (b'0'..=b'7').contains(d)));
        match octal {
            Some(digits) => {
                let value = digits
                    .iter()
                    .fold(0u32, |value, digit| value * 8 + u32::from(digit - b'0'));
                out.push(value as u8);
                rest = &after[3..];
            }
            None => {
                out.push(byte);
                rest = after;
            }
        }
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

fn dev(text: &str) -> Option<Dev> {
    let (major, minor) = text.trim().split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn dev_of(number: u64) -> Dev {
    use nix::sys::stat::{major, minor};
    (major(number), minor(number))
}

/// The mounts a `mountinfo` says. A line that does not read is an error: it may be the one that
/// matters.
fn mounts(text: &[u8]) -> Result<Mounts, String> {
    let line = |line: &[u8]| -> Option<(u64, Mount)> {
        let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
        let word = |at: usize| std::str::from_utf8(fields.get(at)?).ok();
        let dash = fields.iter().skip(6).position(|field| *field == b"-")? + 6;
        let mount = Mount {
            parent: word(1)?.parse().ok()?,
            dev: dev(word(2)?)?,
            root: plain(fields.get(3)?),
            at: plain(fields.get(4)?),
            kind: word(dash + 1)?.into(),
            source: plain(fields.get(dash + 2)?),
        };
        Some((word(0)?.parse().ok()?, mount))
    };
    let lines = text.split(|byte| *byte == b'\n').filter(|line| !line.is_empty());
    lines
        .map(|text| line(text).ok_or_else(|| format!("a mount that does not read: {}", String::from_utf8_lossy(text))))
        .collect()
}

/// Where what is at `at` on the mount `mount` is.
fn placed(mounts: &Mounts, mount: u64, at: &Path) -> Result<Place, String> {
    let on = mounts
        .get(&mount)
        .ok_or_else(|| format!("{}: its mount is not listed", at.display()))?;
    let rest = at.strip_prefix(&on.at).map_err(|_| {
        format!(
            "{}: it is not beneath {}, where its mount is",
            at.display(),
            on.at.display()
        )
    })?;
    Ok(Place {
        mount,
        dev: on.dev,
        path: on.root.join(rest),
    })
}

/// `place`, then where its mount is mounted, and so on up to the root.
fn chain(mounts: &Mounts, place: Place) -> Result<Vec<Place>, String> {
    let mut chain = vec![place];
    loop {
        let last = chain.last().expect("it begins with one").mount;
        let mount = &mounts[&last];
        if mount.parent == last || !mounts.contains_key(&mount.parent) {
            return Ok(chain);
        }
        if chain.len() > mounts.len() {
            return Err("the mounts go round in a ring".into());
        }
        chain.push(placed(mounts, mount.parent, &mount.at)?);
    }
}

/// The places that are kithd's with the one at `own` on the mount `own_on`: that, and the root of all that is
/// mounted in it, which is of another file system or of another place of this one (a disk of its own for the
/// Volumes, a bind mount). Each with what it is called. The directories right in it called as `given` says are
/// the node's owner's, and so is what is mounted there.
fn kithds<'a>(
    mounts: &'a Mounts,
    given: &BTreeSet<String>,
    (own_on, own): (u64, &'a Path),
) -> Result<Vec<(Place, &'a Path)>, String> {
    let mut places = vec![(placed(mounts, own_on, own)?, own)];
    for (number, mount) in mounts {
        let Ok(inside) = mount.at.strip_prefix(own) else {
            continue;
        };
        let Some(first) = inside.components().next() else {
            continue;
        };
        if !first.as_os_str().to_str().is_some_and(|first| given.contains(first)) {
            places.push((placed(mounts, *number, &mount.at)?, mount.at.as_path()));
        }
    }
    Ok(places)
}

/// How the thing at `at` on the mount `on` overlaps kithd's own at `own` on `own_on` ([`kithds`]), if it does:
/// the word for it, and with which part.
fn overlaps<'a>(
    mounts: &'a Mounts,
    given: &BTreeSet<String>,
    own: (u64, &'a Path),
    (on, at): (u64, &Path),
) -> Result<Option<(&'static str, &'a Path)>, String> {
    let kept = kithds(mounts, given, own)?;
    let state = &kept[0].0;
    let thing = placed(mounts, on, at)?;
    let within = |inner: &Place, outer: &Place| inner.dev == outer.dev && inner.path.starts_with(&outer.path);
    let way = chain(mounts, thing.clone())?;
    for (place, called) in &kept {
        if within(&thing, place) && within(place, &thing) {
            return Ok(Some(("is", *called)));
        }
        // (Of the directories right in the state directory some may be the owner's.)
        let owners = |at: &Place| {
            let first = at
                .path
                .strip_prefix(&place.path)
                .ok()
                .and_then(|rest| rest.components().next());
            let first = first.and_then(|first| first.as_os_str().to_str());
            place == state && first.is_some_and(|first| given.contains(first))
        };
        if way.iter().any(|at| within(at, place) && !owners(at)) {
            return Ok(Some(("is in", *called)));
        }
    }
    // (What is mounted beneath a directory goes with it into a container.)
    for (place, called) in &kept {
        let holds = match place == state {
            true => chain(mounts, state.clone())?.iter().any(|at| within(at, &thing)),
            false => within(place, &thing),
        };
        let beneath = mounts.values().filter(|mount| mount.at.starts_with(at)).any(|mount| {
            mount.dev == place.dev && (mount.root.starts_with(&place.path) || place.path.starts_with(&mount.root))
        });
        if holds || beneath {
            return Ok(Some(("contains", *called)));
        }
    }
    Ok(None)
}

/// A thing of the node, opened without being read: which mount it is on and what it is called there.
struct Opened {
    file: File,
    mount: u64,
    at: PathBuf,
    /// It is the state directory, which may have directories of the node's owner in it.
    state: bool,
}

impl Opened {
    fn of(fd: BorrowedFd) -> std::io::Result<Opened> {
        let file = File::from(fd.try_clone_to_owned()?);
        let number = file.as_raw_fd();
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{number}"))?;
        let mount = info
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok());
        let mount = mount.ok_or_else(|| std::io::Error::other("the kernel does not say which mount it is on"))?;
        // (The kernel's own name for one that is gone is not where it was.)
        if file.metadata()?.nlink() == 0 {
            return Err(std::io::Error::other("it was removed"));
        }
        let at = std::fs::read_link(format!("/proc/self/fd/{number}"))?;
        let state = false;
        Ok(Opened { file, mount, at, state })
    }

    fn path(path: &Path) -> std::io::Result<Opened> {
        Opened::of(open(path)?.as_fd())
    }

    fn spot(&self) -> (u64, &Path) {
        (self.mount, &self.at)
    }

    /// The directories in it that are the node's owner's.
    fn given<'a>(&self, policy: &'a Policy) -> &'a BTreeSet<String> {
        static NONE: BTreeSet<String> = BTreeSet::new();
        if self.state { policy.own_dirs() } else { &NONE }
    }
}

/// What `path` names, links followed, held and not read.
pub fn open(path: &Path) -> std::io::Result<OwnedFd> {
    kith_dm_sys::open_path(path, 0)
}

/// The deepest part of `path` that is there, held, and what is left of it.
pub fn nearest(path: &Path) -> std::io::Result<(OwnedFd, PathBuf)> {
    for at in path.ancestors() {
        match open(at) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            found => return Ok((found?, path.strip_prefix(at).unwrap_or(path).to_path_buf())),
        }
    }
    Err(std::io::ErrorKind::NotFound.into())
}

/// Why the disk `thing`, asked for as `named`, is given to no machine: the node itself uses it (a file system
/// that is mounted, swap, a part of a RAID). Two that write one disk ruin it, and the node's system may be on
/// it. No word of the policy lifts this. None for what is no disk.
pub fn in_use(named: &Path, thing: BorrowedFd) -> Option<String> {
    let disk = thing
        .try_clone_to_owned()
        .map(File::from)
        .and_then(|file| file.metadata());
    if !disk.is_ok_and(|kind| kind.file_type().is_block_device()) {
        return None;
    }
    let alone = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_EXCL.bits())
        .open(format!("/proc/self/fd/{}", thing.as_raw_fd()));
    let why = match alone {
        Ok(_) => return None,
        Err(e) if e.raw_os_error() == Some(nix::errno::Errno::EBUSY as i32) => {
            "this node itself uses it (it is mounted, swap, or a part of a RAID or a volume): unmount it here first, or give the machine another disk".into()
        }
        Err(e) => e.to_string(),
    };
    Some(format!("{}: {why}", named.display()))
}

/// The admin socket, where it is in neither of kithd's directories (`--socket`).
static SOCKET: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// The admin socket is kithd's own too: who reaches it is the admin.
pub fn keep_socket(at: PathBuf) {
    let _ = SOCKET.set(at);
}

/// Block devices, and what they are made of.
#[derive(Default)]
struct Disks {
    /// Those a file system is on, or that were asked for.
    tops: BTreeSet<Dev>,
    /// Those, and all beneath them: a partition's disk, what a mapping is made of.
    all: BTreeSet<Dev>,
    /// Those of them that are LVM's.
    lvm: BTreeSet<Dev>,
    /// Their directories in `/sys`.
    places: Vec<PathBuf>,
    /// The files a loop device among them is over.
    files: Vec<Opened>,
}

fn read_dev(at: &Path) -> Result<Dev, String> {
    let text = std::fs::read_to_string(at.join("dev")).map_err(|e| format!("{}: {e}", at.display()))?;
    dev(&text).ok_or_else(|| format!("{}: no device's number", at.display()))
}

impl Disks {
    fn add(&mut self, sys: &Path, top: Dev) -> Result<(), String> {
        self.tops.insert(top);
        let mut left = vec![top];
        while let Some(one) = left.pop() {
            if !self.all.insert(one) {
                continue;
            }
            let (major, minor) = one;
            let at = sys.join(format!("dev/block/{major}:{minor}"));
            let at = at.canonicalize().map_err(|e| format!("{}: {e}", at.display()))?;
            if std::fs::read(at.join("dm/uuid")).is_ok_and(|id| id.starts_with(b"LVM-")) {
                self.lvm.insert(one);
            }
            if at.join("partition").exists() {
                left.push(read_dev(at.parent().unwrap_or(&at))?);
            }
            if let Ok(made_of) = std::fs::read_dir(at.join("slaves")) {
                for one in made_of {
                    left.push(read_dev(&one.map_err(|e| e.to_string())?.path())?);
                }
            }
            match std::fs::read(at.join("loop/backing_file")) {
                Ok(name) => {
                    let name = Path::new(std::ffi::OsStr::from_bytes(name.trim_ascii_end()));
                    let file =
                        Opened::path(name).map_err(|e| format!("a loop device's file {}: {e}", name.display()))?;
                    let on = dev_of(file.file.metadata().map_err(|e| e.to_string())?.dev());
                    // (On a file system with no device of its own, the file is all there is to know.)
                    if on.0 != 0 {
                        left.push(on);
                    }
                    self.files.push(file);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", at.display())),
            }
            self.places.push(at);
        }
        Ok(())
    }

    /// Whether whoever has `self` has what is on `state`: one is made of the other, or both are of one volume
    /// of LVM's (a snapshot is made of the volume it was taken of, and a thin one of its pool). Two volumes of
    /// a group, or two partitions of a disk, share no more than the disk; but the `whole` disk is kithd's on
    /// kith OS.
    fn share(&self, state: &Disks, whole: bool) -> bool {
        self.tops.iter().any(|top| state.all.contains(top))
            || state.tops.iter().any(|top| self.all.contains(top))
            || !self.lvm.is_disjoint(&state.lvm)
            || (whole && !self.all.is_disjoint(&state.all))
    }

    /// All the devices of the btrfs that has `one` among them.
    fn add_btrfs(&mut self, sys: &Path, one: Dev) -> Result<(), String> {
        let all = sys.join("fs/btrfs");
        let lists = std::fs::read_dir(&all).map_err(|e| format!("{}: {e}", all.display()))?;
        for list in lists.flatten() {
            let Ok(devices) = std::fs::read_dir(list.path().join("devices")) else {
                continue;
            };
            let devices: Vec<Dev> = devices
                .map(|device| read_dev(&device.map_err(|e| e.to_string())?.path()))
                .collect::<Result<_, _>>()?;
            if devices.contains(&one) {
                return devices.into_iter().try_for_each(|device| self.add(sys, device));
            }
        }
        Err("no btrfs is said to be on it".into())
    }

    /// The device the mount `on` is of.
    fn add_mount(&mut self, sys: &Path, on: &Mount) -> Result<(), String> {
        match on.kind.as_str() {
            _ if on.dev.0 != 0 => self.add(sys, on.dev),
            "tmpfs" | "ramfs" => Ok(()),
            "btrfs" => {
                let meta = std::fs::metadata(&on.source).map_err(|e| format!("{}: {e}", on.source.display()))?;
                match meta.file_type().is_block_device() {
                    true => self.add_btrfs(sys, dev_of(meta.rdev())),
                    false => Err(format!("{} is no disk", on.source.display())),
                }
            }
            kind => Err(format!("a file system of the kind {kind} does not say")),
        }
    }
}

impl Own {
    /// This node's, whose state directory is `state`.
    pub fn of(state: &Path) -> Own {
        // (A kernel started from a slot is kith OS's.)
        let line = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        Own {
            dirs: [
                Some(state.to_path_buf()),
                // (Every kithd's here: another's Secrets are in it too.)
                crate::memory::all(),
                SOCKET.get().cloned(),
            ]
            .into_iter()
            .flatten()
            .collect(),
            sys: "/sys".into(),
            whole: line.split_whitespace().any(|word| word.starts_with("kith.slot=")),
        }
    }

    /// kithd's own directories that are there.
    fn opened(&self) -> Result<Vec<Opened>, String> {
        let found = self
            .dirs
            .iter()
            .enumerate()
            .filter_map(|(at, dir)| match Opened::path(dir) {
                // (One that was not made yet holds nothing.)
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Ok(opened) => Some(Ok(Opened {
                    state: at == 0,
                    ..opened
                })),
                Err(e) => Some(Err(format!("{}: {e}", dir.display()))),
            });
        found.collect()
    }

    /// What kithd's state is on. An error: it cannot be told.
    fn disks(&self, mounts: &Mounts, own: &[Opened]) -> Result<Disks, String> {
        let mut disks = Disks::default();
        for dir in own {
            let on = mounts.get(&dir.mount).ok_or("its mount is not listed")?;
            disks.add_mount(&self.sys, on)?;
            // (And what is mounted in it, as far as that is told: another node's Volume is on no disk here.)
            for mount in mounts.values().filter(|mount| mount.at.starts_with(&dir.at)) {
                let _ = disks.add_mount(&self.sys, mount);
            }
        }
        Ok(disks)
    }

    /// Why what `thing` holds is not given, or none. A file or a directory is judged by its place, a
    /// block device by what it is made of.
    fn why(&self, policy: &Policy, thing: BorrowedFd) -> Result<Option<String>, String> {
        let thing = Opened::of(thing).map_err(|e| e.to_string())?;
        let kind = thing.file.metadata().map_err(|e| e.to_string())?;
        let own = self.opened()?;
        // (Read after both were opened: the mounts they are on are held, and are in it.)
        let mounts = mounts(&std::fs::read("/proc/self/mountinfo").map_err(|e| format!("the mounts: {e}"))?)?;
        let disks = self.disks(&mounts, &own);
        // (The file of a loop device the state is on is the state.)
        let files = disks.as_ref().map_or(&[][..], |disks| disks.files.as_slice());
        let judged = |thing: &Opened| {
            for kept in own.iter().chain(files) {
                if let Some((how, called)) = overlaps(&mounts, kept.given(policy), kept.spot(), thing.spot())? {
                    return Ok(Some(format!("{} {how} {}", thing.at.display(), called.display())));
                }
            }
            Ok::<_, String>(None)
        };
        if !kind.file_type().is_block_device() {
            return judged(&thing);
        }
        let disks = match &disks {
            Ok(disks) => disks,
            Err(e) => return Err(format!("which disk kithd's state is on cannot be told ({e})")),
        };
        let mut asked = Disks::default();
        asked.add(&self.sys, dev_of(kind.rdev()))?;
        if asked.share(disks, self.whole) {
            return Ok(Some(format!("{} is the disk kithd's state is on", thing.at.display())));
        }
        for file in &asked.files {
            if let Some(why) = judged(file)? {
                return Ok(Some(format!("{}: its file {why}", thing.at.display())));
            }
        }
        Ok(None)
    }

    /// Why `thing`, asked for as `named`, is given to no workload of this node; none where it may be.
    pub fn refusal(&self, policy: &Policy, named: &Path, thing: BorrowedFd) -> Option<String> {
        if policy.own_state() {
            return None;
        }
        let why = self
            .why(policy, thing)
            .unwrap_or_else(|e| Some(format!("where it is cannot be told: {e}")));
        why.map(|why| refused(named, &why))
    }

    /// Why no directory is made at `named` beneath `found`, the deepest of it that is there ([`nearest`]):
    /// that is in kithd's own. (What contains it is judged by the directory that is made.)
    pub fn refusal_to_make(&self, policy: &Policy, named: &Path, found: BorrowedFd) -> Option<String> {
        if policy.own_state() {
            return None;
        }
        let why = || -> Result<Option<String>, String> {
            let thing = Opened::of(found).map_err(|e| e.to_string())?;
            let own = self.opened()?;
            let mounts = mounts(&std::fs::read("/proc/self/mountinfo").map_err(|e| format!("the mounts: {e}"))?)?;
            for kept in &own {
                let how = overlaps(&mounts, kept.given(policy), kept.spot(), thing.spot())?;
                if let Some((how @ ("is" | "is in"), called)) = how {
                    return Ok(Some(format!("{} {how} {}", thing.at.display(), called.display())));
                }
            }
            Ok(None)
        };
        let why = why().unwrap_or_else(|e| Some(format!("where it is cannot be told: {e}")));
        why.map(|why| refused(named, &why))
    }

    /// Why the device whose directory in `/sys` is `device` is handed to no workload: the disk kithd's
    /// state is on hangs from it. `named` is what it was asked for as.
    fn carries(&self, named: &Path, device: &Path) -> Option<String> {
        let disks = self.opened().and_then(|own| {
            let mounts = mounts(&std::fs::read("/proc/self/mountinfo").map_err(|e| format!("the mounts: {e}"))?)?;
            self.disks(&mounts, &own)
        });
        self.carried(disks, named, device)
    }

    /// [`Own::carries`], the state being on `disks`.
    fn carried(&self, disks: Result<Disks, String>, named: &Path, device: &Path) -> Option<String> {
        let why = match disks {
            Ok(disks) => disks
                .places
                .iter()
                .any(|disk| disk.starts_with(device))
                .then(|| format!("the disk kithd's state is on is part of {}", device.display())),
            // (Not told: then any disk that is part of it may be the one.)
            Err(e) => match std::fs::read_dir(self.sys.join("dev/block")) {
                Ok(all) => all
                    .flatten()
                    .filter_map(|disk| disk.path().canonicalize().ok())
                    .any(|disk| disk.starts_with(device))
                    .then(|| format!("it has a disk, and which one kithd's state is on cannot be told ({e})")),
                Err(also) => Some(format!("the disks of this node cannot be told ({also})")),
            },
        };
        why.map(|why| refused(named, &why))
    }

    /// Why the character device `node` is handed to no workload (a USB disk is written through its USB
    /// device's own node). One that is not there is not judged: nothing is given of it.
    pub fn refuses_node(&self, policy: &Policy, node: &Path) -> Option<String> {
        let kind = std::fs::metadata(node).ok().filter(|_| !policy.own_state())?;
        if !kind.file_type().is_char_device() {
            return None;
        }
        let (major, minor) = dev_of(kind.rdev());
        let device = self.sys.join(format!("dev/char/{major}:{minor}")).canonicalize().ok()?;
        self.carries(node, &device)
    }

    /// Why the PCI device at `address` is handed to no VM.
    pub fn refuses_pci(&self, policy: &Policy, address: &str) -> Option<String> {
        let named = self.sys.join("bus/pci/devices").join(address);
        let device = named.canonicalize().ok().filter(|_| !policy.own_state())?;
        self.carries(&named, &device)
    }
}

fn refused(named: &Path, why: &str) -> String {
    format!(
        "{}: no workload is given kithd's own state on this node: {why}. Put what it needs elsewhere, or in a directory of your own in the state directory that `--node-policy own-state=NAME` names where this node's kithd is started. (`own-state` alone allows all of it, the cluster's keys and every Secret.)",
        named.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;
    use std::os::unix::fs::symlink;

    /// A node: its root on a disk, the state on a disk of its own, the disk's root mounted a second time.
    const TABLE: &str = "\
20 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
21 20 8:3 / /var/lib/kith rw - ext4 /dev/sda3 rw
22 20 0:30 / /run rw shared:3 master:1 - tmpfs tmpfs rw
23 20 8:3 /pki /srv/other\\040name rw - ext4 /dev/sda3 rw
24 20 8:2 /home /mnt/home rw - ext4 /dev/sda2 rw
25 21 253:7 / /var/lib/kith/volumes/a/b rw - ext4 /dev/mapper/kith-a-b rw
26 20 8:3 / /mnt/all rw - ext4 /dev/sda3 rw
27 20 8:2 /var /mnt/var rw - ext4 /dev/sda2 rw
";

    fn table() -> Mounts {
        mounts(TABLE.as_bytes()).unwrap()
    }

    #[test]
    fn a_things_place_is_its_mount_and_its_path_there_and_not_what_it_is_called() {
        let mounts = table();
        let state = (21, Path::new("/var/lib/kith"));
        let none = BTreeSet::new();
        let how = |mount: u64, at: &str| {
            let said = overlaps(&mounts, &none, state, (mount, Path::new(at))).unwrap();
            said.map(|(how, _)| how)
        };
        // A directory of the owner's in it, by any mount; and never one beside it, or the state itself.
        let tools = BTreeSet::from(["tools".to_string()]);
        let given = |mount: u64, at: &str| {
            let said = overlaps(&mounts, &tools, state, (mount, Path::new(at))).unwrap();
            said.map(|(how, _)| how)
        };
        assert_eq!(
            (given(21, "/var/lib/kith/tools/a"), given(26, "/mnt/all/tools")),
            (None, None)
        );
        assert_eq!(given(21, "/var/lib/kith/tools2"), Some("is in"));
        assert_eq!(
            (given(21, "/var/lib/kith"), given(23, "/srv/other name/tools")),
            (Some("is"), Some("is in"))
        );
        assert_eq!(how(21, "/var/lib/kith/tools"), Some("is in"));
        assert_eq!(how(21, "/var/lib/kith"), Some("is"));
        assert_eq!(how(26, "/mnt/all"), Some("is"), "the same directory by another mount");
        assert_eq!(how(21, "/var/lib/kith/pki"), Some("is in"));
        assert_eq!(
            how(23, "/srv/other name"),
            Some("is in"),
            "a bind mount of a part of it"
        );
        assert_eq!(how(26, "/mnt/all/raft"), Some("is in"));
        assert_eq!(how(25, "/var/lib/kith/volumes/a/b/x"), Some("is in"), "a mount in it");
        for (mount, at) in [(20, "/"), (20, "/var"), (20, "/var/lib"), (20, "/srv"), (20, "/mnt")] {
            assert_eq!(how(mount, at), Some("contains"), "{at}");
        }
        // (By the disk's own path the state's place is in it, though nothing is mounted there.)
        assert_eq!(how(27, "/mnt/var"), Some("contains"));
        for (mount, at) in [
            (20, "/etc"),
            (20, "/var/log"),
            (20, "/var/lib/kith-other"),
            (24, "/mnt/home"),
            (24, "/mnt/home/a"),
            (22, "/run"),
        ] {
            assert_eq!(how(mount, at), None, "{at}");
        }
        // What is not listed, or not where its mount is, cannot be told.
        assert!(overlaps(&mounts, &none, state, (99, Path::new("/etc"))).is_err());
        assert!(overlaps(&mounts, &none, state, (24, Path::new("/etc"))).is_err());
    }

    /// As the guide has it: the Volumes on another disk, bound into the state directory. That disk's directory
    /// is kithd's by its own name too.
    #[test]
    fn what_is_mounted_in_the_state_is_kithds_by_every_name() {
        let mounts = mounts(
            b"20 1 8:2 / / rw - ext4 /dev/sda2 rw\n21 20 8:17 / /mnt/big rw - ext4 /dev/sdb1 rw\n\
              22 20 8:17 /volumes /var/lib/kith/volumes rw - ext4 /dev/sdb1 rw\n\
              23 20 8:17 /films /var/lib/kith/films rw - ext4 /dev/sdb1 rw\n",
        )
        .unwrap();
        let state = (20, Path::new("/var/lib/kith"));
        let films = BTreeSet::from(["films".to_string()]);
        let how = |at: &str| overlaps(&mounts, &films, state, (21, Path::new(at))).unwrap();
        let volumes = Path::new("/var/lib/kith/volumes");
        assert_eq!(how("/mnt/big/volumes"), Some(("is", volumes)));
        assert_eq!(how("/mnt/big/volumes/shop/db"), Some(("is in", volumes)));
        assert_eq!(how("/mnt/big"), Some(("contains", volumes)));
        // Beside them on that disk, and what is mounted where the owner's own directory is.
        assert_eq!((how("/mnt/big/backups"), how("/mnt/big/films")), (None, None));
        let none = overlaps(&mounts, &BTreeSet::new(), state, (21, Path::new("/mnt/big/films"))).unwrap();
        assert!(none.is_some(), "with no word for it, it is kithd's");
    }

    #[test]
    fn a_state_that_is_no_mount_of_its_own_is_found_by_its_file_system() {
        // (A btrfs: the root is one part of it and the homes another, and one mount has it whole.)
        let mounts = mounts(
            b"20 1 0:25 /@ / rw - btrfs /dev/sda2 rw\n21 20 0:25 /@home /home rw - btrfs /dev/sda2 rw\n\
              22 20 0:25 / /mnt/top rw - btrfs /dev/sda2 rw\n",
        )
        .unwrap();
        let state = (20, Path::new("/var/lib/kith"));
        let none = BTreeSet::new();
        let how = |mount: u64, at: &str| {
            let said = overlaps(&mounts, &none, state, (mount, Path::new(at))).unwrap();
            said.map(|(how, _)| how)
        };
        assert_eq!(how(22, "/mnt/top/@/var/lib/kith/pki"), Some("is in"));
        assert_eq!(how(22, "/mnt/top/@"), Some("contains"));
        assert_eq!(how(20, "/mnt"), Some("contains"), "by the mount beneath it");
        assert_eq!(how(22, "/mnt/top/@home"), None);
        assert_eq!(how(21, "/home"), None);
    }

    #[test]
    fn a_mount_table_that_does_not_read_is_an_error() {
        for bad in [
            &b"20 1 8:2 / / rw ext4 /dev/sda2 rw\n"[..],
            b"20 1 8 / / rw - ext4 /dev/sda2 rw\n",
            b"x 1 8:2 / / rw - ext4 /dev/sda2 rw\n",
            b"20 1 8:2\n",
        ] {
            assert!(mounts(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(plain(b"/a\\040b\\134c\\09"), Path::new("/a b\\c\\09"));
        let ring = mounts(b"1 2 8:1 / /a rw - x y rw\n2 1 8:1 / /a rw - x y rw\n").unwrap();
        assert!(chain(&ring, placed(&ring, 1, Path::new("/a")).unwrap()).is_err());
    }

    /// A made `/sys`. Two disks on the bus (`8:0` with partitions `8:1` and `8:2`, `8:16`), two volumes of a
    /// group that is on `8:2` (`253:0`, `253:1`), a mapping over the first of them (`253:2`), and a loop
    /// device over `file`.
    fn sys(file: &Path) -> Scratch {
        let sys = Scratch::canonical("kithd-own-sys");
        let bus = "devices/pci0000:00/0000:00:01.0";
        let usb = "devices/pci0000:00/0000:00:02.0/usb1/1-4";
        let made = [
            (format!("{bus}/ata1/block/sda"), "8:0", vec![]),
            (format!("{bus}/ata1/block/sda/sda1"), "8:1", vec![]),
            (format!("{bus}/ata1/block/sda/sda2"), "8:2", vec![]),
            (format!("{usb}/1-4:1.0/host6/block/sdb"), "8:16", vec![]),
            (
                "devices/virtual/block/dm-0".into(),
                "253:0",
                vec![format!("{bus}/ata1/block/sda/sda2")],
            ),
            (
                "devices/virtual/block/dm-1".into(),
                "253:1",
                vec![format!("{bus}/ata1/block/sda/sda2")],
            ),
            (
                "devices/virtual/block/dm-2".into(),
                "253:2",
                vec!["devices/virtual/block/dm-0".into()],
            ),
            ("devices/virtual/block/loop0".into(), "7:0", vec![]),
        ];
        std::fs::create_dir_all(sys.join("dev/block")).unwrap();
        for (at, number, _) in &made {
            std::fs::create_dir_all(sys.join(at).join("slaves")).unwrap();
            std::fs::write(sys.join(at).join("dev"), format!("{number}\n")).unwrap();
            symlink(sys.join(at), sys.join("dev/block").join(number)).unwrap();
        }
        for (at, _, slaves) in &made {
            for (n, slave) in slaves.iter().enumerate() {
                symlink(sys.join(slave), sys.join(at).join("slaves").join(n.to_string())).unwrap();
            }
        }
        for partition in ["sda1", "sda2"] {
            std::fs::write(
                sys.join(bus).join("ata1/block/sda").join(partition).join("partition"),
                "1\n",
            )
            .unwrap();
        }
        std::fs::create_dir_all(sys.join("devices/virtual/block/loop0/loop")).unwrap();
        let backing = [file.as_os_str().as_bytes(), b"\n"].concat();
        std::fs::write(sys.join("devices/virtual/block/loop0/loop/backing_file"), backing).unwrap();
        std::fs::create_dir_all(sys.join("fs/btrfs/id/devices")).unwrap();
        for disk in ["8:1", "8:16"] {
            symlink(
                sys.join("dev/block").join(disk),
                sys.join("fs/btrfs/id/devices").join(disk),
            )
            .unwrap();
        }
        sys
    }

    #[test]
    fn a_disk_is_what_it_is_made_of() {
        let dir = Scratch::canonical("kithd-own-loop");
        let file = dir.join("disk.img");
        std::fs::write(&file, "x").unwrap();
        let sys = sys(&file);
        let disks = |top: Dev| {
            let mut disks = Disks::default();
            disks.add(&sys, top).map(|()| disks)
        };
        assert_eq!(
            disks((253, 2)).unwrap().all,
            BTreeSet::from([(253, 2), (253, 0), (8, 2), (8, 0)])
        );
        assert_eq!(disks((8, 16)).unwrap().all, BTreeSet::from([(8, 16)]));
        let state = disks((253, 0)).unwrap();
        let shares = |top: Dev, whole: bool| disks(top).unwrap().share(&state, whole);
        // The one it is on, what that is made of, and what is made of it.
        for one in [(253, 0), (8, 2), (8, 0), (253, 2)] {
            assert!(shares(one, false), "{one:?}");
        }
        // Another partition and another volume of the group are their own, but on kith OS.
        for one in [(8, 1), (253, 1)] {
            assert!(!shares(one, false) && shares(one, true), "{one:?}");
        }
        assert!(!shares((8, 16), true));
        // A snapshot of its volume: both are made of what the volume was before (`-real`), which is LVM's.
        let snapshot = sys.join("devices/virtual/block/dm-3");
        std::fs::create_dir_all(snapshot.join("slaves")).unwrap();
        std::fs::write(snapshot.join("dev"), "253:3\n").unwrap();
        symlink(&snapshot, sys.join("dev/block/253:3")).unwrap();
        symlink(sys.join("devices/virtual/block/dm-1"), snapshot.join("slaves/dm-1")).unwrap();
        symlink(
            sys.join("devices/virtual/block/dm-1"),
            sys.join("devices/virtual/block/dm-0/slaves/real"),
        )
        .unwrap();
        let state = disks((253, 0)).unwrap();
        assert!(
            !disks((253, 3)).unwrap().share(&state, false),
            "of two things that share a disk alone"
        );
        std::fs::create_dir_all(sys.join("devices/virtual/block/dm-1/dm")).unwrap();
        std::fs::write(sys.join("devices/virtual/block/dm-1/dm/uuid"), "LVM-abc-real\n").unwrap();
        assert!(disks((253, 3)).unwrap().share(&disks((253, 0)).unwrap(), false));
        assert!(disks((8, 99)).is_err());
        // When the temporary directory is on disk, the loop also leads to that disk.
        // It may already be one of the devices in the test sysfs.
        let (major, minor) = dev_of(std::fs::metadata(&file).unwrap().dev());
        if major != 0 {
            std::fs::create_dir_all(sys.join(format!("dev/block/{major}:{minor}"))).unwrap();
        }
        let device = disks((7, 0)).unwrap();
        assert_eq!(device.files[0].at, file);
        assert_eq!(device.all.contains(&(major, minor)), major != 0);
        std::fs::remove_file(&file).unwrap();
        assert!(disks((7, 0)).is_err());
        // A btrfs is on all of its disks.
        let mut btrfs = Disks::default();
        btrfs.add_btrfs(&sys, (8, 1)).unwrap();
        assert_eq!(btrfs.all, BTreeSet::from([(8, 0), (8, 1), (8, 16)]));
        assert!(Disks::default().add_btrfs(&sys, (253, 1)).is_err());
        let on = |line: &str| mounts(line.as_bytes()).unwrap().remove(&1).unwrap();
        assert!(
            Disks::default()
                .add_mount(&sys, &on("1 0 0:9 / / rw - tmpfs tmpfs rw"))
                .is_ok()
        );
        assert!(
            Disks::default()
                .add_mount(&sys, &on("1 0 0:9 / / rw - zfs tank/x rw"))
                .is_err()
        );
        assert!(
            Disks::default()
                .add_mount(&sys, &on("1 0 0:9 / / rw - btrfs /dev/null rw"))
                .is_err()
        );
    }

    fn own(state: &Path) -> Own {
        Own {
            dirs: vec![state.to_path_buf()],
            sys: "/sys".into(),
            whole: false,
        }
    }

    #[test]
    fn the_state_is_refused_by_any_name_and_only_the_nodes_policy_lifts_it() {
        let dir = Scratch::canonical("kithd-own-state");
        let state = dir.join("lib/state");
        std::fs::create_dir_all(state.join("pki")).unwrap();
        std::fs::create_dir_all(dir.join("srv")).unwrap();
        std::fs::write(state.join("pki/ca.key"), "x").unwrap();
        symlink(&state, dir.join("link")).unwrap();
        let own = own(&state);
        let none = Policy::default();
        let judged = |policy: &Policy, at: &Path| own.refusal(policy, at, open(at).unwrap().as_fd());
        for (at, how) in [
            (state.clone(), "is"),
            (state.join("pki/ca.key"), "is in"),
            (dir.join("link"), "is"),
            (dir.join("link/pki"), "is in"),
            (dir.join("srv/../link/pki"), "is in"),
            (dir.join("lib"), "contains"),
            (dir.to_path_buf(), "contains"),
            ("/".into(), "contains"),
        ] {
            let why = judged(&none, &at).unwrap_or_else(|| panic!("{} was given", at.display()));
            assert!(why.contains(&format!(" {how} {}", state.display())), "{why}");
            assert!(why.contains("own-state"), "{why}");
            assert!(judged(&Policy::hardened(), &at).is_some());
            assert_eq!(judged(&"own-state".parse().unwrap(), &at), None);
        }
        // A directory of the owner's in it, once the policy names it: no link from there leads on.
        std::fs::create_dir_all(state.join("tools")).unwrap();
        symlink(state.join("pki"), state.join("tools/keys")).unwrap();
        let tools: Policy = "own-state=tools".parse().unwrap();
        assert!(judged(&none, &state.join("tools")).is_some());
        assert_eq!(judged(&tools, &state.join("tools")), None);
        for at in ["tools/keys", "pki", "."] {
            assert!(judged(&tools, &state.join(at)).is_some(), "{at}");
        }
        for at in [dir.join("srv"), "/etc".into(), "/etc/passwd".into()] {
            assert_eq!(judged(&none, &at), None);
        }
        // The admin's socket is kithd's too, and is looked at like the rest: opened as what it is it would be an
        // error, and everything of the node's be refused for it.
        let named = dir.join("run.sock");
        let _listens = std::os::unix::net::UnixListener::bind(&named).unwrap();
        let with = Own {
            dirs: vec![state.clone(), named.clone()],
            ..self::own(&state)
        };
        let judged_with = |at: &Path| with.refusal(&none, at, open(at).unwrap().as_fd());
        assert_eq!(judged_with(&dir.join("srv")), None);
        assert!(judged_with(&named).unwrap().contains(" is "));
        assert!(judged_with(&state.join("pki")).is_some());
        // One that was opened and removed since is nowhere.
        let gone = open(&state.join("pki/ca.key")).unwrap();
        std::fs::remove_file(state.join("pki/ca.key")).unwrap();
        assert!(
            own.refusal(&none, &dir, gone.as_fd())
                .unwrap()
                .contains("cannot be told")
        );
        // Nothing is made in it either.
        let to_make = |at: &str| {
            let (found, rest) = nearest(&dir.join(at)).unwrap();
            (own.refusal_to_make(&none, &dir.join(at), found.as_fd()), rest)
        };
        let (why, rest) = to_make("link/a/b");
        assert!(why.unwrap().contains("own-state") && rest == Path::new("a/b"));
        assert_eq!(to_make("srv/a/b"), (None, "a/b".into()));
        assert_eq!(to_make("lib/a"), (None, "a".into()), "beside it is not in it");
    }

    #[test]
    fn a_device_that_carries_the_disk_of_the_state_is_handed_to_nobody() {
        let dir = Scratch::canonical("kithd-own-carries");
        let sys = sys(&dir.join("none"));
        let own = Own {
            sys: sys.to_path_buf(),
            ..own(&dir)
        };
        let bus = sys.join("devices/pci0000:00");
        let (sata, usb) = (bus.join("0000:00:01.0"), bus.join("0000:00:02.0"));
        std::fs::create_dir_all(usb.join("usb1/1-5")).unwrap();
        let on = |top: Dev| {
            let mut disks = Disks::default();
            disks.add(&sys, top).map(|()| disks)
        };
        let carried = |disks: Result<Disks, String>, device: &Path| own.carried(disks, Path::new("/dev/x"), device);
        // The state on a USB disk: its device, and the controller it is behind.
        for device in [usb.join("usb1/1-4"), usb.clone()] {
            assert!(carried(on((8, 16)), &device).is_some_and(|why| why.contains("part of")));
        }
        assert_eq!(carried(on((8, 16)), &sata), None);
        // On a volume of a group: what is beneath it counts.
        assert!(carried(on((253, 0)), &sata).is_some());
        assert_eq!(carried(on((253, 0)), &usb), None);
        // Where it is not told, what has a disk may be it, and what has none is not.
        let untold = || Err("a file system of the kind zfs does not say".to_string());
        assert!(carried(untold(), &usb.join("usb1/1-4")).is_some_and(|why| why.contains("it has a disk")));
        assert_eq!(carried(untold(), &usb.join("usb1/1-5")), None);
        // And on this machine: a node of no hardware carries no disk.
        assert_eq!(
            super::Own::of(&dir).refuses_node(&Policy::default(), Path::new("/dev/null")),
            None
        );
    }

    /// A bind mount of the state under another name, by hand: `KITH_E2E=1 unshare -Urm cargo test …`.
    #[test]
    fn a_bind_mount_of_the_state_is_the_state() {
        use nix::mount::{MsFlags, mount};
        let bind = |from: &Path, to: &Path| {
            std::fs::create_dir_all(to).unwrap();
            mount(Some(from), to, None::<&str>, MsFlags::MS_BIND, None::<&str>)
        };
        let dir = Scratch::canonical("kithd-own-bind");
        let state = dir.join("state");
        std::fs::create_dir_all(state.join("pki")).unwrap();
        if std::env::var_os("KITH_E2E").is_none() || bind(&state.join("pki"), &dir.join("srv/keys")).is_err() {
            return eprintln!("skipped: set KITH_E2E=1 under unshare -Urm");
        }
        std::fs::create_dir_all(dir.join("srv/keys/deeper")).unwrap();
        bind(&dir.join("srv/keys/deeper"), &dir.join("far")).unwrap();
        let own = own(&state);
        let judged = |at: &Path| own.refusal(&Policy::default(), at, open(at).unwrap().as_fd());
        for (at, how) in [("srv/keys", "is in"), ("far", "is in"), ("srv", "contains")] {
            let why = judged(&dir.join(at)).unwrap_or_else(|| panic!("{at} was given"));
            assert!(why.contains(&format!(" {how} ")), "{why}");
        }
        std::fs::create_dir_all(dir.join("else")).unwrap();
        assert_eq!(judged(&dir.join("else")), None);
        for at in ["far", "srv/keys"] {
            nix::mount::umount(&dir.join(at)).unwrap();
        }
    }
}
