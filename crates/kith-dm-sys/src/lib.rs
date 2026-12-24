//! Device-mapper by ioctl (linux/dm-ioctl.h): what `dmsetup create` and `dmsetup remove`
//! do, for a machine with no dmsetup. One mapping of one dm-crypt target. And two more
//! things such a machine has no tool for: a file as a block device (`losetup`), and an ext4
//! file system grown where it is mounted (`resize2fs`), and a directory's project held to a
//! limit of its space (`chattr -p`, `setquota -P`). And what has no tool anywhere but
//! a container runtime: the program a cgroup asks which devices its processes may open
//! (`bpf(2)`), and a mount whose owners are seen through a user namespace
//! (`mount_setattr(2)`), with such a namespace to see them through.
//!
//! The `unsafe` of the workspace is here: the ioctl, bpf and mount calls themselves (and
//! taking the file descriptors they answer with), and the forks of a child that holds a
//! user namespace while it is made and of one that makes a container (see [`fork_start`]). Each request is put together as bytes, so there is no
//! struct whose layout has to match the kernel's.

use std::fs::File;
use std::io::{Error, Result};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// `struct dm_ioctl`: version, sizes, flags, the device's number, its name and uuid.
const HEADER: usize = 312;
const CREATE: u8 = 3;
const REMOVE: u8 = 4;
const SUSPEND: u8 = 6;
const LOAD: u8 = 9;
/// DM_SECURE_DATA_FLAG: the kernel wipes its copy of the request (it holds the key).
const SECURE: u32 = 1 << 15;

/// A request about the mapping `name`, with one target (its length in sectors, its
/// kind and what that kind is told) or none.
fn request(name: &str, flags: u32, target: Option<(u64, &str, &str)>) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > 127 || name.contains(['/', '\0']) {
        return Err(Error::other(format!("`{name}` cannot name a mapping")));
    }
    // (Room for all of it at once: growing would leave a copy of a key behind.)
    let mut bytes = Vec::with_capacity(HEADER + 48 + target.map_or(0, |target| target.2.len()));
    bytes.resize(HEADER, 0);
    bytes[0..4].copy_from_slice(&4u32.to_ne_bytes());
    bytes[16..20].copy_from_slice(&(HEADER as u32).to_ne_bytes());
    bytes[28..32].copy_from_slice(&flags.to_ne_bytes());
    bytes[48..48 + name.len()].copy_from_slice(name.as_bytes());
    if let Some((sectors, kind, told)) = target {
        if kind.len() > 15 || told.contains('\0') {
            return Err(Error::other("not a target"));
        }
        bytes[20..24].copy_from_slice(&1u32.to_ne_bytes());
        // `struct dm_target_spec`: where it starts (0), its length, a status, where the
        // next one is, its kind; then what it is told, ended by a zero, in whole 8 bytes.
        let mut spec = [0; 40];
        spec[8..16].copy_from_slice(&sectors.to_ne_bytes());
        spec[24..24 + kind.len()].copy_from_slice(kind.as_bytes());
        bytes.extend(spec);
        bytes.extend(told.as_bytes());
        bytes.resize((bytes.len() + 1).next_multiple_of(8), 0);
    }
    let size = bytes.len() as u32;
    bytes[12..16].copy_from_slice(&size.to_ne_bytes());
    Ok(bytes)
}

/// Hand `request` to the kernel; what it answers is written over it.
fn call(control: &File, command: u8, mut request: Vec<u8>) -> Result<Vec<u8>> {
    // _IOWR(0xfd, command, struct dm_ioctl)
    let number = (3u32 << 30) | ((HEADER as u32) << 16) | (0xfd << 8) | u32::from(command);
    // (The kernel reads and writes no more than `data_size` bytes of the buffer, which
    // `request` set to the buffer's length.)
    if let Err(failed) = ioctl(control, number, &mut request) {
        wipe(&mut request);
        return Err(failed);
    }
    Ok(request)
}

/// The ioctl `number` on `file`, with `bytes` as what it points at. What the kernel answers.
///
/// For the numbers of this file only: each is one whose argument the kernel takes as a
/// pointer to no more than `bytes` holds (or does not look at). One of them (BLKPG) holds
/// a pointer itself, to bytes its caller keeps for as long as the call takes.
fn ioctl(file: &File, number: u32, bytes: &mut [u8]) -> Result<i32> {
    // SAFETY: the kernel reads and writes within `bytes` (see above), which lives past the call.
    let said = unsafe { libc::ioctl(file.as_raw_fd(), number as _, bytes.as_mut_ptr()) };
    if said < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(said)
    }
}

/// The ioctl `number` on `file` with `value` as its argument (a number, not a pointer).
fn ioctl_value(file: &File, number: u32, value: u64) -> Result<i32> {
    // SAFETY: the kernel takes `value` as a number and reads no memory through it.
    let said = unsafe { libc::ioctl(file.as_raw_fd(), number as _, value as libc::c_ulong) };
    if said < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(said)
    }
}

/// `struct rtc_time` of `secs` since 1970 in UTC: second, minute, hour, day of the month, month
/// (from 0), years since 1900, then the weekday, the day of the year and the DST flag (the kernel
/// reads none of the last three on a set). A day is counted from the civil calendar's 0000-03-01
/// (H. Hinnant's days_from_civil, run backwards).
fn rtc_time_of(secs: i64) -> [i32; 9] {
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153; // months from March
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    [
        (rest % 60) as i32,
        (rest / 60 % 60) as i32,
        (rest / 3600) as i32,
        day as i32,
        month as i32 - 1,
        (year - 1900) as i32,
        0,
        0,
        0,
    ]
}

/// Set the hardware clock (`/dev/rtc0`) to `secs` since 1970: it is kept in UTC, as Linux
/// expects of a machine that has no other OS (RTC_SET_TIME, which needs CAP_SYS_TIME). What
/// a machine boots with, when nothing sets its clock at start.
pub fn set_rtc(secs: i64) -> Result<()> {
    let named = |e: Error| Error::new(e.kind(), format!("/dev/rtc0: {e}"));
    let file = File::open("/dev/rtc0").map_err(named)?;
    ioctl(&file, RTC_SET_TIME, &mut rtc_bytes(secs))
        .map(drop)
        .map_err(named)
}

const RTC_SET_TIME: u32 = 0x4024_700a; // _IOW('p', 0x0a, struct rtc_time)

/// Sets how long the watchdog `file` (/dev/watchdog) waits for a write before it resets the
/// machine (WDIOC_SETTIMEOUT); the driver may round it, and the time it set is returned.
pub fn watchdog_timeout(file: &File, secs: i32) -> Result<i32> {
    const WDIOC_SETTIMEOUT: u32 = 0xc004_5706; // _IOWR('W', 6, int)
    let mut bytes = secs.to_ne_bytes();
    ioctl(file, WDIOC_SETTIMEOUT, &mut bytes)?;
    Ok(i32::from_ne_bytes(bytes))
}

/// `struct rtc_time` for `secs`: nine native-endian ints, 36 bytes.
fn rtc_bytes(secs: i64) -> Vec<u8> {
    rtc_time_of(secs).iter().flat_map(|field| field.to_ne_bytes()).collect()
}

/// The bit each of the red, green and blue channels starts at in a pixel of the framebuffer
/// `file` (a /dev/fbN), as FBIOGET_VSCREENINFO reports them.
pub fn fb_channels(file: &File) -> Result<[u32; 3]> {
    const GET_SCREEN_INFO: u32 = 0x4600; // FBIOGET_VSCREENINFO
    let mut screen = vec![0u8; FB_VAR_SCREENINFO];
    ioctl(file, GET_SCREEN_INFO, &mut screen)?;
    Ok(fb_channels_of(&screen))
}

/// `struct fb_var_screeninfo`, in bytes.
const FB_VAR_SCREENINFO: usize = 160;
/// Where the `offset` (a u32) of the red, green and blue `fb_bitfield` sit in it.
const FB_CHANNEL_OFFSETS: [usize; 3] = [32, 44, 56];

fn fb_channels_of(screen: &[u8]) -> [u32; 3] {
    FB_CHANNEL_OFFSETS.map(|at| u32::from_ne_bytes([screen[at], screen[at + 1], screen[at + 2], screen[at + 3]]))
}

/// Put the console `tty` (/dev/tty0) in graphics mode, where the kernel draws no text over
/// a picture on the framebuffer, or back in text mode.
pub fn set_graphics(tty: &File, graphics: bool) -> Result<()> {
    const SET_MODE: u32 = 0x4B3A; // KDSETMODE
    const KD_TEXT: u64 = 0;
    const KD_GRAPHICS: u64 = 1;
    ioctl_value(tty, SET_MODE, if graphics { KD_GRAPHICS } else { KD_TEXT })?;
    Ok(())
}

/// Makes the terminal that `tty` is the calling session's controlling one (`TIOCSCTTY`): the
/// caller must be a session leader without one. Without it a shell has no job control, and no
/// hangup or Ctrl-C reaches it from the terminal.
pub fn controlling_tty(tty: BorrowedFd) -> Result<()> {
    // SAFETY: an ioctl on a descriptor `tty` holds open; its argument is a number (0: not stolen
    // from another session) and the kernel reads no memory through it.
    let said = unsafe { libc::ioctl(tty.as_raw_fd(), libc::TIOCSCTTY as _, 0) };
    if said < 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

/// Tells the terminal `tty` (the master or the slave of a pty) that its window is `rows` by
/// `cols` characters (`TIOCSWINSZ`): its foreground program is sent SIGWINCH.
pub fn set_window(tty: &File, rows: u16, cols: u16) -> Result<()> {
    // struct winsize: rows, columns, then two pixel sizes the kernel keeps and does not use.
    let mut size = [0u8; 8];
    size[0..2].copy_from_slice(&rows.to_ne_bytes());
    size[2..4].copy_from_slice(&cols.to_ne_bytes());
    ioctl(tty, libc::TIOCSWINSZ as u32, &mut size)?;
    Ok(())
}

/// The size of the terminal `tty` is, in rows and columns (`TIOCGWINSZ`).
pub fn window(tty: BorrowedFd) -> Result<(u16, u16)> {
    let file = File::from(tty.try_clone_to_owned()?);
    let mut size = [0u8; 8];
    ioctl(&file, libc::TIOCGWINSZ as u32, &mut size)?;
    let at = |from: usize| u16::from_ne_bytes([size[from], size[from + 1]]);
    Ok((at(0), at(2)))
}

/// Give `file` a block device (`/dev/loopN`): what `losetup --find` does. The device is
/// gone again when the last thing that has it open closes it, so keep what is returned open
/// until something else (a mapping over it) holds the device.
pub fn attach(file: &File) -> Result<(File, PathBuf)> {
    attach_as(file, 0)
}

/// [`attach`], and the device read-only (LO_FLAGS_READ_ONLY): nothing writes through it,
/// whatever `file` was opened for.
pub fn attach_read_only(file: &File) -> Result<(File, PathBuf)> {
    attach_as(file, 1)
}

fn attach_as(file: &File, flags: u32) -> Result<(File, PathBuf)> {
    const GET_FREE: u32 = 0x4C82;
    const CONFIGURE: u32 = 0x4C0A;
    let control = File::options().read(true).write(true).open("/dev/loop-control")?;
    let mut failed = Error::other("no loop device");
    // (Another process can take the one that was free between the two calls: ask again.)
    for _ in 0..8 {
        let path = PathBuf::from(format!("/dev/loop{}", ioctl(&control, GET_FREE, &mut [])?));
        let device = File::options().read(true).write(true).open(&path)?;
        // `struct loop_config`: the file, a block size (the default), then `struct
        // loop_info64`, whose flags are 52 bytes in: LO_FLAGS_AUTOCLEAR, and `flags`.
        let mut config = [0u8; 304];
        config[0..4].copy_from_slice(&(file.as_raw_fd() as u32).to_ne_bytes());
        config[60..64].copy_from_slice(&(4 | flags).to_ne_bytes());
        match ioctl(&device, CONFIGURE, &mut config) {
            Ok(_) => return Ok((device, path)),
            Err(busy) => failed = busy,
        }
    }
    Err(failed)
}

/// Grow the ext4 file system mounted at `mounted` to `blocks` of its blocks, as it is in use:
/// what `resize2fs` asks of the kernel. The device under it must be that big already.
pub fn grow(mounted: &Path, blocks: u64) -> Result<()> {
    // EXT4_IOC_RESIZE_FS: _IOW('f', 16, __u64)
    ioctl(&File::open(mounted)?, 0x4008_6610, &mut blocks.to_ne_bytes()).map(drop)
}

/// Discard `length` bytes of the block device `disk` from `start` (both whole 512-byte
/// sectors): what `blkdiscard` asks. What it held reads as zeros or as it was, as the device
/// says; a device that cannot discard answers EOPNOTSUPP.
pub fn discard(disk: &File, start: u64, length: u64) -> Result<()> {
    // BLKDISCARD: _IO(0x12, 119), its argument a `uint64_t[2]`: where, and how long.
    let mut range = [0u8; 16];
    range[..8].copy_from_slice(&start.to_ne_bytes());
    range[8..].copy_from_slice(&length.to_ne_bytes());
    ioctl(disk, 0x1277, &mut range).map(drop)
}

/// `struct fsxattr`: flags, two sizes, the project (12 bytes in), one more size.
const FSXATTR: usize = 28;
/// FS_XFLAG_PROJINHERIT: what is made in a directory is of its project.
const INHERIT: u32 = 0x200;

/// The project of `dir` (ext4's, as `chattr -p` and `lsattr -p` know it), and whether
/// what is made in it is of the project too.
pub fn project(dir: &Path) -> Result<(u32, bool)> {
    let mut attr = [0u8; FSXATTR];
    // FS_IOC_FSGETXATTR: _IOR('X', 31, struct fsxattr)
    ioctl(&opened(dir)?, 0x801c_581f, &mut attr)?;
    let flags = u32::from_ne_bytes(attr[0..4].try_into().unwrap());
    Ok((
        u32::from_ne_bytes(attr[12..16].try_into().unwrap()),
        flags & INHERIT != 0,
    ))
}

/// The user namespace that owns the namespace `ns` is an open file of (`/proc/PID/ns/pid`,
/// say): `NS_GET_USERNS`.
pub fn owner_userns(ns: &File) -> Result<File> {
    // SAFETY: an ioctl on a descriptor `ns` holds open; it takes no memory and returns a new
    // descriptor or -1.
    let owner = unsafe { libc::ioctl(ns.as_raw_fd(), 0xb701) };
    if owner < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: the descriptor the ioctl just made, whose only owner this is.
    Ok(unsafe { File::from_raw_fd(owner) })
}

/// Put the directory `dir` in project `id`, and with `inherit` what is made in it from now on
/// too (what it holds already stays as it is). Root's alone to do, outside a user namespace,
/// on a file system that keeps projects: elsewhere it is refused.
pub fn set_project(dir: &Path, id: u32, inherit: bool) -> Result<()> {
    let dir = opened(dir)?;
    let mut attr = [0u8; FSXATTR];
    ioctl(&dir, 0x801c_581f, &mut attr)?;
    let flags = u32::from_ne_bytes(attr[0..4].try_into().unwrap());
    let flags = if inherit { flags | INHERIT } else { flags & !INHERIT };
    attr[0..4].copy_from_slice(&flags.to_ne_bytes());
    attr[12..16].copy_from_slice(&id.to_ne_bytes());
    // FS_IOC_FSSETXATTR: _IOW('X', 32, struct fsxattr)
    ioctl(&dir, 0x401c_5820, &mut attr).map(drop)
}

/// A directory by itself: never what a link in its place points at.
fn opened(dir: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
}

/// quotactl_fd(2) of a project on the file system `on` is on, with `bytes` as what it reads
/// or writes (each command's own size, which the caller gives).
fn quota(on: &Path, command: u32, id: u32, bytes: &mut [u8]) -> Result<()> {
    // QCMD(command, PRJQUOTA)
    let command = (command << 8) | 2;
    let on = opened(on)?;
    // SAFETY: the kernel reads and writes no more than the command's struct, which `bytes`
    // is at least the size of, and which lives past the call.
    let said = unsafe { libc::syscall(libc::SYS_quotactl_fd, on.as_raw_fd(), command, id, bytes.as_mut_ptr()) };
    if said < 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

/// Whether the file system `on` is on holds each project to its limit: it has projects, and
/// is mounted to enforce them (ext4's `-O quota,project` and `prjquota`).
pub fn projects_held(on: &Path) -> bool {
    // Q_XGETQSTAT into `struct fs_quota_stat`, whose flags (2 bytes in) say FS_QUOTA_PDQ_ENFD.
    let mut stat = [0u8; 128];
    quota(on, 0x5805, 0, &mut stat).is_ok() && u16::from_ne_bytes([stat[2], stat[3]]) & 0x20 != 0
}

/// `struct if_dqblk`: limits and use of space (1 KiB blocks; use in bytes) and of files,
/// two times, and which of them are meant.
const DQBLK: usize = 72;

/// What sets a project's limits on space to `bytes` and on files to `files` (none, for 0),
/// and on nothing else.
fn limit_request(bytes: u64, files: u64) -> [u8; DQBLK] {
    let mut request = [0u8; DQBLK];
    request[0..8].copy_from_slice(&bytes.div_ceil(1024).to_ne_bytes());
    request[24..32].copy_from_slice(&files.to_ne_bytes());
    // QIF_BLIMITS | QIF_ILIMITS
    request[64..68].copy_from_slice(&5u32.to_ne_bytes());
    request
}

/// Hold project `id` on the file system `on` is on to `bytes` of it and to `files` files
/// (0: no limit), both in one call.
pub fn set_project_limit(on: &Path, id: u32, bytes: u64, files: u64) -> Result<()> {
    // Q_SETQUOTA
    quota(on, 0x80_0008, id, &mut limit_request(bytes, files))
}

/// The bytes and files project `id` holds of the file system `on` is on: as the kernel
/// counts them as they are written, with what is deleted but still open.
pub fn project_usage(on: &Path, id: u32) -> Result<(u64, u64)> {
    let mut answer = [0u8; DQBLK];
    // Q_GETQUOTA
    quota(on, 0x80_0007, id, &mut answer)?;
    let at = |from: usize| u64::from_ne_bytes(answer[from..from + 8].try_into().unwrap());
    Ok((at(16), at(40)))
}

/// The limits project `id` is held to on the file system `on` is on, in bytes and in files
/// (0: none).
pub fn project_limit(on: &Path, id: u32) -> Result<(u64, u64)> {
    let mut answer = [0u8; DQBLK];
    // Q_GETQUOTA
    quota(on, 0x80_0007, id, &mut answer)?;
    let at = |from: usize| u64::from_ne_bytes(answer[from..from + 8].try_into().unwrap());
    Ok((at(0).saturating_mul(1024), at(24)))
}

/// Tell the kernel that partition `number` (from 1) of `disk`, which starts at byte `start`,
/// is now `length` bytes long: the disk's partition table says so already, and a disk in
/// use is one whose table the kernel will not read again by itself.
pub fn resize_partition(disk: &File, number: u32, start: u64, length: u64) -> Result<()> {
    // `struct blkpg_partition`: start and length in bytes, the number, and two names
    // nobody reads.
    let mut partition = [0u8; 152];
    partition[0..8].copy_from_slice(&start.to_ne_bytes());
    partition[8..16].copy_from_slice(&length.to_ne_bytes());
    partition[16..20].copy_from_slice(&number.to_ne_bytes());
    // `struct blkpg_ioctl_arg`: what to do (BLKPG_RESIZE_PARTITION), flags, how long the
    // above is, and where it is (after four bytes that line the pointer up).
    let mut request = [0u8; 24];
    request[0..4].copy_from_slice(&3u32.to_ne_bytes());
    request[8..12].copy_from_slice(&(partition.len() as u32).to_ne_bytes());
    request[16..24].copy_from_slice(&(partition.as_mut_ptr() as usize as u64).to_ne_bytes());
    // BLKPG: _IO(0x12, 105). (The kernel reads `partition` through the request: it is
    // kept until the call is over.)
    let said = ioctl(disk, 0x1269, &mut request).map(drop);
    std::hint::black_box(&mut partition);
    said
}

fn control() -> Result<File> {
    File::options().read(true).write(true).open("/dev/mapper/control")
}

/// Make the mapping `name`: `sectors` (512 bytes each) of `device` from its sector `from`,
/// under aes-xts with `key` (64 bytes). Says where the opened device is (`/dev/dm-N`).
///
/// (Sectors are counted from the mapping's start, wherever on `device` that is: a
/// partition mapped from 0 and its disk mapped from where the partition starts read alike.)
pub fn crypt(name: &str, device: &Path, from: u64, sectors: u64, key: &[u8]) -> Result<PathBuf> {
    let device = device.to_str().filter(|path| !path.contains(' '));
    let device = device.ok_or_else(|| Error::other("the device's path cannot be told to the kernel"))?;
    let told = table_text(device, from, key);
    let load = request(name, SECURE, Some((sectors, "crypt", &told)));
    // (The key is in `told` and in the request: neither is left lying in memory.)
    wipe(&mut told.into_bytes());
    make(name, load)
}

/// The table's text: the cipher, the key's hex, then the device and where it starts. Its room
/// is reserved whole, whatever `from` is: growing would leave the key's hex in freed memory.
/// The tail is " 0 ", " " and a u64's 20 digits at most.
fn table_text(device: &str, from: u64, key: &[u8]) -> String {
    let mut told = String::with_capacity("aes-xts-plain64 ".len() + 2 * key.len() + device.len() + 48);
    told.push_str("aes-xts-plain64 ");
    key_hex(&mut told, key);
    told.push_str(&format!(" 0 {device} {from}"));
    told
}

/// Append the lowercase hex of `key` to `told`, straight from a digit table: no String
/// per byte to be freed with the key's digits in it, and, as long as `told` has the room,
/// no regrowth.
fn key_hex(told: &mut String, key: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    told.reserve(2 * key.len());
    for byte in key {
        told.push(char::from(DIGITS[usize::from(byte >> 4)]));
        told.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
}

/// Write zeros over `bytes` in a way the optimiser cannot drop as a store to memory that is
/// freed next (`fill` alone may be).
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// Open the control device and create the mapping `name`: the control device, and the
/// kernel's answer for the creation (it carries the device's number).
fn create(name: &str) -> Result<(File, Vec<u8>)> {
    let control = control()?;
    let made = call(&control, CREATE, request(name, 0, None)?)?;
    Ok((control, made))
}

/// Make the mapping `name` with the one table `load`, and put it in use. Says where the
/// opened device is (`/dev/dm-N`). A mapping that fails is removed again.
fn make(name: &str, load: Result<Vec<u8>>) -> Result<PathBuf> {
    // (A table that holds a key is wiped whichever way this ends, the control or the creation
    // failing too.)
    let (control, made) = match create(name) {
        Ok(created) => created,
        Err(failed) => {
            load.into_iter().for_each(|mut load| wipe(&mut load));
            return Err(failed);
        }
    };
    let loaded = load.and_then(|load| call(&control, LOAD, load).map(|mut said| wipe(&mut said)));
    // (Suspend without its flag is resume: the table loaded becomes the one in use.)
    if let Err(failed) = loaded.and_then(|()| call(&control, SUSPEND, request(name, 0, None)?)) {
        let _ = call(&control, REMOVE, request(name, 0, None)?);
        return Err(failed);
    }
    // The device's number as the kernel packs it: the minor's low byte, the major, the rest.
    let dev = u64::from_ne_bytes(made[40..48].try_into().expect("8 bytes"));
    let minor = (dev & 0xff) | ((dev >> 12) & 0xfff00);
    Ok(format!("/dev/dm-{minor}").into())
}

/// Remove the mapping `name`: what it showed is unreadable again. Refused while it is in use.
pub fn remove(name: &str) -> Result<()> {
    call(&control()?, REMOVE, request(name, 0, None)?).map(drop)
}

/// DM_READONLY_FLAG: a table no write goes through (dm-verity takes no other).
const READONLY: u32 = 1;

/// What dm-verity is told of `data` (`data_blocks` of 4096 bytes) and its hash tree in
/// `hash` from block `hash_start`, under sha256 with the tree's `root` and `salt` (hex, as
/// veritysetup prints them; an empty salt is none). With no options: a block whose hash is
/// not the tree's reads as an I/O error.
///
/// Every number comes from the caller, never from a superblock on the disk: the root and
/// salt are what the system pinned, and what is on the disk can only match them or fail.
fn verity_table(data: &Path, hash: &Path, data_blocks: u64, hash_start: u64, root: &str, salt: &str) -> Result<String> {
    let path = |device: &Path| {
        let told = device
            .to_str()
            .filter(|path| !path.is_empty() && !path.contains([' ', '\0']));
        told.map(str::to_owned)
            .ok_or_else(|| Error::other(format!("{}: cannot be told to the kernel", device.display())))
    };
    let hex = |text: &str| text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if data_blocks == 0 || data_blocks.checked_mul(8).is_none() {
        return Err(Error::other(format!("{data_blocks} blocks of data")));
    }
    if root.len() != 64 || !hex(root) {
        return Err(Error::other("the root hash is not 64 lowercase hex digits"));
    }
    // (The kernel takes up to 256 bytes of salt.)
    if !salt.len().is_multiple_of(2) || salt.len() > 512 || !hex(salt) {
        return Err(Error::other(
            "the salt is not whole bytes of lowercase hex, at most 256",
        ));
    }
    let salt = if salt.is_empty() { "-" } else { salt };
    let (data, hash) = (path(data)?, path(hash)?);
    Ok(format!(
        "1 {data} {hash} 4096 4096 {data_blocks} {hash_start} sha256 {root} {salt}"
    ))
}

/// Make the mapping `name`: `data` (`data_blocks` of 4096 bytes) read through dm-verity,
/// each block checked against the tree in `hash` from its block `hash_start` (1, for a tree
/// file veritysetup wrote with its superblock first) whose top is `root`, salted with `salt`.
/// Read-only, and a block that does not match is an I/O error. Says where it is (`/dev/dm-N`).
pub fn verity(
    name: &str,
    data: &Path,
    hash: &Path,
    data_blocks: u64,
    hash_start: u64,
    root: &str,
    salt: &str,
) -> Result<PathBuf> {
    let told = verity_table(data, hash, data_blocks, hash_start, root, salt)?;
    make(name, request(name, READONLY, Some((data_blocks * 8, "verity", &told))))
}

#[cfg(test)]
mod verity_tests {
    use super::*;

    const ROOT: &str = "4f0b3e6a1c2d5e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7";

    /// A hash tree in a file of its own (veritysetup format IMG IMG.verity): its superblock
    /// is the file's first block, so the tree starts at block 1.
    #[test]
    fn verity_table_of_two_files() {
        let told = verity_table(Path::new("/dev/loop0"), Path::new("/dev/loop1"), 256, 1, ROOT, "00ff").unwrap();
        assert_eq!(
            told,
            format!("1 /dev/loop0 /dev/loop1 4096 4096 256 1 sha256 {ROOT} 00ff")
        );
    }

    /// The tree after the data in one file (veritysetup --hash-offset): the superblock is the
    /// block after the data's last, and the tree the one after that.
    #[test]
    fn verity_table_of_one_file() {
        let told = verity_table(Path::new("/dev/loop3"), Path::new("/dev/loop3"), 256, 257, ROOT, "").unwrap();
        assert_eq!(
            told,
            format!("1 /dev/loop3 /dev/loop3 4096 4096 256 257 sha256 {ROOT} -")
        );
    }

    #[test]
    fn verity_table_refuses_what_is_not_a_hash_a_salt_a_path_or_data() {
        let table = |data: &str, blocks, root: &str, salt: &str| {
            verity_table(Path::new(data), Path::new("/dev/loop1"), blocks, 1, root, salt)
        };
        assert!(table("/dev/loop0", 0, ROOT, "00").is_err(), "no data");
        assert!(table("/dev/loop0", 1, &ROOT[1..], "00").is_err(), "63 digits");
        assert!(
            table("/dev/loop0", 1, &ROOT.to_uppercase(), "00").is_err(),
            "not as veritysetup writes it"
        );
        assert!(table("/dev/loop0", 1, &format!("{}g", &ROOT[1..]), "00").is_err());
        assert!(table("/dev/loop0", 1, ROOT, "0").is_err(), "half a byte of salt");
        assert!(table("/dev/loop0", 1, ROOT, "zz").is_err());
        assert!(
            table("/dev/loop0", 1, ROOT, &"00".repeat(257)).is_err(),
            "more salt than the kernel takes"
        );
        assert!(
            table("/dev/loop 0", 1, ROOT, "00").is_err(),
            "a space ends a path in a table"
        );
        assert!(table("", 1, ROOT, "00").is_err());
        assert!(
            table("/dev/loop0", u64::MAX / 4, ROOT, "00").is_err(),
            "more sectors than a u64"
        );
    }

    /// The table is loaded read-only (dm-verity takes no other), with no options: a block
    /// that does not match is an I/O error, never logged and let through.
    #[test]
    fn verity_requests_are_read_only_and_have_no_options() {
        let told = verity_table(Path::new("/dev/loop0"), Path::new("/dev/loop1"), 2, 1, ROOT, "ab").unwrap();
        let load = request("kith-modules", READONLY, Some((16, "verity", &told))).unwrap();
        assert_eq!(load[28..32], 1u32.to_ne_bytes());
        assert_eq!(load[312 + 8..312 + 16], 16u64.to_ne_bytes());
        assert_eq!(&load[312 + 24..312 + 31], b"verity\0");
        assert!(load[352..].starts_with(format!("{told}\0").as_bytes()));
        assert!(told.ends_with(&format!("{ROOT} ab")));
    }

    /// Where device-mapper can be reached (as root): a verity mapping of what is no device
    /// is the kernel's error, and leaves no mapping behind.
    #[test]
    fn verity_refusals_are_errors() {
        if control().is_err() {
            return;
        }
        let none = Path::new("/dev/null/none");
        assert!(verity("kith-dm-sys-verity-test", none, none, 1, 1, ROOT, "").is_err());
        assert!(remove("kith-dm-sys-verity-test").is_err());
    }
}

/// `bpf(2)`: `command` with `request` as its `union bpf_attr`, as far as it is filled in
/// (the kernel takes what is past the request's end as zeros). What the kernel answers.
///
/// For the two commands of [`cgroup_program`] and the one of [`connect_filters`] only: the kernel
/// writes only to the request itself and to the log room a load may point at, and what the request
/// points at is alive for the call.
fn bpf(command: libc::c_int, request: &mut [u8]) -> Result<libc::c_long> {
    // SAFETY: `request` is `request.len()` readable and writable bytes, and the pointers in it (see
    // `cgroup_program`) are to memory its caller holds until this returns, the log room
    // writable and as big as the request says.
    let said = unsafe { libc::syscall(libc::SYS_bpf, command, request.as_mut_ptr(), request.len()) };
    if said < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(said)
    }
}

/// Make `program` (BPF instructions, eight bytes each) what `cgroup` (a cgroup's
/// directory, opened) asks at every open and mknod of a device node by a process in it:
/// the kernel checks the program before it takes it. It takes the place of the one put
/// there this way before; the cgroup keeps it, and it goes with the cgroup.
pub fn device_filter(cgroup: &File, program: &[u8]) -> Result<()> {
    // BPF_PROG_TYPE_CGROUP_DEVICE, as BPF_CGROUP_DEVICE.
    cgroup_program(cgroup, program, 15, 6)
}

/// Make `program` what `cgroup` asks at every connect() of an IPv6 socket by a process
/// in it, before the kernel looks at the address: the program may write another address
/// and port in its place. As [`device_filter`]: it takes the place of the one before.
pub fn connect_filter(cgroup: &File, program: &[u8]) -> Result<()> {
    // BPF_PROG_TYPE_CGROUP_SOCK_ADDR, as BPF_CGROUP_INET6_CONNECT.
    cgroup_program(cgroup, program, 18, 11)
}

/// [`connect_filter`] for the connect() of an IPv4 socket (BPF_CGROUP_INET4_CONNECT): a
/// program of its own, put and replaced apart from the IPv6 one.
pub fn connect_filter4(cgroup: &File, program: &[u8]) -> Result<()> {
    cgroup_program(cgroup, program, 18, 10)
}

/// How many programs `cgroup` itself has for the connect() of an IPv4 socket (`v4`) or an IPv6 one:
/// 0 or 1 of those [`connect_filter`] puts. 0 as well where the kernel has no such hook, or no bpf(2),
/// for then nothing can be there.
pub fn connect_filters(cgroup: &File, v4: bool) -> Result<u32> {
    let attach: u32 = if v4 { 10 } else { 11 };
    // BPF_PROG_QUERY: of which cgroup, attached as what; and with no room for their numbers (at 16),
    // only how many there are is answered (at 24).
    let mut request = [0u8; 32];
    request[0..4].copy_from_slice(&cgroup.as_raw_fd().to_ne_bytes());
    request[4..8].copy_from_slice(&attach.to_ne_bytes());
    match bpf(16, &mut request) {
        Ok(_) => Ok(u32::from_ne_bytes([request[24], request[25], request[26], request[27]])),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => Ok(0),
        Err(e) => Err(e),
    }
}

/// The last lines of what the verifier wrote in `log` (to its first NUL), to follow the
/// error: none where it wrote nothing, and said to be cut short where it filled the room.
fn verifier_said(log: &[u8], cut: bool) -> String {
    let said = String::from_utf8_lossy(&log[..log.iter().position(|&b| b == 0).unwrap_or(log.len())]);
    let lines: Vec<&str> = said.lines().filter(|line| !line.trim().is_empty()).collect();
    if lines.is_empty() {
        return String::new();
    }
    let tail = lines[lines.len().saturating_sub(6)..].join(" / ");
    format!(": the verifier: {tail}{}", if cut { " (cut short)" } else { "" })
}

/// Load `program` as a `kind` of program for `attach`, and put it on `cgroup` as that.
fn cgroup_program(cgroup: &File, program: &[u8], kind: u32, attach: u32) -> Result<()> {
    if program.is_empty() || !program.len().is_multiple_of(8) {
        return Err(Error::other("not a program of whole instructions"));
    }
    let license = b"MIT\0";
    // BPF_PROG_LOAD: the kind of program, how many instructions, where they are, where
    // the licence's name is; and (at 68) what it is to be attached as.
    let mut load = [0u8; 72];
    load[0..4].copy_from_slice(&kind.to_ne_bytes());
    load[4..8].copy_from_slice(&((program.len() / 8) as u32).to_ne_bytes());
    load[8..16].copy_from_slice(&(program.as_ptr() as u64).to_ne_bytes());
    load[16..24].copy_from_slice(&(license.as_ptr() as u64).to_ne_bytes());
    load[68..72].copy_from_slice(&attach.to_ne_bytes());
    let loaded = match bpf(5, &mut load) {
        Ok(loaded) => loaded,
        Err(refused) => {
            // Loaded once more with room for what the verifier says (at 24: how much, how
            // big the room is, where it is), whose last lines say why.
            let mut log = vec![0u8; 1 << 16];
            load[24..28].copy_from_slice(&1u32.to_ne_bytes());
            load[28..32].copy_from_slice(&(log.len() as u32).to_ne_bytes());
            load[32..40].copy_from_slice(&(log.as_mut_ptr() as u64).to_ne_bytes());
            match bpf(5, &mut load) {
                Ok(loaded) => loaded,
                // (ENOSPC: what it had to say did not fit.)
                Err(again) => {
                    let said = verifier_said(&log, again.raw_os_error() == Some(libc::ENOSPC));
                    return Err(Error::new(refused.kind(), format!("{refused}{said}")));
                }
            }
        }
    };
    // SAFETY: a descriptor the kernel just made for this process, and nobody else's.
    let loaded = unsafe { OwnedFd::from_raw_fd(loaded as libc::c_int) };
    // BPF_PROG_ATTACH: to which cgroup, which program, as what, and with no flags: the
    // one program of this cgroup, replaced by the next.
    let mut request = [0u8; 16];
    request[0..4].copy_from_slice(&cgroup.as_raw_fd().to_ne_bytes());
    request[4..8].copy_from_slice(&loaded.as_raw_fd().to_ne_bytes());
    request[8..12].copy_from_slice(&attach.to_ne_bytes());
    bpf(8, &mut request).map(drop)
}

/// The cookie of the network namespace this process is in: what a program's
/// bpf_get_netns_cookie() says for a socket made in it.
pub fn netns_cookie() -> Result<u64> {
    let socket = std::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0))
        .or_else(|_| std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)))?;
    let mut cookie = 0u64;
    let mut size = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: SO_NETNS_COOKIE writes at most `size` bytes to `cookie`, which is that big.
    let said = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            71,
            (&raw mut cookie).cast(),
            &raw mut size,
        )
    };
    if said < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(cookie)
    }
}

/// The entry `name` of the directory `dir` is open on, opened as a path (`O_PATH`), a link as the link
/// it is: to look at what it is, and change its owner, as one and the same file whatever is put in its
/// place meanwhile. Takes no right over the entry, and gives none to read or write it.
pub fn open_entry(dir: std::os::fd::RawFd, name: &std::ffi::CStr) -> Result<OwnedFd> {
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: openat reads `name`, which lives through the call; the kernel checks `dir`.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: opened just now, and nobody else's.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// What is at `path`, opened as a path (`O_PATH`, with `flags`): held, and not opened as what it is, so that a
/// FIFO there blocks nobody, a device does nothing and a socket's file is no error. Not by `OpenOptions`: where
/// kithd is built for musl, as a node's is, `std` takes `O_PATH` for a part of the access mode and drops it from
/// `custom_flags`.
pub fn open_path(path: &Path, flags: i32) -> Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: open reads `name`, which lives through the call.
    let fd = unsafe { libc::open(name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC | flags) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: opened just now, and nobody else's.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `prctl(PR_CAPBSET_DROP, cap)`: takes capability number `cap` out of the bounding set of
/// the calling thread (and so of what it starts afterwards). The set is per thread: a thread
/// made before this keeps its own. Needs CAP_SETPCAP.
pub fn bounding_drop(cap: u32) -> Result<()> {
    // SAFETY: PR_CAPBSET_DROP takes the capability number and reads no memory.
    if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(cap), 0, 0, 0) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// The most descriptors one message carries (the kernel's `SCM_MAX_FD`).
pub const MOST_FDS: usize = 253;

/// A connected pair of unix sockets, close-on-exec, of `SOCK_SEQPACKET`: a message is read whole
/// or not at all (a datagram's boundary), it is not lost, and an end that is closed reads as end
/// of file at the other (a datagram pair has none, so a reader of one would wait for ever). Each
/// takes a message of 256 KiB and more at once (`SO_SNDBUF`, as far as the system allows).
pub fn socketpair() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: socketpair writes two descriptors into `fds`, which holds two.
    let made = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if made < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: both descriptors are new, and nothing else holds them.
    let (a, b) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    for end in [&a, &b] {
        let size: libc::c_int = 1 << 19;
        // SAFETY: SO_SNDBUF reads one int, `size`. (A refusal leaves the default.)
        unsafe {
            libc::setsockopt(
                end.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const size).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    Ok((a, b))
}

/// Whole of `socket`'s message `bytes` sent, with the descriptors `fds` (at most [`MOST_FDS`])
/// beside it (`SCM_RIGHTS`): the other end gets its own copies. Waits as long as the socket's send
/// timeout allows (`SO_SNDTIMEO`), and then says `WouldBlock`.
pub fn send_fds(socket: BorrowedFd, bytes: &[u8], fds: &[BorrowedFd]) -> Result<()> {
    if fds.len() > MOST_FDS {
        return Err(Error::other(format!("{} descriptors: at most {MOST_FDS}", fds.len())));
    }
    let raw: Vec<libc::c_int> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    let data = std::mem::size_of_val(raw.as_slice()) as libc::c_uint;
    // SAFETY: CMSG_SPACE only computes a size.
    let space = unsafe { libc::CMSG_SPACE(data) } as usize;
    // (`u64`s: the control buffer is aligned for a `cmsghdr`.)
    let mut control = vec![0u64; space.div_ceil(8)];
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: an all-zero msghdr is a valid one (null pointers, zero lengths).
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &raw mut iov;
    header.msg_iovlen = 1;
    if !raw.is_empty() {
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = space as _;
        // SAFETY: the control buffer is `space` bytes, room for one header and `data` bytes after
        // it, so CMSG_FIRSTHDR is inside it and CMSG_DATA has `data` bytes to write.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&header);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(data) as _;
            std::ptr::copy_nonoverlapping(raw.as_ptr().cast::<u8>(), libc::CMSG_DATA(cmsg), data as usize);
        }
    }
    let until = timeout_end(socket, libc::SO_SNDTIMEO);
    loop {
        // SAFETY: `header` points at `iov` (the bytes) and `control`, alive for the call, which
        // only reads them.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &header, libc::MSG_NOSIGNAL) };
        match sent {
            n if n as usize == bytes.len() => return Ok(()),
            n if n >= 0 => return Err(Error::other("a message sent in part")),
            _ => match Error::last_os_error() {
                e if e.kind() == std::io::ErrorKind::Interrupted => interrupted(until)?,
                e => return Err(e),
            },
        }
    }
}

/// When a send or a receive on `socket` that a signal interrupts must stop being started again: the
/// end of the socket's own timeout (`SO_SNDTIMEO` or `SO_RCVTIMEO`), counted from now (a signal
/// restarts the kernel's count, so a stream of them would wait for ever). `None` for a socket with no
/// timeout, whose caller waits as long as it takes.
fn timeout_end(socket: BorrowedFd, option: libc::c_int) -> Option<std::time::Instant> {
    let mut timeout = libc::timeval { tv_sec: 0, tv_usec: 0 };
    let mut size = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `size` bytes, the size of the `timeval` it is given.
    let got = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw mut timeout).cast(),
            &raw mut size,
        )
    };
    let wait = std::time::Duration::new(
        timeout.tv_sec.max(0) as u64,
        timeout.tv_usec.clamp(0, 999_999) as u32 * 1000,
    );
    (got == 0 && !wait.is_zero()).then(|| std::time::Instant::now() + wait)
}

/// A signal interrupted the call: go on, unless the socket's timeout (`until`) is over, which says
/// `WouldBlock` as the call itself would have.
fn interrupted(until: Option<std::time::Instant>) -> Result<()> {
    match until {
        Some(end) if std::time::Instant::now() >= end => Err(std::io::ErrorKind::WouldBlock.into()),
        _ => Ok(()),
    }
}

/// One message of `socket` read into `buf`, and the descriptors that came with it (at most
/// `most`, itself at most [`MOST_FDS`]; close-on-exec): how many bytes, and the descriptors. Zero
/// bytes is the other end closed (or an empty message). A message longer than `buf`, or with more
/// descriptors than `most`, is refused whole, its descriptors closed. Waits as long as the receive
/// timeout allows (`SO_RCVTIMEO`), and then says `WouldBlock`.
pub fn recv_fds(socket: BorrowedFd, buf: &mut [u8], most: usize) -> Result<(usize, Vec<OwnedFd>)> {
    let most = most.min(MOST_FDS);
    // SAFETY: CMSG_SPACE only computes a size.
    let space = unsafe { libc::CMSG_SPACE((most * std::mem::size_of::<libc::c_int>()) as libc::c_uint) } as usize;
    let mut control = vec![0u64; space.div_ceil(8)];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: an all-zero msghdr is a valid one.
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &raw mut iov;
    header.msg_iovlen = 1;
    header.msg_control = control.as_mut_ptr().cast();
    header.msg_controllen = space as _;
    let until = timeout_end(socket, libc::SO_RCVTIMEO);
    let got = loop {
        // SAFETY: `header` points at `iov` (`buf`) and `control`, alive and writable for the call,
        // which writes no more than their lengths.
        let got = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut header, libc::MSG_CMSG_CLOEXEC) };
        if got >= 0 {
            break got as usize;
        }
        match Error::last_os_error() {
            e if e.kind() == std::io::ErrorKind::Interrupted => interrupted(until)?,
            e => return Err(e),
        }
    };
    // Every descriptor taken before anything is refused, so that none is left open.
    let mut fds = Vec::new();
    // SAFETY: the kernel filled `control` with `msg_controllen` bytes of well-formed headers; each
    // SCM_RIGHTS payload is whole descriptors, which are ours now and nothing else's.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&header);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let bytes = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let data = libc::CMSG_DATA(cmsg).cast::<libc::c_int>();
                for at in 0..bytes / std::mem::size_of::<libc::c_int>() {
                    fds.push(OwnedFd::from_raw_fd(data.add(at).read_unaligned()));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&header, cmsg);
        }
    }
    // (The control buffer is padded to eight bytes: room for one more than `most` can be left.)
    if fds.len() > most || header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(Error::new(
            std::io::ErrorKind::InvalidData,
            "a message longer than the room for it, or with more descriptors",
        ));
    }
    Ok((got, fds))
}

/// `prctl(PR_SET_NO_NEW_PRIVS)`: no program this thread starts, or its children, has more
/// privilege than it had (set-user-id bits and file capabilities do nothing). It cannot be
/// undone.
pub fn no_new_privs() -> Result<()> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes its flag by value and reads no memory.
    match unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// Replaces this process's whole environment with `vars`, through the C library and not
/// through `std::env`: std keeps a lock on the environment that `Command::spawn` of any
/// other thread holds across its fork, so a child forked then holds it for good and
/// `remove_var` there waits forever. For a process that has one thread (a forked child): in
/// one with more it is refused, for another thread may read the environment meanwhile, which
/// C allows no more than std does; such a process must use `std::env`. A name or value C
/// cannot hold (an empty name, a `=` in a name, a NUL) is refused before anything is changed.
pub fn replace_environ(vars: &[(String, String)]) -> Result<()> {
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(Error::new(
            std::io::ErrorKind::Unsupported,
            "the environment is replaced only by a process with one thread",
        ));
    }
    let bad = |what: &str| {
        Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("an environment variable {what}"),
        )
    };
    let mut cs = Vec::with_capacity(vars.len());
    for (key, value) in vars {
        if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
            return Err(bad("has a name or value that C cannot hold"));
        }
        let pair = |s: &str| std::ffi::CString::new(s).map_err(|_| bad("has a NUL"));
        cs.push((pair(key)?, pair(value)?));
    }
    // SAFETY: clearenv takes no argument; setenv copies its two NUL-ended strings (live here).
    // No other thread of this process exists (checked above), and none can start: this is the
    // only one running.
    unsafe {
        if libc::clearenv() != 0 {
            return Err(Error::last_os_error());
        }
        for (key, value) in &cs {
            if libc::setenv(key.as_ptr(), value.as_ptr(), 1) != 0 {
                return Err(Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// `setresuid(2)` of the process: real, effective and saved user id, `None` for one left as
/// it is. (The C library sets it on every thread.)
pub fn setresuid(real: Option<u32>, effective: Option<u32>, saved: Option<u32>) -> Result<()> {
    let id = |id: Option<u32>| id.unwrap_or(u32::MAX);
    // SAFETY: setresuid takes three ids by value; u32::MAX is "unchanged".
    match unsafe { libc::setresuid(id(real), id(effective), id(saved)) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// The capabilities of the calling thread: `[effective, permitted, inheritable]`, as bit sets
/// (capability `n` is bit `n`).
pub fn capget() -> Result<[u64; 3]> {
    let (header, mut data) = cap_header();
    // SAFETY: capget reads the header and writes two `__user_cap_data_struct`s (version 3) to `data`.
    match unsafe { libc::syscall(libc::SYS_capget, &raw const header, data.as_mut_ptr()) } {
        0 => Ok([0, 1, 2].map(|set| u64::from(data[0][set]) | u64::from(data[1][set]) << 32)),
        _ => Err(Error::last_os_error()),
    }
}

/// `capset(2)` of the calling thread (per thread, as the kernel has it): `[effective, permitted,
/// inheritable]` as bit sets. The kernel refuses what is not a subset of what the thread has.
pub fn capset(sets: [u64; 3]) -> Result<()> {
    let (header, mut data) = cap_header();
    for (set, bits) in sets.into_iter().enumerate() {
        data[0][set] = bits as u32;
        data[1][set] = (bits >> 32) as u32;
    }
    // SAFETY: capset reads the header and two `__user_cap_data_struct`s (version 3) from `data`.
    match unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// `setresgid(2)` of the process: real, effective and saved group id, as [`setresuid`].
pub fn setresgid(real: Option<u32>, effective: Option<u32>, saved: Option<u32>) -> Result<()> {
    let id = |id: Option<u32>| id.unwrap_or(u32::MAX);
    // SAFETY: setresgid takes three ids by value; u32::MAX is "unchanged".
    match unsafe { libc::setresgid(id(real), id(effective), id(saved)) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// `setgroups(2)` to none: the supplementary groups of the process emptied. Needs CAP_SETGID.
pub fn drop_groups() -> Result<()> {
    // SAFETY: a count of 0 reads no memory.
    match unsafe { libc::setgroups(0, std::ptr::null()) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// `prctl(PR_SET_KEEPCAPS)`: the calling thread keeps its permitted capabilities through a
/// change of its user ids from 0 (until the next `execve`).
pub fn keep_caps(on: bool) -> Result<()> {
    // SAFETY: PR_SET_KEEPCAPS takes its flag by value and reads no memory.
    match unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, libc::c_ulong::from(on), 0, 0, 0) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// `prctl(PR_CAP_AMBIENT_CLEAR_ALL)`: the ambient set of the calling thread emptied.
pub fn ambient_clear() -> Result<()> {
    // SAFETY: the operation takes no memory.
    match unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        )
    } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// Every descriptor of this process past the standard three is closed (`close_range`): what a
/// program was started with and does not know of. For the first lines of `main`, when nothing of
/// this process owns a descriptor yet: refused where there is more than one thread, which is as
/// near to that as can be asked from here.
pub fn close_inherited() -> Result<()> {
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(Error::other(
            "it has threads: what they hold is not to be closed under them",
        ));
    }
    // SAFETY: close_range takes three numbers and reads no memory. (The listing above is closed.)
    match unsafe { libc::syscall(libc::SYS_close_range, 3, libc::c_uint::MAX, 0) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// `unshare(CLONE_NEWNS)`: the calling thread is in a mount namespace of its own, a copy of the one
/// it was in. Needs CAP_SYS_ADMIN. A thread made before keeps the old one.
pub fn unshare_mounts() -> Result<()> {
    // SAFETY: unshare takes its flags by value.
    match unsafe { libc::unshare(libc::CLONE_NEWNS) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// `make` run with the children of the calling thread in a PID namespace of their own: the first it
/// makes is that namespace's process 1, and with its end the kernel ends every process in it, whatever
/// each of them did to be left. The thread itself stays where it is, and what it makes after this is
/// where it is again. Needs CAP_SYS_ADMIN.
pub fn in_new_pids<T>(make: impl FnOnce() -> Result<T>) -> Result<T> {
    let own = File::open("/proc/thread-self/ns/pid")?;
    // SAFETY: unshare takes its flags by value.
    if unsafe { libc::unshare(libc::CLONE_NEWPID) } != 0 {
        return Err(Error::last_os_error());
    }
    let made = make();
    // SAFETY: setns takes an open descriptor and a number, and reads no memory.
    if unsafe { libc::setns(own.as_raw_fd(), libc::CLONE_NEWPID) } != 0 {
        let e = Error::last_os_error();
        // (Nothing of this thread's could be started again: it would be in a namespace that ends.)
        return Err(Error::new(
            e.kind(),
            format!("this thread is not back in its PID namespace: {e}"),
        ));
    }
    made
}

/// The calls a confined serving part makes (a network server's: sockets, files it already has the
/// right to, memory, threads, time, and what the C library and the runtime take). Everything else,
/// the ones that change the machine (mount, setuid, ptrace, module and device calls, the key
/// ring, bpf, `open_by_handle_at` ...), is refused.
fn serving_calls() -> Vec<i64> {
    #[allow(unused_mut)]
    let mut calls = vec![
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_close,
        libc::SYS_close_range,
        libc::SYS_openat,
        libc::SYS_newfstatat,
        libc::SYS_fstat,
        libc::SYS_statx,
        libc::SYS_lseek,
        libc::SYS_fcntl,
        libc::SYS_flock,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_ftruncate,
        libc::SYS_fallocate,
        libc::SYS_getdents64,
        libc::SYS_readlinkat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_mkdirat,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_fchown,
        libc::SYS_fchownat,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_utimensat,
        libc::SYS_statfs,
        libc::SYS_fstatfs,
        libc::SYS_getcwd,
        libc::SYS_chdir,
        libc::SYS_fchdir,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_pipe2,
        libc::SYS_umask,
        libc::SYS_sync,
        libc::SYS_syncfs,
        libc::SYS_copy_file_range,
        libc::SYS_sendfile,
        libc::SYS_splice,
        libc::SYS_eventfd2,
        // (What goes to the root part and is no file of the disk: a Secret, as a descriptor.)
        libc::SYS_memfd_create,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
        libc::SYS_inotify_init1,
        libc::SYS_inotify_add_watch,
        libc::SYS_inotify_rm_watch,
        // (`socket` and `socketpair` are rules: only the families the part uses.)
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_connect,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_sendmmsg,
        libc::SYS_recvmmsg,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_shutdown,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_mlock,
        libc::SYS_munlock,
        libc::SYS_membarrier,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_kill,
        libc::SYS_tgkill,
        // (No `execve`: nothing in the part's root, a state directory and `/proc`, both mounted
        // no-exec, can run, and the part starts no program.)
        libc::SYS_wait4,
        // What a store that maps its file, a runtime that waits for signals and the allocator ask:
        libc::SYS_msync,
        libc::SYS_fadvise64,
        libc::SYS_signalfd4,
        libc::SYS_rt_sigtimedwait,
        libc::SYS_epoll_pwait2,
        libc::SYS_getcpu,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_futex,
        libc::SYS_set_robust_list,
        libc::SYS_get_robust_list,
        libc::SYS_set_tid_address,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_setaffinity,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_gettimeofday,
        libc::SYS_getpid,
        libc::SYS_getppid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getgroups,
        libc::SYS_getresuid,
        libc::SYS_getresgid,
        libc::SYS_capget,
        libc::SYS_prlimit64,
        libc::SYS_getrlimit,
        libc::SYS_getrusage,
        libc::SYS_uname,
        libc::SYS_sysinfo,
        libc::SYS_getrandom,
        libc::SYS_rseq,
        libc::SYS_timerfd_create,
        libc::SYS_timerfd_settime,
        libc::SYS_timerfd_gettime,
        libc::SYS_pidfd_open,
        libc::SYS_pidfd_send_signal,
        libc::SYS_seccomp,
        libc::SYS_restart_syscall,
        libc::SYS_setitimer,
    ];
    // (The older calls the C library still makes where the architecture has them.)
    #[cfg(target_arch = "x86_64")]
    calls.extend([
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_access,
        libc::SYS_pipe,
        libc::SYS_poll,
        libc::SYS_epoll_wait,
        libc::SYS_epoll_create,
        libc::SYS_readlink,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_dup2,
        libc::SYS_chmod,
        libc::SYS_inotify_init,
        libc::SYS_eventfd,
        libc::SYS_getdents,
        libc::SYS_time,
        libc::SYS_select,
        libc::SYS_pause,
        libc::SYS_alarm,
        libc::SYS_creat,
        libc::SYS_chown,
        libc::SYS_lchown,
        libc::SYS_link,
        libc::SYS_symlink,
        libc::SYS_utimes,
        libc::SYS_futimesat,
        libc::SYS_getpgrp,
        libc::SYS_truncate,
        libc::SYS_arch_prctl,
    ]);
    calls
}

/// For a probe of a confinement, the calls a compromised process would try: `clone` with
/// `flags` (and `SIGCHLD`: a fork, so no stack is needed) when `flags` is `Some`, else `clone3`
/// with no arguments, else `ioctl(TIOCSTI)` on the standard input. Each returns the error it
/// got (`EPERM` of the filter, `ENOSYS` for `clone3`), or `Ok` when the kernel let it through:
/// a child that clone made ends at once.
pub fn try_call(call: Try) -> Result<()> {
    // SAFETY: each is a raw call with no pointer in it (a null for the `clone3` arguments with
    // a size of 0, which the kernel refuses); a child of `clone` leaves with `_exit` before it
    // returns into anything of this program, and the parent waits for it; a socket made is
    // closed at once.
    let got = unsafe {
        match call {
            Try::Socket(family) => {
                let fd = libc::syscall(
                    libc::SYS_socket,
                    libc::c_long::from(family),
                    libc::c_long::from(libc::SOCK_DGRAM),
                    0 as libc::c_long,
                );
                if fd >= 0 {
                    libc::close(fd as libc::c_int);
                }
                fd
            }
            Try::Clone(flags) => {
                let pid = libc::syscall(libc::SYS_clone, flags | libc::SIGCHLD as u64, 0, 0, 0, 0);
                if pid == 0 {
                    libc::_exit(0);
                }
                if pid > 0 {
                    libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), 0);
                }
                pid
            }
            Try::Clone3 => libc::syscall(libc::SYS_clone3, 0, 0),
            Try::Tiocsti => libc::syscall(libc::SYS_ioctl, 0, libc::TIOCSTI, 0),
            Try::Untie => libc::syscall(libc::SYS_prctl, libc::PR_SET_PDEATHSIG, 0, 0, 0, 0),
        }
    };
    if got < 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

/// What [`try_call`] tries.
pub enum Try {
    /// `socket(family, SOCK_DGRAM, 0)`, closed if made.
    Socket(i32),
    Clone(u64),
    Clone3,
    Tiocsti,
    /// `prctl(PR_SET_PDEATHSIG, 0)`: to be ended with nobody.
    Untie,
}

/// A seccomp filter for the calling process (and every thread of it): the calls in `allowed` pass,
/// every other answers `EPERM`, and the calls of another architecture's numbering are killed.
/// Needs `no_new_privs` (or CAP_SYS_ADMIN) first, and cannot be undone.
pub fn seccomp_allow(allowed: &[i64]) -> Result<()> {
    seccomp_install(allow_program(allowed, &[]))
}

fn seccomp_install(mut program: Vec<libc::sock_filter>) -> Result<()> {
    let fprog = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(|_| Error::other("the filter is longer than a filter can be"))?,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: SECCOMP_SET_MODE_FILTER (1) with the TSYNC flag (1) reads the `sock_fprog` and the
    // `len` instructions it points to, both alive for the call; the kernel copies them.
    match unsafe { libc::syscall(libc::SYS_seccomp, 1, 1, &raw const fprog) } {
        0 => Ok(()),
        // (With TSYNC, a thread that cannot take the filter is answered by its id, not by -1: errno
        // says nothing then.)
        -1 => Err(Error::last_os_error()),
        tid => Err(Error::other(format!(
            "thread {tid} could not take the seccomp filter (it has one that the new cannot follow)"
        ))),
    }
}

/// [`seccomp_allow`] for what a serving part makes (see `serving_calls`).
pub fn seccomp_serving() -> Result<()> {
    seccomp_install(serving_program())
}

/// A call the serving part makes only in part: what its arguments say decides.
enum Rule {
    /// `clone`: a thread of this process and nothing else. Refused when its flags (argument 0) hold any
    /// `CLONE_NEW*` bit, so no namespace is made by it, as `unshare` and `setns` are left out of the
    /// list; and without `CLONE_THREAD`, as `fork` and `vfork` are: a child is not killed with its
    /// parent's parent, and would run on when the serving part has ended.
    ThreadOnly,
    /// Not there (`ENOSYS`): `clone3` keeps its flags behind a pointer a filter cannot read, and
    /// the C libraries fall back to `clone`.
    Absent,
    /// Allowed when the 32 bits at this offset of `seccomp_data` are one of these (an `ioctl`'s
    /// request, a `prctl`'s option), else `EPERM`.
    Only(u32, &'static [u32]),
}

/// The architecture the filter lets through (`AUDIT_ARCH_X86_64`, `AUDIT_ARCH_AARCH64`): the
/// numbers of the calls are this one's, and another's are killed. A third has none yet.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("the seccomp filter knows the audit architecture of x86_64 and aarch64 only");

/// Offsets of `struct seccomp_data`: the first argument, and the second.
const ARG0: u32 = 16;
const ARG1: u32 = 24;
/// `CLONE_NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET | NEWTIME`.
const CLONE_NEW: u32 =
    0x0002_0000 | 0x0200_0000 | 0x0400_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000 | 0x80;
/// `CLONE_THREAD`.
const CLONE_THREAD: u32 = 0x0001_0000;

/// What a serving part asks of `ioctl` (the request is the second argument): a socket or pipe
/// made non-blocking or close-on-exec, the bytes waiting, and whether a stream is a terminal
/// (`TCGETS`, which the C library asks to decide how to buffer) and its size (`TIOCGWINSZ`, 0x5413). Not `TIOCSTI` (pushing input
/// into a terminal), `TIOCLINUX`, `TIOCSCTTY`, a terminal's settings, or a device's. The size may be set too
/// (`TIOCSWINSZ`, 0x5414): a `kubectl exec` holds the terminal of what it runs.
const SERVING_IOCTLS: &[u32] = &[0x5421, 0x541B, 0x5451, 0x5450, 0x5401, 0x5413, 0x5414];
/// What it asks of `prctl` (the option is the first): a thread's name, the parent-death signal as read,
/// dumpable and no_new_privs as asked or already set, the bounding set as read, the seccomp
/// mode as read, the timer slack, `PR_SET_VMA` (the allocator names its maps) and the thread's
/// address as read. (Not the parent-death signal set, option 1: it is set before the filter is on, and a
/// part that was taken would take it off.)
const SERVING_PRCTLS: &[u32] = &[2, 3, 4, 15, 16, 21, 23, 29, 30, 38, 39, 40, 0x5356_4d41];
/// The families a serving part makes a socket of (the domain is the first argument): Unix, IPv4 and
/// IPv6. Not netlink, the kernel's crypto (`AF_ALG`), vsock, packet, keys ...: each of those reaches
/// kernel code a network server has no use for.
const SERVING_SOCKETS: &[u32] = &[1, 2, 10];
/// A pair is of the Unix family (the only one the kernel makes pairs of that it is let).
const SERVING_PAIRS: &[u32] = &[1];

fn serving_rules() -> Vec<(i64, Rule)> {
    vec![
        (libc::SYS_socket, Rule::Only(ARG0, SERVING_SOCKETS)),
        (libc::SYS_socketpair, Rule::Only(ARG0, SERVING_PAIRS)),
        (libc::SYS_clone, Rule::ThreadOnly),
        (libc::SYS_clone3, Rule::Absent),
        (libc::SYS_ioctl, Rule::Only(ARG1, SERVING_IOCTLS)),
        (libc::SYS_prctl, Rule::Only(ARG0, SERVING_PRCTLS)),
    ]
}

fn serving_program() -> Vec<libc::sock_filter> {
    allow_program(&serving_calls(), &serving_rules())
}

/// The classic BPF program of [`seccomp_allow`]: the architecture checked, then for each call a
/// compare and an allow (a jump of two instructions at most: BPF's are eight bits), then for each
/// call with a rule a compare and its block (which always ends in an answer, so the number of
/// the call is still in the accumulator where a block is jumped over), then `EPERM`.
fn allow_program(allowed: &[i64], rules: &[(i64, Rule)]) -> Vec<libc::sock_filter> {
    let arch = AUDIT_ARCH;
    let op = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let mut program = vec![
        op(0x20, 0, 0, 4),           // A = the architecture
        op(0x15, 1, 0, arch),        // ours: over the kill
        op(0x06, 0, 0, 0x8000_0000), // not ours: kill the process
        op(0x20, 0, 0, 0),           // A = the call's number
    ];
    for call in allowed {
        program.push(op(0x15, 0, 1, *call as u32)); // this one: the allow after it; else over it
        program.push(op(0x06, 0, 0, 0x7fff_0000));
    }
    let (allow, errno) = (0x7fff_0000, |e: i32| 0x0005_0000 | e as u32);
    for (call, rule) in rules {
        let block = match rule {
            Rule::ThreadOnly => vec![
                op(0x20, 0, 0, ARG0),
                op(0x45, 1, 0, CLONE_NEW),    // a new namespace: to the refusal; else the next
                op(0x45, 1, 0, CLONE_THREAD), // a thread: to the allow; else the refusal
                op(0x06, 0, 0, errno(libc::EPERM)),
                op(0x06, 0, 0, allow),
            ],
            Rule::Absent => vec![op(0x06, 0, 0, errno(libc::ENOSYS))],
            Rule::Only(at, wanted) => {
                let mut block = vec![op(0x20, 0, 0, *at)];
                for w in *wanted {
                    block.push(op(0x15, 0, 1, *w)); // this one: the allow after it; else over it
                    block.push(op(0x06, 0, 0, allow));
                }
                block.push(op(0x06, 0, 0, errno(libc::EPERM)));
                block
            }
        };
        program.push(op(
            0x15,
            0,
            u8::try_from(block.len()).expect("a block of a rule is short"),
            *call as u32,
        ));
        program.extend(block);
    }
    program.push(op(0x06, 0, 0, 0x0005_0000 | libc::EPERM as u32));
    program
}

/// A version 3 `__user_cap_header_struct` (the calling thread: pid 0) and room for its two
/// `{effective, permitted, inheritable}` data structs, as `[low, high][set]`.
fn cap_header() -> ([u32; 2], [[u32; 3]; 2]) {
    ([0x2008_0522, 0], [[0; 3]; 2])
}

/// Makes the part of this program that is written only while it starts (the addresses set
/// right at its start: tables of functions, the table of its own addresses) read-only, as the
/// loader of a program that is not static does. A static program of musl's sets those addresses
/// right by itself and leaves the pages writable, so a write that goes astray in the process
/// could change which function a call reaches. Called first in `main`, before any thread.
///
/// The program's headers say which part (`PT_GNU_RELRO`). Its start is rounded down to a page
/// (a linker starts it on one). Its end is rounded up only where nothing else of the program
/// is in the rest of that page (lld leaves it so; GNU ld ends it on a page), else down, so no
/// page with something still written is shut. Returns how many bytes were made read-only.
#[cfg(target_env = "musl")]
pub fn seal_relro() -> Result<usize> {
    use std::ffi::{c_int, c_void};
    /// What is asked of each program header table: `data` is a `usize` that the bytes shut
    /// are added to, or `usize::MAX` once a page could not be shut.
    unsafe extern "C" fn each(info: *mut libc::dl_phdr_info, _size: usize, data: *mut c_void) -> c_int {
        // SAFETY: musl calls this once, for the program itself, with a valid `info` whose
        // `dlpi_phdr` is the table of `dlpi_phnum` headers the kernel mapped; `data` is the
        // `usize` passed below.
        let (base, headers) = unsafe {
            let info = &*info;
            (
                info.dlpi_addr as usize,
                std::slice::from_raw_parts(info.dlpi_phdr, usize::from(info.dlpi_phnum)),
            )
        };
        // SAFETY: sysconf has no precondition.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        for (start, end) in relro_ranges(
            headers
                .iter()
                .map(|h| (h.p_type, h.p_vaddr as usize, h.p_memsz as usize)),
            page,
        ) {
            // SAFETY: the range is whole pages of this program's own mapping, which nothing
            // writes after the start files have run (that is what the linker's header says).
            let shut = unsafe { libc::mprotect((base + start) as *mut c_void, end - start, libc::PROT_READ) };
            // SAFETY: `data` is the `usize` passed to dl_iterate_phdr below.
            let total = unsafe { &mut *data.cast::<usize>() };
            *total = if shut == 0 {
                total.saturating_add(end - start)
            } else {
                usize::MAX
            };
        }
        1
    }
    let mut total = 0usize;
    // SAFETY: `each` matches the callback's type, and `total` outlives the call.
    unsafe { libc::dl_iterate_phdr(Some(each), (&raw mut total).cast()) };
    match total {
        usize::MAX => Err(Error::last_os_error()),
        total => Ok(total),
    }
}

/// Elsewhere the loader has done it already.
#[cfg(not(target_env = "musl"))]
pub fn seal_relro() -> Result<usize> {
    Ok(0)
}

/// A user namespace in which the ids 0..`count` are this one's `from`..`from + count`
/// (users and groups alike), as a descriptor for [`mount_mapped`]: no process is left in
/// it. A child makes it and waits while this process writes its maps, which only root may
/// do for ids that are not its own; the child is gone when this returns, collected here or
/// by whoever collects this process's children.
pub fn user_namespace(from: u32, count: u32) -> Result<OwnedFd> {
    use std::io::{Read, Write};
    let map = format!("0 {from} {count}\n");
    let pipe = || -> Result<(File, File)> {
        let mut ends = [0 as libc::c_int; 2];
        // SAFETY: pipe2 writes two descriptors to `ends`, which has room for them.
        if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: two descriptors the kernel just made for this process, and nobody else's.
        Ok(unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) })
    };
    let (mut made, made_in) = pipe()?;
    let (go_out, mut go) = pipe()?;
    let (said, wait) = (made_in.as_raw_fd(), go_out.as_raw_fd());
    // SAFETY: the child calls nothing but unshare, write, read and _exit, which a child of
    // a process with threads may call, and touches no memory but its own stack.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(Error::last_os_error());
    }
    if child == 0 {
        // SAFETY: as above; `said` and `wait` are this child's copies of the pipes' ends.
        unsafe {
            let errno = match libc::unshare(libc::CLONE_NEWUSER) {
                0 => 0,
                _ => *libc::__errno_location(),
            };
            libc::write(said, (&raw const errno).cast(), 4);
            // (A byte and not the end of the pipe: another child made at the same time
            // may hold a copy of this one's writing end.)
            let mut byte = 0u8;
            libc::read(wait, (&raw mut byte).cast(), 1);
            libc::_exit(0);
        }
    }
    drop((made_in, go_out));
    // The child by descriptor, taken while it lives (it waits for `go`): whoever collects
    // this process's children may collect it first, and its number may be another child's
    // by the time it is waited for here.
    let held = pidfd(child).ok();
    let mut errno = [0u8; 4];
    let users = made
        .read_exact(&mut errno)
        .and_then(|()| match i32::from_ne_bytes(errno) {
            0 => {
                std::fs::write(format!("/proc/{child}/uid_map"), &map)?;
                std::fs::write(format!("/proc/{child}/gid_map"), &map)?;
                Ok(OwnedFd::from(File::open(format!("/proc/{child}/ns/user"))?))
            }
            errno => Err(Error::from_raw_os_error(errno)),
        });
    let _ = go.write_all(&[0]);
    // SAFETY: a wait for a child of this process, with no status asked for. (Another thread
    // collecting it first is no harm: the descriptor is that child's and no later one's.)
    unsafe {
        match &held {
            Some(held) => libc::waitid(
                libc::P_PIDFD,
                held.as_raw_fd() as libc::id_t,
                std::ptr::null_mut(),
                libc::WEXITED,
            ),
            // (No pidfd: a kernel before 5.3, or no descriptor left. By its number, then.)
            None => libc::waitpid(child, std::ptr::null_mut(), 0),
        }
    };
    users
}

/// The most bytes [`fork_start`]'s child brings back (a pipe holds 64 KiB, so its blocking write
/// of this much never waits for the parent, which reads after the child has ended).
pub const FORKED_MOST: usize = 32 * 1024;

/// A child made by [`fork_start`], not yet collected.
pub struct Forked {
    pid: i32,
    read: File,
}

/// Runs `f` in a child made by `fork(2)`; [`Forked::collect`] waits for it and brings back the
/// first [`FORKED_MOST`] bytes it gave. Split in two so that a caller can say who the child is
/// (to a reaper that would otherwise collect it) while it is made.
///
/// For a call that clones a process itself with a raw `clone3`, as libcontainer does: from a
/// process with other threads, the clone's child starts with whatever lock a thread held at
/// that instant (the allocator's) and waits for it forever, since a raw `clone3` skips the
/// handlers `fork` runs to put the allocator right. In a child of `fork` there is one thread,
/// so the clone is safe. Whatever `f` makes with `clone` that outlives the child is the
/// nearest child subreaper's afterwards.
///
/// The child runs with no signal blocked, whatever the forking thread blocks, and with SIGPIPE
/// as the default again, not the ignored one Rust's runtime sets: both outlive the `clone` and
/// the exec of a container's process.
///
/// `fork` puts right only the allocator's locks. Any other lock of this process that a thread
/// holds at the fork (tracing's registry, the environment's, stderr's, a `Mutex` of the
/// program's own) is held for good in the child, which then waits for it: the caller keeps
/// those off the child's path, or holds them across the call, and `collect` gives it a deadline.
///
/// A reaper that waits for any child (kith-runtime's `reap_orphans`, `waitid(Id::All)`) can take
/// this child's status before `collect` does, which then fails with ECHILD: a caller in a process
/// with such a reaper registers the child with it (kith-runtime's `spawn_awaited`) while it is made.
pub fn fork_start(f: impl FnOnce() -> Vec<u8>) -> Result<Forked> {
    use std::io::Write;
    clone_panics_end();
    let mut ends = [0; 2];
    // SAFETY: pipe2 writes two descriptors into `ends`.
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: both are open, and this is their only owner.
    let (read, mut write) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
    // (Only the read end is nonblocking, for `collect`: a process `f` cloned holds the write
    // end until it execs, so the pipe is never read to its end.)
    // SAFETY: fcntl on a descriptor this process owns.
    if unsafe { libc::fcntl(read.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: the child runs `f` and `_exit`s; it returns nowhere, and runs no destructor of
    // what this process holds. (`f` takes no lock another thread may hold: see above.)
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(Error::last_os_error());
    }
    if child == 0 {
        // A child starts with the mask of the thread that forked it, and a container's process
        // (made from this child, and exec'd) keeps it: a pod with SIGTERM blocked never hears
        // `kith stop`. kithd's threads hold the keeper's block (SIGINT, SIGTERM, SIGCHLD).
        // Likewise Rust's runtime ignores SIGPIPE, and that stays ignored through clone and exec.
        // SAFETY: sigemptyset fills a set this child owns; pthread_sigmask sets its one thread's
        // mask; signal sets this one process's disposition (both are async-signal-safe); getpid
        // takes nothing. (HELPER, for `clone_panics_end`'s hook: this child's own copy.)
        unsafe {
            let mut none = std::mem::zeroed::<libc::sigset_t>();
            libc::sigemptyset(&mut none);
            libc::pthread_sigmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            HELPER.store(libc::getpid(), std::sync::atomic::Ordering::Relaxed);
        }
        let mut bytes = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_default();
        bytes.truncate(FORKED_MOST);
        // (A short write is the parent's empty or cut answer.)
        let _ = write.write_all(&bytes);
        // SAFETY: ends this process at once, with no handler or destructor.
        unsafe { libc::_exit(0) }
    }
    Ok(Forked { pid: child, read })
}

/// The pid of the [`fork_start`] child this process is or was copied from; 0 outside one.
static HELPER: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Makes a panic in a process cloned inside a [`fork_start`] child (libcontainer's intermediate
/// and init, raw `clone3` copies of the child's stack, unwind with no `catch_unwind` of their
/// own) say so on its fd 2 and `_exit(101)`, instead of unwinding into the child's frames: there
/// it aborted on a destructor (a pid-1 init then died by a silent SIGSEGV), or reached the
/// child's `catch_unwind` and ended 0 as if it were the child. Any other panic goes to the hook
/// there was (kithd's own). Set once, here in the parent: a forked child that set it would wait
/// for good on std's hook lock if another thread held it at the fork.
fn clone_panics_end() {
    static SET: std::sync::Once = std::sync::Once::new();
    SET.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let helper = HELPER.load(std::sync::atomic::Ordering::Relaxed);
            // SAFETY: getpid takes nothing.
            if helper == 0 || helper == unsafe { libc::getpid() } {
                return prev(info);
            }
            let said = format!("kith: a process cloned in a forked helper panicked: {info}\n");
            // SAFETY: write from a buffer this process owns to fd 2, then end at once, with no
            // handler or destructor.
            unsafe {
                libc::write(2, said.as_ptr().cast(), said.len());
                libc::_exit(101);
            }
        }));
    });
}

/// The parent of process `pid`, as `/proc` says now.
fn parent_of(pid: i32) -> Option<i32> {
    stat_of(pid).map(|(_, parent)| parent)
}

/// The state letter (`R`, `S`, `T`, `Z`, ...) and the parent of process `pid`, as `/proc` says now.
fn stat_of(pid: i32) -> Option<(char, i32)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // (The name in `stat` may hold spaces and `)`: the fields follow the last one.)
    let (_, rest) = stat.rsplit_once(") ")?;
    let mut fields = rest.split(' ');
    Some((fields.next()?.chars().next()?, fields.next()?.parse::<i32>().ok()?))
}

/// How long `collect` waits for a killed helper to be reaped, and for a stopped one to stop.
const REAP_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);
const STOP_WITHIN: std::time::Duration = std::time::Duration::from_millis(100);

/// Waits up to `limit` for this process's child `pid` to end and takes it: true once it is gone
/// (or was taken by another). A child stuck in the kernel (D state, a hung mount) outlasts it:
/// false, and the zombie is left to the reaper.
fn reap_within(pid: i32, limit: std::time::Duration) -> bool {
    let until = std::time::Instant::now() + limit;
    loop {
        // SAFETY: waitpid on this process's own child, with no status wanted.
        let said = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        let interrupted = said < 0 && Error::last_os_error().kind() == std::io::ErrorKind::Interrupted;
        if said == pid || (said < 0 && !interrupted) {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Waits up to `limit` for `pid` to show as stopped (a SIGSTOP is queued when `kill` returns,
/// and acted on when the process next runs in the kernel's own time).
fn stopped_within(pid: i32, limit: std::time::Duration) {
    let until = std::time::Instant::now() + limit;
    while stat_of(pid).is_some_and(|(state, _)| state != 'T') && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// Open a process descriptor without changing who may reap the process.
fn pidfd(pid: i32) -> Result<OwnedFd> {
    // SAFETY: pidfd_open takes a process id and flags, and gives a descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: a descriptor the kernel just made for this process, and nobody else's.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

/// An exited process makes its descriptor readable. The caller still reaps it
/// with waitpid. Retry interrupted polls only up to the original deadline.
fn exit_ready(fd: BorrowedFd<'_>, until: std::time::Instant) -> Result<bool> {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        let ms = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        // SAFETY: one writable pollfd for a descriptor held until poll returns.
        match unsafe { libc::poll(&mut poll, 1, ms) } {
            -1 => {
                let error = Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error);
                }
                if std::time::Instant::now() >= until {
                    return Ok(false);
                }
            }
            0 => return Ok(false),
            _ if poll.revents & libc::POLLIN != 0 => return Ok(true),
            _ => return Err(Error::other("unexpected event on a process descriptor")),
        }
    }
}

/// A process to kill, held by descriptor: it names that process for as long as it is held,
/// whatever its number becomes.
struct Victim {
    held: OwnedFd,
}

impl Victim {
    /// Process `pid` if it is still `parent`'s child, `None` if it is gone or is not: a
    /// descriptor is opened first and the parent read after, so that a match is of the process
    /// the descriptor names. No descriptor (no file left, a kernel before 5.3, a sandbox) is an
    /// error, not a kill by number: a number may be another process's by then.
    fn pin(pid: i32, parent: i32) -> Result<Option<Victim>> {
        let held = match pidfd(pid) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok((parent_of(pid) == Some(parent)).then_some(Victim { held }))
    }

    fn kill(&self) {
        // SAFETY: pidfd_send_signal on a descriptor this holds, with no info.
        unsafe { libc::syscall(libc::SYS_pidfd_send_signal, self.held.as_raw_fd(), libc::SIGKILL, 0, 0) };
    }
}

/// What `descendants` found under a process, and what it could not.
struct Tree {
    victims: Vec<Victim>,
    /// What went unlisted or unheld, for the error `collect` gives ("" where nothing did).
    missed: String,
}

/// Every process under `root` (its children, theirs, ...) as `/proc` lists them now, each held
/// by descriptor and checked to be still its parent's child once held.
// ponytail: a process that forks while this reads may escape it, one reparented away mid-scan
// (its parent ended) is dropped by the check, one already reparented (to a subreaper) is not
// under `root` to be found, and one no descriptor could be opened for is skipped and named;
// `collect` stops the child first, which closes the first for its own children. A cgroup kill,
// where the caller has the cgroup, catches all of them.
fn descendants(root: i32) -> Result<Tree> {
    let mut parents = std::collections::HashMap::<i32, Vec<i32>>::new();
    let mut unread = (0, None);
    // (A `/proc` that cannot be listed, not mounted or hidden, is an error: not an empty tree.)
    for entry in std::fs::read_dir("/proc")? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                unread = (unread.0 + 1, unread.1.or(Some(e)));
                continue;
            }
        };
        let Some(pid) = entry.file_name().to_str().and_then(|name| name.parse::<i32>().ok()) else {
            continue;
        };
        if let Some(parent) = parent_of(pid) {
            parents.entry(parent).or_default().push(pid);
        }
    }
    let mut victims = Vec::new();
    let mut skipped = (0, None);
    let mut next = vec![root];
    while let Some(parent) = next.pop() {
        for &child in parents.get(&parent).into_iter().flatten() {
            match Victim::pin(child, parent) {
                Ok(Some(victim)) => {
                    victims.push(victim);
                    next.push(child);
                }
                Ok(None) => {}
                Err(e) => skipped = (skipped.0 + 1, skipped.1.or(Some(e))),
            }
        }
    }
    let mut missed = String::new();
    if let (n, Some(e)) = skipped {
        missed += &format!("; {n} descendants skipped: pidfd_open: {e}");
    }
    if let (n, Some(e)) = unread {
        missed += &format!("; {n} /proc entries unreadable: {e}");
    }
    Ok(Tree { victims, missed })
}

impl Forked {
    /// The child's process number.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Waits for the child, and returns what it gave: empty where it ended without giving any
    /// (it panicked, or was killed). A child that has not ended within `deadline` is killed and
    /// collected, with every process it started, and the error says it did not end.
    pub fn collect(self, deadline: std::time::Duration) -> Result<Vec<u8>> {
        use std::io::Read;
        let until = std::time::Instant::now() + deadline;
        let mut held = pidfd(self.pid).ok();
        loop {
            // SAFETY: waitpid on this process's own child, with no status wanted.
            let said = unsafe { libc::waitpid(self.pid, std::ptr::null_mut(), libc::WNOHANG) };
            if said == self.pid {
                break;
            }
            if said < 0 {
                let e = Error::last_os_error();
                if e.kind() != std::io::ErrorKind::Interrupted {
                    return Err(e);
                }
            } else if std::time::Instant::now() >= until {
                // What the child started (a tenant, an init: the very process that hung may be
                // one) is killed with it: stopped first, so it starts no more, and listed
                // before it is killed, as its children are this process's after.
                // SAFETY: kill and waitpid on this process's own child.
                unsafe { libc::kill(self.pid, libc::SIGSTOP) };
                stopped_within(self.pid, STOP_WITHIN);
                let tree = descendants(self.pid);
                // SAFETY: kill on this process's own child.
                unsafe {
                    libc::kill(self.pid, libc::SIGKILL);
                }
                if let Ok(tree) = &tree {
                    tree.victims.iter().for_each(Victim::kill);
                }
                // (Bounded: a helper stuck in the kernel must not hold the caller past its deadline.)
                let reaped = reap_within(self.pid, REAP_WITHIN);
                return Err(Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "the forked helper did not end within {} s and {}{}",
                        deadline.as_secs_f32(),
                        if reaped {
                            "was killed"
                        } else {
                            "did not die (left to the reaper)"
                        },
                        match &tree {
                            Ok(tree) => tree.missed.clone(),
                            Err(e) => format!("; its descendants could not be listed: {e}"),
                        }
                    ),
                ));
            }
            if let Some(fd) = &held {
                if exit_ready(fd.as_fd(), until).is_ok() {
                    continue;
                }
                held = None;
            }
            // Older kernels, filters denying poll or pidfd_open, or a full descriptor table.
            let left = until.saturating_duration_since(std::time::Instant::now());
            std::thread::sleep(left.min(std::time::Duration::from_millis(10)));
        }
        let mut got = Vec::new();
        // (Nonblocking: where nothing is left, or the child wrote none, it says so and stops.)
        let _ = (&self.read).take(FORKED_MOST as u64).read_to_end(&mut got);
        Ok(got)
    }
}

/// What a mount made by [`mount_mapped`] is besides mapped: read-only, without setuid,
/// without devices.
pub const RDONLY: u64 = 0x1;
pub const NOSUID: u64 = 0x2;
pub const NODEV: u64 = 0x4;

/// Mount `from` (with every mount under it) at `to`, which is there already and of the same
/// kind (a directory, a file), seen through `users` (from [`user_namespace`]): to the
/// processes of a namespace with the same maps, a file owned by id n on disk is their n's,
/// and what they make there as n is n's on disk. `flags` are of [`RDONLY`], [`NOSUID`],
/// [`NODEV`]. A mount under `from` on a file system that takes no mapping (NFS, say)
/// refuses the whole.
pub fn mount_mapped(from: &Path, to: &Path, users: BorrowedFd, flags: u64) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(from.as_os_str().as_bytes()).map_err(Error::other)?;
    mapped(libc::AT_FDCWD, &from, 0, to, users, flags)
}

/// [`mount_mapped`] of what `from` is open on (from [`beneath`]): nothing is resolved by path
/// on its side, so what a container wrote there meanwhile changes nothing of what is mounted.
pub fn mount_mapped_fd(from: BorrowedFd, to: &Path, users: BorrowedFd, flags: u64) -> Result<()> {
    mapped(
        from.as_raw_fd(),
        c"",
        libc::AT_EMPTY_PATH as libc::c_uint,
        to,
        users,
        flags,
    )
}

/// What `from` is open on (a directory, a file), cloned with every mount under it into a tree
/// of its own that is in no mount namespace: for [`mount_tree`]. Taken in the namespace the
/// descriptor was opened in, it stays what it was when the caller's namespace is unshared after.
pub fn clone_tree(from: BorrowedFd) -> Result<OwnedFd> {
    cloned(from.as_raw_fd(), c"", libc::AT_EMPTY_PATH as libc::c_uint)
}

/// [`mount_mapped`] of a tree from [`clone_tree`], seen through `users` if there are any (none:
/// the tree is mounted as it is, with `flags`).
pub fn mount_tree(tree: BorrowedFd, to: &Path, users: Option<BorrowedFd>, flags: u64) -> Result<()> {
    attached(tree, to, users, flags)
}

fn mapped(
    at: libc::c_int,
    from: &std::ffi::CStr,
    empty: libc::c_uint,
    to: &Path,
    users: BorrowedFd,
    flags: u64,
) -> Result<()> {
    let tree = cloned(at, from, empty)?;
    attached(tree.as_fd(), to, Some(users), flags)
}

fn cloned(at: libc::c_int, from: &std::ffi::CStr, empty: libc::c_uint) -> Result<OwnedFd> {
    const OPEN_TREE_CLONE: libc::c_uint = 1;
    const AT_RECURSIVE: libc::c_uint = 0x8000;
    // SAFETY: open_tree reads the string `from`, which lives through the call.
    let tree = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            at,
            from.as_ptr(),
            OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint | AT_RECURSIVE | empty,
        )
    };
    if tree < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: a descriptor the kernel just made for this process, and nobody else's.
    Ok(unsafe { OwnedFd::from_raw_fd(tree as libc::c_int) })
}

fn attached(tree: BorrowedFd, to: &Path, users: Option<BorrowedFd>, flags: u64) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes()).map_err(Error::other)?;
    const AT_RECURSIVE: libc::c_uint = 0x8000;
    const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
    const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 4;
    let flags = flags & (RDONLY | NOSUID | NODEV);
    // struct mount_attr: what to set, what to clear, the propagation, the user namespace.
    let attr: [u64; 4] = match users {
        Some(users) => [MOUNT_ATTR_IDMAP | flags, 0, 0, users.as_raw_fd() as u64],
        None => [flags, 0, 0, 0],
    };
    // SAFETY: mount_setattr reads the empty string and `attr`, whose size it is told; both
    // live through the call.
    let set = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH as libc::c_uint | AT_RECURSIVE,
            attr.as_ptr(),
            std::mem::size_of_val(&attr),
        )
    };
    if set < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: move_mount reads the two strings, which live through the call.
    let moved = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    match moved < 0 {
        true => Err(Error::last_os_error()),
        false => Ok(()),
    }
}

/// The part `part` of the directory `dir`, open (`O_PATH`), for [`mount_mapped_fd`]. What is
/// in `dir` is a container's to write, links included: no step of `part` may be a link, wherever
/// it points, nor `..`, nor leave `dir`'s file system. A directory on the way that is not there
/// is made (as Kubernetes makes a subPath), on the step opened before it.
/// A directory it makes is its parent's user's and group's, with its parent's mode.
pub fn beneath(dir: &Path, part: &str) -> Result<OwnedFd> {
    walk(dir, part, true, None, false)
}

/// As [`beneath`], but a directory it makes has the mode `mode`, whatever its parent's is: for what is
/// kithd's own, where a parent opened for one thing in it says nothing of another.
pub fn beneath_as(dir: &Path, part: &str, mode: u32) -> Result<OwnedFd> {
    walk(dir, part, true, Some(mode), false)
}

/// As [`beneath`], but what it makes is this process's own, for others to read and enter (0755), whoever has
/// the directory it is in: for a directory of the node's, beneath one that anybody may write to.
pub fn own_beneath(dir: &Path, part: &str) -> Result<OwnedFd> {
    walk(dir, part, true, Some(0o755), true)
}

/// As [`beneath`], but a step may enter a mount, which `beneath` refuses: for the directory a
/// Volume is, whose root may be one (an encrypted Volume's is). What is below that root is then
/// taken with `beneath_as`, from the root's own descriptor. A directory it makes has the mode `mode`.
pub fn beneath_across(dir: &Path, part: &str, mode: u32) -> Result<OwnedFd> {
    walk(dir, part, false, Some(mode), false)
}

/// What is at `part` beneath the directory `dir`, a file or a directory, open (`O_PATH`): with no link
/// followed on any step, never out of `dir`, and nothing made that is not there. For a path somebody
/// else says and may swap a step of: what is opened is what is used, by the descriptor.
pub fn there(dir: BorrowedFd, part: &str) -> Result<OwnedFd> {
    if part.is_empty() || part.split('/').any(|step| matches!(step, "" | "." | "..")) {
        return Err(Error::other(format!("`{part}` is not a path under the directory")));
    }
    let part = std::ffi::CString::new(part).map_err(Error::other)?;
    opened_beneath(dir, &part, libc::O_PATH, 0)
}

/// `openat2` of `name` beneath `dir` with `flags` (and close-on-exec) and, for one that is made, `mode`:
/// no link on any step, and never out of `dir`.
pub fn opened_beneath(dir: BorrowedFd, name: &std::ffi::CStr, flags: i32, mode: u32) -> Result<OwnedFd> {
    let resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    // struct open_how: flags, mode, resolve.
    let how: [u64; 3] = [(flags | libc::O_CLOEXEC) as u64, u64::from(mode), resolve];
    // SAFETY: openat2 reads `name` and `how`, whose size it is told; both live through it.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            how.as_ptr(),
            std::mem::size_of_val(&how),
        )
    };
    match fd < 0 {
        true => Err(Error::last_os_error()),
        // SAFETY: a descriptor the kernel just made for this process, and nobody else's.
        false => Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) }),
    }
}

/// `mode`: what a directory made here has; its parent's where that is `None`. `own`: it is this process's
/// user's and group's, and not its parent's.
fn walk(dir: &Path, part: &str, xdev: bool, mode: Option<u32>, own: bool) -> Result<OwnedFd> {
    let steps: Vec<&str> = part
        .split('/')
        .filter(|step| !step.is_empty() && *step != ".")
        .collect();
    if part.starts_with('/') || steps.is_empty() || steps.contains(&"..") {
        return Err(Error::other(format!("`{part}` is not a path under the directory")));
    }
    let mut at = open_path(dir, libc::O_DIRECTORY)?;
    for step in steps {
        let name = std::ffi::CString::new(step).map_err(Error::other)?;
        at = match one_step(&at, &name, xdev, false) {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                // SAFETY: fstat writes `parent`, which is its own; `at` is an open descriptor.
                let mut parent: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(at.as_raw_fd(), &mut parent) } < 0 {
                    return Err(Error::last_os_error());
                }
                parent.st_mode = mode.unwrap_or(parent.st_mode);
                if own {
                    // SAFETY: these only read who this process is.
                    (parent.st_uid, parent.st_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
                }
                make_step(&at, &name, &parent, xdev)?
            }
            other => other.map_err(|e| Error::new(e.kind(), format!("`{step}` of `{part}`: {e}")))?,
        };
    }
    Ok(at)
}

/// Makes the directory `name` under `at` for a step whose open found none, in the directory `parent` (its
/// stat). A name made there meanwhile (a link say, or a directory a container made) is EEXIST: it is opened
/// as it is, and its owner and mode are left alone, since this step did not make it. The open after refuses
/// a link.
fn make_step(at: &OwnedFd, name: &std::ffi::CStr, parent: &libc::stat, xdev: bool) -> Result<OwnedFd> {
    // SAFETY: mkdirat reads `name`, which lives through the call.
    let made = unsafe { libc::mkdirat(at.as_raw_fd(), name.as_ptr(), parent.st_mode & 0o7777) };
    if made < 0 {
        let e = Error::last_os_error();
        if e.raw_os_error() != Some(libc::EEXIST) {
            return Err(e);
        }
        return one_step(at, name, xdev, true);
    }
    adopt_made(at, name, parent, xdev)
}

/// The step `name` under `at`, open as a path. Nothing is entered across a mount unless `xdev` is
/// false; `dir_only` refuses a file.
fn one_step(at: &OwnedFd, name: &std::ffi::CStr, xdev: bool, dir_only: bool) -> Result<OwnedFd> {
    let flags = libc::O_PATH | libc::O_CLOEXEC | if dir_only { libc::O_DIRECTORY } else { 0 };
    let mut resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    if xdev {
        resolve |= libc::RESOLVE_NO_XDEV;
    }
    // struct open_how: flags, mode, resolve.
    let how: [u64; 3] = [flags as u64, 0, resolve];
    // SAFETY: openat2 reads `name` and `how`, whose size it is told; both live through it.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            at.as_raw_fd(),
            name.as_ptr(),
            how.as_ptr(),
            std::mem::size_of_val(&how),
        )
    };
    match fd < 0 {
        true => Err(Error::last_os_error()),
        // SAFETY: a descriptor the kernel just made for this process, and nobody else's.
        false => Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) }),
    }
}

/// The directory `name` under `at`, which a step made a moment ago, open again: it takes the owner,
/// group and mode of `parent`, the directory it was made in. Only a directory is adopted: a file found
/// there (planted in the gap) is refused before anything is changed.
fn adopt_made(at: &OwnedFd, name: &std::ffi::CStr, parent: &libc::stat, xdev: bool) -> Result<OwnedFd> {
    let new = one_step(at, name, xdev, true)?;
    // SAFETY: fchownat of the descriptor itself (AT_EMPTY_PATH): nothing is resolved.
    let owned = unsafe {
        libc::fchownat(
            new.as_raw_fd(),
            c"".as_ptr(),
            parent.st_uid,
            parent.st_gid,
            libc::AT_EMPTY_PATH,
        )
    };
    if owned < 0 {
        return Err(Error::last_os_error());
    }
    // mkdirat gave it the parent's mode less the umask, which is not the parent's mode: it is set
    // outright, through the descriptor (an O_PATH one takes no fchmod), after the owner, which may
    // clear a set-id bit.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::Permissions::from_mode(parent.st_mode & 0o7777);
    std::fs::set_permissions(format!("/proc/self/fd/{}", new.as_raw_fd()), mode)?;
    Ok(new)
}

const PT_LOAD: u32 = 1;
const PT_GNU_RELRO: u32 = 0x6474_e552;

/// The page ranges to make read-only, from a program's headers as (type, address, size in
/// memory): see [`seal_relro`].
pub fn relro_ranges(headers: impl Iterator<Item = (u32, usize, usize)> + Clone, page: usize) -> Vec<(usize, usize)> {
    let down = |at: usize| at & !(page - 1);
    headers
        .clone()
        .filter(|(kind, _, _)| *kind == PT_GNU_RELRO)
        .filter_map(|(_, at, size)| {
            // (Headers are the file's to say: a size of 0 or one that wraps is no range.)
            let end = at.checked_add(size).filter(|_| size > 0)?;
            let up = down(end.checked_add(page - 1)?);
            // (The part's own PT_LOAD ends where it does or goes on past it: only what begins
            // or goes on inside the rest of the page counts.)
            let shared = headers
                .clone()
                .any(|(kind, from, len)| kind == PT_LOAD && from < up && from.saturating_add(len) > end);
            let (start, end) = (down(at), if shared { down(end) } else { up });
            (start < end).then_some((start, end))
        })
        .collect()
}

/// Leaves the descriptors `fds` open in `command`'s child, by the numbers they have here: they close on
/// exec in every other. They have to be open here still when it is spawned.
pub fn leave_open(command: &mut std::process::Command, fds: &[BorrowedFd]) {
    use std::os::unix::process::CommandExt;
    let fds: Vec<i32> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
    // SAFETY: the closure makes only an async-signal-safe call, on memory made before the fork.
    unsafe {
        command.pre_exec(
            move || match fds.iter().all(|fd| libc::fcntl(*fd, libc::F_SETFD, 0) == 0) {
                true => Ok(()),
                false => Err(Error::last_os_error()),
            },
        );
    }
}

/// Makes `command`'s child join the cgroup whose `cgroup.procs` is `procs` between the fork and
/// the exec: from its first instruction, so nothing it forks can be outside. The child writes
/// `0` (itself) with raw `open`, `write` and `close` (nothing that allocates, as a forked
/// child of a threaded process may do only async-signal-safe calls). If any of them fails,
/// `spawn` fails with that error and the program is not started.
pub fn join_cgroup_before_exec(command: &mut std::process::Command, procs: &Path) -> Result<()> {
    use std::os::unix::{ffi::OsStrExt, process::CommandExt};
    let procs = std::ffi::CString::new(procs.as_os_str().as_bytes()).map_err(Error::other)?;
    // SAFETY: the closure makes only async-signal-safe calls on memory made before the fork.
    unsafe {
        command.pre_exec(move || {
            let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(Error::last_os_error());
            }
            let written = libc::write(fd, c"0".as_ptr().cast(), 1);
            let failed = (written != 1).then(Error::last_os_error);
            libc::close(fd);
            failed.map_or(Ok(()), Err)
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::time::Duration;

    /// Held and not opened: a FIFO with nobody at its other end does not wait, and a socket's file is no error.
    #[test]
    fn what_is_opened_as_a_path_is_not_opened_as_what_it_is() {
        let dir = std::env::temp_dir().join(format!("kith-open-path-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _listens = std::os::unix::net::UnixListener::bind(dir.join("s")).unwrap();
        let name = std::ffi::CString::new(dir.join("f").to_str().unwrap()).unwrap();
        // SAFETY: mkfifo reads `name`, which lives through the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        std::os::unix::fs::symlink("f", dir.join("l")).unwrap();
        for (at, flags) in [("s", 0), ("f", 0), ("l", 0), ("l", libc::O_NOFOLLOW)] {
            let held = open_path(&dir.join(at), flags).unwrap();
            let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", held.as_raw_fd())).unwrap();
            let had = info.lines().find_map(|line| line.strip_prefix("flags:")).unwrap();
            let had = i32::from_str_radix(had.trim(), 8).unwrap();
            assert_eq!(had & libc::O_PATH, libc::O_PATH, "{at}");
            assert_eq!(had & libc::O_CLOEXEC, libc::O_CLOEXEC, "{at}");
            let is = File::from(held).metadata().unwrap();
            assert_eq!(is.file_type().is_symlink(), flags != 0, "{at}");
        }
        assert!(open_path(&dir.join("f"), libc::O_DIRECTORY).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `O_PATH` given to `custom_flags` is there on this machine and gone in the kithd a node runs, which is built
    /// for musl ([`open_path`]). No test of this machine's shows that, so the source is read for it.
    #[test]
    fn nothing_is_opened_as_a_path_by_custom_flags() {
        fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                match path.is_dir() {
                    true => sources(&path, found),
                    false if path.extension().is_some_and(|its| its == "rs") => found.push(path),
                    false => {}
                }
            }
        }
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for one in std::fs::read_dir(crates).unwrap() {
            let src = one.unwrap().path().join("src");
            if src.is_dir() {
                sources(&src, &mut files);
            }
        }
        let mut seen = 0;
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            for at in (0..lines.len()).filter(|at| lines[*at].contains(".custom_flags(")) {
                seen += 1;
                let said = lines[at.saturating_sub(5)..=at]
                    .iter()
                    .filter(|line| !line.trim().starts_with("//"));
                let path = said
                    .into_iter()
                    .any(|line| line.contains("O_PATH") || line.contains("0o10_000_000"));
                // (`confine.rs` looks for such descriptors, and makes one on this machine to find.)
                let own = file.ends_with("kithd/src/confine.rs");
                assert!(
                    !path || own,
                    "{}:{}: use kith_dm_sys::open_path",
                    file.display(),
                    at + 1
                );
            }
        }
        assert!(seen > 5, "the places were not found: {seen}");
    }

    #[test]
    fn what_is_made_for_the_node_is_its_own_under_a_directory_of_everybodys() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kith-own-beneath-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let mode = |at: &str| std::fs::metadata(dir.join(at)).unwrap().permissions().mode() & 0o7777;
        own_beneath(&dir, "a/b").unwrap();
        beneath(&dir, "c").unwrap();
        assert_eq!((mode("a"), mode("a/b"), mode("c")), (0o755, 0o755, 0o1777));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_child_has_the_descriptors_it_is_left_and_no_others() {
        let (left, kept) = (
            File::open("/proc/self/status").unwrap(),
            File::open("/dev/null").unwrap(),
        );
        let has = |fd: &File| format!("test -e /proc/self/fd/{}", fd.as_raw_fd());
        let mut command = std::process::Command::new("sh");
        command.args(["-c", &format!("{} && ! {}", has(&left), has(&kept))]);
        leave_open(&mut command, &[left.as_fd()]);
        assert!(command.status().unwrap().success());
        // Here it closes on exec as before.
        assert!(
            !std::process::Command::new("sh")
                .args(["-c", &has(&left)])
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn a_child_writes_zero_to_the_cgroup_file_before_it_execs_or_does_not_start() {
        let procs = std::env::temp_dir().join(format!("kith-dm-sys-procs-{}", std::process::id()));
        std::fs::write(&procs, "").unwrap();
        let mut command = std::process::Command::new("true");
        join_cgroup_before_exec(&mut command, &procs).unwrap();
        assert!(command.status().unwrap().success());
        assert_eq!(std::fs::read_to_string(&procs).unwrap(), "0");
        std::fs::remove_file(&procs).unwrap();
        // A file it cannot open: the spawn fails with that, and `true` does not run.
        let mut command = std::process::Command::new("true");
        join_cgroup_before_exec(&mut command, &procs).unwrap();
        assert_eq!(command.spawn().unwrap_err().kind(), std::io::ErrorKind::NotFound);
        assert!(join_cgroup_before_exec(&mut command, Path::new("a\0b")).is_err());
    }

    #[test]
    fn rtc_time_is_the_civil_time_in_utc() {
        // 1970-01-01 00:00:00; 2026-11-20 13:45:59; a 29 February; the last second of a year.
        assert_eq!(rtc_time_of(0), [0, 0, 0, 1, 0, 70, 0, 0, 0]);
        assert_eq!(rtc_time_of(1_795_182_359), [59, 45, 13, 20, 10, 126, 0, 0, 0]);
        assert_eq!(rtc_time_of(951_782_400), [0, 0, 0, 29, 1, 100, 0, 0, 0]);
        assert_eq!(rtc_time_of(1_798_761_599), [59, 59, 23, 31, 11, 126, 0, 0, 0]);
    }

    #[test]
    fn rtc_set_time_is_the_kernels_number_and_a_struct_of_nine_ints() {
        // _IOW('p', 0x0a, struct rtc_time): direction 1, size 36, type 'p', number 10.
        assert_eq!(RTC_SET_TIME, (1 << 30) | (36 << 16) | (u32::from(b'p') << 8) | 0x0a);
        assert_eq!(RTC_SET_TIME, 0x4024_700a);
        let bytes = rtc_bytes(1_795_182_359);
        assert_eq!(bytes.len(), 36);
        // (tm_sec first, tm_year the sixth int.)
        assert_eq!(i32::from_ne_bytes(bytes[0..4].try_into().unwrap()), 59);
        assert_eq!(i32::from_ne_bytes(bytes[20..24].try_into().unwrap()), 126);
    }

    #[test]
    fn rtc_without_a_device_names_it() {
        // (Only where the machine has no /dev/rtc0: any other result says nothing of the message.)
        if !Path::new("/dev/rtc0").exists() {
            let said = set_rtc(0).unwrap_err().to_string();
            assert!(said.contains("/dev/rtc0"), "{said}");
        }
    }

    /// Held by each test here that has a child, so the one that looks for any ended child
    /// (mapped_mount_refusals_are_errors) sees none of another test's.
    static CHILDREN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn children() -> std::sync::MutexGuard<'static, ()> {
        CHILDREN.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What the serving filter does with a call: runs its classic BPF on a `seccomp_data` of
    /// the call, its architecture and its first two arguments (the ones the filter reads), and
    /// returns the action (`0x7fff0000` allow, `0x50000 | errno`, `0x80000000` kill).
    fn filtered(arch: u32, nr: i64, args: [u64; 2]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&(nr as u32).to_ne_bytes());
        data[4..8].copy_from_slice(&arch.to_ne_bytes());
        data[16..24].copy_from_slice(&args[0].to_ne_bytes());
        data[24..32].copy_from_slice(&args[1].to_ne_bytes());
        let program = serving_program();
        let (mut a, mut pc) = (0u32, 0usize);
        loop {
            let i = &program[pc];
            pc += 1;
            match i.code {
                0x20 => a = u32::from_ne_bytes(data[i.k as usize..i.k as usize + 4].try_into().unwrap()),
                0x15 => pc += usize::from(if a == i.k { i.jt } else { i.jf }),
                0x45 => pc += usize::from(if a & i.k != 0 { i.jt } else { i.jf }),
                0x06 => return i.k,
                other => panic!("an instruction the test does not know: {other:#x}"),
            }
        }
    }

    const ALLOW: u32 = 0x7fff_0000;
    fn refused(errno: i32) -> u32 {
        0x0005_0000 | errno as u32
    }
    fn ours(nr: i64, args: [u64; 2]) -> u32 {
        filtered(AUDIT_ARCH, nr, args)
    }

    #[test]
    fn serving_filter_refuses_what_is_not_listed_and_kills_a_foreign_architecture() {
        assert_eq!(ours(libc::SYS_read, [0; 2]), ALLOW);
        assert_eq!(ours(libc::SYS_mount, [0; 2]), refused(libc::EPERM));
        assert_eq!(ours(libc::SYS_unshare, [0; 2]), refused(libc::EPERM));
        assert_eq!(ours(libc::SYS_setns, [0; 2]), refused(libc::EPERM));
        assert_eq!(filtered(0x4000_0003, libc::SYS_read, [0; 2]), 0x8000_0000);
    }

    #[test]
    fn serving_filter_refuses_a_clone_that_makes_a_namespace_or_a_process() {
        // A thread (what the runtime makes) passes; each flag of a new namespace is refused, and so is
        // every way to a process of its own, which would outlive the serving part.
        let thread =
            (libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_FILES | libc::CLONE_SIGHAND | libc::CLONE_THREAD) as u64;
        assert_eq!(ours(libc::SYS_clone, [thread, 0]), ALLOW);
        let shared = (libc::CLONE_VM | libc::CLONE_VFORK | libc::CLONE_PARENT) as u64;
        for child in [0, libc::SIGCHLD as u64, shared, shared | libc::SIGCHLD as u64] {
            assert_eq!(
                ours(libc::SYS_clone, [child, 0]),
                refused(libc::EPERM),
                "clone {child:#x}"
            );
        }
        #[cfg(target_arch = "x86_64")]
        for nr in [libc::SYS_fork, libc::SYS_vfork] {
            assert_eq!(ours(nr, [0; 2]), refused(libc::EPERM), "call {nr}");
        }
        for flag in [
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWNS,
            libc::CLONE_NEWNET,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWCGROUP,
            0x80, // CLONE_NEWTIME
        ] {
            assert_eq!(
                ours(libc::SYS_clone, [thread | flag as u64, 0]),
                refused(libc::EPERM),
                "clone with {flag:#x}"
            );
            assert_eq!(
                ours(libc::SYS_clone, [flag as u64 | libc::SIGCHLD as u64, 0]),
                refused(libc::EPERM)
            );
        }
        // clone3 reads its flags behind a pointer the filter cannot follow: not there at all,
        // and the C libraries fall back to clone.
        assert_eq!(ours(libc::SYS_clone3, [0; 2]), refused(libc::ENOSYS));
    }

    #[test]
    fn serving_filter_lets_ioctl_and_prctl_ask_only_what_the_serving_part_asks() {
        for request in [libc::FIONBIO, libc::FIONREAD, libc::FIOCLEX, libc::TCGETS] {
            assert_eq!(
                ours(libc::SYS_ioctl, [3, u64::from(request as u32)]),
                ALLOW,
                "ioctl {request:#x}"
            );
        }
        for request in [
            libc::TIOCSTI,
            0x541C, /* TIOCLINUX */
            libc::TIOCSCTTY,
            libc::TCSETS,
        ] {
            assert_eq!(
                ours(libc::SYS_ioctl, [0, u64::from(request as u32)]),
                refused(libc::EPERM),
                "ioctl {request:#x}"
            );
        }
        for option in [
            libc::PR_SET_NAME,
            libc::PR_GET_NAME,
            libc::PR_SET_NO_NEW_PRIVS,
            libc::PR_GET_DUMPABLE,
        ] {
            assert_eq!(ours(libc::SYS_prctl, [option as u64, 0]), ALLOW, "prctl {option}");
        }
        for option in [
            libc::PR_SET_PDEATHSIG,
            libc::PR_SET_MM,
            libc::PR_SET_SECCOMP,
            libc::PR_SET_KEEPCAPS,
            libc::PR_CAP_AMBIENT,
            0x5961_6d61, /* PR_SET_PTRACER */
        ] {
            assert_eq!(
                ours(libc::SYS_prctl, [option as u64, 0]),
                refused(libc::EPERM),
                "prctl {option}"
            );
        }
    }

    #[test]
    fn serving_filter_lets_socket_make_only_the_families_the_serving_part_uses() {
        // Unix, IPv4 and IPv6 pass (whatever the type's flags say); netlink, the kernel's crypto,
        // vsock, packet and the rest are refused, for socket and socketpair alike.
        for family in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
            let args = [family as u64, (libc::SOCK_STREAM | libc::SOCK_NONBLOCK) as u64];
            assert_eq!(ours(libc::SYS_socket, args), ALLOW, "socket {family}");
        }
        for family in [
            libc::AF_NETLINK,
            libc::AF_ALG,
            libc::AF_VSOCK,
            libc::AF_PACKET,
            libc::AF_KEY,
            libc::AF_BLUETOOTH,
        ] {
            assert_eq!(
                ours(libc::SYS_socket, [family as u64, libc::SOCK_RAW as u64]),
                refused(libc::EPERM),
                "socket {family}"
            );
            assert_eq!(
                ours(libc::SYS_socketpair, [family as u64, libc::SOCK_DGRAM as u64]),
                refused(libc::EPERM),
                "socketpair {family}"
            );
        }
        assert_eq!(
            ours(libc::SYS_socketpair, [libc::AF_UNIX as u64, libc::SOCK_DGRAM as u64]),
            ALLOW
        );
        assert_eq!(
            ours(libc::SYS_socketpair, [libc::AF_INET as u64, libc::SOCK_STREAM as u64]),
            refused(libc::EPERM),
            "a pair is of the Unix family only"
        );
    }

    #[test]
    fn serving_filter_refuses_a_call_numbered_as_the_x32_ones_are() {
        // The x32 calls have the x86-64 architecture and bit 30 set in their number: none of the
        // list's numbers has it, so each, even of an allowed call, falls to the refusal.
        for nr in [libc::SYS_read, libc::SYS_openat, libc::SYS_socket, libc::SYS_clone] {
            assert_eq!(
                ours(nr | 0x4000_0000, [0; 2]),
                refused(libc::EPERM),
                "call {nr} as an x32 call"
            );
        }
    }

    #[test]
    fn serving_filter_lets_a_real_serving_part_make_the_calls_it_needs() {
        for nr in [
            libc::SYS_msync,
            libc::SYS_fadvise64,
            libc::SYS_signalfd4,
            libc::SYS_rt_sigtimedwait,
            libc::SYS_epoll_pwait2,
            libc::SYS_getcpu,
        ] {
            assert_eq!(ours(nr, [0; 2]), ALLOW, "call {nr}");
        }
        // Nothing in the serving part's root can run, so nothing is made to run.
        assert_eq!(ours(libc::SYS_execve, [0; 2]), refused(libc::EPERM));
        assert_eq!(ours(libc::SYS_execveat, [0; 2]), refused(libc::EPERM));
    }

    extern "C" fn nothing(_: libc::c_int) {}

    /// A signal (SIGUSR1, no restart of the call) sent to the calling thread every 50 ms until the
    /// guard drops.
    struct Pester(
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        Option<std::thread::JoinHandle<()>>,
    );

    fn pester() -> Pester {
        // SAFETY: a handler that does nothing, set without SA_RESTART, so a blocked call is
        // ended with EINTR.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = nothing as extern "C" fn(libc::c_int) as usize;
            assert_eq!(libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()), 0);
        }
        // SAFETY: pthread_self has no precondition.
        let target = unsafe { libc::pthread_self() };
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                // SAFETY: the target thread is the test's, which outlives this guard.
                unsafe { libc::pthread_kill(target, libc::SIGUSR1) };
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        Pester(stop, Some(thread))
    }

    impl Drop for Pester {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(thread) = self.1.take() {
                let _ = thread.join();
            }
        }
    }

    #[test]
    fn recv_fds_interrupted_again_and_again_still_ends_at_the_sockets_timeout() {
        let (a, _b) = socketpair().unwrap();
        let socket = std::os::unix::net::UnixDatagram::from(a);
        socket.set_read_timeout(Some(Duration::from_millis(600))).unwrap();
        let _pester = pester();
        let began = std::time::Instant::now();
        let mut buf = [0u8; 16];
        let got = recv_fds(socket.as_fd(), &mut buf, 0);
        assert_eq!(got.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        let waited = began.elapsed();
        assert!(
            waited >= Duration::from_millis(550) && waited < Duration::from_secs(5),
            "{waited:?}"
        );
    }

    #[test]
    fn recv_fds_interrupted_after_a_long_wait_goes_on_to_the_message() {
        // A receive interrupted over and over, with time left of the socket's timeout, goes on
        // waiting for it (3 s), and gets what is sent at 900 ms.
        let (a, b) = socketpair().unwrap();
        let socket = std::os::unix::net::UnixDatagram::from(a);
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(900));
            send_fds(b.as_fd(), b"late", &[]).unwrap();
        });
        let _pester = pester();
        let mut buf = [0u8; 16];
        let (n, fds) = recv_fds(socket.as_fd(), &mut buf, 0).unwrap();
        assert_eq!((&buf[..n], fds.len()), (&b"late"[..], 0));
        sender.join().unwrap();
    }

    #[test]
    fn forked_exit_wakes_the_waiter_without_reaping_the_child() {
        let _children = children();
        let me = match pidfd(std::process::id() as i32) {
            Ok(fd) => fd,
            Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::ENOSYS)) => return,
            Err(e) => panic!("{e}"),
        };
        assert!(!exit_ready(me.as_fd(), std::time::Instant::now()).unwrap());
        {
            let _pester = pester();
            let started = std::time::Instant::now();
            assert!(!exit_ready(me.as_fd(), started + Duration::from_millis(170)).unwrap());
            assert!(started.elapsed() >= Duration::from_millis(160));
        }
        let child = fork_start(|| b"finished".to_vec()).unwrap();
        let held = pidfd(child.pid()).unwrap();
        let ready = exit_ready(held.as_fd(), std::time::Instant::now() + Duration::from_secs(10));
        assert_eq!(child.collect(Duration::from_secs(10)).unwrap(), b"finished");
        assert!(ready.unwrap());
    }

    #[test]
    fn forked_collect_keeps_waiting_through_signals() {
        let _children = children();
        let child = fork_start(|| {
            std::thread::sleep(Duration::from_millis(170));
            b"finished".to_vec()
        })
        .unwrap();
        let _pester = pester();
        assert_eq!(child.collect(Duration::from_secs(10)).unwrap(), b"finished");
    }

    #[test]
    fn forked_brings_back_what_the_child_gave() {
        let _children = children();
        let got = fork_start(|| b"said it".to_vec())
            .unwrap()
            .collect(Duration::from_secs(30));
        assert_eq!(got.unwrap(), b"said it");
    }

    /// Puts back the signal mask this thread had, when dropped.
    struct Unblock(libc::sigset_t);

    impl Drop for Unblock {
        fn drop(&mut self) {
            // SAFETY: sets the mask of this thread only.
            unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
        }
    }

    /// Blocks SIGINT, SIGTERM and SIGCHLD on the calling thread, as the keeper's mask does
    /// (bit N-1 of SigBlk is signal N); the mask comes back when the guard drops.
    fn block_the_keepers_signals() -> Unblock {
        // SAFETY: sigset_t is plain data; sigemptyset and sigaddset fill it, and
        // pthread_sigmask changes only this thread's mask.
        unsafe {
            let (mut set, mut old) = (std::mem::zeroed::<libc::sigset_t>(), std::mem::zeroed());
            libc::sigemptyset(&mut set);
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGCHLD] {
                libc::sigaddset(&mut set, signal);
            }
            assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old), 0);
            Unblock(old)
        }
    }

    /// What a forked child's status says on `field` (`SigBlk`, `SigIgn`), with the mask blocked.
    fn forked_status(field: &'static str) -> Vec<u8> {
        let _children = children();
        let _blocked = block_the_keepers_signals();
        fork_start(move || {
            let key = format!("{field}:\t").into_bytes();
            std::fs::read("/proc/thread-self/status")
                .unwrap_or_default()
                .split(|&b| b == b'\n')
                .find_map(|line| line.strip_prefix(key.as_slice()))
                .unwrap_or(b"unread")
                .to_vec()
        })
        .unwrap()
        .collect(Duration::from_secs(30))
        .unwrap()
    }

    /// A container's process inherits the mask of the thread that forks it, and kithd's tokio
    /// threads keep the keeper's block: the child starts with nothing blocked.
    #[test]
    fn forked_child_has_no_signal_blocked() {
        assert_eq!(forked_status("SigBlk"), b"0000000000000000");
    }

    /// Rust's runtime ignores SIGPIPE in this process, an ignored signal stays ignored across
    /// clone and exec, and a pod's process would not hear it: bit 13 (0x1000) of SigIgn is clear.
    #[test]
    fn forked_child_does_not_ignore_sigpipe() {
        let ignored = u64::from_str_radix(std::str::from_utf8(&forked_status("SigIgn")).unwrap(), 16).unwrap();
        assert_eq!(ignored & (1 << (libc::SIGPIPE - 1)), 0, "SigIgn {ignored:#x}");
    }

    #[test]
    fn forked_cuts_an_answer_over_the_most() {
        let _children = children();
        let got = fork_start(|| vec![7; FORKED_MOST + 100])
            .unwrap()
            .collect(Duration::from_secs(30));
        assert_eq!(got.unwrap(), vec![7; FORKED_MOST]);
    }

    /// T-1466: a child that someone else reaped before `collect` is ECHILD, and `collect` says so at
    /// once, not at its deadline. The test waits on the exact pid, so no other test's child is touched.
    #[test]
    fn forked_collect_says_echild_when_the_child_was_reaped_before() {
        let _children = children();
        let child = fork_start(|| vec![1]).unwrap();
        let mut status = 0;
        // SAFETY: waitpid on this process's own child, the pid `fork_start` returned above.
        assert_eq!(unsafe { libc::waitpid(child.pid, &mut status, 0) }, child.pid);
        let started = std::time::Instant::now();
        let err = child.collect(Duration::from_secs(30)).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECHILD), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "waited {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn forked_gives_nothing_where_the_child_panicked() {
        let _children = children();
        let got = fork_start(|| panic!("no answer"))
            .unwrap()
            .collect(Duration::from_secs(30));
        assert!(got.unwrap().is_empty());
    }

    /// A process the child clones (as libcontainer's intermediate and init are) that panics
    /// says so on its fd 2 and ends with 101: it does not unwind into the child's frames and
    /// pass as the child (an empty answer, then `_exit(0)`).
    #[test]
    fn forked_clone_that_panics_says_so_and_ends_101() {
        let _children = children();
        let got = fork_start(|| {
            let mut ends = [0; 2];
            // SAFETY: pipe writes two descriptors into `ends`; fork in this one-thread child;
            // the grandchild puts the write end on its fd 2 and panics; waitpid on its own child.
            unsafe {
                assert_eq!(libc::pipe(ends.as_mut_ptr()), 0);
                let pid = libc::fork();
                if pid == 0 {
                    libc::dup2(ends[1], 2);
                    panic!("boom");
                }
                libc::close(ends[1]);
                let mut status = 0;
                libc::waitpid(pid, &mut status, 0);
                let mut said = File::from_raw_fd(ends[0]);
                let mut answer = vec![libc::WEXITSTATUS(status) as u8];
                std::io::Read::read_to_end(&mut said, &mut answer).unwrap();
                answer
            }
        })
        .unwrap()
        .collect(Duration::from_secs(30))
        .unwrap();
        let said = String::from_utf8_lossy(&got[1..]);
        assert_eq!(got[0], 101, "{said}");
        assert!(
            said.contains("kith: a process cloned in a forked helper panicked") && said.contains("boom"),
            "{said}"
        );
    }

    /// A child that does not end is killed and collected at the deadline, and says so.
    #[test]
    fn forked_kills_a_child_that_outlasts_the_deadline() {
        let _children = children();
        let forked = fork_start(|| {
            std::thread::sleep(Duration::from_secs(300));
            Vec::new()
        })
        .unwrap();
        let pid = forked.pid();
        let said = forked.collect(Duration::from_millis(200)).unwrap_err();
        assert!(said.to_string().contains("did not end"), "{said}");
        // Collected: there is no child of that number left to wait for.
        // SAFETY: waitpid on a number that is no child of this process, with no status wanted.
        assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) }, -1);
    }

    #[test]
    fn a_victim_is_held_only_while_its_parent_is_the_one_listed() {
        let _children = children();
        let me = std::process::id() as i32;
        // SAFETY: getppid takes nothing.
        let parent = unsafe { libc::getppid() };
        let mine = match Victim::pin(me, parent) {
            Ok(held) => held.expect("this process is its parent's child"),
            // (A sandbox that blocks pidfd_open: nothing here can be tried.)
            Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::ENOSYS)) => return,
            Err(e) => panic!("pidfd_open: {e}"),
        };
        drop(mine);
        // (A number whose parent is not the one it was listed under, as a reused one is: dropped.)
        assert!(Victim::pin(me, parent + 1).unwrap().is_none());
        assert!(Victim::pin(i32::MAX, parent).unwrap().is_none());
        // The signal goes by descriptor to the process it names.
        let mut sleeper = std::process::Command::new("sleep").arg("300").spawn().unwrap();
        Victim::pin(sleeper.id() as i32, me)
            .unwrap()
            .expect("the sleeper is this process's child")
            .kill();
        assert!(!sleeper.wait().unwrap().success());
    }

    #[test]
    fn a_process_no_descriptor_can_be_opened_for_is_an_error_not_a_kill_by_number() {
        let _children = children();
        let said = fork_start(|| {
            let me = std::process::id() as i32;
            // SAFETY: getppid takes nothing; setrlimit takes a limit and a pointer to its value.
            let parent = unsafe { libc::getppid() };
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: as above; the soft limit goes to 0 under the hard one it has.
            unsafe {
                libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
                limit.rlim_cur = 0;
                if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                    return b"the limit was not lowered".to_vec();
                }
            }
            match Victim::pin(me, parent) {
                Err(e) if e.raw_os_error() == Some(libc::EMFILE) => b"ok".to_vec(),
                Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::ENOSYS)) => b"ok".to_vec(),
                Err(e) => format!("{e}").into_bytes(),
                Ok(_) => b"a victim was made with no descriptor to hold it".to_vec(),
            }
        })
        .unwrap()
        .collect(Duration::from_secs(30))
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&said), "ok");
    }

    // (Taken by `reap_within`, the thing under test, not by `Child::wait`.)
    #[allow(clippy::zombie_processes)]
    #[test]
    fn a_child_that_will_not_die_is_given_up_on_within_the_limit() {
        let _children = children();
        // A child nobody signalled stands in for one stuck in the kernel: it will not end.
        let sleeper = std::process::Command::new("sleep").arg("300").spawn().unwrap();
        let pid = sleeper.id() as i32;
        let begun = std::time::Instant::now();
        assert!(!reap_within(pid, Duration::from_millis(100)));
        assert!(begun.elapsed() < Duration::from_secs(5), "the wait is bounded");
        // SAFETY: kill on this test's own child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        assert!(reap_within(pid, Duration::from_secs(10)));
        // (Taken already: gone, so true, not a wait for the limit.)
        assert!(reap_within(pid, Duration::from_millis(100)));
    }

    #[allow(clippy::zombie_processes)]
    #[test]
    fn a_stopped_process_shows_as_stopped_before_the_list_is_taken() {
        let _children = children();
        let sleeper = std::process::Command::new("sleep").arg("300").spawn().unwrap();
        let pid = sleeper.id() as i32;
        // SAFETY: kill on this test's own child.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        stopped_within(pid, Duration::from_secs(10));
        assert_eq!(stat_of(pid).map(|(state, _)| state), Some('T'));
        // SAFETY: kill on this test's own child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        assert!(reap_within(pid, Duration::from_secs(10)));
    }

    /// What the helper made (a tenant, an init) is the one that may hang, and it outlives the
    /// helper that is killed: at the deadline the whole tree under the child goes, not only it.
    #[test]
    fn forked_kills_what_the_child_started_too() {
        let _children = children();
        let note = std::env::temp_dir().join(format!("kith-dm-sys-grandchild-{}", std::process::id()));
        let _ = std::fs::remove_file(&note);
        let forked = fork_start({
            let note = note.clone();
            move || {
                // SAFETY: the child has one thread; the grandchild only waits for signals.
                let grandchild = unsafe { libc::fork() };
                if grandchild == 0 {
                    loop {
                        // SAFETY: pause takes nothing.
                        unsafe { libc::pause() };
                    }
                }
                let _ = std::fs::write(&note, grandchild.to_string());
                std::thread::sleep(Duration::from_secs(300));
                Vec::new()
            }
        })
        .unwrap();
        let until = std::time::Instant::now() + Duration::from_secs(10);
        let grandchild = loop {
            match std::fs::read_to_string(&note)
                .ok()
                .and_then(|text| text.parse::<i32>().ok())
            {
                Some(pid) => break pid,
                None if std::time::Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
                None => panic!("the child never started a process"),
            }
        };
        assert!(forked.collect(Duration::from_millis(300)).is_err());
        let _ = std::fs::remove_file(&note);
        // (Gone, or a zombie its new parent has yet to collect.)
        let dead = || {
            std::fs::read_to_string(format!("/proc/{grandchild}/stat")).map_or(true, |stat| {
                stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('Z'))
            })
        };
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !dead() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(dead(), "the process the child started outlived it");
    }

    /// A name or a value C cannot hold is refused before the environment is touched, and what
    /// is allowed replaces it whole; a process with other threads is refused outright.
    #[test]
    fn replace_environ_refuses_what_c_cannot_hold_and_leaves_the_environment() {
        let _children = children();
        let refused = replace_environ(&[("A".into(), "1".into())]).unwrap_err();
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::Unsupported,
            "this test process has threads"
        );
        // The environment as libc holds it: `std::env::vars` takes std's environment lock, which
        // another test's spawn may hold across its fork into this child (the stall this guards).
        fn environ_now() -> Vec<(String, String)> {
            let mut vars = Vec::new();
            // SAFETY: read in a forked child of one thread, where nothing writes it; each entry
            // is a NUL-ended `NAME=value` string, and the list ends in a null pointer.
            unsafe {
                let mut at = libc::environ;
                while !at.is_null() && !(*at).is_null() {
                    let entry = std::ffi::CStr::from_ptr(*at).to_string_lossy().into_owned();
                    vars.extend(entry.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())));
                    at = at.add(1);
                }
            }
            vars
        }
        let said = fork_start(|| {
            let before = environ_now();
            let bad = [("", "x"), ("A=B", "x"), ("A\0B", "x"), ("A", "x\0y")];
            for (key, value) in bad {
                // (A good pair first: the refusal is of the whole call, before any change.)
                let vars = [
                    ("GOOD".to_string(), "1".to_string()),
                    (key.to_string(), value.to_string()),
                ];
                if replace_environ(&vars).is_ok() || environ_now() != before {
                    return format!("{key:?}={value:?} was not refused whole").into_bytes();
                }
            }
            if replace_environ(&[("ONLY".into(), "1".into())]).is_err() {
                return b"a good environment was refused".to_vec();
            }
            let now = environ_now();
            if now != [("ONLY".to_string(), "1".to_string())] {
                return format!("{now:?}").into_bytes();
            }
            b"ok".to_vec()
        })
        .unwrap()
        .collect(Duration::from_secs(30))
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&said), "ok");
    }

    #[test]
    fn fb_var_screeninfo_is_160_bytes_with_the_channels_offsets_at_32_44_56() {
        assert_eq!(FB_VAR_SCREENINFO, 160, "struct fb_var_screeninfo");
        assert_eq!(
            FB_CHANNEL_OFFSETS,
            [32, 44, 56],
            "red, green and blue fb_bitfield.offset"
        );
        // A pixel of BGR: blue in the low byte, red at 16.
        let mut screen = vec![0u8; FB_VAR_SCREENINFO];
        for (at, offset) in FB_CHANNEL_OFFSETS.into_iter().zip([16u32, 8, 0]) {
            screen[at..at + 4].copy_from_slice(&offset.to_ne_bytes());
        }
        assert_eq!(fb_channels_of(&screen), [16, 8, 0]);
    }

    const PAGE: usize = 0x1000;
    fn relro(at: usize, size: usize) -> (u32, usize, usize) {
        (PT_GNU_RELRO, at, size)
    }
    fn load(at: usize, size: usize) -> (u32, usize, usize) {
        (PT_LOAD, at, size)
    }

    #[test]
    fn relro_ends_on_a_page() {
        let headers = [
            load(0, 0x1000),
            load(0x1000, 0x3000),
            relro(0x1000, 0x2000),
            load(0x4000, 0x800),
        ];
        assert_eq!(relro_ranges(headers.into_iter(), PAGE), [(0x1000, 0x3000)]);
    }

    /// lld: the part ends inside a page and its segment ends there too, with nothing in the rest.
    #[test]
    fn relro_ends_inside_a_page_with_nothing_else_in_it_rounds_up() {
        let headers = [load(0x1000, 0x1800), relro(0x1000, 0x1800), load(0x4000, 0x100)];
        assert_eq!(relro_ranges(headers.into_iter(), PAGE), [(0x1000, 0x3000)]);
    }

    /// The segment goes on past the part (written data after it): that page stays writable.
    #[test]
    fn relro_ends_inside_a_page_a_load_goes_on_in_rounds_down() {
        let headers = [load(0x1000, 0x3000), relro(0x1000, 0x1800)];
        assert_eq!(relro_ranges(headers.into_iter(), PAGE), [(0x1000, 0x2000)]);
        // Another segment that begins in the rest of the page is the same.
        let headers = [load(0x1000, 0x1800), load(0x2900, 0x100), relro(0x1000, 0x1800)];
        assert_eq!(relro_ranges(headers.into_iter(), PAGE), [(0x1000, 0x2000)]);
    }

    #[test]
    fn a_range_that_rounds_to_nothing_is_not_asked_for() {
        let headers = [load(0x1000, 0x3000), relro(0x1100, 0x200)];
        assert!(relro_ranges(headers.into_iter(), PAGE).is_empty());
    }

    #[test]
    fn a_header_near_the_top_of_the_address_space_gives_no_range_and_no_panic() {
        for headers in [
            [relro(usize::MAX - 0x100, 0x80)],
            [relro(usize::MAX - 0x100, 0x200)],
            [relro(usize::MAX, usize::MAX)],
        ] {
            assert!(relro_ranges(headers.into_iter(), PAGE).is_empty());
        }
        // A segment whose size wraps does not make the part shared, or panic.
        let headers = [load(usize::MAX - 1, usize::MAX), relro(0x1000, 0x1000)];
        assert_eq!(relro_ranges(headers.into_iter(), PAGE), [(0x1000, 0x2000)]);
    }

    #[test]
    fn a_relro_header_of_size_zero_gives_no_range() {
        let headers = [load(0x1000, 0x3000), relro(0x1000, 0)];
        assert!(relro_ranges(headers.into_iter(), PAGE).is_empty());
    }

    #[test]
    fn no_relro_header_no_range() {
        let headers = [load(0, 0x1000), load(0x1000, 0x1000), (7, 0x1000, 0x100)];
        assert!(relro_ranges(headers.into_iter(), PAGE).is_empty());
    }

    /// Only that the stub answers: this test program is built for glibc, where `seal_relro`
    /// does nothing (the loader did it). That the shipped musl programs are sealed is shown by
    /// `python3 ci/budgets.py`, against their /proc/PID/maps.
    #[test]
    fn sealing_a_running_test_program_answers() {
        assert!(seal_relro().is_ok());
    }

    /// The key's hex is written into the buffer the caller sized: no temporary String per
    /// byte, no regrowth (a regrown buffer leaves a copy of the key in freed memory).
    #[test]
    fn key_hex_writes_in_place_without_regrowth() {
        let mut told = String::with_capacity(8 + 2 * 4);
        told.push_str("aes-xts-");
        let at = told.as_ptr();
        key_hex(&mut told, &[0x00, 0x0f, 0xa5, 0xff]);
        assert_eq!(told, "aes-xts-000fa5ff");
        assert_eq!((told.capacity(), told.as_ptr()), (16, at));
    }

    /// The table's text takes its room whole, the key's 128 digits included: a room that
    /// left them out would grow, and the key's hex would be left in freed memory.
    #[test]
    fn key_hex_table_text_is_reserved_up_front() {
        let told = table_text("/dev/vda7", 0, &[0xa5; 64]);
        assert!(told.starts_with("aes-xts-plain64 a5a5") && told.ends_with(" 0 /dev/vda7 0"));
        assert_eq!(told.capacity(), 16 + 128 + 9 + 48);
    }

    #[test]
    fn wipe_zeroes_what_it_is_given() {
        let mut bytes = b"aes-xts-plain64 000fa5ff 0 /dev/vda7 0".to_vec();
        wipe(&mut bytes);
        assert!(bytes.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn crypt_requests_are_laid_out_as_the_kernel_reads_them() {
        let plain = request("kith-state", 0, None).unwrap();
        assert_eq!(plain.len(), 312);
        assert_eq!(plain[..4], 4u32.to_ne_bytes());
        assert_eq!(plain[12..20], [312u32.to_ne_bytes(), 312u32.to_ne_bytes()].concat()[..]);
        assert_eq!(&plain[48..59], b"kith-state\0");

        let load = request(
            "kith-state",
            SECURE,
            Some((2048, "crypt", "aes-xts-plain64 00ff 0 /dev/vda7 0")),
        )
        .unwrap();
        // One target, right after the header; the whole is a multiple of 8 and ends in zeros.
        assert_eq!(load[20..24], 1u32.to_ne_bytes());
        assert_eq!(load[28..32], (1u32 << 15).to_ne_bytes());
        assert_eq!(load[312 + 8..312 + 16], 2048u64.to_ne_bytes());
        assert_eq!(&load[312 + 24..312 + 30], b"crypt\0");
        assert!(load[352..].starts_with(b"aes-xts-plain64 00ff 0 /dev/vda7 0\0"));
        assert_eq!((load.len() % 8, load.len()), (0, 392));
        assert_eq!(load[12..16], 392u32.to_ne_bytes());

        assert!(request("", 0, None).is_err() && request("a/b", 0, None).is_err());
        assert!(request(&"n".repeat(128), 0, None).is_err());
        assert!(request("n", 0, Some((1, "a-kind-too-long-to-be-one", ""))).is_err());
    }

    /// Where device-mapper can be reached (as root, on Linux with dm-crypt): a mapping over
    /// a loop-free block device is the VM test's to show (ci/vm.sh --test crypt); here,
    /// that a request the kernel refuses comes back as its error and leaves nothing.
    #[test]
    fn crypt_refusals_are_errors() {
        if control().is_err() {
            return;
        }
        assert!(crypt("kith-dm-sys-test", Path::new("/dev/null/none"), 0, 8, &[0; 64]).is_err());
        assert!(remove("kith-dm-sys-test").is_err());
    }

    /// A program the kernel's checker refuses (it ends nowhere), and what is no program:
    /// errors, and nothing attached (a filter that holds is the VM test's to show:
    /// ci/vm.sh --test pods).
    #[test]
    fn filter_refusals_are_errors() {
        let Ok(here) = File::open("/sys/fs/cgroup") else {
            return;
        };
        assert!(device_filter(&here, &[]).is_err() && device_filter(&here, &[0; 7]).is_err());
        // r0 = 1, and no exit.
        assert!(device_filter(&here, &[0xb7, 0, 0, 0, 1, 0, 0, 0]).is_err());
    }

    /// That there is no program is said only where the kernel says so: what may not ask, or is no
    /// cgroup, is an error, for "none" would end the emptying of one that is there.
    #[test]
    fn connect_filters_of_what_cannot_be_asked_are_an_error_and_not_none() {
        let not_one = File::open("/proc").unwrap();
        for v4 in [true, false] {
            let said = connect_filters(&not_one, v4);
            assert!(said.is_err(), "{said:?}");
        }
    }

    /// Of what the verifier wrote: its last lines, said to be cut short where it filled
    /// the room, and nothing where it wrote nothing.
    #[test]
    fn the_verifier_says_why_in_its_last_lines() {
        let log = b"0: (b7) r0 = 1\n\n1: (95) exit\nR0 !read_ok\n\0\0junk";
        assert_eq!(
            verifier_said(log, false),
            ": the verifier: 0: (b7) r0 = 1 / 1: (95) exit / R0 !read_ok"
        );
        assert_eq!(
            verifier_said(b"a\nb\nc\nd\ne\nf\ng\n\0", true),
            ": the verifier: b / c / d / e / f / g (cut short)"
        );
        assert_eq!(verifier_said(b"\0\0\0", false), "");
        assert_eq!(verifier_said(b" \n\n", false), "");
    }

    /// What is no ext4 file system is not grown, and says so (a loop device and a real
    /// grow are the VM test's to show: ci/vm.sh --test share).
    #[test]
    fn grow_refusals_are_errors() {
        assert!(grow(Path::new("/proc"), 1 << 20).is_err());
        assert!(grow(Path::new("/nowhere/at/all"), 1).is_err());
    }

    /// A project's limits are asked for in whole KiB, rounded up, and in files, as hard
    /// limits on space and on files alone (no soft limit, no use, no time).
    #[test]
    fn project_limits_are_laid_out_as_the_kernel_reads_them() {
        let request = limit_request(64 << 20, 8192);
        assert_eq!(request[0..8], (64u64 << 10).to_ne_bytes());
        assert_eq!(request[8..24], [0; 16]);
        assert_eq!(request[24..32], 8192u64.to_ne_bytes());
        assert_eq!(request[32..64], [0; 32]);
        assert_eq!(request[64..68], 5u32.to_ne_bytes());
        assert_eq!(limit_request(1, 0)[0..8], 1u64.to_ne_bytes());
        assert_eq!(limit_request(0, 0)[0..8], 0u64.to_ne_bytes());
    }

    /// What keeps no projects says so: no limit is set or read there, and none is held.
    #[test]
    fn project_refusals_are_errors() {
        let (proc, nowhere) = (Path::new("/proc"), Path::new("/nowhere/at/all"));
        for on in [proc, nowhere] {
            assert!(!projects_held(on), "{on:?}");
            assert!(project(on).is_err() && set_project(on, 7, true).is_err(), "{on:?}");
            assert!(set_project_limit(on, 7, 1 << 20, 4096).is_err() && project_usage(on, 7).is_err());
        }
        // (Never through a link: what it points at is not the directory named.)
        let dir = std::env::temp_dir().join(format!("kith-project-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(".", dir.join("link")).unwrap();
        assert!(set_project(&dir.join("link"), 7, true).is_err() && project(&dir.join("link")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// On a file system that holds projects (as root: the VM test's, ci/vm.sh --test quota),
    /// a directory's project is set, its limit holds and its use is counted. Skipped by name
    /// where there is none.
    #[test]
    fn projects_hold_where_the_file_system_keeps_them() {
        let on = std::env::temp_dir();
        if !projects_held(&on) {
            eprintln!("projects_hold_where_the_file_system_keeps_them: skipped: {on:?} holds no projects");
            return;
        }
        let dir = on.join(format!("kith-project-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        set_project(&dir, 4243, false).unwrap();
        assert_eq!(project(&dir).unwrap(), (4243, false));
        set_project(&dir, 4242, true).unwrap();
        assert_eq!(project(&dir).unwrap(), (4242, true));
        set_project_limit(&dir, 4242, 1 << 20, 3).unwrap();
        assert_eq!(project_limit(&dir, 4242).unwrap(), (1 << 20, 3));
        std::fs::write(dir.join("some"), vec![1u8; 64 << 10]).unwrap();
        File::open(dir.join("some")).unwrap().sync_all().unwrap();
        let (bytes, files) = project_usage(&dir, 4242).unwrap();
        assert!(bytes >= 64 << 10 && files >= 2, "{bytes} {files}");
        assert!(std::fs::write(dir.join("more"), vec![1u8; 2 << 20]).is_err());
        // (The directory, and two files made: its three. No fourth is.)
        assert!(File::create(dir.join("fourth")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        set_project_limit(&on, 4242, 0, 0).unwrap();
    }

    /// A part of a directory whose path a container writes (a subPath): opened beneath it, each
    /// missing directory made, and refused where any step is a link, wherever it points, or
    /// `..`; what comes back is the part itself, open.
    #[test]
    fn subpath_beneath_makes_the_part_and_follows_no_link() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let dir = std::env::temp_dir().join(format!("kith-subpath-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a")).unwrap();
        std::fs::write(dir.join("a/file"), b"x").unwrap();
        symlink("/", dir.join("root")).unwrap();
        symlink("a", dir.join("inside")).unwrap();
        std::fs::create_dir(dir.join("a/real")).unwrap();
        symlink("/etc", dir.join("a/real/etc")).unwrap();
        let inode = |fd: &OwnedFd| {
            std::fs::metadata(format!("/proc/self/fd/{}", fd.as_raw_fd()))
                .unwrap()
                .ino()
        };
        let made = beneath(&dir, "a/b/c").unwrap();
        assert!(dir.join("a/b/c").is_dir());
        assert_eq!(inode(&made), std::fs::metadata(dir.join("a/b/c")).unwrap().ino());
        assert_eq!(
            inode(&beneath(&dir, "a/file").unwrap()),
            std::fs::metadata(dir.join("a/file")).unwrap().ino()
        );
        assert_eq!(
            inode(&beneath(&dir, "./a//b/").unwrap()),
            std::fs::metadata(dir.join("a/b")).unwrap().ino()
        );
        for refused in [
            "root",
            "root/etc",
            "inside",
            "inside/b",
            "a/real/etc",
            "a/real/etc/x",
            "..",
            "a/../a",
            "/a",
            "",
        ] {
            assert!(beneath(&dir, refused).is_err(), "{refused}");
        }
        // (Nothing was made through a link: no `x` under the host's /etc, none under `a`.)
        assert!(!Path::new("/etc/x").exists() && !dir.join("a/x").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A directory a step makes is its parent's mode (the walk's doc), not the mode less the umask: a
    /// container that is not root writes its subPath only if the parent it is under lets it.
    #[test]
    fn a_made_part_takes_its_parents_mode_whatever_the_umask() {
        // The umask is the process's: the test sets it in a child of its own (as encrypted.rs does).
        const CHILD: &str = "KITH_TEST_UMASK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let ran = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    concat!(
                        module_path!(),
                        "::a_made_part_takes_its_parents_mode_whatever_the_umask"
                    )
                    .split_once("::")
                    .unwrap()
                    .1,
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&ran.stdout);
            assert!(ran.status.success() && said.contains("1 passed"), "{said}");
            return;
        }
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        struct Umask(libc::mode_t);
        impl Drop for Umask {
            fn drop(&mut self) {
                // SAFETY: umask sets the process's mask, and has no pointers.
                unsafe { libc::umask(self.0) };
            }
        }
        let dir = std::env::temp_dir().join(format!("kith-subpath-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        // SAFETY: umask sets the process's mask, and has no pointers; `Umask` puts the old one back.
        let _umask = Umask(unsafe { libc::umask(0o022) });
        let made = beneath(&dir, "a/b").unwrap();
        let mode = |part: &str| std::fs::metadata(dir.join(part)).unwrap().mode() & 0o7777;
        assert_eq!((mode("a"), mode("a/b")), (0o1777, 0o1777));
        drop(made);
        drop(_umask);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A step whose name is found made meanwhile (EEXIST: a directory a container made) opens it as it is.
    /// The parent's mode is not put on it, as it is on a directory the step made (K-29 review).
    #[test]
    fn a_step_that_finds_its_name_made_keeps_that_directorys_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;
        let dir = std::env::temp_dir().join(format!("kith-eexist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("made")).unwrap();
        std::fs::set_permissions(dir.join("made"), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let at: OwnedFd = std::fs::File::open(&dir).unwrap().into();
        // SAFETY: fstat writes `parent`, which is its own; `at` is an open descriptor.
        let mut parent: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(at.as_raw_fd(), &mut parent) }, 0);
        let name = std::ffi::CString::new("made").unwrap();
        let opened = make_step(&at, &name, &parent, false).unwrap();
        let mode = std::fs::metadata(dir.join("made")).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o700, "a step that found its name made changed its mode");
        drop(opened);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A step found a file where it had made a directory (one planted in the gap): it is refused,
    /// and its owner is not changed to the parent's.
    #[test]
    fn a_planted_file_is_not_adopted_as_a_made_directory() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("kith-adopt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("planted"), b"x").unwrap();
        let owner = || {
            let meta = std::fs::metadata(dir.join("planted")).unwrap();
            (meta.uid(), meta.gid())
        };
        let before = owner();
        let at: OwnedFd = std::fs::File::open(&dir).unwrap().into();
        // SAFETY: a zeroed `stat` is a valid value; the test sets two of its fields.
        let mut parent: libc::stat = unsafe { std::mem::zeroed() };
        parent.st_uid = 4242;
        parent.st_gid = 4343;
        let err = adopt_made(&at, c"planted", &parent, true).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR), "{err}");
        assert_eq!(owner(), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A step whose name is there already, made in the gap after an open found nothing (a container
    /// writing the volume made it, mode 0700), is opened as it is: its owner and mode are its maker's,
    /// not the parent's.
    #[test]
    fn a_step_found_in_the_gap_keeps_the_owner_and_mode_its_maker_gave_it() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("kith-gap-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("step")).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        std::fs::set_permissions(dir.join("step"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let at: OwnedFd = std::fs::File::open(&dir).unwrap().into();
        // SAFETY: fstat writes `parent`, a zeroed `stat` of its own; `at` is an open descriptor.
        let mut parent: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(at.as_raw_fd(), &mut parent) }, 0);
        make_step(&at, c"step", &parent, true).unwrap();
        let mode = std::fs::metadata(dir.join("step")).unwrap().mode() & 0o7777;
        assert_eq!(
            mode,
            0o700,
            "the parent's mode {:o} was given to a step another made",
            parent.st_mode & 0o7777
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Ids that are not its own are mapped by root alone, and a mapped mount of nothing,
    /// or through what is no user namespace, is refused (a mapped mount that holds is the
    /// VM test's to show: ci/vm.sh --test share).
    #[test]
    fn mapped_mount_refusals_are_errors() {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;
        let _children = children();
        let no_users = File::open("/proc/self/stat").unwrap();
        let (nowhere, elsewhere) = (Path::new("/nowhere/at/all"), Path::new("/nowhere/else"));
        assert!(mount_mapped(nowhere, elsewhere, no_users.as_fd(), RDONLY).is_err());
        assert!(mount_mapped_fd(no_users.as_fd(), elsewhere, no_users.as_fd(), RDONLY).is_err());
        assert!(user_namespace(u32::MAX, 2).is_err() && user_namespace(1 << 16, 0).is_err());
        let root = std::fs::metadata("/proc/self").unwrap().uid() == 0;
        match user_namespace(7 << 16, 1 << 16) {
            Ok(users) => {
                assert!(root, "a user namespace of ids not its own, made by no root");
                let kind = std::fs::read_link(format!("/proc/self/fd/{}", users.as_raw_fd())).unwrap();
                assert!(kind.to_string_lossy().starts_with("user:["), "{kind:?}");
                // (Of a mount this process has not got, and none is made.)
                assert!(mount_mapped(nowhere, elsewhere, users.as_fd(), NOSUID | NODEV).is_err());
            }
            Err(e) => assert!(!root, "root made no user namespace: {e}"),
        }
        // Its helper is collected when it returns, made or refused: no child of this
        // process is left that has ended. (The other tests here with a child hold CHILDREN.)
        // SAFETY: waitid that looks (WNOWAIT) at any child, writing to `info`, which is its own.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let looked = unsafe {
            libc::waitid(
                libc::P_ALL,
                0,
                &raw mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        // SAFETY: waitid filled `info` (or left it zeroed: no child has ended).
        assert!(
            looked != 0 || unsafe { info.si_pid() } == 0,
            "a child was left uncollected"
        );
    }

    fn timeout(end: &OwnedFd, option: libc::c_int, millis: i64) {
        let at = libc::timeval {
            tv_sec: millis / 1000,
            tv_usec: (millis % 1000) * 1000,
        };
        // SAFETY: the option reads one timeval.
        let set = unsafe {
            libc::setsockopt(
                end.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const at).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0);
    }

    #[test]
    fn a_message_and_a_descriptor_cross_a_socketpair() {
        let (a, b) = socketpair().unwrap();
        let file = tempfile_with(b"through the socket");
        send_fds(a.as_fd(), b"hello", &[file.as_fd()]).unwrap();
        let mut buf = [0u8; 64];
        let (n, fds) = recv_fds(b.as_fd(), &mut buf, 4).unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(fds.len(), 1);
        let mut copy = File::from(fds.into_iter().next().unwrap());
        let mut text = String::new();
        std::io::Read::read_to_string(&mut copy, &mut text).unwrap();
        assert_eq!(text, "through the socket");
    }

    #[test]
    fn a_big_message_crosses_whole_and_a_short_buffer_refuses_it() {
        let (a, b) = socketpair().unwrap();
        let big = vec![7u8; 256 * 1024];
        send_fds(a.as_fd(), &big, &[]).unwrap();
        let mut buf = vec![0u8; 256 * 1024];
        let (n, fds) = recv_fds(b.as_fd(), &mut buf, 0).unwrap();
        assert_eq!((n, fds.len()), (big.len(), 0));
        send_fds(a.as_fd(), &big, &[]).unwrap();
        let mut small = [0u8; 16];
        let refused = recv_fds(b.as_fd(), &mut small, 0).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn more_descriptors_than_the_room_are_refused_and_closed() {
        let (a, b) = socketpair().unwrap();
        let file = tempfile_with(b"x");
        send_fds(a.as_fd(), b"two", &[file.as_fd(), file.as_fd()]).unwrap();
        let mut buf = [0u8; 8];
        let refused = recv_fds(b.as_fd(), &mut buf, 1).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
        assert!(send_fds(a.as_fd(), b"", &vec![file.as_fd(); MOST_FDS + 1]).is_err());
    }

    #[test]
    fn a_closed_end_reads_as_end_of_file_and_a_quiet_one_times_out() {
        let (a, b) = socketpair().unwrap();
        timeout(&b, libc::SO_RCVTIMEO, 50);
        let mut buf = [0u8; 8];
        let quiet = recv_fds(b.as_fd(), &mut buf, 0).unwrap_err();
        assert_eq!(quiet.kind(), std::io::ErrorKind::WouldBlock);
        drop(a);
        // (Another test's fork may hold a copy of the closed end for a moment: wait it out.)
        let end = (0..40).find_map(|_| match recv_fds(b.as_fd(), &mut buf, 0) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
            done => Some(done),
        });
        assert_eq!(end.expect("an end of file").unwrap().0, 0);
    }

    #[test]
    fn a_full_socket_times_out_a_sender() {
        let (a, _b) = socketpair().unwrap();
        timeout(&a, libc::SO_SNDTIMEO, 50);
        let chunk = vec![0u8; 64 * 1024];
        let stuck = (0..10_000).find_map(|_| send_fds(a.as_fd(), &chunk, &[]).err());
        assert_eq!(
            stuck.expect("a socket that never fills").kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn the_privilege_wrappers_keep_what_the_thread_has() {
        // Own thread: capset and no_new_privs are per thread, and setresuid to what is already
        // ours changes nothing.
        std::thread::spawn(|| {
            let [effective, permitted, inheritable] = capget().unwrap();
            assert_eq!(effective & !permitted, 0);
            capset([effective, permitted, inheritable]).unwrap();
            let uid = unsafe { libc::getuid() };
            setresuid(None, None, None).unwrap();
            setresuid(Some(uid), Some(uid), Some(uid)).unwrap();
            no_new_privs().unwrap();
            no_new_privs().unwrap();
            // Raising a capability the thread lacks is refused.
            if permitted != u64::MAX {
                assert!(capset([effective, u64::MAX, inheritable]).is_err());
            }
        })
        .join()
        .unwrap();
    }

    fn tempfile_with(bytes: &[u8]) -> File {
        let path = std::env::temp_dir().join(format!(
            "kith-dm-sys-fd-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, bytes).unwrap();
        let file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }
}
