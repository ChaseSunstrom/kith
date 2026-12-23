//! The state's partition and its mapping (dm-crypt) as devices: opened, read past the page cache, told
//! apart, closed.

use super::*;

/// A device that the kernel has just made, opened: its name takes a moment to be there.
pub(crate) fn opened(device: &Path) -> std::io::Result<File> {
    for _ in 0..100 {
        match File::options().read(true).write(true).open(device) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::thread::sleep(Duration::from_millis(20)),
            opened => return opened,
        }
    }
    File::options().read(true).write(true).open(device)
}

/// Close the mapping `name` once what had it open is done: the kernel holds it for a moment
/// after, at times.
pub(crate) fn unmap(name: &str) -> std::io::Result<()> {
    let mut removed = kith_dm_sys::remove(name);
    for _ in 0..50 {
        if removed.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
        removed = kith_dm_sys::remove(name);
    }
    removed
}

/// `disk`, with what the kernel holds in memory of the record `at` this place let go:
/// what is read next is what the disk gives back, not what was just written to it.
/// (After a sync: only then is nothing of it waiting to be written, and so nothing
/// kept. The kernel lets whole pages go: the pages the record lies in, to their ends.)
pub(super) fn from_disk(disk: &File, at: u64) -> &File {
    let gone = nix::fcntl::PosixFadviseAdvice::POSIX_FADV_DONTNEED;
    let (first, end) = (at & !4095, (at + 2 * ROOM as u64 + 4095) & !4095);
    let fd = std::os::fd::AsRawFd::as_raw_fd(disk);
    let _ = nix::fcntl::posix_fadvise(fd, first as i64, (end - first) as i64, gone);
    disk
}

/// Whether `path` holds an ext4 at its start (the magic is at byte 1080).
pub(super) fn ext4_at(path: &Path) -> bool {
    let mut magic = [0; 2];
    File::open(path)
        .and_then(|file| file.read_exact_at(&mut magic, 1080))
        .is_ok_and(|()| magic == [0x53, 0xef])
}

/// Whether the state on `device` is a plain file system while `mapped` (the same under the
/// record's key) is not one: a lock record written for an encryption whose marker never was.
pub(super) fn plain_under_a_record(device: &Path, mapped: &Path) -> bool {
    ext4_at(device) && !ext4_at(mapped)
}
