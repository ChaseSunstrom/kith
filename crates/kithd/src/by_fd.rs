//! Files by descriptor: what the root part does in a directory somebody else writes in (the serving
//! part's own files, `--split`; a replica's, which its container may have mounted). A path is looked
//! up again at each call, and between two of them the other may have put a link where a directory was;
//! an open directory stays the one it is.
//!
//! WHO CALLS IT: `split.rs`, which gives the serving part its files and takes them back, and
//! `files.rs`, which writes a Config's or a Secret's.
//!
//! Each step is one name in an open directory, and a link with that name is itself: never followed.
use nix::fcntl::{AtFlags, OFlag};
use nix::unistd::{Gid, Uid};
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The directory at `path`, whose way there is root's alone.
pub fn open(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_PATH | OFlag::O_DIRECTORY).bits())
        .open(path)
}

/// `name` is one step in a directory, and not a way out of it.
fn one(name: &OsStr) -> io::Result<()> {
    let bytes = name.as_bytes();
    match bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        true => Err(io::Error::other(format!("{name:?} is not one name"))),
        false => Ok(()),
    }
}

fn opened(dir: &File, name: &OsStr, flags: OFlag, mode: u32) -> io::Result<File> {
    one(name)?;
    let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
    let flags = (flags | OFlag::O_NOFOLLOW).bits();
    kith_dm_sys::opened_beneath(dir.as_fd(), &name, flags, mode).map(File::from)
}

/// What has the name `name` in `dir`, whatever it is: a link is itself. To be asked what it is, given
/// to another, or gone on from; not to be read.
pub fn at(dir: &File, name: impl AsRef<OsStr>) -> io::Result<File> {
    opened(dir, name.as_ref(), OFlag::O_PATH, 0)
}

/// The directory `name` in `dir`; an error for anything else, a link to one too.
pub fn dir(dir: &File, name: impl AsRef<OsStr>) -> io::Result<File> {
    opened(dir, name.as_ref(), OFlag::O_PATH | OFlag::O_DIRECTORY, 0)
}

/// A new file `name` in `dir`, to write: what has the name already is an error.
pub fn new(dir: &File, name: impl AsRef<OsStr>, mode: u32) -> io::Result<File> {
    opened(
        dir,
        name.as_ref(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
        mode,
    )
}

/// A path to `name` in `dir` for a call that does not follow its last step (a rename, a removal, a
/// directory or a link made): the way to it is the open directory.
pub fn within(dir: &File, name: impl AsRef<OsStr>) -> io::Result<PathBuf> {
    one(name.as_ref())?;
    Ok(itself(dir).join(name.as_ref()))
}

/// The open file as a path of this process's own: the kernel's link to it, which no name leads.
fn itself(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// The names in `dir`.
pub fn names(dir: &File) -> io::Result<Vec<OsString>> {
    std::fs::read_dir(itself(dir))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect()
}

/// The directory `name` in `dir`, made if there is none.
pub fn made(dir: &File, name: impl AsRef<OsStr>) -> io::Result<File> {
    let name = name.as_ref();
    match std::fs::create_dir(within(dir, name)?) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    self::dir(dir, name)
}

/// The mode of what is open, which is no link.
pub fn mode(file: &File, mode: u32) -> io::Result<()> {
    std::fs::set_permissions(itself(file), std::fs::Permissions::from_mode(mode))
}

/// The user and the group of what is open, each where it is given: a link's own too.
pub fn own(file: &File, user: Option<u32>, group: Option<u32>) -> io::Result<()> {
    let (user, group) = (user.map(Uid::from_raw), group.map(Gid::from_raw));
    let itself = AtFlags::AT_EMPTY_PATH;
    Ok(nix::unistd::fchownat(Some(file.as_raw_fd()), "", user, group, itself)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn a_link_is_never_followed_and_an_open_directory_stays_the_one_it_is() {
        let base = crate::scratch::Scratch::new("kithd-by-fd");
        for sub in ["a/b", "out"] {
            std::fs::create_dir_all(base.join(sub)).unwrap();
        }
        let a = open(&base.join("a")).unwrap();
        symlink("../out", base.join("a/link")).unwrap();
        assert!(at(&a, "link").unwrap().metadata().unwrap().is_symlink());
        assert!(dir(&a, "link").is_err() && made(&a, "link").is_err());
        assert!(new(&a, "link", 0o600).is_err());
        for bad in ["", ".", "..", "b/c", "/etc"] {
            assert!(at(&a, bad).is_err() && within(&a, bad).is_err(), "{bad:?}");
        }
        // The directory renamed and a link put in its place: what is open is still the directory.
        let b = dir(&a, "b").unwrap();
        std::fs::rename(base.join("a/b"), base.join("a/moved")).unwrap();
        symlink("../out", base.join("a/b")).unwrap();
        drop(new(&b, "file", 0o640).unwrap());
        mode(&b, 0o711).unwrap();
        own(&b, None, None).unwrap();
        made(&b, "sub").unwrap();
        assert_eq!(std::fs::metadata(base.join("a/moved")).unwrap().mode() & 0o777, 0o711);
        let mut within = names(&b).unwrap();
        within.sort();
        assert_eq!(within, ["file", "sub"]);
        assert_eq!(std::fs::read_dir(base.join("out")).unwrap().count(), 0);
    }
}
