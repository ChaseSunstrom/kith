//! When a kithd just started can be asked (`#[path = "common/serves.rs"] mod serves;`).

use std::os::fd::AsRawFd;
use std::path::Path;

/// Whether the kithd whose folder is `dir` takes a connection on its socket. (The socket's file is there a
/// moment before: it is made first and listened on then, and who asks in between is told that nobody serves.
/// Through an fd of the folder, for the path of a Unix socket holds 107 bytes and a worktree's is longer.)
pub fn serves(dir: &Path) -> bool {
    let Ok(folder) = std::fs::File::open(dir) else {
        return false;
    };
    let path = format!("/proc/self/fd/{}/kithd.sock", folder.as_raw_fd());
    std::os::unix::net::UnixStream::connect(path).is_ok()
}
