//! What the kith-cli test files share.

use std::path::{Path, PathBuf};

/// A fresh empty directory short enough to hold a Unix socket (`kithd.sock` under it stays under
/// the 107 bytes `sun_path` takes): under the temp dir, or /tmp when that is long (a lane's or a
/// merge train's is), as kithd's run dir does. The caller removes it.
pub fn short_dir(tag: &str, name: &str) -> PathBuf {
    let leaf = format!("{tag}-{}-{name}", std::process::id());
    let mut dir = std::env::temp_dir().join(&leaf);
    if dir.join("kithd.sock").as_os_str().len() > 107 {
        dir = Path::new("/tmp").join(&leaf);
    }
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
