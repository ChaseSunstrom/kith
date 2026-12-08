//! What the kith-cli test files share.

use std::path::{Path, PathBuf};

/// A fresh empty directory short enough to hold a Unix socket (`kithd.sock` under it stays under
/// the 107 bytes `sun_path` takes): under the temp dir, or /tmp when that is long (a lane's or a
/// merge train's is), as kithd's run dir does. Only `Sandbox::short` calls it, and removes it.
fn short_dir(name: &str) -> PathBuf {
    let leaf = format!("kt-{}-{name}", std::process::id());
    let mut dir = std::env::temp_dir().join(&leaf);
    if dir.join("kithd.sock").as_os_str().len() > 107 {
        dir = Path::new("/tmp").join(&leaf);
    }
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A scratch directory for one test. The second field says it is a short one made for a socket,
/// removed when dropped. Each test file adds its own `kith` runner in an `impl Sandbox`.
pub struct Sandbox(PathBuf, bool);

impl Sandbox {
    pub fn new(name: &str) -> Sandbox {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Sandbox(dir, false)
    }

    /// A sandbox under the temp dir, not CARGO_TARGET_TMPDIR (a merge train's is long): a path
    /// that is to hold a Unix socket must stay under the 107 bytes `sun_path` takes.
    pub fn short(name: &str) -> Sandbox {
        Sandbox(short_dir(name), true)
    }

    /// The directory (the fields stay private: `Drop` removes a short one).
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if self.1 {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
