//! A test's own directory in the temp dir, removed when its guard drops (also when the test
//! panics: unwinding drops it). Tests that made `temp_dir().join(..)` by hand left one per
//! test per run, 25,000 in five days.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// An empty directory, `<temp dir>/<prefix>-<pid>-<n>`, removed with this value.
/// Keep it in the test's scope: a task that outlives it writes into a directory that is gone.
#[derive(Debug)]
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(prefix: &str) -> Scratch {
        Self::in_dir(&std::env::temp_dir(), prefix)
    }

    /// A state directory whose name matches what the kernel reports for mounts.
    pub fn canonical(prefix: &str) -> Scratch {
        let mut dir = Self::new(prefix);
        dir.0 = dir.0.canonicalize().unwrap();
        dir
    }

    /// A directory in `/tmp` itself, whatever `TMPDIR` is. A unix socket's path is at most 107 bytes,
    /// and a long temp dir leaves no room for a socket made under one (the migration socket of a
    /// replica, in the hop tests).
    pub fn short(prefix: &str) -> Scratch {
        Self::in_dir(Path::new("/tmp"), prefix)
    }

    fn in_dir(base: &Path, prefix: &str) -> Scratch {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..100 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("{prefix}-{}-{n}", std::process::id()));
            if let Some(guard) = Self::create(dir) {
                return guard;
            }
        }
        panic!("no free scratch directory for {prefix}");
    }

    // Only the creator owns cleanup. Another test run can have used the same pid.
    fn create(dir: PathBuf) -> Option<Self> {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => Some(Scratch(dir)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => None,
            Err(e) => panic!("cannot create {dir:?}: {e}"),
        }
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::Scratch;

    #[test]
    fn scratch_guard_removes_its_dir_on_drop() {
        let guard = Scratch::new("kithd-scratch-drop");
        let dir = guard.to_path_buf();
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("a/b/c"), b"x").unwrap();
        assert!(dir.is_dir());
        drop(guard);
        assert!(!dir.exists());
    }

    #[test]
    fn scratch_guard_removes_its_dir_when_the_test_panics() {
        let seen = std::sync::Mutex::new(None);
        let result = std::panic::catch_unwind(|| {
            let guard = Scratch::new("kithd-scratch-panic");
            *seen.lock().unwrap() = Some(guard.to_path_buf());
            std::fs::write(guard.join("f"), b"x").unwrap();
            panic!("the test failed");
        });
        assert!(result.is_err());
        let dir = seen.lock().unwrap().take().unwrap();
        assert!(!dir.exists(), "{dir:?} was left behind");
    }

    #[test]
    fn scratch_guard_leaves_an_existing_directory_to_its_owner() {
        let owner = Scratch::new("kithd-scratch-existing");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(owner.metadata().unwrap().permissions().mode() & 0o077, 0);
        let marker = owner.join("kept");
        std::fs::write(&marker, b"original").unwrap();
        assert!(
            Scratch::create(owner.to_path_buf()).is_none(),
            "reused a taken directory"
        );
        assert_eq!(std::fs::read(marker).unwrap(), b"original");
    }

    #[test]
    fn scratch_guard_hands_out_a_dir_of_its_own_each_time() {
        let (a, b) = (Scratch::new("kithd-scratch-same"), Scratch::new("kithd-scratch-same"));
        assert_ne!(a.to_path_buf(), b.to_path_buf());
    }
}
