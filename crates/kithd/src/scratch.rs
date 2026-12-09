//! A test's own directory in the temp dir, removed when its guard drops (also when the test
//! panics: unwinding drops it). Tests that made `temp_dir().join(..)` by hand left one per
//! test per run, 25,000 in five days.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// An empty directory, `<temp dir>/<prefix>-<pid>-<n>`, removed with this value.
/// Keep it in the test's scope: a task that outlives it writes into a directory that is gone.
pub struct Scratch(PathBuf);

static NEXT: AtomicU64 = AtomicU64::new(0);

impl Scratch {
    pub fn new(prefix: &str) -> Scratch {
        // create_dir, not create_dir_all, and no remove first: a name another local user took (a
        // symlink in a shared temp dir) fails with AlreadyExists, never followed, and the next
        // number is tried. ponytail: a counter, not a random suffix; 100 tries bound the walk.
        for _ in 0..100 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
            match std::fs::create_dir(&dir) {
                Ok(()) => return Scratch(dir),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot make {dir:?}: {e}"),
            }
        }
        panic!("no free {prefix} name in the temp dir");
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
    fn scratch_guard_skips_a_name_already_taken_in_the_temp_dir() {
        // The name the next guard would take, held by a file (a planted symlink would do the same).
        let n = super::NEXT.load(std::sync::atomic::Ordering::Relaxed);
        let taken = std::env::temp_dir().join(format!("kithd-scratch-taken-{}-{n}", std::process::id()));
        std::fs::write(&taken, b"x").unwrap();
        let guard = Scratch::new("kithd-scratch-taken");
        assert_ne!(guard.to_path_buf(), taken);
        assert!(guard.is_dir());
        assert!(taken.is_file(), "the taken name was replaced");
        std::fs::remove_file(&taken).unwrap();
    }

    #[test]
    fn scratch_guard_hands_out_a_dir_of_its_own_each_time() {
        let (a, b) = (Scratch::new("kithd-scratch-same"), Scratch::new("kithd-scratch-same"));
        assert_ne!(a.to_path_buf(), b.to_path_buf());
    }
}
