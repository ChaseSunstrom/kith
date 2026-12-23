//! A folder in memory for each kithd of a test (`#[path = "common/memory.rs"] mod memory;`).
//!
//! A kithd that is not root keeps its pods' Secrets and certificates in `$XDG_RUNTIME_DIR/kith`, one folder
//! for all kithds of a user, and each takes away there what no pod of its own has. Tests side by side took
//! each other's: a pod waited a minute for the next certificate, or ran without its files.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};

/// The environment (for `Command::envs`) of the kithd whose folder is `dir`: the same each time it is
/// started. None where this user has no such folder in memory. (It stays after the test, with what a kithd
/// that was killed left in it: one folder for each kithd the tests have, until the user logs out.)
pub fn own(dir: &Path) -> Option<(&'static str, PathBuf)> {
    let base = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    let mut hash = DefaultHasher::new();
    dir.hash(&mut hash);
    let own = base.join("kith-test").join(format!("{:x}", hash.finish()));
    std::fs::create_dir_all(&own).ok()?;
    Some(("XDG_RUNTIME_DIR", own))
}
