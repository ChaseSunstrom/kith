//! What the verbs `kith node key add` and `remove` share (docs/adr-fido2.md section 4): a
//! config partition as a file, and keys plugged in as a finder hands them out.

use super::touch_fixture::*;
use crate::crypt::*;
use crate::fido2_test::auth::Key;

/// A disk file holding `record` where the config partition does, and its path.
pub fn disk(name: &str, record: &Record) -> (crate::scratch::Scratch, PathBuf) {
    let dir = crate::scratch::Scratch::new("kith-key");
    let path = dir.join(name);
    std::fs::write(&path, vec![0; AT as usize + 2 * ROOM]).unwrap();
    let file = File::options().read(true).write(true).open(&path).unwrap();
    record.write(&file, AT).unwrap();
    (dir, path)
}

/// Every key of `keys` handed out at the first look, as keys already plugged in are.
pub fn plugged(keys: Vec<Key>) -> Finder {
    let mut slot = Some(keys);
    Box::new(move |_| {
        let keys = slot.take().unwrap_or_default();
        let keys = keys.into_iter().enumerate();
        keys.map(|(n, key)| (format!("hidraw{n}"), Box::new(key) as SecurityKey))
            .collect()
    })
}

pub fn key_n(seed: u8) -> Key {
    let mut key = Key::new();
    key.seed = seed;
    key
}

/// A node that holds no fido2 keys, whose recovery key was shown.
pub fn bare() -> Record {
    Record {
        seen: true,
        fido2: Vec::new(),
        ..enrolled().0
    }
}

pub fn stop() -> std::sync::atomic::AtomicBool {
    std::sync::atomic::AtomicBool::new(false)
}

pub const WAIT: Duration = Duration::from_millis(300);
