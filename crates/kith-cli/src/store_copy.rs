//! The server never sees the recipient's private key or the local filename.
use crate::{Backend, fail, raw, signing};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub fn backup(backend: Backend, node: &str, recipient: &str, output: &Path) -> Result<(), String> {
    let Backend::Daemon(kithd) = backend.typed() else {
        return fail("store backup needs a running voter");
    };
    kith_api::check_name(node).or_else(fail)?;
    if recipient.len() != 64 || !recipient.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fail("use the public recipient key printed by kithd store-key");
    }
    if output.try_exists().or_else(fail)? {
        return fail("backup destination already exists");
    }
    let path = format!("/v1/store/backup/{node}");
    let body = serde_json::to_vec(recipient).or_else(fail)?;
    let response = raw(&kithd, "POST", &path, &body)?;
    let Some((line, bytes)) = response.split_at_checked(65) else {
        return fail("incomplete backup response");
    };
    let digest = signing::sha256(bytes);
    if !(48..=kith_api::STORE_COPY_LIMIT).contains(&bytes.len())
        || line[64] != b'\n'
        || &line[..64] != digest.as_bytes()
    {
        return fail("invalid store backup length or SHA-256");
    }
    let _signals = save(output, |file| file.write_all(bytes))?;
    let _ = writeln!(
        std::io::stderr(),
        "Saved {} encrypted bytes from {node}. Keep this SHA-256 separately.",
        bytes.len()
    );
    writeln!(std::io::stdout(), "{digest}").or_else(fail)
}

// The backup command is single threaded. Delay termination only for the
// local commit, through printing the digest or removing a partial file.
struct Signals(SigSet);

impl Drop for Signals {
    fn drop(&mut self) {
        let _ = self.0.thread_set_mask();
    }
}

/// Keep a short write out of the requested path. The early destination
/// check saves a download, but the rename must also exclude racing writers.
fn save(output: &Path, write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>) -> Result<Signals, String> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    let temp = output.with_file_name(format!(".kith-{}.tmp", signing::nonce()?));
    let mut defer = SigSet::empty();
    for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
        defer.add(signal);
    }
    let signals = Signals(
        defer
            .thread_swap_mask(SigmaskHow::SIG_BLOCK)
            .map_err(|e| format!("protecting a temporary backup: {e}"))?,
    );
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|e| format!("creating a temporary backup: {e}"))?;
    let publish = write(&mut file)
        .and_then(|()| file.sync_all())
        .and_then(|()| renameat_with(CWD, &temp, CWD, output, RenameFlags::NOREPLACE).map_err(Into::into));
    if let Err(e) = publish {
        let _ = std::fs::remove_file(&temp);
        return fail(format!("saving {}: {e}", output.display()));
    }
    kith_api::sync_parent(output).map_err(|e| format!("syncing the directory of {}: {e}", output.display()))?;
    Ok(signals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_file_appears_only_when_complete_and_never_replaces_another_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(signing::nonce().unwrap());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("copy");
        assert!(
            save(&path, |f| {
                f.write_all(b"partial")?;
                assert!(!path.exists());
                Err(std::io::Error::other("short write"))
            })
            .is_err()
        );
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
        save(&path, |f| {
            assert!(!path.exists());
            f.write_all(b"complete")
        })
        .unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(save(&path, |f| f.write_all(b"second")).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"complete");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn backup_interrupt_never_leaves_a_partial_file() {
        use nix::sys::signal::raise;
        use std::os::unix::process::ExitStatusExt;
        const CHILD: &str = "KITH_TEST_SAVE_SIGNAL";
        if let Ok(name) = std::env::var(CHILD) {
            SigSet::empty().thread_set_mask().unwrap();
            let signal: Signal = name.parse().unwrap();
            let _ = save(Path::new("copy"), |file| {
                file.write_all(b"partial")?;
                raise(signal).unwrap();
                Err(std::io::Error::other("short write"))
            });
            panic!("pending signal was lost");
        }
        for signal in [Signal::SIGHUP, Signal::SIGINT, Signal::SIGTERM] {
            let dir = std::env::temp_dir().join(signing::nonce().unwrap());
            std::fs::create_dir(&dir).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "store_copy::tests::backup_interrupt_never_leaves_a_partial_file",
                ])
                .current_dir(&dir)
                .env(CHILD, signal.as_str())
                .output()
                .unwrap()
                .status;
            let empty = std::fs::read_dir(&dir).unwrap().next().is_none();
            std::fs::remove_dir_all(dir).unwrap();
            assert_eq!(status.signal(), Some(signal as i32));
            assert!(empty, "temporary file left after {signal}");
        }
    }
}
