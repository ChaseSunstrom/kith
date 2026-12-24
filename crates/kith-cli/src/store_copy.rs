//! The server never sees the recipient's private key or the local filename.
use crate::{Backend, Kithd, Route, fail, raw, request, signing, signing_status};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub fn backup(backend: Backend, node: &str, recipient: &str, output: &Path) -> Result<(), String> {
    let Backend::Daemon(kithd) = backend.typed() else {
        return fail("store backup needs a running voter");
    };
    kith_api::check_name(node).or_else(fail)?;
    check(recipient, output)?;
    fetch(&kithd, &format!("/v1/store/backup/{node}"), node, recipient, output).map(drop)
}

/// `kith ca backup`: the same for the cluster's CA, of the node that holds it. Which one that is, the Nodes say;
/// `node` names it where they cannot be listed.
pub fn ca_backup(backend: Backend, node: Option<String>, recipient: &str, output: &Path) -> Result<(), String> {
    let Backend::Daemon(kithd) = backend.typed() else {
        return fail("the CA is kithd's: leave out --store");
    };
    check(recipient, output)?;
    let node = match node {
        Some(node) => node,
        None => {
            let nodes: Vec<serde_json::Value> = request(&kithd, "GET", "/v1/resources?kind=Node", b"")
                .map_err(|e| format!("{e}\n(note: --node NAME names the node that holds the CA)"))?;
            let holder = nodes.iter().find(|node| node["status"]["ca"] == true);
            let holder = holder.and_then(|node| node["metadata"]["name"].as_str());
            match holder {
                Some(name) => name.to_string(),
                None => return fail("no Node says that it holds the CA: name it with --node"),
            }
        }
    };
    kith_api::check_name(&node).or_else(fail)?;
    // (Not from the copy, and over TLS not from the node either: one that was taken can seal a CA of its own making,
    // and the owner would learn of it on the day he needs the copy.)
    let status = signing_status(&kithd)?;
    let Some(cluster) = status["clusterId"]
        .as_str()
        .filter(|id| id.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return fail("kithd gave no cluster id to check the copy by: update kithd");
    };
    let digest = fetch(&kithd, &format!("/v1/ca/backup/{node}"), &node, recipient, output)?;
    let source = match &kithd.route {
        Route::Node { .. } => "by the ca.crt of your identity",
        Route::Socket(_) => "by the word of the kithd here; the SHA-256 of the ca.crt you keep says it for sure",
    };
    let _ = writeln!(
        std::io::stderr(),
        "This cluster's id, {source}: {cluster}\n\
         Whoever has this file and the recovery key is this cluster's CA, for good: keep the two apart.\n\
         Check it now: kithd verify-ca {} --key FILE --sha256 {digest} --cluster {cluster}",
        output.display()
    );
    Ok(())
}

fn check(recipient: &str, output: &Path) -> Result<(), String> {
    if recipient.len() != 64 || !recipient.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fail("use the public recipient key printed by kithd store-key");
    }
    if output.try_exists().or_else(fail)? {
        return fail("backup destination already exists");
    }
    Ok(())
}

/// Asks `path` for what is sealed for `recipient`, and saves it as `output` once it is whole. Its SHA-256, which is
/// printed too.
fn fetch(kithd: &Kithd, path: &str, node: &str, recipient: &str, output: &Path) -> Result<String, String> {
    let body = serde_json::to_vec(recipient).or_else(fail)?;
    let response = raw(kithd, "POST", path, &body)?;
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
    writeln!(std::io::stdout(), "{digest}").or_else(fail)?;
    Ok(digest)
}

/// From this many copies on, `kith node status` says how many more the cluster can record.
const NEAR_FULL: usize = kith_api::store::CA_COPIES - 32;

/// What `kith node status` says of `count` copies, before it lists them.
pub fn ca_copies_said(count: usize) -> String {
    let left = kith_api::store::CA_COPIES.saturating_sub(count);
    match count {
        0 => "CA copies: none".into(),
        n if n < NEAR_FULL => format!("CA copies: {n}, each may have left its node"),
        n => format!(
            "CA copies: {n}, each may have left its node. {left} more can be made, ever: a record is never dropped, and \
             without room for one no copy is given"
        ),
    }
}

/// The copies of the CA's key that a status says may have left (`caCopies`), a line for each, oldest first.
pub fn ca_copies(status: &serde_json::Value) -> Vec<String> {
    let clean = |value: &serde_json::Value, most: usize| -> String {
        let text = value.as_str().unwrap_or("?").chars().filter(|c| !c.is_control());
        text.take(most).collect()
    };
    let copies = status["caCopies"].as_array().into_iter().flatten();
    copies
        .map(|copy| {
            format!(
                "{} from {} for recipient {}, signed by admin key {}, sha256 {}",
                crate::rfc3339(copy["at"].as_u64().unwrap_or(0)),
                clean(&copy["node"], 63),
                clean(&copy["recipient"], 16),
                clean(&copy["signer"], 16),
                clean(&copy["digest"], 64)
            )
        })
        .collect()
}

/// The admin's keys a status names (`adminKeys`), as `CLUSTER (KEY)`: each of them signs as the admin.
pub fn admin_keys(status: &serde_json::Value) -> Vec<String> {
    let keys = status["adminKeys"].as_object().into_iter().flatten();
    keys.map(|(name, key)| {
        let key: String = key.as_str().unwrap_or("?").chars().take(16).collect();
        format!("{name} ({key})").replace(char::is_control, "")
    })
    .collect()
}

/// What of the two is said beside a Cluster in a table.
pub fn cluster_summary(status: &serde_json::Value) -> Option<String> {
    let (copies, keys) = (ca_copies(status), admin_keys(status));
    let copies = copies.last().map(|last| match copies.len() {
        1 => format!("a copy of the CA's key may have left: {last}"),
        n => format!("{n} copies of the CA's key may have left, the last {last}"),
    });
    let keys = (keys.len() > 1).then(|| format!("{} admin keys: {}", keys.len(), keys.join(", ")));
    match (copies, keys) {
        (Some(copies), Some(keys)) => Some(format!("{copies}; {keys}")),
        (copies, keys) => copies.or(keys),
    }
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
    fn the_places_left_for_copies_are_said_near_the_end() {
        assert_eq!(ca_copies_said(0), "CA copies: none");
        for few in [1, 223] {
            assert_eq!(
                ca_copies_said(few),
                format!("CA copies: {few}, each may have left its node")
            );
        }
        assert!(ca_copies_said(224).contains(" 32 more can be made"));
        assert!(ca_copies_said(256).contains(" 0 more can be made"));
    }

    #[test]
    fn the_copies_of_the_ca_and_every_admin_key_are_said_of_a_cluster() {
        use serde_json::json;
        assert_eq!(cluster_summary(&json!({})), None);
        assert_eq!(cluster_summary(&json!({ "adminKeys": { "home": "ab" } })), None);
        let copy = |n: u64| {
            json!({ "at": 1_800_000_000 + n, "entry": 9, "node": "elm\u{1b}[2J", "recipient": "9a2db2e23f1504cd",
                    "signer": "ab".repeat(32), "digest": "cd".repeat(32) })
        };
        let one = cluster_summary(&json!({ "caCopies": [copy(0)] })).unwrap();
        assert!(
            one.starts_with("a copy of the CA's key may have left: 2027-01-15T08:00:00Z from elm[2J for"),
            "{one}"
        );
        assert!(
            one.contains(&format!("admin key {}, sha256 {}", "ab".repeat(8), "cd".repeat(32))),
            "{one}"
        );
        let both = json!({ "caCopies": [copy(0), copy(1)], "adminKeys": { "home": "ab".repeat(32), "other": "cd" } });
        let both = cluster_summary(&both).unwrap();
        assert!(
            both.starts_with("2 copies of the CA's key may have left, the last 2027-01-15T08:00:01Z"),
            "{both}"
        );
        assert!(
            both.ends_with(&format!("; 2 admin keys: home ({}), other (cd)", "ab".repeat(8))),
            "{both}"
        );
    }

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
