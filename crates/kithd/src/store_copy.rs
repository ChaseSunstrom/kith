//! One encrypted export from a named voter. No workload or network during verification.

use crate::{Shared, access::Caller, access_sign};
use axum::{
    Extension,
    body::{Body, Bytes},
    extract::{Path as Param, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use crypto_box::{PublicKey, SecretKey, aead::OsRng};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use ring::{agreement, digest, rand::SystemRandom};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

pub mod ca;

type Result<T> = std::result::Result<T, &'static str>;

fn checksum(bytes: &[u8]) -> String {
    crate::pki::hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn generate(path: &Path) -> Result<String> {
    let key = SecretKey::generate(&mut OsRng);
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "cannot create a new private key file")?;
    let secret = Zeroizing::new(key.to_bytes());
    out.write_all(&*secret)
        .and_then(|()| out.sync_all())
        .and_then(|()| kith_api::sync_parent(path))
        .map_err(|_| "cannot save private key")?;
    Ok(crate::pki::hex(key.public_key().as_bytes()))
}

fn recipient_key(recipient: &str) -> Result<PublicKey> {
    let bad = "invalid recipient public key";
    if recipient.len() != 64 {
        return Err(bad);
    }
    let raw = access_sign::unhex(recipient).ok_or(bad)?;
    // Require a usable X25519 public key before passing it to the sealed-box API.
    let probe = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new()).map_err(|_| bad)?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &raw);
    agreement::agree_ephemeral(probe, &peer, |_| ()).map_err(|_| bad)?;
    PublicKey::from_slice(&raw).map_err(|_| bad)
}

fn open(key: &Path, bytes: &[u8], trusted: &str) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() < crypto_box::SEALBYTES || bytes.len() > kith_api::STORE_COPY_LIMIT || checksum(bytes) != trusted {
        return Err("backup length or SHA-256 differs");
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    let mut file = fs::File::open(key).map_err(|_| "cannot open backup private key")?;
    if file.read_exact(&mut *raw).is_err() || !matches!(file.read(&mut [0]), Ok(0)) {
        return Err("invalid backup private key");
    }
    SecretKey::from_bytes(*raw)
        .unseal(bytes)
        .map(Zeroizing::new)
        .map_err(|_| "wrong key or damaged backup")
}

// The offline command is still single threaded here. Delay termination
// until the disposable store has closed and its plaintext has been removed.
// Any threads created during replay inherit the same mask.
struct Scratch(PathBuf, SigSet);
impl Scratch {
    fn new() -> Result<Self> {
        use ring::rand::SecureRandom;
        let mut random = [0; 16];
        let bad = "cannot create a private restore directory";
        SystemRandom::new().fill(&mut random).map_err(|_| bad)?;
        let dir = std::env::temp_dir().join(format!("kith-restore-{}", crate::pki::hex(&random)));
        let mut defer = SigSet::empty();
        defer.add(Signal::SIGINT);
        defer.add(Signal::SIGTERM);
        defer.add(Signal::SIGHUP);
        let original = defer.thread_swap_mask(SigmaskHow::SIG_BLOCK).map_err(|_| bad)?;
        if fs::DirBuilder::new().mode(0o700).create(&dir).is_err() {
            let _ = original.thread_set_mask();
            return Err(bad);
        }
        Ok(Self(dir, original))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            let _ = writeln!(
                std::io::stderr(),
                "kithd: remove private restore directory {}",
                self.0.display()
            );
        }
        let _ = self.1.thread_set_mask();
    }
}

fn direct(caller: &Caller, remote: bool, signed: bool) -> bool {
    matches!(caller, Caller::Admin) && (!remote || signed)
}

// A single in-flight capture, including encryption and the response body.
// The blocking job retains the permit even if the requesting client leaves.
static EXPORT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
type Refusal = (StatusCode, &'static str);
type Capture<T> = std::result::Result<T, Refusal>;
const RETRY: Refusal = (StatusCode::CONFLICT, "admin authority or voter state changed, retry");

fn backup_refusal(error: kith_store::BackupError) -> Refusal {
    match error {
        kith_store::BackupError::TooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "encrypted store backup larger than 64 MiB",
        ),
        kith_store::BackupError::Unavailable => (
            StatusCode::CONFLICT,
            "committed log unavailable or changed, retry after catch-up",
        ),
    }
}

fn capture<'a>(
    admitted: impl Fn() -> Capture<std::sync::MutexGuard<'a, kith_store::State>>,
    prepare: impl FnOnce(kith_store::State) -> Capture<(Vec<u8>, u64)>,
) -> Capture<(Vec<u8>, u64, String)> {
    let state = admitted()?.clone();
    let (sealed, through) = prepare(state)?;
    let digest = checksum(&sealed);
    if admitted()?.index() < through {
        return Err(RETRY);
    }
    Ok((sealed, through, digest))
}

// The digest and Content-Length let the client reject a truncated transfer.
// Queue one small independent chunk. Even if HTTP stops polling the body,
// the producer can drop the whole ciphertext and permit at its deadline.
fn deliver(bytes: Vec<u8>, digest: &str, permit: tokio::sync::SemaphorePermit<'static>) -> Response {
    let length = (bytes.len() + digest.len() + 1).to_string();
    let first = Bytes::from(format!("{digest}\n"));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<std::result::Result<Bytes, std::convert::Infallible>>(1);
    tokio::spawn(async move {
        let send = async {
            if tx.send(Ok(first)).await.is_err() {
                return;
            }
            for chunk in bytes.chunks(64 * 1024) {
                if tx.send(Ok(Bytes::copy_from_slice(chunk))).await.is_err() {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(120), send).await;
        drop(permit);
    });
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_LENGTH, &length),
        ],
        Body::from_stream(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))),
    )
        .into_response()
}

pub async fn export(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    cert: Option<Extension<crate::access::Certificate>>,
    Param(name): Param<String>,
    body: Bytes,
) -> Response {
    let signed = access_sign::current();
    let audit = shared.audit.clone();
    let refusal = |status, why: &'static str| {
        audit.record(&caller, "store-backup", vec![name.clone()], Err(why.into()));
        (status, why).into_response()
    };
    if !direct(&caller, cert.is_some(), access_sign::by_admin()) || access_sign::me(&shared) != name || name.is_empty()
    {
        return refusal(StatusCode::FORBIDDEN, "ask the named voter directly as its admin");
    }
    if body.len() > 96 {
        return refusal(StatusCode::BAD_REQUEST, "invalid recipient");
    }
    let Ok(recipient) = serde_json::from_slice::<String>(&body) else {
        return refusal(StatusCode::BAD_REQUEST, "expected the recipient public key");
    };
    let Ok(permit) = EXPORT.try_acquire() else {
        return refusal(StatusCode::SERVICE_UNAVAILABLE, "a store backup is already in progress");
    };
    let node = name.clone();
    let result = tokio::task::spawn_blocking(move || {
        let id = crate::pki::fingerprint(&shared.cluster.as_ref().ok_or(RETRY)?.me.ca).map_err(|_| RETRY)?;
        let voter = kith_store::node_id(&node);
        let path = format!("/v1/store/backup/{node}");
        let asked = access_sign::Asked {
            method: "POST",
            path: &path,
            body: &body,
        };
        // The edge checked the nonce once. Check authority again while cloning,
        // and after catching up to the chosen commit before releasing any bytes.
        let admitted = || {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            if !state.has_voter(voter) {
                return Err(RETRY);
            }
            if let Some(signed) = &signed {
                let (who, header) = access_sign::signature(&signed.header, &id, &[&node, "*"], &asked, &state.store)
                    .map_err(|_| RETRY)?;
                access_sign::in_time(&header, kith_api::store::now()).map_err(|_| RETRY)?;
                if who != Caller::Admin {
                    return Err(RETRY);
                }
            } else if access_sign::required(&state.store) {
                return Err(RETRY);
            }
            Ok(state)
        };
        let public = recipient_key(&recipient).map_err(|why| (StatusCode::BAD_REQUEST, why))?;
        let fingerprint = crate::pki::hex(&digest::digest(&digest::SHA256, public.as_bytes()).as_ref()[..8]);
        let copy = capture(admitted, |state| {
            let mut clear = Zeroizing::new(format!("kith store 1\n{id}\n{node}\n").into_bytes());
            let through = shared
                .local_log
                .backup(
                    state,
                    voter,
                    &mut clear,
                    kith_api::STORE_COPY_LIMIT - crypto_box::SEALBYTES,
                )
                .map_err(backup_refusal)?;
            let bytes = public
                .seal(&mut OsRng, &clear)
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "cannot encrypt store backup"))?;
            Ok((bytes, through))
        })?;
        Ok::<_, Refusal>((copy, fingerprint, permit))
    })
    .await;
    let ((bytes, through, digest), fingerprint, permit) = match result {
        Ok(Ok(copy)) => copy,
        Ok(Err((status, why))) => return refusal(status, why),
        Err(_) => return refusal(StatusCode::INTERNAL_SERVER_ERROR, "could not prepare backup"),
    };
    let what = vec![name, through.to_string(), digest.clone(), fingerprint];
    if !audit.record_checked(&caller, "store-backup", what, Ok(())) {
        return (StatusCode::INTERNAL_SERVER_ERROR, "could not audit store backup").into_response();
    }
    deliver(bytes, &digest, permit)
}

/// What the file `backup` holds, once its digest and the key hold.
fn opened(backup: &Path, key: &Path, trusted: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Vec::new();
    fs::File::open(backup)
        .and_then(|f| f.take(kith_api::STORE_COPY_LIMIT as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| "cannot read the backup")?;
    open(key, &bytes, trusted)
}

fn inspect(backup: &Path, key: &Path, trusted: &str) -> Result<String> {
    let clear = opened(backup, key, trusted)?;
    let bad = "invalid store backup";
    if clear.starts_with(ca::KIND.as_bytes()) {
        return Err("this is a copy of a cluster's CA, not of a store: kithd verify-ca reads it");
    }
    let mut fields = clear.splitn(4, |b| *b == b'\n');
    if fields.next() != Some(b"kith store 1".as_slice()) {
        return Err(bad);
    }
    let id = std::str::from_utf8(fields.next().ok_or(bad)?).map_err(|_| bad)?;
    let name = std::str::from_utf8(fields.next().ok_or(bad)?).map_err(|_| bad)?;
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) || kith_api::check_name(name).is_err() {
        return Err(bad);
    }
    let dir = Scratch::new()?;
    let check = access_sign::verifier(Some(id.into()), None);
    let rt = tokio::runtime::Builder::new_current_thread().build().map_err(|_| bad)?;
    let report = rt
        .block_on(kith_store::verify_copy(
            fields.next().ok_or(bad)?,
            kith_store::node_id(name),
            &dir.0,
            check,
        ))
        .map_err(|_| "backup could not be replayed and reopened")?;
    Ok(format!(
        "verified {name}, format {}, committed through {}, {} voters, {} resources",
        report.format, report.index, report.voters, report.resources
    ))
}

/// Offline commands run before any daemon setup or startup of a controller.
pub fn offline(args: &[String]) -> Option<std::process::ExitCode> {
    use std::process::ExitCode;
    let answer = match args {
        [_, cmd, key] if cmd == "store-key" => generate(key.as_ref()),
        [_, cmd, file, k, key, d, digest] if cmd == "verify-store" && k == "--key" && d == "--sha256" => {
            inspect(file.as_ref(), key.as_ref(), digest)
        }
        [_, cmd, file, k, key, d, digest] if cmd == "verify-ca" && k == "--key" && d == "--sha256" => {
            ca::Copy::open(file.as_ref(), key.as_ref(), digest).map(|copy| copy.said(false))
        }
        [_, cmd, file, k, key, d, digest, c, id]
            if cmd == "verify-ca" && [k, d, c] == ["--key", "--sha256", "--cluster"] =>
        {
            ca::Copy::open(file.as_ref(), key.as_ref(), digest).and_then(|copy| copy.of(id).map(|copy| copy.said(true)))
        }
        [_, cmd, ..] if matches!(cmd.as_str(), "store-key" | "verify-store" | "verify-ca") => Err(
            "usage: kithd store-key FILE | kithd verify-store COPY --key FILE --sha256 DIGEST | \
                 kithd verify-ca COPY --key FILE --sha256 DIGEST [--cluster ID]",
        ),
        _ => return None,
    };
    Some(match answer {
        Ok(message) => {
            if writeln!(std::io::stdout(), "{message}").is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(why) => {
            let _ = writeln!(std::io::stderr(), "kithd: {why}");
            ExitCode::from(2)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_keys_and_encrypted_copies_are_bound_to_the_recipient() {
        let dir = Scratch::new().unwrap();
        let path = dir.0.join("key");
        let recipient = generate(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(generate(&path).is_err());
        let other = dir.0.join("other");
        generate(&other).unwrap();
        let text = b"store and its private data";
        let mut encrypted = recipient_key(&recipient).unwrap().seal(&mut OsRng, text).unwrap();
        assert!(!encrypted.windows(text.len()).any(|w| w == text));
        let digest = checksum(&encrypted);
        assert_eq!(&**open(&path, &encrypted, &digest).unwrap(), text);
        assert!(open(&other, &encrypted, &digest).is_err());
        assert!(open(&path, &encrypted, "").is_err());
        encrypted[60] ^= 1;
        assert!(open(&path, &encrypted, &digest).is_err());
        assert!(open(&path, &encrypted, &checksum(&encrypted)).is_err());
        assert!(recipient_key(&"0".repeat(64)).is_err());
    }

    #[test]
    fn only_direct_admin_can_begin_and_success_needs_a_written_audit() {
        assert!(direct(&Caller::Admin, false, false));
        assert!(direct(&Caller::Admin, true, true));
        assert!(!direct(&Caller::Admin, true, false));
        for caller in [
            Caller::Node("elm".into()),
            Caller::Console("elm".into()),
            Caller::Identity("reader".into()),
            Caller::Via("elm".into(), Box::new(Caller::Admin)),
            Caller::Checked("elm".into(), Box::new(Caller::Admin)),
        ] {
            assert!(!direct(&caller, false, false));
            assert!(!direct(&caller, true, true));
        }
        let dir = Scratch::new().unwrap();
        let a = crate::audit::Audit::new(dir.0.join("log"));
        assert!(a.record_checked(&Caller::Admin, "store-backup", vec!["elm".into()], Ok(())));
        assert_eq!(a.tail(1).unwrap()[0]["verb"], "store-backup");
        let b = crate::audit::Audit::new(dir.0.join("missing/log"));
        assert!(!b.record_checked(&Caller::Admin, "store-backup", vec!["elm".into()], Ok(())));
    }

    #[tokio::test(start_paused = true)]
    async fn an_unread_body_cannot_hold_the_only_export_slot_forever() {
        static SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let permit = SLOT.try_acquire().unwrap();
        let bytes = vec![7; 256 * 1024];
        let digest = checksum(&bytes);
        let reply = deliver(bytes.clone(), &digest, permit);
        assert_eq!(reply.headers()[header::CONTENT_LENGTH], (bytes.len() + 65).to_string());
        tokio::task::yield_now().await;
        assert!(SLOT.try_acquire().is_err());
        tokio::time::advance(std::time::Duration::from_secs(121)).await;
        tokio::task::yield_now().await;
        let permit = SLOT.try_acquire().unwrap();
        let truncated = axum::body::to_bytes(reply.into_body(), usize::MAX).await.unwrap();
        assert!(truncated.len() < bytes.len() + 65);
        let body = deliver(bytes.clone(), &digest, permit).into_body();
        let full = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(&full[..65], format!("{digest}\n").as_bytes());
        assert_eq!(&full[65..], bytes);
        assert!(SLOT.try_acquire().is_ok());
    }

    #[test]
    fn authority_and_commit_are_checked_again_before_delivery() {
        use std::cell::Cell;
        let state = std::sync::Mutex::new(kith_store::State::default());
        let allowed = Cell::new(true);
        let admit = || {
            if !allowed.get() {
                return Err((StatusCode::FORBIDDEN, "admin revoked"));
            }
            Ok(state.lock().unwrap())
        };
        let result = capture(admit, |_| {
            assert!(state.try_lock().is_ok(), "must not hold the store while sealing");
            allowed.set(false);
            Ok((vec![7; 48], 0))
        });
        assert_eq!(result.unwrap_err(), (StatusCode::FORBIDDEN, "admin revoked"));
        assert!(capture(admit, |_| panic!("unauthorized capture")).is_err());
        allowed.set(true);
        assert!(capture(admit, |_| Ok((vec![7; 48], 1))).is_err());
        assert!(capture(admit, |_| Ok((vec![7; 48], 0))).is_ok());
        let (code, message) = backup_refusal(kith_store::BackupError::TooLarge);
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(message.contains(&format!("{} MiB", kith_api::STORE_COPY_LIMIT / (1024 * 1024))));
        let (code, message) = backup_refusal(kith_store::BackupError::Unavailable);
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(message.contains("retry"));
    }

    #[test]
    fn scratch_is_private_and_removed_on_replay_failure() {
        let dir = Scratch::new().unwrap();
        let path = dir.0.clone();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o700);
        let restore = |dir: Scratch| -> Result<()> {
            std::fs::write(dir.0.join("snapshot.json"), b"partial").unwrap();
            Err("replay failed")
        };
        assert!(restore(dir).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn scratch_is_removed_before_a_pending_signal_is_delivered() {
        use nix::sys::signal::raise;
        use std::os::unix::process::ExitStatusExt;
        const CHILD: &str = "KITH_TEST_RESTORE_SIGNAL";
        if let Some(signal) = std::env::var_os(CHILD) {
            nix::sys::signal::SigSet::empty().thread_set_mask().unwrap();
            let dir = Scratch::new().unwrap();
            std::fs::write(dir.0.join("snapshot.json"), b"partial").unwrap();
            raise(signal.to_str().unwrap().parse().unwrap()).unwrap();
            drop(dir);
            panic!("pending signal was lost");
        }
        for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            let parent = Scratch::new().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "store_copy::tests::scratch_is_removed_before_a_pending_signal_is_delivered",
                ])
                .env(CHILD, signal.as_str())
                .env("TMPDIR", &parent.0)
                .output()
                .unwrap()
                .status;
            assert_eq!(status.signal(), Some(signal as i32));
            assert!(fs::read_dir(&parent.0).unwrap().next().is_none());
        }
    }
}
