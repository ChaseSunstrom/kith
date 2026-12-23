//! What the state's encryption does, on disk files, on stand-ins for the TPM and with nodes of one process.

mod console_order;
mod encrypt_verb;
mod enrolling_tests;
mod fido2_bad;
mod fido2_fixture;
mod fido2_line;
mod fido2_parse_strict;
mod fido2_shut;
mod fido2_wrap;
mod key_dup;
mod key_fixture;
mod key_remove;
mod touch;
mod touch_duress;
mod touch_fixture;
mod unknown_lines;

use super::*;
use crate::cluster::pinned_peer::{answering_as, at, node, shared_with};
use std::sync::atomic::Ordering;

// (Here, not above `mod tests`: what a file does is read up to its first test attribute.)
impl Record {
    pub fn parse(bytes: &[u8]) -> Option<Record> {
        Record::parse_said(bytes, &mut |_| {})
    }
}

/// A TLS server of `me` on `addr` (a port of its own), answering `body` to every request, and how
/// many it received.
async fn answering_on(
    me: &crate::pki::Identity,
    addr: std::net::SocketAddr,
    body: &'static str,
) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
    let listener = crate::cluster::listen(tcp, crate::pki::server_config(me).unwrap()).unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let counted = received.clone();
    let app = axum::Router::new().fallback(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        std::future::ready(body)
    });
    tokio::spawn(async move { drop(axum::serve(listener, app.into_make_service()).await) });
    received
}

/// A node that has a LAN address, and a mesh address (on the same port, as `lan_fallback` wants):
/// its mesh address down, a request goes to the LAN address once and is answered there.
#[tokio::test]
async fn at_node_asks_the_lan_address_once_when_the_mesh_address_does_not_connect() {
    use std::net::Ipv4Addr;
    let ca = crate::pki::Ca::create().unwrap();
    let b = node(&ca, "b");
    let print = crate::pki::print_of(&b.cert).unwrap();
    // The LAN address is live; the mesh address is the same port on another address, nothing there.
    let lan_port = {
        let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    };
    let lan_sent = answering_on(&b, (Ipv4Addr::LOCALHOST, lan_port).into(), "{}").await;
    let mesh = format!("[::1]:{lan_port}");
    let shared = shared_with("at-node-lan", node(&ca, "a"), &[at("b", &mesh, Some(print.clone()))]).await;
    {
        let mut state = shared.store.lock().unwrap();
        let status = json!({ "address": mesh, "lan": format!("127.0.0.1:{lan_port}"), "certificate": print, "raftId": "1", "state": "ready" });
        state.store.set_status("Node/b", Some(status)).unwrap();
    }
    let answer = at_node(&shared, &crate::access::Caller::Admin, "b", "passphrase", json!({})).await;
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(
        lan_sent.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the LAN address was asked once"
    );
}

/// A plain-HTTP server on IPv4 loopback answering `body`, and how many requests it received.
async fn plain_on(body: &'static str) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = tcp.local_addr().unwrap().to_string();
    let received = std::sync::Arc::new(AtomicUsize::new(0));
    let counted = received.clone();
    let app = axum::Router::new().fallback(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        std::future::ready(body)
    });
    tokio::spawn(async move { drop(axum::serve(tcp, app.into_make_service()).await) });
    (address, received)
}

/// The request as `at_node` sends it, over plain HTTP for the test's servers.
fn post_to(client: &reqwest::Client) -> impl Fn(&str) -> reqwest::RequestBuilder + '_ {
    move |address| client.post(format!("http://{address}/v1/lock/b/passphrase"))
}

/// A request to a mesh address that does not connect is sent once to the LAN address, and answered there.
#[tokio::test]
async fn a_request_whose_first_address_does_not_connect_is_sent_once_to_the_lan() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (lan, lan_received) = plain_on("{}").await;
    // (A port that nothing listens on: bound, then released, so its connection is refused.)
    let dead = {
        let probe = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().to_string()
    };
    let client = reqwest::Client::new();
    let post = post_to(&client);
    let answer = send_once_or_lan(&dead, Some(&lan), |address| post(address).send()).await;
    assert_eq!(answer.unwrap().text().await.unwrap(), "{}");
    assert_eq!(lan_received.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A request the first address received, and answered in a form that is not read, is not sent again
/// on the LAN: it may have done what it asked. Only a connection that was not made is tried again.
#[tokio::test]
async fn a_request_the_first_address_received_is_not_sent_again_on_the_lan() {
    use std::sync::atomic::Ordering;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (first, first_received) = plain_on("received, and not JSON").await;
    let (lan, lan_received) = plain_on("{}").await;
    let client = reqwest::Client::new();
    let post = post_to(&client);
    let answer = send_once_or_lan(&first, Some(&lan), |address| post(address).send()).await;
    assert_eq!(answer.unwrap().text().await.unwrap(), "received, and not JSON");
    assert_eq!(
        first_received.load(Ordering::SeqCst),
        1,
        "the first address got the request once"
    );
    assert_eq!(
        lan_received.load(Ordering::SeqCst),
        0,
        "and the LAN address was not sent it"
    );
}

#[test]
fn lan_fallback_keeps_the_boot_contacts_in_order() {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    let mesh = SocketAddr::from((Ipv6Addr::LOCALHOST, 7443)).to_string();
    let lan = SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)).to_string();
    let mut node =
        kith_api::Resource::from_source("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: b}\nspec: {}\n")
            .unwrap()
            .remove(0)
            .unwrap();
    node.status = Some(json!({"address": mesh,"lan": lan}));
    let list = |node: &kith_api::Resource| boot_peers(std::iter::once(node), "a");
    assert_eq!(list(&node), [&mesh, &lan].map(String::as_str));
    assert!(boot_peers(std::iter::once(&node), "b").is_empty());
    let record = Record {
        secret: vec![1; 32],
        peers: list(&node),
        ..Default::default()
    };
    assert_eq!(Record::parse(record.text().as_bytes()).unwrap().peers, record.peers);
    node.spec["roaming"] = json!(true);
    assert_eq!(list(&node), [mesh.as_str()]);
    node.spec["roaming"] = json!(false);
    for other in [
        json!(mesh),
        json!("invalid"),
        json!(SocketAddr::from((Ipv4Addr::LOCALHOST, 7444))),
        Value::Null,
    ] {
        node.status.as_mut().unwrap()["lan"] = other;
        assert_eq!(list(&node), [mesh.as_str()]);
    }
    node.status = Some(json!({"lan":lan}));
    assert!(list(&node).is_empty());
}

/// What the web UI shows once, a new recovery key, is kept by no cache: the answer, and a
/// refusal of it, say `no-store`; an Identity with no right to apply NodeKeys gets a 403.
#[tokio::test]
async fn no_store_on_the_recovery_key_and_403_for_who_may_not() {
    let ca = crate::pki::Ca::create().unwrap();
    let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
    let (taken, _) = answering_as(&x).await;
    let there = at("b", &taken, Some(crate::pki::print_of(&b.cert).unwrap()));
    let shared = shared_with("recovery-no-store", a, &[there]).await;
    let ask = |caller: Caller| recovery(State(shared.clone()), Extension(caller), Named("b".into()));
    let kept = |answer: &Response| {
        answer.headers()[axum::http::header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .to_string()
    };
    let refused = ask(Caller::Identity("carol".into())).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(kept(&refused), "no-store");
    // (A node that cannot be asked: an answer of the same kind, with the same header.)
    let failed = ask(Caller::Admin).await;
    assert_eq!(failed.status(), StatusCode::CONFLICT);
    assert_eq!(kept(&failed), "no-store");
}

#[tokio::test]
async fn pinned_peer_is_sent_no_passphrase() {
    let ca = crate::pki::Ca::create().unwrap();
    let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
    // Node/b is where another node of the cluster answers now: its address was b's.
    let (taken, to_x) = answering_as(&x).await;
    let there = at("b", &taken, Some(crate::pki::print_of(&b.cert).unwrap()));
    let shared = shared_with("passphrase", a, &[there]).await;
    let given = Json(Given {
        passphrase: Some("correct horse".into()),
    });
    let answer = pass(State(shared), Extension(Caller::Admin), Named("b".into()), given).await;
    assert_eq!(answer.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await.unwrap();
    let said = String::from_utf8_lossy(&body);
    assert!(said.contains("node b was called, and node x answered"), "{said}");
    assert_eq!(to_x.load(Ordering::SeqCst), 0, "x was sent the passphrase");
}

#[test]
fn crypt_keys_open_only_under_their_secret() {
    let (key, secret): ([u8; 64], [u8; 32]) = (random(), random());
    let wrapped = wrap(&secret, &key);
    assert_eq!(unwrap(&secret, &wrapped).as_deref(), Some(&key[..]));
    // Sealed anew each time; another secret, or a changed byte, opens nothing.
    assert_ne!(wrap(&secret, &key), wrapped);
    assert_eq!(unwrap(&random::<32>(), &wrapped), None);
    let mut changed = wrapped.clone();
    changed[20] ^= 1;
    assert_eq!(unwrap(&secret, &changed), None);
    assert_eq!(unwrap(&secret, &wrapped[..11]), None);

    // The recovery key as someone types it back.
    let recovery: [u8; 16] = random();
    let said = shown(&recovery);
    assert_eq!((said.len(), said.matches('-').count()), (39, 7));
    assert_eq!(typed(&said).as_deref(), Some(&recovery[..]));
    assert_eq!(
        typed(&said.to_uppercase().replace('-', " ")).as_deref(),
        Some(&recovery[..])
    );
    assert_eq!(typed("not one"), None);
    assert_eq!(typed(&said[..34]), None);
}

#[test]
fn crypt_passphrases_open_what_they_wrapped() {
    let key: [u8; 64] = random();
    // (A small cost: the test is of the wrapping, and is run unoptimised.)
    let pass = Pass::new("correct horse battery", &key, (64, 1)).unwrap();
    assert_eq!(pass.open("correct horse battery").as_deref(), Some(&key[..]));
    assert_eq!(pass.open("correct horse batterz"), None);
    assert_eq!(pass.open(""), None);
    // The line of a record says its own cost, and is read back as written.
    let read = Pass::parse(&pass.text()).unwrap();
    assert_eq!(read, pass);
    assert_eq!(read.open("correct horse battery").as_deref(), Some(&key[..]));
    // The same passphrase wraps to another line each time, and the key is not in it.
    let again = Pass::new("correct horse battery", &key, (64, 1)).unwrap();
    assert!(again.salt != pass.salt && again.wrapped != pass.wrapped);
    assert!(!pass.wrapped.windows(16).any(|window| window == &key[..16]));
    // Argon2id, version 19, one lane: what the reference implementation's own tests
    // have for "password", "somesalt", 2 passes (64 MiB, and 256 KiB).
    let reference = |memory| drawn("password", b"somesalt", (memory, 2)).map(|key| hex(&key));
    let known = "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7"; // pragma: allowlist secret
    assert_eq!(reference(1 << 16).as_deref(), Some(known));
    let known = "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe"; // pragma: allowlist secret
    assert_eq!(reference(256).as_deref(), Some(known));
    // A cost no machine should pay at its start, and a line that is not one: no passphrase.
    assert_eq!(Pass::parse("4294967295 2 00 00"), None);
    assert_eq!(Pass::parse("262145 2 00 00"), None);
    // What a console at start can type, and no less than eight of it.
    assert!(chosen("correct horse battery") && chosen("a1!~ {}z"));
    assert!(!chosen("short") && !chosen("") && !chosen("pässwörter") && !chosen("tab\tin the middle"));
    assert!(!chosen(&"a".repeat(257)));
    assert_eq!(Pass::parse("19456 2 zz 00"), None);
    assert_eq!(Pass::parse("19456"), None);
    let record =
        b"kith-lock v1\nsecret: 0707070707070707070707070707070707070707070707070707070707070707\npassphrase: later\n"; // pragma: allowlist secret
    assert_eq!(Record::parse(record).map(|record| record.pass), Some(None));
}

/// The lock record's first line is its format (`kith-lock v1`): a record of a newer one is
/// refused with the format said, not called damaged (T-0219).
#[test]
fn state_file_format_lock_record_newer_is_refused() {
    let path = std::env::temp_dir().join(format!("kith-crypt-format-{}", std::process::id()));
    let mut disk = vec![0; AT as usize + 2 * ROOM];
    let newer = LOCK_FORMAT + 1;
    let text = format!("kith-lock v{newer}\nsecret: {}\n", hex(&[7; 32]));
    for room in 0..2 {
        let at = AT as usize + room * ROOM;
        disk[at..at + text.len()].copy_from_slice(text.as_bytes());
    }
    std::fs::write(&path, &disk).unwrap();
    let said = Record::read(&path).unwrap_err();
    assert!(
        said.contains(&format!("format {newer}")) && said.contains(&format!("up to format {LOCK_FORMAT}")),
        "{said}"
    );
    // And its own format is read, as before.
    let own = Record {
        secret: vec![7; 32],
        ..Record::default()
    };
    own.write(&File::options().read(true).write(true).open(&path).unwrap(), AT)
        .unwrap();
    assert_eq!(Record::read(&path), Ok(Some(own)));
    let _ = std::fs::remove_file(&path);
}

/// A kithd started again over a mounted state opens nothing (`sealed` is None, init's
/// `opens_sealed` is false), and still holds the secret of the config partition's record: the
/// key copies it keeps are wrapped, and the wrapped ones read, after a restart. No record, or
/// the installer: none held. A volume key copy's wrap is not a NodeKey's, and not the other's way (T-1031).
#[test]
fn lock_record_is_held_by_a_kithd_started_again_over_a_mounted_state() {
    let path = std::env::temp_dir().join(format!("kith-crypt-held-{}", std::process::id()));
    std::fs::write(&path, vec![0; AT as usize + ROOM]).unwrap();
    assert_eq!(
        held_record(None, false, Some(&path)),
        Ok(None),
        "no record on the partition"
    );
    let record = Record {
        secret: vec![7; 32],
        ..Record::default()
    };
    let disk = File::options().read(true).write(true).open(&path).unwrap();
    record.write(&disk, AT).unwrap();
    assert_eq!(
        held_record(None, false, Some(&path)),
        Ok(Some(record.clone())),
        "started again, state mounted"
    );
    // A partition with no room for the copy: the record is read from its own place, not taken for none.
    disk.set_len(AT + ROOM as u64).unwrap();
    assert_eq!(
        held_record(None, false, Some(&path)),
        Ok(Some(record.clone())),
        "the copy is past the end"
    );
    assert_eq!(
        held_record(None, true, Some(&path)),
        Ok(None),
        "the installer holds none"
    );
    assert_eq!(held_record(None, false, None), Ok(None), "no config partition");
    let other = Record {
        secret: vec![8; 32],
        ..Record::default()
    };
    assert_eq!(
        held_record(Some(&other), false, Some(&path)),
        Ok(Some(other)),
        "the opened record first"
    );
    // A record that is damaged on both copies is said, not taken for none (no bare copy is kept then).
    disk.write_all_at(b"kith-lock v1\nsum: 00\nsecret: 07", AT).unwrap();
    disk.write_all_at(b"kith-lock v1\nsum: 00\nsecret: 07", AT + ROOM as u64)
        .unwrap();
    assert!(
        held_record(None, false, Some(&path)).is_err(),
        "a damaged record is not none"
    );
    assert_eq!(
        held_record(None, true, Some(&path)),
        Ok(None),
        "the installer reads none"
    );
    let _ = std::fs::remove_file(&path);

    let (key, bound) = ([5u8; 64], b"bound".as_slice());
    let wrapped = wrap_bound(&record.secret, bound, &key);
    assert_eq!(
        unwrap_bound(&record.secret, bound, &wrapped).as_deref(),
        Some(&key.to_vec())
    );
    assert_eq!(unwrap(&record.secret, &wrapped), None, "a copy is not a NodeKey's wrap");
    assert_eq!(
        unwrap_bound(&record.secret, b"", &wrap(&record.secret, &key)).as_deref(),
        None,
        "a NodeKey's wrap is not a copy"
    );
}

/// Against a software TPM: a seal of the old form (no tpm-parent:) is sealed again with
/// the storage key's name, written, read back and opened; a name kept is sealed to
/// again, another one is not, and a line that cannot be read is not.
#[test]
fn tpm_parent_is_kept_when_an_old_seal_is_sealed_again() {
    use crate::tpm::{ANOTHER, Tpm, tests};
    let Some((_software, wire)) = tests::software() else {
        return;
    };
    let mut tpm = Tpm(wire);
    tests::measured(&mut tpm);
    let key = vec![3; 64]; // pragma: allowlist secret
    let (old, name) = tpm.seal(&key, None).unwrap();
    let path = std::env::temp_dir().join(format!("kith-crypt-tpm-{}", std::process::id()));
    std::fs::write(&path, vec![0; AT as usize + ROOM]).unwrap();
    let record = Record {
        secret: vec![7; 32],
        tpm: Some(old),
        ..Record::default()
    };
    record
        .write(&File::options().read(true).write(true).open(&path).unwrap(), AT)
        .unwrap();
    let with = sealed_anew(&mut tpm, &record, &key, &path).unwrap();
    assert_eq!(with.parent.as_ref(), Some(&name));
    assert_ne!(with.tpm, record.tpm);
    assert_eq!(Record::read(&path), Ok(Some(with.clone())));
    let again = sealed_anew(&mut tpm, &with, &key, &path).unwrap();
    assert_eq!(again.parent, with.parent);
    let other = Record {
        parent: Some(vec![0; 34]),
        ..again.clone()
    };
    assert_eq!(sealed_anew(&mut tpm, &other, &key, &path), Err(ANOTHER.to_string()));
    let unread = Record {
        parent: Some(vec![]),
        ..again.clone()
    };
    assert_eq!(sealed_anew(&mut tpm, &unread, &key, &path), Err(UNREAD.to_string()));
    assert_eq!(Record::read(&path), Ok(Some(again.clone())));
    // A new seal that does not open as written (its answer changed on the bus): the old
    // record is put back, and the error says why.
    tpm.0.flip = Some((crate::tpm::UNSEAL, 16, 1));
    let refused = sealed_anew(&mut tpm, &again, &key, &path).unwrap_err();
    assert!(
        refused.contains(crate::tpm::FORGED) && refused.contains("the old one stays"),
        "{refused}"
    );
    assert_eq!(Record::read(&path), Ok(Some(again.clone())));
    // More peers than the room holds: sealed anew all the same, with those that fit.
    let crowded = Record {
        peers: (0..400).map(|n| format!("10.0.{n}.1:7443")).collect(),
        ..again
    };
    let kept = sealed_anew(&mut tpm, &crowded, &key, &path).unwrap();
    assert!(kept.peers.len() > 100 && kept.peers.len() < 400);
    assert_eq!(Record::read(&path), Ok(Some(kept)));
    std::fs::remove_file(&path).unwrap();
}

/// The checks of docs/adr-unlock.md before the TPM's: a node seals its key again only when
/// it is asked to, a cluster handed the key out this start, and the system is signed. The
/// reason of the first that fails is what NodeKey's status says.
#[test]
fn seal_waits_for_the_good_slot_before_charging_the_refusal_delay() {
    assert!(!seal_ready(true, None), "the new image still has a counted name");
    assert!(seal_ready(false, None), "first wake after the slot is good");
    assert!(!seal_ready(false, Some(Duration::from_secs(299))));
    assert!(seal_ready(false, Some(Duration::from_secs(300))));
    assert!(!seal_ready(true, Some(Duration::from_secs(300))));
}

#[test]
fn seals_again_only_when_every_check_holds() {
    assert_eq!(again(true, true, || Ok(())), Ok(()));
    assert!(again(false, true, || Ok(())).unwrap_err().contains("seal"));
    assert!(again(true, false, || Ok(())).unwrap_err().contains("cluster"));
    assert_eq!(
        again(true, true, || Err("the system is not signed".to_string())),
        Err("the system is not signed".to_string())
    );
    // (The system is not looked at when an earlier check does not hold.)
    assert!(again(false, true, || panic!("the system was looked at")).is_err());
}

/// A PIN node seals again only k1 (`tpm-pin:`): k2 and the wrapped key stay as they are, and
/// the k1 read back opens under the storage key's name.
#[test]
fn seals_again_a_pin_node_reseals_k1_only() {
    use crate::tpm::{Tpm, tests};
    let Some((_software, wire)) = tests::software() else {
        return;
    };
    let mut tpm = Tpm(wire);
    tests::measured(&mut tpm);
    let key = vec![5; 64]; // pragma: allowlist secret
    let k1 = k1_of(&key);
    let (old_k1, _) = tpm.seal(&k1[..], None).unwrap();
    let pin = PinSeal {
        k1: old_k1.clone(),
        k2: vec![6; 32],
        wrapped: vec![8; 60],
    };
    let record = Record {
        secret: vec![7; 32],
        pin: Some(pin.clone()),
        ..Record::default()
    };
    let path = std::env::temp_dir().join(format!("kith-crypt-seals-again-pin-{}", std::process::id()));
    std::fs::write(&path, vec![0; AT as usize + ROOM]).unwrap();
    record
        .write(&File::options().read(true).write(true).open(&path).unwrap(), AT)
        .unwrap();
    let with = sealed_anew(&mut tpm, &record, &key, &path).unwrap();
    let now = with.pin.clone().unwrap();
    assert_ne!(now.k1, old_k1);
    assert_eq!((&now.k2, &now.wrapped), (&pin.k2, &pin.wrapped));
    assert!(with.parent.is_some());
    assert_eq!(&tpm.unseal(&now.k1, with.parent.as_deref()).unwrap()[..], &k1[..]);
    assert_eq!(Record::read(&path), Ok(Some(with.clone())));
    std::fs::remove_file(&path).unwrap();
}

/// A storage key whose name is not the one kept is ANOTHER: nothing is sealed under it, and
/// the record stays as it was.
#[test]
fn seals_again_refuses_another_storage_key_name() {
    use crate::tpm::{ANOTHER, Tpm, tests};
    let Some((_software, wire)) = tests::software() else {
        return;
    };
    let mut tpm = Tpm(wire);
    tests::measured(&mut tpm);
    let key = vec![4; 64]; // pragma: allowlist secret
    let (sealed, _) = tpm.seal(&key, None).unwrap();
    let path = std::env::temp_dir().join(format!("kith-crypt-seals-again-name-{}", std::process::id()));
    std::fs::write(&path, vec![0; AT as usize + ROOM]).unwrap();
    let record = Record {
        secret: vec![7; 32],
        tpm: Some(sealed),
        parent: Some(vec![0; 34]),
        ..Record::default()
    };
    record
        .write(&File::options().read(true).write(true).open(&path).unwrap(), AT)
        .unwrap();
    assert_eq!(sealed_anew(&mut tpm, &record, &key, &path), Err(ANOTHER.to_string()));
    assert_eq!(Record::read(&path), Ok(Some(record.clone())));
    std::fs::remove_file(&path).unwrap();
}

/// Check 3 on values: the log must explain PCRs 4 and 9 as read (`explains`), and only then
/// does the signed check (the header and its piece) decide. A log that does not explain them
/// refuses before the signed check is asked; a refusal by the check is the refusal.
#[test]
fn seals_again_vouched_refuses_a_log_that_does_not_explain_the_pcrs() {
    use crate::predict::{Event, UNEXPLAINED, replay};
    let events = vec![Event {
        pcr: 4,
        kind: 0,
        digest: [1; 32],
    }];
    let replayed = replay(&events).unwrap();
    let read = [(4, replayed[4]), (9, replayed[9])];
    assert_eq!(vouched(&events, &read, || Ok(())), Ok(()));
    let other = [(4, [2; 32]), (9, replayed[9])];
    assert_eq!(
        vouched(&events, &other, || panic!("asked")),
        Err(UNEXPLAINED.to_string())
    );
    let refused = || Err("the image that runs is not the piece the release names for slot b".to_string());
    assert_eq!(vouched(&events, &read, refused), refused());
}

#[tokio::test]
async fn keep_retries_a_refused_seal_and_updates_status() {
    let mut progress = SealProgress::default();
    let mut record = Record::default();
    let start = Instant::now();
    let refused = progress
        .step(&mut record, true, || false, || start, async |_| Err("not ready".into()))
        .await;
    assert_eq!(refused["sealed"], false);
    assert_eq!(refused["message"], "not ready");

    let retry = start + UNSEALED_RETRY;
    for (trial, now) in [(false, retry - Duration::from_millis(1)), (true, retry)] {
        let waiting = progress
            .step(&mut record, true, || trial, || now, async |_| panic!("early attempt"))
            .await;
        assert_eq!(waiting, refused);
    }
    let sealed = progress
        .step(
            &mut record,
            true,
            || false,
            || retry,
            async |_| {
                Ok(Record {
                    parent: Some(vec![2; 34]),
                    tpm: Some(vec![1]),
                    ..Record::default()
                })
            },
        )
        .await;
    assert_eq!(sealed["sealed"], true);
    assert!(sealed.get("message").is_none());
    assert!(progress.refused.is_none());
    assert!(record.tpm.is_some());
    let quiet = progress
        .step(
            &mut record,
            true,
            || panic!("already sealed"),
            || retry,
            async |_| panic!("duplicate attempt"),
        )
        .await;
    assert_eq!(quiet, sealed);
}

/// The status shows why a seal is refused, when one is wanted and does not fit (even with
/// an old TPM record beside the key); a PIN seal that fits says sealed, and no message.
#[test]
fn seals_again_status_shows_the_refusal_and_is_quiet_for_a_fitting_pin_seal() {
    let refused = (Instant::now(), "the system is not signed".to_string());
    let plain = Record {
        tpm: Some(vec![1]),
        parent: Some(vec![2; 34]),
        ..Record::default()
    };
    let shown = sealed_status(&plain, false, Some(&refused), true);
    assert_eq!(shown["sealed"], false);
    assert_eq!(shown["message"], "the system is not signed");
    let pin = Record {
        pin: Some(PinSeal {
            k1: vec![1],
            k2: vec![2],
            wrapped: vec![3],
        }),
        parent: Some(vec![2; 34]),
        ..Record::default()
    };
    let quiet = sealed_status(&pin, true, None, true);
    assert_eq!(quiet["sealed"], true);
    assert!(quiet.get("message").is_none());
}

fn holds(bytes: &[u8], secret: &[u8]) -> bool {
    bytes.windows(secret.len()).any(|window| window == secret)
}

/// A lock record file with `record` in it, and the PCRs 4 and 9 a TPM that was `measured`
/// holds after one more event each: what a sealing ahead is given for the next system.
#[allow(clippy::type_complexity)]
fn ahead_disk(what: &str, record: &Record) -> (PathBuf, [(u8, [u8; 32]); 2], [[u8; 32]; 2]) {
    use sha2::{Digest, Sha256};
    let path = std::env::temp_dir().join(format!("kith-crypt-next-{what}-{}", std::process::id()));
    std::fs::write(&path, vec![0; AT as usize + ROOM]).unwrap();
    record
        .write(&File::options().read(true).write(true).open(&path).unwrap(), AT)
        .unwrap();
    let (event4, event9) = ([0x44u8; 32], [0x99u8; 32]);
    let after = |pcr: u8, event: [u8; 32]| -> (u8, [u8; 32]) {
        // (`measured` extends each PCR once, with its own number repeated.)
        let was: [u8; 32] = Sha256::digest([&[0u8; 32][..], &[pcr; 32]].concat()).into();
        (pcr, Sha256::digest([&was[..], &event[..]].concat()).into())
    };
    (path, [after(4, event4), after(9, event9)], [event4, event9])
}

/// Against a software TPM: a key sealed ahead for the PCRs of the next system is written
/// as `tpm-next:` beside the seal of this one, which is kept and still opens; none is
/// made while one waits, nor where no seal, or no storage key's name, is held. Before the
/// next system runs, promoting does nothing; once it does, `tpm:` is the seal that was
/// made ahead and `tpm-next:` is gone, read back from the disk.
#[test]
fn tpm_next_seal_ahead_keeps_the_old_seal_until_promotion() {
    use crate::tpm::{Tpm, tests};
    let Some((_software, wire)) = tests::software() else {
        return;
    };
    let mut tpm = Tpm(wire);
    tests::measured(&mut tpm);
    let key = vec![5; 64]; // pragma: allowlist secret
    let (old, name) = tpm.seal(&key, None).unwrap();
    let record = Record {
        secret: vec![7; 32],
        tpm: Some(old.clone()),
        parent: Some(name),
        ..Record::default()
    };
    let (path, over, events) = ahead_disk("plain", &record);

    // No seal held, or no name to check the TPM by: none is made, and nothing is written.
    let bare = Record {
        tpm: None,
        ..record.clone()
    };
    assert!(
        ahead_sealed(&mut tpm, &bare, &key, &path, &over)
            .unwrap_err()
            .contains("no TPM seal")
    );
    let nameless = Record {
        parent: None,
        ..record.clone()
    };
    assert_eq!(
        ahead_sealed(&mut tpm, &nameless, &key, &path, &over),
        Err(AHEAD_NAMELESS.to_string())
    );
    assert_eq!(Record::read(&path), Ok(Some(record.clone())));

    let with = ahead_sealed(&mut tpm, &record, &key, &path, &over).unwrap();
    assert_eq!(with.tpm.as_ref(), Some(&old), "the old seal stays until promotion");
    assert!(with.next.as_ref().is_some_and(|next| !next.is_empty() && *next != old));
    assert_eq!(Record::read(&path), Ok(Some(with.clone())));
    // This system still opens by the seal it had, not by the one ahead.
    assert_eq!(unsealed(&mut tpm, &with), Ok((key.clone(), false)));
    // Not the next system yet: nothing is promoted, nothing is written.
    assert_eq!(promoted(&mut tpm, &with, &key, &path), Ok(None));
    assert_eq!(Record::read(&path), Ok(Some(with.clone())));
    // A fallback: this system runs again and the seal ahead (for the system that did not
    // come up) opens nothing here. The next signed update replaces it, and `tpm:` stays.
    let other = [(4, [0x11; 32]), over[1]];
    let again = ahead_sealed(&mut tpm, &with, &key, &path, &other).unwrap();
    assert_eq!(again.tpm.as_ref(), Some(&old), "the old seal stays until promotion");
    assert!(
        again
            .next
            .as_ref()
            .is_some_and(|next| !next.is_empty() && Some(next) != with.next.as_ref())
    );
    assert_eq!(Record::read(&path), Ok(Some(again.clone())));
    assert_eq!(unsealed(&mut tpm, &again), Ok((key.clone(), false)));

    // A seal waiting that the TPM could not be asked about (here one that is cut, so no
    // refusal of the PCRs' but another failure) may be this system's: it stays, none is
    // made now, and nothing is written.
    let unknown = Record {
        next: with.next.as_ref().map(|next| next[..next.len() / 2].to_vec()),
        ..again.clone()
    };
    let refused = ahead_sealed(&mut tpm, &unknown, &key, &path, &other).unwrap_err();
    assert!(
        refused.starts_with(AHEAD_NOT_NOW) && refused.contains("not tried"),
        "{refused}"
    );
    assert_eq!(Record::read(&path), Ok(Some(again.clone())));

    // The next system starts (the PCRs move to what was predicted): the seal ahead opens
    // and the old one no longer does.
    tpm.extend(4, &events[0]).unwrap();
    tpm.extend(9, &events[1]).unwrap();
    assert_eq!(unsealed(&mut tpm, &with), Ok((key.clone(), true)));
    // That seal is this system's and not promoted yet: it is not replaced.
    assert_eq!(
        ahead_sealed(&mut tpm, &with, &key, &path, &over),
        Err(AHEAD_NOT_NOW.to_string())
    );
    assert_eq!(Record::read(&path), Ok(Some(again)), "a refusal writes nothing");
    let now = promoted(&mut tpm, &with, &key, &path).unwrap().unwrap();
    assert_eq!((now.tpm.as_ref(), now.next.as_ref()), (with.next.as_ref(), None));
    assert_eq!(Record::read(&path), Ok(Some(now.clone())));
    assert_eq!(unsealed(&mut tpm, &now), Ok((key.clone(), false)));
    assert_eq!(promoted(&mut tpm, &now, &key, &path), Ok(None));
    std::fs::remove_file(&path).unwrap();
}

/// With a PIN the seal that is made ahead is k1's (`tpm-pin-next:`): `tpm-pin:` is kept,
/// and the next system's k1 takes its place once that system runs. No plain `tpm-next:`
/// is made, which would open the state with no PIN.
#[test]
fn tpm_next_seal_ahead_of_the_pin_seals_k1() {
    use crate::tpm::{Tpm, tests};
    let Some((_software, wire)) = tests::software() else {
        return;
    };
    let mut tpm = Tpm(wire);
    tests::measured(&mut tpm);
    tests::lockout_set(&mut tpm, 3, 40);
    let key: [u8; 64] = random();
    let (sealed, parent) = tpm.seal(&key, None).unwrap();
    let record = Record {
        secret: vec![7; 32],
        tpm: Some(sealed),
        parent: Some(parent.clone()),
        ..Record::default()
    };
    let (path, over, events) = ahead_disk("pin", &record);
    let kept = std::env::temp_dir().join(format!("kith-crypt-next-lockout-{}", std::process::id()));
    let _ = std::fs::remove_file(&kept);
    let (with, _) = pin_sealed(&mut tpm, &record, &key, b"40917253", &path, &kept).unwrap();
    let seal = with.pin.clone().unwrap();

    let ahead = ahead_sealed(&mut tpm, &with, &key, &path, &over).unwrap();
    assert_eq!(
        (ahead.pin.as_ref(), ahead.next.as_ref(), ahead.tpm.as_ref()),
        (Some(&seal), None, None)
    );
    assert!(
        ahead
            .pin_next
            .as_ref()
            .is_some_and(|next| !next.is_empty() && *next != seal.k1)
    );
    assert_eq!(Record::read(&path), Ok(Some(ahead.clone())));
    // (Not yet: nothing is promoted.)
    assert_eq!(promoted(&mut tpm, &ahead, &key, &path), Ok(None));
    tpm.extend(4, &events[0]).unwrap();
    tpm.extend(9, &events[1]).unwrap();
    // The seal of k1 for the system before opens no more, the one ahead does, and with
    // it (and the PIN) the state's key.
    assert!(tpm.unseal(&seal.k1, Some(&parent)).is_err());
    let now = promoted(&mut tpm, &ahead, &key, &path).unwrap().unwrap();
    assert_eq!(now.pin.as_ref().map(|pin| &pin.k1), ahead.pin_next.as_ref());
    assert_eq!((now.pin_next.as_ref(), now.tpm.as_ref()), (None, None));
    assert_eq!(
        now.pin.as_ref().map(|pin| (&pin.k2, &pin.wrapped)),
        Some((&seal.k2, &seal.wrapped))
    );
    assert_eq!(Record::read(&path), Ok(Some(now.clone())));
    let (k1, k2) = (
        tpm.unseal(&now.pin.as_ref().unwrap().k1, Some(&parent)).unwrap(),
        tpm.unseal_pin(&seal.k2, b"40917253", Some(&parent)).unwrap(),
    );
    let both = zeroize::Zeroizing::new([&k1[..], &k2[..]].concat());
    assert_eq!(unwrap(&both, &seal.wrapped).as_deref(), Some(&key[..]));
    std::fs::remove_file(&path).unwrap();
    let _ = std::fs::remove_file(&kept);
}

/// No event log that explains the PCRs the TPM holds (here none at all): nothing is
/// predicted, so nothing is sealed ahead.
#[test]
fn tpm_next_no_log_no_prediction() {
    use crate::tpm::{Tpm, tests};
    let Some((_software, wire)) = tests::software() else {
        return;
    };
    let mut tpm = Tpm(wire);
    tests::measured(&mut tpm);
    let boots = crate::os::Boots {
        running: vec![1; 64],
        new: vec![2; 64],
    };
    assert!(ahead_over(&mut tpm, &[], &boots).is_err());
}

/// A promotion that failed (the TPM could not be opened, a write did not read back) is
/// tried again, a few times; one that was done, or refused, is not tried again.
#[test]
fn tpm_next_promotion_is_retried_after_a_failure() {
    let seal = vec![1u8, 2, 3];
    let mut tried = None;
    assert_eq!(promotions_used(&tried, &seal), 0);
    tried = Some(promotion_tried(&tried, &seal, false));
    assert_eq!(promotions_used(&tried, &seal), 1);
    assert!(
        promotions_used(&tried, &seal) < PROMOTE_TRIES,
        "one failure is not the end"
    );
    // (A seal made ahead later is a new one.)
    assert_eq!(promotions_used(&tried, &[9u8]), 0);
    tried = Some(promotion_tried(&tried, &seal, false));
    tried = Some(promotion_tried(&tried, &seal, false));
    assert!(
        promotions_used(&tried, &seal) >= PROMOTE_TRIES,
        "a fault that stays is not tried for ever"
    );
    let done = promotion_tried(&None, &seal, true);
    assert!(promotions_used(&Some(done), &seal) >= PROMOTE_TRIES);
}

/// A wait for the key ends after the limit, starts over with each line typed, and gives
/// the key when it comes first.
#[tokio::test(start_paused = true)]
async fn tpm_next_trial_wait_is_five_minutes_and_a_typed_line_restarts_it() {
    let typed = tokio::sync::Notify::new();
    let five = Duration::from_secs(300);
    let never = || std::future::pending::<u8>();
    let start = tokio::time::Instant::now();
    assert_eq!(given_up(never(), five, &typed).await, None);
    assert_eq!(start.elapsed(), five);
    // A line at four minutes: five more from then.
    let start = tokio::time::Instant::now();
    let line = async {
        tokio::time::sleep(Duration::from_secs(240)).await;
        typed.notify_one();
    };
    let (gave, ()) = tokio::join!(given_up(never(), five, &typed), line);
    assert_eq!(gave, None);
    assert_eq!(start.elapsed(), Duration::from_secs(540));
    // The key before the limit.
    let key = async {
        tokio::time::sleep(Duration::from_secs(299)).await;
        7u8
    };
    assert_eq!(given_up(key, five, &typed).await, Some(7));
    assert_eq!(TRIAL_WAIT, five);
}

/// Against a software TPM (docs/adr-unlock.md, "TPM plus PIN"): a PIN too short for the
/// TPM's lockout is refused and nothing is changed; one it bounds is sealed, `tpm-pin:`
/// written and `tpm:` dropped, the lockout's authorization kept for kithd alone. At the
/// console the PIN opens, a wrong one is counted by the TPM, and once it counted M the
/// right one is refused too, saying when the next is taken; the recovery key still opens.
/// A system other than the one sealed to is asked no PIN.
#[test]
fn tpm_pin_opens_the_state_and_the_tpm_counts_each_wrong_one() {
    use crate::tpm::{CLEAR_FIRST, LOCKED_OUT, Tpm, tests};
    use std::os::unix::fs::PermissionsExt;
    let Some((software, wire)) = tests::software() else {
        return;
    };
    let mut tpm = Tpm(wire);
    tests::measured(&mut tpm);
    tests::lockout_set(&mut tpm, 3, 40);
    let (key, recovery): ([u8; 64], [u8; 16]) = (random(), random());
    let (sealed, parent) = tpm.seal(&key, None).unwrap();
    let at = |what: &str| std::env::temp_dir().join(format!("kith-crypt-pin-{what}-{}", std::process::id()));
    let (path, kept, elsewhere) = (at("disk"), at("lockout"), at("elsewhere"));
    let _ = std::fs::remove_file(&kept);
    std::fs::write(&path, vec![0; AT as usize + ROOM]).unwrap();
    let record = Record {
        secret: vec![7; 32],
        recovery: wrap(&recovery, &key),
        tpm: Some(sealed),
        parent: Some(parent),
        ..Record::default()
    };
    record
        .write(&File::options().read(true).write(true).open(&path).unwrap(), AT)
        .unwrap();

    // 3 wrong ones, one forgotten every 40 seconds: 6 digits are too few.
    let refused = pin_sealed(&mut tpm, &record, &key, b"409172", &path, &kept).unwrap_err();
    assert!(
        refused.contains("the shortest PIN these settings take is 8 digits"),
        "{refused}"
    );
    assert!(!kept.exists() && !tpm.lockout().unwrap().set);
    assert_eq!(Record::read(&path), Ok(Some(record.clone())));

    let pin = "40917253";
    let (with, lockout) = pin_sealed(&mut tpm, &record, &key, pin.as_bytes(), &path, &kept).unwrap();
    assert_eq!((lockout.max, lockout.interval, lockout.set), (3, 40, true));
    assert!(with.tpm.is_none() && with.pin.is_some() && with.parent == record.parent);
    assert_eq!(Record::read(&path), Ok(Some(with.clone())));
    let file = std::fs::metadata(&kept).unwrap();
    assert_eq!((file.len(), file.permissions().mode() & 0o777), (32, 0o600));
    let disk = std::fs::read(&path).unwrap();
    assert!(!holds(&disk, pin.as_bytes()) && !holds(&disk, hex(pin.as_bytes()).as_bytes()));
    // Its lockout authorization held, and not by this node (it keeps none): refused.
    let other = pin_sealed(&mut tpm, &with, &key, pin.as_bytes(), &path, &elsewhere);
    assert_eq!(other.map(drop), Err(CLEAR_FIRST.to_string()));
    assert!(!elsewhere.exists());
    assert_eq!(Record::read(&path), Ok(Some(with.clone())));

    // At the console. (Setting it tried one wrong PIN, to see the TPM count it: 1.)
    let seal = with.pin.clone().unwrap();
    let Tpm(wire) = tpm;
    let way = pin_way(&seal, None, with.parent.as_deref(), || Ok(Tpm(wire))).unwrap();
    let opens = |line: &str| judged(&with, line, Some(&way));
    assert!(matches!(opens(pin), Typed::Opens(opened, By::Pin) if *opened == key));
    assert!(matches!(opens("40917254"), Typed::Wrong));
    // (Not a PIN's shape: not tried, not counted.)
    assert!(matches!(opens("40917"), Typed::Wrong) && matches!(opens("4091725x"), Typed::Wrong));
    assert!(matches!(opens("00000000"), Typed::Wrong));
    match opens(pin) {
        Typed::Refused(why) => assert_eq!(why, format!("{LOCKED_OUT}: the next is taken within 40 seconds")),
        _ => panic!("the right PIN opened while the TPM refused every PIN"),
    }
    assert!(matches!(opens(&shown(&recovery)), Typed::Opens(opened, By::Recovery) if *opened == key));
    drop(way);

    // Another system (a PCR moved): no PIN is asked, so none is counted.
    let mut tpm = Tpm(software.wire());
    tests::measured(&mut tpm);
    let counted = tpm.lockout().unwrap().counter;
    let Tpm(wire) = tpm;
    let refused = pin_way(&seal, None, with.parent.as_deref(), || Ok(Tpm(wire)))
        .err()
        .unwrap();
    assert!(
        refused.contains("this system is not the one the PIN's seal names"),
        "{refused}"
    );
    assert_eq!(Tpm(software.wire()).lockout().unwrap().counter, counted);
    for file in [&path, &kept] {
        std::fs::remove_file(file).unwrap();
    }
}

/// The PIN is answered at the console as anything else that opens nothing, never
/// repeated; one the TPM refuses (every one is, for now) is said so, with when the next
/// is taken; what is not a PIN's shape is not tried at all.
#[tokio::test(start_paused = true)]
async fn pin_kept_nowhere_at_the_console() {
    let (key, recovery): ([u8; 64], [u8; 16]) = (random(), random());
    let record = Record {
        secret: vec![7; 32],
        recovery: wrap(&recovery, &key),
        ..Record::default()
    };
    let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (seen, opened) = (tried.clone(), key.to_vec());
    let pin: Pin = Arc::new(move |typed: &[u8]| {
        seen.lock().unwrap().push(String::from_utf8_lossy(typed).to_string());
        match typed {
            b"40917253" => Err(format!(
                "{}: the next is taken within 40 seconds",
                crate::tpm::LOCKED_OUT
            )),
            b"11111111" => Ok(opened.clone()),
            _ => Err(crate::tpm::NOT_THE_PIN.into()),
        }
    });
    let said = std::cell::RefCell::new(Vec::new());
    let say = |line: &str| said.borrow_mut().push(line.to_string());
    let (told, _) = tokio::sync::watch::channel(None);
    let (type_it, lines) = std::sync::mpsc::channel();
    for line in ["40917254", "40917253", "12345", "4091725x"] {
        type_it.send(line.to_string()).unwrap();
    }
    let waiting = console(record.clone(), lines, &say, &|| true, &told, Some(pin.clone()), None);
    assert!(tokio::time::timeout(Duration::from_secs(60), waiting).await.is_err());
    let refused = format!(
        "kithd: init: {}: the next is taken within 40 seconds",
        crate::tpm::LOCKED_OUT
    );
    assert_eq!(*said.borrow(), [WRONG, refused.as_str(), WRONG, WRONG]);
    assert_eq!(*tried.lock().unwrap(), ["40917254", "40917253"]);
    let (type_it, lines) = std::sync::mpsc::channel();
    type_it.send("11111111".to_string()).unwrap();
    let opened = console(record, lines, &say, &|| true, &told, Some(pin), None).await;
    assert_eq!(opened, (key.to_vec(), By::Pin));
    for typed in ["40917254", "40917253", "11111111"] {
        assert!(
            !said.borrow().iter().any(|line| line.contains(typed)),
            "{typed} was said"
        );
    }
}

/// `kith node pin`: refused unless the owner says this machine's TPM is untried, naming
/// the checklist; refused for what is no PIN, without saying it back; for another node,
/// refused, and passed on to no node (whether a node may pass a PIN on is the owner's
/// call, docs/adr-unlock.md "Open"). The audit log says a PIN was asked for, never which.
#[tokio::test]
async fn pin_kept_nowhere_by_the_api() {
    let ca = crate::pki::Ca::create().unwrap();
    let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
    let (taken, to_x) = answering_as(&x).await;
    let there = at("b", &taken, Some(crate::pki::print_of(&b.cert).unwrap()));
    let shared = shared_with("pin", a, &[there]).await;
    let ask = |name: &str, pin: &str, untried: bool| {
        let given = Json(PinGiven {
            pin: Some(pin.into()),
            untried,
        });
        pin_route(shared.clone(), name.to_string(), given)
    };
    for (name, typed, untried, named) in [
        ("a", "40917253", false, "On hardware: the owner's checklist"),
        // (What the owner's word lets kithd do to the TPM, said where it is asked for.)
        ("a", "40917253", false, "kithd takes the TPM's lockout authorization"),
        ("a", "40917253", false, "only clearing the TPM gives it back"),
        ("a", "40917253", false, "each setting of a PIN tries one wrong PIN"),
        ("a", "4091725x", true, "a PIN is 6 to 32 digits"),
        ("a", "40917", true, "a PIN is 6 to 32 digits"),
        ("b", "40917262", true, "ask node b itself"),
    ] {
        let (status, said) = ask(name, typed, untried).await;
        assert_eq!(status, StatusCode::CONFLICT, "{said}");
        assert!(said.contains(named) && !said.contains(typed), "{said}");
    }
    // Taking a PIN away is asked of the node itself as well.
    let off = Json(PinGiven {
        pin: None,
        untried: false,
    });
    let (status, said) = pin_route(shared.clone(), "b".into(), off).await;
    assert!(
        status == StatusCode::CONFLICT && said.contains("ask node b itself"),
        "{said}"
    );
    assert_eq!(to_x.load(Ordering::SeqCst), 0, "x was sent the PIN");
    let audit = serde_json::to_string(&shared.audit.tail(100).unwrap()).unwrap();
    assert!(audit.contains("\"pin\"") && audit.contains("NodeKey/b"), "{audit}");
    for typed in ["40917253", "4091725x", "40917262"] {
        assert!(!audit.contains(typed), "{typed} is in the audit log");
    }
}

/// The cluster's word takes the TPM's seal away (not `seal`): a PIN's seal stays, and
/// with it the storage key's name it is checked by (a VM lost it so, and was asked no
/// PIN). Locked: the PIN goes, and the name with it.
#[test]
fn tpm_pin_keeps_its_storage_key_name_when_the_seal_goes() {
    let record = Record {
        tpm: Some(vec![5; 40]),
        parent: Some(vec![6; 34]),
        pin: Some(PinSeal::default()),
        ..Record::default()
    };
    let left = ways_left(&record, false, false);
    assert_eq!(
        (left.tpm, left.parent, left.pin),
        (None, record.parent.clone(), record.pin.clone())
    );
    let left = ways_left(&record, false, true);
    assert_eq!((left.tpm, left.parent, left.pin), (None, None, None));
    let left = ways_left(&record, true, true);
    assert_eq!((left.tpm, left.parent), (record.tpm.clone(), record.parent.clone()));
    // Both lines (a power cut while an earlier kithd set the PIN): `tpm:` would open the
    // state with no PIN typed, so it goes, sealed or not.
    let left = ways_left(&record, true, false);
    assert_eq!(
        (left.tpm, left.parent, left.pin),
        (None, record.parent.clone(), record.pin.clone())
    );
    // Nor does such a record open by the TPM alone at the start that finds it.
    assert!(seals(&record).is_empty());
    let alone = Record {
        pin: None,
        ..record.clone()
    };
    assert_eq!(seals(&alone), alone.tpm.iter().collect::<Vec<_>>());
}

async fn pin_route(shared: Arc<Shared>, name: String, given: Json<PinGiven>) -> (StatusCode, String) {
    let answer = pin(State(shared), Extension(Caller::Admin), Named(name), given).await;
    let status = answer.status();
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await.unwrap();
    (status, String::from_utf8_lossy(&body).to_string())
}

async fn fido2_route(shared: Arc<Shared>, name: &str, keys: u64) -> (StatusCode, String) {
    let given = Json(Fido2Given { keys });
    let answer = fido2(State(shared), Extension(Caller::Admin), Named(name.into()), given).await;
    let status = answer.status();
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await.unwrap();
    (status, String::from_utf8_lossy(&body).to_string())
}

/// `kith node key add` and `remove` on a node in no cluster are refused as the passphrase's
/// are (docs/adr-fido2.md section 4): the key of its state is its own to keep, and no
/// touch is asked for. What is not two keys or none is refused first, and the audit log
/// says the verb was asked of the node, never a key.
#[tokio::test]
async fn key_verb_is_refused_on_a_node_in_no_cluster() {
    let dir = crate::scratch::Scratch::new("kithd-key-verb");
    let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
    for keys in [2, 0] {
        let (status, said) = fido2_route(shared.clone(), "a", keys).await;
        assert_eq!(status, StatusCode::CONFLICT, "{said}");
        assert!(said.contains("this node is in no cluster"), "{said}");
    }
    let (status, said) = fido2_route(shared.clone(), "a", 1).await;
    assert!(
        status == StatusCode::CONFLICT && said.contains("one key alone is not a spare"),
        "{said}"
    );
    let audit = serde_json::to_string(&shared.audit.tail(100).unwrap()).unwrap();
    assert!(
        audit.contains("\"fido2\"") && audit.contains("\"no fido2\"") && audit.contains("NodeKey/a"),
        "{audit}"
    );
}

/// Another node's keys are asked of that node, as `pass` does, never enrolled here: the
/// node that is not the one named and does not answer as it is refused, and no touch is
/// asked at this one. A node that is this one, and is not encrypted, says so.
#[tokio::test]
async fn at_node_checks_the_node_name_before_looking_up_the_peer() {
    let ca = crate::pki::Ca::create().unwrap();
    let shared = shared_with("at-node-name", node(&ca, "a"), &[]).await;
    // A name is a single resource name both in the store and in the peer URL.
    for name in ["", "two nodes", "b/c", "b?", "b#"] {
        let why = at_node(&shared, &Caller::Admin, name, "fido2", json!({}))
            .await
            .unwrap_err();
        assert_eq!(why, kith_api::check_name(name).unwrap_err());
    }
    let why = at_node(&shared, &Caller::Admin, "rack-1.b", "fido2", json!({}))
        .await
        .unwrap_err();
    assert!(why.contains("not a node known here"), "{why}");
}

#[tokio::test]
async fn key_verb_is_asked_of_the_node_itself() {
    let ca = crate::pki::Ca::create().unwrap();
    let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
    let (taken, to_x) = answering_as(&x).await;
    let there = at("b", &taken, Some(crate::pki::print_of(&b.cert).unwrap()));
    let shared = shared_with("key-verb", a, &[there]).await;
    let (status, said) = fido2_route(shared.clone(), "b", 2).await;
    assert_eq!(status, StatusCode::CONFLICT, "{said}");
    assert_eq!(to_x.load(Ordering::SeqCst), 0, "x was sent the verb");
    let (status, said) = fido2_route(shared.clone(), "a", 0).await;
    assert!(
        status == StatusCode::CONFLICT && said.contains("not encrypted"),
        "{said}"
    );
    let (status, said) = fido2_route(shared, "a", 2).await;
    assert!(
        status == StatusCode::CONFLICT && said.contains("not encrypted"),
        "{said}"
    );
}

/// The enrolment runs on its own task, so the audit entry is written when the person's
/// request is gone (a CLI that timed out, a dropped connection) as when it is answered: a
/// verb that changed or tried to change a node's keys is never unrecorded.
#[tokio::test]
async fn key_verb_is_audited_when_the_request_is_dropped() {
    let ca = crate::pki::Ca::create().unwrap();
    let shared = shared_with("key-verb-drop", node(&ca, "a"), &[]).await;
    let given = Json(Fido2Given { keys: 0 });
    let asked = fido2(
        State(shared.clone()),
        Extension(Caller::Admin),
        Named("a".into()),
        given,
    );
    // Polled once, then dropped, as a caller that went away.
    tokio::select! {
        biased;
        said = asked => panic!("answered before the task could run: {}", said.status()),
        () = std::future::ready(()) => {}
    }
    let mut audit = String::new();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        audit = serde_json::to_string(&shared.audit.tail(100).unwrap()).unwrap();
        if audit.contains("NodeKey/a") {
            break;
        }
    }
    assert!(audit.contains("\"no fido2\"") && audit.contains("NodeKey/a"), "{audit}");
}

/// A forwarded request that is dropped is let go of, and the audit entry does not say that
/// nothing was changed: the node it was sent to may have applied it.
#[tokio::test]
async fn key_add_forwarded_then_dropped_says_the_node_may_have_applied_it() {
    let ca = crate::pki::Ca::create().unwrap();
    let (a, x) = (node(&ca, "a"), node(&ca, "x"));
    // A node that accepts the connection and never answers.
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let there = at(
        "x",
        &tcp.local_addr().unwrap().to_string(),
        Some(crate::pki::print_of(&x.cert).unwrap()),
    );
    let shared = shared_with("key-fwd-cancel", a, &[there]).await;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asked = fido2_done(
        shared.clone(),
        Caller::Admin,
        "x".into(),
        2,
        Ok(true),
        "fido2",
        Arc::clone(&stop),
    );
    let request = tokio::spawn(asked);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!request.is_finished(), "the forwarded request ended by itself");
    stop.store(true, Ordering::SeqCst);
    let said = request.await.unwrap().unwrap_err();
    assert!(
        said.contains("may have applied it") && said.contains("node x"),
        "{said}"
    );
    let audit = serde_json::to_string(&shared.audit.tail(100).unwrap()).unwrap();
    assert!(
        audit.contains("may have applied it") && !audit.contains("nothing was changed"),
        "{audit}"
    );
    drop(tcp);
}

/// A request that is dropped while the keys are waited for (the client went away) ends the
/// wait at the hardware, rewrites no record whatever is touched after, and is one audit
/// entry that says it was cancelled.
#[tokio::test]
async fn key_add_dropped_mid_wait_stops_the_keys_and_is_audited_as_cancelled() {
    let _alone = enrolling_tests::ONE.lock().await;
    let ca = crate::pki::Ca::create().unwrap();
    let shared = shared_with("key-add-cancel", node(&ca, "cancel-me"), &[]).await;
    // `keep`'s place: it answers that the node is ready, and counts every record it is asked to write.
    let (chosen, mut asked) = tokio::sync::mpsc::channel::<Chosen>(1);
    STOOD_IN.lock().unwrap().push(("cancel-me".into(), chosen));
    let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&written);
    tokio::spawn(async move {
        while let Some((change, done)) = asked.recv().await {
            let said = match change {
                Change::Fido2Ready => Ok(None),
                _ => {
                    counted.fetch_add(1, Ordering::SeqCst);
                    Err("not asked for".to_string())
                }
            };
            let _ = done.send(said);
        }
    });
    let given = Json(Fido2Given { keys: 2 });
    let request = tokio::spawn(fido2(
        State(shared.clone()),
        Extension(Caller::Admin),
        Named("cancel-me".into()),
        given,
    ));
    // Mid-wait: the keys are waited for (one enrolment at a time is held), and nothing has ended.
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if Enrolling::take().is_err() {
            break;
        }
    }
    assert!(Enrolling::take().is_err(), "the keys were not being waited for");
    // The client goes: the request's future is dropped.
    request.abort();
    let mut audit = String::new();
    for _ in 0..250 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        audit = serde_json::to_string(&shared.audit.tail(100).unwrap()).unwrap();
        if audit.contains("NodeKey/cancel-me") && Enrolling::take().is_ok() {
            break;
        }
    }
    // The wait at the hardware ended (the enrolment is let go of), well before its own limit.
    assert!(
        Enrolling::take().is_ok(),
        "the keys are still waited for after the request went"
    );
    assert_eq!(audit.matches("NodeKey/cancel-me").count(), 1, "{audit}");
    assert!(audit.contains("\"fido2\"") && audit.contains("cancelled"), "{audit}");
    assert_eq!(written.load(Ordering::SeqCst), 0, "a record was asked to be written");
}

/// A record that would not fit its room is refused, naming the line that would be cut;
/// only whole `peers:` entries are left out to make it fit.
#[test]
fn crypt_record_too_long_is_refused_not_cut() {
    let path = std::env::temp_dir().join(format!("kith-crypt-long-{}", std::process::id()));
    std::fs::write(&path, vec![0; AT as usize + ROOM]).unwrap();
    let disk = File::options().read(true).write(true).open(&path).unwrap();
    let record = Record {
        secret: vec![7; 32],
        ..Record::default()
    };
    record.write(&disk, AT).unwrap();
    let long = Record {
        tpm: Some(vec![5; 2100]),
        ..record.clone()
    };
    let refused = long.write(&disk, AT).unwrap_err();
    assert!(refused.contains("tpm:"), "{refused}");
    assert_eq!(Record::read(&path), Ok(Some(record.clone())));
    let many = Record {
        peers: (0..400).map(|n| format!("10.0.{n}.1:7443")).collect(),
        ..record
    };
    many.write(&disk, AT).unwrap();
    let read = Record::read(&path).unwrap().unwrap();
    assert!(read.peers.len() > 100 && read.peers.len() < 400);
    assert_eq!(read.peers[..], many.peers[..read.peers.len()]);
    std::fs::remove_file(&path).unwrap();
}

/// A power cut in the record's write leaves the old record or the new one, whichever
/// 512-byte sectors of either copy it cut after; a record an older kithd wrote (one copy,
/// no sum) is read as before (T-0596).
#[test]
fn lock_record_cut_at_any_sector_reads_as_old_or_new() {
    let path = std::env::temp_dir().join(format!("kith-crypt-torn-{}", std::process::id()));
    let old = Record {
        secret: vec![7; 32],
        recovery: vec![1; 16],
        peers: (0..150).map(|n| format!("10.0.{n}.1:7443")).collect(),
        ..Record::default()
    };
    let new = Record {
        secret: vec![8; 32],
        key: Some(vec![9; 64]),
        ..old.clone()
    };
    let fresh = |with: &Record| {
        std::fs::write(&path, vec![0; AT as usize + 3 * ROOM]).unwrap();
        let disk = File::options().read(true).write(true).open(&path).unwrap();
        with.write(&disk, AT).unwrap();
        disk
    };
    let wrote = {
        let disk = fresh(&new);
        let mut whole = vec![0; 2 * ROOM];
        disk.read_exact_at(&mut whole, AT).unwrap();
        whole
    };
    // The new record goes over the old, cut after each sector of the copy and then of
    // the record (the copy is written first): only the sectors before the cut are new,
    // in any order the disk took them.
    for copy_first in [true, false] {
        for sectors in 0..ROOM / 512 {
            for from_end in [false, true] {
                let disk = fresh(&old);
                let (whole, part) = if copy_first { (None, ROOM) } else { (Some(ROOM), 0) };
                if let Some(copy) = whole {
                    disk.write_all_at(&wrote[copy..copy + ROOM], AT + copy as u64).unwrap();
                }
                let range = if from_end {
                    ROOM - 512 * sectors..ROOM
                } else {
                    0..512 * sectors
                };
                let at = part + range.start;
                disk.write_all_at(&wrote[at..part + range.end], AT + at as u64).unwrap();
                let read = Record::read(&path).unwrap().unwrap();
                assert!(read == old || read == new, "cut at {copy_first} {sectors} {from_end}");
            }
        }
    }
    // As an older kithd wrote it: the text alone, in one copy.
    let disk = fresh(&old);
    disk.write_all_at(&vec![0; 2 * ROOM], AT).unwrap();
    let text = old.text();
    let unsummed: String = text
        .lines()
        .filter(|line| !line.starts_with("sum: "))
        .map(|line| format!("{line}\n"))
        .collect();
    disk.write_all_at(unsummed.as_bytes(), AT).unwrap();
    assert_eq!(Record::read(&path), Ok(Some(old.clone())));
    // Both copies damaged: said, not taken as no record.
    disk.write_all_at(b"kith-lock v1\nsum: 00\nsecret: 07", AT).unwrap();
    disk.write_all_at(b"kith-lock v1\nsum: 00\nsecret: 07", AT + ROOM as u64)
        .unwrap();
    assert!(Record::read(&path).unwrap_err().contains("damaged"));
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn crypt_records_are_read_as_written() {
    let record = Record {
        secret: vec![7; 32],
        recovery: vec![1, 2, 3],
        recovery_next: Some(vec![4, 5]),
        key: Some(vec![9; 64]),
        tpm: Some(vec![5; 300]),
        parent: Some(vec![6; 34]),
        pass: Some(Pass {
            cost: COST,
            salt: vec![3; 16],
            wrapped: vec![4; 92],
        }),
        seen: true,
        duress: Some(vec![6; 32]),
        duress_all: Some(vec![8; 32]),
        fido2: Vec::new(),
        pin: Some(PinSeal {
            k1: vec![1; 200],
            k2: vec![2; 200],
            wrapped: vec![3; 104],
        }),
        next: Some(vec![4; 20]),
        pin_next: Some(vec![5; 20]),
        peers: vec!["10.0.0.1:7443".into(), "[fd00::2]:7443".into()],
        unknown: Vec::new(),
    };
    // A tpm-pin: that cannot be read counts as there, and asks no PIN; the rest is read.
    let unread = b"kith-lock v1\nsecret: 0707070707070707070707070707070707070707070707070707070707070707\ntpm-pin: 00 zz\nduress: 0606\n"; // pragma: allowlist secret
    let unread = Record::parse(unread).unwrap();
    assert_eq!(unread.pin, Some(PinSeal::default()));
    assert!(pin_way::<File>(&PinSeal::default(), None, Some(&[0; 34]), || unreachable!()).is_err());
    // A record from before these lines has none of them; a duress line that cannot be
    // a key is none.
    let old = b"kith-lock v1\nsecret: 0707070707070707070707070707070707070707070707070707070707070707\nduress: 0606\n"; // pragma: allowlist secret
    let old = Record::parse(old).unwrap();
    assert_eq!(
        (old.seen, old.duress, old.duress_all, old.parent),
        (false, None, None, None)
    );
    // A tpm-parent: that cannot be read is left out, but counts as there.
    let unread = b"kith-lock v1\nsecret: 0707070707070707070707070707070707070707070707070707070707070707\ntpm: 00\ntpm-parent: 000b06\n"; // pragma: allowlist secret
    assert_eq!(Record::parse(unread).map(|record| record.parent), Some(Some(vec![])));
    let path = std::env::temp_dir().join(format!("kith-crypt-record-{}", std::process::id()));
    let disk = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path);
    let disk = disk.unwrap();
    std::fs::remove_file(&path).unwrap();
    record.write(&disk, AT).unwrap();
    let mut bytes = vec![0; ROOM];
    disk.read_exact_at(&mut bytes, AT).unwrap();
    assert_eq!(Record::parse(&bytes), Some(record.clone()));
    // Without its key and peers; what stood there before does not show through.
    let held = Record {
        key: None,
        peers: vec![],
        ..record.clone()
    };
    held.write(&disk, AT).unwrap();
    disk.read_exact_at(&mut bytes, AT).unwrap();
    assert_eq!(Record::parse(&bytes), Some(held.clone()));
    assert!(!bytes.windows(4).any(|window| window == b"key:"));
    assert_eq!(held.id().len(), 64);
    // More peers than there is room for: the last are left out, the TPM's seal is not.
    let many = Record {
        peers: (0..400).map(|n| format!("10.0.{n}.1:7443")).collect(),
        ..held.clone()
    };
    many.write(&disk, AT).unwrap();
    disk.read_exact_at(&mut bytes, AT).unwrap();
    let read = Record::parse(&bytes).unwrap();
    assert!(read.tpm == held.tpm && read.pass == held.pass && read.peers.len() > 100 && read.peers.len() < 400);
    assert_ne!(held.id(), hex(&held.secret));

    // Nothing there, another format, a secret that is not one: no record.
    assert_eq!(Record::parse(&[0; ROOM]), None);
    assert_eq!(Record::parse(b"kith-lock v2\nsecret: 00\n"), None);
    assert_eq!(Record::parse(b"kith-lock v1\nsecret: 0707\n"), None);
    assert_eq!(Record::parse(b"kith-lock v1\nsecret: zz\n"), None);
    // On a disk, a record that begins as one and is not one, nor is its copy, is an error,
    // not a plain state; one whose copy is whole is the copy.
    disk.write_all_at(b"kith-lock v1\nsecret: zz\n\0", AT).unwrap();
    let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&disk));
    assert_eq!(Record::read(Path::new(&path)).unwrap().unwrap().tpm, held.tpm);
    disk.write_all_at(b"kith-lock v1\nsecret: zz\n\0", AT + ROOM as u64)
        .unwrap();
    assert!(Record::read(Path::new(&path)).is_err());
    disk.write_all_at(&[0; 2 * ROOM], AT).unwrap();
    assert_eq!(Record::read(Path::new(&path)), Ok(None));
    // A partition that cannot be read is said, not taken for no record.
    assert!(Record::read(&std::env::temp_dir()).is_err());
    // Erased: a record that was there is zeros, as read back.
    many.write(&disk, AT).unwrap();
    assert!(Record::read(Path::new(&path)).unwrap().is_some());
    erase(Path::new(&path)).unwrap();
    assert_eq!(Record::read(Path::new(&path)), Err(ERASED.to_string()));
}

/// A seal line of the record that cannot be read is left out (or counts as there and
/// opens nothing) and said, by name; the rest of the record stands.
#[test]
fn crypt_records_say_the_seal_lines_they_could_not_read() {
    let head = "kith-lock v1\nsecret: 0707070707070707070707070707070707070707070707070707070707070707\n"; // pragma: allowlist secret
    let parsed = |lines: &str| {
        let mut said = Vec::new();
        let read = Record::parse_said(format!("{head}{lines}").as_bytes(), &mut |line| {
            said.push(line.to_string())
        });
        (read.unwrap(), said)
    };
    let (read, said) =
        parsed("tpm-next: zz\ntpm-pin-next: 0\ntpm-pin: 00 zz\ntpm-parent: 000b06\npassphrase: later\nduress: 0606\n");
    assert_eq!(
        (&read.next, &read.pin_next, &read.pin, &read.parent, &read.pass),
        (
            &Some(vec![]),
            &Some(vec![]),
            &Some(PinSeal::default()),
            &Some(vec![]),
            &None
        )
    );
    assert_eq!(read.duress, None);
    for name in ["tpm-next:", "tpm-pin-next:", "tpm-pin:", "tpm-parent:", "passphrase:"] {
        assert_eq!(
            said.iter().filter(|line| line.contains(name)).count(),
            1,
            "{name}: {said:?}"
        );
    }
    assert_eq!(said.len(), 5, "{said:?}");
    // An empty one is as unread as a bad one; a good one says nothing.
    assert_eq!(parsed("tpm-next: \n").0.next, Some(vec![]));
    assert_eq!(parsed("tpm-next: \n").1.len(), 1);
    let (read, said) = parsed(
        "tpm: 0102\ntpm-next: 0304\ntpm-pin-next: 0506\ntpm-parent: 000b0000000000000000000000000000000000000000000000000000000000000000\n",
    );
    assert_eq!((read.next, read.pin_next), (Some(vec![3, 4]), Some(vec![5, 6])));
    assert_eq!(said, Vec::<String>::new());
    // A bare name (its space cut off) is as unread as a bad value, not a damaged record.
    let (read, said) = parsed("tpm-next:\ntpm-pin-next:\ntpm-pin:\ntpm-parent:\npassphrase:\nseen: yes\n");
    assert_eq!(
        (read.next, read.pin_next, read.parent),
        (Some(vec![]), Some(vec![]), Some(vec![]))
    );
    assert!(read.seen && read.pin.is_some() && read.pass.is_none());
    assert_eq!(said.len(), 5, "{said:?}");
}

/// The cluster's word, once written, is the record in memory too: a seal dropped from the
/// disk is not written back by a later write of what is in memory.
#[test]
fn crypt_records_in_memory_are_what_the_cluster_left() {
    let record = Record {
        secret: vec![7; 32],
        tpm: Some(vec![1; 20]),
        next: Some(vec![2; 20]),
        parent: Some(vec![0; 34]),
        peers: vec!["10.0.0.2".into()],
        ..Record::default()
    };
    let left = ways_left(&record, false, false);
    assert!(left.next.is_none() && left.tpm.is_none());
    let mut held = record.clone();
    adopt(&mut held, left.clone());
    assert_eq!(held, left);
    assert!(held.next.is_none());
}

/// Against a software TPM: `open` tries `tpm:` and then `tpm-next:`, so a system the
/// seal was made ahead for opens its state with no node asked; one neither names does not.
/// A record with a next seal and no storage key's name is not opened.
#[test]
fn crypt_records_open_by_tpm_next_after_tpm() {
    use crate::tpm::{Tpm, tests};
    let Some((_software, wire)) = tests::software() else {
        return;
    };
    let mut tpm = Tpm(wire);
    tests::measured(&mut tpm);
    let key = vec![3; 64]; // pragma: allowlist secret
    let (now, parent) = tpm.seal(&key, None).unwrap();
    // (The next system: a PCR moves, and the seal is made for it.)
    tpm.extend(0, &[9; 32]).unwrap();
    let (next, _) = tpm.seal(&key, Some(&parent)).unwrap();
    let record = Record {
        secret: vec![7; 32],
        tpm: Some(now.clone()),
        parent: Some(parent.clone()),
        next: Some(next.clone()),
        ..Record::default()
    };
    assert_eq!(unsealed(&mut tpm, &record), Ok((key.clone(), true)));
    // Where `tpm:` opens, it is the one that did.
    tpm.extend(0, &[8; 32]).unwrap();
    let (third, _) = tpm.seal(&key, Some(&parent)).unwrap();
    let then = Record {
        tpm: Some(third),
        ..record.clone()
    };
    assert_eq!(unsealed(&mut tpm, &then), Ok((key.clone(), false)));
    // Neither names this system: the refusal is `tpm:`'s, and said.
    let lost = Record {
        next: Some(next.clone()),
        tpm: Some(now.clone()),
        ..record.clone()
    };
    assert!(
        unsealed(&mut tpm, &lost)
            .unwrap_err()
            .contains("not the system it was sealed for")
    );
    // A next seal that cannot be read opens nothing; the line does not stop `tpm:`.
    let unread = Record {
        next: Some(vec![]),
        tpm: then.tpm.clone(),
        ..record.clone()
    };
    assert_eq!(unsealed(&mut tpm, &unread), Ok((key.clone(), false)));
    // No storage key's name beside a next seal: it is not opened as the old form is.
    let nameless = Record {
        parent: None,
        tpm: then.tpm.clone(),
        ..record.clone()
    };
    assert_eq!(unsealed(&mut tpm, &nameless), Err(NAMELESS.to_string()));
    // And no seal at all is no way in (a key on the disk, or a PIN, is not this one).
    assert_eq!(seals(&record).len(), 2);
    for beside in [
        Record {
            key: Some(key.clone()),
            ..record.clone()
        },
        Record {
            pin: Some(PinSeal::default()),
            ..record.clone()
        },
    ] {
        assert!(seals(&beside).is_empty());
    }
}

/// Against a software TPM: a PIN is asked when `tpm-pin:`'s k1 opens or `tpm-pin-next:`'s
/// does (the same k1, sealed for the next system); when neither does, none is.
#[test]
fn crypt_records_ask_a_pin_by_k1_of_the_next_system() {
    use crate::tpm::{Tpm, tests};
    let Some((software, wire)) = tests::software() else {
        return;
    };
    let mut tpm = Tpm(wire);
    tests::measured(&mut tpm);
    let k1 = k1_of(&[3; 64]);
    let (now, parent) = tpm.seal(&k1[..], None).unwrap();
    tpm.extend(0, &[9; 32]).unwrap();
    let (next, _) = tpm.seal(&k1[..], Some(&parent)).unwrap();
    let seal = PinSeal {
        k1: now,
        k2: vec![1; 10],
        wrapped: vec![2; 10],
    };
    let Tpm(wire) = tpm;
    let asked = pin_way(&seal, Some(&next), Some(&parent), || Ok(Tpm(wire)));
    assert!(asked.is_ok(), "{:?}", asked.err());
    drop(asked);
    // Not named by the next one either (nor by an unreadable one): no PIN is asked.
    let mut tpm = Tpm(software.wire());
    tpm.extend(4, &[9; 32]).unwrap();
    let Tpm(wire) = tpm;
    let refused = pin_way(&seal, Some(&next), Some(&parent), || Ok(Tpm(wire)))
        .err()
        .unwrap();
    assert!(refused.contains("not the one the PIN's seal names"), "{refused}");
    let Tpm(wire) = Tpm(software.wire());
    let refused = pin_way(&seal, Some(&[]), Some(&parent), || Ok(Tpm(wire)))
        .err()
        .unwrap();
    assert!(refused.contains("not the one the PIN's seal names"), "{refused}");
}

/// The cluster's word leaves the next seals as it leaves the ones they stand for: a plain
/// one with the TPM's seal (and never beside a PIN), a PIN's with the PIN.
#[test]
fn crypt_records_keep_their_next_seals_as_the_seals_they_stand_for() {
    let record = Record {
        tpm: Some(vec![5; 40]),
        parent: Some(vec![6; 34]),
        next: Some(vec![7; 40]),
        pin: Some(PinSeal::default()),
        pin_next: Some(vec![8; 40]),
        ..Record::default()
    };
    let left = ways_left(&record, true, false);
    assert_eq!((left.next, left.pin_next), (None, record.pin_next.clone()));
    let left = ways_left(&record, true, true);
    assert_eq!(
        (left.tpm, left.next, left.pin_next),
        (record.tpm.clone(), record.next.clone(), None)
    );
    let left = ways_left(&record, false, true);
    assert_eq!((left.next, left.pin_next, left.parent), (None, None, None));
    let plain = Record {
        pin: None,
        pin_next: None,
        ..record.clone()
    };
    let left = ways_left(&plain, true, false);
    assert_eq!((left.tpm, left.next), (plain.tpm.clone(), plain.next.clone()));
    let left = ways_left(&plain, false, false);
    assert_eq!((left.tpm, left.next, left.parent), (None, None, None));
}

#[test]
fn an_erased_record_says_so() {
    let path = std::env::temp_dir().join(format!("kith-crypt-erased-{}", std::process::id()));
    let disk = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path);
    let disk = disk.unwrap();
    std::fs::remove_file(&path).unwrap();
    disk.set_len(AT + 2 * ROOM as u64).unwrap();
    let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&disk));
    // Never written: no record. Erased: the record is gone, and says so, in either place.
    assert_eq!(Record::read(Path::new(&path)), Ok(None));
    erase(Path::new(&path)).unwrap();
    assert_eq!(Record::read(Path::new(&path)), Err(ERASED.to_string()));
    let mut bytes = vec![0; 2 * ROOM];
    disk.read_exact_at(&mut bytes, AT).unwrap();
    assert!(bytes.starts_with(TOMBSTONE) && bytes[ROOM..].starts_with(TOMBSTONE));
    disk.write_all_at(&[0; ROOM], AT).unwrap();
    assert_eq!(Record::read(Path::new(&path)), Err(ERASED.to_string()));
}

#[test]
fn crypt_keys_are_not_handed_out_beside_a_locked_one() {
    let mut store = kith_api::store::Store::default();
    let mut key = |name: &str, spec: Value| {
        let key = json!({ "apiVersion": "kith.dev/v1", "kind": "NodeKey", "metadata": { "name": name }, "spec": spec });
        store.apply(serde_json::from_value(key).unwrap()).unwrap();
    };
    key("beta", json!({ "id": "aa", "wrapped": "0102" }));
    key("gamma", json!({ "id": "bb", "wrapped": "0304", "locked": true }));
    key("other", json!({ "id": "bb", "wrapped": "0304" }));
    key("delta", json!({ "id": "cc", "wiped": true }));
    assert_eq!(handed_out(&store, "aa"), Some(("beta", "0102")));
    assert_eq!(handed_out(&store, "bb"), None);
    assert_eq!(handed_out(&store, "cc"), None);
    assert_eq!(handed_out(&store, "dd"), None);
}

/// A NodeKey as a node gives it, with what the cluster wrote on it since.
fn node_key(name: &str, spec: Value, status: Value) -> kith_api::Resource {
    let key = json!({
        "apiVersion": "kith.dev/v1", "kind": "NodeKey", "metadata": { "name": name },
        "spec": spec, "status": status,
    });
    serde_json::from_value(key).unwrap()
}

fn stored(keys: &[kith_api::Resource]) -> kith_api::store::Store {
    let mut store = kith_api::store::Store::default();
    for key in keys {
        store.apply(key.clone()).unwrap();
        store.set_status(&key.key(), key.status.clone()).unwrap();
    }
    store
}

/// A duress code as `kith node duress` shows it, its key, and the public key kept.
fn code() -> (String, ring::signature::Ed25519KeyPair, String) {
    use ring::signature::KeyPair;
    let code: [u8; 16] = random();
    let pair = duress_key(&code);
    let public = hex(pair.public_key().as_ref());
    (shown(&code), pair, public)
}

#[tokio::test(start_paused = true)]
async fn duress_looks_wrong() {
    let (key, recovery): ([u8; 64], [u8; 16]) = (random(), random());
    let (duress, _, public) = code();
    let record = Record {
        secret: vec![7; 32],
        recovery: wrap(&recovery, &key),
        pass: Pass::new("correct horse battery", &key, (64, 1)),
        duress: unhex(&public),
        ..Record::default()
    };
    let wrong = shown(&random::<16>());
    // What is typed, what the console says of it, when (by this test's clock: it is
    // paused, and moves only when the console waits), and what was erased.
    let keyboard = |lines: &[&str]| {
        let (type_it, typed) = std::sync::mpsc::channel();
        for line in lines {
            type_it.send(line.to_string()).unwrap();
        }
        (type_it, typed)
    };
    let began = tokio::time::Instant::now();
    let said = std::cell::RefCell::new(Vec::new());
    let say = |line: &str| said.borrow_mut().push((began.elapsed(), line.to_string()));
    // (The disk refuses the first two writes.)
    let erased = std::cell::Cell::new(0);
    let erase = || {
        erased.set(erased.get() + 1);
        erased.get() >= 3
    };
    let (told, _) = tokio::sync::watch::channel(None);

    // A wrong key, the duress code, the recovery key itself, a wrong passphrase: all
    // typed before the first is answered.
    let (_open, lines) = keyboard(&[&wrong, &duress, &shown(&recovery), "correct horse batterz"]);
    let waiting = console(record.clone(), lines, &say, &erase, &told, None, None);
    let opened = tokio::time::timeout(Duration::from_secs(60), waiting).await;
    assert!(opened.is_err(), "after a duress code nothing typed opens the state");
    // Each is answered with the same words, ANSWER after it was read, the duress code
    // as the wrong key before it; none waited behind another's answer.
    let answers: Vec<(Duration, String)> = (1..=4).map(|_| (ANSWER, WRONG.to_string())).collect();
    assert_eq!(*said.borrow(), answers);
    assert_eq!(
        erased.get(),
        3,
        "the record is erased by the duress code alone: again until the disk took it"
    );
    assert!(told.borrow().is_some(), "and its key is there to tell the cluster with");

    // With no duress code typed, the same wrong key is answered so, and the recovery
    // key opens: typed after it, a moment later.
    said.borrow_mut().clear();
    let (began, (told, _)) = (began.elapsed(), tokio::sync::watch::channel(None));
    let (type_it, lines) = keyboard(&[&wrong]);
    let later = async {
        tokio::time::sleep(ANSWER + Duration::from_secs(1)).await;
        type_it.send(shown(&recovery)).unwrap();
        std::future::pending::<()>().await
    };
    let opened = tokio::select! {
        opened = console(record.clone(), lines, &say, &erase, &told, None, None) => opened,
        () = later => unreachable!(),
    };
    assert_eq!(opened, (key.to_vec(), By::Recovery));
    assert_eq!(*said.borrow(), [(began + ANSWER, WRONG.to_string())]);
    assert_eq!(erased.get(), 3);
    // A record that names no duress code takes that code for a wrong key.
    let none = Record { duress: None, ..record };
    assert!(matches!(judged(&none, &duress, None), Typed::Wrong));
}

/// `do=ACTION` on `NodeKey/n` as an admin: the status and what it said.
async fn locked(shared: &Arc<Shared>, action: &str) -> (StatusCode, String) {
    let asked = Query(BTreeMap::from([("do".to_string(), action.to_string())]));
    let answer = set(
        State(shared.clone()),
        Extension(Caller::Admin),
        Named("n".into()),
        asked,
    )
    .await;
    let status = answer.status();
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// A cluster holding `NodeKey/n` with this spec, as a node's key is kept.
async fn holding(tag: &str, spec: Value) -> (crate::scratch::Scratch, Arc<Shared>) {
    let dir = crate::scratch::Scratch::new(&format!("kithd-{tag}"));
    let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
    shared
        .store
        .lock()
        .unwrap()
        .store
        .apply(node_key("n", spec, json!({})))
        .unwrap();
    (dir, shared)
}

fn spec_of(shared: &Arc<Shared>) -> Value {
    shared
        .store
        .lock()
        .unwrap()
        .store
        .get("NodeKey/n")
        .unwrap()
        .spec
        .clone()
}

/// `unlock` of a forgotten key takes the key away (it is a Delete), so the node, which
/// gives its key again as a new node does, is the one to hold it: the store side of what
/// netboot.sh used to check through a live machine (T-1339).
#[tokio::test]
async fn unlock_of_a_forgotten_key_takes_it_away() {
    let forgotten = json!({ "id": "aa", "forgotten": true, "duress": "d1", "duressAll": "d2" });
    let (_dir, shared) = holding("unlock-forgotten", forgotten).await;
    let (status, said) = locked(&shared, "unlock").await;
    assert_eq!(status, StatusCode::OK, "{said}");
    assert!(
        shared.store.lock().unwrap().store.get("NodeKey/n").is_none(),
        "the forgotten key is still held"
    );
}

/// A leaked per-node duress code is revoked while the key is forgotten (T-0879): that
/// takes the node's own code and nothing else, and the key stays forgotten; the other
/// actions on a forgotten key are refused as before, and a wiped key has no code to take.
#[tokio::test]
async fn no_duress_on_a_forgotten_key() {
    let forgotten = json!({ "id": "aa", "forgotten": true, "duress": "d1", "duressAll": "d2" });
    let (_dir, shared) = holding("no-duress-forgotten", forgotten.clone()).await;
    let (status, said) = locked(&shared, "no-duress").await;
    assert_eq!(status, StatusCode::OK, "{said}");
    assert_eq!(
        spec_of(&shared),
        json!({ "id": "aa", "forgotten": true, "duressAll": "d2" })
    );
    // Every other action but unlock and wipe is refused, and changes nothing.
    let after = spec_of(&shared);
    for action in ["lock", "seal", "unseal", "duress", "bogus"] {
        let (status, said) = locked(&shared, action).await;
        assert_eq!(status, StatusCode::CONFLICT, "{action}: {said}");
        assert!(
            said.contains("`kith node unlock n` has it held again"),
            "{action}: {said}"
        );
    }
    assert_eq!(spec_of(&shared), after);
    // Wiped: no code is there to take, and it is refused as a wiped key is.
    let (_dir, wiped) = holding("no-duress-wiped", json!({ "id": "aa", "wiped": true, "duress": "d1" })).await;
    let (status, said) = locked(&wiped, "no-duress").await;
    assert_eq!(status, StatusCode::CONFLICT, "{said}");
    assert!(said.contains("was wiped"), "{said}");
    assert_eq!(spec_of(&wiped)["duress"], "d1");
    // A key not forgotten takes it as it did.
    let (_dir, held) = holding("no-duress-held", json!({ "id": "aa", "wrapped": "00", "duress": "d1" })).await;
    assert_eq!(locked(&held, "no-duress").await.0, StatusCode::OK);
    assert!(spec_of(&held).get("duress").is_none());
}

/// After that, the code once typed at the node (`/v1/forget`) forgets nothing more, and
/// the cluster's code still does.
#[tokio::test]
async fn a_revoked_duress_code_forgets_nothing() {
    let (_, own, own_public) = code();
    let (_, all, all_public) = code();
    let spec = json!({ "id": "aa", "forgotten": true, "duress": own_public, "duressAll": all_public });
    let (_dir, shared) = holding("revoked-duress", spec).await;
    let nonce = [5; 32];
    let typed = |pair: &ring::signature::Ed25519KeyPair| {
        let signature = pair.sign(&forget_text("aa", &nonce));
        let state = shared.store.lock().unwrap();
        forgetting(&state.store, "aa", &nonce, signature.as_ref())
    };
    assert_eq!(typed(&own).len(), 1);
    assert_eq!(locked(&shared, "no-duress").await.0, StatusCode::OK);
    assert!(typed(&own).is_empty());
    assert_eq!(typed(&all).len(), 1);
}

#[test]
fn forgotten_keys_written_over_are_put_back() {
    let wrapped = json!({ "id": "a", "wrapped": "00" });
    let change = |before: Value, after: Value| kith_api::store::Change {
        action: kith_api::store::Action::Updated,
        before: Some(node_key("n", before, json!({}))),
        after: node_key("n", after, json!({})),
    };
    let done = kith_store::Done::Changes(vec![
        // A lock made from what the store held before the duress code was taken.
        change(json!({ "id": "a", "forgotten": true }), wrapped.clone()),
        change(json!({ "id": "a", "wiped": true }), wrapped.clone()),
        // A wipe of a forgotten key, and a write to a key that was never forgotten.
        change(
            json!({ "id": "a", "forgotten": true }),
            json!({ "id": "a", "wiped": true }),
        ),
        change(wrapped.clone(), json!({ "id": "a", "wrapped": "00", "locked": true })),
    ]);
    let back: Vec<Value> = put_back(&done).into_iter().map(|key| key.spec).collect();
    assert_eq!(
        back,
        [
            json!({ "id": "a", "forgotten": true }),
            json!({ "id": "a", "wiped": true })
        ]
    );
    assert!(put_back(&kith_store::Done::Nothing).is_empty());
}

#[tokio::test]
async fn node_key_registration_rechecks_a_stale_absence() {
    use crate::cluster::pinned_peer::{node, shared_of};
    let ca = crate::pki::Ca::create().unwrap();
    let cluster = crate::cluster::Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
    let shared = shared_of("key-offer", cluster, &[]).await;
    let offer = || to_hold("a", "aa", &[7; 32], &[9; 32]);
    let held = || {
        shared
            .store
            .lock()
            .unwrap()
            .store
            .get("NodeKey/a")
            .map(|key| key.spec.clone())
    };
    assert!(held().is_none());
    // Both decisions saw an empty store. The first registration is now committed.
    let stale = offer();
    register_key(&shared, offer()).await.unwrap();
    let first = held().unwrap();
    assert_eq!(first["id"], "aa");
    let before = shared.raft.metrics().borrow().last_applied;
    register_key(&shared, stale).await.unwrap();
    assert!(held().as_ref() == Some(&first), "the committed registration changed");
    assert_eq!(
        shared.raft.metrics().borrow().last_applied,
        before,
        "duplicate proposal"
    );
}

/// The store drops its log after a write that takes a wrapped key out (kith-store's
/// `wrapped`): it has to read a NodeKey as this writes it as holding one, and one a
/// forget writes as holding none.
#[test]
fn forgotten_key_as_kithd_writes_it_is_seen_by_the_store() {
    let id = "aa";
    let mut written = to_hold("a", id, &[7; 32], &[9; 32]);
    assert!(kith_store::wrapped(&written).is_some_and(|wrapped| unhex(wrapped).is_some()));
    let (_, own, own_public) = code();
    written.spec["duress"] = own_public.into();
    let nonce = [5; 32];
    let wiped = forgetting(
        &stored(&[written]),
        id,
        &nonce,
        own.sign(&forget_text(id, &nonce)).as_ref(),
    );
    assert_eq!(wiped.len(), 1);
    assert_eq!(kith_store::wrapped(&wiped[0]), None);
}

#[test]
fn duress_all_forgets_every_key_and_exists_only_once_made() {
    let (_, pair, public) = code();
    let (_, own, own_public) = code();
    let seen = json!({ "recoverySeen": true });
    let held = |name: &str, id: &str| node_key(name, json!({ "id": id, "wrapped": "0102" }), seen.clone());
    let nonce = [5; 32];
    let signed = |pair: &ring::signature::Ed25519KeyPair, id: &str| pair.sign(&forget_text(id, &nonce));
    let keys = |store: &kith_api::store::Store, id: &str, pair: &ring::signature::Ed25519KeyPair| {
        let wiped = forgetting(store, id, &nonce, signed(pair, id).as_ref());
        let said = |key: &kith_api::Resource| (key.metadata.name.clone(), key.spec.clone());
        wiped.iter().map(said).collect::<Vec<(String, Value)>>()
    };
    // No admin made a code: whatever signs, nothing is forgotten.
    let mut plain = vec![held("a", "aa"), held("b", "bb"), held("c", "cc")];
    assert!(keys(&stored(&plain), "aa", &pair).is_empty());
    // The cluster's code, on every NodeKey there was when it was made (c came later),
    // and a's own beside it.
    for key in &mut plain[..2] {
        key.spec["duressAll"] = public.clone().into();
    }
    plain[0].spec["duress"] = own_public.into();
    let (_, bs, bs_public) = code();
    plain[1].spec["duress"] = bs_public.clone().into();
    let store = stored(&plain);
    // a's own code forgets a's key alone; the cluster's, typed at a, every key under it:
    // a's record is erased (wiped), b has its record and its recovery key (forgotten).
    let wiped = ("a".to_string(), json!({ "id": "aa", "wiped": true }));
    assert_eq!(keys(&store, "aa", &own), std::slice::from_ref(&wiped));
    let forgotten = json!({ "id": "bb", "forgotten": true, "duress": bs_public, "duressAll": public });
    assert_eq!(keys(&store, "aa", &pair), [wiped, ("b".to_string(), forgotten)]);
    // (Signed for another disk than the one asked for, or by a's code for b: nothing.)
    let other = forgetting(&store, "bb", &nonce, signed(&pair, "aa").as_ref());
    assert!(other.is_empty() && keys(&store, "bb", &own).is_empty());
    // Forgotten, neither is handed out, and c is as it was.
    let mut store = store;
    for key in forgetting(&store, "aa", &nonce, signed(&pair, "aa").as_ref()) {
        store.apply(key).unwrap();
    }
    assert_eq!((handed_out(&store, "aa"), handed_out(&store, "bb")), (None, None));
    assert_eq!(handed_out(&store, "cc"), Some(("c", "0102")));
    // And a code that was used forgets nothing more at a (wiped, it asks nothing).
    assert!(keys(&store, "aa", &pair).is_empty());
    // b, forgotten, was off when the cluster's code was used: typed at b later, that
    // code (and b's own) erases its record too (wiped), and no other key with it.
    let gone = ("b".to_string(), json!({ "id": "bb", "wiped": true }));
    assert_eq!(keys(&store, "bb", &pair), std::slice::from_ref(&gone));
    assert_eq!(keys(&store, "bb", &bs), [gone]);
    assert!(keys(&store, "aa", &own).is_empty());

    // No code for all while a node under it has a recovery key nobody was shown.
    let unseen = node_key(
        "d",
        json!({ "id": "dd", "wrapped": "0102" }),
        json!({ "sealed": false }),
    );
    let never = node_key("e", json!({ "id": "ee", "wrapped": "0102" }), Value::Null);
    assert_eq!(never_shown(&[held("a", "aa"), unseen, never]), ["d", "e"]);
    assert!(never_shown(&[held("a", "aa")]).is_empty());
}

#[test]
fn duress_all_off_and_anew_reach_a_forgotten_key() {
    let (_, old, old_public) = code();
    let (_, new, new_public) = code();
    let seen = json!({ "recoverySeen": true });
    let nonce = [5; 32];
    let held = |name: &str, id: &str| {
        let spec = json!({ "id": id, "wrapped": "0102", "duressAll": old_public });
        node_key(name, spec, seen.clone())
    };
    let erases = |store: &kith_api::store::Store, pair: &ring::signature::Ed25519KeyPair| {
        let signature = pair.sign(&forget_text("bb", &nonce));
        let wiped = forgetting(store, "bb", &nonce, signature.as_ref());
        wiped.iter().any(|key| key.spec["wiped"] == true)
    };
    // The code used at a: a is wiped, b forgotten (it keeps the code).
    let mut store = stored(&[held("a", "aa"), held("b", "bb")]);
    let signature = old.sign(&forget_text("aa", &nonce));
    for key in forgetting(&store, "aa", &nonce, signature.as_ref()) {
        store.apply(key).unwrap();
    }
    assert!(erases(&store, &old));
    // Revoked (`--off`): it reaches the forgotten key, which stays forgotten and is not
    // erased by the revoked code.
    let (mut revoked, mut anew) = (under_all(&store), under_all(&store));
    assert_eq!(revoked.len(), 1);
    code_all(&mut revoked, None);
    assert!(gone(&revoked[0]) && revoked[0].spec.get("duressAll").is_none());
    let mut off = store.clone();
    off.apply(revoked.remove(0)).unwrap();
    assert!(!erases(&off, &old));
    // A new code for all replaces the old one there: it erases the node, the old one no more.
    code_all(&mut anew, Some(&new_public));
    store.apply(anew.remove(0)).unwrap();
    assert!(erases(&store, &new) && !erases(&store, &old));
}

#[test]
fn forget_unproven_is_refused() {
    let (_, pair, public) = code();
    let key = node_key(
        "a",
        json!({ "id": "aa", "wrapped": "0102", "duress": public }),
        Value::Null,
    );
    let store = stored(&[key]);
    let forgot = |nonce: &[u8], signature: &[u8]| !forgetting(&store, "aa", nonce, signature).is_empty();
    // A copy of the disk has its id, its secret and the code's public key, not the code:
    // signed with another key, with the public key itself, or not at all.
    let nonce = given("aa".into());
    let (_, copy, _) = code();
    assert!(!forgot(&nonce, copy.sign(&forget_text("aa", &nonce)).as_ref()));
    assert!(!forgot(&nonce, &unhex(&public).unwrap()) && !forgot(&nonce, &[]));
    // The code's key over the number just given is taken: once.
    let signature = pair.sign(&forget_text("aa", &nonce));
    assert!(taken("aa", &nonce) && forgot(&nonce, signature.as_ref()));
    assert!(!taken("aa", &nonce), "an answer sent a second time");
    // A number that was given for another disk, one never given, and one given more
    // than a minute ago: none is taken.
    let other = given("bb".into());
    assert!(!taken("aa", &other) && !taken("aa", &[9; 32]));
    let old = std::time::Instant::now().checked_sub(FRESH + Duration::from_secs(1));
    GIVEN.lock().unwrap().push_back((old.unwrap(), "aa".into(), [3; 32]));
    assert!(!taken("aa", &[3; 32]), "an answer to an old number");
    // And a signature over another number than the one sent with it opens nothing.
    let next = given("aa".into());
    assert!(taken("aa", &next) && !forgot(&next, signature.as_ref()));
    // Whoever keeps asking has the oldest numbers forgotten, not the room grow.
    let first = given("aa".into());
    for _ in 0..OUTSTANDING {
        given("zz".into());
    }
    assert!(!taken("aa", &first) && GIVEN.lock().unwrap().len() == OUTSTANDING);
}

#[test]
fn new_recovery_key_opens_and_the_old_one_does_not() {
    let (key, old): ([u8; 64], [u8; 16]) = (random(), random());
    let record = Record {
        secret: vec![7; 32],
        recovery: wrap(&old, &key),
        ..Record::default()
    };
    assert!(matches!(judged(&record, &shown(&old), None), Typed::Opens(opened, By::Recovery) if *opened == key));
    let (with, new) = renewed(&record, &key);
    assert!(matches!(judged(&with, &new, None), Typed::Opens(opened, By::Recovery) if *opened == key));
    assert!(matches!(judged(&with, &shown(&old), None), Typed::Wrong));
    // Whoever asked was shown it; nothing else of the record changed, and the key
    // shown is not in it.
    assert!(with.seen && !record.seen && new != shown(&old));
    let same = Record {
        recovery: record.recovery.clone(),
        seen: false,
        ..with.clone()
    };
    assert_eq!(same, record);
    assert!(!with.text().contains(&new.replace('-', "")));
}

#[test]
fn unseen_recovery_keys_are_warned_of_until_one_was_shown() {
    let held = |name: &str, status: Value| node_key(name, json!({ "id": name, "wrapped": "0102" }), status);
    // No node's state is encrypted: nothing to say.
    assert_eq!(unseen(&stored(&[])), None);
    // Installed with nobody watching, and sealed or not: said, with a node to ask.
    let nobody = [held("a", Value::Null), held("b", json!({ "sealed": true }))];
    let warning = unseen(&stored(&nobody)).unwrap();
    assert!(warning.contains("nobody was shown") && warning.contains("`kith node recovery a`"));
    // One of them was shown its key (`kith node recovery`, or typed at its console): no more.
    let one = [held("a", Value::Null), held("b", json!({ "recoverySeen": true }))];
    assert_eq!(unseen(&stored(&one)), None);
    // A wiped node's key opens nothing, shown or not.
    let mut wiped = held("c", json!({ "recoverySeen": true }));
    wiped.spec = json!({ "id": "c", "wiped": true });
    assert!(unseen(&stored(&[held("a", Value::Null), wiped.clone()])).is_some());
    assert_eq!(unseen(&stored(&[wiped])), None);
}
