use crate::crypt::*;

/// A config partition as a file of `size` bytes, at a path no other test uses.
fn config(dir: &Path, name: &str, size: u64) -> PathBuf {
    let path = dir.join(name);
    let disk = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    disk.set_len(size).unwrap();
    path
}

#[test]
fn the_key_secret_and_recovery_key_are_the_installers_shape() {
    let (key, secret, recovery) = draw();
    assert_eq!((key.len(), secret.len(), recovery.len()), (64, 32, 16));
    let record = sealed_record(&key, &secret, &recovery);
    assert_eq!(record.plain_key(), Some(&key[..]));
    assert_eq!(record.secret, secret.to_vec());
    assert_eq!(unwrap(&recovery, &record.recovery).as_deref(), Some(&key[..]));
}

#[test]
fn a_node_in_the_installer_or_not_drained_or_already_marked_or_encrypted_is_refused() {
    let disks = crate::scratch::Scratch::new("kith-encrypt");
    let path = config(&disks, "refuse", 8 << 20);
    assert_eq!(may_encrypt(&path, Ok(()), false, "a"), Ok(()));
    assert!(may_encrypt(&path, Ok(()), true, "a").unwrap_err().contains("installer"));
    let not = Err("drain a first".to_string());
    assert!(
        may_encrypt(&path, not, false, "a")
            .unwrap_err()
            .contains("drain a first")
    );
    let disk = File::options().read(true).write(true).open(&path).unwrap();
    crate::in_place::mark(&disk).unwrap();
    assert!(
        may_encrypt(&path, Ok(()), false, "a")
            .unwrap_err()
            .contains("already marked")
    );
    cancel_encrypt(&path).unwrap();
    begin_encrypt(&path).unwrap();
    assert!(
        may_encrypt(&path, Ok(()), false, "a")
            .unwrap_err()
            .contains("already encrypted")
    );
}

#[test]
fn the_record_says_its_recovery_key_was_seen() {
    // (It is shown to the asker in the answer: a record with `seen` false would have the
    // cluster warn that nobody was shown one, and refuse `duress --all`.)
    let disks = crate::scratch::Scratch::new("kith-encrypt");
    let path = config(&disks, "seen", 8 << 20);
    begin_encrypt(&path).unwrap();
    assert!(Record::read(&path).unwrap().expect("the lock record").seen);
}

#[test]
fn a_plain_state_under_a_record_is_told_from_one_that_is_encrypted() {
    // (An ext4 magic at byte 1080 of the device and none on what the record's key maps.)
    let disks = crate::scratch::Scratch::new("kith-encrypt");
    let magic = |name: &str, there: bool| {
        let path = config(&disks, name, 8 << 20);
        if there {
            let file = File::options().write(true).open(&path).unwrap();
            file.write_all_at(&[0x53, 0xef], 1080).unwrap();
        }
        path
    };
    let (plain, other) = (magic("ext-plain", true), magic("ext-other", false));
    assert!(plain_under_a_record(&plain, &other));
    assert!(!plain_under_a_record(&other, &plain));
    assert!(!plain_under_a_record(&plain, &plain));
    assert!(!plain_under_a_record(&other, &other));
    assert!(!plain_under_a_record(&other.with_extension("none"), &other));
}

/// What `encrypt_by` answered a node `a` (and wrote to its audit log), asked as `caller`.
struct Asked {
    status: StatusCode,
    body: Value,
    audit: String,
}

/// Asks the handler for `a`, a node of a cluster of its own, with `config` as its config
/// partition. `drained` puts the drain record on a, and `running` a Workload on it.
async fn ask(
    tag: &str,
    caller: Caller,
    cancel: bool,
    (drained, running, installing): (bool, bool, bool),
    config: Option<PathBuf>,
) -> Asked {
    use crate::cluster::pinned_peer::{at, node, shared_with};
    let ca = crate::pki::Ca::create().unwrap();
    let shared = shared_with(tag, node(&ca, "a"), &[at("a", "127.0.0.1:1", None)]).await;
    let sources = [
        (
            drained,
            "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: a}\nspec: {unschedulable: true, taints: [{key: kith.dev/drain, effect: noExecute}]}\n",
        ),
        (
            running,
            "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {name: w}\nspec: {template: {containers: [{name: run, image: img}]}}\n",
        ),
    ];
    {
        let mut state = shared.store.lock().unwrap();
        for (_, source) in sources.iter().filter(|(on, _)| *on) {
            let resource = kith_api::Resource::from_source(source).unwrap().remove(0).unwrap();
            state.store.apply(resource).unwrap();
        }
        if running {
            let nodes = json!({ "nodes": { "0": "a" } });
            state.store.set_status("Workload/default/w", Some(nodes)).unwrap();
        }
    }
    let esp = config
        .as_ref()
        .and_then(|path| path.parent())
        .map(|dir| dir.join("EFI/Linux"));
    let slots = move || match esp {
        Some(dir) if dir.exists() => crate::os::in_place_slots_at(&dir),
        _ => Ok(()),
    };
    let at_config = move || config.clone();
    let answer = encrypt_by(&shared, &caller, "a", cancel, &at_config, &move || installing, slots).await;
    let status = answer.status();
    assert_eq!(answer.headers()["cache-control"], "no-store");
    let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap();
    let log = shared.scratch.get().unwrap().join("audit.log");
    Asked {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        audit: std::fs::read_to_string(log).unwrap_or_default(),
    }
}

fn why(asked: &Asked) -> String {
    asked.body["error"].as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn in_place_slots_an_old_fallback_refuses_the_request_before_writing() {
    let disks = crate::scratch::Scratch::new("kith-encrypt-fallback");
    let path = config(&disks, "config", 1 << 20);
    let esp = disks.join("EFI/Linux");
    std::fs::create_dir_all(&esp).unwrap();
    let image = crate::predict::tests::with_osrel;
    std::fs::write(esp.join("kith-2-a.efi"), image("ID=kith\nKITH_IN_PLACE=1\n")).unwrap();
    std::fs::write(esp.join("kith-1-b.efi"), image("ID=kith\n")).unwrap();
    let asked = ask(
        "enc-old",
        Caller::Admin,
        false,
        (true, false, false),
        Some(path.clone()),
    )
    .await;
    assert_eq!(asked.status, StatusCode::CONFLICT);
    assert!(why(&asked).contains("kith-1-b.efi"));
    assert!(std::fs::read(path).unwrap().iter().all(|byte| *byte == 0));
}

#[tokio::test]
async fn the_verb_shows_the_recovery_key_in_its_answer_and_in_no_audit_line() {
    let disks = crate::scratch::Scratch::new("kith-encrypt");
    let path = config(&disks, "verb-ok", 8 << 20);
    let asked = ask("enc-ok", Caller::Admin, false, (true, false, false), Some(path.clone())).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", why(&asked));
    let text = asked.body["recovery"].as_str().expect("the recovery key").to_string();
    let record = Record::read(&path).unwrap().expect("the lock record");
    let recovery = typed(&text).expect("the key as it is shown");
    assert_eq!(unwrap(&recovery, &record.recovery).as_deref(), record.plain_key());
    assert!(record.seen && crate::in_place::marked(&File::open(&path).unwrap()).unwrap());
    // The audit log says the verb was done, to what, and by whom: and not the key.
    assert!(asked.audit.contains("\"verb\":\"encrypt\"") && asked.audit.contains("NodeKey/a"));
    let bare: String = text.chars().filter(|c| c.is_alphanumeric()).collect();
    for secret in [text, bare] {
        assert!(!asked.audit.contains(&secret), "the recovery key is in the audit log");
    }
}

#[tokio::test]
async fn the_verb_is_refused_with_the_state_as_it_was_and_no_key_in_the_audit_log() {
    let disks = crate::scratch::Scratch::new("kith-encrypt");
    let (plain, over) = (
        config(&disks, "verb-plain", 8 << 20),
        config(&disks, "verb-installing", 8 << 20),
    );
    let refused = |asked: &Asked, status, says: &str| {
        assert_eq!(asked.status, status, "{}", why(asked));
        assert!(why(asked).contains(says), "{}", why(asked));
        assert!(asked.body.get("recovery").is_none() && asked.audit.contains("\"ok\":false"));
    };
    let one = |on: &Path| (Some(on.to_path_buf()), Some(on.to_path_buf()));
    let (config_a, config_b) = one(&plain);
    let carol = Caller::Identity("carol".into());
    let by = |tag, caller, cancel, flags, config| ask(tag, caller, cancel, flags, config);
    // Someone who may not apply NodeKeys.
    let asked = by("enc-403", carol, false, (true, false, false), config_a).await;
    assert_eq!(asked.status, StatusCode::FORBIDDEN);
    // Not drained: no drain record, or one with a Workload still on the node.
    let asked = by("enc-undrained", Caller::Admin, false, (false, false, false), config_b).await;
    refused(&asked, StatusCode::CONFLICT, "drain a first");
    let asked = by(
        "enc-running",
        Caller::Admin,
        false,
        (true, true, false),
        Some(plain.clone()),
    )
    .await;
    refused(&asked, StatusCode::CONFLICT, "still runs 1 thing(s)");
    // In the installer; with no config partition.
    let asked = by("enc-installing", Caller::Admin, false, (true, false, true), Some(over)).await;
    refused(&asked, StatusCode::CONFLICT, "installer");
    let asked = by("enc-nodisk", Caller::Admin, false, (true, false, false), None).await;
    refused(&asked, StatusCode::CONFLICT, "no partition is labelled config");
    // Nothing of that touched the partition.
    assert!(matches!(Record::read(&plain), Ok(None)));
    assert!(!crate::in_place::marked(&File::open(&plain).unwrap()).unwrap());
}

#[tokio::test]
async fn the_verb_is_refused_in_no_cluster_and_cancel_takes_the_marker_away() {
    let dir = crate::scratch::Scratch::new("kithd-pinned-enc-nocluster");
    let alone = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
    let none = || None;
    let answer = encrypt_by(&alone, &Caller::Admin, "a", false, &none, &|| false, || Ok(())).await;
    assert_eq!(answer.status(), StatusCode::CONFLICT);
    let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap();
    let said = String::from_utf8_lossy(&bytes).to_string();
    assert!(said.contains("in no cluster") && said.contains("needs one"), "{said}");

    let disks = crate::scratch::Scratch::new("kith-encrypt");
    let path = config(&disks, "verb-cancel", 8 << 20);
    let marked = begin_encrypt(&path).unwrap();
    let asked = ask(
        "enc-cancel",
        Caller::Admin,
        true,
        (false, false, false),
        Some(path.clone()),
    )
    .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", why(&asked));
    assert_eq!(asked.body["cancelled"], true);
    assert!(matches!(Record::read(&path), Ok(None)));
    assert!(!crate::in_place::marked(&File::open(&path).unwrap()).unwrap());
    assert!(!asked.audit.contains(&marked));
}

#[test]
fn the_record_is_written_then_marked_and_its_recovery_key_is_the_one_shown() {
    let disks = crate::scratch::Scratch::new("kith-encrypt");
    let path = config(&disks, "begin", 8 << 20);
    let text = begin_encrypt(&path).unwrap();
    let record = Record::read(&path).unwrap().expect("the lock record");
    let disk = File::open(&path).unwrap();
    assert!(crate::in_place::marked(&disk).unwrap());
    let recovery = typed(&text).expect("the recovery key, as it is shown");
    assert_eq!(unwrap(&recovery, &record.recovery).as_deref(), record.plain_key());
}

#[test]
fn a_marker_that_cannot_be_put_takes_the_record_back() {
    // (A journal begun with no marker: `in_place::mark` will not put the marker over it, so
    // the record written before the marker is taken back.)
    let disks = crate::scratch::Scratch::new("kith-encrypt");
    let path = config(&disks, "short", 8 << 20);
    let disk = File::options().write(true).open(&path).unwrap();
    disk.write_all_at(&[1], (128 << 10) + ROOM as u64).unwrap();
    assert!(begin_encrypt(&path).is_err());
    assert!(matches!(Record::read(&path), Ok(None)));
}

#[test]
fn cancel_takes_an_unstarted_marker_and_its_record_away_and_refuses_with_none() {
    let disks = crate::scratch::Scratch::new("kith-encrypt");
    let path = config(&disks, "cancel", 8 << 20);
    assert!(cancel_encrypt(&path).unwrap_err().contains("no encryption is marked"));
    begin_encrypt(&path).unwrap();
    cancel_encrypt(&path).unwrap();
    assert!(matches!(Record::read(&path), Ok(None)));
    assert!(!crate::in_place::marked(&File::open(&path).unwrap()).unwrap());
}
