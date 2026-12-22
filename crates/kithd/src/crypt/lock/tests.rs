//! The keeper of the lock record: what the cluster says and what its owner asks, on a disk file; and
//! that nothing it says has the state's key or the record's secret in it.

use super::*;
use crate::scratch::Scratch;
use base64::Engine;

const KEY: [u8; 64] = [0xa7; 64];
const SECRET: [u8; 32] = [0x5c; 32];
const RECOVERY: [u8; 16] = [0x3e; 16];
const PEER: &str = "192.0.2.1:7443";

fn record(on_disk: bool) -> Record {
    Record {
        key: on_disk.then(|| KEY.to_vec()),
        ..sealed_record(&KEY, &SECRET, &RECOVERY)
    }
}

/// A keeper of `record`, on a disk file of its own, of a node with the policy `words`.
fn kept(record: Record, by: By, words: &str) -> (Keeper, PathBuf, Scratch) {
    let dir = Scratch::new("kith-lock");
    let path = dir.join("config");
    std::fs::write(&path, vec![0; AT as usize + 2 * ROOM]).unwrap();
    let file = File::options().read(true).write(true).open(&path).unwrap();
    record.write(&file, AT).unwrap();
    let keys = crate::update::keys(Vec::new(), &dir);
    let mut keeper = Keeper::new(record, path.clone(), (KEY.to_vec(), by), keys);
    keeper.policy = words.parse().unwrap();
    (keeper, path, dir)
}

/// For a test of the socket: a keeper, and what no reply may have in it.
pub fn keeper() -> (Keeper, [Vec<u8>; 2], Scratch) {
    let (keeper, _, dir) = kept(record(true), By::Cluster, "");
    (keeper, [KEY.to_vec(), SECRET.to_vec()], dir)
}

/// The NodeKey of `keeper`'s disk, with `more` said in its spec.
fn node_key(keeper: &Keeper, more: Value) -> Value {
    let mut spec = json!({ "id": keeper.id(), "wrapped": hex(&wrap(&SECRET, &KEY)) });
    for (name, said) in more.as_object().unwrap() {
        spec[name] = said.clone();
    }
    spec
}

fn look(key: Option<Value>, answers: Option<&[&str]>) -> Lock {
    let answer = |wrapped: &&str| (PEER.to_string(), wrapped.to_string());
    Lock::Look(Look {
        key,
        peers: vec![PEER.into()],
        answers: answers.map(|answers| answers.iter().map(answer).collect()),
    })
}

fn on_disk(path: &Path) -> Record {
    Record::read(path).unwrap().expect("a record")
}

fn changed_to(locked: Locked) -> Result<Option<String>, String> {
    match locked {
        Locked::Changed(done) => done,
        other => panic!("{other:?}"),
    }
}

/// Puts the flag back, whether the test passes or not.
struct PowerOff;
impl Drop for PowerOff {
    fn drop(&mut self) {
        init::POWER_OFF.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn a_wipe_and_new_duress_codes_are_taken_only_where_the_nodes_policy_has_wipe() {
    let codes = |keeper: &Keeper| {
        let more = json!({ "duress": hex(&[1; 32]), "duressAll": hex(&[2; 32]) });
        node_key(keeper, more)
    };
    let _off = PowerOff;
    // Off: the codes are not this node's, and what is wiped keeps its record.
    let (mut keeper, path, _dir) = kept(record(false), By::Cluster, "no-wipe");
    let before = on_disk(&path);
    assert!(matches!(
        keeper.act(look(Some(codes(&keeper)), None)),
        Locked::Status(_)
    ));
    assert_eq!((&on_disk(&path).duress, &on_disk(&path).duress_all), (&None, &None));
    let wiped = node_key(&keeper, json!({ "wiped": true }));
    assert!(matches!(keeper.act(look(Some(wiped), None)), Locked::Status(_)));
    let after = on_disk(&path);
    assert_eq!((after.secret, after.recovery), (before.secret, before.recovery));

    // On, as where nothing is said: both are.
    let (mut keeper, path, _dir) = kept(record(false), By::Cluster, "");
    assert!(matches!(
        keeper.act(look(Some(codes(&keeper)), None)),
        Locked::Status(_)
    ));
    assert_eq!(on_disk(&path).duress, Some(vec![1; 32]));
    let wiped = node_key(&keeper, json!({ "wiped": true }));
    assert!(matches!(keeper.act(look(Some(wiped), None)), Locked::Stop));
    let gone = std::fs::read(&path).unwrap();
    assert!(
        !gone
            .windows(SECRET.len())
            .any(|at| at == hex(&SECRET).as_bytes() || at == SECRET)
    );
    assert!(!matches!(Record::read(&path), Ok(Some(_))), "the record is still there");
}

#[test]
fn a_wipe_that_names_another_disk_is_not_this_nodes() {
    let (mut keeper, path, _dir) = kept(record(false), By::Cluster, "");
    let before = on_disk(&path);
    // Another id; and this disk's id with another key, which only a wipe or a forget may leave out.
    let mut other = node_key(&keeper, json!({ "wiped": true }));
    other["id"] = "another".into();
    let mut false_key = node_key(&keeper, json!({ "locked": true }));
    false_key["wrapped"] = hex(&wrap(&SECRET, &[9; 64])).into();
    for spec in [other, false_key] {
        assert!(matches!(keeper.act(look(Some(spec), None)), Locked::Mismatch));
    }
    assert_eq!(on_disk(&path), before);
}

#[test]
fn a_lock_restarts_the_node_once_no_other_node_hands_its_key_out() {
    let locked = |keeper: &Keeper| Some(node_key(keeper, json!({ "locked": true })));
    let passed = Record {
        pass: Pass::new("correct horse battery", &KEY, (64, 1)),
        ..record(false)
    };
    let (mut keeper, path, _dir) = kept(passed, By::Cluster, "");
    // Nothing is known of the others yet: they are asked.
    assert!(matches!(keeper.act(look(locked(&keeper), None)), Locked::Ask));
    // (What opens it with no node asked is gone by then.)
    assert_eq!(on_disk(&path).pass, None);
    // One still hands it out: this node's store may be behind.
    let right = hex(&wrap(&SECRET, &KEY));
    assert!(matches!(
        keeper.act(look(locked(&keeper), Some(&[&right]))),
        Locked::Status(_)
    ));
    // What is no answer for this disk is none: another key wrapped, another secret, or no hex.
    let foreign = hex(&wrap(&[1; 32], &KEY));
    let stop = keeper.act(look(locked(&keeper), Some(&[&foreign, "no hex", ""])));
    assert!(matches!(stop, Locked::Stop), "{stop:?}");
    // Locked before it started, its owner opened it: it runs on.
    let (mut keeper, _, _dir) = kept(record(false), By::Recovery, "");
    assert!(matches!(keeper.act(look(locked(&keeper), None)), Locked::Status(_)));
}

#[test]
fn the_key_leaves_the_disk_only_for_an_answer_that_opens_to_it() {
    let (mut keeper, path, _dir) = kept(record(true), By::Owner, "");
    let mine = Some(node_key(&keeper, json!({})));
    assert!(matches!(keeper.act(look(mine.clone(), None)), Locked::Ask));
    let (another, foreign) = (hex(&wrap(&SECRET, &[9; 64])), hex(&wrap(&[1; 32], &KEY)));
    for not in [&[][..], &[another.as_str()], &[foreign.as_str()]] {
        assert!(matches!(keeper.act(look(mine.clone(), Some(not))), Locked::Status(_)));
        assert_eq!(on_disk(&path).key, Some(KEY.to_vec()), "gone from the disk for {not:?}");
    }
    let right = hex(&wrap(&SECRET, &KEY));
    assert!(matches!(keeper.act(look(mine, Some(&[&right]))), Locked::Status(_)));
    let after = on_disk(&path);
    assert_eq!((after.key, after.peers), (None, vec![PEER.to_string()]));
}

#[test]
fn a_recovery_key_nobody_was_shown_is_put_back_and_only_that_one() {
    let (mut keeper, path, _dir) = kept(record(false), By::Cluster, "");
    let opens = |key: &[u8]| unwrap(key, &on_disk(&path).recovery).as_deref() == Some(&KEY[..]);
    assert!(opens(&RECOVERY));
    let new = changed_to(keeper.act(Lock::Recovery)).unwrap().unwrap();
    let new = typed(&new).unwrap();
    assert!(opens(&new) && !opens(&RECOVERY));
    assert!(matches!(keeper.act(Lock::PutBack), Locked::Done));
    assert!(opens(&RECOVERY) && !opens(&new));
    // Shown, and something else asked since: what was before is past.
    let new = typed(&changed_to(keeper.act(Lock::Recovery)).unwrap().unwrap()).unwrap();
    let mine = Some(node_key(&keeper, json!({})));
    assert!(matches!(keeper.act(look(mine, None)), Locked::Status(_)));
    assert!(matches!(keeper.act(Lock::PutBack), Locked::Done));
    assert!(opens(&new));
}

#[test]
fn what_is_asked_of_a_locked_node_or_is_no_pin_is_refused_here_too() {
    let (mut keeper, path, _dir) = kept(record(false), By::Recovery, "");
    // (No TPM is reached for by any of these.)
    for no_pin in ["", "12345", "12345a", &"1".repeat(33)] {
        let why = changed_to(keeper.act(Lock::Pin(Some(no_pin.into())))).unwrap_err();
        assert!(why.contains("6 to 32 digits"), "{why}");
    }
    assert_eq!(
        changed_to(keeper.act(Lock::Passphrase(Some("correct horse".into())))),
        Ok(None)
    );
    assert!(on_disk(&path).pass.is_some());
    let locked = Some(node_key(&keeper, json!({ "locked": true })));
    assert!(matches!(keeper.act(look(locked, None)), Locked::Status(_)));
    assert!(on_disk(&path).pass.is_none(), "a lock left the passphrase");
    for ask in [Lock::Passphrase(Some("again".into())), Lock::Pin(Some("123456".into()))] {
        let why = changed_to(keeper.act(ask)).unwrap_err();
        assert!(why.contains("unlock it first"), "{why}");
    }
    assert!(on_disk(&path).pass.is_none());
}

/// `secret` in each of the ways bytes are written as text or JSON, a part of it being enough.
fn written(secret: &[u8]) -> Vec<String> {
    let part = &secret[..12];
    let list = part.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    let base64 = base64::engine::general_purpose::STANDARD.encode(part);
    vec![hex(part), hex(part).to_uppercase(), list, base64]
}

/// That none of `secrets` is in `said`.
pub fn has_none(said: &[u8], secrets: &[Vec<u8>]) {
    let text = String::from_utf8_lossy(said);
    for secret in secrets {
        assert!(!said.windows(12).any(|at| at == &secret[..12]), "{text}");
        for way in written(secret) {
            assert!(!text.contains(&way), "{way} in {text}");
        }
    }
}

/// Everything a keeper can be asked, so that it says everything it can.
pub fn all_asked(keeper: &Keeper) -> Vec<Lock> {
    let right = hex(&wrap(&SECRET, &KEY));
    let mine = |more: Value| Some(node_key(keeper, more));
    vec![
        look(None, None),
        look(Some(json!({ "id": "another" })), None),
        look(mine(json!({})), None),
        look(mine(json!({ "seal": true })), Some(&[&right])),
        look(mine(json!({ "seal": true })), None),
        Lock::Passphrase(Some("correct horse battery".into())),
        Lock::Passphrase(None),
        Lock::Pin(Some("12".into())),
        Lock::Pin(None),
        Lock::Recovery,
        Lock::PutBack,
        Lock::Recovery,
        Lock::KeysGone,
        look(mine(json!({ "locked": true })), None),
        look(mine(json!({ "locked": true })), Some(&[])),
    ]
}

#[test]
fn nothing_the_keeper_says_has_the_states_key_or_the_records_secret_in_it() {
    let (mut keeper, secrets, _dir) = keeper();
    // (The check finds one where there is one.)
    for secret in &secrets {
        for said in written(secret).iter().map(String::as_bytes).chain([&secret[..]]) {
            let found = std::panic::catch_unwind(|| has_none(said, &secrets));
            assert!(found.is_err(), "not found: {:?}", String::from_utf8_lossy(said));
        }
    }
    let mut ways = std::collections::BTreeSet::new();
    for ask in all_asked(&keeper) {
        let locked = keeper.act(ask);
        ways.insert(format!("{locked:?}"));
        has_none(&serde_json::to_vec(&locked).unwrap(), &secrets);
    }
    let all = [
        "Ask",
        "Changed(Err)",
        "Changed(Ok)",
        "Done",
        "Mismatch",
        "Register",
        "Status",
        "Stop",
    ];
    assert_eq!(ways, all.map(String::from).into(), "each answer it has was read");
}

#[test]
fn what_is_asked_and_answered_is_in_no_log() {
    let secret = "correct horse battery";
    for ask in [Lock::Passphrase(Some(secret.into())), Lock::Pin(Some(secret.into()))] {
        assert!(!format!("{ask:?}").contains("horse"));
    }
    assert!(!format!("{:?}", Locked::Changed(Ok(Some(secret.into())))).contains("horse"));
}

#[test]
fn what_only_one_process_does_is_refused_by_name() {
    let boots = crate::os::Boots {
        running: Vec::new(),
        new: Vec::new(),
    };
    for change in [
        Change::Fido2Ready,
        Change::Fido2(Some(Vec::new())),
        Change::Ahead(boots),
    ] {
        assert!(Lock::of(change).unwrap_err().contains("--split"));
    }
    assert!(matches!(Lock::of(Change::Fido2(None)), Ok(Lock::KeysGone)));
}

/// The loop itself, on a node that leads a cluster of one: it gives the cluster its key, says how the
/// lock stands, makes what is asked, and stops kithd when the node is locked.
#[tokio::test]
async fn the_loop_gives_the_cluster_the_key_takes_changes_and_ends_kithd_at_a_lock() {
    let name = "kept-by-the-loop";
    let ca = crate::pki::Ca::create().unwrap();
    let me = crate::cluster::pinned_peer::node(&ca, name);
    let up = crate::cluster::pinned_peer::at(name, "127.0.0.1:1", None);
    let cluster = crate::cluster::Cluster::new(me, Some(ca)).unwrap();
    let shared = crate::cluster::pinned_peer::shared_of("lock-loop", cluster, &[up]).await;
    let id = shared.raft.metrics().borrow().id;
    let leads = shared.raft.wait(Some(Duration::from_secs(30)));
    leads.current_leader(id, "leads").await.unwrap();

    let (keeper, path, _dir) = kept(record(false), By::Cluster, "");
    let (disk, side) = (keeper.id(), Side::Here(Arc::new(Mutex::new(keeper))));
    let running = tokio::spawn(keep(shared.clone(), side, disk, shared.stop.subscribe()));
    let key = || {
        let state = shared.store.lock().unwrap();
        state.store.get(&format!("NodeKey/{name}")).cloned()
    };
    let until = async |what: &str, there: &dyn Fn() -> bool| {
        for _ in 0..1000 {
            if there() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{what}: {:?}", key());
    };
    until("a key with a status", &|| key().is_some_and(|key| key.status.is_some())).await;
    let given = key().unwrap();
    let wrapped = unhex(given.spec["wrapped"].as_str().unwrap()).unwrap();
    assert_eq!(unwrap(&SECRET, &wrapped).as_deref(), Some(&KEY[..]));
    assert_eq!(given.status.as_ref().unwrap()["sealed"], false);

    // A change is made by it, and shown to who asked.
    let new = changed(name, Change::Recovery).await.unwrap().unwrap();
    assert!(unwrap(&typed(&new).unwrap(), &on_disk(&path).recovery).is_some());
    changed(name, Change::Passphrase(Some("correct horse".into())))
        .await
        .unwrap();
    until("the passphrase in the status", &|| {
        key()
            .and_then(|key| key.status)
            .is_some_and(|status| status["passphrase"] == true)
    })
    .await;

    // Locked, and no other node to ask: what opened it alone is gone, and kithd ends.
    let mut locked = key().unwrap();
    locked.spec["locked"] = true.into();
    let (resources, at) = (vec![locked], kith_api::store::now());
    shared.submit(Command::Apply { resources, at }).await.unwrap();
    until("the stop", &|| *shared.stop.borrow()).await;
    running.await.unwrap();
    assert_eq!(on_disk(&path).pass, None);
}

/// Played as a serving part that was taken: a peer with a line's end in it would write lines of the lock
/// record, a recovery key of its own among them.
#[test]
fn a_peer_that_is_no_address_writes_nothing_into_the_record() {
    let (mut keeper, path, _dir) = kept(record(false), By::Cluster, "");
    let before = on_disk(&path);
    let mine = hex(&wrap(&[9; 16], &KEY));
    let long = "a".repeat(129);
    for peer in [
        format!("x\nrecovery: {mine}\n"),
        format!("x\r\nsecret: {mine}"),
        "two words".into(),
        "a\0b".into(),
        String::new(),
        long,
    ] {
        let ask = Lock::Look(Look {
            key: Some(node_key(&keeper, json!({}))),
            peers: vec![PEER.into(), peer.clone()],
            answers: Some(Vec::new()),
        });
        let why = changed_to(keeper.act(ask)).unwrap_err();
        assert!(why.contains("no peer's address"), "{why}");
        assert!(!why.contains('\n'));
        assert_eq!(on_disk(&path), before, "{peer:?}");
        // And written by whatever way, it is no line of the record.
        let with = Record {
            peers: vec![PEER.into(), peer.clone()],
            ..before.clone()
        };
        let read = Record::parse_said(with.text().as_bytes(), &mut |_: &str| {}).unwrap();
        assert_eq!(
            (read.recovery, read.peers),
            (before.recovery.clone(), vec![PEER.to_string()])
        );
    }
}

/// Played as a cluster that was taken, on a node that takes no wipe from it: a new recovery key and then a
/// lock would leave the one it was shown as the only way in.
#[test]
fn a_new_recovery_key_takes_the_owners_away_only_at_the_console_where_no_wipe_is_taken() {
    let seen = Record {
        seen: true,
        ..record(false)
    };
    let owners = shown(&RECOVERY);
    let opens = |record: &Record, key: &str| match judged(record, key, None) {
        Typed::Opens(_, by) => Some(by),
        _ => None,
    };
    let renew = |keeper: &mut Keeper| changed_to(keeper.act(Lock::Recovery)).unwrap().unwrap();

    let (mut keeper, path, _dir) = kept(seen.clone(), By::Cluster, "no-wipe");
    let first = renew(&mut keeper);
    let second = renew(&mut keeper);
    let locked = node_key(&keeper, json!({ "locked": true }));
    let _ = keeper.act(look(Some(locked), Some(&[])));
    let after = on_disk(&path);
    assert_eq!(opens(&after, &owners), Some(By::Recovery), "the owner's opens no more");
    assert_eq!(opens(&after, &second), Some(By::NewRecovery));
    assert_eq!(opens(&after, &first), None, "one that was replaced");
    // One that nobody was shown is taken back, and what was there stays.
    let third = renew(&mut keeper);
    assert!(matches!(keeper.act(Lock::PutBack), Locked::Done));
    assert_eq!((opens(&on_disk(&path), &third), &on_disk(&path)), (None, &after));

    // Typed at the console, it is the only one.
    let keys = crate::update::keys(Vec::new(), &_dir);
    let _ = Keeper::new(after, path.clone(), (KEY.to_vec(), By::NewRecovery), keys);
    let confirmed = on_disk(&path);
    assert_eq!(opens(&confirmed, &second), Some(By::Recovery));
    assert_eq!((opens(&confirmed, &owners), confirmed.recovery_next), (None, None));

    // With wipe on, and where nobody was shown the one there is, the new one takes its place at once.
    for (record, words) in [(seen, ""), (record(false), "no-wipe")] {
        let (mut keeper, path, _dir) = kept(record, By::Cluster, words);
        let new = renew(&mut keeper);
        let after = on_disk(&path);
        assert_eq!(
            (opens(&after, &new), opens(&after, &owners)),
            (Some(By::Recovery), None)
        );
    }
}
