use super::{Command, Done, Store, node_id, run};
use serde_json::json;

const KEY: &str = "Node/moving";
const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-9");

pub(super) fn request() -> Command {
    let node = json!({
        "apiVersion":"kith.dev/v1","kind":"Node","metadata":{"name":"moving"},
        "spec":{"roaming":true},
        "status":{"address":"[fd00::1]:7000","raftId":node_id("moving").to_string(),
          "certificate":"ab".repeat(32),"mesh":{"address":"fd00::1","key":"cd".repeat(32),"port":7001}}
    });
    Command::Register {
        node: serde_json::from_value(node).unwrap(),
        at: 2100,
    }
}

#[test]
fn registration_is_all_or_nothing_and_replay_keeps_the_first_birth() {
    let mut store = Store::default();
    run(&mut store, Command::MarkHooks).unwrap();
    store.entry(80);
    let prior = store.clone();
    assert!(run(&mut store, request()).is_err());
    assert_eq!(store, prior);
    run(&mut store, Command::MarkRegistration).unwrap();
    assert_eq!(crate::format_of(&store), 9);
    let before = store.clone();
    for field in ["mesh", "certificate", "address", "raftId"] {
        let mut incomplete = request();
        let Command::Register { node, .. } = &mut incomplete else {
            unreachable!()
        };
        node.status.as_mut().unwrap().as_object_mut().unwrap().remove(field);
        assert!(run(&mut store, incomplete).is_err());
        assert_eq!(store, before);
    }
    let done = Done::Registered {
        key: KEY.into(),
        born: 80,
    };
    assert_eq!(run(&mut store, request()).unwrap(), done);
    assert_eq!(store.born(KEY), Some((80, 2100)));
    assert_eq!(store.get(KEY).unwrap().status.as_ref().unwrap()["mesh"]["port"], 7001);
    store.entry(81);
    run(&mut store, progress()).unwrap();
    let ready = store.clone();
    assert_eq!(run(&mut store, request()).unwrap(), done);
    assert_eq!(store, ready);
    for mesh in [true, false] {
        let mut changed = request();
        let Command::Register { node, .. } = &mut changed else {
            unreachable!()
        };
        let status = node.status.as_mut().unwrap();
        if mesh {
            status["mesh"]["key"] = json!("ef".repeat(32));
        } else {
            status["certificate"] = json!("ef".repeat(32));
        }
        assert!(run(&mut store, changed).is_err());
        assert_eq!(store, ready);
    }
}

#[test]
fn registration_keeps_another_nodes_next_key_for_rotation() {
    let mut store = Store::default();
    run(&mut store, Command::MarkRegistration).unwrap();
    store.entry(78);
    let node = json!({"apiVersion":"kith.dev/v1","kind":"Node","metadata":{"name":"rotating"},"spec":{}});
    store.apply(serde_json::from_value(node).unwrap()).unwrap();
    store
        .set_status(
            "Node/rotating",
            Some(json!({"mesh":{"key":"ef".repeat(32),"next":"cd".repeat(32)}})),
        )
        .unwrap();
    store.entry(79);
    let prior = store.clone();
    assert!(matches!(
        run(&mut store, request()),
        Err(kith_api::store::Error::Conflict(_))
    ));
    assert_eq!(store, prior);
}

#[test]
fn format_nine_replays_signed_registrations() {
    use openraft::EntryPayload;
    let count = entries()
        .into_iter()
        .filter(|entry| {
            matches!(&entry.payload,
        EntryPayload::Normal(Command::Signed {command, ..}) if matches!(&**command,Command::Register{..}))
        })
        .count();
    assert_eq!(count, 2);
}

fn progress() -> Command {
    Command::Patch {
        statuses: vec![(KEY.into(), serde_json::from_value(json!({"state":"ready"})).unwrap())],
    }
}

fn entries() -> Vec<openraft::Entry<crate::TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let mut entries = super::fixture_7_entries();
    let proof = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-9-registrations.json");
    let (_, print, [first, retry]): (String, String, [Command; 2]) =
        serde_json::from_slice(&std::fs::read(proof).unwrap()).unwrap();
    let issuer = json!({"apiVersion":"kith.dev/v1","kind":"Node","metadata":{"name":"issuer"},"spec":{}});
    let fields = json!({"certificate":print,"ca":true});
    for command in [
        Command::MarkHooks,
        Command::Apply {
            resources: vec![serde_json::from_value(issuer).unwrap()],
            at: 1900,
        },
        Command::Patch {
            statuses: vec![("Node/issuer".into(), serde_json::from_value(fields).unwrap())],
        },
        Command::MarkRegistration,
        first,
        progress(),
        retry,
    ] {
        let log_id = LogId::new(CommittedLeaderId::new(7, 7), entries.len() as u64 + 1);
        entries.push(Entry {
            log_id,
            payload: EntryPayload::Normal(command),
        });
    }
    entries
}

#[test]
fn format_9_snapshot_restores_the_pin_and_duplicate_keeps_the_first_index() {
    let cut = entries().len() - 2;
    let (mut store, dir) = super::read_whole(FIXTURE, entries(), cut);
    assert_eq!(super::formats(&dir.0), (9, 9));
    assert_eq!(store.born(KEY), Some((cut as u64, 2100)));
    let status = store.get(KEY).unwrap().status.as_ref().unwrap();
    assert_eq!(status["state"], "ready");
    assert_eq!(status["certificate"], "ab".repeat(32));
    store.entry(100);
    assert_eq!(
        run(&mut store, request()).unwrap(),
        Done::Registered {
            key: KEY.into(),
            born: cut as u64
        }
    );
}

#[test]
#[ignore = "writes fixtures/format-9, once"]
fn format_9_fixture_is_written() {
    let entries = entries();
    let cut = entries.len() - 2;
    super::write_fixture(FIXTURE, entries, cut);
}

#[test]
fn an_eight_reader_refuses_both_nine_files_before_replay() {
    let mut state = crate::State::default();
    let path = std::path::Path::new("snapshot.json");
    run(&mut state.store, Command::MarkHooks).unwrap();
    assert!(crate::machine::newer_than(&state, path, 8).is_none());
    run(&mut state.store, Command::MarkRegistration).unwrap();
    let why = crate::machine::newer_than(&state, path, 8).unwrap();
    assert!(why.contains("format 9") && why.contains("up to format 8"));
    let scratch = super::Scratch::new();
    for name in ["log.redb", "snapshot.json"] {
        std::fs::copy(std::path::Path::new(FIXTURE).join(name), scratch.0.join(name)).unwrap();
    }
    let (log, snapshot) = super::formats(&scratch.0);
    for (name, format) in [("log.redb", log), ("snapshot.json", snapshot)] {
        let path = std::path::Path::new(name);
        assert!(crate::refuse_newer(path, format, 8).is_err());
        crate::refuse_newer(path, format, 9).unwrap();
    }
}
