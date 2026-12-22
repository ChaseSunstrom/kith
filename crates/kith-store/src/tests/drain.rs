use super::{Command, Store, run};

#[test]
fn a_signed_drain_needs_the_tenth_format_and_import_cannot_lower_it() {
    let mut store = Store::default();
    run(&mut store, Command::MarkRegistration).unwrap();
    assert_eq!(crate::format_of(&store), 9);
    let mark: Command = serde_json::from_str(r#""MarkDrain""#).expect("the format 10 mark");
    assert_eq!(crate::came_in(&mark), 10);
    run(&mut store, mark).unwrap();
    assert_eq!(crate::format_of(&store), 10);
    assert!(store.registering());
    let mut restored = Store::default();
    restored.keep_signers(store);
    assert_eq!(crate::format_of(&restored), 10);
    let round_trip: Store = serde_json::from_slice(&serde_json::to_vec(&restored).unwrap()).unwrap();
    assert_eq!(crate::format_of(&round_trip), 10);
}

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-10");

fn entries() -> Vec<openraft::Entry<crate::TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let (key, [drain, undrain]): (String, [Command; 2]) =
        serde_json::from_slice(&std::fs::read(format!("{FIXTURE}-drains.json")).unwrap()).unwrap();
    let mut home = super::required_cluster();
    home.spec["adminKey"] = key.into();
    let mut entries = super::witnessed_entries(home);
    for command in [
        Command::MarkHooks,
        Command::MarkRegistration,
        Command::MarkDrain,
        super::register::request(),
        drain,
        undrain,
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
#[ignore = "writes fixtures/format-10, once"]
fn format_10_fixture_is_written() {
    let entries = entries();
    let snapshot = entries.len() - 2;
    super::write_fixture(FIXTURE, entries, snapshot);
}

#[test]
fn a_nine_reader_refuses_the_drain_log_and_snapshot() {
    let snapshot = entries().len() - 2;
    let (store, dir) = super::read_whole(FIXTURE, entries(), snapshot);
    assert_eq!(super::formats(&dir.0), (10, 10));
    assert!(store.signed_drain());
    assert!(store.registering() && store.get("Node/moving").is_some());
    for file in ["log.redb", "snapshot.json"] {
        let path = std::path::Path::new(file);
        assert!(crate::refuse_newer(path, 10, 9).is_err());
        crate::refuse_newer(path, 10, 10).unwrap();
    }
}
