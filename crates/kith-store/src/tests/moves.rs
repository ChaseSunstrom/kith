use super::{Command, Store, run};

#[test]
fn the_word_on_a_move_needs_the_eleventh_format_and_import_cannot_lower_it() {
    let mut store = Store::default();
    run(&mut store, Command::MarkDrain).unwrap();
    assert_eq!(crate::format_of(&store), 10);
    let mark: Command = serde_json::from_str(r#""MarkMoves""#).expect("the format 11 mark");
    assert_eq!(crate::came_in(&mark), 11);
    run(&mut store, mark).unwrap();
    assert_eq!(crate::format_of(&store), 11);
    assert!(store.signed_drain());
    let mut restored = Store::default();
    restored.keep_signers(store);
    let round_trip: Store = serde_json::from_slice(&serde_json::to_vec(&restored).unwrap()).unwrap();
    assert_eq!(crate::format_of(&round_trip), 11);
}

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-11");

/// A VM asked to move, and how far the nodes say it is.
fn entries() -> Vec<openraft::Entry<crate::TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let vm = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: vm }\n\
              spec: { template: { vms: [{ name: vm, kernel: /boot/vmlinuz, memory: 1Gi }] } }";
    let vm = kith_api::Resource::from_source(vm).unwrap().remove(0).unwrap();
    let says = |fields: serde_json::Value| Command::Patch {
        statuses: vec![("Workload/default/vm".into(), serde_json::from_value(fields).unwrap())],
    };
    let record = |phase: &str| serde_json::json!({ "0": { "to": "b", "phase": phase, "at": 1800, "spec": vm.spec } });
    let mut entries = super::witnessed_entries(super::required_cluster());
    for command in [
        Command::MarkMoves,
        Command::Apply {
            resources: vec![vm.clone()],
            at: 1800,
        },
        says(serde_json::json!({ "nodes": { "0": "a" }, "migrations": record("asked") })),
        says(serde_json::json!({ "migrations": record("listening") })),
        says(serde_json::json!({ "nodes": { "0": "b" }, "migrations": {} })),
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
#[ignore = "writes fixtures/format-11, once"]
fn format_11_fixture_is_written() {
    let entries = entries();
    let snapshot = entries.len() - 2;
    super::write_fixture(FIXTURE, entries, snapshot);
}

#[test]
fn a_ten_reader_refuses_the_log_and_snapshot_of_a_move() {
    let snapshot = entries().len() - 2;
    let (store, dir) = super::read_whole(FIXTURE, entries(), snapshot);
    assert_eq!(super::formats(&dir.0), (11, 11));
    let status = store.get("Workload/default/vm").unwrap().status.clone().unwrap();
    assert_eq!(status["nodes"]["0"], "b");
    for file in ["log.redb", "snapshot.json"] {
        let path = std::path::Path::new(file);
        assert!(crate::refuse_newer(path, 11, 10).is_err());
        crate::refuse_newer(path, 11, 11).unwrap();
    }
}
