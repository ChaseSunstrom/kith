use super::{Command, Store, run};

#[test]
fn the_new_fields_need_the_eleventh_format_and_import_cannot_lower_it() {
    let mut store = Store::default();
    run(&mut store, Command::MarkDrain).unwrap();
    assert_eq!(crate::format_of(&store), 10);
    let mark: Command = serde_json::from_str(r#""MarkFields""#).expect("the format 11 mark");
    assert_eq!(crate::came_in(&mark), 11);
    run(&mut store, mark).unwrap();
    assert_eq!(crate::format_of(&store), 11);
    assert!(store.fields() && store.signed_drain());
    let mut restored = Store::default();
    restored.keep_signers(store);
    let round_trip: Store = serde_json::from_slice(&serde_json::to_vec(&restored).unwrap()).unwrap();
    assert_eq!(crate::format_of(&round_trip), 11);
}

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-11");

/// A Package whose file is a blob, with the Blob in the same entry; a kind of two versions with a
/// resource of each; and a Source with the fields that came with the format.
fn entries() -> Vec<openraft::Entry<crate::TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let read = |text: &str| -> Vec<kith_api::Resource> {
        let read = kith_api::Resource::from_source(text).unwrap();
        read.into_iter().map(Result::unwrap).collect()
    };
    let name = "0a".repeat(31);
    let kept = format!(
        "apiVersion: kith.dev/v1\nkind: Package\nmetadata: {{ name: web-1.0.0 }}\n\
         spec: {{ version: 1.0.0, files: {{ templates/big.yaml: '{{% this_text_is_kept_as_a_blob_that_only_a_newer_kith_reads \"{name}\" %}}' }} }}\n---\n\
         apiVersion: kith.dev/v1\nkind: Blob\nmetadata: {{ name: {name}, namespace: kith-system, annotations: {{ kith.dev/spilled: 'true' }} }}\n\
         spec: {{ size: 65536, copies: 2 }}\n"
    );
    let kinds = "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: { name: game }\n\
                 spec: { group: games.example.com, version: v2, kind: Game, schema: { type: object, required: [maps] },\n  \
                 statusSchema: { type: object }, versions: [{ version: v1, schema: { type: object, required: [map] } }] }\n---\n\
                 apiVersion: games.example.com/v1\nkind: Game\nmetadata: { name: old }\nspec: { map: ice }\n---\n\
                 apiVersion: games.example.com/v2\nkind: Game\nmetadata: { name: new }\nspec: { maps: [ice] }\n";
    let source = "apiVersion: kith.dev/v1\nkind: Source\nmetadata: { name: ours }\n\
                  spec: { git: { url: 'https://git.example/r', verifySignedCommits: true, signers: [k] },\n  \
                  credentials: { namespace: default, secret: git } }\n";
    let mut entries = super::witnessed_entries(super::required_cluster());
    let apply = |text: &str| Command::Apply {
        resources: read(text),
        at: 1900,
    };
    for command in [Command::MarkFields, apply(&kept), apply(kinds), apply(source)] {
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
fn a_ten_reader_refuses_the_log_and_snapshot_of_the_new_fields() {
    let snapshot = entries().len() - 2;
    let (store, dir) = super::read_whole(FIXTURE, entries(), snapshot);
    assert_eq!(super::formats(&dir.0), (11, 11));
    let package = store.get("Package/web-1.0.0").unwrap();
    let file = package.spec["files"]["templates/big.yaml"].as_str().unwrap();
    assert!(file.contains(&"0a".repeat(31)), "{file}");
    for key in ["Game/default/old", "Game/default/new", "Source/default/ours"] {
        assert!(store.get(key).is_some(), "{key}");
    }
    for file in ["log.redb", "snapshot.json"] {
        let path = std::path::Path::new(file);
        assert!(crate::refuse_newer(path, 11, 10).is_err());
        crate::refuse_newer(path, 11, 11).unwrap();
    }
}
