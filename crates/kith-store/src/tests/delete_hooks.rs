//! What a Delete of a Release does at the log (format 8, K-38): the first table of notes/K-38.md, a row
//! each, and that below that format it is what it was.

use super::{Net, Scratch, any, written};
use crate::{Command, Done, format_of, run};
use kith_api::store::{Error, Store};
use serde_json::{Value, json};
use std::sync::Arc;

const KEY: &str = "Release/shop/mine";

fn release() -> kith_api::Resource {
    let text = "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: mine, namespace: shop }\nspec: { package: { name: maps } }\n";
    kith_api::Resource::from_source(text).unwrap().remove(0).unwrap()
}

/// Something of the Release's: a ConfigMap, or (`hook`) a hook's Job.
fn owned(hook: bool) -> kith_api::Resource {
    let mut notes = json!({ "kith.dev/owned-by": KEY });
    let (kind, spec) = match hook {
        true => (
            "Job",
            json!({ "template": { "exec": [{ "name": "a", "command": ["true"] }] } }),
        ),
        false => ("ConfigMap", json!({ "data": { "a": "b" } })),
    };
    if hook {
        notes["kith.dev/hook"] = "pre-install".into();
    }
    serde_json::from_value(json!({
        "apiVersion": "kith.dev/v1", "kind": kind,
        "metadata": { "name": "x", "namespace": "shop", "annotations": notes }, "spec": spec,
    }))
    .unwrap()
}

/// A store at format 8 with the Release, its status `status`, and `resources`.
fn store_with(status: Value, resources: Vec<kith_api::Resource>) -> Store {
    let mut store = Store::default();
    run(&mut store, Command::MarkHooks).unwrap();
    assert_eq!(format_of(&store), crate::HOOKS_FORMAT);
    let resources = std::iter::once(release()).chain(resources).collect();
    run(&mut store, Command::Apply { resources, at: 1 }).unwrap();
    let statuses = vec![(KEY.to_string(), status.as_object().unwrap().clone())];
    run(&mut store, Command::Patch { statuses }).unwrap();
    store.entry(41);
    store
}

fn delete(store: &mut Store) -> kith_api::Resource {
    let Done::Deleted(gone) = run(store, Command::Delete { key: KEY.into() }).unwrap() else {
        panic!("a Delete answers as one");
    };
    *gone
}

fn hook() -> Value {
    json!([{ "kind": "Job" }])
}

#[test]
fn a_release_goes_at_once_only_where_it_is_known_to_have_no_delete_hooks() {
    // (Its status, what it owns, and whether it is kept.)
    let rows = [
        (
            "a record of none",
            json!({ "version": "1.0.0", "deleteJobs": [] }),
            vec![owned(false)],
            false,
        ),
        (
            "a record of one",
            json!({ "version": "1.0.0", "deleteJobs": hook() }),
            vec![],
            true,
        ),
        (
            "a record that is no list",
            json!({ "version": "1.0.0", "deleteJobs": "x" }),
            vec![],
            true,
        ),
        ("no record, never installed", json!({ "state": "error" }), vec![], false),
        (
            "the same, its pre-install Job there",
            json!({ "state": "error" }),
            vec![owned(true)],
            false,
        ),
        (
            "no record beside a version",
            json!({ "version": "1.0.0" }),
            vec![],
            true,
        ),
        (
            "no record beside a resource",
            json!({ "state": "error" }),
            vec![owned(false)],
            true,
        ),
    ];
    for (row, status, resources, kept) in rows {
        let mut store = store_with(status, resources);
        let answer = delete(&mut store);
        assert_eq!(crate::deleting(&answer), kept, "{row}");
        assert_eq!(store.get(KEY).is_some(), kept, "{row}");
        if kept {
            assert_eq!(
                store.get(KEY).unwrap().status.as_ref().unwrap()["deletingEntry"],
                41,
                "{row}"
            );
        }
    }
}

#[test]
fn a_marked_release_goes_by_the_finished_delete_or_by_delete_now_alone() {
    let status = json!({ "version": "1.0.0", "deleteJobs": hook(), "hooksDone": ["left over"], "hooksFinished": true });
    let mut store = store_with(status, vec![owned(false)]);
    delete(&mut store);
    let marked = store.get(KEY).unwrap().status.clone().unwrap();
    assert_eq!(
        (&marked["hooksDone"], &marked["hooksFinished"]),
        (&Value::Null, &Value::Null)
    );
    // Asked again, later: nothing changes, the entry of the mark neither.
    store.entry(50);
    delete(&mut store);
    assert_eq!(store.get(KEY).unwrap().status.as_ref(), Some(&marked));
    // Nothing more is made for it, all or nothing.
    let install = Command::Install {
        resources: vec![owned(true)],
        at: 2,
        release: KEY.into(),
        record: serde_json::Map::from_iter([("deleteJobs".to_string(), json!([]))]),
    };
    assert!(matches!(run(&mut store, install), Err(Error::Conflict(why)) if why.contains("being deleted")));
    assert!(store.get("Job/shop/x").is_none());
    assert_eq!(store.get(KEY).unwrap().status.as_ref(), Some(&marked));
    // `--now`, in whatever state it is.
    let mut forced = store.clone();
    let gone = run(&mut forced, Command::DeleteNow { key: KEY.into() });
    assert!(matches!(gone, Ok(Done::Deleted(_))) && forced.get(KEY).is_none());
    // The leader says nothing but it is left: the Delete takes it.
    let fields = json!({ "hooksFinished": true }).as_object().unwrap().clone();
    let statuses = vec![(KEY.to_string(), fields)];
    run(&mut store, Command::Patch { statuses }).unwrap();
    delete(&mut store);
    assert!(store.get(KEY).is_none());
}

#[test]
fn an_install_puts_the_hooks_in_with_the_resources_or_neither() {
    let mut store = store_with(json!({ "version": "1.0.0", "deleteJobs": hook() }), vec![]);
    let install = |resources| Command::Install {
        resources,
        at: 2,
        release: KEY.into(),
        record: serde_json::Map::from_iter([("deleteJobs".to_string(), json!([]))]),
    };
    let mut wrong = owned(false);
    wrong.spec = json!({ "data": 5 });
    assert!(run(&mut store, install(vec![owned(true), wrong])).is_err());
    let record = |store: &Store| store.get(KEY).unwrap().status.as_ref().unwrap()["deleteJobs"].clone();
    assert_eq!((record(&store), store.get("Job/shop/x")), (hook(), None));
    let done = run(&mut store, install(vec![owned(false)]));
    assert_eq!(crate::changed(&done), ["ConfigMap/shop/x"]);
    assert_eq!(crate::keys(&install(vec![])), Some(vec![KEY.to_string()]));
    assert_eq!(record(&store), json!([]));
    assert!(store.get("ConfigMap/shop/x").is_some());
}

/// Below format 8 a member of main decides beside this one: a Delete removes, whatever the status says,
/// and the two new commands change nothing.
#[test]
fn below_format_8_a_delete_removes_as_before_and_the_new_commands_are_refused() {
    for mark in [
        None,
        Some(Command::MarkTimed),
        Some(Command::MarkGuarded),
        Some(Command::MarkWitnessed),
    ] {
        let mut store = Store::default();
        mark.into_iter().for_each(|mark| drop(run(&mut store, mark).unwrap()));
        let resources = vec![release(), owned(false)];
        run(&mut store, Command::Apply { resources, at: 1 }).unwrap();
        let status = json!({ "version": "1.0.0", "deleteJobs": hook() });
        store.set_status(KEY, Some(status)).unwrap();
        let before = store.clone();
        let install = Command::Install {
            resources: vec![owned(true)],
            at: 2,
            release: KEY.into(),
            record: serde_json::Map::new(),
        };
        assert!(run(&mut store, install).is_err());
        assert!(run(&mut store, Command::DeleteNow { key: KEY.into() }).is_err());
        assert!(store == before);
        assert!(!crate::deleting(&delete(&mut store)));
        assert!(store.get(KEY).is_none());
    }
}

/// The mark is in the snapshot and stays through an Import, as the marks before it.
#[test]
fn the_format_of_the_delete_hooks_survives_a_snapshot_and_an_import() {
    let mut store = store_with(json!({}), vec![]);
    let mut back: Store = serde_json::from_value(serde_json::to_value(&store).unwrap()).unwrap();
    assert_eq!(format_of(&back), crate::HOOKS_FORMAT);
    assert!(back.witnessed() && back.guarded(), "all earlier marks must be present");
    run(
        &mut back,
        Command::Import {
            store: Store::default(),
        },
    )
    .unwrap();
    assert_eq!(format_of(&back), crate::HOOKS_FORMAT);
    store.entry(0);
    assert_eq!(store.entry_index(), 0);
}

/// Through a real log: the mark names the entry of the Delete, and a Job made after it was born later.
#[test]
fn a_mark_names_the_entry_of_the_log_that_made_it() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = Scratch::new();
        let net = Net::default();
        let replica = crate::open(&dir.0, 1, net.clone(), Arc::new(|_| {}), any())
            .await
            .unwrap();
        net.0.lock().unwrap().insert(1, replica.raft.clone());
        let alone = std::collections::BTreeMap::from([(1, openraft::BasicNode::default())]);
        replica.raft.initialize(alone).await.unwrap();
        written(&net, Command::MarkHooks).await.1.unwrap();
        let resources = vec![release(), owned(false)];
        written(&net, Command::Apply { resources, at: 1 }).await.1.unwrap();
        let (index, reply) = written(&net, Command::Delete { key: KEY.into() }).await;
        let Ok(Done::Deleted(marked)) = reply else {
            panic!("not marked: {reply:?}")
        };
        assert_eq!(marked.status.as_ref().unwrap()["deletingEntry"], index);
        let resources = vec![owned(true)];
        written(&net, Command::Apply { resources, at: 2 }).await.1.unwrap();
        let state = replica.state.lock().unwrap();
        assert!(state.store.born("Job/shop/x").unwrap().0 > index);
        assert!(state.store.born("ConfigMap/shop/x").unwrap().0 < index);
    });
}

const FIXTURE_8: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/format-8");
const SNAPSHOT_8: usize = 33;

fn fixture_8_entries() -> Vec<openraft::Entry<crate::TypeConfig>> {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    let mut entries = super::fixture_7_entries();
    for command in [
        Command::MarkHooks,
        Command::Apply {
            resources: vec![release()],
            at: 1900,
        },
        Command::Install {
            resources: vec![owned(false)],
            at: 2000,
            release: KEY.into(),
            record: serde_json::Map::from_iter([("deleteJobs".to_string(), hook())]),
        },
        Command::DeleteNow { key: KEY.into() },
    ] {
        let log_id = LogId::new(CommittedLeaderId::new(7, 7), entries.len() as u64 + 1);
        entries.push(Entry {
            log_id,
            payload: EntryPayload::Normal(command),
        });
    }
    entries
}

/// The snapshot has the Release. Replay installs its resources and skips the hooks on delete.
#[test]
fn format_8_state_is_read_whole_by_this_build() {
    let (read, dir) = super::read_whole(FIXTURE_8, fixture_8_entries(), SNAPSHOT_8);
    assert!(read.hooked() && read.witnessed() && read.guarded());
    assert_eq!(read.get("Cluster/home").unwrap().spec["signing"], "required");
    assert!(read.get(KEY).is_none());
    assert_eq!(read.get("ConfigMap/shop/x").unwrap().spec["data"]["a"], "b");
    assert_eq!(super::formats(&dir.0), (8, 8));
}

#[test]
#[ignore = "writes fixtures/format-8, once"]
fn format_8_fixture_is_written() {
    super::write_fixture(FIXTURE_8, fixture_8_entries(), SNAPSHOT_8);
}
