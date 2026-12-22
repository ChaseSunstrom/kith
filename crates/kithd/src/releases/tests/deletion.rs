//! The deletion of a Release with delete hooks: the tables of notes/K-38.md. First the leader's next step,
//! a row each, from a store alone; then the events, through the log at format 8; then all of it through a
//! node's own store, log and `own_writes`, as it is and under `spec.signing: required`.

use super::*;
use kith_store::Command;

const KEY: &str = "Release/shop/mine";
/// The entry that marked the Release in the rows, and when the Jobs of this deletion were made.
const MARK: u64 = 10;
const MADE: u64 = 1000;

/// A delete hook as a render gives it, for a Release with nothing else.
fn hook(point: &str, name: &str) -> Resource {
    let job = json!({
        "apiVersion": kith_api::API_VERSION, "kind": "Job",
        "metadata": { "name": name, "namespace": "shop", "annotations": { HOOK: point, OWNER: KEY } },
        "spec": { "template": { "exec": [{ "name": "run", "command": ["true"] }] } },
    });
    serde_json::from_value::<Resource>(job).unwrap().validated().unwrap()
}

/// A store at format 8 with `KEY`, marked at entry `MARK`, that made one ConfigMap and records `hooks`.
fn marked(hooks: &[Resource], more: Value) -> Store {
    let mut store = Store::default();
    kith_store::run(&mut store, Command::MarkHooks).unwrap();
    store.entry(1);
    apply(&mut store, RELEASE);
    apply(
        &mut store,
        &format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: data, namespace: shop, annotations: {{ '{OWNER}': '{KEY}' }} }}\nspec: {{ data: {{ a: b }} }}\n"
        ),
    );
    let status = json!({ "version": "1.0.0", "deleteJobs": hooks });
    store.set_status(KEY, Some(status)).unwrap();
    store.entry(MARK);
    kith_store::run(&mut store, Command::Delete { key: KEY.into() }).unwrap();
    assert!(deleting(store.get(KEY).unwrap()), "marked by the log's Delete");
    patch(&mut store, KEY, more);
    store
}

fn patch(store: &mut Store, key: &str, fields: Value) {
    let statuses = vec![(key.to_string(), fields.as_object().unwrap().clone())];
    kith_store::run(store, Command::Patch { statuses }).unwrap();
}

/// `hook`'s Job in the store: made by `entry` at `MADE` with the mark `run`, and what its node says of it.
fn made(store: &mut Store, hook: &Resource, entry: u64, run: &str, state: Value) {
    let mut job = hook.clone();
    job.metadata.annotations.insert(HOOK_RUN.into(), run.into());
    store.entry(entry);
    let resources = vec![job];
    kith_store::run(store, Command::Apply { resources, at: MADE }).unwrap();
    if !state.is_null() {
        patch(
            store,
            &hook.key(),
            json!({ "state": state, "hookRun": run, "message": "no space" }),
        );
    }
}

/// What the plan does next: the keys it applies, those it deletes, and the status it says.
fn next(store: &Store, now: u64) -> (Vec<String>, Vec<String>, Value) {
    let step = plan_deletion(store, store.get(KEY).unwrap(), now);
    let applies = step.apply.iter().map(Resource::key).collect();
    (applies, step.delete, step.status.map_or(Value::Null, Value::Object))
}

const PRE: &str = "Job/shop/before";
const POST: &str = "Job/shop/after";
const DATA: &str = "ConfigMap/shop/data";

/// A row: its name, how the store comes to be, when it is looked at, what is applied and deleted, the
/// state, and words of the message.
type Row = (
    &'static str,
    fn() -> Store,
    u64,
    &'static [&'static str],
    &'static [&'static str],
    &'static str,
    &'static [&'static str],
);

fn both() -> [Resource; 2] {
    [hook("pre-delete", "before"), hook("post-delete", "after")]
}

/// Marked, with the pre-delete hook's Job as `state` says it, made after the mark.
fn at_pre(state: Value) -> Store {
    let mut store = marked(&both(), json!({}));
    made(&mut store, &both()[0], MARK + 1, "10-1000", state);
    store
}

/// The pre-delete hook over and in the status, what it made gone, and the post-delete hook's Job.
fn at_post(state: Value) -> Store {
    let mut store = marked(&both(), json!({ "hooksDone": [PRE] }));
    made(&mut store, &both()[0], MARK + 1, "10-1000", json!("succeeded"));
    store.delete(DATA).unwrap();
    made(&mut store, &both()[1], MARK + 2, "10-1000", state);
    store
}

/// The table of the states: each row looks at a store and says the one next step.
#[test]
fn delete_hooks_the_next_step_of_every_state() {
    const NOW_WAY: &str = "`kith delete Release/shop/mine --now`, asked of any control node";
    let rows: &[Row] = &[
        (
            "no record",
            || {
                let mut store = marked(&both(), json!({}));
                let mut status = status_of(&store);
                status.as_object_mut().unwrap().remove("deleteJobs");
                store.set_status(KEY, Some(status)).unwrap();
                store
            },
            MADE,
            &[],
            &[],
            "error",
            &["no record of its delete hooks", "nothing is removed", NOW_WAY],
        ),
        (
            "a record that cannot be read",
            || marked(&both(), json!({ "deleteJobs": "x" })),
            MADE,
            &[],
            &[],
            "error",
            &["cannot be read", NOW_WAY],
        ),
        (
            "a record of what is no delete hook",
            || marked(&both(), json!({ "deleteJobs": [hook("pre-install", "x")] })),
            MADE,
            &[],
            &[],
            "error",
            &["Job/shop/x, which is none", NOW_WAY],
        ),
        (
            "hook wanted",
            || marked(&both(), json!({})),
            MADE,
            &[PRE],
            &[],
            "deleting",
            &["waiting for Job/shop/before"],
        ),
        (
            "wanted, its writer may not",
            || {
                let mut store = marked(&both(), json!({}));
                let mut release = store.get(KEY).unwrap().clone();
                release.metadata.annotations.insert(WRITER.into(), "bob".into());
                store.apply(release).unwrap();
                store
            },
            MADE,
            &[],
            &[],
            "error",
            &[
                "bob may not",
                "give that right back, or apply the same Release again",
                NOW_WAY,
            ],
        ),
        (
            "wanted, its name taken",
            || {
                let mut store = marked(&both(), json!({}));
                let mut job = both()[0].clone();
                job.metadata.annotations.remove(OWNER);
                store.apply(job).unwrap();
                store
            },
            MADE,
            &[],
            &[],
            "error",
            &["is not Release/shop/mine's", "`kith delete Job/shop/before`", NOW_WAY],
        ),
        (
            "older, ended well",
            || {
                let mut store = marked(&both(), json!({}));
                made(&mut store, &both()[0], MARK, "10-1000", json!("succeeded"));
                store
            },
            MADE,
            &[],
            &[PRE],
            "deleting",
            &["waiting for Job/shop/before"],
        ),
        (
            "older, of another deletion of the same name",
            || {
                let mut store = marked(&both(), json!({}));
                made(&mut store, &both()[0], MARK + 1, "4-900", json!("succeeded"));
                store
            },
            MADE,
            &[],
            &[PRE],
            "deleting",
            &["waiting for Job/shop/before"],
        ),
        (
            "older, failed",
            || {
                let mut store = marked(&both(), json!({}));
                made(&mut store, &both()[0], MARK - 1, "4-900", json!("failed"));
                store
            },
            MADE,
            &[],
            &[PRE],
            "deleting",
            &["waiting for Job/shop/before"],
        ),
        (
            "not as it was recorded",
            || {
                let mut store = marked(&both(), json!({}));
                let mut other = both()[0].clone();
                other.spec["template"]["exec"][0]["command"] = json!(["false"]);
                made(&mut store, &other, MARK + 1, "10-1000", json!("succeeded"));
                store
            },
            MADE,
            &[],
            &[PRE],
            "deleting",
            &["waiting for Job/shop/before"],
        ),
        (
            "applied, nothing said of it",
            || at_pre(Value::Null),
            MADE + 599,
            &[],
            &[],
            "deleting",
            &["waiting for Job/shop/before"],
        ),
        (
            "running",
            || at_pre(json!("running")),
            MADE + 599,
            &[],
            &[],
            "deleting",
            &["waiting for Job/shop/before"],
        ),
        (
            "what a node says of an earlier Job of its name",
            || {
                let mut store = at_pre(Value::Null);
                patch(&mut store, PRE, json!({ "state": "succeeded", "observedRevision": 1 }));
                store
            },
            MADE,
            &[],
            &[],
            "deleting",
            &["waiting for Job/shop/before"],
        ),
        (
            "overdue, and nothing but its birth says since when",
            || at_pre(json!("running")),
            MADE + 600,
            &[],
            &[],
            "error",
            &[
                "has not ended after 600 s",
                "it goes on once that ends well",
                "`kith delete Job/shop/before`",
                NOW_WAY,
            ],
        ),
        (
            "failed",
            || at_pre(json!("failed")),
            MADE,
            &[],
            &[],
            "error",
            &[
                "Job/shop/before failed: no space",
                "to run it again",
                "nothing it made is removed",
                NOW_WAY,
            ],
        ),
        (
            "ended well, late too",
            || at_pre(json!("succeeded")),
            MADE + 9000,
            &[],
            &[],
            "deleting",
            &["pre-delete hooks are over"],
        ),
        (
            "resources going",
            || marked(&both(), json!({ "hooksDone": [PRE] })),
            MADE,
            &[],
            &[DATA],
            "deleting",
            &["removing what it made"],
        ),
        (
            "resources going, no pre-delete hook",
            || marked(&both()[1..], json!({})),
            MADE,
            &[],
            &[DATA],
            "deleting",
            &["removing"],
        ),
        (
            "post-delete hook wanted, the pre-delete one not again",
            || {
                let mut store = marked(&both(), json!({ "hooksDone": [PRE] }));
                store.delete(DATA).unwrap();
                store
            },
            MADE,
            &[POST],
            &[],
            "deleting",
            &["waiting for Job/shop/after"],
        ),
        (
            "post-delete hook failed",
            || at_post(json!("failed")),
            MADE,
            &[],
            &[],
            "deleting",
            &["post-delete hook was passed over", "no space"],
        ),
        (
            "post-delete hook overdue",
            || at_post(Value::Null),
            MADE + 600,
            &[],
            &[],
            "deleting",
            &["passed over"],
        ),
        (
            "hook Jobs going",
            || {
                let mut store = at_post(json!("succeeded"));
                patch(&mut store, KEY, json!({ "hooksDone": [PRE, POST] }));
                store
            },
            MADE,
            &[],
            &[POST, PRE],
            "deleting",
            &["removing its hooks' Jobs"],
        ),
        (
            "a hook Job there once more",
            || {
                let mut store = at_post(json!("succeeded"));
                patch(
                    &mut store,
                    KEY,
                    json!({ "hooksDone": [PRE, POST], "hooksFinished": true }),
                );
                store
            },
            MADE,
            &[],
            &[POST, PRE],
            "deleting",
            &["removing its hooks' Jobs"],
        ),
        (
            "something made for it once more",
            || marked(&both(), json!({ "hooksDone": [PRE, POST], "hooksFinished": true })),
            MADE,
            &[],
            &[DATA],
            "deleting",
            &["removing what it made"],
        ),
        (
            "gone",
            || {
                let mut store = marked(&both(), json!({ "hooksDone": [PRE, POST], "hooksFinished": true }));
                store.delete(DATA).unwrap();
                store
            },
            MADE,
            &[],
            &[KEY],
            "",
            &[],
        ),
    ];
    for (row, store, now, applies, deletes, state, words) in rows {
        let mut store = store();
        let (applied, deleted, status) = next(&store, *now);
        assert_eq!(applied, *applies, "{row}: applies");
        assert_eq!(deleted, *deletes, "{row}: deletes");
        assert_eq!(status["state"].as_str().unwrap_or_default(), *state, "{row}: {status}");
        let message = status["message"].as_str().unwrap_or_default();
        for word in *words {
            assert!(message.contains(word), "{row}: no {word:?} in {message}");
        }
        // Nothing it made goes unless every pre-delete hook ended well, by the status.
        let open = !cleared(store.get(KEY).unwrap());
        assert!(!(open && deleted.iter().any(|key| key == DATA || key == KEY)), "{row}");
        // Said once: with that status in the store, the same look says nothing again.
        if !status.is_null() {
            patch(&mut store, KEY, status.clone());
            let again = next(&store, *now).2;
            assert!(*state == "deleting" || again.is_null(), "{row}: said again: {again}");
            // (And the right that is missing is the one hold another may apply the Release over.)
            assert_eq!(
                status["hold"] == "writer",
                *row == "wanted, its writer may not",
                "{row}"
            );
        }
    }
}

/// Two hooks at one point are looked at apart: one that holds takes nothing from the other, whose Job is
/// made, and counts once it ended well.
#[test]
fn delete_hooks_two_at_one_point_the_second_held() {
    let hooks = [hook("pre-delete", "a"), hook("pre-delete", "b")];
    let mut store = marked(&hooks, json!({}));
    let mut foreign = hooks[1].clone();
    foreign.metadata.annotations.remove(OWNER);
    store.apply(foreign).unwrap();
    let (applied, _, status) = next(&store, MADE);
    assert_eq!(
        (applied, &status["state"]),
        (vec!["Job/shop/a".to_string()], &json!("error"))
    );
    made(&mut store, &hooks[0], MARK + 1, "10-1000", json!("succeeded"));
    let (_, deleted, status) = next(&store, MADE);
    assert_eq!((deleted, &status["hooksDone"]), (vec![], &json!(["Job/shop/a"])));
    patch(&mut store, KEY, status);
    // The name is free again: the second is made, the first is not.
    store.delete("Job/shop/b").unwrap();
    assert_eq!(next(&store, MADE).0, ["Job/shop/b"]);
    made(&mut store, &hooks[1], MARK + 2, "10-1000", json!("succeeded"));
    let over = next(&store, MADE).2;
    patch(&mut store, KEY, over);
    assert_eq!(next(&store, MADE).1, [DATA]);
}

// The events, through the log. A package with a pre-delete and a post-delete hook beside its two maps.

fn hooked_for_delete(version: &str) -> Resource {
    package(
        version,
        &[(
            "map.yaml",
            &format!("{MAP}{}", hook_jobs(&["pre-delete", "post-delete"])),
        )],
    )
}

fn hook_jobs(points: &[&str]) -> String {
    let job = |point: &&str| {
        format!(
            "---\napiVersion: kith.dev/v1\nkind: Job\nmetadata: {{ name: {{{{ name }}}}-{point}, annotations: {{ 'kith.dev/hook': {point} }} }}\n\
             spec: {{ template: {{ exec: [{{ name: run, command: ['{{{{ values.colour }}}}'] }}] }} }}\n"
        )
    };
    points.iter().map(job).collect()
}

/// A store at format 8 with `package` pushed and the Release `source` settled.
fn installed(package: Resource, source: &str) -> (Store, Renders) {
    let (mut store, mut renders) = (Store::default(), Renders::new());
    log(&mut store, Command::MarkHooks).unwrap();
    store.apply(package).unwrap();
    apply(&mut store, source);
    settle(&mut store, &mut renders);
    (store, renders)
}

fn delete(store: &mut Store, key: &str) {
    log(store, Command::Delete { key: key.into() }).unwrap();
}

/// What the node that runs the Job says of it when it is `state`.
fn ends(store: &mut Store, point: &str, state: &str) {
    let key = format!("Job/shop/mine-maps-{point}");
    let run = store.get(&key).unwrap().metadata.annotations.get(HOOK_RUN).cloned();
    patch(store, &key, json!({ "state": state, "hookRun": run }));
}

const BEFORE: &str = "mine-maps-pre-delete";
const AFTER: &str = "mine-maps-post-delete";

/// From the pre-delete hook's Job to the end, both ending well.
fn to_the_end(store: &mut Store, renders: &mut Renders) {
    assert_eq!(
        (jobs(store), maps(store)),
        (vec![BEFORE.to_string()], 2),
        "{}",
        status_of(store)
    );
    ends(store, "pre-delete", "succeeded");
    settle(store, renders);
    assert_eq!(
        (jobs(store), maps(store)),
        (vec![AFTER.to_string(), BEFORE.to_string()], 0)
    );
    assert!(store.get(KEY).is_some(), "it waits for its post-delete hook");
    ends(store, "post-delete", "succeeded");
    settle(store, renders);
    assert!(store.get(KEY).is_none() && jobs(store).is_empty());
}

#[test]
fn delete_hooks_run_before_and_after_what_the_release_made_goes() {
    let (mut store, mut renders) = installed(hooked_for_delete("1.0.0"), RELEASE);
    assert_eq!(status_of(&store)["deleteJobs"].as_array().unwrap().len(), 2);
    delete(&mut store, KEY);
    settle(&mut store, &mut renders);
    ends(&mut store, "pre-delete", "running");
    settle(&mut store, &mut renders);
    // The owner deletes it once more: nothing changes.
    delete(&mut store, KEY);
    assert_eq!(settle(&mut store, &mut renders), 0);
    to_the_end(&mut store, &mut renders);
}

/// The way out the status names, to the end: the failed hook's Job deleted, it runs again, ends well, and
/// only then what the Release made goes. The same for one that is late.
#[test]
fn delete_hooks_one_that_failed_or_is_late_runs_again_once_its_job_is_deleted() {
    for (state, now) in [("failed", 1000), ("running", 1600)] {
        let (mut store, mut renders) = installed(hooked_for_delete("1.0.0"), RELEASE);
        delete(&mut store, KEY);
        settle(&mut store, &mut renders);
        let first = store.get("Job/shop/mine-maps-pre-delete").unwrap().clone();
        ends(&mut store, "pre-delete", state);
        let mut upgrades = Renders::new();
        settle_at(&mut store, &mut renders, &mut upgrades, now);
        assert_eq!(
            (status_of(&store)["state"].as_str(), maps(&store)),
            (Some("error"), 2),
            "{state}"
        );
        delete(&mut store, "Job/shop/mine-maps-pre-delete");
        settle_at(&mut store, &mut renders, &mut upgrades, now + 1);
        let second = store.get("Job/shop/mine-maps-pre-delete").unwrap();
        assert_eq!(
            (second.status.as_ref(), maps(&store)),
            (None, 2),
            "{state}: a new Job, and nothing removed"
        );
        let run = |job: &Resource| job.metadata.annotations[HOOK_RUN].clone();
        assert_ne!(run(&first), run(second), "{state}: told apart from the first");
        assert_eq!(status_of(&store)["state"], "deleting", "{state}: no longer held");
        // (What the node still says of the first Job is not of this one.)
        let old = json!({ "state": "succeeded", "hookRun": run(&first), "observedRevision": 1 });
        patch(&mut store, "Job/shop/mine-maps-pre-delete", old);
        settle_at(&mut store, &mut renders, &mut upgrades, now + 1);
        assert_eq!(maps(&store), 2, "{state}: an earlier Job's end is not this one's");
        to_the_end(&mut store, &mut renders);
    }
}

/// A hook that ended well is not run again, though its Job is gone before the rest goes.
#[test]
fn delete_hooks_one_that_ended_well_is_not_run_again() {
    let (mut store, mut renders) = installed(hooked_for_delete("1.0.0"), RELEASE);
    delete(&mut store, KEY);
    settle(&mut store, &mut renders);
    ends(&mut store, "pre-delete", "succeeded");
    settle(&mut store, &mut renders);
    delete(&mut store, "Job/shop/mine-maps-pre-delete");
    settle(&mut store, &mut renders);
    assert_eq!(jobs(&store), [AFTER]);
}

/// (kith-K-38c.json, the second point.) A valid 2.0.0 without delete hooks whose pre-upgrade hook fails
/// leaves 1.0.0 installed, and the record 1.0.0's: its backup runs. The same where 2.0.0 is refused.
#[test]
fn delete_hooks_are_those_of_the_version_that_is_installed_not_of_one_that_failed() {
    let failing = package(
        "2.0.0",
        &[("map.yaml", &format!("{MAP}{}", hook_jobs(&["pre-upgrade"])))],
    );
    let secret = "---\napiVersion: kith.dev/v1\nkind: Secret\nmetadata: { name: {{ name }}-bad, annotations: { 'kith.dev/hook': pre-delete } }\nspec: { data: {} }\n";
    let refused = package("2.0.0", &[("map.yaml", &format!("{MAP}{secret}"))]);
    for (next, waits) in [(failing, true), (refused, false)] {
        let (mut store, mut renders) = installed(hooked_for_delete("1.0.0"), RELEASE);
        store.apply(next).unwrap();
        settle(&mut store, &mut renders);
        if waits {
            ends(&mut store, "pre-upgrade", "failed");
            settle(&mut store, &mut renders);
            delete(&mut store, "Job/shop/mine-maps-pre-upgrade");
        }
        assert_eq!(status_of(&store)["version"], "1.0.0");
        delete(&mut store, KEY);
        // (Neither package is asked: both are gone.)
        store.delete("Package/maps-1.0.0").unwrap();
        store.delete("Package/maps-2.0.0").unwrap();
        settle(&mut store, &mut renders);
        to_the_end(&mut store, &mut renders);
        assert!(store.get("Secret/shop/mine-bad").is_none());
    }
}

/// An upgrade that is installed brings its own hooks, or none, in the entry its resources come in.
#[test]
fn delete_hooks_follow_the_version_whose_resources_are_in() {
    let (mut store, mut renders) = installed(hooked_for_delete("1.0.0"), RELEASE);
    store.apply(package("2.0.0", &[("map.yaml", MAP)])).unwrap();
    settle(&mut store, &mut renders);
    assert_eq!(status_of(&store)["deleteJobs"], json!([]));
    store.apply(hooked_for_delete("3.0.0")).unwrap();
    // (The step says the record with what it applies, and says no hooks of a version it only waits for.)
    for (key, inputs, job) in pending(&store, &renders) {
        renders.insert(key, learned(inputs, render(&job)));
    }
    let plan = plan(&store, &renders, &Renders::new(), &newers(&store), 1000);
    let status = plan.steps[0].status.as_ref().unwrap();
    assert_eq!(
        (&status["version"], status["deleteJobs"].as_array().unwrap().len()),
        (&json!("3.0.0"), 2)
    );
    settle(&mut store, &mut renders);
    delete(&mut store, KEY);
    settle(&mut store, &mut renders);
    to_the_end(&mut store, &mut renders);
}

/// Someone who may push a Package but make no Job: the install is refused, so nothing is recorded, and the
/// Release goes at once. The Job its pusher was refused never runs.
#[test]
fn delete_hooks_of_a_refused_install_are_none_and_it_goes_at_once() {
    let (mut store, mut renders) = (Store::default(), Renders::new());
    log(&mut store, Command::MarkHooks).unwrap();
    bob(&mut store, "Release, ConfigMap, Package");
    store.apply(pushed_by_bob(hooked_for_delete("1.0.0"), 0)).unwrap();
    apply(&mut store, RELEASE);
    settle(&mut store, &mut renders);
    let (state, why) = said(&store);
    assert!(state == "error" && why.contains("bob may not apply Job"), "{why}");
    assert_eq!((status_of(&store).get("deleteJobs"), maps(&store)), (None, 0));
    delete(&mut store, KEY);
    assert!(store.get(KEY).is_none(), "nothing was installed: nothing to wait for");
    settle(&mut store, &mut renders);
    assert_eq!(jobs(&store), Vec::<String>::new());
}

/// Its pusher was asked before the record was made: one who may push no more does not hold the deletion.
#[test]
fn delete_hooks_run_though_the_pusher_of_the_package_lost_the_right_since() {
    let (mut store, mut renders) = installed(hooked_for_delete("1.0.0"), RELEASE);
    let mut pushed = store.get("Package/maps-1.0.0").unwrap().clone();
    pushed.metadata.annotations.insert(WRITER.into(), "bob".into());
    store.apply(pushed).unwrap();
    delete(&mut store, KEY);
    settle(&mut store, &mut renders);
    to_the_end(&mut store, &mut renders);
}

/// The Release's writer may make no Job any more: held. The way out that keeps the hook: the same Release
/// applied by someone who may. Any other apply over it is refused, and so is that one where nothing is held.
#[test]
fn delete_hooks_held_for_a_right_go_on_once_someone_who_has_it_applies_the_release() {
    let (mut store, mut renders) = (Store::default(), Renders::new());
    log(&mut store, Command::MarkHooks).unwrap();
    bob(&mut store, "Release, ConfigMap, Job");
    store.apply(hooked_for_delete("1.0.0")).unwrap();
    apply(&mut store, &by_bob(RELEASE, 0));
    settle(&mut store, &mut renders);
    assert_eq!(status_of(&store)["state"], "installed", "{}", status_of(&store));
    store.delete("RoleBinding/bob-shop").unwrap();
    delete(&mut store, KEY);
    settle(&mut store, &mut renders);
    assert_eq!(
        (status_of(&store)["state"].as_str(), jobs(&store).len(), maps(&store)),
        (Some("error"), 0, 2)
    );
    let read = |source: &str| Resource::from_source(source).unwrap().remove(0).unwrap();
    assert!(takes_apply(&store, &[read(&RELEASE.replace("extra: true", "extra: false"))]).is_err());
    assert_eq!(takes_apply(&store, &[read(RELEASE)]), Ok(()));
    apply(&mut store, RELEASE);
    settle(&mut store, &mut renders);
    let refused = takes_apply(&store, &[read(RELEASE)]).unwrap_err();
    assert!(
        refused.contains("is being deleted: apply it again once it is gone"),
        "{refused}"
    );
    // What it made goes, though its new writer may be gone by now: whoever deleted it was asked.
    to_the_end(&mut store, &mut renders);
}

/// A Source that is gone took its Release with it: the same Delete, so it is marked, is no leftover, and
/// its hooks run. Once it says what it waits for, nothing is proposed again.
#[test]
fn delete_hooks_of_a_release_whose_source_is_gone_run_too() {
    let (mut store, mut renders) = installed(hooked_for_delete("1.0.0"), RELEASE);
    let mut release = store.get(KEY).unwrap().clone();
    release
        .metadata
        .annotations
        .insert(OWNER.into(), "Source/shop/gone".into());
    store.apply(release).unwrap();
    settle(&mut store, &mut renders);
    let again = plan(&store, &renders, &Renders::new(), &newers(&store), 1000);
    assert!(again == Plan::default(), "nothing is proposed again");
    to_the_end(&mut store, &mut renders);
}

/// `--now`: the Release goes in that entry, in the middle of its hooks, and what it made as leftovers.
#[test]
fn delete_hooks_passed_over_with_now() {
    let (mut store, mut renders) = installed(hooked_for_delete("1.0.0"), RELEASE);
    delete(&mut store, KEY);
    settle(&mut store, &mut renders);
    ends(&mut store, "pre-delete", "failed");
    settle(&mut store, &mut renders);
    log(&mut store, Command::DeleteNow { key: KEY.into() }).unwrap();
    settle(&mut store, &mut renders);
    assert_eq!(
        (store.get(KEY).is_none(), maps(&store), jobs(&store).len()),
        (true, 0, 0)
    );
}

/// Below format 8 a Delete removes the Release at once, and what it made goes as leftovers: no hook runs.
#[test]
fn delete_hooks_do_not_run_below_their_format() {
    let (mut store, mut renders) = (Store::default(), Renders::new());
    store.apply(hooked_for_delete("1.0.0")).unwrap();
    apply(&mut store, RELEASE);
    settle(&mut store, &mut renders);
    assert_eq!(status_of(&store)["deleteJobs"].as_array().unwrap().len(), 2);
    kith_store::run(&mut store, Command::Delete { key: KEY.into() }).unwrap();
    assert!(store.get(KEY).is_none());
    settle(&mut store, &mut renders);
    assert_eq!((maps(&store), jobs(&store).len()), (0, 0));
}

// All of it through a node's own store: its log, `carry_out` and, under signing, `own_writes`.

/// A one-node cluster that leads, at the format `mark` brings, its Node there with its certificate, the package pushed, and
/// with `signed` the Cluster of an admin (the key of the seed 7) that says `spec.signing: required`.
async fn node_at(mark: Command, tag: &str, signed: bool, package: Resource) -> Arc<Shared> {
    use crate::cluster::pinned_peer::{node, shared_with};
    let ca = crate::pki::Ca::create().unwrap();
    let me = node(&ca, &format!("{tag}-c"));
    let print = crate::pki::print_of(&me.cert).unwrap();
    let name = me.name.clone();
    let shared = shared_with(tag, me, &[]).await;
    let id = shared.raft.metrics().borrow().id;
    let alone = BTreeMap::from([(id, kith_store::openraft::BasicNode::new(""))]);
    shared.raft.initialize(alone).await.unwrap();
    let leads = shared.raft.wait(Some(Duration::from_secs(30)));
    leads.current_leader(id, "leads").await.unwrap();
    shared.write(mark).await.unwrap();
    let access = "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: { name: shop }\nspec: {}\n";
    let node = format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{}}\n");
    let mut resources: Vec<Resource> = [access, &node, RELEASE]
        .iter()
        .map(|text| Resource::from_source(text).unwrap().remove(0).unwrap())
        .collect();
    resources.push(package);
    shared.write(Command::Apply { resources, at: 1 }).await.unwrap();
    let status = json!({ "certificate": print, "ca": true, "raftId": id.to_string() });
    let statuses = vec![(format!("Node/{name}"), status.as_object().unwrap().clone())];
    shared.write(Command::Patch { statuses }).await.unwrap();
    if signed {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{name: home}}\nspec: {{adminKey: '{}', signing: required}}\n",
            crate::pki::hex(ring::signature::KeyPair::public_key(&admin()).as_ref())
        );
        let resources = vec![Resource::from_source(&text).unwrap().remove(0).unwrap()];
        // (Straight into the log: the admin's signature on this one is not what is looked at.)
        let entry = Command::Apply { resources, at: 2 };
        shared.raft.client_write(entry).await.unwrap().data.unwrap();
        assert!(crate::access_sign::required(&shared.store.lock().unwrap().store));
    }
    shared
}

fn admin() -> ring::signature::Ed25519KeyPair {
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap()
}

/// The admin's `DELETE` of `path`, as the leader puts it in the log: signed where the cluster asks for it.
async fn asks(shared: &Shared, signed: bool, path: &str, command: Command) {
    if !signed {
        shared.write(command).await.unwrap();
        return;
    }
    let cluster = crate::pki::fingerprint(&shared.cluster.as_ref().unwrap().me.ca).unwrap();
    let asked = crate::access_sign::Asked {
        method: "DELETE",
        path,
        body: b"",
    };
    let expires = kith_api::store::now() + 300;
    let nonce = crate::pki::hex(&Sha256::digest(path)[..16]);
    let message = crate::access_sign::bytes(&cluster, "*", &asked, "local socket", expires, &nonce);
    let sig = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        admin().sign(message.as_bytes()).as_ref(),
    );
    let entry = Command::Signed {
        proposed_at: Some(kith_api::store::now()),
        header: format!("v1; who=local socket; target=*; expires={expires}; nonce={nonce}; sig={sig}"),
        method: "DELETE".into(),
        path: path.into(),
        body: String::new(),
        command: Box::new(command),
    };
    shared.write(entry).await.unwrap();
}

/// One pass of the leader's loop after another ([`run`]), until one writes nothing. With renders of its
/// own each time, as a leader that comes new to it.
async fn passes(shared: &Shared) {
    let mut renders = Renders::new();
    for _ in 0..20 {
        let before = shared.raft.metrics().borrow().last_log_index;
        let jobs = pending(&shared.store.lock().unwrap().store, &renders);
        for (key, inputs, job) in jobs {
            renders.insert(key, learned(inputs, render(&job)));
        }
        carry_out_plan(shared, &renders, &Renders::new()).await;
        if shared.raft.metrics().borrow().last_log_index == before {
            return;
        }
    }
    panic!("the leader's passes never end");
}

fn keys_of(shared: &Shared, kind: &str) -> Vec<String> {
    let state = shared.store.lock().unwrap();
    let ours = state
        .store
        .list(Some(kind))
        .filter(|resource| owner(resource).is_some());
    ours.map(Resource::key).collect()
}

fn status_in(shared: &Shared) -> Value {
    let state = shared.store.lock().unwrap();
    state
        .store
        .get(KEY)
        .and_then(|release| release.status.clone())
        .unwrap_or_default()
}

/// What the node that runs the hook's Job reports of it, as it does: under signing too, bare.
async fn reports(shared: &Shared, point: &str, state: &str) {
    let key = format!("Job/shop/mine-maps-{point}");
    let run = {
        let state = shared.store.lock().unwrap();
        state.store.get(&key).unwrap().metadata.annotations[HOOK_RUN].clone()
    };
    let said = json!({ "state": state, "hookRun": run, "containers": [] });
    let node = shared.cluster.as_ref().unwrap().me.name.clone();
    let statuses = vec![(key, Some(said))];
    shared.submit(Command::Report { node, statuses }).await.unwrap();
}

/// From the install to the last entry, as it is and under signing: the hook fails, its Job is deleted, it
/// runs again and ends well; what the Release made goes, its post-delete hook runs, the hooks' Jobs go and
/// the Release does. Every write is the leader's own, decided at apply.
#[tokio::test]
async fn delete_hooks_from_install_to_gone_through_the_log_unsigned_and_signed() {
    for signed in [false, true] {
        let tag = format!("delete-hooks-{signed}");
        let shared = node_at(Command::MarkHooks, &tag, signed, hooked_for_delete("1.0.0")).await;
        passes(&shared).await;
        let status = status_in(&shared);
        assert_eq!(status["state"], "installed", "{signed}: {status}");
        assert_eq!(status["deleteJobs"].as_array().unwrap().len(), 2, "{signed}");
        let path = format!("/v1/resources/{KEY}");
        asks(&shared, signed, &path, Command::Delete { key: KEY.into() }).await;
        passes(&shared).await;
        reports(&shared, "pre-delete", "failed").await;
        passes(&shared).await;
        let status = status_in(&shared);
        assert_eq!(
            (&status["state"], keys_of(&shared, "ConfigMap").len()),
            (&json!("error"), 2),
            "{signed}: {status}"
        );
        let job = format!("Job/shop/{BEFORE}");
        asks(
            &shared,
            signed,
            &format!("/v1/resources/{job}"),
            Command::Delete { key: job },
        )
        .await;
        passes(&shared).await;
        assert_eq!(
            status_in(&shared)["state"],
            "deleting",
            "{signed}: {}",
            status_in(&shared)
        );
        assert_eq!(keys_of(&shared, "ConfigMap").len(), 2, "{signed}");
        reports(&shared, "pre-delete", "succeeded").await;
        passes(&shared).await;
        assert_eq!(
            (keys_of(&shared, "ConfigMap").len(), keys_of(&shared, "Job").len()),
            (0, 2),
            "{signed}: {}",
            status_in(&shared)
        );
        reports(&shared, "post-delete", "succeeded").await;
        passes(&shared).await;
        assert_eq!(status_in(&shared), Value::Null, "{signed}: the Release is gone");
        assert_eq!(
            keys_of(&shared, "Job"),
            Vec::<String>::new(),
            "{signed}: its hooks' Jobs went before it"
        );
    }
}

/// `--now` through the log, as it is and signed (the request signs `?now=true`, so the entry is that and no
/// plain Delete): the Release goes in that entry, and what it made after it.
#[tokio::test]
async fn delete_hooks_passed_over_with_now_through_the_log_unsigned_and_signed() {
    for signed in [false, true] {
        let tag = format!("delete-now-{signed}");
        let shared = node_at(Command::MarkHooks, &tag, signed, hooked_for_delete("1.0.0")).await;
        passes(&shared).await;
        let path = format!("/v1/resources/{KEY}");
        asks(&shared, signed, &path, Command::Delete { key: KEY.into() }).await;
        passes(&shared).await;
        let path = format!("{path}?now=true");
        asks(&shared, signed, &path, Command::DeleteNow { key: KEY.into() }).await;
        passes(&shared).await;
        assert_eq!(status_in(&shared), Value::Null, "{signed}");
        assert_eq!(
            (keys_of(&shared, "ConfigMap").len(), keys_of(&shared, "Job").len()),
            (0, 0),
            "{signed}"
        );
    }
}

/// The record comes in with the resources, whatever becomes of the rest of the step: a prune that the store
/// refuses (a kind still in use) leaves the status unwritten, and the hooks written, below format 8 too.
#[tokio::test]
async fn delete_hooks_are_recorded_though_the_prune_beside_them_is_refused() {
    for (mark, tag) in [(Command::MarkGuarded, "record-6"), (Command::MarkHooks, "record-8")] {
        let shared = node_at(mark, tag, false, package("1.0.0", &[("map.yaml", MAP)])).await;
        a_kind_in_use(&shared).await;
        let mut data = hook("pre-delete", "data");
        data.metadata.annotations.remove(HOOK);
        let status = json!({ "state": "installed", "version": "1.0.0", "deleteJobs": [hook("pre-delete", "before")] });
        let step = Step {
            release: KEY.into(),
            apply: vec![data],
            delete: vec!["KindDefinition/gameserver".into()],
            status: status.as_object().cloned(),
        };
        carry_out(&shared, vec![step], Vec::new()).await;
        let status = status_in(&shared);
        assert_eq!(keys_of(&shared, "Job"), ["Job/shop/data"], "{tag}");
        assert_eq!(
            status["deleteJobs"].as_array().map(Vec::len),
            Some(1),
            "{tag}: {status}"
        );
        assert_eq!(
            (&status["state"], &status["version"]),
            (&json!("error"), &Value::Null),
            "{tag}: {status}"
        );
    }
}

/// A post-delete Job the store does not take is passed over as one that failed is, and the one beside it runs.
/// A pre-delete one the store does not take holds, with nothing removed.
#[tokio::test]
async fn delete_hooks_a_job_the_store_refuses_holds_before_and_is_passed_over_after() {
    for (point, tag) in [(PRE_DELETE, "refused-pre"), (POST_DELETE, "refused-post")] {
        let shared = node_at(Command::MarkHooks, tag, false, package("1.0.0", &[("map.yaml", MAP)])).await;
        let mut bad = hook(point, "a");
        bad.spec = json!({ "template": 5 });
        let status = json!({ "version": "1.0.0", "deleteJobs": [bad, hook(point, "b")] });
        let statuses = vec![(KEY.to_string(), status.as_object().unwrap().clone())];
        shared.write(Command::Patch { statuses }).await.unwrap();
        shared.write(Command::Delete { key: KEY.into() }).await.unwrap();
        passes(&shared).await;
        let status = status_in(&shared);
        let message = status["message"].as_str().unwrap();
        if point == PRE_DELETE {
            assert_eq!((&status["state"], keys_of(&shared, "Job").len()), (&json!("error"), 0));
            assert!(message.contains("--now"), "{message}");
            continue;
        }
        assert_eq!(keys_of(&shared, "Job"), ["Job/shop/b"], "{message}");
        assert_eq!(status["hooksDone"], json!(["Job/shop/a"]), "{message}");
        assert!(message.contains("passed over: Job/shop/a was refused"), "{message}");
        let run = {
            let state = shared.store.lock().unwrap();
            state.store.get("Job/shop/b").unwrap().metadata.annotations[HOOK_RUN].clone()
        };
        let said = json!({ "state": "succeeded", "hookRun": run });
        let statuses = vec![("Job/shop/b".to_string(), said.as_object().unwrap().clone())];
        shared.write(Command::Patch { statuses }).await.unwrap();
        passes(&shared).await;
        assert_eq!(status_in(&shared), Value::Null, "it is gone");
    }
}

/// What `--now` leaves because only a person removes it is named in the log once, and not proposed; it goes
/// as any other once signing is open.
#[tokio::test]
async fn delete_hooks_what_only_a_person_removes_is_left_and_said_once() {
    let shared = node_at(
        Command::MarkHooks,
        "left-signed",
        true,
        package("1.0.0", &[("map.yaml", MAP)]),
    )
    .await;
    let left = "NetworkPolicy/shop/np";
    let policy = json!({
        "apiVersion": kith_api::API_VERSION, "kind": "NetworkPolicy", "spec": {},
        "metadata": { "name": "np", "namespace": "shop", "annotations": { OWNER: "Release/shop/gone" } },
    });
    let policy: Resource = serde_json::from_value(policy).unwrap();
    shared.store.lock().unwrap().store.put(policy);
    let index = || shared.raft.metrics().borrow().last_log_index;
    let (before, memo) = (index(), format!("{ORPHAN}{left}"));
    carry_out(&shared, Vec::new(), vec![left.into()]).await;
    let first = shared.refused.lock().unwrap()[&memo].at;
    carry_out(&shared, Vec::new(), vec![left.into()]).await;
    assert_eq!(shared.refused.lock().unwrap()[&memo].at, first, "said once");
    assert_eq!(index(), before, "nothing proposed");
    {
        let mut state = shared.store.lock().unwrap();
        assert!(state.store.get(left).is_some());
        let mut open = state.store.list(Some("Cluster")).next().unwrap().clone();
        open.spec["signing"] = json!("open");
        state.store.put(open);
    }
    carry_out(&shared, Vec::new(), vec![left.into()]).await;
    assert!(shared.store.lock().unwrap().store.get(left).is_none());
}

/// Under `spec.signing: required` a kind only a person signs is not the leader's to take away: the deletion
/// says which, and what helps, once.
#[test]
fn delete_hooks_over_a_kind_only_a_person_removes_is_named() {
    let mut store = marked(&both(), json!({ "hooksDone": [PRE] }));
    let cluster = format!(
        "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: c }}\nspec: {{ adminKey: {}, signing: required }}\n",
        "11".repeat(32)
    );
    apply(&mut store, &cluster);
    let policy = json!({
        "apiVersion": kith_api::API_VERSION, "kind": "NetworkPolicy", "spec": {},
        "metadata": { "name": "np", "namespace": "shop", "annotations": { OWNER: KEY } },
    });
    store.put(serde_json::from_value(policy).unwrap());
    let look = |store: &Store| {
        let mut step = plan_deletion(store, store.get(KEY).unwrap(), MADE);
        assert_eq!(step.delete, [DATA, "NetworkPolicy/shop/np"]);
        assert!(refuse_access(store, &mut step) && step.delete.is_empty());
        step.status
    };
    let status = look(&store).unwrap();
    let message = status["message"].as_str().unwrap();
    assert!(message.contains("delete NetworkPolicy/shop/np signed"), "{message}");
    patch(&mut store, KEY, Value::Object(status));
    assert_eq!(look(&store), None, "said once");
}

/// An upgrade planned before the Release was marked, and put in the log after: refused whole. What is there
/// stays with its own hooks, and nothing is pruned for it. So too where the hooks are the same and it only
/// prunes.
#[tokio::test]
async fn delete_hooks_an_upgrade_planned_before_the_mark_changes_nothing_after_it() {
    let fewer = MAP.replace("{% if values.extra %}", "{% if false %}");
    let same = format!("{fewer}{}", hook_jobs(&["pre-delete", "post-delete"]));
    for (tag, next) in [("late-upgrade", fewer), ("late-prune", same)] {
        let shared = node_at(Command::MarkHooks, tag, false, hooked_for_delete("1.0.0")).await;
        passes(&shared).await;
        let resources = vec![package("2.0.0", &[("map.yaml", &next)])];
        shared.write(Command::Apply { resources, at: 3 }).await.unwrap();
        let steps = {
            let store = &shared.store.lock().unwrap().store;
            let mut renders = Renders::new();
            for (key, inputs, job) in pending(store, &renders) {
                renders.insert(key, learned(inputs, render(&job)));
            }
            plan(store, &renders, &Renders::new(), &newers(store), 1000).steps
        };
        assert_eq!(steps[0].delete, ["ConfigMap/shop/mine-maps-extra"], "{tag}");
        shared.write(Command::Delete { key: KEY.into() }).await.unwrap();
        carry_out(&shared, steps, Vec::new()).await;
        assert_eq!(keys_of(&shared, "ConfigMap").len(), 2, "{tag}: nothing was pruned");
        let status = status_in(&shared);
        let hooks = status["deleteJobs"].as_array().unwrap().len();
        assert_eq!((&status["version"], hooks), (&json!("1.0.0"), 2), "{tag}");
        passes(&shared).await;
        assert_eq!(keys_of(&shared, "Job"), [format!("Job/shop/{BEFORE}")], "{tag}");
    }
}
