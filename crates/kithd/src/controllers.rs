//! What a `KindDefinition`'s WASM modules are run for (PLAN.md 4.10). Both are plain
//! functions over JSON, run in `wasm.rs`'s sandbox:
//!
//! - **admission** (`kith_admit`), before a resource of the kind is written, on the node
//!   that takes the write: given `{resource, old}`, it answers `null` (as it is), the
//!   resource changed (its spec, labels and annotations), or an error: the refusal.
//!   Every apply passes here ([`Shared::admitted`], from `submit`): the API's, a
//!   Source's, a Release's, a controller's. A module that fails refuses the write; the
//!   `KindDefinition` itself is never asked about, so a bad module can be replaced.
//! - **controller** (`kith_reconcile`), on the node that leads the store, whenever a
//!   resource of the kind, the module or something the resource owns changes: given
//!   `{resource, owned}`, it answers `{status, resources}`. The resources are applied
//!   as the resource's own (in its namespace, annotated like a Release's, removed when
//!   no longer answered and when their owner goes) and the status fields are recorded,
//!   with `resources` (what it owns) and `controller` (how the last run went). The
//!   controller acts as whoever applied its `KindDefinition` ([`releases::writer_may`]).
//
// ponytail: a delete is not asked about; a rollback is asked, but comes back as it was. A module sees one resource and what it owns: one that has
// to look further is a Workload on the watch API.

use crate::releases::{self, OWNER, Step};
use crate::{Shared, wasm};
use base64::Engine;
use kith_api::Resource;
use kith_api::store::{Error, Store};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// The module a definition carries for `role` (`controller`, `admission`), if any.
fn module(definition: &Resource, role: &str) -> Option<Result<Vec<u8>, String>> {
    let text = definition.spec[role]["wasm"].as_str()?;
    let read = base64::engine::general_purpose::STANDARD.decode(text);
    Some(read.map_err(|e| format!("{role}.wasm is not base64: {e}")))
}

/// What to ask a module, worked out under the store's lock and run outside it.
enum Check {
    /// Is this a module at all? (Of a `KindDefinition` being applied.)
    Module(String, Vec<u8>),
    /// May `resources[at]` be written over what is there, at revision `over` (0: nothing is)?
    Admit {
        at: usize,
        wasm: Vec<u8>,
        input: Value,
        over: u64,
    },
}

fn checks(store: &Store, resources: &mut [Resource]) -> Result<Vec<Check>, String> {
    let mut checks = Vec::new();
    for at in 0..resources.len() {
        if resources[at].kind == "KindDefinition" {
            for role in ["controller", "admission"] {
                if let Some(wasm) = module(&resources[at], role) {
                    checks.push(Check::Module(format!("{}: {role}", resources[at].key()), wasm?));
                }
            }
            continue;
        }
        if kith_api::kind(&resources[at].kind).is_some() {
            continue;
        }
        // The definition as it will be: one that comes in the same apply counts.
        let kind = resources[at].kind.clone();
        let coming = |other: &&Resource| other.kind == "KindDefinition" && other.spec["kind"] == kind.as_str();
        let definition = resources[..at].iter().rfind(coming).or_else(|| store.definition(&kind));
        let Some((definition, wasm)) = definition.and_then(|d| Some((d, module(d, "admission")?))) else {
            continue;
        };
        let wasm = wasm.map_err(|e| format!("{}: {e}", definition.key()))?;
        // (As the store will have it, so that the module sees where the resource is.)
        let namespaced = definition.spec["namespaced"] != false;
        let resource = &mut resources[at];
        if namespaced && resource.metadata.namespace.is_none() {
            resource.metadata.namespace = Some(kith_api::DEFAULT_NAMESPACE.into());
        }
        let old = store.get(&resource.key());
        let over = old.and_then(|old| old.metadata.revision).unwrap_or(0);
        let input = json!({ "resource": resource, "old": old });
        checks.push(Check::Admit { at, wasm, input, over });
    }
    Ok(checks)
}

/// Which of `resources` a kind's admission module is asked of, and so may rewrite (each set in
/// the namespace it is written in, as [`Shared::admitted`] sets it).
pub(crate) fn admits(store: &Store, resources: &mut [Resource]) -> Result<Vec<usize>, String> {
    let checks = checks(store, resources)?.into_iter();
    let admits = checks.filter_map(|check| match check {
        Check::Admit { at, .. } => Some(at),
        Check::Module(..) => None,
    });
    Ok(admits.collect())
}

/// What the module made of `resource`: only its spec, labels and annotations are its to change.
fn changed(resource: &Resource, answer: Value) -> Result<Resource, String> {
    let mut changed: Resource =
        serde_json::from_value(answer).map_err(|e| format!("what it answered is not the resource: {e}"))?;
    let what = |r: &Resource| {
        (
            r.api_version.clone(),
            r.kind.clone(),
            r.metadata.name.clone(),
            r.metadata.namespace.clone(),
        )
    };
    if what(&changed) != what(resource) {
        return Err("it may change the spec, labels and annotations, not which resource this is".into());
    }
    changed.metadata.revision = resource.metadata.revision;
    changed.status = None;
    Ok(changed)
}

impl Shared {
    /// `resources` as their kinds' admission modules let them be written, or the refusal.
    pub async fn admitted(&self, resources: Vec<Resource>) -> Result<Vec<Resource>, Error> {
        self.judged(resources, false).await
    }

    /// [`Shared::admitted`]. With `held`, each resource a module was asked about names the revision
    /// it was judged against (unless its writer named one): the store then refuses the write as a
    /// conflict if another came first, for then the module was asked about something else.
    pub(crate) async fn judged(&self, mut resources: Vec<Resource>, held: bool) -> Result<Vec<Resource>, Error> {
        let checks = {
            let state = self.store.lock().expect("a handler panicked holding the store");
            checks(&state.store, &mut resources).map_err(Error::Invalid)?
        };
        // (Nearly every apply: nothing to ask, and no thread to ask it on.)
        if checks.is_empty() {
            return Ok(resources);
        }
        let asked = self.wasm.run(move |modules| {
            let mut judged = std::collections::BTreeSet::new();
            for check in checks {
                match check {
                    Check::Module(of, wasm) => {
                        modules.module(&wasm).map_err(|e| format!("{of}.wasm: {e}"))?;
                    }
                    Check::Admit { at, wasm, input, over } => {
                        let resource = &resources[at];
                        let refused =
                            |e: String| format!("{}: refused by {}'s admission: {e}", resource.key(), resource.kind);
                        match modules.call(&wasm, "kith_admit", &input).map_err(refused)? {
                            Value::Null => {}
                            answer => resources[at] = changed(resource, answer).map_err(refused)?,
                        }
                        // (One that is there twice is written over its first: that one alone is held.)
                        if held && judged.insert(resources[at].key()) {
                            resources[at].metadata.revision.get_or_insert(over);
                        }
                    }
                }
            }
            Ok(resources)
        });
        asked.await.and_then(|asked| asked).map_err(Error::Invalid)
    }

    /// May revision `to` of `key` come back? Its kind's admission is asked as for an apply;
    /// what it would change is not changed (a rollback restores what was), what it refuses is. With
    /// `held`, and a module that was asked: that revision, naming the one it was judged over, to be
    /// applied in the rollback's place ([`Shared::judged`]).
    pub async fn restorable(&self, key: &str, to: u64, held: bool) -> Result<Option<Resource>, Error> {
        let was = {
            let state = self.store.lock().expect("a handler panicked holding the store");
            let history = state.store.history(key).unwrap_or_default();
            let was = history.iter().find(|was| was.resource.metadata.revision == Some(to));
            was.map(|was| was.resource.clone())
        };
        // (A KindDefinition's own modules ran when they were set: it comes back as it was. No such
        // revision: the store says so.)
        let Some(mut was) = was.filter(|was| was.kind != "KindDefinition") else {
            return Ok(None);
        };
        (was.metadata.revision, was.status) = (None, None);
        let judged = self.judged(vec![was.clone()], held).await?;
        was.metadata.revision = judged.first().and_then(|judged| judged.metadata.revision);
        Ok(was.metadata.revision.is_some().then_some(was))
    }
}

/// What a run answered for: the resource's revision, the definition's (the controller acts
/// as whoever applied it: applied again, a refused run is made again), what that one's rights
/// are read from ([`rights`]), the module, and the revision of each thing it owns. The same
/// again is asked again only after a failed attempt.
type Stamp = (
    releases::Stamp,
    (releases::Stamp, u64),
    [u8; 32],
    Vec<(String, Option<u64>)>,
);

/// What the rights of `definition`'s writer are read from, as one number: its Identity, and
/// every Role and RoleBinding. (A right granted later is a reason to run again what was refused.)
pub(crate) fn rights(store: &Store, definition: &Resource) -> u64 {
    use std::hash::{Hash, Hasher};
    let writer = definition.metadata.annotations.get(releases::WRITER);
    let identity = writer.and_then(|writer| store.get(&format!("Identity/{writer}")));
    let read = store.list(Some("Role")).chain(store.list(Some("RoleBinding")));
    let mut hasher = std::hash::DefaultHasher::new();
    for resource in read.chain(identity) {
        (resource.key(), releases::stamp(store, resource)).hash(&mut hasher);
    }
    hasher.finish()
}

/// Only unchanged inputs wait after a failure. Record successes too, so a status
/// update cannot by itself wake the same controller for another run.
struct Attempt {
    stamp: Stamp,
    retry: Option<(u32, Instant)>,
}

impl Attempt {
    fn finished(stamp: Stamp, failures: u32, failed: bool, now: Instant) -> Self {
        let retry = failed.then(|| {
            let seconds = (30u64 << failures.min(5)).min(600);
            (failures.saturating_add(1), now + Duration::from_secs(seconds))
        });
        Self { stamp, retry }
    }
}

struct Job {
    failures: u32,
    key: String,
    stamp: Stamp,
    // Decoded once for all queued runs of this definition.
    wasm: Arc<Vec<u8>>,
    input: Value,
}

/// The runs that are due now, including failures whose retry delay has elapsed.
fn due_at(store: &Store, seen: &BTreeMap<String, Attempt>, now: Instant) -> Vec<Job> {
    let mut jobs = Vec::new();
    for definition in store.list(Some("KindDefinition")) {
        // (A module that is not base64 was refused when it was applied through kithd.)
        let Some(Ok(wasm)) = module(definition, "controller") else {
            continue;
        };
        let digest = wasm::digest(&wasm);
        let wasm = Arc::new(wasm);
        let defined = (releases::stamp(store, definition), rights(store, definition));
        for resource in store.list(definition.spec["kind"].as_str()) {
            let key = resource.key();
            let recorded = releases::recorded(resource);
            let mine = |owned: &&Resource| releases::owner(owned) == Some(key.as_str());
            let owned = recorded.iter().filter_map(|owned| store.get(owned));
            let owned: Vec<&Resource> = owned.filter(mine).collect();
            let revision = |owned: &&str| {
                let revision = store.get(owned).and_then(|owned| owned.metadata.revision);
                (owned.to_string(), revision)
            };
            let stamp = (
                // (With when it was applied: one deleted and made again is not the same one.)
                releases::stamp(store, resource),
                defined,
                digest,
                recorded.iter().map(revision).collect(),
            );
            let failures = match seen.get(&key).filter(|last| last.stamp == stamp) {
                None => 0,
                Some(last) => match last.retry {
                    Some((count, at)) if now >= at => count,
                    _ => continue,
                },
            };
            let input = json!({ "resource": resource, "owned": owned });
            jobs.push(Job {
                failures,
                key,
                stamp,
                wasm: wasm.clone(),
                input,
            });
        }
    }
    jobs
}

/// What a controller may not make: what installs things, and kinds themselves.
const KEPT: [&str; 3] = ["Release", "Source", "KindDefinition"];
/// The most resources one resource's controller may answer.
const ANSWERED: usize = 64;
const MAX_DEPTH: usize = 8;

/// The resources a controller answered, as `owner`'s own: in its namespace, marked.
fn desired(store: &Store, owner: &Resource, answer: &Value) -> Result<Vec<Resource>, String> {
    let mut resources = Vec::new();
    let answered = answer["resources"].as_array().map_or(&[][..], Vec::as_slice);
    if answered.len() > ANSWERED {
        return Err(format!("it answered {} resources: {ANSWERED} at most", answered.len()));
    }
    // Bound the walk itself, including a cycle. At the limit a controller may
    // still report status or withdraw everything it used to own.
    if !answered.is_empty() {
        let mut current = owner;
        for depth in 1..=MAX_DEPTH {
            let Some(parent) = releases::owner(current) else { break };
            if depth == MAX_DEPTH {
                return Err(format!("controller ownership depth exceeds {MAX_DEPTH}"));
            }
            let Some(next) = store.get(parent) else { break };
            current = next;
        }
    }
    for resource in answered {
        let mut resource: Resource =
            serde_json::from_value(resource.clone()).map_err(|e| format!("a resource it answered: {e}"))?;
        let namespaced = match kith_api::kind(&resource.kind) {
            Some(kind) => kind.namespaced,
            None => store
                .definition(&resource.kind)
                .is_some_and(|definition| definition.spec["namespaced"] != false),
        };
        if !namespaced || KEPT.contains(&resource.kind.as_str()) {
            return Err(format!("a controller cannot make a {}", resource.kind));
        }
        if (resource.kind.as_str(), resource.metadata.name.as_str()) == ("ConfigMap", releases::SHARED) {
            return Err("a controller does not get to set the values releases are given".into());
        }
        let home = owner.metadata.namespace.clone();
        let home = home.unwrap_or_else(|| kith_api::DEFAULT_NAMESPACE.into());
        // (One that is in no namespace itself may say where; any other makes things where it is.)
        let asked = resource.metadata.namespace.get_or_insert_with(|| home.clone());
        if owner.metadata.namespace.is_some() && *asked != home {
            return Err(format!(
                "{} would be in namespace {asked}: a controller makes things in its resource's own, {home}",
                resource.kind
            ));
        }
        resource.metadata.annotations.insert(OWNER.into(), owner.key());
        resource.status = None;
        resources.push(resource);
    }
    Ok(resources)
}

/// What to do to the store for one run's answer. `None`: the resource is gone.
fn plan(store: &Store, key: &str, answered: Result<Value, String>) -> Option<(Step, bool)> {
    let owner = store.get(key)?;
    let mut step = Step {
        release: key.to_string(),
        apply: Vec::new(),
        delete: Vec::new(),
        status: None,
    };
    let done = answered.and_then(|answer| {
        let definition = store
            .definition(&owner.kind)
            .ok_or_else(|| format!("no KindDefinition makes a {}", owner.kind))?;
        // (Its status as its kind says it is, or none of the answer is taken: whoever reads the one
        // reads it with the other.)
        if let Some(schema) = definition.spec.get("statusSchema") {
            let (none, mut wrong) = (json!({}), Vec::new());
            let status = answer.get("status").filter(|status| !status.is_null());
            kith_api::schema::check(schema, status.unwrap_or(&none), "status", &mut wrong);
            if !wrong.is_empty() {
                return Err(format!("what it answered: {}", wrong.join("; ")));
            }
        }
        let resources = desired(store, owner, &answer)?;
        let done = releases::reconcile(store, key, &releases::recorded(owner), &resources, true)?;
        // The controller acts as whoever applied its KindDefinition, asked on every run.
        releases::writer_may(store, definition, &resources, &done.delete)?;
        Ok((answer, done))
    });
    let failed = done.is_err();
    let revision = owner.metadata.revision;
    let mut status = Map::new();
    match done {
        // (What it made before stays as it is.)
        Err(e) => {
            let said = json!({ "state": "error", "message": e, "observedRevision": revision });
            status.insert("controller".into(), said);
        }
        Ok((answer, done)) => {
            if let Some(Value::Object(fields)) = answer.get("status") {
                status.extend(fields.clone());
            }
            let kept: Vec<&String> = done.kept.iter().collect();
            status.insert("resources".into(), json!(kept));
            status.insert(
                "controller".into(),
                json!({ "state": "ok", "observedRevision": revision }),
            );
            (step.apply, step.delete) = (done.apply, done.delete);
        }
    }
    // Said once: a status written again would wake every watcher for nothing.
    let live = owner.status.as_ref();
    let news = status
        .iter()
        .any(|(field, value)| live.and_then(|live| live.get(field)) != Some(value));
    step.status = news.then_some(status);
    Some((step, failed))
}

struct Answer {
    step: Step,
    stamp: Stamp,
    failures: u32,
    failed: bool,
}

/// Do what the runs asked for. What cannot be applied (an admission module's refusal,
/// say) is said in the resource's status like any other failure of its controller.
/// (What a resource that is gone owned goes with the Releases' leftovers.)
async fn carry_out(shared: &Shared, steps: Vec<Answer>, seen: &mut BTreeMap<String, Attempt>) {
    use kith_store::Command;
    let mut statuses = Vec::new();
    let mut finished = Vec::new();
    for Answer {
        step,
        stamp,
        failures,
        mut failed,
    } in steps
    {
        let mut status = step.status;
        let mut done = Ok(());
        // (Planned from this node's view as the leader: once it leads no more, nothing is written
        // here or recorded, and the leader that is runs them again from its own view.)
        if !step.apply.is_empty() {
            let (resources, at) = (step.apply, kith_api::store::now());
            // (Signed by this node under `spec.signing: required`: every node holds each write to
            // what the writer of the KindDefinition may, `own_writes`.)
            done = match shared.submit_node_here(Command::Apply { resources, at }).await {
                Ok(true) => Ok(()),
                Ok(false) => return,
                Err(e) => Err(e),
            };
        }
        for key in step.delete {
            if done.is_ok() {
                done = match shared.submit_node_here(Command::Delete { key }).await {
                    Ok(true) | Err(Error::NotFound(_)) => Ok(()),
                    Ok(false) => return,
                    Err(e) => Err(e),
                };
            }
        }
        if let Err(e) = done {
            failed = true;
            // A transient store failure says nothing about the module's answer.
            status = if matches!(e, Error::Io(_)) {
                None
            } else {
                let said = json!({ "state": "error", "message": e.to_string() });
                Some(Map::from_iter([("controller".to_string(), said)]))
            };
        }
        if let Some(status) = status {
            statuses.push((step.release.clone(), status));
            finished.push((step.release, stamp, failures, failed));
        } else {
            seen.insert(step.release, Attempt::finished(stamp, failures, failed, Instant::now()));
        }
    }
    if !statuses.is_empty() {
        let result = match shared.write_here(Command::Patch { statuses }).await {
            Ok(true) => Ok(()),
            Ok(false) => return,
            Err(e) => Err(Error::Io(e)),
        };
        if let Err(e) = &result {
            eprintln!("kithd: controllers: {e}");
        }
        let now = Instant::now();
        for (key, stamp, failures, failed) in finished {
            seen.insert(key, Attempt::finished(stamp, failures, failed || result.is_err(), now));
        }
    }
}

/// Allow the current call to finish and keep the answers collected before shutdown.
async fn answer_jobs<J, T>(
    jobs: impl IntoIterator<Item = J>,
    stop: &watch::Receiver<bool>,
    mut ask: impl AsyncFnMut(J) -> Option<T>,
) -> Vec<T> {
    let mut answers = Vec::new();
    for job in jobs {
        if *stop.borrow() || stop.has_changed().is_err() {
            break;
        }
        answers.extend(ask(job).await);
    }
    answers
}

/// The same shutdown deadline covers an outstanding call and submitting its writes.
async fn drain(work: impl Future<Output = ()>, stop: &mut watch::Receiver<bool>, grace: Duration) {
    let requested = async {
        let _ = stop.wait_for(|value| *value).await;
    };
    tokio::pin!(work);
    tokio::select! {
        () = &mut work => {}
        () = requested => {
            let _ = tokio::time::timeout(grace, work).await;
        }
    }
}

/// Run the controllers, as long as this node leads the store, until told to stop.
pub async fn run(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    let mut seen = BTreeMap::<String, Attempt>::new();
    let mut generation = shared.generation.subscribe();
    let mut deadline = stopping.clone();
    while !*stopping.borrow() {
        let metrics = shared.raft.metrics().borrow().clone();
        let now = Instant::now();
        let mut wake = now + Duration::from_secs(30);
        if metrics.current_leader == Some(metrics.id) {
            let jobs = {
                let state = shared.store.lock().expect("nothing panics holding the store");
                seen.retain(|key, attempt| {
                    if let Some((_, at)) = attempt.retry
                        && at > now
                    {
                        wake = wake.min(at);
                    }
                    state.store.get(key).is_some()
                });
                due_at(&state.store, &seen, now)
            };
            if !jobs.is_empty() {
                let work = async {
                    let steps = answer_jobs(jobs, &stopping, async |job| {
                        // One at a time and off the async workers. A module is someone else's code.
                        let (wasm, input) = (job.wasm, job.input);
                        let answered = shared
                            .wasm
                            .run(move |modules| modules.call(&wasm, "kith_reconcile", &input));
                        let answered = answered.await.and_then(|answered| answered);
                        let state = shared.store.lock().expect("nothing panics holding the store");
                        let (step, failed) = plan(&state.store, &job.key, answered)?;
                        Some(Answer {
                            step,
                            stamp: job.stamp,
                            failures: job.failures,
                            failed,
                        })
                    })
                    .await;
                    carry_out(&shared, steps, &mut seen).await;
                };
                drain(work, &mut deadline, Duration::from_secs(5)).await;
            }
        }
        tokio::select! {
            _ = generation.changed() => {}
            () = tokio::time::sleep_until(wake.into()) => {}
            _ = stopping.wait_for(|value| *value) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(store: &Store, key: &str, answered: Result<Value, String>) -> Option<Step> {
        plan(store, key, answered).map(|(step, _)| step)
    }

    fn due(store: &Store, seen: &BTreeMap<String, Attempt>) -> Vec<Job> {
        due_at(store, seen, Instant::now())
    }

    fn store(source: &str) -> Store {
        let mut store = Store::default();
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        store
    }

    /// A write is judged by its kind's admission module against what it goes over: where another came
    /// in between, it is not taken as judged, but judged again and written (T-0066).
    #[tokio::test]
    async fn an_admission_judged_against_what_has_changed_is_asked_again() {
        let dir = crate::scratch::Scratch::new("kithd-judged");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        // (It lets everything be: `{"ok":null}`, eleven bytes at the start of its memory.)
        let module = wat::parse_str(
            r#"(module (memory (export "memory") 1) (data (i32.const 0) "{\"ok\":null}")
                (func (export "kith_alloc") (param i32) (result i32) (i32.const 1024))
                (func (export "kith_admit") (param i32 i32) (result i64) (i64.const 11)))"#,
        );
        let wasm = base64::engine::general_purpose::STANDARD.encode(module.unwrap());
        let read = |text: &str| -> Vec<Resource> {
            let read = Resource::from_source(text).unwrap();
            read.into_iter().map(Result::unwrap).collect()
        };
        let kind = KIND.replace(
            "schema: { type: object }",
            &format!("schema: {{ type: object }}, admission: {{ wasm: '{wasm}' }}"),
        );
        let write = |resources| {
            let at = kith_api::store::now();
            shared.submit(kith_store::Command::Apply { resources, at })
        };
        write(read(&kind)).await.unwrap();
        let one = |map: &str| {
            let mut one = read(KIND).pop().unwrap();
            one.spec["map"] = map.into();
            one
        };
        let revision = || {
            let state = shared.store.lock().unwrap();
            state.store.get("GameServer/play/one").unwrap().metadata.revision
        };

        // Judged over revision 1; revision 2 comes in before it is written.
        let judged = shared.judged(vec![one("late")], true).await.unwrap();
        assert_eq!((judged[0].metadata.revision, revision()), (Some(1), Some(1)));
        write(vec![one("first")]).await.unwrap();
        assert!(matches!(write(judged).await, Err(Error::Conflict(_))));
        assert_eq!(revision(), Some(2));
        // A thing that was not there is held to that, and one there twice only once.
        let mut new = one("dust");
        new.metadata.name = "two".into();
        let judged = shared.judged(vec![new.clone(), new], true).await.unwrap();
        let held: Vec<_> = judged.iter().map(|resource| resource.metadata.revision).collect();
        assert_eq!(held, [Some(0), None]);

        // Going back is judged so too: over what is there now, as it was and with nothing changed.
        let back = shared
            .restorable("GameServer/play/one", 1, true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((back.metadata.revision, &back.spec["map"]), (Some(2), &json!("dust")));
        write(vec![one("between")]).await.unwrap();
        assert!(matches!(write(vec![back]).await, Err(Error::Conflict(_))));
        let rollback = kith_store::Command::Rollback {
            key: "GameServer/play/one".into(),
            to: 1,
            at: kith_api::store::now(),
        };
        let kith_store::Done::Changes(changes) = shared.submit(rollback).await.unwrap() else {
            panic!("a rollback is answered with its change");
        };
        assert_eq!((changes.len(), &changes[0].after.spec["map"]), (1, &json!("dust")));
        assert_eq!(revision(), Some(4));

        // Through the one door every write takes, many at once: each is written, none is a conflict.
        let writes = (0..8).map(|n| write(vec![one(&format!("map-{n}"))]));
        for done in futures_util::future::join_all(writes).await {
            done.unwrap();
        }
        assert_eq!(revision(), Some(12));
    }

    // (As the API writes it for the local socket.)
    const KIND: &str = "apiVersion: kith.dev/v1\nkind: KindDefinition\n\
        metadata: { name: gameserver, annotations: { 'kith.dev/written-by': 'local socket' } }\n\
        spec: { group: games.example.com, version: v1, kind: GameServer, schema: { type: object } }\n---\n\
        apiVersion: games.example.com/v1\nkind: GameServer\nmetadata: { name: one, namespace: play }\nspec: { map: dust }\n";

    #[test]
    fn a_controller_answer_with_a_dotted_service_name_is_refused() {
        let store = store(KIND);
        let mut answer = answers("ConfigMap", "permitted");
        answer["resources"].as_array_mut().unwrap().push(json!({
            "apiVersion":"kith.dev/v1","kind":"Service","metadata":{"name":"two.labels"},
            "spec":{"selector":{"app":"web"},"ports":[{"port":80}]}
        }));
        let refused = step(&store, "GameServer/play/one", Ok(answer)).unwrap();
        assert!(refused.apply.is_empty() && refused.delete.is_empty());
        let status = refused.status.unwrap();
        assert_eq!(status["controller"]["state"], "error");
        assert!(
            status["controller"]["message"]
                .as_str()
                .unwrap()
                .contains("one DNS label")
        );
    }

    #[test]
    fn controller_depth_cap_stops_writes_across_kinds() {
        let mut store = store(&format!(
            "{KIND}---\napiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: {{ name: lobby }}\nspec: {{ group: games.example.com, version: v1, kind: Lobby, schema: {{ type: object }} }}\n"
        ));
        let mut key = "GameServer/play/one".to_string();
        for depth in 1..=9 {
            let owner = store.get(&key).unwrap();
            let name = format!("child-{depth}");
            let kind = if depth % 2 == 1 { "Lobby" } else { "GameServer" };
            let answer = json!({"resources": [{"apiVersion":"games.example.com/v1","kind":kind,
                "metadata":{"name":name},"spec":{}}]});
            let got = desired(&store, owner, &answer);
            if depth == 9 {
                let why = got.unwrap_err();
                assert!(why.contains("depth") && why.contains('8'), "{why}");
                assert!(desired(&store, owner, &json!({"resources":[]})).unwrap().is_empty());
                break;
            }
            let child = got.unwrap().pop().unwrap();
            key = child.key();
            store.apply(child).unwrap();
        }
    }

    #[test]
    fn controller_backoff_batch_shares_its_module() {
        let size = 256 * 1024;
        let module = base64::engine::general_purpose::STANDARD.encode(vec![0; size]);
        let source = KIND.replace(
            "schema: { type: object }",
            &format!("schema: {{ type: object }}, controller: {{ wasm: {module} }}"),
        );
        let mut store = store(&source);
        let template = store.get("GameServer/play/one").unwrap().clone();
        for i in 1..64 {
            let mut game = template.clone();
            game.metadata.name = format!("other-{i}");
            game.metadata.revision = None;
            store.apply(game).unwrap();
        }
        let jobs = due(&store, &BTreeMap::new());
        assert_eq!(jobs.len(), 64);
        assert!(jobs.iter().all(|job| job.wasm.len() == size));
        let unique: std::collections::BTreeSet<_> = jobs.iter().map(|job| job.wasm.as_ptr()).collect();
        assert_eq!(unique.len() * size, size, "bytes in distinct module buffers");
    }

    /// A controller's status is held to its kind's `statusSchema`, and so is what it answers with it.
    #[test]
    fn a_controllers_status_fits_its_kinds_schema() {
        let schema = "statusSchema: { type: object, required: [players], additionalProperties: false, \
                      properties: { players: { type: integer, minimum: 0 } } }";
        let source = KIND.replace(
            "schema: { type: object }",
            &format!("schema: {{ type: object }}, {schema}"),
        );
        let store = store(&source);
        let key = "GameServer/play/one";
        let answer = |status: Value| {
            let mut answer = answers("ConfigMap", "made");
            answer["status"] = status;
            step(&store, key, Ok(answer)).unwrap()
        };
        let taken = answer(json!({ "players": 3 }));
        assert_eq!((taken.apply.len(), &taken.status.unwrap()["players"]), (1, &json!(3)));
        for (status, why) in [
            (json!({ "players": -1 }), "status.players"),
            (json!({ "players": 1, "map": "ice" }), "map"),
            (Value::Null, "players"),
        ] {
            let refused = answer(status);
            let said = refused.status.unwrap();
            assert!(refused.apply.is_empty() && said.get("players").is_none(), "{said:?}");
            assert_eq!(said["controller"]["state"], "error");
            let message = said["controller"]["message"].as_str().unwrap();
            assert!(message.contains(why), "{message}");
        }
    }

    #[test]
    fn controller_backoff_retries_even_when_no_new_error_needs_writing() {
        let mut store = store(KIND);
        let key = "GameServer/play/one";
        let failure = || Err("out of fuel".to_string());
        let (first, failed) = plan(&store, key, failure()).unwrap();
        assert!(failed);
        store.set_status(key, first.status.map(Value::Object)).unwrap();
        let (again, failed) = plan(&store, key, failure()).unwrap();
        assert!(failed && again.status.is_none());
        let (recovered, failed) = plan(&store, key, Ok(json!({}))).unwrap();
        assert!(!failed);
        assert_eq!(recovered.status.unwrap()["controller"]["state"], "ok");
    }

    #[test]
    fn controller_backoff_waits_grow_until_the_cap_and_new_input_runs_immediately() {
        let source = KIND.replace(
            "schema: { type: object }",
            "schema: { type: object }, controller: { wasm: AAEC }",
        );
        let mut store = store(&source);
        let mut seen = BTreeMap::new();
        let mut now = Instant::now();
        for seconds in [30, 60, 120, 240, 480, 600, 600] {
            let mut jobs = due_at(&store, &seen, now);
            assert_eq!(jobs.len(), 1);
            let job = jobs.pop().unwrap();
            seen.insert(job.key, Attempt::finished(job.stamp, job.failures, true, now));
            now += Duration::from_secs(seconds);
            assert!(due_at(&store, &seen, now - Duration::from_millis(1)).is_empty());
        }
        let mut changed = store.get("GameServer/play/one").unwrap().clone();
        changed.spec["map"] = json!("night");
        store.apply(changed).unwrap();
        let mut jobs = due_at(&store, &seen, now - Duration::from_secs(1));
        let job = jobs.pop().unwrap();
        assert_eq!(job.failures, 0);
        seen.insert(job.key, Attempt::finished(job.stamp, job.failures, false, now));
        assert!(due_at(&store, &seen, now + Duration::from_secs(3600)).is_empty());
    }

    #[tokio::test]
    async fn controller_shutdown_finishes_the_current_run_and_bounds_the_drain() {
        let (stop, mut stopping) = watch::channel(false);
        let mut carried = Vec::new();
        let work = async {
            let answers = answer_jobs([1, 2], &stopping, async |job| {
                stop.send_replace(true);
                tokio::task::yield_now().await;
                Some(job)
            })
            .await;
            carried.extend(answers);
        };
        let mut signal = stopping.clone();
        drain(work, &mut signal, Duration::from_secs(5)).await;
        assert_eq!(carried, vec![1]);
        let none = answer_jobs([3], &stopping, async |job| Some(job)).await;
        assert!(none.is_empty());
        // The stop was already signalled when this drain began.
        tokio::time::timeout(
            Duration::from_secs(2),
            drain(std::future::pending(), &mut stopping, Duration::from_millis(5)),
        )
        .await
        .unwrap();
    }

    #[test]
    fn wasm_controller_answers_become_owned_resources() {
        let mut store = store(KIND);
        let key = "GameServer/play/one";
        let map = |name: &str, namespace: Option<&str>| {
            json!({ "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
                "metadata": { "name": name, "namespace": namespace }, "spec": { "data": { "map": "dust" } } })
        };
        let answer = json!({ "status": { "state": "ready" }, "resources": [map("one-config", None)] });
        let first = step(&store, key, Ok(answer.clone())).unwrap();
        // In the owner's namespace, marked as its own; the status says what it owns and how it went.
        assert_eq!(first.apply.len(), 1);
        assert_eq!(first.apply[0].key(), "ConfigMap/play/one-config");
        assert_eq!(first.apply[0].metadata.annotations[OWNER], key);
        let status = first.status.clone().unwrap();
        assert_eq!(status["state"], "ready");
        assert_eq!(status["resources"], json!(["ConfigMap/play/one-config"]));
        assert_eq!(status["controller"]["state"], "ok");

        // Done: the same answer asks for nothing more.
        store.apply(first.apply[0].clone()).unwrap();
        store.set_status(key, Some(status.into())).unwrap();
        let again = step(&store, key, Ok(answer)).unwrap();
        assert!(again.apply.is_empty() && again.delete.is_empty() && again.status.is_none());

        // Not a controller's to make: the values releases are given, or things without end.
        for (bad, why) in [
            (vec![map("kith-values", None)], "the values releases are given"),
            (vec![map("many", None); ANSWERED + 1], "at most"),
        ] {
            let refused = step(&store, key, Ok(json!({ "resources": bad }))).unwrap();
            let said = refused.status.unwrap()["controller"]["message"].to_string();
            assert!(refused.apply.is_empty() && said.contains(why), "{said}");
        }

        // No longer answered: it goes. A failure: said, and nothing touched.
        let none = step(&store, key, Ok(json!({ "resources": [] }))).unwrap();
        assert_eq!(none.delete, ["ConfigMap/play/one-config"]);
        let failed = step(&store, key, Err("out of fuel".into())).unwrap();
        assert!(failed.apply.is_empty() && failed.delete.is_empty());
        assert_eq!(failed.status.unwrap()["controller"]["message"], "out of fuel");

        // Not elsewhere, not what is in no namespace, not what installs things, not someone else's.
        for (resource, why) in [
            (map("x", Some("other")), "in its resource's own"),
            (
                json!({ "apiVersion": "kith.dev/v1", "kind": "Namespace", "metadata": { "name": "x" }, "spec": {} }),
                "cannot make a Namespace",
            ),
            // (A Package is in no namespace: one a controller made could say a Repository sent it.)
            (
                json!({
                    "apiVersion": "kith.dev/v1", "kind": "Package",
                    "metadata": { "name": "maps-1.0.0", "annotations": { "kith.dev/repository": "hub@0123" } },
                    "spec": { "version": "1.0.0", "files": {} },
                }),
                "cannot make a Package",
            ),
        ] {
            let said = step(&store, key, Ok(json!({ "resources": [resource] }))).unwrap();
            let said = said.status.unwrap()["controller"]["message"].to_string();
            assert!(said.contains(why), "{said}");
        }
        store
            .apply(serde_json::from_value(map("taken", Some("play"))).unwrap())
            .unwrap();
        let said = step(&store, key, Ok(json!({ "resources": [map("taken", None)] }))).unwrap();
        let said = said.status.unwrap()["controller"]["message"].to_string();
        assert!(said.contains("is there already"), "{said}");
        assert!(step(&store, "GameServer/play/gone", Err("x".into())).is_none());
    }

    /// bob, who may apply `kinds` (a YAML list's insides) in play, and delete them when `delete`;
    /// the GameServer's KindDefinition applied by him, with his first key.
    fn bob_defines(kinds: &str, delete: bool) -> Store {
        let verbs = if delete { "apply, delete" } else { "apply" };
        let role = format!(
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {{ name: play }}\n\
             spec: {{ rules: [{{ kinds: [{kinds}], verbs: [{verbs}], namespaces: [play] }}] }}\n---\n\
             apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {{ name: bob-play }}\nspec: {{ role: play, subjects: [bob] }}\n"
        );
        let mut store = store(&role);
        releases::bob_is(&mut store, 0);
        for resource in Resource::from_source(&releases::by_bob(KIND, 0)).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        store
    }

    fn answers(kind: &str, name: &str) -> Value {
        let spec = if kind == "Secret" {
            json!({ "data": { "k": "v" } })
        } else {
            json!({ "data": {} })
        };
        json!({ "resources": [{ "apiVersion": "kith.dev/v1", "kind": kind,
            "metadata": { "name": name }, "spec": spec }] })
    }

    fn message(step: &Step) -> String {
        step.status.as_ref().unwrap()["controller"]["message"].to_string()
    }

    /// A controller makes what whoever applied its KindDefinition may make in that namespace,
    /// and takes away what that one may delete: no Secret by way of a GameServer for one who
    /// may not apply Secrets. What was made stays; the status says whose right fell short.
    #[test]
    fn controller_rights_a_controller_makes_nothing_the_definitions_writer_may_not() {
        let key = "GameServer/play/one";
        let store = bob_defines("ConfigMap", true);
        let ok = step(&store, key, Ok(answers("ConfigMap", "c"))).unwrap();
        assert_eq!(ok.apply.len(), 1, "{ok:?}");
        assert_eq!(ok.status.as_ref().unwrap()["controller"]["state"], "ok");

        let refused = step(&store, key, Ok(answers("Secret", "s"))).unwrap();
        let said = message(&refused);
        assert!(refused.apply.is_empty() && refused.delete.is_empty(), "{said}");
        assert!(
            said.contains("Secret/play/s: ")
                && said.contains("KindDefinition/gameserver was applied by bob")
                && said.contains("bob may not apply Secret in namespace play"),
            "{said}"
        );
        assert_eq!(refused.status.as_ref().unwrap()["controller"]["state"], "error");

        // Taking away is asked too: a stray goes only where its writer may delete.
        let mut store = bob_defines("ConfigMap", false);
        let mut stray = answers("ConfigMap", "c")["resources"][0].clone();
        stray["metadata"]["namespace"] = "play".into();
        stray["metadata"]["annotations"] = json!({ OWNER: key });
        store.apply(serde_json::from_value(stray).unwrap()).unwrap();
        let owns = json!({ "resources": ["ConfigMap/play/c"] });
        store.set_status(key, Some(owns.clone())).unwrap();
        let held = step(&store, key, Ok(json!({ "resources": [] }))).unwrap();
        let said = message(&held);
        assert!(held.delete.is_empty() && held.apply.is_empty(), "{said}");
        assert!(
            said.contains("bob may not delete ConfigMap in namespace play"),
            "{said}"
        );
        // (And a writer who may delete takes it away.)
        let mut store = bob_defines("ConfigMap", true);
        let stray = serde_json::from_value(json!({ "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
            "metadata": { "name": "c", "namespace": "play", "annotations": { OWNER: key } }, "spec": { "data": {} } }));
        store.apply(stray.unwrap()).unwrap();
        store.set_status(key, Some(owns)).unwrap();
        let gone = step(&store, key, Ok(json!({ "resources": [] }))).unwrap();
        assert_eq!(gone.delete, ["ConfigMap/play/c"]);
    }

    /// A KindDefinition applied through the local socket works as before. One with nobody
    /// written down, one that kithd does not act as, one whose writer is gone, and one whose
    /// writer was made again under the name make nothing new; applied again, they do.
    #[test]
    fn controller_writer_a_definition_is_acted_on_only_for_the_writer_it_had() {
        let key = "GameServer/play/one";
        let answer = || Ok(answers("ConfigMap", "c"));
        let made = |store: &Store| step(store, key, answer()).unwrap();
        assert_eq!(made(&store(KIND)).apply.len(), 1);

        for written in ["", ", annotations: { 'kith.dev/written-by': 'node n1' }"] {
            let kind = KIND.replace(", annotations: { 'kith.dev/written-by': 'local socket' }", written);
            let step = made(&store(&kind));
            let said = message(&step);
            assert!(step.apply.is_empty() && said.contains("apply it again"), "{said}");
        }

        let mut store = bob_defines("ConfigMap", true);
        assert_eq!(made(&store).apply.len(), 1);
        store.delete("Identity/bob").unwrap();
        let said = message(&made(&store));
        assert!(
            said.contains("there is no Identity bob") && made(&store).apply.is_empty(),
            "{said}"
        );
        // Made again under the name, with another key: not the one that applied it.
        releases::bob_is(&mut store, 1);
        let again = made(&store);
        let said = message(&again);
        assert!(
            again.apply.is_empty() && said.contains("an earlier Identity named bob"),
            "{said}"
        );
        // Applied again by the new one: on it goes.
        for resource in Resource::from_source(&releases::by_bob(KIND, 1)).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        assert_eq!(made(&store).apply.len(), 1);
    }

    /// A run that was refused is not asked again as it is: but the definition applied again
    /// (by one who may) is a new reason, and the controller is run once more.
    #[test]
    fn controller_retry_a_refused_run_is_made_again_when_its_definition_is_applied_again() {
        let key = "GameServer/play/one";
        let with_module = KIND.replace(
            "schema: { type: object }",
            "schema: { type: object }, controller: { wasm: AAEC }",
        );
        let mut store = store(&with_module);
        let mut seen = BTreeMap::new();
        let jobs = due(&store, &seen);
        assert_eq!(jobs.len(), 1);
        // (It ran and was refused: what the run does records it as seen.)
        seen.insert(
            key.to_string(),
            Attempt::finished(jobs.into_iter().next().unwrap().stamp, 0, true, Instant::now()),
        );
        assert!(due(&store, &seen).is_empty());
        // The definition applied again, by someone else.
        let again = with_module.replace("'local socket'", "bob");
        for resource in Resource::from_source(&again).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        assert_eq!(due(&store, &seen).len(), 1, "applied again, the controller runs again");
    }

    /// ... and so is a change to what its writer's rights are read from: a Role granted later
    /// shows without the definition being applied again. Someone else's Identity is no reason.
    #[test]
    fn controller_retry_a_refused_run_is_made_again_when_its_writers_rights_change() {
        let key = "GameServer/play/one";
        let with_module = KIND.replace(
            "schema: { type: object }",
            "schema: { type: object }, controller: { wasm: AAEC }",
        );
        let mut store = bob_defines("ConfigMap", false);
        for resource in Resource::from_source(&releases::by_bob(&with_module, 0)).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let mut seen = BTreeMap::new();
        let ran = |store: &Store, seen: &mut BTreeMap<String, Attempt>| {
            let jobs = due(store, seen);
            assert_eq!(jobs.len(), 1);
            seen.insert(
                key.to_string(),
                Attempt::finished(jobs.into_iter().next().unwrap().stamp, 0, true, Instant::now()),
            );
            assert!(due(store, seen).is_empty());
        };
        ran(&store, &mut seen);
        let apply = |store: &mut Store, source: &str| {
            for resource in Resource::from_source(source).unwrap() {
                store.apply(resource.unwrap()).unwrap();
            }
        };
        let carol = "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: { name: carol }\nspec: {}\n";
        apply(&mut store, carol);
        assert!(due(&store, &seen).is_empty(), "another Identity is not the writer's");
        let role = "apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: play }\n\
                    spec: { rules: [{ kinds: [ConfigMap, Secret], verbs: [apply], namespaces: [play] }] }\n";
        apply(&mut store, role);
        ran(&store, &mut seen);
        let binding = "apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: { name: more }\n\
                       spec: { role: play, subjects: ['group:ops'] }\n";
        apply(&mut store, binding);
        ran(&store, &mut seen);
        let bob = store.get("Identity/bob").unwrap().clone();
        let mut bob = serde_json::to_value(bob).unwrap();
        bob["spec"]["groups"] = json!(["ops"]);
        store.apply(serde_json::from_value(bob).unwrap()).unwrap();
        ran(&store, &mut seen);
    }

    /// Admission modules are asked of custom kinds only: the kinds the API stamps with their
    /// writer (a KindDefinition, a Package) are never handed to one, so none can change a
    /// writer or a key print (a custom kind's resource is asked as any, whatever it carries).
    #[test]
    fn wasm_admission_is_not_asked_of_what_is_stamped() {
        let stamped = "kith.dev/written-by: bob, kith.dev/written-key: abcd";
        let kind = KIND.replace(
            "schema: { type: object }",
            "schema: { type: object }, admission: { wasm: AAEC }",
        );
        let source = format!(
            "{kind}---\napiVersion: kith.dev/v1\nkind: Package\n\
             metadata: {{ name: maps-1.0.0, annotations: {{ {stamped} }} }}\nspec: {{ version: 1.0.0, files: {{}} }}\n---\n\
             apiVersion: games.example.com/v1\nkind: GameServer\n\
             metadata: {{ name: two, namespace: play, annotations: {{ {stamped} }} }}\nspec: {{}}\n"
        );
        let store = store(KIND);
        let mut resources: Vec<Resource> = Resource::from_source(&source)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        let asked = checks(&store, &mut resources).unwrap();
        let kinds: Vec<String> = asked
            .iter()
            .map(|check| match check {
                Check::Module(of, _) => format!("module {of}"),
                Check::Admit { at, .. } => format!("admit {}", resources[*at].key()),
            })
            .collect();
        // The definition's modules are checked as modules; only the GameServers are admitted.
        let want = [
            "module KindDefinition/gameserver: admission",
            "admit GameServer/play/one",
            "admit GameServer/play/two",
        ];
        assert_eq!(kinds, want);
    }

    #[test]
    fn wasm_admission_keeps_the_resource_what_it_is() {
        let store = store(KIND);
        let resource = store.get("GameServer/play/one").unwrap();
        let mut answer = serde_json::to_value(resource).unwrap();
        answer["spec"]["players"] = 8.into();
        let new = changed(resource, answer.clone()).unwrap();
        assert_eq!(
            (new.spec["players"].as_u64(), new.metadata.revision),
            (Some(8), resource.metadata.revision)
        );
        answer["metadata"]["name"] = "two".into();
        assert!(changed(resource, answer).unwrap_err().contains("not which resource"));
        assert!(
            changed(resource, json!("yes"))
                .unwrap_err()
                .contains("not the resource")
        );
    }
}
