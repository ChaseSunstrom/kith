//! CronJobs: at each minute a CronJob's schedule names (in UTC), the node that leads the
//! store makes a Job of it, named after the CronJob and the minute. A CronJob that says
//! `concurrency: forbid` waits for its Job that has not finished, one that says `replace`
//! has it removed first. The last [`KEPT`] finished Jobs of a CronJob that succeeded and
//! as many that failed are kept (`successfulJobsHistoryLimit`, `failedJobsHistoryLimit`
//! say otherwise); each is marked as the CronJob's own ([`OWNER`]), so all of them go
//! when it does.
//!
//! A minute in which no node led (or kithd was not running) is made up for when the
//! CronJob says `startingDeadlineSeconds`: of the minutes its schedule named since
//! `status.last` that are no older than that, the latest is run, once. One that has
//! never run (no `status.last`) has nothing to catch up from. A CronJob without a deadline is
//! caught up on a first look: the look that comes when this node gains the lead, and each look
//! after a round that did not get through whole (cut short by an unavailable answer, by its
//! minute, or by statuses not written). That look also looks at the two minutes before this one,
//! never at or before `status.last`, nor before the CronJob was made. The Job's name is its minute
//! and it is created only, so a minute runs once, and a `status.last` that an earlier leader could
//! not write is written by that look.
//!
//! A CronJob whose schedule cannot be read, or that names a time zone other than UTC, is
//! not run, and its status says why (`message`).
//!
//! ponytail: no table of time zones: measured, the zones' rules are 207 kB as compiled
//! (`zic -b slim`, 345 distinct zones; 407 kB as the host keeps them, 105 kB as source
//! with a parser to write), over the 150 kB this was given out of what kithd has left
//! under its 13.00 MB, and kith OS ships none. Take a zone's name if that room is made. A catch-up looks back
//! at most [`LOOKBACK`] minutes: one more `due` per minute per CronJob that is idle.

use crate::Shared;
use crate::raft::is_unavailable;
use crate::releases::{OWNER, owner};
use kith_api::cron::Schedule;
use kith_api::store::{Store, now, rfc3339};
use kith_api::{Metadata, Resource};
use kith_store::Command;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Finished Jobs of a CronJob that are kept of each, unless it says.
const KEPT: usize = 3;

/// The most minutes a catch-up looks back, whatever the deadline (a week).
const LOOKBACK: u64 = 7 * 24 * 60;

/// Seconds since the epoch of `2026-11-12T09:30:00Z` (what [`rfc3339`] writes).
fn unrfc3339(text: &str) -> Option<u64> {
    let n = |from: usize, len: usize| text.get(from..from + len)?.parse::<i64>().ok();
    if text.len() != 20 || !text.ends_with('Z') {
        return None;
    }
    let (m, d) = (n(5, 2)?, n(8, 2)?);
    let y = n(0, 4)? - i64::from(m <= 2);
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    u64::try_from(days * 86400 + n(11, 2)? * 3600 + n(14, 2)? * 60 + n(17, 2)?).ok()
}

/// The minute (since the epoch, in minutes) to make a Job for at `at`: the latest the schedule names, of this
/// one and, where the CronJob has a deadline, the ones since its last run that the deadline allows. On a first
/// look (this node gained the lead, or the last look did not get through whole), a CronJob without a deadline
/// looks back two minutes too: the ones its previous leader could not make or say. Never a minute at or before
/// its last run, nor one before it was made (`created`, the minute it was first made in), so a minute runs once.
fn minute(cron: &Resource, schedule: &Schedule, at: u64, first: bool, created: Option<u64>) -> Option<u64> {
    let this = at / 60;
    let last = cron
        .status
        .as_ref()
        .and_then(|status| status["last"].as_str())
        .and_then(unrfc3339);
    // (Never the minute of its last run again, nor one before it: a Job that ran and went,
    // kept by no history limit, is not made a second time by a look in the same minute.)
    let after = last.map_or(0, |last| last / 60 + 1);
    let from = match (cron.spec["startingDeadlineSeconds"].as_u64(), last) {
        (Some(deadline), Some(_)) => (at.saturating_sub(deadline))
            .div_ceil(60)
            .max(this.saturating_sub(LOOKBACK)),
        // (A CronJob that never ran starts at the first whole minute after it was made; one that ran starts
        // after its last run, through `after`.)
        (None, _) if first => {
            let start = match (last, created) {
                (Some(_), _) => 0,
                (None, Some(created)) => created.div_ceil(60),
                (None, None) => this,
            };
            this.saturating_sub(2).max(start)
        }
        _ => this,
    };
    // (This minute is run on time whatever the deadline.)
    (from.min(this).max(after)..=this)
        .rev()
        .find(|minute| schedule.due(minute * 60))
}

/// What the minute `at` is in asks for.
#[derive(Default)]
struct Step {
    make: Vec<Resource>,
    /// What each Job in `make` removes first (by the Job's name): the Jobs of a `replace` CronJob it
    /// makes room for, and nothing else.
    replaces: BTreeMap<String, Vec<String>>,
    /// Finished Jobs the history limits prune: after the makes, and a failure there is only said.
    delete: Vec<String>,
    /// The CronJobs' status to write: their `last` (once their Job is in) and their message.
    last: Vec<(String, Map<String, Value>)>,
}

/// When a CronJob runs, or why it is not run.
fn schedule(cron: &Resource) -> Result<Schedule, String> {
    match cron.spec["timezone"].as_str() {
        None | Some("UTC" | "Etc/UTC") => {}
        // ponytail: no table of time zones (it is bigger than kith); one is what this needs.
        Some(zone) => {
            return Err(format!(
                "not run: its timezone is {zone}, and a schedule is read in UTC only"
            ));
        }
    }
    // (A Job is called `<name>-<minute>`, and a name has 63 characters.)
    if cron.metadata.name.len() > 54 {
        return Err("not run: its name is longer than 54 characters, and a Job's name is its and the minute".into());
    }
    let said = cron.spec["schedule"].as_str().unwrap_or_default();
    Schedule::parse(said).map_err(|e| format!("not run: its schedule {e}"))
}

/// The Job [`plan`] makes of `cron`, called `name`: all of it, so `own_writes::made` holds the
/// leader's signed write to exactly this (but for the time a CronJob sent here is made at).
pub fn job_for(cron: &Resource, name: String) -> Resource {
    let mut annotations = crate::kube::job_of(cron, &name);
    annotations.insert(OWNER.into(), cron.key());
    Resource {
        api_version: kith_api::API_VERSION.into(),
        kind: "Job".into(),
        metadata: Metadata {
            name,
            namespace: cron.metadata.namespace.clone(),
            labels: cron.metadata.labels.clone(),
            annotations,
            // (Made, never changed: two nodes that both think they lead make one.)
            revision: Some(0),
        },
        spec: cron.spec["job"].clone(),
        status: None,
    }
}

/// What a write of these resources is asked of the store (`Shared::asked_of`).
type Asked<'a> = dyn Fn(&Store, &[Resource]) -> Result<(), String> + 'a;

/// `asked` is what a write of these resources is asked of the store (`Asked`): a Job it refuses is not
/// made.
fn plan(store: &Store, at: u64, first: bool, asked: &Asked<'_>) -> Step {
    let mut step = Step::default();
    // The Jobs that were made for something, by its key.
    let mut jobs: BTreeMap<&str, Vec<&Resource>> = BTreeMap::new();
    for job in store.list(Some("Job")) {
        if let Some(of) = owner(job) {
            jobs.entry(of).or_default().push(job);
        }
    }
    for cron in store.list(Some("CronJob")) {
        let (key, meta) = (cron.key(), &cron.metadata);
        let mine = jobs.remove(key.as_str()).unwrap_or_default();
        let finished = |job: &&Resource| matches!(job.status.as_ref().map(|status| &status["state"]), Some(state) if state == "succeeded" || state == "failed");
        // (A Job's name ends in its minute: by name is by age.)
        let (done, running): (Vec<&Resource>, Vec<&Resource>) = mine.into_iter().partition(finished);
        let (good, bad): (Vec<&Resource>, Vec<&Resource>) = done
            .iter()
            .partition(|job| job.status.as_ref().is_some_and(|status| status["state"] == "succeeded"));
        for (jobs, field) in [(good, "successfulJobsHistoryLimit"), (bad, "failedJobsHistoryLimit")] {
            let kept = cron.spec[field]
                .as_u64()
                .map_or(KEPT, |kept| usize::try_from(kept).unwrap_or(KEPT));
            step.delete
                .extend(jobs[..jobs.len().saturating_sub(kept)].iter().map(|job| job.key()));
        }
        // The message says what the schedule cannot be read as, or what the store refuses to make. It is
        // kept until a Job is made or the schedule reads again: a minute that is not due says nothing new.
        let due = schedule(cron);
        let mut message: Option<Option<String>> = due.as_ref().err().map(|why| Some(why.clone()));
        let says = cron.status.as_ref().map_or(&Value::Null, |status| &status["message"]);
        if message.is_none() && says.as_str().is_some_and(|said| said.starts_with("not run:")) {
            message = Some(None);
        }
        let created = store.born(&key).map(|(_, time)| time);
        let minute = due
            .ok()
            .and_then(|schedule| minute(cron, &schedule, at, first, created));
        if let Some(minute) = minute {
            let name = format!("{}-{minute}", meta.name);
            let stamp = rfc3339(minute * 60);
            let forbidden = cron.spec["concurrency"].as_str() == Some("forbid") && !running.is_empty();
            if running.iter().chain(&done).any(|job| job.metadata.name == name) {
                // Made already: its `last` is said, if the CronJob's status does not say it yet.
                if cron.status.as_ref().and_then(|status| status["last"].as_str()) != Some(stamp.as_str()) {
                    step.last
                        .push((key.clone(), Map::from_iter([("last".to_string(), json!(stamp))])));
                }
                message = Some(None);
            } else if !forbidden {
                let made = job_for(cron, name.clone());
                match asked(store, std::slice::from_ref(&made)) {
                    // Refused, it is not made, and what runs for it (`replace`) is not removed: the
                    // refusal is said in the CronJob's status instead.
                    Err(refused) => message = Some(Some(refused)),
                    Ok(()) => {
                        if cron.spec["concurrency"].as_str() == Some("replace") {
                            step.replaces
                                .insert(name, running.iter().map(|job| job.key()).collect());
                        }
                        step.make.push(made);
                        // (Its `last` is written once the Job is in: `round`.)
                        step.last
                            .push((key.clone(), Map::from_iter([("last".to_string(), json!(stamp))])));
                        message = Some(None);
                    }
                }
            }
        }
        if let Some(message) = message {
            let value = message.map_or(Value::Null, |why| json!(why));
            if *says != value {
                step.last
                    .push((key.clone(), Map::from_iter([("message".to_string(), value)])));
            }
        }
    }
    step
}

/// Once a minute, while this node leads: what [`plan`] says. A look that did not get through whole is looked
/// back over again by the next look (see [`minute`]).
pub async fn run(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    // The minute last looked at: each is looked at once.
    let mut looked = 0;
    // The look is a first look until a round gets through whole (or this node has not led since).
    let mut first = true;
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(60 - now() % 60)) => {}
            _ = stopping.changed() => return,
        }
        let at = now();
        let metrics = shared.raft.metrics().borrow().clone();
        if metrics.current_leader != Some(metrics.id) {
            first = true;
            continue;
        }
        if at / 60 == looked {
            continue;
        }
        looked = at / 60;
        first = !round(&shared, at, first).await;
    }
}

/// What a round made: whether this node lost the lead, whether it got through whole (every Job of the minute
/// answered, none cut short by the minute or an unavailable answer), the CronJobs' statuses to write, and the
/// finished Jobs to prune after them.
#[derive(Default)]
struct Made {
    lost: bool,
    finished: bool,
    statuses: Vec<(String, Map<String, Value>)>,
    prune: Vec<String>,
}

/// One minute's round, while this node leads: the minute's Jobs, then the statuses, then the history prune.
/// Returns whether the round got through whole: its Jobs answered and its statuses written. Anything else
/// (the lead lost, an unavailable answer, the minute past, statuses not written) returns false, and the next
/// look is a first look again.
async fn round(shared: &Shared, at: u64, first: bool) -> bool {
    let made = make(shared, at, first, now, |command| shared.submit_node_here(command)).await;
    if made.lost {
        return false;
    }
    if !made.statuses.is_empty() {
        match shared
            .write_here(Command::Patch {
                statuses: made.statuses,
            })
            .await
        {
            Ok(true) => {}
            // (This node leads no more: the next leader's first look writes what is due.)
            Ok(false) => return false,
            // (Not written, the prune waits for it: the next minute's round plans it again.)
            Err(e) => {
                eprintln!("kithd: a CronJob's status: {e}");
                return false;
            }
        }
    }
    for key in made.prune {
        if now() / 60 != at / 60 {
            break;
        }
        match shared.submit_node_here(Command::Delete { key }).await {
            Ok(true) | Err(kith_api::store::Error::NotFound(_)) => {}
            Ok(false) => return false,
            Err(e) if is_unavailable(&e) => break,
            Err(e) => eprintln!("kithd: a CronJob's old Jobs: {e}"),
        }
    }
    made.finished
}

/// The minute's Jobs (see [`plan`]), written by `write` (the leader's write: `Shared::submit_node_here`). `now`
/// is the clock, asked before each Job and before each delete that makes room for one: a write that comes past
/// the minute `at` is in is not made. A round ends when a write says this node leads no more, at the first
/// unavailable answer, or past the minute; what was made stays made, and its statuses are kept.
async fn make<C, W, F>(shared: &Shared, at: u64, first: bool, now: C, write: W) -> Made
where
    C: Fn() -> u64,
    W: Fn(Command) -> F,
    F: std::future::Future<Output = Result<bool, kith_api::store::Error>>,
{
    let step = {
        let state = shared.store.lock().expect("nothing panics holding the store");
        plan(&state.store, at, first, &|store: &Store, resources: &[Resource]| {
            shared.asked_of(store, resources)
        })
    };
    // (Planned from this node's view as the leader: put here, or left to the leader that is.)
    let attempted: Vec<String> = step
        .make
        .iter()
        .filter_map(|job| owner(job).map(str::to_string))
        .collect();
    let mut replaces = step.replaces;
    let mut made = Vec::new();
    let mut refused = Vec::new();
    let mut out = Made::default();
    // Whether every Job of the minute was judged: false once a write or the clock cut the round short.
    let mut whole = true;
    'jobs: for job in step.make {
        // (A round that runs out of its minute ends here, and is not whole: the next look looks back over it.)
        if now() / 60 != at / 60 {
            whole = false;
            break;
        }
        let name = job.metadata.name.clone();
        let of = owner(&job).map(str::to_string);
        // The admission modules are asked before anything is removed (plan cannot ask them): a Job they
        // refuse removes nothing, and the refusal is said in its CronJob's status.
        if let Err(e) = shared.admitted(vec![job.clone()]).await {
            refused.extend(of.map(|of| (of, Map::from_iter([("message".to_string(), json!(e.to_string()))]))));
            continue;
        }
        // What it replaces goes first, and the Job is made only if all of that went: a Job is never made
        // beside one that could not be removed. Each Job is judged on its own.
        let mut removed = true;
        for key in replaces.remove(&name).unwrap_or_default() {
            if now() / 60 != at / 60 {
                whole = false;
                break 'jobs;
            }
            match write(Command::Delete { key }).await {
                Ok(true) | Err(kith_api::store::Error::NotFound(_)) => {}
                Ok(false) => {
                    out.lost = true;
                    return out;
                }
                Err(e) if is_unavailable(&e) => {
                    whole = false;
                    break 'jobs;
                }
                Err(e) => {
                    eprintln!("kithd: a CronJob's Jobs: {e}");
                    refused.extend(
                        of.clone()
                            .map(|of| (of, Map::from_iter([("message".to_string(), json!(e.to_string()))]))),
                    );
                    removed = false;
                    break;
                }
            }
        }
        if !removed {
            continue;
        }
        // The Job is this node's own write, signed by its key where the store asks (`own_writes`): the leader
        // that writes it admits it, so a node that leads no more is told so, and the next leader's first look
        // makes it (create-only: a second make of the minute is a Conflict).
        let stored = job.key();
        match write(Command::Apply {
            resources: vec![job],
            at,
        })
        .await
        {
            Ok(true) => made.extend(of),
            Ok(false) => {
                out.lost = true;
                return out;
            }
            Err(e) if is_unavailable(&e) => {
                whole = false;
                break 'jobs;
            }
            // (The answer was lost, or the name is taken: the Job is this CronJob's when it is there with its
            // owner, and made; another's is said, and not run.)
            Err(e) => {
                let ours = {
                    let state = shared.store.lock().expect("nothing panics holding the store");
                    state
                        .store
                        .get(&stored)
                        .is_some_and(|there| owner(there) == of.as_deref())
                };
                if ours {
                    made.extend(of);
                } else {
                    eprintln!("kithd: a CronJob's Jobs: {e}");
                    refused.extend(of.map(|of| (of, Map::from_iter([("message".to_string(), json!(e.to_string()))]))));
                }
            }
        }
    }
    // A CronJob's `last` is written once its Job is in, or was in already: one that was not made is made
    // again at the next minute it is due, rather than counted as run.
    out.statuses = step
        .last
        .into_iter()
        .filter(|(key, says)| !says.contains_key("last") || !attempted.contains(key) || made.contains(key))
        .collect();
    out.statuses.extend(refused);
    out.prune = step.delete;
    out.finished = whole;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource(kind: &str, name: &str, spec: Value) -> Resource {
        let text = json!({ "apiVersion": "kith.dev/v1", "kind": kind, "metadata": { "name": name }, "spec": spec });
        serde_json::from_value(text).unwrap()
    }

    fn ok(_: &Store, _: &[Resource]) -> Result<(), String> {
        Ok(())
    }

    /// A `replace` CronJob whose Job is refused (what the Job's Apply is asked) keeps the Job running
    /// now: nothing is removed for it, nothing made, and the refusal is said in its status once.
    #[test]
    fn a_refused_replace_keeps_the_running_job_and_says_why() {
        // Friday 2026-11-13 09:30:10; a Job made for the minute before is still running.
        let (at, minute) = (1_794_562_210, 1_794_562_200 / 60);
        let job = json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let cron = resource(
            "CronJob",
            "anew",
            json!({ "schedule": "* * * * *", "concurrency": "replace", "job": job }),
        );
        let mut store = Store::default();
        store.apply(cron).unwrap();
        // (Made from the CronJob as the store holds it: its namespace is the default's.)
        let cron = store.list(Some("CronJob")).next().unwrap().clone();
        let running = job_for(&cron, format!("anew-{}", minute - 1));
        store.apply(running.clone()).unwrap();
        let refused = |_: &Store, _: &[Resource]| Err("the Job's exec is refused".to_string());
        let step = plan(&store, at, false, &refused);
        assert!(
            step.make.is_empty(),
            "{:?}",
            step.make.iter().map(|job| &job.metadata.name).collect::<Vec<_>>()
        );
        assert!(
            step.replaces.is_empty(),
            "the running Job is removed for one that is refused: {:?}",
            step.replaces
        );
        let said: Vec<String> = step
            .last
            .iter()
            .filter_map(|(_, says)| says.get("message").map(|message| message.to_string()))
            .collect();
        assert!(
            said.iter().any(|said| said.contains("the Job's exec is refused")),
            "{said:?}"
        );
        // Accepted, the Job it replaces is removed, and the new one made.
        let held: Vec<(String, Option<&str>)> = store.list(Some("Job")).map(|job| (job.key(), owner(job))).collect();
        assert_eq!(held.len(), 1, "{held:?}");
        let step = plan(&store, at, false, &ok);
        assert_eq!(step.make.len(), 1);
        assert_eq!(
            step.replaces.get(&step.make[0].metadata.name),
            Some(&vec![running.key()])
        );
    }

    /// A `replace` CronJob's removal belongs to the Job it makes room for, and the history limits' pruning of
    /// another CronJob is apart from it: a failed removal of the one never stops the other's Job.
    #[test]
    fn a_removal_is_tied_to_the_job_it_makes_room_for_and_pruning_is_apart() {
        // Friday 2026-11-13 09:30:10.
        let (at, minute) = (1_794_562_210, 1_794_562_200 / 60);
        let job = json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let mut store = Store::default();
        for cron in [
            resource(
                "CronJob",
                "anew",
                json!({ "schedule": "* * * * *", "concurrency": "replace", "job": job }),
            ),
            resource(
                "CronJob",
                "often",
                json!({ "schedule": "* * * * *", "concurrency": "allow", "job": job }),
            ),
        ] {
            store.apply(cron).unwrap();
        }
        let crons: Vec<Resource> = store.list(Some("CronJob")).cloned().collect();
        let anew = crons.iter().find(|cron| cron.metadata.name == "anew").unwrap();
        let often = crons.iter().find(|cron| cron.metadata.name == "often").unwrap();
        let running = job_for(anew, format!("anew-{}", minute - 1));
        store.apply(running.clone()).unwrap();
        // Four finished Jobs of `often`: one more than it keeps, so the oldest is pruned.
        for n in 0..4 {
            let old = job_for(often, format!("often-{}", minute - 10 - n));
            let key = old.key();
            store.apply(old).unwrap();
            store.set_status(&key, Some(json!({ "state": "succeeded" }))).unwrap();
        }
        let step = plan(&store, at, false, &ok);
        let made = &step.make[0].metadata.name;
        assert_eq!(made, &format!("anew-{minute}"));
        assert_eq!(step.replaces.get(made), Some(&vec![running.key()]));
        assert_eq!(
            step.replaces.len(),
            1,
            "only the replacing Job has removals: {:?}",
            step.replaces
        );
        assert_eq!(step.delete.len(), 1, "pruning of `often` is apart: {:?}", step.delete);
        assert!(!step.replaces.values().flatten().any(|key| step.delete.contains(key)));
    }

    /// A refusal is said until a Job is made: a minute that is not due does not clear it, and a made Job does.
    #[test]
    fn a_refusal_is_kept_until_a_job_is_made() {
        // Friday 2026-11-13 09:30:10 (due), and 09:31:10 (not).
        let (due, not_due) = (1_794_562_210, 1_794_562_270);
        let job = json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let daily = resource(
            "CronJob",
            "daily",
            json!({ "schedule": "30 9 * * *", "concurrency": "allow", "job": job }),
        );
        let mut store = Store::default();
        store.apply(daily).unwrap();
        let refused = |_: &Store, _: &[Resource]| Err("the admission refuses it".to_string());
        let step = plan(&store, due, false, &refused);
        let said = step.last.iter().find_map(|(_, says)| says.get("message").cloned());
        assert_eq!(said, Some(json!("the admission refuses it")));
        store
            .set_status(
                "CronJob/default/daily",
                Some(json!({ "message": "the admission refuses it" })),
            )
            .unwrap();
        let step = plan(&store, not_due, false, &ok);
        assert!(
            step.last.is_empty(),
            "a minute that is not due cleared it: {:?}",
            step.last
        );
        let step = plan(&store, due, false, &ok);
        assert_eq!(step.make.len(), 1);
        assert!(
            step.last
                .iter()
                .any(|(_, says)| says.get("message") == Some(&Value::Null)),
            "{:?}",
            step.last
        );
    }

    /// A Job of the due minute that is already in: its CronJob's `last` is said, not a second Job made.
    #[test]
    fn a_job_already_in_for_the_due_minute_is_said_as_the_run() {
        let (due, minute) = (1_794_562_210, 1_794_562_200 / 60);
        let job = json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let daily = resource(
            "CronJob",
            "daily",
            json!({ "schedule": "30 9 * * *", "concurrency": "allow", "job": job }),
        );
        let mut store = Store::default();
        store.apply(daily).unwrap();
        let cron = store.list(Some("CronJob")).next().unwrap().clone();
        store.apply(job_for(&cron, format!("daily-{minute}"))).unwrap();
        let step = plan(&store, due, false, &ok);
        assert!(
            step.make.is_empty(),
            "{:?}",
            step.make.iter().map(|job| &job.metadata.name).collect::<Vec<_>>()
        );
        assert_eq!(step.last[0].1["last"], "2026-11-13T09:30:00Z");
    }

    /// A round on a node that leads no more writes nothing and returns: what `run` does next is the next
    /// minute, so a lost lead never ends the task (the rounds before it are not lost for good).
    #[tokio::test]
    async fn a_round_that_loses_the_lead_returns_and_the_next_minute_is_planned_again() {
        let ca = crate::pki::Ca::create().unwrap();
        let shared = crate::cluster::pinned_peer::shared_with(
            "cron-lost",
            crate::cluster::pinned_peer::node(&ca, "cron-lost"),
            &[],
        )
        .await;
        let job = json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let daily = resource(
            "CronJob",
            "daily",
            json!({ "schedule": "* * * * *", "concurrency": "allow", "job": job }),
        );
        shared.store.lock().unwrap().store.apply(daily).unwrap();
        let at = 1_794_562_210;
        // (A lost lead ends the round at its write: nothing is made, and the next round is planned again.)
        let lost = make(
            &shared,
            at,
            false,
            || at,
            |_| std::future::ready(Ok::<bool, kith_api::store::Error>(false)),
        )
        .await;
        assert!(lost.lost, "the lost lead did not end the round");
        assert!(shared.store.lock().unwrap().store.list(Some("Job")).next().is_none());
    }

    #[test]
    fn a_due_cronjob_gets_a_job_and_keeps_its_last_three() {
        // Friday 2026-11-13 09:30:10.
        let (at, minute) = (1_794_562_210, 1_794_562_200 / 60);
        let job = json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let cron = |name: &str, schedule: &str, concurrency: &str| {
            let spec = json!({ "schedule": schedule, "concurrency": concurrency, "job": job });
            resource("CronJob", name, spec)
        };
        let mut store = Store::default();
        for cron in [
            cron("often", "30 9 * * *", "allow"),
            cron("waits", "* * * * *", "forbid"),
            cron("anew", "* * * * *", "replace"),
            cron("later", "31 9 * * *", "allow"),
        ] {
            store.apply(cron).unwrap();
        }
        let step = plan(&store, at, false, &ok);
        let made: Vec<&str> = step.make.iter().map(|job| job.metadata.name.as_str()).collect();
        let name = |of: &str| format!("{of}-{minute}");
        assert_eq!(made, [name("anew"), name("often"), name("waits")]);
        assert!(step.delete.is_empty());
        assert_eq!(step.last[0].1["last"], "2026-11-13T09:30:00Z");
        // One that cannot be run is not, and says why once.
        let mut wrong = Store::default();
        let mut berlin = cron("berlin", "* * * * *", "allow");
        berlin.spec["timezone"] = "Europe/Berlin".into();
        for cron in [
            berlin,
            cron("never", "61 * * * *", "allow"),
            cron(&"n".repeat(55), "* * * * *", "allow"),
            cron("utc", "* * * * *", "allow"),
        ] {
            wrong.apply(cron).unwrap();
        }
        let unread = plan(&wrong, at, false, &ok);
        assert_eq!(unread.make.len(), 1, "the one that can be read");
        let said: Vec<String> = unread
            .last
            .iter()
            .filter(|(_, says)| says.contains_key("message"))
            .map(|(key, says)| format!("{key}: {}", says["message"]))
            .collect();
        assert!(
            said[0].starts_with("CronJob/default/berlin: \"not run: its timezone is Europe/Berlin"),
            "{said:?}"
        );
        assert!(
            said[1].contains("never: \"not run: its schedule `61` is not a minute"),
            "{said:?}"
        );
        assert!(said[2].contains("not run: its name is longer than 54"), "{said:?}");
        wrong
            .set_status(
                "CronJob/default/berlin",
                Some(json!({ "message": unread.last[0].1["message"] })),
            )
            .unwrap();
        assert!(
            plan(&wrong, at, false, &ok)
                .last
                .iter()
                .all(|(key, _)| !key.ends_with("berlin")),
            "said once"
        );
        let made = &step.make[1];
        assert_eq!(made.spec, job);
        assert_eq!(
            owner(made),
            Some("CronJob/default/often"),
            "it goes when the CronJob does"
        );
        assert_eq!(made.metadata.revision, Some(0), "made once, by whichever node");
        // Applied, the same minute asks for nothing more.
        for job in step.make {
            store.apply(job).unwrap();
        }
        let step = plan(&store, at + 20, false, &ok);
        assert!(step.make.is_empty() && step.delete.is_empty());
        // The next minute: the one that waits has a Job still running, the one that
        // replaces has its own removed, and `often` is not due.
        let step = plan(&store, at + 60, false, &ok);
        let made: Vec<&str> = step.make.iter().map(|job| job.metadata.name.as_str()).collect();
        assert_eq!(made, [format!("anew-{}", minute + 1), format!("later-{}", minute + 1)]);
        // (What `replace` removes is the removal of the one it makes room for: `replaces`.)
        let made_anew = format!("anew-{}", minute + 1);
        assert_eq!(
            step.replaces,
            BTreeMap::from([(made_anew, vec![format!("Job/default/{}", name("anew"))])])
        );
        assert!(step.delete.is_empty(), "{:?}", step.delete);
        // Of the finished ones the last three that succeeded and the last three that failed are kept.
        let mut store = Store::default();
        store.apply(cron("often", "30 9 * * *", "allow")).unwrap();
        for n in 1..=5 {
            let mut done = resource("Job", &format!("often-{n}"), job.clone());
            let own = "CronJob/default/often".to_string();
            done.metadata.annotations.insert(OWNER.into(), own);
            let state = json!({ "state": if n == 2 { "failed" } else { "succeeded" } });
            let done = store.apply(done).unwrap().after.key();
            store.set_status(&done, Some(state)).unwrap();
        }
        let key = |name: &str| format!("Job/default/{name}");
        let step = plan(&store, at + 3600, false, &ok);
        assert_eq!(step.delete, [key("often-1")]);
        // A CronJob that says how many of each are kept keeps that many: one that succeeded,
        // none that failed.
        let mut few = cron("often", "30 9 * * *", "allow");
        few.spec["successfulJobsHistoryLimit"] = 1.into();
        few.spec["failedJobsHistoryLimit"] = 0.into();
        store.apply(few).unwrap();
        let mut deleted = plan(&store, at + 3600, false, &ok).delete;
        deleted.sort();
        assert_eq!(
            deleted,
            [key("often-1"), key("often-2"), key("often-3"), key("often-4")]
        );
    }

    #[test]
    fn a_missed_minute_is_made_up_once_within_its_deadline() {
        // Friday 2026-11-13 09:34:10; `*/10 * * * *` named 09:10, 09:20 and 09:30 since 09:00.
        let (at, nine_thirty) = (1_794_562_450, 1_794_562_200);
        let job = json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let mut store = Store::default();
        let nine = nine_thirty - 1800;
        for (name, deadline, last) in [
            ("late", Some(300), Some(nine)),
            ("too-late", Some(200), Some(nine)),
            ("unsaid", None, Some(nine)),
            ("new", Some(3600), None),
            ("zero", Some(0), Some(nine)),
            ("done", Some(3600), Some(nine_thirty)),
        ] {
            let spec = json!({ "schedule": "*/10 * * * *", "job": job, "startingDeadlineSeconds": deadline });
            let key = store.apply(resource("CronJob", name, spec)).unwrap().after.key();
            if let Some(last) = last {
                store.set_status(&key, Some(json!({ "last": rfc3339(last) }))).unwrap();
            }
        }
        let minute = nine_thirty / 60;
        let step = plan(&store, at, false, &ok);
        let made: Vec<&str> = step.make.iter().map(|job| job.metadata.name.as_str()).collect();
        assert_eq!(
            made,
            [format!("late-{minute}")],
            "the latest missed one, once, in its deadline"
        );
        assert_eq!(step.last[0].1["last"], "2026-11-13T09:30:00Z");
        // Made, it is not made again; a minute the schedule names is run on time as before.
        let mut store = store;
        for job in step.make {
            store.apply(job).unwrap();
        }
        store
            .set_status("CronJob/default/late", Some(json!({ "last": rfc3339(nine_thirty) })))
            .unwrap();
        assert!(plan(&store, at + 60, false, &ok).make.is_empty());
        // Nor is the minute of a last run made again in that same minute, its Job gone
        // already (a history limit of 0): `done` ran at 09:30 and has no Job. (The four that
        // last ran at 09:00, or never, run at 09:30 on time.)
        let again = plan(&store, nine_thirty + 5, false, &ok);
        let again: Vec<&str> = again.make.iter().map(|job| job.metadata.name.as_str()).collect();
        assert_eq!(again.len(), 4, "{again:?}");
        assert!(!again.contains(&format!("done-{minute}").as_str()), "{again:?}");
        let on_time = plan(&store, nine_thirty + 600 + 5, false, &ok);
        assert_eq!(
            on_time.make.len(),
            6,
            "09:40 is named by all six, and is run on time as before"
        );
    }

    #[test]
    fn a_status_time_is_read_back() {
        for secs in [0, 951_782_400, 1_794_476_096] {
            assert_eq!(unrfc3339(&rfc3339(secs)), Some(secs));
        }
        assert_eq!(unrfc3339("yesterday"), None);
    }

    /// The start of an hour, in seconds since the epoch: a CronJob of `0 * * * *` is due at it.
    const HOUR: u64 = 1_794_560_400;

    /// A CronJob that is due at each hour's start, with a Job that is one command. It is in `default`, as the
    /// store makes a namespaced resource that names none: its key (and its Jobs' owner) is the stored one.
    fn hourly(name: &str, concurrency: &str) -> Resource {
        let job = json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let mut cron = resource(
            "CronJob",
            name,
            json!({ "schedule": "0 * * * *", "concurrency": concurrency, "job": job }),
        );
        cron.metadata.namespace = Some("default".into());
        cron
    }

    /// A store of `shared` with `resources` made, each at `at` (seconds), marked first so each has its creation.
    fn seed(shared: &Shared, at: u64, resources: Vec<Resource>) {
        let mut state = shared.store.lock().unwrap();
        state.store.mark();
        state.store.at(Some(at));
        for resource in resources {
            state.store.apply(resource).unwrap();
        }
        state.store.at(None);
    }

    /// A node that leads nothing (its raft is not initialised): rounds here are told by their writes.
    async fn leaderless(tag: &str) -> Arc<Shared> {
        let ca = crate::pki::Ca::create().unwrap();
        crate::cluster::pinned_peer::shared_with(tag, crate::cluster::pinned_peer::node(&ca, tag), &[]).await
    }

    /// How many Jobs of this name the store holds.
    fn jobs_named(shared: &Shared, name: &str) -> usize {
        let state = shared.store.lock().unwrap();
        state
            .store
            .list(Some("Job"))
            .filter(|job| job.metadata.name == name)
            .count()
    }

    #[test]
    fn a_first_look_looks_back_two_minutes_as_far_as_the_cronjob_was_made() {
        let schedule = Schedule::parse("0 * * * *").unwrap();
        let cron = hourly("daily", "allow");
        // One minute and five seconds after the hour: the hour's minute is the one before this one.
        let next = HOUR + 65;
        let hour = HOUR / 60;
        // Never made (no creation time): this minute only.
        assert_eq!(minute(&cron, &schedule, next, true, None), None);
        // Made a minute before the hour: the hour is looked back at.
        assert_eq!(minute(&cron, &schedule, next, true, Some(HOUR - 60)), Some(hour));
        // Made exactly at the hour: its first whole minute.
        assert_eq!(minute(&cron, &schedule, next, true, Some(HOUR)), Some(hour));
        // Made after the hour began: the hour was before it.
        assert_eq!(minute(&cron, &schedule, next, true, Some(HOUR + 1)), None);
        // Not the first look: this minute only.
        assert_eq!(minute(&cron, &schedule, next, false, Some(HOUR - 60)), None);
    }

    #[test]
    fn a_first_look_never_runs_a_minute_at_or_before_the_last_run_or_one_with_a_deadline() {
        let schedule = Schedule::parse("0 * * * *").unwrap();
        let next = HOUR + 65;
        let mut ran = hourly("daily", "allow");
        ran.status = Some(json!({ "last": rfc3339(HOUR) }));
        // The hour was run: not again.
        assert_eq!(minute(&ran, &schedule, next, true, Some(HOUR - 60)), None);
        // A deadline keeps its own rule: never ran, it looks at this minute only.
        let mut deadline = hourly("daily", "allow");
        deadline.spec["startingDeadlineSeconds"] = json!(3600);
        assert_eq!(minute(&deadline, &schedule, next, true, Some(HOUR - 60)), None);
        // Ran an hour before, with a deadline: the deadline lets the hour be made up, as before.
        let mut late = hourly("daily", "allow");
        late.spec["startingDeadlineSeconds"] = json!(7200);
        late.status = Some(json!({ "last": rfc3339(HOUR - 3600) }));
        assert_eq!(minute(&late, &schedule, next, false, None), Some(HOUR / 60));
    }

    #[test]
    fn a_look_back_after_the_job_was_made_says_it_and_makes_no_second_run() {
        let mut store = Store::default();
        store.mark();
        let cron = hourly("daily", "allow");
        store.at(Some(HOUR - 60));
        store.apply(cron.clone()).unwrap();
        store.at(None);
        assert!(store.born(&cron.key()).is_some(), "the CronJob has a creation time");
        // The Job of the hour is there (its leader made it, and its status write was lost).
        store.apply(job_for(&cron, format!("daily-{}", HOUR / 60))).unwrap();
        let step = plan(&store, HOUR + 65, true, &ok);
        assert!(
            step.make.is_empty(),
            "made again: {:?}",
            step.make.iter().map(|job| &job.metadata.name).collect::<Vec<_>>()
        );
        let said = step
            .last
            .iter()
            .find(|(key, _)| *key == cron.key())
            .expect("the look-back says the run");
        assert_eq!(said.1["last"], json!(rfc3339(HOUR)));
        // Once the run is said, the next look (a minute later) has nothing to make for it.
        let mut said_cron = cron.clone();
        said_cron.status = Some(json!({ "last": rfc3339(HOUR) }));
        assert_eq!(
            minute(
                &said_cron,
                &Schedule::parse("0 * * * *").unwrap(),
                HOUR + 125,
                true,
                Some(HOUR - 60)
            ),
            None
        );
    }

    #[tokio::test]
    async fn a_replace_deleted_then_the_lead_lost_is_made_once_by_the_next_leader() {
        let shared = leaderless("cron-order").await;
        let cron = hourly("daily", "replace");
        let running = job_for(&cron, format!("daily-{}", HOUR / 60 - 60));
        let running_key = running.key();
        seed(&shared, HOUR - 60, vec![cron.clone(), running]);
        let name = format!("daily-{}", HOUR / 60);
        let at = HOUR + 65;
        // The leader deletes the running Job, then loses the lead before it makes the Job.
        let lost = make(
            &shared,
            at,
            true,
            || at,
            |command| {
                let outcome = match command {
                    Command::Delete { key } => shared.store.lock().unwrap().store.delete(&key).map(|_| true),
                    Command::Apply { .. } => Ok(false),
                    _ => unreachable!("a round writes Jobs and deletes only"),
                };
                std::future::ready(outcome)
            },
        )
        .await;
        assert!(lost.lost, "the lost lead did not end the round");
        assert_eq!(
            jobs_named(&shared, &name),
            0,
            "a Job was made by the node that lost the lead"
        );
        assert!(
            shared.store.lock().unwrap().store.get(&running_key).is_none(),
            "the running Job was not deleted"
        );
        // The next leader's first look makes it, once.
        let next = make(
            &shared,
            at,
            true,
            || at,
            |command| {
                let outcome = match command {
                    Command::Delete { key } => shared.store.lock().unwrap().store.delete(&key).map(|_| true),
                    Command::Apply { resources, at: when } => {
                        let mut state = shared.store.lock().unwrap();
                        state.store.at(Some(when));
                        resources
                            .into_iter()
                            .try_for_each(|job| state.store.apply(job).map(|_| ()))
                            .map(|()| true)
                    }
                    _ => unreachable!("a round writes Jobs and deletes only"),
                };
                std::future::ready(outcome)
            },
        )
        .await;
        assert!(!next.lost);
        assert_eq!(jobs_named(&shared, &name), 1);
        assert!(
            next.statuses
                .iter()
                .any(|(key, says)| *key == cron.key() && says.contains_key("last"))
        );
    }

    #[tokio::test]
    async fn a_conflict_with_another_cronjobs_job_of_that_name_is_said_and_not_run() {
        let shared = leaderless("cron-conflict").await;
        let cron = hourly("daily", "allow");
        let theirs = job_for(&hourly("other", "allow"), format!("daily-{}", HOUR / 60));
        seed(&shared, HOUR - 60, vec![cron.clone(), theirs]);
        let at = HOUR + 65;
        let made = make(
            &shared,
            at,
            true,
            || at,
            |command| {
                let outcome: Result<bool, kith_api::store::Error> = match command {
                    Command::Apply { .. } => {
                        Err(kith_api::store::Error::Conflict("a Job of that name is there".into()))
                    }
                    _ => Ok(true),
                };
                std::future::ready(outcome)
            },
        )
        .await;
        let said: Vec<_> = made.statuses.iter().filter(|(key, _)| *key == cron.key()).collect();
        assert!(said.iter().any(|(_, says)| says.contains_key("message")), "{said:?}");
        assert!(said.iter().all(|(_, says)| !says.contains_key("last")), "run: {said:?}");
        assert_eq!(jobs_named(&shared, &format!("daily-{}", HOUR / 60)), 1);
    }

    #[tokio::test]
    async fn a_job_whose_answer_was_lost_is_made_when_it_is_this_cronjobs() {
        let shared = leaderless("cron-lost-answer").await;
        let cron = hourly("daily", "allow");
        seed(&shared, HOUR - 60, vec![cron.clone()]);
        let at = HOUR + 65;
        let made = make(
            &shared,
            at,
            true,
            || at,
            |command| {
                let outcome: Result<bool, kith_api::store::Error> = match command {
                    Command::Apply { resources, .. } => {
                        // Stored, and the answer lost on the way back.
                        let mut state = shared.store.lock().unwrap();
                        for job in resources {
                            state.store.apply(job).unwrap();
                        }
                        Err(kith_api::store::Error::Io("the answer was lost".into()))
                    }
                    _ => Ok(true),
                };
                std::future::ready(outcome)
            },
        )
        .await;
        let said: Vec<_> = made.statuses.iter().filter(|(key, _)| *key == cron.key()).collect();
        assert!(
            said.iter().any(|(_, says)| says.contains_key("last")),
            "not run: {said:?}"
        );
        assert!(
            said.iter().all(|(_, says)| !says.contains_key("message")),
            "said as refused: {said:?}"
        );
    }

    #[tokio::test]
    async fn an_unavailable_answer_ends_the_round_at_once() {
        let shared = leaderless("cron-unavailable").await;
        seed(
            &shared,
            HOUR - 60,
            vec![hourly("daily", "allow"), hourly("other", "allow")],
        );
        let at = HOUR + 65;
        let calls = std::cell::Cell::new(0);
        let made = make(
            &shared,
            at,
            true,
            || at,
            |command| {
                calls.set(calls.get() + 1);
                let outcome: Result<bool, kith_api::store::Error> = match command {
                    Command::Apply { .. } => Err(crate::raft::unavailable("no majority")),
                    _ => Ok(true),
                };
                std::future::ready(outcome)
            },
        )
        .await;
        assert_eq!(calls.get(), 1, "a second Job was tried after an unavailable answer");
        assert!(!made.lost);
        assert!(made.statuses.is_empty(), "{:?}", made.statuses);
    }

    #[tokio::test]
    async fn a_round_makes_nothing_once_its_minute_has_passed() {
        let shared = leaderless("cron-late").await;
        seed(&shared, HOUR - 60, vec![hourly("daily", "allow")]);
        let at = HOUR + 65;
        let calls = std::cell::Cell::new(0);
        let made = make(
            &shared,
            at,
            true,
            || HOUR + 125,
            |_| {
                calls.set(calls.get() + 1);
                std::future::ready(Ok::<bool, kith_api::store::Error>(true))
            },
        )
        .await;
        assert_eq!(calls.get(), 0, "a Job of a minute that is past was made");
        assert!(made.statuses.is_empty());
    }

    /// The leader's writes made to `shared`'s store as they are made: a Job applied (at its time), a Job deleted.
    fn leads(shared: &Shared, command: Command) -> std::future::Ready<Result<bool, kith_api::store::Error>> {
        let outcome = match command {
            Command::Delete { key } => shared.store.lock().unwrap().store.delete(&key).map(|_| true),
            Command::Apply { resources, at } => {
                let mut state = shared.store.lock().unwrap();
                state.store.at(Some(at));
                resources
                    .into_iter()
                    .try_for_each(|job| state.store.apply(job).map(|_| ()))
                    .map(|()| true)
            }
            _ => unreachable!("a round writes Jobs and deletes only"),
        };
        std::future::ready(outcome)
    }

    #[tokio::test]
    async fn a_round_stops_once_its_minute_has_passed_while_it_makes_jobs() {
        let shared = leaderless("cron-clock").await;
        seed(
            &shared,
            HOUR - 60,
            vec![hourly("daily", "allow"), hourly("other", "allow")],
        );
        let at = HOUR + 65;
        // The clock moves past the minute once the first write is made.
        let clock = std::cell::Cell::new(at);
        let made = make(
            &shared,
            at,
            true,
            || clock.get(),
            |command| {
                let done = leads(&shared, command);
                clock.set(at + 60);
                done
            },
        )
        .await;
        let hour = HOUR / 60;
        let jobs = jobs_named(&shared, &format!("daily-{hour}")) + jobs_named(&shared, &format!("other-{hour}"));
        assert_eq!(jobs, 1, "the second Job was made past its minute");
        assert!(
            !made.finished,
            "a round cut short by its minute says it got through whole"
        );
    }

    #[tokio::test]
    async fn a_round_that_runs_out_of_its_minute_is_made_at_the_next_look() {
        let shared = leaderless("cron-next-look").await;
        seed(
            &shared,
            HOUR - 60,
            vec![hourly("daily", "allow"), hourly("other", "allow")],
        );
        let at = HOUR + 65;
        let clock = std::cell::Cell::new(at);
        let first_round = make(
            &shared,
            at,
            true,
            || clock.get(),
            |command| {
                let done = leads(&shared, command);
                clock.set(at + 60);
                done
            },
        )
        .await;
        assert!(!first_round.finished);
        // The next look is a first look again (the round did not get through whole): it looks back over the hour.
        let next = at + 60;
        let next_round = make(&shared, next, true, || next, |command| leads(&shared, command)).await;
        let hour = HOUR / 60;
        assert_eq!(jobs_named(&shared, &format!("daily-{hour}")), 1);
        assert_eq!(jobs_named(&shared, &format!("other-{hour}")), 1);
        assert!(next_round.finished, "the next look did not get through whole");
    }

    #[tokio::test]
    async fn an_unavailable_first_look_is_made_at_the_next_look() {
        let shared = leaderless("cron-unavailable-look").await;
        seed(&shared, HOUR - 60, vec![hourly("daily", "allow")]);
        let at = HOUR + 65;
        let first_look = make(
            &shared,
            at,
            true,
            || at,
            |_| {
                std::future::ready(Err::<bool, kith_api::store::Error>(crate::raft::unavailable(
                    "no majority",
                )))
            },
        )
        .await;
        assert!(!first_look.finished, "an unavailable answer got through whole");
        let hour = HOUR / 60;
        assert_eq!(jobs_named(&shared, &format!("daily-{hour}")), 0);
        // The next look, a minute later, is a first look (that round did not get through): the hour is made.
        let next = at + 60;
        let next_look = make(&shared, next, true, || next, |command| leads(&shared, command)).await;
        assert!(next_look.finished);
        assert_eq!(jobs_named(&shared, &format!("daily-{hour}")), 1);
    }
}
