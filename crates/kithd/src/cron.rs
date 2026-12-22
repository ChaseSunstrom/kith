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
//! never run (no `status.last`) has nothing to catch up from.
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

/// The minute (since the epoch, in minutes) to make a Job for at `at`: the latest the
/// schedule names, of this one and, where the CronJob has a deadline, the ones since its
/// last run that the deadline allows.
fn minute(cron: &Resource, schedule: &Schedule, at: u64) -> Option<u64> {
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
fn plan(store: &Store, at: u64, asked: &Asked<'_>) -> Step {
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
        let minute = due.ok().and_then(|schedule| minute(cron, &schedule, at));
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

/// Once a minute, while this node leads: what [`plan`] says.
pub async fn run(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    // The minute last looked at: each is looked at once.
    let mut looked = 0;
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(60 - now() % 60)) => {}
            _ = stopping.changed() => return,
        }
        let at = now();
        let metrics = shared.raft.metrics().borrow().clone();
        if metrics.current_leader != Some(metrics.id) || at / 60 == looked {
            continue;
        }
        looked = at / 60;
        round(&shared, at).await;
    }
}

/// One minute's round, while this node leads. A lost lead ends this round, never the task: the next
/// minute plans again from the store as the leader then sees it.
async fn round(shared: &Shared, at: u64) {
    let step = {
        let state = shared.store.lock().expect("nothing panics holding the store");
        plan(&state.store, at, &|store: &Store, resources: &[Resource]| {
            shared.asked_of(store, resources)
        })
    };
    // (Planned from this node's view as the leader: put here, or left to the leader that is.)
    // The Jobs are this node's own writes, signed by its key (`own_writes`).
    // ponytail: a Job Apply signs per entry; the nonce book holds 4096 per node in 5 minutes.
    let attempted: Vec<String> = step
        .make
        .iter()
        .filter_map(|job| owner(job).map(str::to_string))
        .collect();
    let mut replaces = step.replaces;
    let mut made = Vec::new();
    let mut refused = Vec::new();
    for job in step.make {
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
            match shared.submit_node_here(Command::Delete { key }).await {
                Ok(true) | Err(kith_api::store::Error::NotFound(_)) => {}
                Ok(false) => return,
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
        // The Job is this node's own write of what the plan made, so it is forwarded to the leader when this
        // node leads no more: the next leader makes it at the same minute (create-only, a Conflict is made).
        match shared
            .submit_node(Command::Apply {
                resources: vec![job],
                at,
            })
            .await
        {
            Ok(_) | Err(kith_api::store::Error::Conflict(_)) => made.extend(of),
            Err(e) => {
                eprintln!("kithd: a CronJob's Jobs: {e}");
                refused.extend(of.map(|of| (of, Map::from_iter([("message".to_string(), json!(e.to_string()))]))));
            }
        }
    }
    // A CronJob's `last` is written once its Job is in, or was in already: one that was not made is made
    // again at the next minute it is due, rather than counted as run. It is written before the history
    // limits prune, and the prune waits for it.
    let mut statuses: Vec<(String, Map<String, Value>)> = step
        .last
        .into_iter()
        .filter(|(key, says)| !says.contains_key("last") || !attempted.contains(key) || made.contains(key))
        .collect();
    statuses.extend(refused);
    if !statuses.is_empty() {
        match shared.write_here(Command::Patch { statuses }).await {
            Ok(true) => {}
            // (This node leads no more: the round is over, and the next leader writes the status.)
            Ok(false) => return,
            Err(e) => {
                eprintln!("kithd: a CronJob's status: {e}");
                return;
            }
        }
    }
    // The history limits prune after the makes: a Job that cannot be removed is only said.
    for key in step.delete {
        match shared.submit_node_here(Command::Delete { key }).await {
            Ok(true) | Err(kith_api::store::Error::NotFound(_)) => {}
            Ok(false) => return,
            Err(e) => eprintln!("kithd: a CronJob's old Jobs: {e}"),
        }
    }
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
        let step = plan(&store, at, &refused);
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
        let step = plan(&store, at, &ok);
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
        let step = plan(&store, at, &ok);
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
        let step = plan(&store, due, &refused);
        let said = step.last.iter().find_map(|(_, says)| says.get("message").cloned());
        assert_eq!(said, Some(json!("the admission refuses it")));
        store
            .set_status(
                "CronJob/default/daily",
                Some(json!({ "message": "the admission refuses it" })),
            )
            .unwrap();
        let step = plan(&store, not_due, &ok);
        assert!(
            step.last.is_empty(),
            "a minute that is not due cleared it: {:?}",
            step.last
        );
        let step = plan(&store, due, &ok);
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
        let step = plan(&store, due, &ok);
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
        round(&shared, at).await;
        assert!(shared.store.lock().unwrap().store.list(Some("Job")).next().is_none());
        round(&shared, at + 60).await;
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
        let step = plan(&store, at, &ok);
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
        let unread = plan(&wrong, at, &ok);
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
            plan(&wrong, at, &ok)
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
        let step = plan(&store, at + 20, &ok);
        assert!(step.make.is_empty() && step.delete.is_empty());
        // The next minute: the one that waits has a Job still running, the one that
        // replaces has its own removed, and `often` is not due.
        let step = plan(&store, at + 60, &ok);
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
        let step = plan(&store, at + 3600, &ok);
        assert_eq!(step.delete, [key("often-1")]);
        // A CronJob that says how many of each are kept keeps that many: one that succeeded,
        // none that failed.
        let mut few = cron("often", "30 9 * * *", "allow");
        few.spec["successfulJobsHistoryLimit"] = 1.into();
        few.spec["failedJobsHistoryLimit"] = 0.into();
        store.apply(few).unwrap();
        let mut deleted = plan(&store, at + 3600, &ok).delete;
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
        let step = plan(&store, at, &ok);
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
        assert!(plan(&store, at + 60, &ok).make.is_empty());
        // Nor is the minute of a last run made again in that same minute, its Job gone
        // already (a history limit of 0): `done` ran at 09:30 and has no Job. (The four that
        // last ran at 09:00, or never, run at 09:30 on time.)
        let again = plan(&store, nine_thirty + 5, &ok);
        let again: Vec<&str> = again.make.iter().map(|job| job.metadata.name.as_str()).collect();
        assert_eq!(again.len(), 4, "{again:?}");
        assert!(!again.contains(&format!("done-{minute}").as_str()), "{again:?}");
        let on_time = plan(&store, nine_thirty + 600 + 5, &ok);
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
}
