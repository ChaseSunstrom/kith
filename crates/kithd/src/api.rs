//! The resource API, v1.
//!
//! ```text
//! POST   /v1/apply[?dryRun=true]     [Resource]  -> [Change]   all or nothing
//! GET    /v1/resources[?kind=Kind]               -> [Resource]
//! GET    /v1/resources/<key>                     -> Resource
//! DELETE /v1/resources/<key>                     -> Resource
//! GET    /v1/history/<key>                       -> [Revision]
//! POST   /v1/rollback/<key>?to=N[&base=R]        -> Change (a signed one names no base)
//! GET    /v1/logs/<key>[?unit=&replica=&stderr=true&previous=true&offset=N|tail=LINES]
//!                                                -> {data, next, more}
//! GET    /v1/scan/<node>?image=REF               -> {node, image, ecosystem, packages, vulnerable} (`scan.rs`)
//! GET    /v1/metrics[?range=15m|1h|6h|24h]       -> {range, step, end, nodes, workloads} (`metrics.rs`)
//! GET    /v1/watch[?after=G&kind=Kind&wait=S&delta=1] -> {generation, resources}
//! GET    /v1/audit[?tail=LINES]                  -> [{at, who, verb, what, ok, error}]
//! POST   /v1/run {on, via?, argv}                -> 101, then a byte tunnel (see `run.rs`)
//! ```
//! Every handler takes the [`Caller`] and asks what it may do (`access.rs`): an
//! Identity gets 403 with the reason, and lists only what it may see. Changes, and
//! refusals, go in the audit log (`audit.rs`); reading that takes `get` on `Audit`.
//! Logs: `data` is output from byte `offset` on (or the last `tail` lines), `next`
//! the offset to ask for next, `more` whether the unit may still write. Following
//! is asking again; `previous` reads the file that was moved aside at the size cap.
//! `<key>` is `Kind/namespace/name` or `Kind/name`. Errors are `{"error": "..."}`.
//!
//! Changes go through Raft (see `raft.rs`); reads are this node's copy of the store.
//!
//! `watch` is a long-poll. `generation` counts changes to the store (status
//! included) and is only comparable within one kithd run. With `after=G` it
//! replies at once if the generation is not G (newer, or a restarted kithd's),
//! otherwise it waits up to `wait` seconds (default and cap 25) for a change
//! and replies with the current resources either way: compare, then ask again
//! with the new generation. Without `after` it replies at once. With `delta=1` the
//! reply is `{generation, instance, delta: true, resources, deleted}`: what changed since `after`
//! (see [`Moves`]) if `instance` is the one that gave `after`, else the whole list.

pub(crate) mod run;

use crate::Shared;
use crate::access::{self, Caller, Certificate, Grants};
use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use kith_api::Resource;
use kith_api::kinds::{CronJobSpec, Verb};
use kith_api::store::{Change, Error, Revision, Store};
use kith_store::{Command, Done};
use serde::Deserialize;
use std::sync::Arc;

/// Hyper refreshes its cached Date only after the clock passes its next deadline.
/// A node can step its clock backwards at boot. Reuse a header only within the same second.
pub fn with_date(router: Router, now: impl Fn() -> std::time::SystemTime + Clone + Send + Sync + 'static) -> Router {
    use axum::http::{HeaderValue, header::DATE};
    use std::cell::Cell;
    use std::time::{Duration, UNIX_EPOCH};

    thread_local! {
        static LAST: Cell<Option<(u64, HeaderValue)>> = const { Cell::new(None) };
    }
    router.layer(axum::middleware::map_response(move |mut response: Response| {
        // httpdate accepts years 1970 through 9999, even when a node's clock is not set yet.
        let second = now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .min(253_402_300_799);
        let date = LAST.with(|cache| {
            let entry = cache.take().filter(|(at, _)| *at == second).unwrap_or_else(|| {
                let date = httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(second));
                (second, HeaderValue::from_str(&date).expect("ASCII HTTP date"))
            });
            let value = entry.1.clone();
            cache.set(Some(entry));
            value
        });
        response.headers_mut().insert(DATE, date);
        std::future::ready(response)
    }))
}

pub fn router(shared: Arc<Shared>) -> Router {
    let router = Router::new();
    // (Test only: a build with the feature `forge`, never a release's.)
    #[cfg(feature = "forge")]
    let router = router.route("/v1/forge", post(crate::forge::append));
    router
        .route("/v1/apply", post(apply))
        .route("/v1/store/backup/{name}", post(crate::store_copy::export))
        .route("/v1/ca/backup/{name}", post(crate::store_copy::ca::export))
        .route("/v1/signing", get(crate::access_sign::signing))
        .route("/v1/watch", get(watch))
        .route("/v1/resources", get(list))
        .route("/v1/access-readback", post(crate::continuity::readback::check))
        .route("/v1/resources/{*key}", get(get_one).delete(delete))
        .route("/v1/history/{*key}", get(history))
        .route("/v1/rollback/{*key}", post(rollback))
        .route("/v1/logs/{*key}", get(logs))
        .route("/v1/scan/{node}", get(crate::scan::scan))
        .route("/v1/metrics", get(crate::metrics::serve))
        .route("/v1/restart/{*key}", post(restart))
        .route("/v1/migrate/{*key}", post(migrate))
        .route("/v1/blobs", axum::routing::put(crate::blobs::put))
        .route("/v1/backups/{namespace}/{name}/now", post(backup_now))
        .route(
            "/v1/backups/{namespace}/{name}/restore-to/{into}",
            post(crate::backups::restore),
        )
        .route("/v1/backups/{namespace}/{name}/restore", post(crate::backups::restore))
        .route("/v1/blobs/{namespace}/{name}", get(crate::blobs::get))
        .route(
            "/v1/volumes/{namespace}/{name}/files",
            get(crate::volume_files::get).put(crate::volume_files::put),
        )
        .route("/v1/volumes/{namespace}/{name}/ls", get(crate::volume_files::ls))
        .route("/v1/exec/{namespace}/{pod}", get(crate::kube::ui_exec))
        .route("/v1/packages/push", post(push))
        .route("/v1/packages/pull", post(pull))
        .route("/v1/audit", get(audit))
        .route("/v1/run", post(run::run))
        .route("/v1/tokens", post(crate::cluster::token))
        .route("/v1/peers", post(crate::people::add))
        .route("/v1/lock", get(crate::crypt::warned))
        .route("/v1/lock/{name}", post(crate::crypt::set))
        .route("/v1/lock/{name}/passphrase", post(crate::crypt::pass))
        .route("/v1/lock/{name}/pin", post(crate::crypt::pin))
        .route("/v1/lock/{name}/fido2", post(crate::crypt::fido2))
        .route("/v1/lock/{name}/recovery", post(crate::crypt::recovery))
        .route("/v1/lock/{name}/encrypt", post(crate::crypt::encrypt))
        .route(
            "/v1/disks/{node}",
            get(crate::data_disk::verbs::list_all).post(crate::data_disk::verbs::add_one),
        )
        .route(
            "/v1/disks/{node}/{id}",
            axum::routing::delete(crate::data_disk::verbs::remove_one),
        )
        .route("/v1/duress", post(crate::crypt::duress_all))
        .route("/v1/seats/{name}/activity", post(crate::seats::activity))
        .route("/v1/volume-move/{namespace}/{name}", post(volume_move))
        .route("/v1/drain/{name}", get(drain_plan).post(drain_set))
        // (The network boot file is 40 MB.)
        .route(
            "/v1/netboot",
            get(crate::cluster::netboot)
                .delete(crate::cluster::netboot)
                .put(crate::cluster::netboot)
                .post(crate::cluster::netboot)
                .layer(axum::extract::DefaultBodyLimit::max(96 << 20)),
        )
        .merge(crate::ui::router())
        .merge(crate::kube::router())
        // (A package is 4 MB of files at most, and JSON makes them longer.)
        .layer(axum::extract::DefaultBodyLimit::max(16 << 20))
        .with_state(shared)
}

pub enum ApiError {
    Store(Error),
    /// The caller may not: why.
    Refused(String),
    /// The certificate no longer stands for its Identity: why.
    Unauthorized(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, why) = match self {
            ApiError::Refused(why) => (StatusCode::FORBIDDEN, why),
            ApiError::Unauthorized(why) => (StatusCode::UNAUTHORIZED, why),
            ApiError::Store(e) => {
                let status = match e {
                    Error::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
                    Error::NotFound(_) => StatusCode::NOT_FOUND,
                    Error::Conflict(_) => StatusCode::CONFLICT,
                    Error::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (status, e.to_string())
            }
        };
        (status, Json(serde_json::json!({ "error": why }))).into_response()
    }
}

pub(crate) type Reply<T> = Result<Json<T>, ApiError>;

/// A command answered with another command's kind of reply: a bug, said as an error.
fn odd() -> ApiError {
    ApiError::Store(Error::Io(
        "the store gave an answer that does not fit the request".into(),
    ))
}

fn read<T>(shared: &Shared, look: impl FnOnce(&Store) -> Result<T, Error>) -> Reply<T> {
    look(&shared.store.lock().expect("a handler panicked holding the store").store)
        .map(Json)
        .map_err(ApiError::Store)
}

pub(crate) fn word(verb: &Verb) -> String {
    format!("{verb:?}").to_lowercase()
}

/// Where a resource is, or would be once applied: its namespace, or none.
pub(crate) fn place(store: &Store, resource: &Resource) -> Option<String> {
    let namespaced = || match kith_api::kind(&resource.kind) {
        Some(kind) => kind.namespaced,
        // A kind nobody has defined (yet) is taken to be in no namespace: only a rule for everywhere covers it.
        None => store
            .definition(&resource.kind)
            .is_some_and(|definition| definition.spec["namespaced"] != false),
    };
    let default = || namespaced().then(|| kith_api::DEFAULT_NAMESPACE.to_string());
    resource.metadata.namespace.clone().or_else(default)
}

/// The kind and namespace a key is of: `Kind/namespace/name`, or `Kind/name`.
pub(crate) fn place_of(key: &str) -> (String, Option<String>) {
    let mut parts = key.split('/');
    let kind = parts.next().unwrap_or_default().to_string();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(namespace), Some(_), None) => (kind, Some(namespace.to_string())),
        _ => (kind, None),
    }
}

/// The resource name a key ends in: `Kind/namespace/name` or `Kind/name`. A key of any other
/// shape names none (what a Role rule that lists names does not cover).
pub(crate) fn name_of(key: &str) -> Option<String> {
    let parts: Vec<&str> = key.split('/').collect();
    (2..=3)
        .contains(&parts.len())
        .then(|| parts[parts.len() - 1].to_string())
}

/// A right asked for: to do a verb to a kind, in a namespace (or in none), to the resource
/// called so (`None`: one that is not said, which a rule that lists names does not cover).
pub(crate) type Right = (Verb, String, Option<String>, Option<String>);

/// `verb` to the resource at `key`, as a [`Right`].
pub(crate) fn right_of(verb: Verb, key: &str) -> Right {
    let (kind, namespace) = place_of(key);
    (verb, kind, namespace, name_of(key))
}

/// What writing `resources` takes: the right to apply each, and to whatever each reaches
/// into besides itself. The API asks it of whoever applies them, and the Release and Source
/// controllers of whoever applied the Release or Source that renders them.
pub(crate) fn takes(store: &Store, resources: &[Resource]) -> Vec<Right> {
    let applied = resources.iter().map(|resource| {
        (
            Verb::Apply,
            resource.kind.clone(),
            place(store, resource),
            Some(resource.metadata.name.clone()),
        )
    });
    applied.chain(beyond(store, resources)).collect()
}

/// Whether `caller` may apply `resources` as [`applied`] would: the rights `takes` asks, with nothing written.
/// (A dry run asks these too.)
pub(crate) fn may_apply(shared: &Shared, caller: &Caller, resources: &[Resource]) -> Result<(), ApiError> {
    allowed(shared, caller, |store| takes(store, resources))
}

/// What `resources` reach into besides themselves. (A spec that cannot be read asks for nothing here, and
/// must go on so: each member asks this again of a signed entry it applies ([`refused`]), and all are to
/// decide alike. No such spec gets to the log: [`admissible`] and the last step before it refuse it.)
fn beyond(store: &Store, resources: &[Resource]) -> Vec<Right> {
    // A claim that says `provision` has a Volume made for it on a node: whoever writes
    // one must be allowed to write a Volume there.
    let asks = |resource: &&Resource| resource.kind == "VolumeClaim" && resource.spec["provision"] == true;
    let made = resources.iter().filter(asks);
    let made = made.map(|resource| (Verb::Apply, "Volume".to_string(), place(store, resource), None));
    let written: Vec<_> = resources
        .iter()
        .map(|resource| (resource.kind.clone(), place(store, resource)))
        .collect();
    // A container with its seccomp filter off (or with calls allowed through it) runs on the
    // node with no filter: whoever writes one must be allowed Unconfined, which no namespace holds.
    let loose = resources
        .iter()
        .filter(|resource| unconfined(resource))
        .map(|_| (Verb::Apply, kith_api::kinds::UNCONFINED.to_string(), None, None));
    // A Repository or a Source that names a Secret for a login has it read by kithd as its writer:
    // whoever writes one must be allowed to get that Secret (`registry::login` asks again when it reads).
    let logins = resources
        .iter()
        .filter(|resource| ["Repository", "Source"].contains(&resource.kind.as_str()))
        .filter_map(|resource| {
            let named = resource.spec["credentials"].clone();
            kith_yaml::from_value::<kith_api::kinds::RegistryCredentials>(&named).ok()
        })
        .map(|login| {
            (
                Verb::Get,
                "Secret".to_string(),
                Some(login.namespace),
                Some(login.secret),
            )
        });
    made.chain(reached(&written)).chain(loose).chain(logins).collect()
}

/// Whether applying `resource` sets a container's seccomp unconfined, or names calls its filter
/// allows: the same test the node's `unconfined` key is asked ([`crate::policy::needs`]). A
/// CronJob's is the template of the Job it makes.
fn unconfined(resource: &Resource) -> bool {
    let template = match resource.kind.as_str() {
        "CronJob" => kith_yaml::from_value::<CronJobSpec>(&resource.spec)
            .ok()
            .map(|spec| spec.job.template),
        "Workload" | "Job" | "NodeWorkload" => crate::controller::template_of(resource)
            .ok()
            .map(|(template, _)| template),
        _ => None,
    };
    template.is_some_and(|template| crate::policy::needs(&template, false, false).contains(&"unconfined"))
}

/// What resources known by kind and namespace alone reach into besides themselves.
fn reached(written: &[(String, Option<String>)]) -> Vec<Right> {
    let mut rights = Vec::new();
    for (kind, place) in written {
        let into: &[(Verb, &str)] = match kind.as_str() {
            // A Backup sends a Volume's files where it says, signed with a Secret's keys:
            // whoever writes one must be allowed to read both.
            "Backup" => &[(Verb::Get, "Volume"), (Verb::Get, "Secret")],
            // A CronJob's Jobs are made for it by the cluster, as it says them: whoever
            // writes one must be allowed to write a Job.
            "CronJob" => &[(Verb::Apply, "Job")],
            // An Image is a Volume's files, for every process of every node to read.
            "Image" => &[(Verb::Get, "Volume")],
            // A Share gives a Volume's files, to read and to write, to whom it names:
            // whoever writes one must be allowed to write the Volume.
            "Share" => &[(Verb::Apply, "Volume")],
            _ => &[],
        };
        rights.extend(
            into.iter()
                .map(|(verb, into)| (verb.clone(), into.to_string(), place.clone(), None)),
        );
    }
    rights
}

/// A refusal, with the reason, unless `caller` may do `verb` to each of `targets` (a
/// kind and where). The refusal goes in the audit log.
pub(crate) fn permit(
    shared: &Shared,
    caller: &Caller,
    verb: Verb,
    targets: impl FnOnce(&Store) -> Vec<(String, Option<String>)>,
) -> Result<(), ApiError> {
    allowed(shared, caller, |store| {
        let targets = targets(store).into_iter();
        targets
            .map(|(kind, namespace)| (verb.clone(), kind, namespace, None))
            .collect()
    })
}

/// [`permit`] for `verb` to the one resource at `key`: its name is asked too, so a Role rule
/// that lists names covers it only if it lists this one. (Asked before the store is read: a
/// refusal is the same whether the resource is there or not.)
pub(crate) fn permit_key(shared: &Shared, caller: &Caller, verb: Verb, key: &str) -> Result<(), ApiError> {
    allowed(shared, caller, |_| vec![right_of(verb, key)])
}

/// Whether a KindDefinition stored under the name of the pseudo-right `Unconfined` (an older binary
/// logged it, and replay keeps it). A role's grant on that name is then not the right.
pub(crate) fn stored_unconfined(store: &Store) -> bool {
    store.list(Some("KindDefinition")).any(|definition| {
        definition.spec["kind"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case(kith_api::kinds::UNCONFINED))
    })
}

/// The keys of the stored KindDefinitions named as a pseudo-right ([`kith_api::kinds::RESERVED_RIGHTS`]):
/// kithd says each at start, with what to do, since nothing refuses them any more.
pub(crate) fn reserved_definitions(store: &Store) -> Vec<String> {
    store
        .list(Some("KindDefinition"))
        .filter(|definition| {
            definition.spec["kind"].as_str().is_some_and(|kind| {
                kith_api::kinds::RESERVED_RIGHTS
                    .iter()
                    .any(|right| right.eq_ignore_ascii_case(kind))
            })
        })
        .map(|definition| definition.key())
        .collect()
}

/// Whether `right` is held back while a KindDefinition named `Unconfined` is stored (`stored`): the
/// pseudo-right itself, the Apply with no namespace and no name, and no other right. The objects of
/// that kind are the admin's to read, apply and delete, so the definition can be deleted after them.
pub(crate) fn held_by_stored(right: &Right, stored: bool) -> bool {
    stored
        && matches!(right.0, Verb::Apply)
        && right.1 == kith_api::kinds::UNCONFINED
        && right.2.is_none()
        && right.3.is_none()
}

/// The first of `rights` not held: one `may` does not give, or one [`held_by_stored`] holds back.
/// This is the decision the API and a Release's writer both make (`releases::writer_may`).
pub(crate) fn unheld(rights: Vec<Right>, store: &Store, may: impl Fn(&Right) -> bool) -> Option<Right> {
    let stored = stored_unconfined(store);
    rights
        .into_iter()
        .find(|right| held_by_stored(right, stored) || !may(right))
}

/// A refusal, with the reason, unless `caller` has each of `rights`. The refusal goes in
/// the audit log.
pub(crate) fn allowed(
    shared: &Shared,
    caller: &Caller,
    rights: impl FnOnce(&Store) -> Vec<Right>,
) -> Result<(), ApiError> {
    let (refused, stored) = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let grants = Grants::of(caller, &state.store);
        let stored = stored_unconfined(&state.store);
        let refused = unheld(rights(&state.store), &state.store, |(verb, kind, namespace, name)| {
            grants.may(verb, kind, namespace.as_deref(), name.as_deref())
        });
        (refused, stored)
    };
    let Some(right) = refused else {
        return Ok(());
    };
    // (The reason is the one held back: a right a stored `Unconfined` holds is not one no Role gives.)
    let held = held_by_stored(&right, stored);
    let (verb, kind, namespace, name) = right;
    let verb = word(&verb);
    let place = namespace.map_or(String::new(), |namespace| format!(" in namespace {namespace}"));
    let called = name.map_or(String::new(), |name| format!(" {name}"));
    let why = match held {
        true => unconfined_refusal(caller, &verb),
        false => format!("{caller} may not {verb} {kind}{called}{place}: no Role bound to it allows that"),
    };
    shared
        .audit
        .record(caller, &verb, vec![format!("{kind}{called}{place}")], Err(why.clone()));
    Err(ApiError::Refused(why))
}

/// The refusal of a right a stored `Unconfined` definition holds back ([`held_by_stored`]), for `verb`.
fn unconfined_refusal(caller: &Caller, verb: &str) -> String {
    format!(
        "{caller} may not {verb} a container without its seccomp filter: a KindDefinition named `Unconfined` \
         is stored, and no role grants that right until it is renamed or deleted"
    )
}

/// For `list` and `watch`: a refusal if `caller` may see nothing of the kind anywhere.
/// What it may see of it is then picked resource by resource ([`seen`]).
pub(crate) fn sight(shared: &Shared, caller: &Caller, verb: Verb, kind: Option<&str>) -> Result<(), ApiError> {
    let any = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        Grants::of(caller, &state.store).anywhere(&verb, kind)
    };
    if any {
        return Ok(());
    }
    let (verb, kind) = (word(&verb), kind.unwrap_or("anything"));
    let why = format!("{caller} may not {verb} {kind}: no Role bound to it allows that");
    shared.audit.record(caller, &verb, vec![kind.into()], Err(why.clone()));
    Err(ApiError::Refused(why))
}

fn seen<'a>(
    store: &'a Store,
    caller: &Caller,
    verb: Verb,
    kind: Option<&'a str>,
) -> impl Iterator<Item = &'a Resource> {
    let grants = Grants::of(caller, store);
    let may = move |resource: &&Resource| {
        let (namespace, name) = (
            resource.metadata.namespace.as_deref(),
            Some(resource.metadata.name.as_str()),
        );
        grants.may(&verb, &resource.kind, namespace, name)
    };
    store.list(kind).filter(may)
}

/// `resource` as whoever reads it is shown it: in a Cluster's status, the copies of the CA's key that may have
/// left (`caCopies`) and, where more than one Cluster has an admin's key, each of those by name (`adminKeys`),
/// for each signs as the admin. Both are of the store itself: what a status in it says of them is never shown,
/// and `/v1/cluster` says them where there is no Cluster left.
fn shown<'a>(store: &Store, resource: &'a Resource) -> std::borrow::Cow<'a, Resource> {
    let mut shown = std::borrow::Cow::Borrowed(resource);
    if resource.kind != "Cluster" {
        return shown;
    }
    let keys = crate::access_sign::admin_keys_by_cluster(store);
    let own = [
        (
            "caCopies",
            (!store.ca_copies().is_empty()).then(|| serde_json::json!(store.ca_copies())),
        ),
        ("adminKeys", (keys.len() > 1).then(|| serde_json::json!(keys))),
    ];
    for (field, value) in own {
        let said = resource.status.as_ref().and_then(|status| status.get(field));
        if said.is_none() && value.is_none() {
            continue;
        }
        let status = shown.to_mut().status.get_or_insert_with(|| serde_json::json!({}));
        if !status.is_object() {
            *status = serde_json::json!({});
        }
        let status = status.as_object_mut().expect("made one just now");
        match value {
            Some(value) => drop(status.insert(field.into(), value)),
            None => drop(status.remove(field)),
        }
    }
    shown
}

/// Make a change, and write down who did and how it went. On a task of its own: a
/// caller that hangs up while the store works neither stops the change nor escapes the log.
async fn change(
    shared: &Arc<Shared>,
    caller: &Caller,
    verb: &'static str,
    what: Vec<String>,
    command: Command,
) -> Result<Done, ApiError> {
    let (shared, caller) = (shared.clone(), caller.clone());
    // (With the request's signature: who signed it is asked where the admin's key is written.)
    let done = tokio::spawn(crate::access_sign::within(crate::access_sign::current(), async move {
        // Who asked goes with the write: an Identity's is decided again where it is put in the log.
        let done = shared.submit_as(command, Some(&caller)).await;
        let said = done.as_ref().map(drop).map_err(Error::to_string);
        shared.audit.record(&caller, verb, what, said);
        done
    }));
    let stopped = |e| ApiError::Store(Error::Io(format!("the change stopped: {e}")));
    done.await.map_err(stopped)?.map_err(ApiError::Store)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApplyOptions {
    #[serde(default)]
    dry_run: bool,
}

/// What going back to revision `to` of `key` takes: what applying that revision would
/// ([`takes`]: a claim that provisions asks for its Volume there too). Of a revision that is
/// not there, what its kind and namespace alone say.
fn back_takes(store: &Store, key: &str, to: u64) -> Vec<Right> {
    let history = store.history(key).ok();
    let was = history.and_then(|history| history.iter().find(|was| was.resource.metadata.revision == Some(to)));
    match was {
        Some(was) => takes(store, std::slice::from_ref(&was.resource)),
        None => {
            let (kind, namespace) = place_of(key);
            let mut asks = vec![right_of(Verb::Apply, key)];
            asks.extend(reached(&[(kind, namespace)]));
            asks
        }
    }
}

/// Why `caller` may not write `command`, as the store now stands: the asking of [`applied`],
/// [`deleted`] and `rollback` made again where the write is put in the log (`raft.rs`), so
/// that a Role taken away while the write was on its way still stops it. Any other command
/// with an Identity's name on it is refused.
///
/// Not every route an Identity reaches is decided here. Seat activity (`seats.rs`), `/v1/lock`
/// and the duress routes (`crypt.rs`), volume files, restores and the node routes of
/// `cluster.rs` ask [`permit`] as the request arrives and then `submit` or `write` with no
/// caller: they are decided once, and a Role taken away meanwhile does not stop them (T-0555).
/// Every member runs this at apply too (`access_sign::admit`), so it decides from the entry and the
/// store alone: a rule for a request goes in [`allowed`], before the request is logged.
/// Before a caller is passed with them, this must learn their commands: seat activity writes a
/// Status, which it would refuse, and `unlock` of a forgotten NodeKey sends a Delete after
/// `permit` asked for Apply, which it would ask as Delete.
pub(crate) fn refused(store: &Store, caller: &Caller, command: &Command) -> Option<String> {
    let asks = match command {
        Command::Apply { resources, .. } => takes(store, resources),
        Command::Rollback { key, to, .. } => back_takes(store, key, *to),
        Command::Delete { key } | Command::DeleteVolume { key } | Command::DeleteNow { key } => {
            vec![right_of(Verb::Delete, key)]
        }
        // Only the request field can be written by an Identity. The
        // archive list and the outcome belong to the controller.
        Command::Patch { statuses }
            if let [(key, fields)] = statuses.as_slice()
                && key.starts_with("Backup/")
                && fields.len() == 1
                && fields.get("asked").is_some_and(serde_json::Value::is_u64) =>
        {
            backup_rights(key)
        }
        _ => {
            return Some(format!(
                "{caller} may not write this to the store: it is not an apply, a delete or a rollback"
            ));
        }
    };
    let grants = Grants::of(caller, store);
    let (verb, kind, namespace, name) = asks
        .into_iter()
        .find(|(verb, kind, namespace, name)| !grants.may(verb, kind, namespace.as_deref(), name.as_deref()))?;
    let place = namespace.map_or(String::new(), |namespace| format!(" in namespace {namespace}"));
    let called = name.map_or(String::new(), |name| format!(" {name}"));
    let verb = word(&verb);
    Some(format!(
        "{caller} may not {verb} {kind}{called}{place} (decided again as the write was put in the log): no Role bound to it allows that now"
    ))
}

/// Who `caller` is as a writer of a Release or a Source: whoever a node passed on, not the node.
fn writer(caller: &Caller) -> &Caller {
    match caller {
        Caller::Via(_, who) | Caller::Checked(_, who) => writer(who),
        caller => caller,
    }
}

/// The kinds acted on for their writer: `stamped` writes who applied one, and a rollback of
/// one is an apply as whoever goes back (`rolled_back`, `access_sign.rs`).
pub(crate) const WRITER_KINDS: [&str; 5] = ["Release", "Source", "KindDefinition", "Package", "Repository"];

/// Whether `key` is of a [`WRITER_KINDS`] kind.
pub(crate) fn writer_key(key: &str) -> bool {
    WRITER_KINDS
        .iter()
        .any(|kind| key.strip_prefix(kind).is_some_and(|rest| rest.starts_with('/')))
}

/// `resources` with each Release, Source, KindDefinition (its controller acts as the writer) and
/// Package (a Release renders it with no more than its pusher's rights) and Repository (its
/// credentials Secret is read with no more than its writer's rights) written down as
/// `caller`'s, and, for an Identity, the print of the key it has in `store`: what the client
/// said of either is not taken. (None, as the local socket's: it acts for no key.)
pub(crate) fn stamped(store: &Store, caller: &Caller, mut resources: Vec<Resource>) -> Vec<Resource> {
    let who = writer(caller);
    let print = match who {
        Caller::Identity(name) => crate::releases::print_of(store, name),
        _ => None,
    };
    for resource in &mut resources {
        if WRITER_KINDS.contains(&resource.kind.as_str()) {
            let annotations = &mut resource.metadata.annotations;
            annotations.insert(crate::releases::WRITER.into(), who.to_string());
            match &print {
                Some(print) => annotations.insert(crate::releases::KEY.into(), print.clone()),
                None => annotations.remove(crate::releases::KEY),
            };
        }
    }
    resources
}

/// [`stamped`] by the key the writer has in the store now.
fn stamped_by(shared: &Shared, caller: &Caller, resources: Vec<Resource>) -> Vec<Resource> {
    let state = shared.store.lock().expect("a handler panicked holding the store");
    stamped(&state.store, caller, resources)
}

/// What applying `resources` would do, if `caller` may: a dry run.
pub(crate) async fn plan(
    shared: &Arc<Shared>,
    caller: &Caller,
    resources: Vec<Resource>,
) -> Result<Vec<Change>, ApiError> {
    submitted(&resources)?;
    asked_node_keys(shared, caller, &resources)?;
    let resources = stamped_by(shared, caller, resources);
    allowed(shared, caller, |store| takes(store, &resources))?;
    // (Never closed.) Waiters queue: the page's checks, one per edit, are each worth an answer.
    let _turn = shared.dry_runs.acquire().await.expect("dry_runs is never closed");
    let claimed = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let put = crate::blobs::put_first(&state.store, &resources);
        put.and_then(|()| crate::releases::claims(&state.store, &resources))
            .and_then(|()| api_asks(&state.store, &resources))
            .and_then(|()| admissible(&state.store, &resources, cluster_prefix(shared)))
    };
    // (And what `Shared::proposal` asks of an apply once the store is let go.)
    let claimed = claimed.and_then(|()| kith_store::fields::by_name(&resources));
    claimed.map_err(|why| ApiError::Store(Error::Invalid(why)))?;
    // (Admission is asked as it would be: a dry run that passes where the apply is refused says nothing.)
    let resources = shared.admitted(resources).await.map_err(ApiError::Store)?;
    // Applied to the live store and taken back, under its lock: a copy of it cost 18 ms
    // at 10 000 resources and as much memory as the store.
    let changes = shared
        .store
        .lock()
        .expect("a handler panicked holding the store")
        .store
        .dry_run(resources);
    changes
        .map(|changes| veiled(shared, caller, changes))
        .map_err(ApiError::Store)
}

/// What the API asks of an apply before it is written (`applied`): the kube hijack guard and the
/// control node that must stay. `plan` asks these too, so a dry run says what the apply says. They
/// are not in `admissible`: an internal write (a controller's, a node's own) is not asked them.
fn api_asks(store: &Store, resources: &[Resource]) -> Result<(), String> {
    crate::kube::hijacks(store, resources)?;
    let nodes: Vec<_> = resources
        .iter()
        .filter(|resource| resource.kind == "Node")
        .map(|node| (node.metadata.name.as_str(), Some(&node.spec)))
        .collect();
    access::control_stays(store, &nodes)
}

/// What every write of `resources` is asked, whichever way it comes in: a dry run (`plan`) and the
/// write itself (`submit_as`) both ask it, so a dry run refuses what the apply refuses, in the same
/// words (`prefix`: this cluster's, the one its Services' addresses are drawn from).
pub(crate) fn admissible(
    store: &Store,
    resources: &[Resource],
    prefix: Option<std::net::Ipv6Addr>,
) -> Result<(), String> {
    kith_store::fields::known(store, resources)?;
    // (Before the rules below, and what `submitted_by_node` and `beyond` asked: each reads the spec, and has
    // nothing to say of one it cannot read.)
    resources.iter().try_for_each(Resource::read_one_way)?;
    crate::blobs::references_kept(store, resources)?;
    crate::exits::admitted(store, resources)?;
    crate::ingress::lan_admitted(store, resources)?;
    crate::pods::unshared(store, resources)?;
    crate::access::runs_as(store, resources)?;
    match prefix {
        Some(prefix) => crate::services::unclaimed(store, prefix, resources),
        None => Ok(()),
    }
}

/// The prefix this cluster's Services take their addresses from, once it is a cluster.
pub(crate) fn cluster_prefix(shared: &Shared) -> Option<std::net::Ipv6Addr> {
    shared
        .cluster
        .as_ref()
        .map(|cluster| crate::mesh::prefix(&cluster.me.ca))
}

/// `changes` as `caller` may know them: what a resource was before is for those who may
/// `get` it (one who may only apply is told what happened, not what was there).
fn veiled(shared: &Shared, caller: &Caller, mut changes: Vec<Change>) -> Vec<Change> {
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let grants = Grants::of(caller, &state.store);
    for change in &mut changes {
        let (_, kind, namespace, name) = right_of(Verb::Get, &change.after.key());
        if !grants.may(&Verb::Get, &kind, namespace.as_deref(), name.as_deref()) {
            change.before = None;
        }
    }
    changes
}

/// What a new resource may not be (`Resource::submitted`): asked where it is submitted, not when
/// a log entry is replayed.
fn submitted(resources: &[Resource]) -> Result<(), ApiError> {
    let refused = resources.iter().try_for_each(Resource::submitted_by_node);
    refused.map_err(|why| ApiError::Store(Error::Invalid(why)))
}

/// Why `caller` may not apply `resources`, for a NodeKey that is not its own node's. A node
/// writes its own key through its worker (`worker.rs`), not here, and the `kith node` verbs
/// (`crypt.rs`) decide their writes with their own asking. A person's apply, the local
/// socket's or another node's would change the key around them (T-1339).
pub(crate) fn node_key_refused(caller: &Caller, resources: &[Resource]) -> Option<String> {
    resources
        .iter()
        .filter(|resource| resource.kind == "NodeKey")
        .find(|key| !matches!(caller, Caller::Node(name) if *name == key.metadata.name))
        .map(|key| {
            format!(
                "{caller} may not apply NodeKey/{}: `kith node lock`, `unlock`, `seal`, `wipe` and `duress` change a node's key",
                key.metadata.name
            )
        })
}

/// [`node_key_refused`] as a refusal, logged as any refusal is.
fn asked_node_keys(shared: &Shared, caller: &Caller, resources: &[Resource]) -> Result<(), ApiError> {
    let Some(why) = node_key_refused(caller, resources) else {
        return Ok(());
    };
    let keys = resources
        .iter()
        .filter(|resource| resource.kind == "NodeKey")
        .map(Resource::key)
        .collect();
    shared.audit.record(caller, "apply", keys, Err(why.clone()));
    Err(ApiError::Refused(why))
}

async fn apply(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Query(options): Query<ApplyOptions>,
    Json(resources): Json<Vec<Resource>>,
) -> Reply<Vec<Change>> {
    if options.dry_run {
        return plan(&shared, &caller, resources).await.map(Json);
    }
    applied(&shared, &caller, resources).await.map(Json)
}

/// Apply `resources` as `caller`, if it may: what `/v1/apply` does, for whoever else takes
/// resources in (the Kubernetes API's paths).
pub(crate) async fn applied(
    shared: &Arc<Shared>,
    caller: &Caller,
    resources: Vec<Resource>,
) -> Result<Vec<Change>, ApiError> {
    let keys: Vec<String> = resources.iter().map(Resource::key).collect();
    applied_as(shared, caller, resources, "apply", keys).await
}

/// [`applied`], audited as `verb` on `what`: a rollback that goes through the apply path is a
/// rollback in the audit log, what it went back to, and a refusal of it is that too (T-1726).
async fn applied_as(
    shared: &Arc<Shared>,
    caller: &Caller,
    resources: Vec<Resource>,
    verb: &'static str,
    what: Vec<String>,
) -> Result<Vec<Change>, ApiError> {
    kith_runtime::timeline::mark("api");
    submitted(&resources)?;
    asked_node_keys(shared, caller, &resources)?;
    let resources = stamped_by(shared, caller, resources);
    // Each resource of the body is asked about: one that is not allowed refuses them all.
    allowed(shared, caller, |store| takes(store, &resources))?;
    // A Release being deleted is not applied over: its deletion finishes first, and then the same
    // apply makes it again.
    {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let taken = crate::releases::takes_apply(&state.store, &resources);
        taken.map_err(|why| ApiError::Store(Error::Invalid(why)))?;
    }
    // (After the right is asked: what a refusal says of the store is for whoever may write to it.)
    // The questions a dry run asks too (`api_asks`), then the claims. Refused, all of them are audited.
    // (An Exit's rule and a published port's are asked where it is written: `submit_as`.)
    let claimed = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        api_asks(&state.store, &resources).and_then(|()| crate::releases::claims(&state.store, &resources))
    };
    if let Err(why) = claimed {
        shared.audit.record(caller, verb, what.clone(), Err(why.clone()));
        return Err(ApiError::Store(Error::Invalid(why)));
    }
    let at = kith_api::store::now();
    let changed = change(shared, caller, verb, what, Command::Apply { resources, at }).await?;
    kith_runtime::timeline::mark("stored");
    match changed {
        Done::Changes(changes) => Ok(veiled(shared, caller, changes)),
        _ => Err(odd()),
    }
}

#[derive(Deserialize)]
struct DrainOptions {
    /// `drain` or `undrain`.
    #[serde(rename = "do")]
    step: String,
}

/// A worker runs from a view of the store: it has neither every Workload nor the other nodes'
/// load, so its plan would be short without saying so. A control node plans and drains.
fn drains_here(shared: &Shared) -> Result<(), ApiError> {
    match shared.view.borrow().is_some() {
        true => Err(ApiError::Refused(
            "this node is a worker and runs from a view of the store: ask a control node to drain a node".into(),
        )),
        false => Ok(()),
    }
}

#[derive(Deserialize)]
struct Move {
    to: String,
}

/// Request the same final sync as a drain. Only the scheduler may switch
/// the primary after checking the placement and the replica's answer.
async fn volume_move(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path((namespace, name)): Path<(String, String)>,
    Query(Move { to }): Query<Move>,
) -> Reply<serde_json::Value> {
    if !matches!(caller, Caller::Admin) || shared.view.borrow().is_some() {
        return Err(ApiError::Refused(
            "ask a control node as an administrator to move a Volume".into(),
        ));
    }
    for part in [&namespace, &name, &to] {
        kith_api::check_name(part).map_err(|why| ApiError::Store(Error::Invalid(why)))?;
    }
    let key = format!("Volume/{namespace}/{name}");
    let _ = read(&shared, |store| {
        let volume = store.get(&key).ok_or_else(|| Error::NotFound(key.clone()))?;
        let status = volume.status.as_ref().unwrap_or(&serde_json::Value::Null);
        if status["move"].is_string() || !status["handover"].is_null() {
            return Err(Error::Conflict(format!("{key} already has a handover in progress")));
        }
        let dir = crate::volumes::dir(store, &namespace, &name)
            .ok_or_else(|| Error::Invalid(format!("{key} cannot be mounted")))?;
        if dir.node == to
            || volume.spec["replicas"].as_u64().unwrap_or(1) < 2
            || !status["replicas"]
                .as_array()
                .is_some_and(|copies| copies.iter().any(|copy| *copy == to))
        {
            return Err(Error::Invalid(format!(
                "{key}: {to} must hold a replica and cannot be the primary"
            )));
        }
        Ok(())
    })?;
    let fields = serde_json::Map::from_iter([
        ("move".into(), to.clone().into()),
        ("move-error".into(), serde_json::Value::Null),
    ]);
    let statuses = vec![(key.clone(), fields)];
    change(&shared, &caller, "volume move", vec![key], Command::Patch { statuses }).await?;
    Ok(Json(serde_json::json!({"to":to})))
}

#[derive(Deserialize, Default)]
struct PlanOptions {
    #[serde(rename = "for")]
    step: Option<String>,
}

fn drain_version(store: &Store, key: &str, node: &Resource) -> Result<kith_api::DrainVersion, Error> {
    let revision = node
        .metadata
        .revision
        .ok_or_else(|| Error::Invalid(format!("{key} has no revision")))?;
    Ok(kith_api::DrainVersion {
        revision,
        born: store.born(key).map_or(0, |b| b.0),
    })
}

/// What `kith node drain` would do to what runs on the node (`GET /v1/drain/NAME`): one line
/// per Workload, Job and NodeWorkload with a copy there, for whoever may get those kinds.
async fn drain_plan(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    Query(options): Query<PlanOptions>,
) -> Reply<kith_api::DrainPlan> {
    // (The node's own name is asked: a role that names nodes gives its Identity only those.)
    permit_key(&shared, &caller, Verb::Get, &format!("Node/{name}"))?;
    drains_here(&shared)?;
    let seen = crate::sched::seen_at(&shared, std::time::Instant::now());
    let grace = shared.lost_after;
    read(&shared, |store| {
        // A name that is no node's is not a node with nothing on it.
        let key = format!("Node/{name}");
        let node = store.get(&key).ok_or_else(|| Error::NotFound(key.clone()))?;
        let version = match options.step.as_deref() {
            None => None,
            Some("drain") => Some(drain_version(store, &key, node)?),
            Some("undrain") => {
                return Ok(kith_api::DrainPlan::At {
                    plan: Vec::new(),
                    version: drain_version(store, &key, node)?,
                });
            }
            Some(_) => return Err(Error::Invalid("expected drain or undrain".into())),
        };
        let grants = Grants::of(&caller, store);
        let lines = crate::sched::drain_lines(store, &seen, grace, &name);
        // (Each line is asked by its own name: a role that names some Workloads shows only those.)
        let may = |line: &serde_json::Value| {
            let kind = line["kind"].as_str().unwrap_or_default();
            let named = line["key"].as_str().and_then(|key| key.rsplit('/').next());
            grants.may(&Verb::Get, kind, line["namespace"].as_str(), named)
        };
        let plan = lines.into_iter().filter(may).collect();
        Ok(match version {
            Some(version) => kith_api::DrainPlan::At { plan, version },
            None => kith_api::DrainPlan::Lines(plan),
        })
    })
}

/// Drains or undrains the node (`POST /v1/drain/NAME?do=drain|undrain`): an apply of the Node
/// through `applied()`, so whoever may apply Nodes may drain them, and it is audited as one.
async fn drain_set(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    Query(options): Query<DrainOptions>,
) -> Reply<Vec<Change>> {
    permit_key(&shared, &caller, Verb::Apply, &format!("Node/{name}"))?;
    drains_here(&shared)?;
    let signed = crate::access_sign::current();
    let version = if let Some(signed) = &signed {
        let operation = signed.relay.as_ref().and_then(crate::access_sign::Relay::drain);
        match operation {
            Some((asked, step, version)) if asked == name && step == options.step => Some(version),
            _ => {
                return Err(ApiError::Refused(
                    "sign the exact drain or undrain as the admin, including the Node revision and creation entry"
                        .into(),
                ));
            }
        }
    } else if matches!(caller, Caller::Via(..) | Caller::Checked(..)) {
        return Err(ApiError::Refused(
            "a forwarded drain requires the admin's signature".into(),
        ));
    } else {
        None
    };
    let Json(node) = read(&shared, |store| drain_node(store, &name, &options.step, version))?;
    applied(&shared, &caller, vec![node]).await.map(Json)
}

/// Make the same change in the handler and at application on each voter.
/// Keep the observed spec revision. The store preserves live status on
/// apply, so a routine status report need not invalidate a signed drain.
pub(crate) fn drain_node(
    store: &Store,
    name: &str,
    step: &str,
    version: Option<kith_api::DrainVersion>,
) -> Result<Resource, Error> {
    if version.is_some() && !store.signed_drain() {
        return Err(Error::Invalid(
            "a signed drain needs every member on store format 10".into(),
        ));
    }
    let key = format!("Node/{name}");
    let changed = || Error::Conflict(format!("{key} changed. Inspect the Node and sign again"));
    let mut node = match version {
        Some(expected) => {
            let node = store.get(&key).ok_or_else(changed)?;
            if drain_version(store, &key, node)? != expected {
                return Err(changed());
            }
            let mut node = node.clone();
            node.status = None;
            node
        }
        None => store.get(&key).cloned().ok_or(Error::NotFound(key))?,
    };
    match step {
        "drain" => crate::sched::drain_on(&mut node.spec),
        "undrain" => crate::sched::drain_off(&mut node.spec),
        other => return Err(Error::Invalid(format!("do is drain or undrain, not {other}"))),
    }
    Ok(node)
}

#[derive(Deserialize)]
struct ListOptions {
    kind: Option<String>,
}

async fn list(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Query(options): Query<ListOptions>,
) -> Reply<Vec<Resource>> {
    let kind = options.kind.as_deref();
    sight(&shared, &caller, Verb::List, kind)?;
    read(&shared, |store| {
        Ok(seen(store, &caller, Verb::List, kind)
            .map(|resource| shown(store, resource).into_owned())
            .collect())
    })
}

/// The longest a `watch` holds a request, whatever `wait` asks for.
const MAX_WATCH_SECS: u64 = 25;

#[derive(Deserialize)]
struct WatchOptions {
    after: Option<u64>,
    kind: Option<String>,
    wait: Option<u64>,
    /// `1`: with `after`, reply with what changed since it (see [`Moves`]), if that is known.
    delta: Option<u8>,
    /// The `instance` of the reply that gave `after`: another kithd's generation is not compared.
    instance: Option<u64>,
}

/// How many changes `watch` can answer a delta for, how many keys one change may name, and how
/// many keys all of them may hold: a reader further behind, or a change that names more, is
/// answered in full. (Kept in memory: a kithd that restarts answers in full at first.)
const MOVES: usize = 4096;
const MOVES_KEYS: usize = 4096;
const MOVES_TOTAL: usize = 65536;

/// What changed, generation by generation, for `watch?delta=1`: the keys each change named,
/// `None` where it named none (or replaced the store). Every change to the store goes through
/// [`Moves::bump`], which keeps one entry per generation. A change that did not (a bump made
/// some other way) leaves a hole in the generations, and a delta across a hole is not given.
pub struct Moves {
    log: std::collections::VecDeque<(u64, Option<Vec<String>>)>,
    /// The keys the log holds, all of its entries together.
    held: usize,
    /// Random for each kithd run (kept to 53 bits, which a JavaScript number holds exactly): a
    /// generation is only compared with one from the same instance.
    pub instance: u64,
}

impl Default for Moves {
    fn default() -> Self {
        use std::hash::{BuildHasher, Hasher};
        let mut seed = std::collections::hash_map::RandomState::new().build_hasher();
        seed.write_u64(std::process::id().into());
        Moves {
            log: Default::default(),
            held: 0,
            instance: seed.finish() & ((1 << 53) - 1),
        }
    }
}

impl Moves {
    /// Bump the generation for a change that names `keys` (`None`: it named none, or the whole
    /// store). Called while the store is locked, so a reader under the lock reads both.
    pub(crate) fn bump(&mut self, generation: &tokio::sync::watch::Sender<u64>, keys: Option<Vec<String>>) {
        let keys = keys.filter(|keys| keys.len() <= MOVES_KEYS);
        generation.send_modify(|now| {
            *now += 1;
            self.held += keys.as_ref().map_or(0, Vec::len);
            self.log.push_back((*now, keys));
            while self.log.len() > MOVES || self.held > MOVES_TOTAL {
                let Some((_, gone)) = self.log.pop_front() else { break };
                self.held -= gone.map_or(0, |gone| gone.len());
            }
        });
    }

    /// The keys changed after the generation `after`, up to `now` (the current one), if the log
    /// holds every change in between and each of them named its keys.
    pub(crate) fn since(&self, after: u64, now: u64) -> Option<std::collections::BTreeSet<&str>> {
        let mut next = after.checked_add(1)?;
        let mut keys = std::collections::BTreeSet::new();
        for (generation, moved) in self.log.iter().filter(|(generation, _)| *generation > after) {
            if *generation != next {
                return None;
            }
            keys.extend(moved.as_ref()?.iter().map(String::as_str));
            next += 1;
        }
        (next - 1 == now).then_some(keys)
    }
}

async fn watch(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    certificate: Option<Extension<Certificate>>,
    Query(options): Query<WatchOptions>,
) -> Reply<serde_json::Value> {
    let kind = options.kind.as_deref();
    sight(&shared, &caller, Verb::Watch, kind)?;
    let own = shared
        .moves
        .lock()
        .expect("a handler panicked holding the change log")
        .instance;
    // (Another kithd's generation says nothing of this one's: equal to it by chance, a wait would keep the
    // caller on the other's list. It is answered at once.)
    let ours = options.instance.is_none_or(|theirs| theirs == own);
    if let Some(after) = options.after.filter(|_| ours) {
        let secs = options.wait.unwrap_or(MAX_WATCH_SECS).min(MAX_WATCH_SECS);
        let (mut generation, mut stop) = (shared.generation.subscribe(), shared.stop.subscribe());
        // A timeout is not an error, nor is kithd stopping: the client gets the current state either way.
        tokio::select! {
            _ = generation.wait_for(|g| *g != after) => {}
            _ = stop.wait_for(|stop| *stop) => {}
            () = tokio::time::sleep(std::time::Duration::from_secs(secs)) => {}
        }
    }
    // The wait may have been long: an Identity deleted, or given another key, meanwhile is
    // told no more, and that is written down.
    // (An Identity with no certificate on record is not taken on trust.)
    if let (Caller::Node(_), Some(Extension(shown))) = (&caller, &certificate)
        && !shown.stands(&shared)
    {
        return Err(ApiError::Unauthorized(crate::cluster::EVICTED.into()));
    }
    if let Caller::Identity(name) = &caller
        && !certificate.is_some_and(|Extension(shown)| shown.stands(&shared))
    {
        let why = format!("this certificate does not stand for an Identity {name} any more");
        shared
            .audit
            .record(&caller, "watch", vec![format!("Identity/{name}")], Err(why.clone()));
        return Err(ApiError::Unauthorized(why));
    }
    read(&shared, |store| {
        // (Under the store's lock, so the generation and the log match what is read.)
        let now = *shared.generation.borrow();
        // (A generation from another instance, or none, is not compared: the whole list is said.)
        if let (Some(1), Some(after), Some(theirs)) = (options.delta, options.after, options.instance)
            && theirs == own
        {
            let log = shared.moves.lock().expect("a handler panicked holding the change log");
            if let Some(moved) = log.since(after, now)
                && let Some((changed, deleted)) = delta_of(store, &caller, kind, &moved)
            {
                return Ok(serde_json::json!({
                    "generation": now,
                    "instance": own,
                    "delta": true,
                    "resources": changed,
                    "deleted": deleted,
                }));
            }
        }
        Ok(serde_json::json!({
            "generation": now,
            "instance": own,
            // (What it may see is asked again here: the wait may have been long.)
            "resources": seen(store, &caller, Verb::Watch, kind)
                .map(|resource| shown(store, resource))
                .collect::<Vec<_>>(),
        }))
    })
}

/// What a `watch` delta holds for `moved` (the keys changed since): the changed resources of
/// `kind` that `caller` may watch, and the keys of those it may watch that are gone. `None` where
/// what a caller may see may have changed (a Role, a RoleBinding or an Identity moved; or a Cluster, which
/// says the admin's keys of the others too, [`shown`]): then the
/// whole list is the answer.
fn delta_of<'a>(
    store: &'a Store,
    caller: &Caller,
    kind: Option<&str>,
    moved: &std::collections::BTreeSet<&str>,
) -> Option<(Vec<std::borrow::Cow<'a, Resource>>, Vec<String>)> {
    if moved.iter().any(|key| {
        matches!(
            key.split('/').next(),
            Some("Role" | "RoleBinding" | "Identity" | "Cluster")
        )
    }) {
        return None;
    }
    let grants = Grants::of(caller, store);
    let (mut changed, mut deleted) = (Vec::new(), Vec::new());
    for key in moved {
        // (A key is `Kind/namespace/name`, or `Kind/name` where nothing is namespaced.)
        let parts: Vec<&str> = key.split('/').collect();
        let (of, namespace, name) = match parts[..] {
            [of, namespace, name] => (of, Some(namespace), name),
            [of, name] => (of, None, name),
            _ => continue,
        };
        if kind.is_some_and(|wanted| wanted != of) {
            continue;
        }
        match store.get(key) {
            Some(resource) => {
                let (namespace, name) = (resource.metadata.namespace.as_deref(), resource.metadata.name.as_str());
                if grants.may(&Verb::Watch, &resource.kind, namespace, Some(name)) {
                    changed.push(shown(store, resource));
                }
            }
            None => {
                if grants.may(&Verb::Watch, of, namespace, Some(name)) {
                    deleted.push(key.to_string());
                }
            }
        }
    }
    Some((changed, deleted))
}

/// Asking for a backup exercises the same rights as applying it. The
/// requesting CLI also needs to read the result.
fn backup_rights(key: &str) -> Vec<Right> {
    let mut rights = reached(&[place_of(key)]);
    rights.push(right_of(Verb::Apply, key));
    rights.push(right_of(Verb::Get, key));
    rights
}

async fn backup_now(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path((namespace, name)): Path<(String, String)>,
) -> Reply<serde_json::Value> {
    let key = format!("Backup/{namespace}/{name}");
    allowed(&shared, &caller, |_| backup_rights(&key))?;
    let Json(asked) = read(&shared, |store| {
        let backup = store.get(&key).ok_or_else(|| Error::NotFound(key.clone()))?;
        let now = kith_api::store::now();
        let Some(status) = &backup.status else {
            return Ok(now);
        };
        let last = status["backups"]
            .as_array()
            .and_then(|b| b.last())
            .and_then(|b| b["at"].as_u64());
        let tried = last.max(status["tried"].as_u64()).unwrap_or_default();
        // Share a pending request, but never acknowledge a previous copy
        // or failure just because it occurred in this same second.
        Ok(status["asked"]
            .as_u64()
            .filter(|asked| *asked > tried)
            .unwrap_or_else(|| now.max(tried.saturating_add(1))))
    })?;
    let fields = serde_json::Map::from_iter([("asked".to_string(), asked.into())]);
    let statuses = vec![(key.clone(), fields)];
    change(&shared, &caller, "backup", vec![key], Command::Patch { statuses }).await?;
    Ok(Json(serde_json::json!({"asked":asked})))
}

async fn get_one(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path(key): Path<String>,
) -> Reply<Resource> {
    permit_key(&shared, &caller, Verb::Get, &key)?;
    read(&shared, |store| match store.get(&key) {
        Some(resource) => Ok(shown(store, resource).into_owned()),
        None => Err(Error::NotFound(key)),
    })
}

#[derive(Deserialize)]
struct DeleteOptions {
    /// Without a Release's delete hooks ([`Command::DeleteNow`]). Nothing for any other kind.
    #[serde(default)]
    now: bool,
}

async fn delete(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path(key): Path<String>,
    uri: Uri,
) -> Reply<Resource> {
    removed(&shared, &caller, key, &uri).await.map(Json)
}

/// The command that deletes `key`, decided by the store alone (the entry is decided at apply with
/// the store at its index, so a signed request derives the same command: `access_sign::derived`).
/// A Volume at format 6 is a `DeleteVolume`, refused while a user mounts it; below format 6, or any
/// other kind, a plain `Delete`. kithd's own deletes (prune, a claim that is gone, a controller's
/// cleanup) stay plain `Delete`s, as before format 6: see the notes of K-22.
///
/// From format 8 the query of `uri` is read ([`DeleteOptions`]): a Release with `?now=true` is a
/// `DeleteNow`, and a query that cannot be read is refused. Below it the query is not looked at, not even
/// to refuse it: a member on a build from before does not, and takes the entry (no delete hook runs there).
pub(crate) fn delete_command(store: &Store, key: String, uri: &Uri) -> Result<Command, String> {
    let at = |format| crate::own_writes::decided_at(store, format);
    let now = at(kith_store::HOOKS_FORMAT) && {
        let options = Query::<DeleteOptions>::try_from_uri(uri);
        options.map_err(|e| format!("{uri}: {}", e.body_text()))?.0.now
    };
    Ok(match key.starts_with("Volume/") && at(kith_store::GUARDED) {
        true => Command::DeleteVolume { key },
        false if now && key.starts_with("Release/") => Command::DeleteNow { key },
        false => Command::Delete { key },
    })
}

/// Delete the resource at `key` as `caller`, if it may: what `DELETE /v1/resources` does.
pub(crate) async fn deleted(shared: &Arc<Shared>, caller: &Caller, key: String) -> Result<Resource, ApiError> {
    removed(shared, caller, key, &Uri::default()).await
}

/// [`deleted`], and with `?now=true` in `uri` a Release without its delete hooks: audited as that.
async fn removed(shared: &Arc<Shared>, caller: &Caller, key: String, uri: &Uri) -> Result<Resource, ApiError> {
    permit_key(shared, caller, Verb::Delete, &key)?;
    if let Some(node) = key.strip_prefix("Node/") {
        let Json(()) = read(shared, |store| {
            access::control_stays(store, &[(node, None)]).map_err(Error::Invalid)
        })?;
    }
    let Json(command) = read(shared, |store| {
        delete_command(store, key.clone(), uri).map_err(Error::Invalid)
    })?;
    let what = match command {
        Command::DeleteNow { .. } => format!("{key} --now (without its delete hooks)"),
        _ => key,
    };
    match change(shared, caller, "delete", vec![what], command).await? {
        Done::Deleted(resource) => Ok(*resource),
        _ => Err(odd()),
    }
}

async fn history(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path(key): Path<String>,
) -> Reply<Vec<Revision>> {
    permit_key(&shared, &caller, Verb::Get, &key)?;
    read(&shared, |store| store.history(&key).map(<[Revision]>::to_vec))
}

#[derive(Deserialize)]
struct RollbackOptions {
    to: u64,
    /// The revision of the head the caller read: the undo is refused as a conflict if it moved.
    #[serde(default)]
    base: Option<u64>,
}

async fn rollback(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path(key): Path<String>,
    Query(options): Query<RollbackOptions>,
) -> Reply<Change> {
    // (A signed rollback is derived from its `to` alone, so its signature cannot cover a base: the
    // signer sends the apply of that revision instead, which is signed as it is.)
    if options.base.is_some() && crate::access_sign::current().is_some() {
        let why = "a signed rollback names no base: send the apply of that revision (kith rollback --base)";
        return Err(ApiError::Store(Error::Invalid(why.into())));
    }
    rolled_back(&shared, &caller, key, options.to, options.base)
        .await
        .map(Json)
}

/// Going back to revision `to` of `key`, with every check the route makes: what applying that
/// revision takes, a NodeKey not rolled back, who acts for a writer, a Node's control staying.
/// (The Kubernetes API's `kubectl rollout undo` goes through here as well, with the `base` it
/// read the head at: an Apply of that revision over `base`, a conflict if the head moved.)
pub(crate) async fn rolled_back(
    shared: &Arc<Shared>,
    caller: &Caller,
    key: String,
    to: u64,
    base: Option<u64>,
) -> Result<Change, ApiError> {
    allowed(shared, caller, |store| back_takes(store, &key, to))?;
    let at = kith_api::store::now();
    // (A NodeKey keeps no earlier version, and one control node may still hold some a
    // store from before that kept, where another has cut them: a rollback would differ.)
    if key.starts_with("NodeKey/") {
        let why = "a NodeKey is not rolled back: `kith node lock`, `unlock`, `seal` and `wipe` change it";
        return Err(ApiError::Store(Error::Invalid(why.into())));
    }
    // Going back to a revision of what is acted on for its writer (a Release, a Source, a
    // KindDefinition, a Package) is applying it: as whoever goes back.
    // And so is going back from a head that was read (`base`): the Apply says which revision it
    // is laid over, and every build's store refuses it as a conflict if the head moved since;
    // a Rollback entry names no revision, so it cannot say that (and a new field on it is one
    // an old build would not know).
    if base.is_some() || writer_key(&key) {
        let Json(was) = read(shared, |store| {
            let history = store.history(&key)?;
            let was = history.iter().find(|was| was.resource.metadata.revision == Some(to));
            let mut was = was
                .ok_or_else(|| Error::NotFound(format!("{key} revision {to}")))?
                .resource
                .clone();
            was.metadata.revision = base;
            Ok(was)
        })?;
        let what = vec![format!("{key} to revision {to}")];
        let mut changes = applied_as(shared, caller, vec![was], "rollback", what).await?;
        return changes.pop().ok_or_else(odd);
    }
    if let Some(node) = key.strip_prefix("Node/") {
        let Json(()) = read(shared, |store| {
            let was = store
                .history(&key)?
                .iter()
                .find(|was| was.resource.metadata.revision == Some(to));
            let after = was.map(|was| (node, Some(&was.resource.spec)));
            access::control_stays(store, after.as_slice()).map_err(Error::Invalid)
        })?;
    }
    let what = vec![format!("{key} to revision {to}")];
    match change(shared, caller, "rollback", what, Command::Rollback { key, to, at }).await? {
        Done::Changes(mut changes) if changes.len() == 1 => Ok(changes.remove(0)),
        _ => Err(odd()),
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct LogOptions {
    /// A container or exec unit of the template; the first one when left out.
    pub unit: Option<String>,
    #[serde(default)]
    pub replica: u32,
    #[serde(default)]
    pub stderr: bool,
    #[serde(default)]
    pub previous: bool,
    pub offset: Option<u64>,
    pub tail: Option<u64>,
    /// Asked by another node: answer from this node's files, or not at all.
    #[serde(default)]
    pub here: bool,
}

/// Most bytes of output in one reply.
const LOG_CHUNK: u64 = 256 << 10;

async fn logs(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path(key): Path<String>,
    Query(options): Query<LogOptions>,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
) -> Reply<serde_json::Value> {
    // What a unit wrote is read by who may read the resource that runs it.
    permit_key(&shared, &caller, Verb::Get, &key)?;
    let there = headers.get(crate::access_sign::THERE).map(|header| {
        let path = uri.path_and_query().map_or(uri.path(), |path| path.as_str());
        (header.to_str().unwrap_or_default(), kith_api::logs_there(path))
    });
    output_there(&shared, &caller, &key, &options, there).await
}

/// Which of `ids` has the log file of `logs` written to last, on either stream; none when none has a file.
fn last_written(logs: &std::path::Path, ids: [String; 2]) -> Option<String> {
    let at = |id: &String| {
        let file = |stream| std::fs::metadata(logs.join(format!("{id}.{stream}"))).and_then(|file| file.modified());
        [file("out"), file("err")].into_iter().flatten().max()
    };
    let written = ids.into_iter().filter_map(|id| at(&id).map(|at| (at, id)));
    written.max().map(|(_, id)| id)
}

/// A chunk of what a unit of the resource at `key` wrote, from whichever node it runs on.
/// (Whether `caller` may read it is asked before, and by the other node of the one it is passed to.)
pub(crate) async fn output(
    shared: &Arc<Shared>,
    caller: &Caller,
    key: &str,
    options: &LogOptions,
) -> Reply<serde_json::Value> {
    output_there(shared, caller, key, options, None).await
}

/// [`output`], where another node has it asked for with `there` under `spec.signing: required`: the
/// signature the caller made for that node, and the path it is over.
async fn output_there(
    shared: &Arc<Shared>,
    caller: &Caller,
    key: &str,
    options: &LogOptions,
    there: Option<(&str, String)>,
) -> Reply<serde_json::Value> {
    let signed = there.filter(|_| crate::access_sign::requires(shared));
    // A replica that runs on another node: its output is there.
    let elsewhere = shared.cluster.as_ref().filter(|_| !options.here).and_then(|cluster| {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let status = state.store.get(key)?.status.as_ref()?;
        // (A Job is run by one node, all of its runs.)
        let replica = if key.starts_with("Job/") { 0 } else { options.replica };
        let node = status["nodes"][replica.to_string()].as_str()?;
        let there = crate::view::Upstream::of(state.store.get(&format!("Node/{node}"))?);
        let there = there.filter(|_| node != cluster.me.name)?;
        let address = &there.address;
        // (Whatever the caller said of `here`, the other node is asked for its own.)
        let mut query = format!(
            "replica={}&stderr={}&previous={}&here=true",
            options.replica, options.stderr, options.previous
        );
        for (name, value) in [("offset", options.offset), ("tail", options.tail)] {
            query.extend(value.map(|value| format!("&{name}={value}")));
        }
        let mut url = reqwest::Url::parse(&format!("https://{address}/v1/logs/{key}?{query}")).ok()?;
        if let Some(unit) = &options.unit {
            url.query_pairs_mut().append_pair("unit", unit);
        }
        Some((node.to_string(), there, url))
    });
    if let (Some((node, there, url)), Some(cluster)) = (elsewhere, &shared.cluster) {
        let failed = |e: reqwest::Error| {
            let e = crate::cluster::why(&e);
            ApiError::Store(Error::Io(format!("asking node {node} for the output: {e}")))
        };
        // (That node, and no other at its address: the output of a unit may hold secrets.)
        let client = cluster.to(&there).map_err(|e| ApiError::Store(Error::Io(e)))?;
        let call = match &signed {
            Some((header, path)) => {
                let call = client.get(format!("https://{}{path}", there.address));
                crate::access_sign::pass_on_there(shared, caller, call, (&node, key), path, header)
                    .map_err(ApiError::Refused)?
            }
            None => crate::access_sign::pass_on(client.get(url)).header(crate::access::FOR, caller.to_string()),
        };
        let asked = call.timeout(std::time::Duration::from_secs(10)).send().await;
        let answer = passed_on_answer(asked, &format!("{key} replica {}", options.replica), &node).await?;
        return answer.json().await.map(Json).map_err(failed);
    }
    // `more` is read before the file: when it says the unit is done, the file is complete.
    let Json((id, more)) = read(shared, |store| {
        let resource = store.get(key).ok_or(Error::NotFound(key.to_string()))?;
        let (unit, replica) = (options.unit.as_deref(), options.replica);
        crate::controller::log_of(resource, unit, replica).or_else(|refused| {
            // (A stopped Workload has no replica, and its last one's output is still here to read. Only
            // where it is here: an empty answer for another node's would say it wrote nothing.)
            let ids = crate::controller::stopped_log_of(resource, unit, replica);
            let last = ids.and_then(|ids| last_written(&shared.logs, ids));
            last.map(|id| (id, false)).ok_or(refused)
        })
    })?;
    let stream = if options.stderr { "err" } else { "out" };
    let old = if options.previous { ".1" } else { "" };
    let path = shared.logs.join(format!("{id}.{stream}{old}"));
    // ponytail: read on the async thread; a chunk is small and local. Move to spawn_blocking if logs land on slow disks.
    let (data, next) = log_chunk(&path, options.offset, options.tail)
        .map_err(|e| ApiError::Store(Error::Io(format!("reading {}: {e}", path.display()))))?;
    Ok(Json(
        serde_json::json!({ "data": data, "next": next, "more": more && !options.previous }),
    ))
}

#[derive(Deserialize)]
struct MigrateOptions {
    replica: u32,
    to: String,
}

/// Asks for replica `replica` of the Workload at `key` to move to node `to` (a VM, live: T-1135). The
/// record goes in the Workload's status, and the scheduler keeps the replica where it is until the
/// stream is done. Asked of the leader only: its store is the one the scheduler writes.
async fn migrate(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path(key): Path<String>,
    Query(options): Query<MigrateOptions>,
) -> Reply<serde_json::Value> {
    permit_key(&shared, &caller, Verb::Apply, &key)?;
    // One ask at a time: the refusal is read and the record written under this, so two asks cannot both pass it.
    static ASKS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _asking = ASKS.lock().await;
    let metrics = shared.raft.metrics().borrow().clone();
    if metrics.current_leader != Some(metrics.id) {
        return Err(ApiError::Store(Error::Conflict(
            "a migration is asked of the leader node".into(),
        )));
    }
    let records = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        // The fit as the scheduler reads it now: what is bound to or coming to the destination is not free.
        let seen = crate::sched::seen_at(&shared, std::time::Instant::now());
        let fit = crate::sched::decide(&state.store, &seen, shared.lost_after, None);
        let known = |name: &str| {
            fit.nodes
                .iter()
                .any(|node| node.name == name && node.lost_for.is_none())
        };
        crate::vm_migrate::refusal(&state.store, &key, options.replica, &options.to, &known, &fit)
            .map_err(ApiError::Store)?;
        let status = state.store.get(&key).and_then(|resource| resource.status.clone());
        let spec = state
            .store
            .get(&key)
            .map_or(serde_json::Value::Null, |resource| resource.spec.clone());
        let mut records = status
            .as_ref()
            .and_then(|status| status[crate::vm_migrate::RECORDS].as_object().cloned())
            .unwrap_or_default();
        records.insert(
            options.replica.to_string(),
            crate::vm_migrate::asked(&options.to, &spec, crate::vm_migrate::now_secs()),
        );
        records
    };
    let mut fields = serde_json::Map::new();
    fields.insert(crate::vm_migrate::RECORDS.into(), serde_json::Value::Object(records));
    let write = kith_store::Command::Patch {
        statuses: vec![(key.clone(), fields)],
    };
    change(&shared, &caller, "migrate", vec![key.clone()], write).await?;
    Ok(Json(
        serde_json::json!({ "migrating": key, "replica": options.replica, "to": options.to }),
    ))
}

#[derive(Deserialize)]
struct RestartOptions {
    replica: u32,
    #[serde(default)]
    here: bool,
}

async fn restart(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Path(key): Path<String>,
    Query(options): Query<RestartOptions>,
) -> Reply<serde_json::Value> {
    restart_replica(&shared, &caller, &key, options.replica, options.here).await
}

/// Restarts replica `replica` of the Workload at `key`: the node it runs on stops it, and the
/// controller starts it again with its name and number. Asked of the node that runs it; asked of
/// another, it is passed on there (`here`, which is what a passed-on request says).
pub(crate) async fn restart_replica(
    shared: &Arc<Shared>,
    caller: &Caller,
    key: &str,
    replica: u32,
    here: bool,
) -> Reply<serde_json::Value> {
    // Who may apply the Workload may restart its replicas: get alone reads them (see `logs`).
    permit_key(shared, caller, Verb::Apply, key)?;
    if !key.starts_with("Workload/") {
        return Err(ApiError::Refused(format!(
            "{key}: only a Workload's replicas are restarted"
        )));
    }
    let me = shared
        .cluster
        .as_ref()
        .map(|cluster| cluster.me.name.clone())
        .unwrap_or_default();
    let (node, there) = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let resource = state
            .store
            .get(key)
            .ok_or_else(|| ApiError::Store(Error::NotFound(key.to_string())))?;
        let named = resource
            .status
            .as_ref()
            .and_then(|status| status["nodes"][replica.to_string()].as_str());
        // (Only a replica with a unit can be restarted: with none, the restart would be queued and
        // answered as done while nothing stops. The unit is the one on the node that runs the replica,
        // where `status.nodes` names it; a unit that names no node (an older kithd's) is taken as it is.
        // `status.nodes` may be absent on a daemon with no cluster, where "" is both its name and a
        // replica's missing node, so it cannot say this.)
        let runs = resource
            .status
            .as_ref()
            .and_then(|status| status["containers"].as_array())
            .is_some_and(|units| {
                units.iter().any(|unit| {
                    unit["replica"] == replica
                        && named.is_none_or(|node| unit["node"].as_str().is_none_or(|on| on == node))
                })
            });
        if !runs {
            return Err(ApiError::Store(Error::NotFound(format!("{key} replica {replica}"))));
        }
        let node = named.unwrap_or_default().to_string();
        let there = state
            .store
            .get(&format!("Node/{node}"))
            .and_then(crate::view::Upstream::of);
        (node, there)
    };
    if node == me {
        shared
            .restarts
            .lock()
            .expect("a handler panicked holding the restarts")
            .insert((key.to_string(), replica));
        shared.changed.notify_one();
        return Ok(Json(
            serde_json::json!({ "restarting": key, "replica": replica, "node": node }),
        ));
    }
    // (Passed on once: the node it is passed to is the one that runs it, or it is refused.)
    let cluster = match shared.cluster.as_ref() {
        Some(cluster) if !here => cluster,
        _ => {
            return Err(ApiError::Refused(format!(
                "{key} replica {replica} does not run on this node"
            )));
        }
    };
    let there = there
        .ok_or_else(|| ApiError::Refused(format!("{key} replica {replica} runs on {node}, which is not known")))?;
    let client = cluster.to(&there).map_err(|e| ApiError::Store(Error::Io(e)))?;
    let url = reqwest::Url::parse(&format!(
        "https://{}/v1/restart/{key}?replica={replica}&here=true",
        there.address
    ))
    .map_err(|e| ApiError::Store(Error::Io(e.to_string())))?;
    let asked = crate::access_sign::pass_on(client.post(url))
        .header(crate::access::FOR, caller.to_string())
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await;
    let failed = |e: reqwest::Error| {
        let e = crate::cluster::why(&e);
        ApiError::Store(Error::Io(format!("asking node {node} to restart the replica: {e}")))
    };
    let answer = passed_on_answer(asked, &format!("{key} replica {replica}"), &node).await?;
    answer.json().await.map(Json).map_err(failed)
}

/// What a node says to a request passed on to it: its answer, or its refusal. A 404 is the
/// other node's word that the thing is not there (`what`), and stays a not found here; a 403 is a refusal
/// here too, in that node's words; any other refusal, or no answer, is an I/O error that names the node.
async fn passed_on_answer(
    asked: Result<reqwest::Response, reqwest::Error>,
    what: &str,
    node: &str,
) -> Result<reqwest::Response, ApiError> {
    match asked {
        Ok(answer) if answer.status() == reqwest::StatusCode::NOT_FOUND => {
            Err(ApiError::Store(Error::NotFound(what.to_string())))
        }
        Ok(answer) if answer.status() == reqwest::StatusCode::FORBIDDEN => {
            let said: serde_json::Value = answer.json().await.unwrap_or_default();
            let why = said["error"].as_str().unwrap_or("it refused without saying why");
            // (`kith` knows by these words that the other node refused, and signs for it: its `refused_there`.)
            Err(ApiError::Refused(format!("asking node {node}: 403 Forbidden: {why}")))
        }
        asked => asked.and_then(reqwest::Response::error_for_status).map_err(|e| {
            let e = crate::cluster::why(&e);
            ApiError::Store(Error::Io(format!("asking node {node}: {e}")))
        }),
    }
}

#[derive(Deserialize)]
struct AuditOptions {
    tail: Option<u64>,
}

/// The last entries of this node's audit log (100, or `tail`), oldest first.
async fn audit(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Query(options): Query<AuditOptions>,
) -> Reply<Vec<serde_json::Value>> {
    permit(&shared, &caller, Verb::Get, |_| {
        vec![(kith_api::kinds::AUDIT.into(), None)]
    })?;
    let lines = options.tail.unwrap_or(100);
    let files = shared
        .audit
        .open_tail()
        .map_err(|e| ApiError::Store(Error::Io(format!("reading the audit log: {e}"))))?;
    // (Read off this thread: a log is read whole, and the requests that come meanwhile are not held up.)
    let entries = tokio::task::spawn_blocking(move || files.read(lines))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
    entries
        .map(Json)
        .map_err(|e| ApiError::Store(Error::Io(format!("reading the audit log: {e}"))))
}

/// Up to [`LOG_CHUNK`] bytes of a log file as text, and the offset just after them.
pub(crate) fn log_chunk(
    path: &std::path::Path,
    offset: Option<u64>,
    tail: Option<u64>,
) -> std::io::Result<(String, u64)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        // Nothing written yet (or nothing was moved aside).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((String::new(), 0)),
        Err(e) => return Err(e),
    };
    let len = file.metadata()?.len();
    let start = match (offset, tail) {
        // Past the end: the file was moved aside since, and a new one began.
        (Some(offset), _) => {
            if offset <= len {
                offset
            } else {
                0
            }
        }
        (None, Some(lines)) => {
            // ponytail: looks at the last megabyte only; longer tails start there.
            let from = len.saturating_sub(1 << 20);
            let mut end = Vec::new();
            file.seek(SeekFrom::Start(from))?;
            file.read_to_end(&mut end)?;
            // The newline that ends the last line does not start another.
            let body = end.strip_suffix(b"\n").unwrap_or(&end);
            let newlines = body.iter().rposition(|b| *b == b'\n');
            let mut cut = newlines.map(|at| at + 1).filter(|_| lines > 0);
            // Never more turns than there are lines: `tail` is whatever the caller sent.
            for _ in 1..lines.min(body.len() as u64 + 1) {
                if cut.is_none() {
                    break;
                }
                cut = cut.and_then(|at| body[..at - 1].iter().rposition(|b| *b == b'\n').map(|at| at + 1));
            }
            match (lines, cut) {
                (0, _) => len,
                (_, Some(at)) => from + at as u64,
                (_, None) => from,
            }
        }
        (None, None) => 0,
    };
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(start))?;
    file.take(LOG_CHUNK).read_to_end(&mut bytes)?;
    // Never cut a character in half: what is incomplete at the end comes with the next chunk.
    if let Err(e) = std::str::from_utf8(&bytes)
        && e.error_len().is_none()
    {
        bytes.truncate(e.valid_up_to());
    }
    let next = start + bytes.len() as u64;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::Subject;
    use rustls::pki_types::pem::PemObject;
    use std::time::Duration;

    #[tokio::test]
    async fn the_date_header_is_made_per_response() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::UNIX_EPOCH;

        let seconds = Arc::new(AtomicU64::new(0));
        let clock = seconds.clone();
        let app = with_date(
            Router::new().route("/", get(|| async { StatusCode::NO_CONTENT })),
            move || UNIX_EPOCH + Duration::from_secs(clock.load(Ordering::Relaxed)),
        );
        let socket = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = socket.local_addr().unwrap();
        let serving = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        // Step backwards two hours, then advance one second. Date must follow on errors too.
        for (path, stamp, status) in [
            ("/", 1_700_007_200, 204),
            ("/missing", 1_700_000_000, 404),
            ("/", 1_700_000_001, 204),
        ] {
            seconds.store(stamp, Ordering::Relaxed);
            let reply = client.get(format!("http://{address}{path}")).send().await.unwrap();
            assert_eq!(reply.status(), status);
            let dates = reply.headers().get_all(axum::http::header::DATE);
            assert_eq!(dates.iter().count(), 1);
            let date = dates.iter().next().unwrap().to_str().unwrap();
            assert_eq!(
                httpdate::parse_http_date(date).unwrap(),
                UNIX_EPOCH + Duration::from_secs(stamp)
            );
        }
        serving.abort();
    }

    /// What a resource reaches into besides itself, which whoever writes it must be allowed too.
    fn reach(shared: &Shared, caller: &Caller, resources: &[Resource]) -> Result<(), ApiError> {
        allowed(shared, caller, |store| beyond(store, resources))
    }

    /// Writing a Share or a Backup takes more than leave to write that kind: a Share gives
    /// a Volume away (leave to write it), a Backup reads a Volume and a Secret.
    #[tokio::test]
    async fn a_share_or_a_backup_reaches_no_further_than_its_writer_may() {
        let dir = crate::scratch::Scratch::new("kithd-reach");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let roles = "
apiVersion: kith.dev/v1
kind: Role
metadata: {name: sharer}
spec:
  rules:
    - {kinds: [Share, Backup], verbs: [apply]}
    - {kinds: [Volume], verbs: [get]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: bob-sharer}
spec: {role: sharer, subjects: [bob]}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: bob}
spec: {}
";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(roles).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let one = |text: &str| -> Vec<Resource> {
            let read = kith_api::Resource::from_source(text).unwrap();
            read.into_iter().map(Result::unwrap).collect()
        };
        let share = one("apiVersion: kith.dev/v1\nkind: Share\nmetadata: {name: s}\nspec: {volume: v, users: [bob]}\n");
        let backup = one("apiVersion: kith.dev/v1\nkind: Backup\nmetadata: {name: b}\nspec: {volume: v, every: 1d}\n");
        let bob = Caller::Identity("bob".into());
        assert!(reach(&shared, &bob, &share).is_err(), "bob may not write Volumes");
        assert!(reach(&shared, &bob, &backup).is_err(), "bob may not read Secrets");
        // A Repository that names a Secret for its login reads it as its writer may: leave to get it.
        let repo = |more: &str| {
            let head = "apiVersion: kith.dev/v1\nkind: Repository\nmetadata: {name: r}\n";
            one(&format!("{head}spec: {{url: 'oci://127.0.0.1:1/kith'{more}}}\n"))
        };
        let login = ", credentials: {namespace: default, secret: s}";
        assert!(reach(&shared, &bob, &repo("")).is_ok());
        assert!(reach(&shared, &bob, &repo(login)).is_err(), "bob may not read Secrets");
        assert!(reach(&shared, &Caller::Admin, &repo(login)).is_ok());
        // And a Source's, for a private repository or registry (T-0055).
        let source = |more: &str| {
            let head = "apiVersion: kith.dev/v1\nkind: Source\nmetadata: {name: r}\n";
            one(&format!(
                "{head}spec: {{git: {{url: 'https://git.example/r'}}{more}}}\n"
            ))
        };
        assert!(reach(&shared, &bob, &source("")).is_ok());
        assert!(
            reach(&shared, &bob, &source(login)).is_err(),
            "bob may not read Secrets"
        );
        assert!(reach(&shared, &Caller::Admin, &source(login)).is_ok());
        assert!(reach(&shared, &Caller::Admin, &share).is_ok());
        assert!(reach(&shared, &Caller::Admin, &backup).is_ok());
        shared.store.lock().unwrap().store.apply(backup[0].clone()).unwrap();
        let ask = |who| {
            backup_now(
                State(shared.clone()),
                Extension(who),
                Path(("default".into(), "b".into())),
            )
        };
        assert!(ask(bob.clone()).await.is_err());
        let key = "Backup/default/b";
        assert!(shared.store.lock().unwrap().store.get(key).unwrap().status.is_none());
        let answer = ask(Caller::Admin).await.ok().expect("admin may request a backup").0;
        let asked = answer["asked"].as_u64().unwrap();
        assert!(asked > 0);
        assert_eq!(
            ask(Caller::Admin).await.ok().expect("admin may request a backup").0["asked"],
            asked
        );
        {
            let state = shared.store.lock().unwrap();
            assert_eq!(state.store.get(key).unwrap().status.as_ref().unwrap()["asked"], asked);
            let other = Command::Patch {
                statuses: vec![(
                    key.to_string(),
                    serde_json::Map::from_iter([("backups".into(), serde_json::json!([]))]),
                )],
            };
            assert!(refused(&state.store, &Caller::Admin, &other).is_some());
        }
        // An Image gives a Volume's files to every process of every node: leave to read it.
        let image = one("apiVersion: kith.dev/v1\nkind: Image\nmetadata: {name: i}\nspec: {volume: v}\n");
        assert!(reach(&shared, &bob, &image).is_ok(), "bob may read Volumes");
        assert!(reach(&shared, &Caller::Identity("eve".into()), &image).is_err());
        // A CronJob is the Jobs made of it, and a claim that asks for a volume is that Volume.
        let cron = "apiVersion: kith.dev/v1\nkind: CronJob\nmetadata: {name: c}\nspec: {schedule: '* * * * *', job: {template: {exec: [{name: a, command: ['true']}]}}}\n";
        assert!(reach(&shared, &bob, &one(cron)).is_err(), "bob may not write Jobs");
        assert!(reach(&shared, &Caller::Admin, &one(cron)).is_ok());
        let claim = |more: &str| {
            one(&format!(
                "apiVersion: kith.dev/v1\nkind: VolumeClaim\nmetadata: {{name: k}}\nspec: {{size: 1Gi{more}}}\n"
            ))
        };
        assert!(reach(&shared, &bob, &claim("")).is_ok());
        assert!(
            reach(&shared, &bob, &claim(", provision: true")).is_err(),
            "bob may not write Volumes"
        );
        // Going back to a revision of one is writing it (one not there: by its kind alone).
        let back = |key: &str| allowed(&shared, &bob, |store| back_takes(store, key, 1));
        assert!(back("Share/default/s").is_err(), "bob may not write Volumes");
        assert!(back("Backup/default/b").is_err(), "bob may not read Secrets");
    }

    /// Going back to a revision takes what applying that revision would: a claim that
    /// provisioned asks for its Volume again, at the API and where the leader decides.
    #[tokio::test]
    async fn rollback_takes_what_applying_the_revision_would() {
        let dir = crate::scratch::Scratch::new("kithd-back");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let all = "
apiVersion: kith.dev/v1
kind: Role
metadata: {name: claimer}
spec: {rules: [{kinds: [VolumeClaim], verbs: [apply]}]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: carol-claimer}
spec: {role: claimer, subjects: [carol]}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: carol}
spec: {}
---
apiVersion: kith.dev/v1
kind: VolumeClaim
metadata: {name: k}
spec: {size: 1Gi, provision: true}
---
apiVersion: kith.dev/v1
kind: VolumeClaim
metadata: {name: k}
spec: {size: 1Gi}
";
        let key = "VolumeClaim/default/k";
        let (provisioned, plain) = {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(all).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            let history = state.store.history(key).unwrap();
            let of = |provision: bool| {
                let was = history
                    .iter()
                    .find(|was| (was.resource.spec["provision"] == true) == provision);
                was.unwrap().resource.metadata.revision.unwrap()
            };
            (of(true), of(false))
        };
        let carol = Caller::Identity("carol".into());
        let back = |caller: &Caller, to: u64| allowed(&shared, caller, |store| back_takes(store, key, to));
        assert!(back(&carol, provisioned).is_err(), "carol may not write Volumes");
        assert!(back(&carol, plain).is_ok());
        assert!(back(&Caller::Admin, provisioned).is_ok());
        // And the leader, as it puts the write in the log.
        let state = shared.store.lock().unwrap();
        let command = |to: u64| Command::Rollback {
            key: key.into(),
            to,
            at: 0,
        };
        let said = refused(&state.store, &carol, &command(provisioned)).unwrap();
        assert!(said.contains("may not apply Volume in namespace default"), "{said}");
        assert_eq!(refused(&state.store, &carol, &command(plain)), None);
        drop(state);
    }

    /// A rollback that says the head it read (`base`) is an Apply of the old revision over it:
    /// a head that moved since is a conflict and nothing changes, one that did not goes back
    /// as the rollback does (the same resource, as a new revision).
    #[tokio::test]
    async fn rolled_back_with_a_base() {
        let dir = crate::scratch::Scratch::new("kithd-rollback-base");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let key = "ConfigMap/default/c";
        let put = |value: &str| {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: c}}\nspec: {{data: {{v: \"{value}\"}}}}\n"
            );
            kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap()
        };
        for value in ["1", "2", "3"] {
            applied(&shared, &Caller::Admin, vec![put(value)]).await.ok().unwrap();
        }
        let head = |shared: &Arc<Shared>| shared.store.lock().unwrap().store.get(key).cloned().unwrap();
        // Read at 3; a writer lands 4; the undo to 1 that was decided on 3 is refused.
        applied(&shared, &Caller::Admin, vec![put("4")]).await.ok().unwrap();
        let before = head(&shared);
        let no = rolled_back(&shared, &Caller::Admin, key.into(), 1, Some(3)).await;
        assert!(matches!(no, Err(ApiError::Store(Error::Conflict(_)))));
        assert_eq!(head(&shared), before, "a refused undo changes nothing");
        // Read at 4: it goes back as the store's rollback does, to a new revision 5.
        let done = rolled_back(&shared, &Caller::Admin, key.into(), 1, Some(4))
            .await
            .ok()
            .unwrap();
        let first = shared.store.lock().unwrap().store.history(key).unwrap()[0]
            .resource
            .clone();
        assert_eq!(done.after.metadata.revision, Some(5));
        assert_eq!(done.after.spec, first.spec);
        assert_eq!(head(&shared).metadata.revision, Some(5));
    }

    /// The fields that came with a format are refused until its mark, however they come in and with what
    /// to wait for: a member that is not updated refuses them at apply, and would keep another store.
    #[tokio::test]
    async fn new_fields_wait_for_every_node_to_be_updated() {
        let dir = crate::scratch::Scratch::new("kithd-new-fields");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        shared.write_at(Command::MarkDrain).await.unwrap();
        let read = |text: &str| vec![kith_api::Resource::from_source(text).unwrap().remove(0).unwrap()];
        let source = |more: &str| {
            let head = "apiVersion: kith.dev/v1\nkind: Source\nmetadata: { name: s }\n";
            read(&format!(
                "{head}spec: {{ git: {{ url: 'https://git.example/r', verifySignedCommits: true{more} }} }}\n"
            ))
        };
        let kind = |more: &str| {
            let head = "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: { name: g }\n";
            read(&format!(
                "{head}spec: {{ group: g.example.com, version: v1, kind: G, schema: {{ type: object }}{more} }}\n"
            ))
        };
        let login = "apiVersion: kith.dev/v1\nkind: Source\nmetadata: { name: s }\n\
                     spec: { git: { url: 'https://git.example/r' }, credentials: { namespace: a, secret: b } }\n";
        let machine = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: vm }\nspec: { template: { vms: \
                       [{ name: m, memory: 1Gi, disks: [{ path: /d.img }], ports: [{ port: 8022, guest: 22 }] }] } }\n";
        let new = [
            (read(machine), "spec.template.vms"),
            (source(", signers: [k]"), "spec.git.signers"),
            (read(login), "spec.credentials"),
            (kind(", statusSchema: { type: object }"), "spec.statusSchema"),
            (
                kind(", versions: [{ version: v2, schema: { type: object } }]"),
                "spec.versions",
            ),
        ];
        // (What was there before the format is taken all the while.)
        applied(&shared, &Caller::Admin, [source(""), kind("")].concat())
            .await
            .ok()
            .unwrap();
        for (resources, field) in &new {
            let dry = plan(&shared, &Caller::Admin, resources.clone()).await.map(drop);
            let done = applied(&shared, &Caller::Admin, resources.clone()).await.map(drop);
            for said in [dry, done] {
                let Err(ApiError::Store(Error::Invalid(why))) = said else {
                    panic!("{field} was taken in format 10");
                };
                assert!(
                    why.contains(field) && why.contains("after every node is updated"),
                    "{why}"
                );
            }
        }
        shared.write_at(Command::MarkFields).await.unwrap();
        for (resources, field) in new {
            assert!(applied(&shared, &Caller::Admin, resources).await.is_ok(), "{field}");
        }
    }

    /// Below the guarded format a Delete of a Release with delete hooks removes it, as it did before
    /// the hooks: the hooks run once every node is updated.
    #[tokio::test]
    async fn deleting_a_release_below_the_guarded_format_removes_it() {
        let dir = std::env::temp_dir().join(format!("kithd-release-delete-{}", std::process::id()));
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let text = "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: mine, namespace: shop }\nspec: { package: { name: maps } }\n";
        let release = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        applied(&shared, &Caller::Admin, vec![release]).await.ok().unwrap();
        let key = "Release/shop/mine";
        let has_hooks = serde_json::json!({ "deleteJobs": [{ "kind": "Job" }] })
            .as_object()
            .unwrap()
            .clone();
        let statuses = vec![(key.to_string(), has_hooks)];
        shared.submit(Command::Patch { statuses }).await.ok().unwrap();
        assert!(kith_store::format_of(&shared.store.lock().unwrap().store) < kith_store::HOOKS_FORMAT);
        let gone = deleted(&shared, &Caller::Admin, key.into()).await.ok().unwrap();
        assert_eq!(
            gone.status.as_ref().map(|status| &status["deleteJobs"][0]["kind"]),
            Some(&serde_json::json!("Job"))
        );
        assert!(
            shared.store.lock().unwrap().store.get(key).is_none(),
            "removed, as before the hooks"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Below the guarded format a Delete removes a Release with delete hooks, with or without `--now`:
    /// the hooks run only once every node is updated, so `--now` is not an error there.
    #[tokio::test]
    async fn delete_now_below_the_guarded_format_removes_the_release() {
        let dir = std::env::temp_dir().join(format!("kithd-release-now-{}", std::process::id()));
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let text = "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: mine, namespace: shop }\nspec: { package: { name: maps } }\n";
        let key = "Release/shop/mine";
        let with_hooks = serde_json::json!({ "deleteJobs": [{ "kind": "Job" }] })
            .as_object()
            .unwrap()
            .clone();
        let release = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        applied(&shared, &Caller::Admin, vec![release]).await.ok().unwrap();
        let statuses = vec![(key.to_string(), with_hooks)];
        shared.submit(Command::Patch { statuses }).await.ok().unwrap();
        let now = "/v1/resources/Release/shop/mine?now=true".parse().unwrap();
        let _ = delete(State(shared.clone()), Extension(Caller::Admin), Path(key.into()), now)
            .await
            .ok()
            .unwrap();
        assert!(
            shared.store.lock().unwrap().store.get(key).is_none(),
            "removed below the guarded format"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// At format 8 the DELETE route marks a Release with delete hooks and keeps it, and with `?now=true`
    /// removes it in one entry that says so, in the log and in the audit log. Who may not delete it may
    /// not pass its hooks over.
    #[tokio::test]
    async fn delete_now_at_format_8_is_one_audited_command() {
        let dir = crate::scratch::Scratch::new("kithd-release-now-8");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        shared.submit(Command::MarkHooks).await.unwrap();
        let text = "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: mine, namespace: shop }\nspec: { package: { name: maps } }\n";
        let release = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        applied(&shared, &Caller::Admin, vec![release]).await.ok().unwrap();
        let key = "Release/shop/mine";
        let hooks = serde_json::json!({ "deleteJobs": [{ "kind": "Job" }] });
        let statuses = vec![(key.to_string(), hooks.as_object().unwrap().clone())];
        shared.submit(Command::Patch { statuses }).await.unwrap();
        let ask = |caller: Caller, now: bool| {
            let uri = format_args!("/{}", if now { "?now=true" } else { "" }).to_string();
            delete(
                State(shared.clone()),
                Extension(caller),
                Path(key.into()),
                uri.parse().unwrap(),
            )
        };
        let there = || shared.store.lock().unwrap().store.get(key).is_some();
        let Json(kept) = ask(Caller::Admin, false).await.ok().unwrap();
        assert!(crate::releases::deleting(&kept) && there());
        assert!(ask(Caller::Identity("eve".into()), true).await.is_err());
        assert!(there());
        assert!(ask(Caller::Admin, true).await.is_ok());
        assert!(!there());
        let entries = shared.audit.tail(10).unwrap();
        let said = |entry: &&serde_json::Value| {
            entry["verb"] == "delete"
                && entry["ok"] == true
                && entry["what"][0] == "Release/shop/mine --now (without its delete hooks)"
        };
        assert_eq!(entries.iter().filter(said).count(), 1, "{entries:?}");
    }

    /// A Release being deleted is not applied over: the apply is refused with what to do, and nothing
    /// changes; once it is gone, the same apply makes it again.
    #[tokio::test]
    async fn applying_a_release_being_deleted_is_refused() {
        let dir = std::env::temp_dir().join(format!("kithd-release-apply-{}", std::process::id()));
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let text = "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: mine, namespace: shop }\nspec: { package: { name: maps } }\n";
        let release = || kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        applied(&shared, &Caller::Admin, vec![release()]).await.ok().unwrap();
        let key = "Release/shop/mine";
        let fields = serde_json::json!({ "deleting": true }).as_object().unwrap().clone();
        shared
            .submit(Command::Patch {
                statuses: vec![(key.to_string(), fields)],
            })
            .await
            .ok()
            .unwrap();
        let refused = applied(&shared, &Caller::Admin, vec![release()]).await;
        let Err(ApiError::Store(Error::Invalid(why))) = refused else {
            panic!("a Release being deleted is not applied over");
        };
        assert!(why.contains("being deleted"), "{why}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A rollback that goes through the apply path (a base, or a Release, Source, KindDefinition
    /// or Package) is audited as the rollback it is, what it went back to and a refusal too; a
    /// plain apply is still audited as an apply (T-1726).
    #[tokio::test]
    async fn a_rollback_sent_as_an_apply_is_audited_as_a_rollback() {
        let dir = crate::scratch::Scratch::new("kithd-rollback-audit");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let key = "ConfigMap/default/c";
        let put = |value: &str| {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: c}}\nspec: {{data: {{v: \"{value}\"}}}}\n"
            );
            kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap()
        };
        for value in ["1", "2", "3", "4"] {
            applied(&shared, &Caller::Admin, vec![put(value)]).await.ok().unwrap();
        }
        let newest = |shared: &Arc<Shared>| shared.audit.tail(1).unwrap().remove(0);
        let to = format!("{key} to revision 1");
        // A base read at 3 with the head at 4: refused, and audited as the rollback refused.
        assert!(
            rolled_back(&shared, &Caller::Admin, key.into(), 1, Some(3))
                .await
                .is_err()
        );
        let refused = newest(&shared);
        assert_eq!(
            (refused["verb"].as_str(), refused["ok"].as_bool()),
            (Some("rollback"), Some(false))
        );
        assert_eq!(refused["what"], serde_json::json!([to.clone()]));
        // A current base goes back, and is audited as a rollback too.
        rolled_back(&shared, &Caller::Admin, key.into(), 1, Some(4))
            .await
            .ok()
            .unwrap();
        let done = newest(&shared);
        assert_eq!(
            (done["verb"].as_str(), done["ok"].as_bool()),
            (Some("rollback"), Some(true))
        );
        assert_eq!(done["what"], serde_json::json!([to]));
        // A plain apply is still an apply.
        applied(&shared, &Caller::Admin, vec![put("6")]).await.ok().unwrap();
        assert_eq!(newest(&shared)["verb"].as_str(), Some("apply"));
    }

    /// `POST /v1/rollback` with a `base` goes back only over the head it read: a head that
    /// moved is a conflict and nothing changes. A signed rollback names no base, since its
    /// signature cannot cover one (the signed derivation makes a plain rollback), so it is refused
    /// (T-1547).
    #[tokio::test]
    async fn a_rollback_with_a_base_is_guarded_and_refused_when_signed() {
        let dir = crate::scratch::Scratch::new("kithd-rollback-route-base");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let key = "ConfigMap/default/c";
        let put = |value: &str| {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: c}}\nspec: {{data: {{v: \"{value}\"}}}}\n"
            );
            kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap()
        };
        for value in ["1", "2", "3", "4"] {
            applied(&shared, &Caller::Admin, vec![put(value)]).await.ok().unwrap();
        }
        let head = |shared: &Arc<Shared>| shared.store.lock().unwrap().store.get(key).cloned().unwrap();
        let before = head(&shared);
        let via = |base: u64| {
            rollback(
                State(shared.clone()),
                Extension(Caller::Admin),
                Path(key.to_string()),
                Query(RollbackOptions {
                    to: 1,
                    base: Some(base),
                }),
            )
        };
        assert!(matches!(via(3).await, Err(ApiError::Store(Error::Conflict(_)))));
        assert_eq!(head(&shared), before, "a refused undo changes nothing");
        let Json(done) = via(4).await.ok().unwrap();
        assert_eq!(done.after.metadata.revision, Some(5));
        let signed = crate::access_sign::Signed {
            header: "signed".into(),
            who: Caller::Admin,
            relay: None,
        };
        let refused = crate::access_sign::within(Some(signed), via(5)).await;
        assert!(matches!(refused, Err(ApiError::Store(Error::Invalid(_)))));
        assert_eq!(
            head(&shared).metadata.revision,
            Some(5),
            "a signed rollback with a base changes nothing"
        );
    }

    /// A bare Pod whose name is a replica of a Workload is refused by the dry run and by the apply,
    /// and the apply's refusal is in the audit log as one (the hijack guard is asked on the apply path
    /// as it is on the dry run's).
    #[tokio::test]
    async fn a_hijack_refused_by_the_apply_path_is_in_the_audit_log() {
        let dir = crate::scratch::Scratch::new("kithd-hijack-audit");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let web = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {name: web, namespace: default}\n\
                   spec: {replicas: 1, template: {containers: [{name: c, image: i}]}}\n";
        let bare = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata:\n  name: web-0\n  namespace: default\n  \
                    annotations:\n    kith.dev/pod: 'true'\nspec: {replicas: 1, template: {containers: [{name: c, image: i}]}}\n";
        let one = |text: &str| kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
        applied(&shared, &Caller::Admin, vec![one(web)]).await.ok().unwrap();
        assert!(plan(&shared, &Caller::Admin, vec![one(bare)]).await.is_err());
        assert!(applied(&shared, &Caller::Admin, vec![one(bare)]).await.is_err());
        let newest = shared.audit.tail(1).unwrap().remove(0);
        assert_eq!(
            (newest["verb"].as_str(), newest["ok"].as_bool()),
            (Some("apply"), Some(false)),
            "{newest}"
        );
    }

    /// A dry run refuses what the apply refuses, with the same words: a Workload whose identity
    /// does not exist is refused by both (plan asked fewer checks than the apply does).
    #[tokio::test]
    async fn a_dry_run_refuses_what_the_apply_refuses_with_the_same_words() {
        let dir = crate::scratch::Scratch::new("kithd-dry-run-parity");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let text = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {name: w, namespace: default}\n\
                    spec: {identity: nobody, template: {containers: [{name: c, image: i}]}}\n";
        let resources = || {
            Resource::from_source(text)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect::<Vec<_>>()
        };
        let why = |result: Result<Vec<Change>, ApiError>| match result {
            Err(ApiError::Store(Error::Invalid(why))) => why,
            _ => panic!("a refusal is expected"),
        };
        let planned = why(plan(&shared, &Caller::Admin, resources()).await);
        let applied_ = why(applied(&shared, &Caller::Admin, resources()).await);
        assert_eq!(planned, applied_);
        assert!(planned.contains("nobody"), "{planned}");
    }

    /// A Role rule that lists `names` (the right to ConfigMaps called `canary`): apply, get,
    /// history, delete and going back reach that one and no other; list and watch show only it;
    /// and a refusal reads the same for a name that is there and one that is not (no oracle).
    #[tokio::test]
    async fn rule_names_list_and_oracle() {
        let dir = crate::scratch::Scratch::new("kithd-rule-names");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let one = |name: &str, kind: &str| {
            let text =
                format!("apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{name: {name}}}\nspec: {{data: {{}}}}\n");
            kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap()
        };
        let roles = "
apiVersion: kith.dev/v1
kind: Role
metadata: {name: canary-only}
spec: {rules: [{kinds: [ConfigMap], verbs: [apply, get, list, watch, delete], names: [canary]}]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: bot-canary-only}
spec: {role: canary-only, subjects: [bot]}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: bot}
spec: {}
";
        for resource in kith_api::Resource::from_source(roles).unwrap() {
            let resource = resource.unwrap();
            applied(&shared, &Caller::Admin, vec![resource]).await.ok().unwrap();
        }
        for name in ["canary", "stable"] {
            applied(&shared, &Caller::Admin, vec![one(name, "ConfigMap")])
                .await
                .ok()
                .unwrap();
        }
        let bot = Caller::Identity("bot".into());
        // What a refusal says, with the name taken out: it must not vary with what is stored.
        let said = |result: Result<(), ApiError>, name: &str| match result {
            Err(ApiError::Refused(why)) => Some(why.replace(name, "NAME")),
            _ => None,
        };

        // List and watch: the one it is named for, and nothing else (of the kind or another).
        let names = |verb: Verb| -> Vec<String> {
            let state = shared.store.lock().unwrap();
            let mut seen: Vec<String> = seen(&state.store, &bot, verb, None).map(Resource::key).collect();
            seen.sort();
            seen
        };
        assert_eq!(names(Verb::List), ["ConfigMap/default/canary"]);
        assert_eq!(names(Verb::Watch), ["ConfigMap/default/canary"]);
        assert!(sight(&shared, &bot, Verb::List, Some("ConfigMap")).is_ok());
        assert!(sight(&shared, &bot, Verb::List, Some("Secret")).is_err());

        // Get and history: the same refusal for a name that is stored and one that is not.
        for verb in [Verb::Get, Verb::Delete] {
            let ask = |name: &str| permit_key(&shared, &bot, verb.clone(), &format!("ConfigMap/default/{name}"));
            assert!(ask("canary").is_ok());
            let here = said(ask("stable"), "stable").expect("a name left out is refused");
            let gone = said(ask("ghost"), "ghost").expect("a name left out is refused");
            assert_eq!(
                here, gone,
                "the refusal does not tell a stored name from one that is not"
            );
            // Another kind, another namespace, a key of no name, a wildcard.
            assert!(permit_key(&shared, &bot, verb.clone(), "Secret/default/canary").is_err());
            assert!(
                permit_key(&shared, &bot, verb.clone(), "ConfigMap/canary").is_ok(),
                "a key of one part names it"
            );
            assert!(permit_key(&shared, &bot, verb.clone(), "ConfigMap/default/*").is_err());
            assert!(permit_key(&shared, &bot, verb.clone(), "ConfigMap/default/canary/more").is_err());
        }

        // Apply: a create of a name not listed is refused as an update of one is, and changes nothing.
        let create = applied(&shared, &bot, vec![one("ghost", "ConfigMap")]).await;
        let update = applied(&shared, &bot, vec![one("stable", "ConfigMap")]).await;
        let (create, update) = (create.err().unwrap(), update.err().unwrap());
        let (ApiError::Refused(create), ApiError::Refused(update)) = (create, update) else {
            panic!("a name left out is refused")
        };
        assert_eq!(create.replace("ghost", "NAME"), update.replace("stable", "NAME"));
        // Listed with an unlisted one in the body: all refused.
        let both = vec![one("canary", "ConfigMap"), one("stable", "ConfigMap")];
        assert!(applied(&shared, &bot, both).await.is_err());
        assert!(
            shared
                .store
                .lock()
                .unwrap()
                .store
                .get("ConfigMap/default/ghost")
                .is_none()
        );
        let revision = |key: &str| shared.store.lock().unwrap().store.get(key).unwrap().metadata.revision;
        assert_eq!(revision("ConfigMap/default/stable"), Some(1));
        assert_eq!(
            revision("ConfigMap/default/canary"),
            Some(1),
            "the body was refused whole"
        );
        let mut changed = one("canary", "ConfigMap");
        changed.spec = serde_json::json!({"data": {"v": "2"}});
        applied(&shared, &bot, vec![changed]).await.ok().unwrap();
        assert_eq!(revision("ConfigMap/default/canary"), Some(2));
        assert!(applied(&shared, &bot, vec![one("canary", "Secret")]).await.is_err());

        // Going back: of the named one it goes; of another it does not.
        let key = "ConfigMap/default/stable";
        assert!(rolled_back(&shared, &bot, key.into(), 1, None).await.is_err());
        assert!(
            rolled_back(&shared, &bot, "ConfigMap/default/canary".into(), 1, None)
                .await
                .is_ok()
        );

        // Delete: the unlisted one stays; the listed one goes.
        assert!(deleted(&shared, &bot, key.into()).await.is_err());
        assert!(shared.store.lock().unwrap().store.get(key).is_some());
        assert!(deleted(&shared, &bot, "ConfigMap/default/canary".into()).await.is_ok());

        // And where the leader decides (the log's own check) the name is asked too.
        let state = shared.store.lock().unwrap();
        let delete = |key: &str| Command::Delete { key: key.into() };
        assert!(refused(&state.store, &bot, &delete(key)).is_some_and(|why| why.contains("stable")));
        assert_eq!(refused(&state.store, &bot, &delete("ConfigMap/default/canary")), None);
        drop(state);
    }

    /// A template that sets a container's seccomp unconfined, or names the calls its filter
    /// allows, takes the right to apply Unconfined (in no namespace): a Workload, a Job, a
    /// NodeWorkload, or the Job of a CronJob. One that keeps its filter takes nothing of it.
    #[tokio::test]
    async fn an_unconfined_workload_takes_the_unconfined_right() {
        let dir = crate::scratch::Scratch::new("kithd-unconfined");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let one = |text: &str| -> Vec<Resource> {
            kith_api::Resource::from_source(text)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect()
        };
        let of = |kind: &str, seccomp: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{name: w}}\n\
                 spec: {{template: {{containers: [{{name: a, image: x{seccomp}}}]}}}}\n"
            )
        };
        let unconfined = (Verb::Apply, kith_api::kinds::UNCONFINED.to_string(), None, None);
        let state = shared.store.lock().unwrap();
        let takes_of = |text: &str| takes(&state.store, &one(text));
        for kind in ["Workload", "Job", "NodeWorkload"] {
            let loose = of(kind, ", seccomp: {unconfined: true}");
            assert!(
                takes_of(&loose).contains(&unconfined),
                "{kind} unconfined takes Unconfined"
            );
            let allowing = of(kind, ", seccomp: {allow: [ptrace]}");
            assert!(
                takes_of(&allowing).contains(&unconfined),
                "{kind} with an allow-list takes Unconfined"
            );
            assert!(
                takes_of(&of(kind, ", userNamespaces: true")).contains(&unconfined),
                "{kind} with userNamespaces takes Unconfined: it lets the refused calls back"
            );
            assert!(
                !takes_of(&of(kind, ", userNamespaces: false")).contains(&unconfined),
                "{kind} with userNamespaces off takes nothing"
            );
            assert!(
                !takes_of(&of(kind, "")).contains(&unconfined),
                "{kind} with no seccomp takes nothing"
            );
            assert!(
                !takes_of(&of(kind, ", seccomp: {}")).contains(&unconfined),
                "{kind} with {{}} takes nothing"
            );
        }
        let cron = "apiVersion: kith.dev/v1\nkind: CronJob\nmetadata: {name: c}\n\
                    spec: {schedule: '* * * * *', job: {template: {containers: [{name: a, image: x, seccomp: {unconfined: true}}]}}}\n";
        assert!(
            takes_of(cron).contains(&unconfined),
            "a CronJob of an unconfined template takes Unconfined"
        );
        let plain_cron = cron.replace(", seccomp: {unconfined: true}", "");
        assert!(
            !takes_of(&plain_cron).contains(&unconfined),
            "a CronJob of a plain template takes nothing"
        );
        drop(state);
    }

    /// Applying an unconfined template needs Unconfined (or *) in no namespace: a Role over
    /// Workloads alone, or over * in one namespace, is refused; the local admin and a
    /// cluster-wide * Role pass, and a plain Workload needs nothing more than Workloads.
    #[tokio::test]
    async fn an_identity_with_only_workload_rights_may_not_apply_unconfined() {
        let dir = crate::scratch::Scratch::new("kithd-unconfined-who");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let roles = "
apiVersion: kith.dev/v1
kind: Role
metadata: {name: workloads}
spec: {rules: [{kinds: [Workload], verbs: [apply]}]}
---
apiVersion: kith.dev/v1
kind: Role
metadata: {name: unconfined}
spec: {rules: [{kinds: [Workload, Unconfined], verbs: [apply]}]}
---
apiVersion: kith.dev/v1
kind: Role
metadata: {name: star-here}
spec: {rules: [{kinds: ['*'], verbs: [apply], namespaces: [default]}]}
---
apiVersion: kith.dev/v1
kind: Role
metadata: {name: star-all}
spec: {rules: [{kinds: ['*'], verbs: [apply]}]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: bob-workloads}
spec: {role: workloads, subjects: [bob]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: carol-unconfined}
spec: {role: unconfined, subjects: [carol]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: dan-here}
spec: {role: star-here, subjects: [dan]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: erin-all}
spec: {role: star-all, subjects: [erin]}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: bob}
spec: {}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: carol}
spec: {}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: dan}
spec: {}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: erin}
spec: {}
";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(roles).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let one = |text: &str| -> Vec<Resource> {
            kith_api::Resource::from_source(text)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect()
        };
        let loose = one(
            "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {name: w}\nspec: {template: {containers: [{name: a, image: x, seccomp: {unconfined: true}}]}}\n",
        );
        let plain = one(
            "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {name: p}\nspec: {template: {containers: [{name: a, image: x}]}}\n",
        );
        let check = |caller: &Caller, resources: &[Resource]| -> Result<(), String> {
            match allowed(&shared, caller, |store| takes(store, resources)) {
                Ok(()) => Ok(()),
                Err(ApiError::Refused(why)) => Err(why),
                Err(_) => Err("not a refusal".into()),
            }
        };
        let bob = Caller::Identity("bob".into());
        let why = check(&bob, &loose).unwrap_err();
        assert!(why.contains("may not apply Unconfined"), "{why}");
        assert!(check(&bob, &plain).is_ok(), "bob may apply a plain Workload");
        assert!(
            check(&Caller::Identity("dan".into()), &loose)
                .unwrap_err()
                .contains("may not apply Unconfined")
        );
        assert!(check(&Caller::Identity("carol".into()), &loose).is_ok());
        assert!(check(&Caller::Identity("erin".into()), &loose).is_ok());
        assert!(check(&Caller::Admin, &loose).is_ok());
        drop(shared);
    }

    /// The checks before the log and the store must read a spec alike. The store's reader passes over
    /// what stands under a plain variant's name (`protocol: {tcp: 1}`) and the end of a list that is too
    /// long; the checks' could not read such a spec and took it to ask for nothing, so who may write
    /// Workloads alone got a container without its filter. Now nothing written so reaches the log,
    /// by whoever and as a dry run neither (T-1851).
    #[tokio::test]
    async fn a_spec_the_checks_read_otherwise_than_the_store_is_refused_before_the_log() {
        let dir = crate::scratch::Scratch::new("kithd-spec-strict");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let roles = "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: bob}\nspec: {}\n---\n\
                     apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: work}\n\
                     spec: {rules: [{kinds: [Workload, Job, CronJob, NodeWorkload], verbs: [apply]}]}\n---\n\
                     apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: bob-work}\nspec: {role: work, subjects: [bob]}\n";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(roles).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let logged = || shared.raft.metrics().borrow().last_log_index;
        let send = |caller: &Caller, dry_run: bool, kind: &str, spec: &serde_json::Value| {
            let namespaced = !["Node", "Cluster", "Device", "DNSZone", "KindDefinition"].contains(&kind);
            let metadata = match namespaced {
                true => serde_json::json!({ "name": "sent", "namespace": "default" }),
                false => serde_json::json!({ "name": "sent" }),
            };
            let resource =
                serde_json::json!({ "apiVersion": "kith.dev/v1", "kind": kind, "metadata": metadata, "spec": spec });
            let resource: Resource = serde_json::from_value(resource).unwrap();
            apply(
                State(shared.clone()),
                Extension(caller.clone()),
                Query(ApplyOptions { dry_run }),
                Json(vec![resource]),
            )
        };
        let bob = Caller::Identity("bob".into());
        let of = |kind: &str, protocol: serde_json::Value, loose: bool| {
            let mut container =
                serde_json::json!({ "name": "a", "image": "x", "ports": [{ "port": 80, "protocol": protocol }] });
            if loose {
                container["seccomp"] = serde_json::json!({ "unconfined": true });
            }
            let template = serde_json::json!({ "containers": [container] });
            match kind {
                "CronJob" => serde_json::json!({ "schedule": "* * * * *", "job": { "template": template } }),
                _ => serde_json::json!({ "template": template }),
            }
        };
        let mut through = Vec::new();
        for kind in ["Workload", "Job", "CronJob", "NodeWorkload"] {
            for under in [
                serde_json::json!(1),
                serde_json::json!(null),
                serde_json::json!({ "a": [] }),
            ] {
                let odd = of(kind, serde_json::json!({ "tcp": under }), true);
                for dry_run in [true, false] {
                    let before = logged();
                    let taken = send(&bob, dry_run, kind, &odd).await.is_ok();
                    if taken || logged() != before {
                        through.push(format!("bob, dry {dry_run}: {kind} {odd}"));
                    }
                }
            }
        }
        // What the other checks read, from one who may write all: a rule of a kind is not passed by either.
        let service = |lan: &str| {
            serde_json::json!({ "selector": { "app": "a" }, "lan": { "name": lan },
            "ports": [{ "port": 80, "protocol": { "tcp": 1 } }] })
        };
        let machine = serde_json::json!({ "template": { "vms": [{ "name": "m", "memory": "1Gi",
            "ports": [{ "port": 2222, "guest": 22, "protocol": { "tcp": 1 } }] }] } });
        for (kind, odd) in [
            ("Workload", machine.clone()),
            ("NodeWorkload", machine),
            ("Service", service("not a label")),
            ("Node", serde_json::json!({ "trust": { "worker": null } })),
            ("Node", serde_json::json!({ "trust": { "worker": 1 } })),
            ("Cluster", serde_json::json!({ "signing": { "required": null } })),
            ("Cluster", serde_json::json!({ "signing": { "open": 1 } })),
            (
                "Device",
                serde_json::json!({ "node": "n", "class": { "gpu": 1 }, "nodes": ["/dev/mem"] }),
            ),
            ("DNSZone", serde_json::json!(["node.kith", 60, [], "more"])),
            (
                "NetworkPolicy",
                serde_json::json!({ "selector": {}, "ingress": [{ "action": { "allow": 1 }, "peers": [{ "cidr": "nonsense" }] }] }),
            ),
        ] {
            for dry_run in [true, false] {
                let before = logged();
                let taken = send(&Caller::Admin, dry_run, kind, &odd).await.is_ok();
                if taken || logged() != before {
                    through.push(format!("admin, dry {dry_run}: {kind} {odd}"));
                }
            }
        }
        assert!(through.is_empty(), "taken, or put in the log:\n{}", through.join("\n"));

        // The same written plainly goes in, and is asked the right it takes.
        for kind in ["Workload", "Job", "CronJob", "NodeWorkload"] {
            let plain = of(kind, serde_json::json!("tcp"), false);
            assert!(send(&bob, true, kind, &plain).await.is_ok(), "{kind} dry");
            assert!(send(&bob, false, kind, &plain).await.is_ok(), "{kind}");
            let loose = of(kind, serde_json::json!("tcp"), true);
            let Err(ApiError::Refused(why)) = send(&bob, false, kind, &loose).await else {
                panic!("{kind} unconfined is not refused for want of a right");
            };
            assert!(why.contains("may not apply Unconfined"), "{why}");
        }
        let state = shared.store.lock().unwrap();
        for kind in ["Workload", "Job", "CronJob", "NodeWorkload"] {
            let stored = state.store.get(&format!("{kind}/default/sent")).unwrap();
            assert!(!stored.spec.to_string().contains("seccomp"), "{kind}: {}", stored.spec);
        }
    }

    /// A write that does not come through the API (a worker's, a controller's, one an older node passes
    /// on) is held to the same where it is put in the log.
    #[tokio::test]
    async fn a_spec_read_two_ways_is_refused_where_it_is_put_in_the_log() {
        let dir = crate::scratch::Scratch::new("kithd-spec-strict-log");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let odd = serde_json::json!({ "apiVersion": "kith.dev/v1", "kind": "Workload",
            "metadata": { "name": "sent", "namespace": "default" },
            "spec": { "strategy": { "rolling": 1 }, "template": { "containers": [{ "name": "a", "image": "x" }] } } });
        let odd: Resource = serde_json::from_value(odd).unwrap();
        // (And the two checks that read a template say so of one they cannot read, a machine's too.)
        let ports = serde_json::json!([{ "port": 80, "protocol": { "tcp": 1 } }]);
        for template in [
            serde_json::json!({ "containers": [{ "name": "a", "image": "x", "ports": ports }] }),
            serde_json::json!({ "vms": [{ "name": "m", "memory": "1Gi", "ports": ports }] }),
        ] {
            for kind in ["Workload", "Job", "NodeWorkload"] {
                let mut odd = odd.clone();
                odd.kind = kind.into();
                odd.spec = serde_json::json!({ "template": template });
                let batch = [odd];
                assert!(
                    crate::exits::admitted(&Store::default(), &batch).is_err(),
                    "{kind} {template}"
                );
                assert!(
                    crate::pods::unshared(&Store::default(), &batch).is_err(),
                    "{kind} {template}"
                );
                let mut plain = batch;
                for list in ["containers", "vms"] {
                    // (`get_mut`: an index would put in the list that is not there.)
                    if let Some(units) = plain[0].spec["template"].get_mut(list) {
                        let unit = &mut units[0];
                        unit["ports"][0]["protocol"] = "tcp".into();
                    }
                }
                crate::exits::admitted(&Store::default(), &plain).unwrap();
                crate::pods::unshared(&Store::default(), &plain).unwrap();
            }
        }
        let before = shared.raft.metrics().borrow().last_log_index;
        let command = Command::Apply {
            resources: vec![odd],
            at: 1,
        };
        assert!(shared.submit(command).await.is_err());
        assert_eq!(shared.raft.metrics().borrow().last_log_index, before);
    }

    /// What decides an entry where it is applied decides as every older build does, though it cannot read
    /// the spec: a member that refused here what the others take would have a store of its own. (Such an
    /// entry may be in the log, put there by an older leader.)
    #[test]
    fn a_spec_read_two_ways_is_decided_at_apply_as_it_ever_was() {
        let roles = "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: bob}\nspec: {}\n---\n\
                     apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: work}\n\
                     spec: {rules: [{kinds: [Workload, Source], verbs: [apply]}]}\n---\n\
                     apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: bob-work}\nspec: {role: work, subjects: [bob]}\n";
        let mut store = Store::default();
        for resource in kith_api::Resource::from_source(roles).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let bob = Caller::Identity("bob".into());
        let sent = |kind: &str, spec: serde_json::Value| -> Resource {
            serde_json::from_value(serde_json::json!({ "apiVersion": "kith.dev/v1", "kind": kind,
                "metadata": { "name": "sent", "namespace": "default" }, "spec": spec }))
            .unwrap()
        };
        let container = serde_json::json!({ "name": "a", "image": "x", "seccomp": { "unconfined": true },
            "ports": [{ "port": 80, "protocol": { "tcp": 1 } }] });
        for odd in [
            sent(
                "Workload",
                serde_json::json!({ "template": { "containers": [container] } }),
            ),
            sent(
                "Source",
                serde_json::json!({ "git": { "url": "https://example.org/a.git" }, "credentials": ["shop"] }),
            ),
        ] {
            assert!(odd.read_one_way().is_err(), "it is refused before the log");
            odd.submitted_by_node().unwrap();
            let command = Command::Apply {
                resources: vec![odd],
                at: 1,
            };
            assert_eq!(refused(&store, &bob, &command), None);
        }
    }

    /// Whoever applies a Release or a Source is written down on it by the server, whatever
    /// the client sent: a dry run shows it, one passed on by a node is who asked it, and
    /// going back to a revision is applying it.
    #[tokio::test]
    async fn release_rights_and_source_rights_are_whoever_applied_them() {
        use crate::releases::WRITER;
        let dir = crate::scratch::Scratch::new("kithd-writer");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let roles = "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: bob}\nspec: {}\n---\n\
                     apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: shop}\n\
                     spec: {rules: [{kinds: [Release, Source], verbs: [apply], namespaces: [shop]}]}\n---\n\
                     apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: bob-shop}\nspec: {role: shop, subjects: [bob]}\n";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(roles).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let sent = "apiVersion: kith.dev/v1\nkind: Release\n\
                    metadata: {name: r, namespace: shop, annotations: {'kith.dev/written-by': 'local socket'}}\n\
                    spec: {package: {name: maps}}\n---\n\
                    apiVersion: kith.dev/v1\nkind: Source\n\
                    metadata: {name: s, namespace: shop, annotations: {'kith.dev/written-by': 'local socket'}}\n\
                    spec: {git: {url: 'https://example.org/a.git'}}\n";
        let sent: Vec<Resource> = kith_api::Resource::from_source(sent)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        let bob = Caller::Identity("bob".into());
        let written = |key: &str| {
            let state = shared.store.lock().unwrap();
            state.store.get(key).unwrap().metadata.annotations.get(WRITER).cloned()
        };
        let planned = plan(&shared, &bob, sent.clone()).await.ok().unwrap();
        let stamps: Vec<_> = planned
            .iter()
            .map(|change| change.after.metadata.annotations.get(WRITER))
            .collect();
        assert_eq!(stamps, [Some(&"bob".to_string()); 2]);

        let within = Duration::from_secs(30);
        let first = tokio::time::timeout(within, applied(&shared, &Caller::Admin, sent.clone()));
        first.await.unwrap().ok().unwrap();
        assert_eq!(written("Release/shop/r").as_deref(), Some("local socket"));
        let via = Caller::Via("n1".into(), Box::new(bob.clone()));
        let again = tokio::time::timeout(within, applied(&shared, &via, sent.clone()));
        again.await.unwrap().ok().unwrap();
        assert_eq!(written("Release/shop/r").as_deref(), Some("bob"));
        assert_eq!(written("Source/shop/s").as_deref(), Some("bob"));

        // Back to what the local socket wrote: bob's, as bob goes back to it.
        let back = rollback(
            State(shared.clone()),
            Extension(bob.clone()),
            Path("Release/shop/r".to_string()),
            Query(RollbackOptions { to: 1, base: None }),
        );
        let Json(back) = tokio::time::timeout(within, back).await.unwrap().ok().unwrap();
        // (Revision 1 written down as bob's is revision 2: nothing changes.)
        assert_eq!(back.after.metadata.revision, Some(2));
        assert_eq!(
            back.after.metadata.annotations.get(WRITER).map(String::as_str),
            Some("bob")
        );
        assert_eq!(written("Release/shop/r").as_deref(), Some("bob"));
    }

    /// Going back to a KindDefinition's or a Package's revision is applying it too: the
    /// restored one carries whoever goes back, name and key print, not the writer it had
    /// (else a rollback would act with an earlier writer's rights) (T-0545, T-0550).
    #[tokio::test]
    async fn rollback_writer_a_definition_and_a_package_go_back_as_whoever_goes_back() {
        use crate::releases::{KEY, WRITER, bob_is, bobs_key};
        let dir = crate::scratch::Scratch::new("kithd-back-writer");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        {
            let mut state = shared.store.lock().unwrap();
            bob_is(&mut state.store, 0);
            let role = "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: makers}\n\
                        spec: {rules: [{kinds: [KindDefinition, Package, Repository], verbs: [apply]}]}\n---\n\
                        apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: bob-makers}\n\
                        spec: {role: makers, subjects: [bob]}\n";
            for resource in kith_api::Resource::from_source(role).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let made = |files: &str, schema: &str| {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: Package\nmetadata: {{name: maps-1.0.0}}\n\
                 spec: {{version: 1.0.0, files: {{package.yaml: '{files}'}}}}\n---\n\
                 apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: {{name: gameserver}}\n\
                 spec: {{group: games.example.com, version: v1, kind: GameServer, schema: {{type: {schema}}}}}\n"
            );
            Resource::from_source(&text)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect::<Vec<_>>()
        };
        let within = Duration::from_secs(30);
        for (files, schema) in [("a", "object"), ("b", "string")] {
            let by_admin = applied(&shared, &Caller::Admin, made(files, schema));
            tokio::time::timeout(within, by_admin).await.unwrap().ok().unwrap();
        }
        // (A Repository is acted on for its writer too: its revision 1 and 2 are the admin's.)
        let hub = |url: &str| -> Vec<Resource> {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: Repository\nmetadata: {{name: hub}}\nspec: {{url: 'oci://{url}'}}\n"
            );
            Resource::from_source(&text)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect()
        };
        for url in ["127.0.0.1:1/a", "127.0.0.1:1/b"] {
            let by_admin = applied(&shared, &Caller::Admin, hub(url));
            tokio::time::timeout(within, by_admin).await.unwrap().ok().unwrap();
        }
        let bob = Caller::Identity("bob".into());
        for key in ["Package/maps-1.0.0", "KindDefinition/gameserver", "Repository/hub"] {
            let was = |key: &str| {
                let state = shared.store.lock().unwrap();
                let annotations = state.store.get(key).unwrap().metadata.annotations.clone();
                (annotations.get(WRITER).cloned(), annotations.get(KEY).cloned())
            };
            assert_eq!(was(key).0.as_deref(), Some("local socket"), "{key}");
            let back = rollback(
                State(shared.clone()),
                Extension(bob.clone()),
                Path(key.to_string()),
                Query(RollbackOptions { to: 1, base: None }),
            );
            let Json(back) = tokio::time::timeout(within, back).await.unwrap().ok().unwrap();
            assert_eq!(back.after.metadata.revision, Some(3), "{key}");
            assert_eq!(was(key), (Some("bob".into()), Some(bobs_key(0).1)), "{key}");
        }
    }

    /// A NodeKey is applied by its own node alone: the local socket's admin, a person with a
    /// Role that allows it, and another node are refused by an apply and by a dry run, and
    /// each refusal is logged. The `kith node` verbs decide their own writes (`crypt.rs`),
    /// so they are not an apply here (T-1339).
    #[tokio::test]
    async fn a_node_key_is_applied_by_its_own_node_alone() {
        let dir = crate::scratch::Scratch::new("kithd-node-key-apply");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        {
            let mut state = shared.store.lock().unwrap();
            let grant = "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: keeper}\n\
                         spec: {rules: [{kinds: [NodeKey], verbs: [apply, get]}]}\n---\n\
                         apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: bob-keeper}\n\
                         spec: {role: keeper, subjects: [bob]}\n---\n\
                         apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: bob}\nspec: {}\n";
            for resource in Resource::from_source(grant).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let key = || -> Vec<Resource> {
            Resource::from_source("apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata: {name: n1}\nspec: {id: QUFB}\n")
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect()
        };
        for caller in [Caller::Admin, Caller::Identity("bob".into()), Caller::Node("n2".into())] {
            match applied(&shared, &caller, key()).await {
                Err(ApiError::Refused(why)) => assert!(why.contains("kith node lock"), "{caller}: {why}"),
                Ok(_) => panic!("{caller} applied a NodeKey by hand"),
                Err(_) => panic!("{caller}: a NodeKey apply failed for another reason"),
            }
            match plan(&shared, &caller, key()).await {
                Err(ApiError::Refused(_)) => {}
                Ok(_) => panic!("{caller}: a dry run of a NodeKey apply passed"),
                Err(_) => panic!("{caller}: a dry run of a NodeKey apply failed for another reason"),
            }
        }
        // (A node's own key is written by its worker, which is not this API: a node has no grants here.)
    }

    /// The admin's DELETE of a NodeKey still passes: it is how a key is forgotten by hand (the VM
    /// tests) and what `kith node unlock` of a forgotten key sends. Only an apply is refused (T-1339).
    #[tokio::test]
    async fn the_admins_delete_of_a_node_key_still_passes() {
        let dir = crate::scratch::Scratch::new("kithd-node-key-delete");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let key =
            Resource::from_source("apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata: {name: n1}\nspec: {id: QUFB}\n")
                .unwrap()
                .remove(0)
                .unwrap();
        shared.store.lock().unwrap().store.apply(key).unwrap();
        deleted(&shared, &Caller::Admin, "NodeKey/n1".into())
            .await
            .ok()
            .expect("the admin's delete of a NodeKey");
        assert!(shared.store.lock().unwrap().store.get("NodeKey/n1").is_none());
    }

    /// The print of the writer Identity's key is written beside its name, whatever the
    /// client sent for it: through a node too, in a dry run and in an apply; the local
    /// socket's has none (T-0551).
    #[tokio::test]
    async fn writer_print_the_server_writes_the_identitys_key_whatever_the_client_sent() {
        use crate::releases::{KEY, bob_is, bobs_key};
        let dir = crate::scratch::Scratch::new("kithd-writer-print");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        bob_is(&mut shared.store.lock().unwrap().store, 0);
        let sent = "apiVersion: kith.dev/v1\nkind: Release\n\
                    metadata: {name: r, namespace: shop, annotations: {'kith.dev/written-by': 'local socket', 'kith.dev/written-key': 'forged'}}\n\
                    spec: {package: {name: maps}}\n---\n\
                    apiVersion: kith.dev/v1\nkind: Source\n\
                    metadata: {name: s, namespace: shop}\n\
                    spec: {git: {url: 'https://example.org/a.git'}}\n";
        let sent: Vec<Resource> = Resource::from_source(sent)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        let prints = |changes: &[Change]| -> Vec<Option<String>> {
            changes
                .iter()
                .map(|change| change.after.metadata.annotations.get(KEY).cloned())
                .collect()
        };
        let bob = Caller::Via("n1".into(), Box::new(Caller::Identity("bob".into())));
        let planned = plan(&shared, &Caller::Admin, sent.clone()).await.ok().unwrap();
        assert_eq!(
            prints(&planned),
            [None, None],
            "the local socket has no key; what was sent is not kept"
        );
        let within = Duration::from_secs(30);
        let made = tokio::time::timeout(within, applied(&shared, &Caller::Admin, sent.clone()));
        assert_eq!(prints(&made.await.unwrap().ok().unwrap()), [None, None]);
        // (As bob, who has no Role here: the stamp is the point, not the rights.)
        let state = shared.store.lock().unwrap();
        let print = Some(bobs_key(0).1);
        for resource in stamped(&state.store, &bob, sent) {
            assert_eq!(
                resource.metadata.annotations.get(KEY),
                print.as_ref(),
                "{}",
                resource.key()
            );
        }
    }

    /// A KindDefinition is written down as its applier's too, name and key print, whatever
    /// the client sent: its controller acts as that one (T-0545).
    #[test]
    fn controller_writer_the_server_writes_who_applied_a_kind_definition() {
        use crate::releases::{KEY, WRITER, bob_is, bobs_key};
        let mut store = Store::default();
        bob_is(&mut store, 0);
        let sent = "apiVersion: kith.dev/v1\nkind: KindDefinition\n\
                    metadata: {name: g, annotations: {'kith.dev/written-by': 'local socket', 'kith.dev/written-key': 'forged'}}\n\
                    spec: {group: games.example.com, version: v1, kind: GameServer, schema: {type: object}}\n";
        let sent: Vec<Resource> = Resource::from_source(sent)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        let by = |caller: &Caller| {
            let made = stamped(&store, caller, sent.clone());
            let annotations = &made[0].metadata.annotations;
            (annotations.get(WRITER).cloned(), annotations.get(KEY).cloned())
        };
        let (name, print) = by(&Caller::Identity("bob".into()));
        assert_eq!((name.as_deref(), print), (Some("bob"), Some(bobs_key(0).1)));
        assert_eq!(by(&Caller::Admin), (Some("local socket".into()), None));
    }

    /// A Package is written down as its pusher's, name and key print, whatever the client
    /// sent: a Release renders it with no more than that one's rights (T-0550).
    #[test]
    fn package_writer_the_server_writes_who_pushed_a_package() {
        use crate::releases::{KEY, WRITER, bob_is, bobs_key};
        let mut store = Store::default();
        bob_is(&mut store, 0);
        let sent = "apiVersion: kith.dev/v1\nkind: Package\n\
                    metadata: {name: maps-1.0.0, annotations: {'kith.dev/written-by': 'local socket', 'kith.dev/written-key': 'forged'}}\n\
                    spec: {version: 1.0.0, files: {}}\n";
        let sent: Vec<Resource> = Resource::from_source(sent)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        let by = |caller: &Caller| {
            let made = stamped(&store, caller, sent.clone());
            let annotations = &made[0].metadata.annotations;
            (annotations.get(WRITER).cloned(), annotations.get(KEY).cloned())
        };
        let (name, print) = by(&Caller::Identity("bob".into()));
        assert_eq!((name.as_deref(), print), (Some("bob"), Some(bobs_key(0).1)));
        assert_eq!(by(&Caller::Admin), (Some("local socket".into()), None));
    }

    /// Only kithd's fetcher says a Package came from a Repository (`kith.dev/repository`):
    /// applied by hand, even by the local socket, or dry-run, it is refused (T-0550).
    #[tokio::test]
    async fn package_origin_a_client_cannot_say_a_repository_sent_a_package() {
        let dir = crate::scratch::Scratch::new("kithd-package-origin");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let sent = "apiVersion: kith.dev/v1\nkind: Package\n\
                    metadata: {name: maps-1.0.0, annotations: {'kith.dev/repository': 'https://registry.example.com'}}\n\
                    spec: {version: 1.0.0, files: {}}\n";
        let sent = || -> Vec<Resource> {
            Resource::from_source(sent)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect()
        };
        let within = std::time::Duration::from_secs(30);
        let refused = tokio::time::timeout(within, applied(&shared, &Caller::Admin, sent()))
            .await
            .unwrap();
        let planned = tokio::time::timeout(within, plan(&shared, &Caller::Admin, sent()))
            .await
            .unwrap();
        for answer in [refused.map(drop), planned.map(drop)] {
            let Err(ApiError::Store(Error::Invalid(why))) = answer else {
                panic!("a Package that says a Repository sent it was taken");
            };
            assert!(why.contains("apply it without"), "{why}");
        }
        assert!(shared.store.lock().unwrap().store.get("Package/maps-1.0.0").is_none());
    }

    #[tokio::test]
    async fn a_new_dotted_service_is_refused_at_apply_and_at_plan() {
        let dir = crate::scratch::Scratch::new("kithd-dotted-service");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let sent = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {name: db-0.db-replicas}\n\
                    spec: {selector: {app: db}, ports: [{port: 80}]}\n";
        let sent = || -> Vec<Resource> {
            Resource::from_source(sent)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect()
        };
        let within = std::time::Duration::from_secs(30);
        let refused = tokio::time::timeout(within, applied(&shared, &Caller::Admin, sent()))
            .await
            .unwrap();
        let planned = tokio::time::timeout(within, plan(&shared, &Caller::Admin, sent()))
            .await
            .unwrap();
        for answer in [refused.map(drop), planned.map(drop)] {
            let Err(ApiError::Store(Error::Invalid(why))) = answer else {
                panic!("a new Service with a dot in its name was taken");
            };
            assert!(why.contains("one DNS label"), "{why}");
        }
        assert!(
            shared
                .store
                .lock()
                .unwrap()
                .store
                .get("Service/default/db-0.db-replicas")
                .is_none()
        );
    }

    /// A template's `priority` goes through the API for a Workload, a Job and a CronJob (it is
    /// kept as sent), and a value that is neither `normal` nor `idle` is refused (422), at apply
    /// and at plan (T-1118).
    #[tokio::test]
    async fn idle_class_priority_is_kept_through_apply_and_a_bad_value_is_refused() {
        let dir = crate::scratch::Scratch::new("kithd-idle-class");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let sent = |kind: &str, name: &str| -> Vec<Resource> {
            let template = "template: {priority: idle, exec: [{name: w, command: [true]}]}";
            let spec = match kind {
                "CronJob" => format!("{{schedule: '* * * * *', job: {{{template}}}}}"),
                _ => format!("{{{template}}}"),
            };
            let text = format!("apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{name: {name}}}\nspec: {spec}\n");
            Resource::from_source(&text)
                .unwrap()
                .into_iter()
                .map(Result::unwrap)
                .collect()
        };
        // What a client that sends JSON can send: the value is not checked until the store is asked.
        let bad = |kind: &str| -> Vec<Resource> {
            let mut sent = sent(kind, "bad");
            let at = if kind == "CronJob" {
                "/job/template/priority"
            } else {
                "/template/priority"
            };
            *sent[0].spec.pointer_mut(at).unwrap() = "urgent".into();
            sent
        };
        let within = std::time::Duration::from_secs(30);
        for kind in ["Workload", "Job", "CronJob"] {
            let name = kind.to_lowercase();
            let kept = tokio::time::timeout(within, applied(&shared, &Caller::Admin, sent(kind, &name)))
                .await
                .unwrap();
            kept.unwrap_or_else(|_| panic!("{kind} with priority idle was refused"));
            let stored = shared
                .store
                .lock()
                .unwrap()
                .store
                .get(&format!("{kind}/default/{name}"))
                .cloned();
            let stored = stored.unwrap();
            let template = match kind {
                "CronJob" => &stored.spec["job"]["template"],
                _ => &stored.spec["template"],
            };
            assert_eq!(template["priority"], "idle", "{kind}: {}", stored.spec);
            for answer in [
                applied(&shared, &Caller::Admin, bad(kind)).await.map(drop),
                plan(&shared, &Caller::Admin, bad(kind)).await.map(drop),
            ] {
                let Err(e) = answer else {
                    panic!("{kind} with priority urgent was taken")
                };
                assert!(matches!(e, ApiError::Store(Error::Invalid(_))), "{kind}");
                assert_eq!(e.into_response().status(), StatusCode::UNPROCESSABLE_ENTITY);
            }
            assert!(
                shared
                    .store
                    .lock()
                    .unwrap()
                    .store
                    .get(&format!("{kind}/default/bad"))
                    .is_none()
            );
        }
    }

    /// A delta across changes is given only where the log holds each generation in between,
    /// and each of them named its keys.
    #[test]
    fn delta_move_log_answers_only_for_a_span_it_holds_whole() {
        let generation = tokio::sync::watch::channel(10u64).0;
        let mut moves = Moves::default();
        moves.bump(&generation, Some(vec!["ConfigMap/default/a".into()]));
        moves.bump(&generation, None);
        moves.bump(&generation, Some(vec!["ConfigMap/default/b".into()]));
        let keys = |moves: &Moves, after: u64| {
            let now = *generation.borrow();
            moves
                .since(after, now)
                .map(|keys| keys.into_iter().map(String::from).collect::<Vec<_>>())
        };
        assert_eq!(keys(&moves, 13), Some(Vec::new()));
        assert_eq!(keys(&moves, 12), Some(vec!["ConfigMap/default/b".to_string()]));
        assert_eq!(keys(&moves, 11), None, "the change at 12 named no keys");
        assert_eq!(keys(&moves, 9), None, "before the log");
        assert_eq!(keys(&moves, u64::MAX), None);
        // A bump the log did not see leaves a hole at 14.
        generation.send_modify(|g| *g += 1);
        assert_eq!(keys(&moves, 13), None, "14 was not logged");
        assert_eq!(moves.since(15, 13), None, "after is past the generation");
    }

    /// The log holds a bounded number of keys: the oldest changes go once it holds too many.
    #[test]
    fn delta_move_log_keeps_a_bounded_number_of_keys() {
        let generation = tokio::sync::watch::channel(0u64).0;
        let mut moves = Moves::default();
        let named = |n: usize| (0..n).map(|i| format!("ConfigMap/default/k{i}")).collect::<Vec<_>>();
        for _ in 0..(MOVES_TOTAL / MOVES_KEYS) {
            moves.bump(&generation, Some(named(MOVES_KEYS)));
        }
        assert_eq!(moves.held, MOVES_TOTAL);
        assert!(moves.since(0, *generation.borrow()).is_some());
        moves.bump(&generation, Some(named(1)));
        assert_eq!(moves.held, MOVES_TOTAL - MOVES_KEYS + 1);
        assert!(
            moves.since(0, *generation.borrow()).is_none(),
            "the first change is gone"
        );
        assert!(moves.since(1, *generation.borrow()).is_some());
    }

    /// Apply `source` through Raft, as the local socket does: each change is logged.
    async fn put(shared: &Arc<Shared>, source: &str) {
        let resources: Vec<Resource> = Resource::from_source(source)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        shared
            .submit(Command::Apply {
                resources,
                at: kith_api::store::now(),
            })
            .await
            .unwrap();
    }

    async fn remove(shared: &Arc<Shared>, key: &str) {
        shared.submit(Command::Delete { key: key.into() }).await.unwrap();
    }

    /// The keys of the resources a watch replied with, sorted.
    fn keys_of(reply: &serde_json::Value) -> Vec<String> {
        let mut keys: Vec<String> = reply["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|resource| serde_json::from_value::<Resource>(resource.clone()).unwrap().key())
            .collect();
        keys.sort();
        keys
    }

    /// A watch that does not wait, from `after`, with `delta=1` when `delta` is set.
    async fn watched(
        shared: &Arc<Shared>,
        caller: Caller,
        certificate: Option<Extension<Certificate>>,
        after: u64,
        kind: Option<&str>,
        delta: bool,
    ) -> serde_json::Value {
        let instance = delta.then(|| shared.moves.lock().unwrap().instance);
        let options = WatchOptions {
            after: Some(after),
            kind: kind.map(String::from),
            wait: Some(0),
            delta: delta.then_some(1),
            instance,
        };
        match watch(State(shared.clone()), Extension(caller), certificate, Query(options)).await {
            Ok(Json(reply)) => reply,
            Err(_) => panic!("the watch was refused"),
        }
    }

    /// What a Cluster shows of the CA's copies and of the admin's keys is the store's: a status that says
    /// otherwise, or says it where there is none, is not shown.
    #[test]
    fn a_cluster_shows_the_stores_record_whatever_its_status_says() {
        use serde_json::json;
        let cluster = |name: &str| -> Resource {
            serde_json::from_value(json!({
                "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": name },
                "spec": { "adminKey": "ab".repeat(32) },
            }))
            .unwrap()
        };
        let mut store = Store::default();
        store.apply(cluster("home")).unwrap();
        let status = |store: &Store| shown(store, store.get("Cluster/home").unwrap()).status.clone();
        assert_eq!(status(&store), None);
        let forged = json!({ "home": { "holder": "elm" }, "caCopies": [], "adminKeys": { "x": "y" } });
        store.set_status("Cluster/home", Some(forged)).unwrap();
        assert_eq!(status(&store), Some(json!({ "home": { "holder": "elm" } })));
        let copy = kith_api::store::CaCopy {
            at: 1,
            entry: 2,
            node: "elm".into(),
            recipient: "9a2d".into(),
            signer: "ab".repeat(32),
            digest: "cd".repeat(32),
        };
        store.ca_copied(copy.clone()).unwrap();
        store.apply(cluster("other")).unwrap();
        let said = status(&store).unwrap();
        assert_eq!(
            (&said["caCopies"], &said["home"]["holder"]),
            (&json!([copy]), &json!("elm"))
        );
        assert_eq!(
            said["adminKeys"],
            json!({ "home": "ab".repeat(32), "other": "ab".repeat(32) })
        );
        // Written nowhere: what a reader sends back leaves the store's own status as it was.
        assert_eq!(
            store.get("Cluster/home").unwrap().status.as_ref().unwrap()["caCopies"],
            json!([])
        );
    }

    /// One changed key should cost one resource on the wire, even for a large list.
    #[tokio::test]
    async fn a_delta_watch_sends_one_change_out_of_a_long_list() {
        let dir = crate::scratch::Scratch::new("kithd-watch-volume");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let config = |i, text| {
            format!(
                "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: page-{i}}}\nspec: {{data: {{text: {text}}}}}\n"
            )
        };
        let list = (0..256).map(|i| config(i, "before")).collect::<Vec<_>>().join("---\n");
        put(&shared, &list).await;
        let after = *shared.generation.borrow();
        put(&shared, &config(250, "after")).await;

        let all = watched(&shared, Caller::Admin, None, after, Some("ConfigMap"), false).await;
        let delta = watched(&shared, Caller::Admin, None, after, Some("ConfigMap"), true).await;
        assert_eq!(all["resources"].as_array().unwrap().len(), 256);
        assert_eq!(keys_of(&delta), ["ConfigMap/default/page-250"]);
        assert_eq!(delta["resources"][0]["spec"]["data"]["text"], "after");
        let bytes = |value: &serde_json::Value| serde_json::to_vec(value).unwrap().len();
        eprintln!("watch response bytes {} full, {} delta", bytes(&all), bytes(&delta));
        assert!(bytes(&delta) < bytes(&all) / 100);
    }

    /// A delta says what changed since `after`: the changed resources the caller may watch, and
    /// the keys of those it may watch that are gone. Asked without delta, it is the whole list.
    #[tokio::test]
    async fn a_delta_watch_holds_what_changed_and_nothing_else() {
        let dir = crate::scratch::Scratch::new("kithd-watch-delta");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let config = |name: &str, value: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: {name}}}\nspec: {{data: {{value: '{value}'}}}}\n"
            )
        };
        let service = |port: u16| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: web, namespace: shop }}\n\
                 spec: {{ selector: {{ app: web }}, ports: [{{ port: {port} }}], lan: {{}} }}\n"
            )
        };
        put(&shared, &config("a", "1")).await;
        put(&shared, &config("b", "1")).await;
        put(&shared, &service(80)).await;
        let after = *shared.generation.borrow();

        put(&shared, &config("b", "2")).await;
        put(&shared, &config("c", "1")).await;
        put(&shared, &service(8080)).await;
        remove(&shared, "ConfigMap/default/a").await;

        let delta = watched(&shared, Caller::Admin, None, after, None, true).await;
        assert_eq!(delta["delta"], true, "{delta}");
        assert_eq!(delta["generation"], *shared.generation.borrow());
        assert_eq!(
            keys_of(&delta),
            ["ConfigMap/default/b", "ConfigMap/default/c", "Service/shop/web"]
        );
        assert_eq!(delta["deleted"], serde_json::json!(["ConfigMap/default/a"]), "{delta}");

        // Of one kind: the other kind's changes are not in it.
        let of_kind = watched(&shared, Caller::Admin, None, after, Some("ConfigMap"), true).await;
        assert_eq!(keys_of(&of_kind), ["ConfigMap/default/b", "ConfigMap/default/c"]);
        assert_eq!(of_kind["deleted"], serde_json::json!(["ConfigMap/default/a"]));

        // Asked without delta=1, the same watch is the whole list, as it was.
        let whole = watched(&shared, Caller::Admin, None, after, None, false).await;
        assert!(whole.get("delta").is_none(), "{whole}");
        assert_eq!(
            keys_of(&whole),
            ["ConfigMap/default/b", "ConfigMap/default/c", "Service/shop/web"]
        );
    }

    /// A delta is for the kithd that gave the generation: another instance's (a restarted kithd, or
    /// another node a page reached) is answered whole, and every answer says which instance it is.
    #[tokio::test]
    async fn a_delta_watch_is_whole_for_another_instances_generation() {
        let dir = crate::scratch::Scratch::new("kithd-watch-delta-instance");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        put(
            &shared,
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {name: a}\nspec: {data: {value: '1'}}\n",
        )
        .await;
        let after = *shared.generation.borrow();
        put(
            &shared,
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {name: b}\nspec: {data: {value: '1'}}\n",
        )
        .await;
        let own = shared.moves.lock().unwrap().instance;

        let delta = watched(&shared, Caller::Admin, None, after, None, true).await;
        assert_eq!(delta["delta"], true, "{delta}");
        assert_eq!(delta["instance"], own, "{delta}");

        let options = WatchOptions {
            after: Some(after),
            kind: None,
            wait: Some(0),
            delta: Some(1),
            instance: Some(own ^ 1),
        };
        let Ok(Json(whole)) = watch(State(shared.clone()), Extension(Caller::Admin), None, Query(options)).await else {
            panic!("the watch was refused");
        };
        assert!(whole.get("delta").is_none(), "{whole}");
        assert_eq!(whole["instance"], own, "{whole}");
        assert_eq!(keys_of(&whole), ["ConfigMap/default/a", "ConfigMap/default/b"]);

        // The other instance's generation is this one's by chance: nothing is waited for, for up to 25 s.
        let equal = WatchOptions {
            after: Some(*shared.generation.borrow()),
            kind: None,
            wait: None,
            delta: Some(1),
            instance: Some(own ^ 1),
        };
        let asked = watch(State(shared.clone()), Extension(Caller::Admin), None, Query(equal));
        let answer = tokio::time::timeout(std::time::Duration::from_secs(5), asked).await;
        let Ok(Ok(Json(whole))) = answer else {
            panic!("another instance's generation is waited on")
        };
        assert_eq!(keys_of(&whole), ["ConfigMap/default/a", "ConfigMap/default/b"]);
    }

    /// A delta is not given where it cannot be shown: a Role, a RoleBinding or an Identity
    /// changed (what a caller may see has changed), or a change that did not log its keys.
    #[tokio::test]
    async fn a_delta_watch_is_whole_after_an_access_change_or_an_unlogged_change() {
        let dir = crate::scratch::Scratch::new("kithd-watch-delta-whole");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        put(
            &shared,
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {name: a}\nspec: {data: {value: '1'}}\n",
        )
        .await;
        let before_role = *shared.generation.borrow();
        put(
            &shared,
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: reader}\nspec: {rules: [{kinds: ['*'], verbs: [get, list, watch]}]}\n",
        )
        .await;
        let reply = watched(&shared, Caller::Admin, None, before_role, None, true).await;
        assert!(reply.get("delta").is_none(), "{reply}");
        assert_eq!(keys_of(&reply), ["ConfigMap/default/a", "Role/reader"]);

        // A bump that logged no keys leaves a hole: a delta across it is whole too.
        let before_hole = *shared.generation.borrow();
        shared.generation.send_modify(|g| *g += 1);
        put(
            &shared,
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {name: b}\nspec: {data: {value: '1'}}\n",
        )
        .await;
        let reply = watched(&shared, Caller::Admin, None, before_hole, None, true).await;
        assert!(reply.get("delta").is_none(), "{reply}");
        assert_eq!(keys_of(&reply).len(), 3);
    }

    /// A delta holds only what the caller may watch: a namespace it has no rule for is not
    /// in it, and not a deleted key of it either.
    #[tokio::test]
    async fn a_delta_watch_holds_only_what_the_caller_may_watch() {
        let dir = crate::scratch::Scratch::new("kithd-watch-delta-visible");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let ca = crate::pki::Ca::create().unwrap();
        let (_, _, public) = ca.issue_user("alice").unwrap();
        let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from_pem_slice(public.as_bytes()).unwrap();
        let der = spki.as_ref().to_vec();
        let identity = format!(
            "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {{name: alice}}\nspec: {{publicKey: {}}}\n",
            serde_json::json!(public)
        );
        put(&shared, &identity).await;
        put(
            &shared,
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: shop-reader}\n\
             spec: {rules: [{kinds: [ConfigMap], verbs: [get, list, watch], namespaces: [shop]}]}\n",
        )
        .await;
        put(
            &shared,
            "apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: alice-shop}\nspec: {role: shop-reader, subjects: [alice]}\n",
        )
        .await;
        let config = |namespace: &str, name: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: {name}, namespace: {namespace}}}\nspec: {{data: {{value: '1'}}}}\n"
            )
        };
        put(&shared, &config("shop", "gone")).await;
        put(&shared, &config("default", "gone")).await;
        let after = *shared.generation.borrow();

        put(&shared, &config("shop", "seen")).await;
        put(&shared, &config("default", "unseen")).await;
        remove(&shared, "ConfigMap/shop/gone").await;
        remove(&shared, "ConfigMap/default/gone").await;

        let certificate = Some(Extension(Certificate(Subject::User("alice".into(), der))));
        let reply = watched(
            &shared,
            Caller::Identity("alice".into()),
            certificate,
            after,
            None,
            true,
        )
        .await;
        assert_eq!(reply["delta"], true, "{reply}");
        assert_eq!(keys_of(&reply), ["ConfigMap/shop/seen"]);
        assert_eq!(reply["deleted"], serde_json::json!(["ConfigMap/shop/gone"]), "{reply}");
    }

    /// A watch ends (401) once its Identity is deleted or given another key while it waits,
    /// and what it ended for is written down.
    #[tokio::test]
    async fn a_watch_ends_when_its_identity_no_longer_stands() {
        let dir = crate::scratch::Scratch::new("kithd-watch-identity");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let ca = crate::pki::Ca::create().unwrap();
        let (_, _, public) = ca.issue_user("alice").unwrap();
        let (_, _, given) = ca.issue_user("alice").unwrap();
        let key = |pem: &str| {
            let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from_pem_slice(pem.as_bytes());
            spki.unwrap().as_ref().to_vec()
        };
        let identity = |pem: &str| -> kith_api::Resource {
            let new = serde_json::json!({
                "apiVersion": kith_api::API_VERSION, "kind": "Identity",
                "metadata": {"name": "alice"}, "spec": {"publicKey": pem},
            });
            serde_json::from_value(new).unwrap()
        };
        let reader = "
apiVersion: kith.dev/v1
kind: Role
metadata: {name: reader}
spec:
  rules:
    - {kinds: ['*'], verbs: [get, list, watch]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: alice-reader}
spec: {role: reader, subjects: [alice]}
";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(reader).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            state.store.apply(identity(&public)).unwrap();
        }
        let outcome = |reply: Reply<serde_json::Value>| match reply {
            Ok(_) => "ok".to_string(),
            Err(ApiError::Unauthorized(_)) => "unauthorized".to_string(),
            Err(ApiError::Refused(why)) => format!("refused: {why}"),
            Err(ApiError::Store(e)) => format!("store: {e}"),
        };
        let watch_as_alice = |shared: &Arc<Shared>, der: &[u8]| {
            let after = *shared.generation.borrow() + 1;
            let options = WatchOptions {
                after: Some(after),
                kind: None,
                wait: Some(0),
                delta: None,
                instance: None,
            };
            watch(
                State(shared.clone()),
                Extension(Caller::Identity("alice".into())),
                Some(Extension(Certificate(Subject::User("alice".into(), der.to_vec())))),
                Query(options),
            )
        };
        assert!(watch_as_alice(&shared, &key(&public)).await.is_ok());

        // Given another key: the certificate it showed no longer stands.
        shared.store.lock().unwrap().store.apply(identity(&given)).unwrap();
        let ended = watch_as_alice(&shared, &key(&public)).await;
        assert_eq!(outcome(ended), "unauthorized");
        assert!(watch_as_alice(&shared, &key(&given)).await.is_ok());

        // Deleted while a watch waits: that watch is told no more once the wait is over. The
        // watch is polled first, so it has passed the Roles check before the delete runs.
        let after = *shared.generation.borrow();
        let options = WatchOptions {
            after: Some(after),
            kind: None,
            wait: Some(30),
            delta: None,
            instance: None,
        };
        let watching = watch(
            State(shared.clone()),
            Extension(Caller::Identity("alice".into())),
            Some(Extension(Certificate(Subject::User("alice".into(), key(&given))))),
            Query(options),
        );
        let deleting = async {
            shared.store.lock().unwrap().store.delete("Identity/alice").unwrap();
            shared.generation.send_modify(|g| *g += 1);
        };
        let (ended, ()) = tokio::join!(watching, deleting);
        assert_eq!(outcome(ended), "unauthorized");
        // Asked afresh, with no Identity to be bound to, it is refused by the Roles check.
        let fresh = outcome(watch_as_alice(&shared, &key(&given)).await);
        assert!(fresh.starts_with("refused"), "{fresh}");
        let entries = shared.audit.tail(10).unwrap();
        let refused = entries
            .iter()
            .filter(|e| e["who"] == "alice" && e["ok"] == false)
            .count();
        assert!(refused >= 2, "{entries:?}");
        assert!(
            entries
                .iter()
                .any(|e| e["verb"] == "watch" && e["what"][0] == "Identity/alice")
        );
    }

    /// A Workload's pod watches as its Identity, by what the store says of it: once the
    /// Workload is deleted its watch is told no more.
    #[tokio::test]
    async fn a_watch_by_a_workloads_pod_stands_while_the_store_says_so() {
        let dir = crate::scratch::Scratch::new("kithd-watch-workload");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let cluster = "
apiVersion: kith.dev/v1
kind: Node
metadata: {name: beta}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: gateway}
spec: {workloads: [{namespace: web}]}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: {name: proxy, namespace: web}
spec: {identity: gateway, template: {containers: [{name: c, image: i}]}}
---
apiVersion: kith.dev/v1
kind: Role
metadata: {name: reader}
spec: {rules: [{kinds: ['*'], verbs: [get, list, watch]}]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: gateway-reader}
spec: {role: reader, subjects: [gateway]}
";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(cluster).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            let placed = serde_json::json!({ "nodes": { "0": "beta" } });
            state.store.set_status("Workload/web/proxy", Some(placed)).unwrap();
        }
        let pod = Subject::Workload {
            identity: "gateway".into(),
            namespace: "web".into(),
            name: "proxy".into(),
            node: "beta".into(),
        };
        let watch_as_pod = |shared: &Arc<Shared>| {
            let after = *shared.generation.borrow() + 1;
            let options = WatchOptions {
                after: Some(after),
                kind: None,
                wait: Some(0),
                delta: None,
                instance: None,
            };
            watch(
                State(shared.clone()),
                Extension(Caller::Identity("gateway".into())),
                Some(Extension(Certificate(pod.clone()))),
                Query(options),
            )
        };
        assert!(watch_as_pod(&shared).await.is_ok());
        shared.store.lock().unwrap().store.delete("Workload/web/proxy").unwrap();
        assert!(matches!(watch_as_pod(&shared).await, Err(ApiError::Unauthorized(_))));
    }

    /// With the four turns taken a fifth dry run waits (it is not refused), goes on when one
    /// is given back, and changes nothing in the store.
    #[tokio::test]
    async fn dry_runs_wait_for_one_of_four() {
        let dir = crate::scratch::Scratch::new("kithd-dry");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let resource = serde_json::from_value::<Resource>(serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "ConfigMap", "metadata": { "name": "c" }, "spec": {}
        }))
        .unwrap();
        let dry = || plan(&shared, &Caller::Admin, vec![resource.clone()]);
        let mut held: Vec<_> = Vec::new();
        for _ in 0..crate::DRY_RUNS {
            held.push(shared.dry_runs.acquire().await.unwrap());
        }
        assert!(tokio::time::timeout(Duration::from_millis(300), dry()).await.is_err());
        held.pop();
        let changes = tokio::time::timeout(Duration::from_secs(10), dry())
            .await
            .unwrap()
            .ok()
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, kith_api::store::Action::Created);
        assert_eq!(shared.dry_runs.available_permits(), 1);
        assert!(shared.store.lock().unwrap().store.get("ConfigMap/default/c").is_none());
    }

    #[tokio::test]
    async fn restarting_a_replica_that_runs_nothing_is_not_found_on_a_daemon_with_no_cluster() {
        let dir = crate::scratch::Scratch::new("kithd-restart-none");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let source = "
apiVersion: kith.dev/v1
kind: Workload
metadata: {name: web, namespace: default}
spec: {replicas: 1, template: {containers: [{name: c, image: i}]}}
";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(source).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            // One unit, of replica 0: the only replica this daemon runs.
            let running = serde_json::json!({ "containers": [{ "name": "c", "replica": 0, "state": "running" }] });
            state.store.set_status("Workload/default/web", Some(running)).unwrap();
        }
        let key = "Workload/default/web";
        // Replica 999 runs nowhere. It must be refused, not queued and answered as restarting.
        let refused = restart_replica(&shared, &Caller::Admin, key, 999, false).await;
        let answered_ok = refused.is_ok();
        assert!(
            matches!(refused, Err(ApiError::Store(Error::NotFound(_)))),
            "answered ok: {answered_ok}"
        );
        assert!(shared.restarts.lock().unwrap().is_empty());
        // Replica 0 runs here, so it is still restarted.
        assert!(restart_replica(&shared, &Caller::Admin, key, 0, false).await.is_ok());
        assert!(shared.restarts.lock().unwrap().contains(&(key.to_string(), 0)));
    }

    /// A replica's unit counts for it only on the node `status.nodes` names for the replica (the
    /// replica is moving, and the unit on the old node is not one that runs). A unit that names no
    /// node, from an older kithd, is taken as it is.
    #[tokio::test]
    async fn restarting_a_replica_counts_the_unit_on_the_node_that_runs_it() {
        let dir = crate::scratch::Scratch::new("kithd-restart-node");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let source = "
apiVersion: kith.dev/v1
kind: Workload
metadata: {name: web, namespace: default}
spec: {replicas: 1, template: {containers: [{name: c, image: i}]}}
";
        let key = "Workload/default/web";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(source).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            let moving = serde_json::json!({
                "containers": [{ "name": "c", "replica": 0, "node": "b", "state": "running" }],
                "nodes": { "0": "a" },
            });
            state.store.set_status(key, Some(moving)).unwrap();
        }
        // The unit is on b, and the replica is a's: nothing runs here for it.
        let moving = restart_replica(&shared, &Caller::Admin, key, 0, false).await;
        assert!(
            matches!(moving, Err(ApiError::Store(Error::NotFound(_)))),
            "b's unit is not a's replica"
        );
        {
            let mut state = shared.store.lock().unwrap();
            let older = serde_json::json!({
                "containers": [{ "name": "c", "replica": 0, "state": "running" }],
                "nodes": { "0": "a" },
            });
            state.store.set_status(key, Some(older)).unwrap();
        }
        // A unit with no node is as it was: it is found (here it is a's, on another node, so it is passed on).
        let older = restart_replica(&shared, &Caller::Admin, key, 0, false).await;
        assert!(
            !matches!(older, Err(ApiError::Store(Error::NotFound(_)))),
            "{}",
            older.is_ok()
        );
    }

    /// A move is asked through its route, as the local socket serves it, of a leader that hears from its nodes:
    /// the record is in the status. A node not heard from, or lost, takes none.
    #[tokio::test]
    async fn a_move_is_asked_through_its_route_of_a_leader_that_hears_from_its_nodes() {
        use crate::cluster::pinned_peer::{node, shared_with};
        use std::time::Instant;
        let ca = crate::pki::Ca::create().unwrap();
        let _ = rustls::crypto::ring::default_provider().install_default();
        let shared = shared_with("api-migrate", node(&ca, "a"), &[]).await;
        let id = shared.raft.metrics().borrow().id;
        let one = std::collections::BTreeMap::from([(id, kith_store::openraft::BasicNode::new(""))]);
        shared.raft.initialize(one).await.unwrap();
        let leads = shared.raft.wait(Some(Duration::from_secs(20)));
        leads.current_leader(id, "leads").await.unwrap();
        let key = "Workload/default/vm";
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: vm }
spec: { template: { vms: [{ name: machine, memory: 16Mi, disks: [{ path: /srv/os.img, readOnly: true }] }] } }
";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(source).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            state.store.mark_fields();
            let vms = serde_json::json!({ "vms": { "cpu": "1f", "qemu": "9.1.0" } });
            for node in ["Node/a", "Node/b"] {
                state.store.set_status(node, Some(vms.clone())).unwrap();
            }
            let on_a = serde_json::json!({ "nodes": { "0": "a" } });
            state.store.set_status(key, Some(on_a)).unwrap();
        }
        let local = router(shared.clone()).layer(axum::middleware::from_fn_with_state(
            shared.clone(),
            crate::access_sign::local,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move { drop(axum::serve(listener, local).await) });
        let ask = || async {
            let url = format!("http://{at}/v1/migrate/{key}?replica=0&to=b");
            let reply = reqwest::Client::new().post(url).send().await.unwrap();
            (reply.status().as_u16(), reply.text().await.unwrap())
        };
        let (status, said) = ask().await;
        assert!(
            status == 422 && said.contains("node b is not Ready"),
            "{status}: {said}"
        );
        shared.members.hear("b", Instant::now() - crate::members::GRACE * 2);
        let (status, said) = ask().await;
        assert!(
            status == 422 && said.contains("node b is not Ready"),
            "{status}: {said}"
        );
        shared.members.hear("b", Instant::now());
        let (status, said) = ask().await;
        assert_eq!(status, 200, "{said}");
        let record = shared
            .store
            .lock()
            .unwrap()
            .store
            .get(key)
            .unwrap()
            .status
            .clone()
            .unwrap();
        let record = &record["migrations"]["0"];
        assert_eq!(
            (record["to"].as_str(), record["phase"].as_str()),
            (Some("b"), Some("asked"))
        );
        let (status, said) = ask().await;
        assert!(status == 409 && said.contains("already migrating"), "{status}: {said}");
    }

    /// What a node's answer to a passed-on request is here: a 404 is the other node's word that the
    /// thing is not there, so not found; another refusal, or none, is an I/O error; an answer is kept.
    #[tokio::test]
    async fn a_passed_on_404_is_not_found_a_403_a_refusal_and_others_are_io_errors() {
        let answer = |status: u16| {
            let response = axum::http::Response::builder()
                .status(status)
                .body(String::new())
                .unwrap();
            Ok::<_, reqwest::Error>(reqwest::Response::from(response))
        };
        let asked = |status: u16| passed_on_answer(answer(status), "Workload/default/web replica 0", "b");
        assert!(matches!(asked(404).await, Err(ApiError::Store(Error::NotFound(_)))));
        assert!(matches!(asked(403).await, Err(ApiError::Refused(why)) if why.contains("node b")));
        assert!(matches!(asked(500).await, Err(ApiError::Store(Error::Io(_)))));
        assert!(asked(200).await.is_ok());
    }

    #[test]
    fn log_chunks() {
        let path = std::env::temp_dir().join(format!("kithd-chunk-{}", std::process::id()));
        assert_eq!(log_chunk(&path, None, None).unwrap(), (String::new(), 0));
        std::fs::write(&path, "one\ntwo\nthree\n").unwrap();
        let chunk = |offset, tail| log_chunk(&path, offset, tail).unwrap();
        assert_eq!(chunk(None, None), ("one\ntwo\nthree\n".into(), 14));
        assert_eq!(chunk(Some(4), None), ("two\nthree\n".into(), 14));
        assert_eq!(chunk(Some(14), None), (String::new(), 14));
        // An offset from before the file was moved aside starts over.
        assert_eq!(chunk(Some(99), None).1, 14);
        assert_eq!(chunk(None, Some(0)), (String::new(), 14));
        assert_eq!(chunk(None, Some(1)), ("three\n".into(), 14));
        assert_eq!(chunk(None, Some(2)), ("two\nthree\n".into(), 14));
        assert_eq!(chunk(None, Some(9)), ("one\ntwo\nthree\n".into(), 14));
        // However many lines are asked for, it is the file that bounds the work.
        assert_eq!(chunk(None, Some(u64::MAX)), ("one\ntwo\nthree\n".into(), 14));
        // Half a character waits for its other half.
        std::fs::write(&path, [b'a', 0xC3]).unwrap();
        assert_eq!(chunk(None, None), ("a".into(), 1));
        std::fs::remove_file(&path).unwrap();
    }

    /// What a Workload's replica wrote is read after it is stopped (`replicas: 0`, which `docker stop` of a
    /// `--restart always` container is), as `docker logs` of a stopped container is: from the file of the
    /// generation that wrote last. A replica that left no file here is still said not to be there, and so is
    /// one past the last of a Workload that runs.
    #[tokio::test]
    async fn the_log_of_a_stopped_workload_is_read_while_its_file_is_there() {
        let dir = crate::scratch::Scratch::new("kithd-stopped-log");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let web = |replicas: u32| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{name: web}}\nspec: {{replicas: {replicas}, template: {{containers: [{{name: main, image: img}}]}}}}\n"
            )
        };
        std::fs::create_dir_all(&shared.logs).unwrap();
        let file = |name: &str| shared.logs.join(name);
        std::fs::write(file("w_default_web_0_main.out"), "one\n").unwrap();
        let asked = async |replica: u32| {
            let options = LogOptions {
                replica,
                ..LogOptions::default()
            };
            output(&shared, &Caller::Admin, "Workload/default/web", &options).await
        };
        let said = |reply: Reply<serde_json::Value>| {
            let Ok(Json(chunk)) = reply else {
                panic!("its output is refused")
            };
            (chunk["data"].as_str().unwrap().to_string(), chunk["more"] == true)
        };
        put(&shared, &web(1)).await;
        assert_eq!(said(asked(0).await).0, "one\n");
        assert!(asked(1).await.is_err(), "it runs, and has no replica 1");

        put(&shared, &web(0)).await;
        assert_eq!(
            said(asked(0).await),
            ("one\n".into(), false),
            "stopped: nothing more comes"
        );
        assert!(asked(1).await.is_err(), "a replica that left nothing is not there");

        // A rolling update had replaced it: its second generation wrote last, and that is what is read.
        std::fs::write(file("w_default_web_0b_main.err"), "two\n").unwrap();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let second = std::fs::File::options()
            .write(true)
            .open(file("w_default_web_0b_main.err"))
            .unwrap();
        second.set_modified(later).unwrap();
        assert_eq!(
            said(asked(0).await).0,
            "",
            "the second generation's stdout, which has none"
        );
        let errors = LogOptions {
            stderr: true,
            ..LogOptions::default()
        };
        let reply = output(&shared, &Caller::Admin, "Workload/default/web", &errors).await;
        assert_eq!(said(reply).0, "two\n");
    }

    /// A drain is an apply of the Node: who may not apply Nodes drains none, who may only
    /// read sees the plan and changes nothing, both are in the audit log; a node that does
    /// not exist is not an empty node, and a worker's view is not asked for a plan.
    #[tokio::test]
    async fn replicas_move_rejects_a_non_replica_and_requires_an_administrator() {
        let root = crate::scratch::Scratch::new("kith-volume-move");
        let shared = crate::replica(None, &root, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let key = "Volume/default/data";
        {
            let mut state = shared.store.lock().unwrap();
            let volume = serde_json::json!({
                "apiVersion":"kith.dev/v1","kind":"Volume","metadata":{"name":"data"},
                "spec":{"node":"a","path":"dir","replicas":2}
            });
            state.store.apply(serde_json::from_value(volume).unwrap()).unwrap();
            state
                .store
                .set_status(key, Some(serde_json::json!({"primary":"a","replicas":["b"]})))
                .unwrap();
        }
        let ask = |who, to: &str| {
            volume_move(
                State(shared.clone()),
                Extension(who),
                Path(("default".into(), "data".into())),
                Query(Move { to: to.into() }),
            )
        };
        assert!(matches!(
            ask(Caller::Identity("bob".into()), "b").await,
            Err(ApiError::Refused(_))
        ));
        assert!(ask(Caller::Admin, "a").await.is_err());
        assert!(ask(Caller::Admin, "c").await.is_err());
        assert!(ask(Caller::Admin, "b").await.is_ok());
        {
            let state = shared.store.lock().unwrap();
            let status = state.store.get(key).unwrap().status.as_ref().unwrap();
            assert_eq!(status["move"], "b");
            assert_eq!(status["primary"], "a");
        }
    }

    /// A role that names one node (`names: [n1]`) lets its Identity drain that node and no other,
    /// as it may apply that node (the finding on drain): the drain route asked for every Node.
    #[tokio::test]
    async fn drain_follows_the_names_a_role_gives() {
        let dir = crate::scratch::Scratch::new("kithd-drain-names");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: {name: n1}
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: {name: n2}
spec: {}
---
apiVersion: kith.dev/v1
kind: Role
metadata: {name: one-node}
spec:
  rules:
    - {kinds: [Node], verbs: [apply, get], names: [n1]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: carol-one}
spec: {role: one-node, subjects: [carol]}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: carol}
spec: {}
";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(source).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let carol = || Extension(Caller::Identity("carol".into()));
        let set = |node: &str| {
            let options = Query(DrainOptions { step: "drain".into() });
            drain_set(State(shared.clone()), carol(), Path(node.to_string()), options)
        };
        let status = |e: ApiError| e.into_response().status().as_u16();
        assert!(set("n1").await.is_ok(), "the node it may apply is drained");
        assert_eq!(set("n2").await.map(drop).map_err(status), Err(403));
    }

    #[tokio::test]
    async fn drain_is_an_apply_of_the_node_by_who_may_and_is_audited() {
        let dir = crate::scratch::Scratch::new("kithd-drain-may");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: {name: n1}
spec: {}
---
apiVersion: kith.dev/v1
kind: Role
metadata: {name: looker}
spec:
  rules:
    - {kinds: [Node], verbs: [get]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: bob-looker}
spec: {role: looker, subjects: [bob]}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: bob}
spec: {}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: eve}
spec: {}
";
        {
            let mut state = shared.store.lock().unwrap();
            for resource in kith_api::Resource::from_source(source).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
        }
        let who = |name: &str| Extension(Caller::Identity(name.into()));
        let plan = |caller: Extension<Caller>, node: &str| {
            drain_plan(
                State(shared.clone()),
                caller,
                Path(node.to_string()),
                Query(PlanOptions::default()),
            )
        };
        let set = |caller: Extension<Caller>, step: &str| {
            let options = Query(DrainOptions { step: step.into() });
            drain_set(State(shared.clone()), caller, Path("n1".to_string()), options)
        };
        let status = |e: ApiError| e.into_response().status().as_u16();
        let spec = || shared.store.lock().unwrap().store.get("Node/n1").unwrap().spec.clone();

        // Who has no right on Nodes: neither the plan nor the drain.
        assert_eq!(plan(who("eve"), "n1").await.map(drop).map_err(status), Err(403));
        assert_eq!(set(who("eve"), "drain").await.map(drop).map_err(status), Err(403));
        // Who may read Nodes: the plan, not the drain.
        assert!(plan(who("bob"), "n1").await.is_ok());
        assert_eq!(set(who("bob"), "drain").await.map(drop).map_err(status), Err(403));
        assert!(
            spec()["taints"].is_null() && spec()["unschedulable"].is_null(),
            "{}",
            spec()
        );
        // A node that is not there is not a node with nothing on it.
        assert_eq!(
            plan(Extension(Caller::Admin), "n2").await.map(drop).map_err(status),
            Err(404)
        );
        // Who may apply Nodes: drained, then undrained, each written down.
        assert!(set(Extension(Caller::Admin), "drain").await.is_ok());
        assert_eq!(spec()["unschedulable"], true);
        assert!(spec()["taints"].to_string().contains("kith.dev/drain"), "{}", spec());
        assert!(set(Extension(Caller::Admin), "undrain").await.is_ok());
        assert!(!spec().to_string().contains("kith.dev/drain"), "{}", spec());
        let entries = shared.audit.tail(20).unwrap();
        let about = |ok: bool, who: &str| {
            let is = |e: &&serde_json::Value| e["ok"] == ok && e["who"] == who && e.to_string().contains("Node");
            entries.iter().filter(is).count()
        };
        assert!(about(false, "eve") >= 2 && about(false, "bob") >= 1, "{entries:?}");
        assert!(
            entries
                .iter()
                .filter(|e| e["ok"] == true && e.to_string().contains("Node/n1"))
                .count()
                >= 2,
            "{entries:?}"
        );
        // A worker runs from a view: what it has of the store is short, so it plans nothing.
        shared.view.send_replace(Some(1));
        assert_eq!(
            plan(Extension(Caller::Admin), "n1").await.map(drop).map_err(status),
            Err(403)
        );
        assert_eq!(
            set(Extension(Caller::Admin), "drain").await.map(drop).map_err(status),
            Err(403)
        );
    }
}

#[derive(Deserialize)]
struct Push {
    /// The repository: `oci://HOST/PATH`.
    to: String,
    files: std::collections::BTreeMap<String, String>,
    signature: Option<String>,
    /// Not a package but files for a Source to sync: the name and tag to push them as.
    source: Option<(String, String)>,
    /// The user name and password the registry is to be asked with, where it wants one.
    login: Option<crate::registry::Login>,
}

/// Put a package (or a Source's files) in a registry, from here: kithd has what it
/// takes to talk to one, and `kith` does not. The signature is made by whoever asks;
/// no key comes here.
// Reaching a registry through kithd, either way, takes `apply` on `Package`.
async fn push(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Json(asked): Json<Push>,
) -> Reply<String> {
    permit(&shared, &caller, Verb::Apply, |_| vec![("Package".into(), None)])?;
    let invalid = |e| ApiError::Store(Error::Invalid(e));
    let (name, version, blob) = match asked.source {
        Some((name, tag)) => {
            kith_packages::artifact::plain(&asked.files).map_err(invalid)?;
            (name, tag, serde_json::to_vec(&asked.files).expect("text by text"))
        }
        None => {
            let package = kith_packages::Package::from_files(asked.files).map_err(invalid)?;
            let blob = package.blob();
            (package.meta.name, package.meta.version, blob)
        }
    };
    let what = vec![format!("{name}:{version} to {}", asked.to)];
    // (As a pull: an Identity names only registries outside this node and its networks.)
    let outward = !matches!(caller, Caller::Admin);
    let pushed = crate::registry::push(&asked.to, &name, &version, blob, asked.signature, outward, asked.login);
    let pushed = pushed.await;
    shared
        .audit
        .record(&caller, "push", what, pushed.as_ref().map(drop).map_err(String::clone));
    pushed.map(Json).map_err(|e| ApiError::Store(Error::Io(e)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pull {
    from: String,
    name: String,
    version: String,
    /// The key the package must be signed with; none: it is taken as it comes.
    public_key: Option<String>,
    /// As a push's.
    login: Option<crate::registry::Login>,
}

/// A package's files from a registry, its signature checked when a key is given.
async fn pull(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Json(asked): Json<Pull>,
) -> Reply<std::collections::BTreeMap<String, String>> {
    permit(&shared, &caller, Verb::Apply, |_| vec![("Package".into(), None)])?;
    // (An Identity names any registry it likes: only outside ones, as a namespace's Source.)
    let outward = !matches!(caller, Caller::Admin);
    let login = asked.login.as_ref();
    let fetched = crate::registry::pull_as(&asked.from, &asked.name, &asked.version, outward, login).await;
    let (blob, signature) = fetched.map_err(|e| ApiError::Store(Error::Io(e.into())))?;
    let package = crate::registry::checked(
        &blob,
        signature.as_deref(),
        asked.public_key.as_deref(),
        &asked.name,
        &asked.version,
    );
    package
        .map(|package| Json(package.files))
        .map_err(|e| ApiError::Store(Error::Invalid(e)))
}

#[cfg(test)]
mod stored_pseudo_right_tests {
    use super::*;
    use std::time::Duration;

    fn right(kind: &str) -> Right {
        (Verb::Apply, kind.to_string(), None, None)
    }

    /// While a KindDefinition named `Unconfined` is stored, the pseudo-right itself (the Apply with no
    /// namespace and no name) is held by no one; the objects of that kind are the admin's to read,
    /// change and delete, so that the definition can be deleted after them.
    #[test]
    fn a_stored_unconfined_kind_holds_back_only_the_pseudo_right() {
        let pseudo = right(kith_api::kinds::UNCONFINED);
        assert!(held_by_stored(&pseudo, true), "the right itself is held back");
        assert!(
            !held_by_stored(&pseudo, false),
            "nothing is held back without one stored"
        );
        let object = |verb: Verb| {
            (
                verb,
                kith_api::kinds::UNCONFINED.to_string(),
                Some("default".to_string()),
                Some("x".to_string()),
            )
        };
        for verb in [Verb::Get, Verb::Apply, Verb::Delete] {
            assert!(
                !held_by_stored(&object(verb.clone()), true),
                "{verb:?} of an object is not the right"
            );
        }
        assert!(!held_by_stored(&right("Workload"), true));
    }

    /// The request's edge holds back the pseudo-right while a KindDefinition named `Unconfined` is stored, and
    /// the same entry is admitted at apply: `refused` is what every member runs at apply, so it stays as main has
    /// it, and only the request's own decision (`allowed`, through `unheld`) holds the right back (K-43 review).
    #[tokio::test]
    async fn at_apply_an_entry_the_request_edge_holds_back_is_admitted() {
        let dir = crate::scratch::Scratch::new("kithd-unconfined-apply");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let setup = "
apiVersion: kith.dev/v1
kind: KindDefinition
metadata: { name: unconfined }
spec: { group: games.example.com, version: v1, kind: Unconfined, schema: { type: object } }
---
apiVersion: kith.dev/v1
kind: Role
metadata: {name: unconfined}
spec: {rules: [{kinds: [Workload, Unconfined], verbs: [apply]}]}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {name: carol-unconfined}
spec: {role: unconfined, subjects: [carol]}
---
apiVersion: kith.dev/v1
kind: Identity
metadata: {name: carol}
spec: {}
";
        let loose = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {name: w}\nspec: {template: {containers: [{name: a, image: x, seccomp: {unconfined: true}}]}}\n";
        let resources: Vec<Resource> = Resource::from_source(loose)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        let command = kith_store::Command::Apply {
            resources: resources.clone(),
            at: kith_api::store::now(),
        };
        let carol = Caller::Identity("carol".into());
        {
            let mut state = shared.store.lock().unwrap();
            for resource in Resource::from_source(setup).unwrap() {
                state.store.apply(resource.unwrap()).unwrap();
            }
            // The request's edge: the pseudo-right is held back while the definition is stored.
            let asks = takes(&state.store, &resources);
            let grants = Grants::of(&carol, &state.store);
            let held = unheld(asks, &state.store, |(verb, kind, namespace, name)| {
                grants.may(verb, kind, namespace.as_deref(), name.as_deref())
            });
            assert!(held.is_some(), "the request edge holds the entry back");
            // At apply, every member decides it so: admitted, as main admits it.
            assert_eq!(refused(&state.store, &carol, &command), None);
        }
    }

    /// The first of `rights` not held: a grant `may` does not give, or the pseudo-right while one is
    /// stored. Here nothing is granted but Workloads, so the Job is the one not held.
    #[test]
    fn the_first_unheld_right_is_one_the_grants_do_not_give_or_the_stored_pseudo_right() {
        let mut store = kith_api::store::Store::default();
        let workloads = |r: &Right| r.1 == "Workload";
        assert_eq!(unheld(vec![right("Workload")], &store, workloads), None);
        assert_eq!(unheld(vec![right("Job")], &store, workloads), Some(right("Job")));
        let stored = kith_api::Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: { name: unconfined }\nspec: { group: games.example.com, version: v1, kind: Unconfined, schema: { type: object } }\n",
        )
        .unwrap()
        .remove(0)
        .unwrap();
        store.apply_all(vec![stored]).unwrap();
        let everything = |_: &Right| true;
        assert_eq!(unheld(vec![right("Workload")], &store, everything), None);
        assert_eq!(
            unheld(vec![right(kith_api::kinds::UNCONFINED)], &store, everything),
            Some(right(kith_api::kinds::UNCONFINED))
        );
    }

    /// A KindDefinition stored under a pseudo-right's name is found by `stored_unconfined` and named by
    /// `reserved_definitions`, so an admin is told at start; an ordinary kind is neither.
    #[test]
    fn a_stored_pseudo_right_kind_is_found_and_named() {
        let definition = |kind: &str| {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: {{ name: {} }}\nspec: {{ group: games.example.com, version: v1, kind: {kind}, schema: {{ type: object }} }}\n",
                kind.to_lowercase()
            );
            kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap()
        };
        let mut store = kith_api::store::Store::default();
        store.apply_all(vec![definition("GameServer")]).unwrap();
        assert!(!stored_unconfined(&store));
        assert!(reserved_definitions(&store).is_empty());
        // Replay takes it: the check that refuses it is the submission's.
        store.apply_all(vec![definition("Unconfined")]).unwrap();
        assert!(stored_unconfined(&store));
        assert_eq!(reserved_definitions(&store), ["KindDefinition/unconfined"]);
    }

    /// The upgrade path, through the handlers an admin calls: an older version logged a KindDefinition
    /// `Unconfined` and an object of it. With both stored, the admin deletes the object, then the
    /// definition; neither refusal is the pseudo-right's (the object's kind is no grant's).
    #[tokio::test]
    async fn an_admin_deletes_an_object_of_a_stored_unconfined_kind_and_then_its_definition() {
        let dir = crate::scratch::Scratch::new("kithd-stored-unconfined");
        let shared = crate::replica(None, &dir, Duration::from_secs(300)).await.unwrap();
        let logged = kith_api::Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: { name: unconfined }\nspec: { group: games.example.com, version: v1, kind: Unconfined, schema: { type: object } }\n",
        )
        .unwrap()
        .remove(0)
        .unwrap();
        let object = kith_api::Resource::from_source(
            "apiVersion: games.example.com/v1\nkind: Unconfined\nmetadata: { name: x }\nspec: {}\n",
        )
        .unwrap()
        .remove(0)
        .unwrap();
        // Stored as an older version stored them: the submission's refusal is not on replay.
        shared
            .store
            .lock()
            .expect("nothing panics holding the store")
            .store
            .apply_all(vec![logged, object])
            .unwrap();
        let object = deleted(&shared, &Caller::Admin, "Unconfined/default/x".into()).await;
        assert!(object.is_ok(), "the object is deleted");
        let definition = deleted(&shared, &Caller::Admin, "KindDefinition/unconfined".into()).await;
        assert!(definition.is_ok(), "then its definition");
    }
}
