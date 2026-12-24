//! Signed callers (docs/adr-taken-node.md, "What a signature binds"): a node's word for who
//! asked is taken, under the Cluster's `spec.signing: required`, only with the asker's own
//! signature over the request, passed on unchanged. A taken node can still name anyone; it
//! cannot sign as them.
//!
//! The header: `x-kith-signed: v1; who=<name>; target=<node or *>; expires=<seconds>;
//! nonce=<32 hex>; sig=<base64>`, over [`bytes`]. `who` is "local socket" (checked against
//! the Cluster's `spec.adminKey`, Ed25519) or an Identity (its `publicKey`, P-256 ECDSA).

use crate::Shared;
use crate::access::Caller;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use kith_api::Resource;
use kith_api::store::Store;
use kith_store::Command;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

/// The header a signer puts on its request, and every node passes on unchanged.
pub const SIGNED: &str = "x-kith-signed";

/// The header with a second signature, for the node a read is passed on to ([`pass_on_there`]).
pub const THERE: &str = kith_api::SIGNED_THERE;

/// How far past this node's clock a signature may say it lasts: a signer's clock that runs
/// fast. Past it the header is refused, so the nonce cache holds at most this long.
const AHEAD: u64 = 600;

/// The most of a signed request's body held to be hashed: the largest any route takes
/// (`/v1/netboot`).
// ponytail: a signed body is held whole while it is checked; hash it as it streams if large
// signed uploads become common.
const LIMIT: usize = 96 << 20;

/// The MiB of signed bodies held at once before their signatures are checked: callers whose
/// signatures do not hold (a taken node sending many large ones) wait for each other here,
/// instead of each holding [`LIMIT`].
const ROOM: usize = 128;

/// The MiB the TLS port's signed bodies may hold for one node that sends them, so that no one
/// node fills [`ROOM`] for the others.
const PER_NODE: usize = 96;

/// The MiB the signed bodies of Identities may hold at once, all together: a room of their own, so that
/// no person or pod takes any of what the nodes, or the admin's socket, wait for.
const IDENTITIES_ROOM: usize = 64;

/// The MiB apart from [`IDENTITIES_ROOM`] for bodies that say they are of one MiB at most, as nearly every
/// change is, so that those who fill that room with large ones do not hold these up.
const SMALL_ROOM: usize = 16;

/// The most of a signed body an Identity sends (what an apply takes: `api::router`), and all that
/// one Identity may hold of [`IDENTITIES_ROOM`], however many requests it sends.
const PER_IDENTITY: usize = 16 << 20;

/// How long a signed body may go without a byte of it arriving (a peer that stops sending holds
/// its room no longer than this): the patience every other body is given (`raft.rs`).
const BODY_PATIENCE: std::time::Duration = crate::raft::BODY_PATIENCE;

/// How long a signed body waits for its room before it is answered 503, the same as its patience.
const ROOM_PATIENCE: std::time::Duration = crate::raft::BODY_PATIENCE;

/// The rate, in bytes a second, a signed body must at least keep up to be read whole: its whole
/// deadline is [`BODY_PATIENCE`] plus its declared size at this rate. A slow honest upload over a
/// WAN link still passes (a 64 MiB body at 256 KiB/s takes 256 s, its deadline 271 s); at 1 MiB/s it
/// was cut off (K-11 review).
const MIN_RATE: usize = if cfg!(test) { 16 << 10 } else { 256 << 10 };

/// The rate a signed body that does not declare its length is held to: main's, which is also what a
/// body of an unknown size was given before the floor (K-43 review: it is not given the floor's time).
const UNDECLARED_RATE: usize = 1 << 20;

/// The deadline a signed body of `most` bytes has for all of it (see [`read`]): a body that declares its
/// length is held to [`MIN_RATE`], and one that does not to [`UNDECLARED_RATE`].
fn body_deadline(most: usize, declared: bool) -> std::time::Duration {
    let rate = if declared { MIN_RATE } else { UNDECLARED_RATE };
    BODY_PATIENCE + std::time::Duration::from_secs((most / rate) as u64)
}

/// The rooms a signed body is read into: the room of the kind of request (the admin's socket's,
/// or the TLS port's, the nodes' or the Identities'), and, on the TLS port, the share of that room
/// its sender may hold.
#[derive(Clone)]
pub struct Rooms {
    all: Arc<tokio::sync::Semaphore>,
    node: Option<Arc<tokio::sync::Semaphore>>,
    /// The most of one body that is read.
    most: usize,
}

/// The rooms of the admin's socket: a peer node holds none of them.
static LOCAL: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(ROOM)));

/// The room of the TLS port, which every peer node shares.
static PEERS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(ROOM)));

/// The room of the TLS port that Identities share, apart from the nodes'.
static IDENTITIES: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(IDENTITIES_ROOM)));

/// The room for the small bodies of Identities.
static SMALL: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(SMALL_ROOM)));

/// Each node's and each Identity's share of its room on the TLS port, for as long as any of it is held.
static SHARES: std::sync::LazyLock<Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

impl Rooms {
    /// The admin's socket's room.
    pub fn local() -> Rooms {
        Rooms {
            all: LOCAL.clone(),
            node: None,
            most: LIMIT,
        }
    }

    /// The TLS port's room, for a request `node` sent.
    pub fn peer(node: &str) -> Rooms {
        Rooms {
            all: PEERS.clone(),
            node: Some(share(node.to_string(), PER_NODE)),
            most: LIMIT,
        }
    }

    /// The Identities' room, for a request the Identity `name` sent whose body says it is `length` bytes:
    /// the small bodies' for one of a MiB at most. (No node has a name with a space.)
    pub fn identity(name: &str, length: Option<&str>) -> Rooms {
        let small = length.and_then(|length| length.parse::<usize>().ok());
        match small.is_some_and(|length| length <= 1 << 20) {
            true => Rooms {
                all: SMALL.clone(),
                node: Some(share(format!("Identity {name}, small"), 2)),
                most: 1 << 20,
            },
            false => Rooms {
                all: IDENTITIES.clone(),
                node: Some(share(format!("Identity {name}"), PER_IDENTITY >> 20)),
                most: PER_IDENTITY,
            },
        }
    }

    /// `pages` MiB of this room, and of the sender's share: the share first, so that a node
    /// waiting for its own share holds none of the room the others need. Waits [`ROOM_PATIENCE`],
    /// then answers 503 (the request is sent again).
    async fn hold(&self, pages: u32) -> Result<Room, (StatusCode, String)> {
        let wait = async {
            let node = match &self.node {
                Some(node) => Some(
                    node.clone()
                        .acquire_many_owned(pages)
                        .await
                        .expect("the rooms are never closed"),
                ),
                None => None,
            };
            let all = self
                .all
                .clone()
                .acquire_many_owned(pages)
                .await
                .expect("the rooms are never closed");
            Room { all, node, pages }
        };
        let busy = (
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "this node's room for signed requests is full: send it again (none came in {} s)",
                ROOM_PATIENCE.as_secs()
            ),
        );
        tokio::time::timeout(ROOM_PATIENCE, wait).await.map_err(|_| busy)
    }
}

/// The share of `whose` in [`SHARES`], of `pages` MiB. Those nobody holds, or waits for, any of are let go:
/// each would be made again whole.
fn share(whose: String, pages: usize) -> Arc<tokio::sync::Semaphore> {
    let mut shares = SHARES.lock().expect("nothing panics holding the shares");
    shares.retain(|name, share| *name == whose || Arc::strong_count(share) > 1);
    let share = shares.entry(whose);
    share
        .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(pages)))
        .clone()
}

/// The MiB of a room a signed body holds: taken from its kind's room, and from its sender's
/// share, until its signature has been checked and, relayed, until the relay has answered.
#[derive(Debug)]
pub struct Room {
    all: tokio::sync::OwnedSemaphorePermit,
    node: Option<tokio::sync::OwnedSemaphorePermit>,
    /// The MiB held.
    pub pages: u32,
}

impl Room {
    /// Gives back what is held past `pages` (a body that turned out smaller than the room it was
    /// held in for), and keeps the rest.
    fn shrink(mut self, pages: u32) -> Room {
        if pages < self.pages {
            let surplus = (self.pages - pages) as usize;
            drop(self.all.split(surplus));
            if let Some(node) = &mut self.node {
                drop(node.split(surplus));
            }
            self.pages = pages;
        }
        self
    }
}

/// The MiB a body takes from its room while it is read: what its `Content-Length` says, or
/// `most` (its room's) where it says none; and the most of it read.
fn held(length: Option<&str>, most: usize) -> (u32, usize) {
    let bytes = length.and_then(|length| length.parse().ok()).unwrap_or(most).min(most);
    (bytes.div_ceil(1 << 20).max(1) as u32, bytes)
}

/// Why an unsigned hop is refused under `required`, naming the node that passed it.
pub fn unsigned(node: &str) -> String {
    format!(
        "refused: an unsigned caller passed on by node {node}; this cluster requires a signed one \
         (spec.signing: required), so update kith on {node}. kubectl signs nothing: for what runs on another \
         node, give it that node's address, or use kith"
    )
}

/// The nonces this node has taken, each until the signature it came with expires: one seen
/// is refused. Held in memory, bounded by what comes in [`AHEAD`] seconds.
#[derive(Default)]
pub struct Nonces(Mutex<HashMap<String, u64>>);

impl Nonces {
    /// Takes `nonce`, good until `expires`: false where it was taken already.
    fn take(&self, nonce: &str, expires: u64, now: u64) -> bool {
        let mut seen = self.0.lock().expect("nothing panics holding the nonces");
        seen.retain(|_, until| *until >= now);
        match seen.contains_key(nonce) {
            true => false,
            false => seen.insert(nonce.to_string(), expires).is_none(),
        }
    }
}

/// The request a signature is checked against: as it came, before anything reads it.
pub struct Asked<'a> {
    pub method: &'a str,
    /// The path and query, as sent.
    pub path: &'a str,
    pub body: &'a [u8],
}

/// A header read ([`kith_store::header`]: a signed entry in the log carries one too), and
/// its signature decoded.
pub(crate) fn parse(header: &str) -> Result<(kith_store::Header<'_>, Vec<u8>), String> {
    let read = kith_store::header(header)?;
    let sig = base64::engine::general_purpose::STANDARD.decode(read.sig);
    let sig = sig.map_err(|e| format!("{SIGNED}: sig is not base64: {e}"))?;
    Ok((read, sig))
}

/// The bytes a signature is over, each field ending in one `\n`.
pub fn bytes(cluster: &str, target: &str, asked: &Asked, who: &str, expires: u64, nonce: &str) -> String {
    let body = crate::pki::hex(ring::digest::digest(&ring::digest::SHA256, asked.body).as_ref());
    let (method, path) = (asked.method, asked.path);
    format!("kith-signed-v1\n{cluster}\n{target}\n{method}\n{path}\n{body}\n{who}\n{expires}\n{nonce}\n")
}

/// The admin's keys: every Cluster's `spec.adminKey`.
fn admin_keys<'a>(clusters: impl Iterator<Item = &'a serde_json::Value>) -> BTreeSet<String> {
    let keys = clusters.filter_map(|spec| spec["adminKey"].as_str());
    keys.map(str::to_string).collect()
}

/// The admin's key of each Cluster that has one, by its name: any of them signs as the admin.
pub fn admin_keys_by_cluster(store: &Store) -> BTreeMap<&str, &str> {
    let clusters = store.list(Some("Cluster"));
    clusters
        .filter_map(|cluster| Some((cluster.metadata.name.as_str(), cluster.spec["adminKey"].as_str()?)))
        .collect()
}

/// Which of the admin's keys made `signed`, the signature a request came with, by this node's store: as a
/// Cluster's `spec.adminKey` has it. None: it holds no more, or is not the admin's.
pub fn admin_key_of(shared: &Shared, signed: &Signed) -> Option<String> {
    let relay = signed.relay.as_ref()?;
    let id = crate::pki::fingerprint(&shared.cluster.as_ref()?.me.ca).ok()?;
    let asked = Asked {
        method: &relay.method,
        path: &relay.path,
        body: &relay.body,
    };
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let targets = [me(shared), "*"];
    let (who, _, key) = signed_by(&signed.header, &id, &targets, &asked, &state.store).ok()?;
    (who == Caller::Admin).then(|| crate::pki::hex(&key))
}

pub use kith_store::required;

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| (b as char).to_digit(16);
    let pairs = text.as_bytes().chunks(2);
    pairs
        .map(|pair| Some((digit(pair[0])? * 16 + digit(*pair.get(1)?)?) as u8))
        .collect()
}

type Key = (&'static dyn VerificationAlgorithm, Vec<u8>);

/// The point of the P-256 public key `pem` (an Identity's `publicKey`) holds, if it holds one.
fn p256_point(pem: &str) -> Option<Vec<u8>> {
    use rustls::pki_types::pem::PemObject;
    let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from_pem_slice(pem.as_bytes()).ok()?;
    Some(spki.as_ref().strip_prefix(&crate::pki::P256_SPKI[..])?.to_vec())
}

/// Who `who` is, and the keys that sign as them.
fn keys(store: &Store, who: &str) -> Result<(Caller, Vec<Key>), String> {
    match Caller::named(who) {
        Some(Caller::Admin) => {
            let keys = admin_keys(store.list(Some("Cluster")).map(|cluster| &cluster.spec));
            let keys: Vec<Key> = keys
                .iter()
                .filter_map(|key| unhex(key))
                .map(|key| (&signature::ED25519 as _, key))
                .collect();
            match keys.is_empty() {
                true => Err("no Cluster has spec.adminKey: nothing is signed as the local socket".into()),
                false => Ok((Caller::Admin, keys)),
            }
        }
        Some(Caller::Identity(name)) => {
            let identity = store.get(&format!("Identity/{name}"));
            let pem = identity.and_then(|identity| identity.spec["publicKey"].as_str());
            match pem.and_then(p256_point) {
                Some(point) => Ok((
                    Caller::Identity(name),
                    vec![(&signature::ECDSA_P256_SHA256_ASN1 as _, point)],
                )),
                None => Err(format!(
                    "who={name}: there is no Identity {name} with a P-256 publicKey"
                )),
            }
        }
        _ => Err(format!("who={who:?}: only the local socket and an Identity sign yet")),
    }
}

/// Who signed `header` for this request, to one of `targets`, on the cluster `cluster` (its
/// id: the SHA-256 print of its CA certificate), by `store`'s keys, and the header read; or why
/// the signature does not hold. The signature alone: no clock and no nonce, so every node that
/// asks it of a signed entry in the log decides alike ([`admit`]).
pub fn signature<'a>(
    header: &'a str,
    cluster: &str,
    targets: &[&str],
    asked: &Asked,
    store: &Store,
) -> Result<(Caller, kith_store::Header<'a>), String> {
    signed_by(header, cluster, targets, asked, store).map(|(caller, signed, _)| (caller, signed))
}

/// [`signature`], and which of the signer's keys made it (the admin may have several: one in each Cluster).
fn signed_by<'a>(
    header: &'a str,
    cluster: &str,
    targets: &[&str],
    asked: &Asked,
    store: &Store,
) -> Result<(Caller, kith_store::Header<'a>, Vec<u8>), String> {
    let (signed, sig) = parse(header)?;
    if !targets.contains(&signed.target) {
        return Err(format!(
            "signed for {}, not for {}",
            signed.target,
            targets.join(" or ")
        ));
    }
    let (caller, keys) = keys(store, signed.who)?;
    let message = bytes(cluster, signed.target, asked, signed.who, signed.expires, signed.nonce);
    let holds = |(algorithm, key): &Key| {
        UnparsedPublicKey::new(*algorithm, key)
            .verify(message.as_bytes(), &sig)
            .is_ok()
    };
    match keys.into_iter().find(holds) {
        Some((_, key)) => Ok((caller, signed, key)),
        None => Err(format!("the signature is not {}'s over this request", signed.who)),
    }
}

/// Is `signed` neither past `now` nor made to last too far ahead of it?
pub(crate) fn in_time(signed: &kith_store::Header, now: u64) -> Result<(), String> {
    if signed.expires < now {
        return Err(format!("the signature expired {} s ago", now - signed.expires));
    }
    if signed.expires > now + AHEAD {
        return Err(format!(
            "the signature lasts past this node's clock by more than {AHEAD} s"
        ));
    }
    Ok(())
}

/// What `header` says of itself alone, before a byte of the body is read or any room held for it: could it
/// be the admin's, for one of `targets`, now? (The cluster it was made for is in what is signed, and not in
/// the header: [`signature`] finds that.)
fn could_hold(header: &str, targets: &[&str], now: u64) -> Result<(), String> {
    let (signed, _) = parse(header)?;
    if Caller::named(signed.who) != Some(Caller::Admin) {
        return Err(format!(
            "signed by {}: only the admin's signature is taken here",
            signed.who
        ));
    }
    if !targets.contains(&signed.target) {
        return Err(format!(
            "signed for {}, not for {}",
            signed.target,
            targets.join(" or ")
        ));
    }
    in_time(&signed, now)
}

/// [`signature`], and at the edge `now` and this node's `nonces` too: a signature that has
/// expired, lasts too far ahead or was used already does not hold. The nonce is taken only
/// once all else holds.
pub fn verify(
    header: &str,
    cluster: &str,
    targets: &[&str],
    asked: &Asked,
    store: &Store,
    now: u64,
    nonces: &Nonces,
) -> Result<Caller, String> {
    let (caller, signed) = signature(header, cluster, targets, asked, store)?;
    in_time(&signed, now)?;
    if !nonces.take(signed.nonce, signed.expires, now) {
        return Err("the signature was used already".into());
    }
    Ok(caller)
}

/// `text` with each `%XX` read as the byte it stands for, as the router reads a path's key; a
/// `%` that is not of two hex digits, or bytes that are not UTF-8, refuse it.
fn unescaped(text: &str) -> Result<String, String> {
    let (bytes, mut read) = (text.as_bytes(), Vec::with_capacity(text.len()));
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'%' {
            read.push(bytes[at]);
            at += 1;
            continue;
        }
        let byte = bytes
            .get(at + 1..at + 3)
            .and_then(|hex| unhex(std::str::from_utf8(hex).ok()?));
        let byte = byte.ok_or_else(|| format!("{text}: a % that is not two hex digits"))?;
        read.extend(byte);
        at += 3;
    }
    String::from_utf8(read).map_err(|e| format!("{text}: {e}"))
}

/// What a route's query may say. Read for every signed route, at apply, from format 4 on: a field added
/// here is one a build from before does not read, and a value this one cannot read would be refused by it
/// alone, so members would keep two stores. A new word is read behind a format, where its route is made
/// (`now`: `crate::api::delete_command`).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Options {
    #[serde(default)]
    dry_run: bool,
    to: Option<u64>,
}

/// The change `method` on `path` with `body` makes of `store` for `signer`, as `api.rs`'s apply,
/// delete, rollback and drain routes make it (before a kind's admission, and with `at` 0): what a
/// signed entry's command must be. Any other route makes none.
fn derived(store: &Store, signer: &Caller, method: &str, path: &str, body: &[u8]) -> Result<Command, String> {
    let uri: axum::http::Uri = path.parse().map_err(|e| format!("{path}: {e}"))?;
    let query = axum::extract::Query::<Options>::try_from_uri(&uri);
    let options = query.map_err(|e| format!("{path}: {}", e.body_text()))?.0;
    let route = uri.path();
    let applied = |resources: Vec<Resource>| -> Result<Command, String> {
        resources.iter().try_for_each(Resource::submitted_by_node)?;
        if let Some(why) = crate::api::node_key_refused(signer, &resources) {
            return Err(why);
        }
        let resources = crate::api::stamped(store, signer, resources);
        Ok(Command::Apply { resources, at: 0 })
    };
    match method {
        "POST" if let Some((name, step, version)) = kith_api::drain_request(path) => {
            if signer != &Caller::Admin || !body.is_empty() {
                return Err("a signed drain requires the admin and an empty body".into());
            }
            let node = crate::api::drain_node(store, name, step, Some(version)).map_err(|e| e.to_string())?;
            applied(vec![node])
        }
        "POST" if route == "/v1/apply" => {
            if options.dry_run {
                return Err("a dry run writes nothing".into());
            }
            let read = serde_json::from_slice(body).map_err(|e| format!("the body is not resources: {e}"));
            applied(read?)
        }
        "DELETE" if let Some(key) = route.strip_prefix("/v1/resources/") => {
            crate::api::delete_command(store, unescaped(key)?, &uri)
        }
        "POST" if let Some(key) = route.strip_prefix("/v1/rollback/") => {
            let (key, to) = (unescaped(key)?, options.to.ok_or("a rollback names no revision (to)")?);
            if key.starts_with("NodeKey/") {
                return Err("a NodeKey is not rolled back".into());
            }
            if !crate::api::writer_key(&key) {
                return Ok(Command::Rollback { key, to, at: 0 });
            }
            let history = store.history(&key).map_err(|e| e.to_string())?;
            let was = history.iter().find(|was| was.resource.metadata.revision == Some(to));
            let mut was = was
                .ok_or_else(|| format!("{key} has no revision {to}"))?
                .resource
                .clone();
            was.metadata.revision = None;
            applied(vec![was])
        }
        _ => Err(format!("{method} {route} is not a change a signed entry carries")),
    }
}

/// Is `carried` the change `derived` is? An apply's `at` is the leader's, and what a kind's
/// admission module may rewrite (a custom resource's spec, labels and annotations) is taken as
/// carried; all else is as derived.
fn same(store: &Store, derived: Command, carried: &Command) -> Result<(), String> {
    let differs = || "the command it carries is not what its method, path and body make".to_string();
    match (derived, carried) {
        (
            Command::Apply {
                resources: mut ours, ..
            },
            Command::Apply { resources: theirs, .. },
        ) => {
            if ours.len() != theirs.len() {
                return Err(differs());
            }
            for at in crate::controllers::admits(store, &mut ours)? {
                let (ours, theirs) = (&mut ours[at], &theirs[at]);
                ours.spec = theirs.spec.clone();
                ours.metadata.labels = theirs.metadata.labels.clone();
                ours.metadata.annotations = theirs.metadata.annotations.clone();
                // (A module that answers the resource changed drops its status.)
                if theirs.status.is_none() {
                    ours.status = None;
                }
            }
            (ours == *theirs).then_some(()).ok_or_else(differs)
        }
        // (A delete is the DELETE route's: a Volume's is a DeleteVolume from format 6, decided by the
        // same store that decided the derived command, so a signed request meets the one it makes. So is a
        // Release's `?now=true` a DeleteNow from format 8: it is signed as what it is.)
        (Command::Delete { key }, Command::Delete { key: theirs })
        | (Command::DeleteVolume { key }, Command::DeleteVolume { key: theirs })
        | (Command::DeleteNow { key }, Command::DeleteNow { key: theirs })
            if key == *theirs =>
        {
            Ok(())
        }
        (
            Command::Rollback { key, to, .. },
            Command::Rollback {
                key: theirs, to: back, ..
            },
        ) if key == *theirs && to == *back => Ok(()),
        _ => Err(differs()),
    }
}

/// The Identity a certificate route's `path` (`/v1/identities/NAME/certificate`, no query) names.
pub fn certificate_of(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/v1/identities/")?.strip_suffix("/certificate")?;
    crate::pki::valid_name(name).ok().map(|()| name)
}

/// Is `path` of a route whose signed entry is made by the node that was asked, and not by the leader from the
/// request as it came? What is in the entry is that node's to make: a key ([`certificate_of`]), or the digest of
/// a sealed copy of the CA ([`kith_api::ca_copy`]). So the leader takes such an entry from another node, and
/// admits it before it logs it (`raft::admit_before_logging`).
pub fn made_where_asked(path: &str) -> bool {
    certificate_of(path).is_some() || kith_api::ca_copy(path).is_some()
}

/// The print a copy of the CA is recorded with of the key its request's `body` names, a JSON string: the first
/// 16 hex digits of the SHA-256 of its bytes, as a store backup's audit has it.
pub fn recipient_print(body: &[u8]) -> Result<String, String> {
    let key = serde_json::from_slice::<String>(body).ok();
    let key = key.filter(|key| key.len() == 64).and_then(|key| unhex(&key));
    let key = key.ok_or("its body is not the public key of a recipient, 64 hex digits")?;
    let print = ring::digest::digest(&ring::digest::SHA256, &key);
    Ok(crate::pki::hex(&print.as_ref()[..8]))
}

/// Is `carried` the record of the copy of the CA that the admin asked the node `node` for? The admin signed the
/// node and the recipient, for every node (`*`), as the one that holds the CA need not lead. The digest is that
/// node's own word: there was no file yet to sign for.
fn ca_copied(
    signer: &Caller,
    key: &[u8],
    node: &str,
    target: &str,
    asked: &Asked,
    carried: &Command,
) -> Result<(), String> {
    if *signer != Caller::Admin || asked.method != "POST" || target != "*" {
        return Err("a copy of the CA's key is the admin's POST, signed for every node (*)".into());
    }
    let print = recipient_print(asked.body)?;
    let sha256 = |digest: &str| digest.len() == 64 && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    match carried {
        Command::CaCopy {
            node: from,
            recipient,
            signer,
            digest,
        } if from == node && *recipient == print && *signer == crate::pki::hex(key) && sha256(digest) => Ok(()),
        _ => Err("the command it carries is not the record of the copy of the CA that was asked for".into()),
    }
}

/// Is `carried` what the certificate route makes for `name` (the admin's `POST`, with no body, or
/// with the `publicKey` the person made in it)? The key a node makes is made by the node that holds
/// the CA, after the admin has signed, so it cannot be derived: the entry is one Apply of the
/// Identity `name` as `store` has it (or a new one), its `publicKey` a P-256 key, and no more
/// changed. Where the admin sent a key, the Identity carries that key and no other. (With no body,
/// a taken leader can still put another key there: the admin signed no key.)
fn certified(
    store: &Store,
    signer: &Caller,
    name: &str,
    method: &str,
    body: &[u8],
    carried: &Command,
) -> Result<(), String> {
    certified_at(kith_store::format_of(store), store, signer, name, method, body, carried)
}

/// The store format from which a certificate entry may carry the key the admin sent. Until then a
/// build before it refuses every such body, so the same entry would split the members. The rule
/// that raises FORMAT to this is the MarkGuarded mark (T-1752, T-1699: K-22), kith_store::GUARDED.
pub const KEY_SENT_FORMAT: u32 = kith_store::GUARDED;

/// Why a certificate with a key the person made is refused at `format`: the cluster's format has to
/// be raised first, and the command without a local key (its node's own) still works.
pub fn key_sent_refusal(format: u32) -> String {
    format!(
        "a certificate for a key the person made is refused: this cluster's store format is {format}, \
         and it has to be raised to {KEY_SENT_FORMAT} first (every member must be updated before it is); \
         `kith identity cert NAME --node-key` makes the key on the node and still works"
    )
}

/// [`certified`] for a store at `format`.
fn certified_at(
    format: u32,
    store: &Store,
    signer: &Caller,
    name: &str,
    method: &str,
    body: &[u8],
    carried: &Command,
) -> Result<(), String> {
    let differs = || format!("the command it carries is not what a certificate for {name} makes");
    // The admin's POST, with no body (the key is the node's own, which it carries) or with the key
    // the person made (T-1407): the Identity must then carry that key and no other. Before
    // KEY_SENT_FORMAT the build before this one refuses every such body, so no member takes one.
    let sent = match body.is_empty() {
        true => None,
        false => {
            if format < KEY_SENT_FORMAT {
                return Err(key_sent_refusal(format));
            }
            Some(crate::cluster::certificate_key(body).map_err(|e| format!("a certificate for {name}: {e}"))?)
        }
    };
    if method != "POST" || *signer != Caller::Admin {
        return Err(format!(
            "a certificate for {name} is the admin's POST, with no body or with its publicKey"
        ));
    }
    let Command::Apply { resources, .. } = carried else {
        return Err(differs());
    };
    let [made] = resources.as_slice() else {
        return Err(differs());
    };
    let key = made.spec["publicKey"].as_str();
    if key.and_then(p256_point).is_none() {
        return Err(format!("the publicKey of Identity {name} is not a P-256 public key"));
    }
    if sent.as_deref().is_some_and(|sent| Some(sent) != key) {
        return Err(format!(
            "the publicKey of Identity {name} is not the one the admin sent"
        ));
    }
    // Everything else is as it stands (the revision is the store's).
    let mut was = store
        .get(&format!("Identity/{name}"))
        .cloned()
        .unwrap_or_else(|| new_identity(name));
    was.spec["publicKey"] = made.spec["publicKey"].clone();
    was.metadata.revision = None;
    let mut made = made.clone();
    made.metadata.revision = None;
    (made == was).then_some(()).ok_or_else(differs)
}

/// The Identity `name` as the certificate route makes it where there is none: no spec yet.
pub fn new_identity(name: &str) -> Resource {
    let new = serde_json::json!({
        "apiVersion": kith_api::API_VERSION, "kind": "Identity", "metadata": { "name": name }, "spec": {},
    });
    kith_yaml::from_value(&new).expect("an Identity with a valid name")
}

/// May a bare entry (not a signed one) be applied to `store`? Under `spec.signing: required`
/// in format 4 no bare write of a spec: an Apply, Delete, Rollback or Import, whatever it writes
/// (curl, kubectl, a Role or a Release's resource alike). A person's write is signed (the
/// request's, [`admit`]); the leader's controllers and a control node's own writes are signed by
/// that node's key (`own_writes`), each held at apply to what it is derived from, so a taken
/// leader cannot write a spec nobody signed. Under `open` they all stay. What stays bare under
/// `required` is a status (a Patch, Status or Report: slice 4's own, but for a Node's
/// certificate or raft id), the format marks, and membership.
pub(crate) fn bare(store: &Store, command: &Command) -> Result<(), String> {
    // A Node's certificate or raft id is what its signature is checked by: a node's own, signed.
    let node = |(key, fields): &(String, serde_json::Map<String, serde_json::Value>)| {
        key.starts_with("Node/")
            && ["certificate", "raftId"]
                .iter()
                .any(|field| fields.contains_key(*field))
    };
    // A Status replaces a status whole and a Report merges one (`kith_store::reported`): either
    // changes a Node's certificate or raft id if the status it leaves differs in them from today's.
    let ids = |status: Option<&serde_json::Value>| {
        ["certificate", "raftId"].map(|field| status.and_then(|s| s.get(field)).cloned())
    };
    let moves = |key: &str, new: Option<serde_json::Value>| {
        let Some(live) = store.get(key).filter(|_| key.starts_with("Node/")) else {
            return false;
        };
        ids(live.status.as_ref()) != ids(new.as_ref())
    };
    let what = match command {
        Command::Register { .. } => return Err("a roaming registration needs the CA node's signature".into()),
        Command::CaCopy { .. } => return Err(CA_COPY_UNSIGNED.into()),
        Command::Apply { .. }
        | Command::Install { .. }
        | Command::Delete { .. }
        | Command::DeleteVolume { .. }
        | Command::DeleteNow { .. }
        | Command::Rollback { .. } => "writes a spec",
        Command::Import { .. } => "imports a store",
        Command::Patch { statuses } if statuses.iter().any(node) => "sets a Node's certificate or raft id",
        Command::Status { statuses } if statuses.iter().any(|(key, said)| moves(key, said.clone())) => {
            "sets a Node's certificate or raft id"
        }
        Command::Report { node, statuses }
            if statuses.iter().any(|(key, said)| {
                let old = store.get(key).and_then(|live| live.status.clone());
                moves(key, Some(kith_store::reported(old, node, said.clone())))
            }) =>
        {
            "sets a Node's certificate or raft id"
        }
        // (Every other variant is listed: a new command must say whether it may be bare, here.)
        Command::Patch { .. }
        | Command::Status { .. }
        | Command::Report { .. }
        | Command::Signed { .. }
        | Command::Mark
        | Command::MarkSigned
        | Command::MarkChecked
        | Command::MarkTimed
        | Command::MarkGuarded
        | Command::MarkWitnessed
        | Command::MarkHooks
        | Command::MarkRegistration
        | Command::MarkDrain
        | Command::MarkFields => return Ok(()),
    };
    // (The command first: the scan of the store for `required` only runs for such a write.)
    match store.checking() && required(store) {
        true => Err(format!(
            "a bare write that {what} is refused under spec.signing: required"
        )),
        false => Ok(()),
    }
}

/// What a command touches, for the audit log: its resources' keys (an import: the whole store).
fn targets(command: &Command) -> Vec<String> {
    match command {
        Command::Apply { resources, .. } | Command::Install { resources, .. } => {
            resources.iter().map(|resource| resource.key()).collect()
        }
        Command::Delete { key }
        | Command::DeleteVolume { key }
        | Command::DeleteNow { key }
        | Command::Rollback { key, .. } => vec![key.clone()],
        Command::Import { .. } => vec!["(the whole store)".into()],
        // (Every variant is listed, so the next one is asked here by the compiler.)
        Command::Status { .. }
        | Command::Patch { .. }
        | Command::Report { .. }
        | Command::Signed { .. }
        | Command::Mark
        | Command::MarkSigned
        | Command::MarkChecked
        | Command::MarkTimed
        | Command::MarkGuarded
        | Command::MarkWitnessed
        | Command::MarkHooks
        | Command::MarkRegistration
        | Command::MarkDrain
        | Command::MarkFields => Vec::new(),
        Command::Register { node, .. } => vec![node.key()],
        Command::CaCopy { node, .. } => vec![format!("Node/{node}")],
    }
}

pub(crate) const CA_COPY_UNSIGNED: &str = "a copy of the CA's key needs the admin's signature";

pub(crate) const CERTIFICATE_KEY_REQUIRED: &str =
    "sign the certificate request with the Identity's public key in its body so replicas can verify it";

/// A signed change admitted now must still be verifiable after compaction.
/// Check both a local proposal and the final entry, using the same format gate.
pub(crate) fn verifiable(store: &Store, header: &str, path: &str, body: &str, command: &Command) -> Result<(), String> {
    if store.witnessed() && crate::raft::changes_access(command) && required(store) {
        if kith_store::header(header)?.who != "local socket" {
            return Err(
                "access changes need the admin's signed request so every replica can verify its snapshot".into(),
            );
        }
        if certificate_of(path).is_some() && body.is_empty() {
            return Err(CERTIFICATE_KEY_REQUIRED.into());
        }
    }
    Ok(())
}

/// May a node apply `command`, an entry of the log the node `leader` wrote, to `store`? A bare
/// entry may unless [`bare`] refuses it. A signed one only where all of these hold, in this order: `store` is
/// in format 4 ([`Store::checking`]); its
/// signature holds by `store`'s keys, for `*` or for `leader`; its method, path and body make
/// its command ([`derived`], [`same`]); its signer may make it ([`crate::api::refused`], and
/// the admin's key and `spec.signing` change only by the admin's: [`guard`]); and the signer's
/// book takes its nonce ([`Store::takes_nonce`]). Deterministic: the entry and `store` alone,
/// no clock (its time is its `expires`, as the book reads it).
pub fn admit(store: &Store, cluster: &str, command: &Command, leader: kith_store::NodeId) -> Result<(), String> {
    let Command::Signed {
        proposed_at,
        header,
        method,
        path,
        body,
        command,
    } = command
    else {
        return bare(store, command);
    };
    // Before format 4 a member may be on a kithd that refuses every signed entry (T-0779's):
    // refused here too, so the stores stay alike.
    if !store.checking() {
        return Err("the store is not in format 4, where every member checks signed entries".into());
    }
    let said = kith_store::header(header)?;
    verifiable(store, header, path, body, command)?;
    store
        .check_entry_time(*proposed_at, said.expires)
        .map_err(|e| e.to_string())?;
    let target = said.target;
    if target != "*" && kith_store::node_id(target) != leader {
        return Err(format!("signed for {target}, not for the node that wrote it"));
    }
    let body = base64::engine::general_purpose::STANDARD.decode(body);
    let body = body.map_err(|e| format!("its body is not base64: {e}"))?;
    let asked = Asked {
        method,
        path,
        body: &body,
    };
    // A control node's own write, signed by its node key (`own_writes::sign`).
    if let Some(node) = said.who.strip_prefix("node:") {
        return crate::own_writes::admit(store, cluster, node, leader, header, &asked, command);
    }
    let (signer, read, key) = signed_by(header, cluster, &[target], &asked, store)?;
    if let Some(node) = kith_api::ca_copy(path) {
        // (No Role is asked: it is the admin's alone, and writes no resource.)
        ca_copied(&signer, &key, node, target, &asked, command)?;
    } else {
        match certificate_of(path) {
            Some(name) => certified(store, &signer, name, method, &body, command)?,
            None => same(store, derived(store, &signer, method, path, &body)?, command)?,
        }
        if let Some(why) = crate::api::refused(store, &signer, command) {
            return Err(why);
        }
    }
    guard(store, command, signer == Caller::Admin)?;
    let taken = store.takes_nonce(read.who, read.expires, read.nonce);
    taken.map_err(|e| e.to_string())
}

/// What each entry of the log is asked once the store is in format 3 ([`admit`]), on the
/// cluster `cluster` (its id; none: nothing signed is applied). A refusal applies nothing, and
/// is written in `audit` as `signed`.
pub fn hook(cluster: Option<String>, audit: Arc<crate::audit::Audit>) -> kith_store::Check {
    verifier(cluster, Some(audit))
}

/// Preview has no side effects. Only application of an entry writes its audit record.
pub fn verifier(cluster: Option<String>, audit: Option<Arc<crate::audit::Audit>>) -> kith_store::Check {
    Arc::new(move |store, command, leader| {
        let Command::Signed { header, path, .. } = command else {
            return bare(store, command).map_err(|why| {
                if let Some(audit) = &audit {
                    audit.record(&"unsigned", "signed", targets(command), Err(why.clone()));
                }
                kith_api::store::Error::Invalid(format!("refused: {why}"))
            });
        };
        let decided = match &cluster {
            Some(cluster) => admit(store, cluster, command, leader),
            None => Err("this kithd is not part of a cluster: nothing is signed for it".into()),
        };
        decided.map_err(|why| {
            if let Some(audit) = &audit {
                let who = kith_store::header(header).map_or("unknown", |read| read.who);
                audit.record(&who, "signed", vec![path.clone()], Err(why.clone()));
            }
            kith_api::store::Error::Invalid(format!("refused: a signed entry: {why}"))
        })
    })
}

fn now() -> u64 {
    kith_api::store::now()
}

/// This node's name.
pub fn me(shared: &Shared) -> &str {
    shared.cluster.as_ref().map_or("", |cluster| cluster.me.name.as_str())
}

/// Does this node's store say `spec.signing: required`?
pub fn requires(shared: &Shared) -> bool {
    required(&shared.store.lock().expect("a handler panicked holding the store").store)
}

/// A request's signer, the header to pass on with it, and the request itself where a change to
/// the log may be passed on as it came ([`Relay`]).
#[derive(Clone, Debug)]
pub struct Signed {
    pub header: String,
    pub who: Caller,
    pub relay: Option<Relay>,
}

/// A signed change as it came (`POST /v1/apply`, `DELETE /v1/resources/…` or `POST
/// /v1/rollback/…` or a drain): a control node that is not the leader sends the leader this method, path and
/// body, with the same header, and the leader checks them as signed.
#[derive(Clone, Debug)]
pub struct Relay {
    pub method: String,
    pub path: String,
    pub body: axum::body::Bytes,
    /// Who signed it, as the FOR header names them.
    pub who: Caller,
    /// The room this request holds ([`Room`]), kept while the relay is held: its body is held
    /// with it until the leader has answered.
    #[allow(dead_code, reason = "held for its drop: the room is given back when the relay is")]
    pub room: Arc<Room>,
}

impl Relay {
    pub(crate) fn drain(&self) -> Option<(&str, &str, kith_api::DrainVersion)> {
        if self.method != "POST" || self.who != Caller::Admin || !self.body.is_empty() {
            return None;
        }
        kith_api::drain_request(&self.path)
    }

    /// Is this request passed on as it came to make `command`? The routes [`Relay::signs`] names
    /// but those whose entry this node makes ([`made_where_asked`]).
    pub fn carries(&self, command: &Command) -> bool {
        self.signs(command) && !made_where_asked(&self.path)
    }

    /// Is this request the route `command` is made by? Only then is `command` written as signed,
    /// the entry holding this request: a write a handler makes on its own (a `Mark`, a restore's,
    /// a lock's) is not this request. A Release, Source, KindDefinition or Package rollback is
    /// applied as it goes back, so it is an Apply made by a rollback route. The certificate route
    /// makes an Apply of its Identity ([`certified`]).
    pub fn signs(&self, command: &Command) -> bool {
        if let Some((name, _, _)) = self.drain() {
            return matches!(command,Command::Apply{resources,..}
                if matches!(resources.as_slice(),[node] if node.kind=="Node" && node.metadata.name==name));
        }
        if let Some(asked) = kith_api::ca_copy(&self.path) {
            return self.method == "POST" && matches!(command, Command::CaCopy { node, .. } if node == asked);
        }
        if let Some(name) = certificate_of(&self.path) {
            let identity = matches!(command, Command::Apply { resources, .. }
                if resources.iter().all(|resource| resource.kind == "Identity" && resource.metadata.name == name));
            return self.method == "POST" && identity;
        }
        let route = self.path.split('?').next().unwrap_or("");
        match command {
            Command::Apply { .. } => {
                self.method == "POST" && (route == "/v1/apply" || route.starts_with("/v1/rollback/"))
            }
            Command::Delete { .. } | Command::DeleteVolume { .. } | Command::DeleteNow { .. } => {
                self.method == "DELETE" && route.starts_with("/v1/resources/")
            }
            Command::Rollback { .. } => self.method == "POST" && route.starts_with("/v1/rollback/"),
            _ => false,
        }
    }
}

impl Signed {
    /// This request as it came (`method`, `path`, `body`), to be passed on as it is.
    fn relayed(mut self, method: &str, path: &str, body: &axum::body::Bytes, room: Room) -> Signed {
        self.relay = Some(Relay {
            method: method.into(),
            path: path.into(),
            body: body.clone(),
            who: self.who.clone(),
            room: Arc::new(room),
        });
        self
    }
}

/// [`verify`] on this node: its cluster, store, clock and nonces.
pub fn check(shared: &Shared, header: &str, targets: &[&str], asked: &Asked) -> Result<Signed, String> {
    let Some(cluster) = &shared.cluster else {
        return Err("this kithd is not part of a cluster: nothing is signed for it".into());
    };
    let id = crate::pki::fingerprint(&cluster.me.ca)?;
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let who = verify(header, &id, targets, asked, &state.store, now(), &shared.nonces)?;
    Ok(Signed {
        header: header.into(),
        who,
        relay: None,
    })
}

tokio::task_local! {
    /// The signature the request this task serves came with, once checked.
    static HELD: Signed;
}

/// The signature the request this task serves came with, once checked.
pub fn current() -> Option<Signed> {
    HELD.try_with(Signed::clone).ok()
}

/// Was this task's request signed by the admin's key?
pub fn by_admin() -> bool {
    current().is_some_and(|signed| signed.who == Caller::Admin)
}

/// `run`, with `signed` as the request's signature (none: as it is).
pub async fn within<T>(signed: Option<Signed>, run: impl Future<Output = T>) -> T {
    match signed {
        Some(signed) => HELD.scope(signed, run).await,
        None => run.await,
    }
}

/// `call`, with the signature this task's request came with, as it came.
pub fn pass_on(call: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    match current() {
        Some(signed) => call.header(SIGNED, signed.header),
        None => call,
    }
}

/// The signatures of reads that held, by caller and what each read: the minute its last line was written in,
/// and how many came since. One a minute is written: a followed log would push the rest out of the audit log.
struct Lines(BTreeMap<(String, String), (u64, u32)>);

impl Lines {
    /// Most held, and most of one caller. What a caller reads past that in one minute shares one line of its
    /// own; what is read once the table is full, by whomever, shares one that names nobody.
    const MOST: usize = 256;
    const EACH: usize = 32;
    const MANY: &'static str = "several callers";
    const REST: &'static str = "GET /v1/logs of other units";

    /// The lines due as `caller` reads `what` in this `minute`: who and what, and how many came since its last.
    fn due(&mut self, caller: &str, what: &str, minute: u64) -> Vec<(String, String, u32)> {
        let mut lines = Vec::new();
        let mut place = (caller.to_string(), what.to_string());
        let theirs = |all: &BTreeMap<(String, String), (u64, u32)>| all.keys().filter(|(who, _)| who == caller).count();
        if !self.0.contains_key(&place) {
            if self.0.len() >= Self::MOST || theirs(&self.0) >= Self::EACH {
                // (What came since the last line of an entry that goes is written down as it does.)
                self.0.retain(|(who, what), (written, since)| {
                    let stays = *written == minute;
                    if !stays && *since > 0 {
                        lines.push((who.clone(), what.clone(), *since));
                    }
                    stays
                });
            }
            if theirs(&self.0) >= Self::EACH {
                place.1 = Self::REST.into();
            }
            if self.0.len() >= Self::MOST && !self.0.contains_key(&place) {
                place = (Self::MANY.into(), Self::REST.into());
            }
        }
        match self.0.get_mut(&place) {
            Some((written, since)) if *written == minute => *since += 1,
            held => {
                let since = held.map_or(0, |(_, since)| *since);
                lines.push((place.0.clone(), place.1.clone(), since));
                self.0.insert(place, (minute, 0));
            }
        }
        lines
    }
}

/// `call`, a GET of `path` passed on to `node`, as asked by whoever signed `header` for that node and that
/// path: under `required` no other word for who asked stands there. One that does not hold is refused
/// here, by the same check that node makes. The audit log says that `caller` sent it, to read the output of
/// `key`, held or not; of the ones that held, which a followed log sends twice a second, one a minute
/// ([`Lines`]).
pub fn pass_on_there(
    shared: &Shared,
    caller: &Caller,
    call: reqwest::RequestBuilder,
    (node, key): (&str, &str),
    path: &str,
    header: &str,
) -> Result<reqwest::RequestBuilder, String> {
    let asked = Asked {
        method: "GET",
        path,
        body: &[],
    };
    static HELD_LINES: Mutex<Lines> = Mutex::new(Lines(BTreeMap::new()));
    // (By the resource it is of: one path has many spellings.)
    let what = format!("GET /v1/logs/{key} at node {node}");
    let signed = match check(shared, header, &[node], &asked) {
        Ok(signed) => signed,
        Err(why) => {
            shared.audit.record(caller, "signed", vec![what], Err(why.clone()));
            return Err(format!("refused: the signature for node {node} does not hold: {why}"));
        }
    };
    let what = format!("{what}, signed by {}", signed.who);
    let due = {
        let mut lines = HELD_LINES.lock().expect("nothing panics holding the lines");
        lines.due(&caller.to_string(), &what, now() / 60)
    };
    for (who, what, since) in due {
        let more = (since > 0).then(|| format!("and {since} more since the last line"));
        let what = [what].into_iter().chain(more).collect();
        shared.audit.record(&who, "signed", what, Ok(()));
    }
    Ok(call
        .header(SIGNED, signed.header)
        .header(crate::access::FOR, signed.who.to_string()))
}

/// The request back, its body read whole, and what it holds: its room in `rooms`, held until
/// the signature has been checked. A body with nothing in it holds one MiB; one that says its
/// length holds that; one that says none holds [`LIMIT`] while it is read, and gives back the rest
/// once it is. A refusal says why, by its status: 503 for a full room, 408 for a body that stopped
/// arriving or ran past its deadline, 413 for a length limit alone, 400 for a body that broke off.
async fn read(request: Request, rooms: &Rooms) -> Result<(Request, axum::body::Bytes, Room), (StatusCode, String)> {
    use futures_util::StreamExt;
    use hyper::body::Body as _;
    let (parts, body) = request.into_parts();
    let length = parts.headers.get(axum::http::header::CONTENT_LENGTH);
    let declared = length
        .and_then(|length| length.to_str().ok())
        .and_then(|length| length.parse::<usize>().ok())
        .is_some();
    let (pages, most) = match body.is_end_stream() {
        true => (1, 0),
        false => held(length.and_then(|length| length.to_str().ok()), rooms.most),
    };
    let room = rooms.hold(pages).await?;
    let mut chunks = std::pin::pin!(body.into_data_stream());
    let mut bytes = Vec::new();
    // The whole body has a deadline too, scaled to what it declares by the rate it must at least
    // keep: a peer that trickles holds its room no longer than that, though no gap is long enough
    // to be let go by [`BODY_PATIENCE`].
    let deadline = tokio::time::Instant::now() + body_deadline(most, declared);
    loop {
        let next = tokio::time::timeout(BODY_PATIENCE, tokio::time::timeout_at(deadline, chunks.next())).await;
        let chunk = match next {
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => break,
            Ok(Err(_)) | Err(_) => {
                let why = format!(
                    "a signed request's body was not sent in time (its gaps {} s, its whole {} s), and is let go",
                    BODY_PATIENCE.as_secs(),
                    body_deadline(most, declared).as_secs()
                );
                return Err((StatusCode::REQUEST_TIMEOUT, why));
            }
        };
        // (413 is for a length limit alone: a body that breaks off is a broken request.)
        let chunk = chunk.map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("a signed request's body is not read: {e}"),
            )
        })?;
        if bytes.len() + chunk.len() > most {
            let why = format!("a signed request's body is at most {} MiB here", rooms.most >> 20);
            return Err((StatusCode::PAYLOAD_TOO_LARGE, why));
        }
        bytes.extend_from_slice(&chunk);
    }
    let bytes = axum::body::Bytes::from(bytes);
    let room = room.shrink(bytes.len().div_ceil(1 << 20).max(1) as u32);
    Ok((Request::from_parts(parts, Body::from(bytes.clone())), bytes, room))
}

fn path(request: &Request) -> String {
    let uri = request.uri();
    uri.path_and_query()
        .map_or(uri.path(), |path| path.as_str())
        .to_string()
}

/// Who signed what the node `node` passed on to this one (`header`, over `asked`), where that
/// holds, for whoever it says asked (`named`; none: its own). Under `required` a node's word
/// for who asked stands only with their signature, for this node; under `open` a signature
/// that does not hold is taken as none, as a kithd from before signatures would. A write to
/// the log may be signed for `*` too (`log`): any node passes it to the leader.
pub fn hop(
    shared: &Shared,
    node: &str,
    header: Option<&str>,
    asked: &Asked,
    named: Option<&Caller>,
    log: bool,
) -> Result<Option<Signed>, String> {
    let required = named.is_some() && requires(shared);
    let targets: &[&str] = match log {
        true => &[me(shared), "*"],
        false => &[me(shared)],
    };
    let signed = match header.map(|header| check(shared, header, targets, asked)) {
        Some(Ok(signed)) => signed,
        Some(Err(why)) if required => {
            return Err(format!(
                "refused: the signature node {node} passed on does not hold: {why}"
            ));
        }
        None if required => return Err(unsigned(node)),
        _ => return Ok(None),
    };
    match named {
        Some(named) if *named != signed.who => Err(format!(
            "refused: node {node} says {named} asked, and passed on a signature by {}",
            signed.who
        )),
        _ => Ok(Some(signed)),
    }
}

fn header(request: &Request) -> Option<String> {
    let header = request.headers().get(SIGNED)?;
    // (A header that is not text is one that does not hold, not none.)
    Some(header.to_str().unwrap_or_default().to_string())
}

/// [`hop`] for a request on the TLS port (`access.rs`), its body read to be checked where it
/// is signed.
pub async fn passed(
    shared: &Shared,
    node: &str,
    named: &Caller,
    request: Request,
) -> (Request, Result<Option<Signed>, (StatusCode, String)>) {
    let (method, path) = (request.method().to_string(), path(&request));
    // (A write to the log may be signed for `*`: a control node passes it on to the leader.)
    let log = method != "GET";
    // (A signature that does not hold is a refusal of the caller: 403. A body that could not be
    // read is refused by its own status, see [`read`].)
    let checked = |header: Option<&str>, asked: &Asked| {
        hop(shared, node, header, asked, Some(named), log).map_err(|why| (StatusCode::FORBIDDEN, why))
    };
    let Some(header) = header(&request) else {
        let asked = Asked {
            method: &method,
            path: &path,
            body: &[],
        };
        return (request, checked(None, &asked));
    };
    let (request, bytes, room) = match read(request, &Rooms::peer(node)).await {
        Ok(read) => read,
        // (The body is gone: refused, whatever the setting.)
        Err(refused) => return (Request::new(Body::empty()), Err(refused)),
    };
    let asked = Asked {
        method: &method,
        path: &path,
        body: &bytes,
    };
    let signed = checked(Some(&header), &asked);
    (
        request,
        signed.map(|signed| signed.map(|signed| signed.relayed(&method, &path, &bytes, room))),
    )
}

/// The admin's signature on a request the Identity `caller` sent on the TLS port itself: the
/// passphrase was typed where that Identity's certificate is (`kith --server` from a laptop). None:
/// unsigned, so the Identity asks by its Roles. One that does not hold is refused under `required`, and
/// under `open` is none, as at the local socket; either way it is audited, and so is one that holds, as
/// what is done with it is written as the admin's. The route, whose certificate it is (a `person`'s: no
/// one types a passphrase in a pod) and what the header says are asked before the body is read.
pub async fn direct(
    shared: &Shared,
    caller: &Caller,
    person: bool,
    request: Request,
) -> (Request, Result<Option<Signed>, (StatusCode, String)>) {
    let Some(header) = header(&request) else {
        return (request, Ok(None));
    };
    let (method, path) = (request.method().to_string(), path(&request));
    let audit = |outcome: Result<(), String>| {
        let what = format!("{method} {}", path.split('?').next().unwrap_or(""));
        shared.audit.record(caller, "signed", vec![what], outcome);
    };
    let never = if !kith_api::signed_over_tls(&method, &path) {
        Some(
            "taken only with a change the log keeps as it was signed, and with a restore, or a copy of a voter's store or of the CA asked of its node",
        )
    } else if !person {
        Some("taken only under a person's certificate, not a pod's")
    } else {
        None
    };
    if let Some(never) = never {
        let why = format!(
            "refused: over TLS the admin's signature is {never}. This is asked by the Roles of {caller}: send it \
             with no {SIGNED}"
        );
        audit(Err(why.clone()));
        return (request, Err((StatusCode::FORBIDDEN, why)));
    }
    // (One that does not hold: refused where it is needed, and as none where it is not.)
    let unheld = |why: String| {
        audit(Err(why.clone()));
        match requires(shared) {
            true => Err((StatusCode::UNAUTHORIZED, format!("refused: {why}"))),
            false => Ok(None),
        }
    };
    let targets = [me(shared), "*"];
    if let Err(why) = could_hold(&header, &targets, now()) {
        return (request, unheld(why));
    }
    let length = request.headers().get(axum::http::header::CONTENT_LENGTH);
    let length = length.and_then(|length| length.to_str().ok());
    let rooms = Rooms::identity(caller.identity().unwrap_or_default(), length);
    let (request, bytes, room) = match read(request, &rooms).await {
        Ok(read) => read,
        Err((status, why)) => {
            audit(Err(why.clone()));
            return (Request::new(Body::empty()), Err((status, why)));
        }
    };
    let asked = Asked {
        method: &method,
        path: &path,
        body: &bytes,
    };
    let signed = match check(shared, &header, &targets, &asked) {
        Ok(signed) => {
            audit(Ok(()));
            Ok(Some(signed.relayed(&method, &path, &bytes, room)))
        }
        Err(why) => unheld(why),
    };
    (request, signed)
}

/// What a signer on the TLS port asks first (`kith --server`): the cluster's id, whether it says a
/// change must be signed, and whether one that is not is refused yet (a store below format 4 still
/// takes it). No more of the node's status, which is the local socket's.
pub async fn signing(State(shared): State<Arc<Shared>>) -> axum::Json<serde_json::Value> {
    let cluster = shared.cluster.as_ref();
    let id = cluster.and_then(|cluster| crate::pki::fingerprint(&cluster.me.ca).ok());
    // Check quorum before taking the store lock. The signing rule and
    // its applied position must come from the same copy of the store.
    let connected = crate::raft::current(&shared);
    let (leader, last) = {
        let metrics = shared.raft.metrics();
        let m = metrics.borrow();
        (m.current_leader, m.last_log_index.unwrap_or_default())
    };
    shared.recovery.leader(leader, last);
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let required = required(&state.store);
    let signing = if required { "required" } else { "open" };
    let refused = required && state.store.checking();
    let current = connected && state.index() >= last && shared.recovery.policy_current(leader, state.index());
    axum::Json(serde_json::json!({ "clusterId": id, "signing": signing, "bareRefused": refused, "current":current }))
}

/// Is an unsigned call at the local socket taken under `required`, as the node, which reads?
/// (A POST that only reads, `/v1/diff`, is signed like any other: a handler that asks no
/// Grants is not trusted to read alone.)
fn console(method: &str) -> bool {
    matches!(method, "GET" | "HEAD")
}

/// Who is asking at the local socket. Whoever can open it runs this machine: under `open` it
/// is the admin, as it always was; under `required` it is the admin only with the admin's
/// signature, and the node itself (which reads) without one.
pub async fn local(State(shared): State<Arc<Shared>>, request: Request, next: Next) -> Response {
    let required = requires(&shared);
    let (method, path) = (request.method().to_string(), path(&request));
    let header = header(&request);
    let refused = |status: StatusCode, why: String| {
        shared
            .audit
            .record(&Caller::Admin, &method, vec![path.clone()], Err(why.clone()));
        crate::cluster::refuse(status, why).into_response()
    };
    let Some(header) = header else {
        let caller = match (required, console(&method)) {
            (false, _) => Caller::Admin,
            (true, true) => Caller::Console(me(&shared).into()),
            (true, false) => {
                return refused(
                    StatusCode::FORBIDDEN,
                    format!(
                        "this cluster requires the admin's signature (spec.signing: required): unsigned, \
                         the local socket is node {}, which only reads; sign it ({SIGNED})",
                        me(&shared)
                    ),
                );
            }
        };
        let mut request = request;
        request.extensions_mut().insert(caller);
        return next.run(request).await;
    };
    let (mut request, bytes, room) = match read(request, &Rooms::local()).await {
        Ok(read) => read,
        Err((status, why)) => return refused(status, why),
    };
    let asked = Asked {
        method: &method,
        path: &path,
        body: &bytes,
    };
    let checked = check(&shared, &header, &[me(&shared), "*"], &asked);
    let checked = checked.and_then(|signed| match signed.who {
        Caller::Admin => Ok(signed),
        _ => Err(format!(
            "the local socket is signed for as \"local socket\", not as {}",
            signed.who
        )),
    });
    // (A signed request keeps its room while it is relayed, so the body's bound covers the forward.)
    let signed = match checked {
        Ok(signed) => Some(signed.relayed(&method, &path, &bytes, room)),
        Err(why) if required => return refused(StatusCode::UNAUTHORIZED, format!("refused: {why}")),
        Err(_) => {
            drop(room);
            None
        }
    };
    request.extensions_mut().insert(Caller::Admin);
    within(signed, next.run(request)).await
}

/// What each Cluster's spec is, by name, once `command` is applied to `store`; `None` for a
/// command that touches no Cluster, and `Err` where that cannot be told.
fn clusters_after(store: &Store, command: &Command) -> Result<Option<BTreeMap<String, serde_json::Value>>, String> {
    let is_cluster = |kind: &str| kind.eq_ignore_ascii_case("Cluster");
    let specs = |store: &Store| -> BTreeMap<String, serde_json::Value> {
        let clusters = store.list(Some("Cluster"));
        clusters
            .map(|cluster| (cluster.metadata.name.clone(), cluster.spec.clone()))
            .collect()
    };
    let named = |key: &str| {
        key.split_once('/')
            .filter(|(kind, _)| is_cluster(kind))
            .map(|(_, name)| name.to_string())
    };
    let mut after = specs(store);
    match command {
        Command::Apply { resources, .. } | Command::Install { resources, .. } => {
            let touched: Vec<&Resource> = resources.iter().filter(|resource| is_cluster(&resource.kind)).collect();
            if touched.is_empty() {
                return Ok(None);
            }
            for cluster in touched {
                after.insert(cluster.metadata.name.clone(), cluster.spec.clone());
            }
        }
        Command::Delete { key } | Command::DeleteVolume { key } | Command::DeleteNow { key } => match named(key) {
            Some(name) => drop(after.remove(&name)),
            None => return Ok(None),
        },
        Command::Rollback { key, to, .. } => {
            let Some(name) = named(key) else { return Ok(None) };
            let history = store.history(key).ok().into_iter().flatten();
            let was = history
                .into_iter()
                .find(|was| was.resource.metadata.revision == Some(*to));
            let Some(was) = was else {
                return Err(format!("{key} has no revision {to} to say what it would be"));
            };
            after.insert(name, was.resource.spec.clone());
        }
        Command::Import { store } => after = specs(store),
        Command::Signed { command, .. } => return clusters_after(store, command),
        Command::Status { .. }
        | Command::Patch { .. }
        | Command::Report { .. }
        | Command::Mark
        | Command::MarkSigned
        | Command::MarkChecked
        | Command::MarkTimed
        | Command::MarkGuarded
        | Command::MarkWitnessed
        | Command::MarkHooks
        | Command::MarkRegistration
        | Command::MarkDrain
        | Command::MarkFields
        | Command::CaCopy { .. }
        | Command::Register { .. } => return Ok(None),
    }
    Ok(Some(after))
}

/// Refuses a change to the admin's key (once there is one) or to `spec.signing` that the
/// admin did not sign (`signed`): a taken node cannot put its own key in, or turn signing off.
/// The first key is written unsigned, while the cluster is `open`: trust on first use.
pub fn guard(store: &Store, command: &Command, signed: bool) -> Result<(), String> {
    if signed {
        return Ok(());
    }
    let after = match clusters_after(store, command) {
        Ok(None) => return Ok(()),
        Ok(Some(after)) => after,
        Err(why) => {
            return Err(format!(
                "refused unsigned: a Cluster's spec.adminKey may change and {why}"
            ));
        }
    };
    let clusters = store.list(Some("Cluster"));
    let (keys, required) = (admin_keys(clusters.map(|cluster| &cluster.spec)), required(store));
    let (keys_after, required_after) = (
        admin_keys(after.values()),
        after.values().any(|spec| spec["signing"] == "required"),
    );
    if (!keys.is_empty() && keys != keys_after) || required != required_after {
        return Err(format!(
            "a Cluster's spec.adminKey, once set, and its spec.signing are changed only by a write the admin \
             signed ({SIGNED}, who=local socket)"
        ));
    }
    Ok(())
}

/// A room of one MiB, held: what a relayed request keeps in [`Relay`].
#[cfg(test)]
pub(super) fn test_room() -> Room {
    let all = Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned().unwrap();
    Room {
        all,
        node: None,
        pages: 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use rustls::pki_types::pem::PemObject;

    const CLUSTER: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const NONCE: &str = "00112233445566778899aabbccddeeff";
    const NOW: u64 = 1_800_000_000;

    fn admin() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap()
    }

    fn store_with(key: &[u8], signing: &str) -> Store {
        let mut store = Store::default();
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {}{signing} }}\n",
            crate::pki::hex(key)
        );
        store
            .apply(Resource::from_source(&text).unwrap().remove(0).unwrap())
            .unwrap();
        store
    }

    fn asked() -> Asked<'static> {
        Asked {
            method: "POST",
            path: "/v1/logs/Workload/default/web?follow=true",
            body: b"abc",
        }
    }

    #[test]
    fn a_held_read_is_written_down_once_a_minute_and_the_table_is_bounded() {
        let mut lines = Lines(BTreeMap::new());
        let line = |who: &str, what: &str, since: u32| (who.to_string(), what.to_string(), since);
        assert_eq!(lines.due("alice", "web", 1), [line("alice", "web", 0)]);
        assert!(lines.due("alice", "web", 1).is_empty());
        assert_eq!(lines.due("carol", "web", 1), [line("carol", "web", 0)]);
        assert!(lines.due("alice", "web", 1).is_empty());
        assert_eq!(
            lines.due("alice", "web", 2),
            [line("alice", "web", 2)],
            "with those since"
        );
        assert!(lines.due("alice", "web", 2).is_empty());

        // One caller that reads one unit after the other: a line for each up to its share, then one for the rest.
        let mut written = Vec::new();
        for unit in 0..1000 {
            written.extend(lines.due("alice", &format!("unit {unit}"), 3));
        }
        assert_eq!(written.len(), Lines::EACH + 2, "{written:?}");
        // (What came since the last line of the one that made room is not lost.)
        assert!(written.contains(&line("alice", "web", 1)), "{written:?}");
        assert_eq!(written.last(), Some(&line("alice", Lines::REST, 0)));
        assert_eq!(
            lines.due("dave", "web", 3),
            [line("dave", "web", 0)],
            "others have their own"
        );

        // Many callers: past the whole table one line that names none of them.
        let mut written = Vec::new();
        for who in 0..1000 {
            written.extend(lines.due(&format!("caller {who}"), "web", 3));
            assert!(lines.0.len() <= Lines::MOST + 1);
        }
        let last = written.last().unwrap();
        assert_eq!(last, &line(Lines::MANY, Lines::REST, 0));
        let named = written.iter().filter(|(who, _, _)| who.starts_with("caller")).count();
        assert_eq!(written.len(), named + 1);
        // The next minute has room again, and writes down what the shared lines counted.
        let written = lines.due("erin", "web", 4);
        let of = |who: &str| written.iter().find(|line| line.0 == who).map(|line| line.2);
        assert_eq!(of("alice"), Some(1000 - 1 - Lines::EACH as u32), "{written:?}");
        assert_eq!(of(Lines::MANY), Some(1000 - 1 - named as u32), "{written:?}");
        assert_eq!(of("erin"), Some(0), "{written:?}");
        assert_eq!(lines.0.len(), 1);
    }

    /// A request that declares `length` bytes of body and never sends them.
    fn stalled(length: &str) -> Request {
        let body = futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>();
        Request::builder()
            .method("POST")
            .uri("/v1/apply")
            .header(axum::http::header::CONTENT_LENGTH, length)
            .body(Body::from_stream(body))
            .unwrap()
    }

    /// A signed body that says it is `length` bytes and is `body`.
    fn sent(method: &str, length: Option<&str>, body: Body) -> Request {
        let mut request = Request::builder().method(method).uri("/v1/apply");
        if let Some(length) = length {
            request = request.header(axum::http::header::CONTENT_LENGTH, length);
        }
        request.body(body).unwrap()
    }

    /// A stalled body holds its room only until its deadline, and then it is refused as one
    /// that was not sent: the read gives its room back and returns.
    #[tokio::test]
    async fn a_stalled_signed_body_is_let_go_and_its_room_given_back() {
        let rooms = Rooms {
            all: Arc::new(tokio::sync::Semaphore::new(ROOM)),
            node: None,
            most: LIMIT,
        };
        let read = tokio::time::timeout(std::time::Duration::from_secs(10), read(stalled("100663296"), &rooms));
        let refused = read.await.expect("a stalled body is never let go");
        assert!(refused.is_err(), "a body that never arrives is refused");
        assert_eq!(rooms.all.available_permits(), ROOM, "its room is given back");
    }

    /// A signed GET has no body: it holds one MiB of the room, not the [`LIMIT`] it would hold
    /// where no length is said, so two of them do not wait for each other.
    #[tokio::test]
    async fn a_signed_get_with_no_body_holds_one_mib_not_the_limit() {
        let rooms = Rooms {
            all: Arc::new(tokio::sync::Semaphore::new(ROOM)),
            node: None,
            most: LIMIT,
        };
        let (_, _, room) = read(sent("GET", None, Body::empty()), &rooms).await.unwrap();
        assert_eq!((room.pages, rooms.all.available_permits()), (1, ROOM - 1));
    }

    /// A chunked body that says no length holds the one MiB it turns out to be once it is read.
    #[tokio::test]
    async fn a_small_chunked_body_gives_back_the_room_it_does_not_use() {
        let rooms = Rooms {
            all: Arc::new(tokio::sync::Semaphore::new(ROOM)),
            node: None,
            most: LIMIT,
        };
        let (_, bytes, room) = read(sent("POST", None, Body::from("abc")), &rooms).await.unwrap();
        assert_eq!(&bytes[..], b"abc");
        assert_eq!((room.pages, rooms.all.available_permits()), (1, ROOM - 1));
    }

    /// A peer node that fills its own share of the TLS port's room (through `Rooms::peer`, the share
    /// that node name really has) makes a second body from that node wait, while another node's
    /// body, through its own share, and the admin's socket are served at once.
    #[tokio::test]
    async fn a_peer_that_fills_its_share_waits_while_another_node_is_served() {
        // (The share is made by `Rooms::peer` for the name, before the filler runs: read it here.)
        let share = Rooms::peer("share-test-a");
        let share = share.node.expect("a peer has a share of the TLS room");
        let filler = tokio::spawn(async {
            let rooms = Rooms::peer("share-test-a");
            read(stalled("100663296"), &rooms).await
        });
        let full = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while share.available_permits() != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
        full.expect("the stalled body of node a holds its whole share");
        let second = tokio::spawn(async {
            let rooms = Rooms::peer("share-test-a");
            read(stalled("1048576"), &rooms).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!second.is_finished(), "a second body from node a waits for its share");
        let other = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            read(sent("POST", Some("2"), Body::from("ab")), &Rooms::peer("share-test-b")),
        )
        .await;
        assert!(other.expect("node b is not held by node a's share").is_ok());
        let local = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            read(sent("POST", Some("2"), Body::from("ab")), &Rooms::local()),
        )
        .await;
        assert!(local.expect("the admin's socket is not held by node a").is_ok());
        filler.abort();
        second.abort();
    }

    /// A body that does not declare its length is held to main's rate, not the declared floor's: its whole
    /// deadline is the one main gave it (K-43 review: the floor's time was longer for it).
    #[test]
    fn a_body_without_a_declared_length_has_the_deadline_main_gave_it() {
        let most = LIMIT;
        let undeclared = body_deadline(most, false);
        assert_eq!(
            undeclared,
            BODY_PATIENCE + std::time::Duration::from_secs((most / UNDECLARED_RATE) as u64)
        );
        assert!(
            body_deadline(most, true) > undeclared,
            "a declared body has the floor's time"
        );
    }

    /// The whole body has a deadline scaled to its declared size: one that trickles a byte at a time
    /// is let go at it, though no gap between its bytes is long enough to be let go.
    #[tokio::test]
    async fn a_body_that_trickles_is_let_go_at_the_deadline_its_declared_size_gives_it() {
        let rooms = Rooms {
            all: Arc::new(tokio::sync::Semaphore::new(ROOM)),
            node: None,
            most: LIMIT,
        };
        let trickle = futures_util::stream::unfold(0u32, |n| async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            Some((
                Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from_static(b"x")),
                n + 1,
            ))
        });
        let started = std::time::Instant::now();
        let read = read(sent("POST", Some("65536"), Body::from_stream(trickle)), &rooms);
        let refused = tokio::time::timeout(std::time::Duration::from_secs(30), read).await;
        let (status, _) = refused.expect("a trickling body is never let go").expect_err("refused");
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(15),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(rooms.all.available_permits(), ROOM, "its room is given back");
    }

    /// An honest body of the same declared size, arriving at the minimum rate or above it, is read
    /// whole: its deadline is not the trickler's. (By a clock that stands still while anything runs: a busy machine
    /// does not make the body slower than it says.)
    #[tokio::test(start_paused = true)]
    async fn a_slow_body_at_the_minimum_rate_is_read_whole() {
        let rooms = Rooms {
            all: Arc::new(tokio::sync::Semaphore::new(ROOM)),
            node: None,
            most: LIMIT,
        };
        let parts = futures_util::stream::unfold(0u32, |n| async move {
            if n == 4 {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            Some((
                Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from(vec![7u8; 16384])),
                n + 1,
            ))
        });
        let read = read(sent("POST", Some("65536"), Body::from_stream(parts)), &rooms);
        let (_, bytes, _) = tokio::time::timeout(std::time::Duration::from_secs(30), read)
            .await
            .expect("an honest body is read")
            .unwrap();
        assert_eq!(bytes.len(), 65536);
    }

    /// A body that breaks off is a broken request (400); 413 is for a length limit alone.
    #[tokio::test]
    async fn a_body_that_breaks_off_is_400_and_one_over_its_length_is_413() {
        let rooms = Rooms {
            all: Arc::new(tokio::sync::Semaphore::new(ROOM)),
            node: None,
            most: LIMIT,
        };
        let broken = futures_util::stream::iter(vec![
            Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from_static(b"ab")),
            Err(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset")),
        ]);
        let (status, _) = read(sent("POST", Some("10"), Body::from_stream(broken)), &rooms)
            .await
            .expect_err("refused");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = read(sent("POST", Some("2"), Body::from("abcde")), &rooms)
            .await
            .expect_err("refused");
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// (Format gate) A certificate entry that carries the key the admin sent is refused where the
    /// store is format 4, as the build before it refuses every such body, and taken where the store
    /// is at [`KEY_SENT_FORMAT`] (format 6, raised by `MarkGuarded`). The decision is tested as the
    /// format it is made on.
    #[test]
    fn a_certificate_entry_with_a_key_is_refused_at_format_4_and_taken_at_format_6() {
        let theirs = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let theirs = theirs.public_key_pem();
        let body = serde_json::json!({ "publicKey": theirs }).to_string();
        let entry = certificate_entry(
            "alice",
            5,
            body.as_bytes(),
            body.as_bytes(),
            certified_identity("alice", &theirs),
        );
        let mut at_four = required_store();
        assert_eq!(
            feed(&mut at_four, std::slice::from_ref(&entry)),
            [false],
            "refused at format 4"
        );
        assert!(at_four.get("Identity/alice").is_none());
        let carried = certified_identity("alice", &theirs);
        let store = required_store();
        let taken = certified_at(
            KEY_SENT_FORMAT,
            &store,
            &Caller::Admin,
            "alice",
            "POST",
            body.as_bytes(),
            &carried,
        );
        assert!(taken.is_ok(), "taken at format {KEY_SENT_FORMAT}: {taken:?}");
        let before = certified_at(
            KEY_SENT_FORMAT - 1,
            &store,
            &Caller::Admin,
            "alice",
            "POST",
            body.as_bytes(),
            &carried,
        );
        assert!(before.is_err(), "refused one format below it");
    }

    /// The header, signed by `sign` over `message` (as [`bytes`] makes it, or changed).
    fn header(sign: impl Fn(&[u8]) -> Vec<u8>, who: &str, target: &str, expires: u64, message: &str) -> String {
        let sig = base64::engine::general_purpose::STANDARD.encode(sign(message.as_bytes()));
        format!("v1; who={who}; target={target}; expires={expires}; nonce={NONCE}; sig={sig}")
    }

    fn by_admin(message: &str) -> String {
        header(
            |m| admin().sign(m).as_ref().to_vec(),
            "local socket",
            "n2",
            NOW + 300,
            message,
        )
    }

    fn good() -> String {
        bytes(CLUSTER, "n2", &asked(), "local socket", NOW + 300, NONCE)
    }

    fn check(header: &str) -> Result<Caller, String> {
        let store = store_with(admin().public_key().as_ref(), "");
        verify(header, CLUSTER, &["n2"], &asked(), &store, NOW, &Nonces::default())
    }

    /// The bytes are the ADR's, field by field, and the fixed seed's signature over them is
    /// this one (Ed25519 is deterministic): a signer elsewhere can be held to it.
    #[test]
    fn signed_bodies_hold_what_they_say_up_to_the_limit() {
        assert_eq!(held(Some("0"), LIMIT), (1, 0));
        assert_eq!(held(Some("1048577"), LIMIT), (2, 1048577));
        // No length, one that is not a number, or one past the limit: the limit.
        for length in [None, Some("lots"), Some("1000000000")] {
            assert_eq!(held(length, LIMIT), (96, LIMIT), "{length:?}");
        }
    }

    #[test]
    fn signed_bytes_are_the_adrs() {
        assert_eq!(
            good(),
            format!(
                "kith-signed-v1\n{CLUSTER}\nn2\nPOST\n/v1/logs/Workload/default/web?follow=true\n\
                 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\nlocal socket\n1800000300\n{NONCE}\n"
            )
        );
        let sig = base64::engine::general_purpose::STANDARD.encode(admin().sign(good().as_bytes()));
        assert_eq!(
            sig,
            "xg8X9H2TtapH9pPFxpL8y5SUjEDAGR8N1xg9mYUfgt9JmMTgu5/oya1QhKFhcZumr6GWD9t3gCVuOfrlOflGDQ=="
        );
        assert_eq!(check(&by_admin(&good())), Ok(Caller::Admin));
    }

    /// kith-cli's pinned header (its `signed_cross_vector_is_kithds`): from its passphrase, the
    /// key kith derives here as kith does, and kithd's own `verify` takes the header as it is.
    #[test]
    fn signed_header_from_the_cli_verifies() {
        let mut seed = [0u8; 32];
        let rounds = std::num::NonZeroU32::new(600_000).unwrap();
        let passphrase = b"correct horse battery staple";
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            rounds,
            CLUSTER.as_bytes(),
            passphrase,
            &mut seed,
        );
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        assert_eq!(
            crate::pki::hex(key.public_key().as_ref()),
            "45adefd230fccdc0edc77acb13998359d12eeb0ab7a4fdd1c49a2203fb8eb183"
        );
        let header = "v1; who=local socket; target=*; expires=1800000300; nonce=00112233445566778899aabbccddeeff; sig=a70zVltHfKC0JVo4PtNzEiwAsqr/KLbBg1ITbXFjm/5TA4bG8PX3zj/35f76yW68aScPFOH4Ks62okBH8wDvBQ==";
        let store = store_with(key.public_key().as_ref(), "");
        let asked = Asked {
            method: "POST",
            path: "/v1/apply",
            body: b"[]",
        };
        let checked = verify(header, CLUSTER, &["*"], &asked, &store, NOW, &Nonces::default());
        assert_eq!(checked, Ok(Caller::Admin));
    }

    fn refused(header: &str, why: &str) {
        let said = check(header).unwrap_err();
        assert!(said.contains(why), "{said}");
    }

    #[test]
    fn signed_for_another_cluster_is_refused() {
        let other = bytes(
            &CLUSTER.replace('0', "f"),
            "n2",
            &asked(),
            "local socket",
            NOW + 300,
            NONCE,
        );
        refused(&by_admin(&other), "not local socket's over this request");
    }

    #[test]
    fn signed_for_another_target_is_refused() {
        let message = bytes(CLUSTER, "n3", &asked(), "local socket", NOW + 300, NONCE);
        let sign = |m: &[u8]| admin().sign(m).as_ref().to_vec();
        refused(
            &header(sign, "local socket", "n3", NOW + 300, &message),
            "signed for n3, not for n2",
        );
        // (Saying n2 over bytes for n3 is no better.)
        refused(&by_admin(&message), "not local socket's");
    }

    #[test]
    fn signed_for_another_method_is_refused() {
        let asked = Asked {
            method: "GET",
            ..asked()
        };
        refused(
            &by_admin(&bytes(CLUSTER, "n2", &asked, "local socket", NOW + 300, NONCE)),
            "not local socket's",
        );
    }

    #[test]
    fn signed_for_another_path_is_refused() {
        let asked = Asked {
            path: "/v1/logs/Workload/default/web?follow=false",
            ..asked()
        };
        refused(
            &by_admin(&bytes(CLUSTER, "n2", &asked, "local socket", NOW + 300, NONCE)),
            "not local socket's",
        );
    }

    #[test]
    fn signed_for_another_body_is_refused() {
        let asked = Asked {
            body: b"abd",
            ..asked()
        };
        refused(
            &by_admin(&bytes(CLUSTER, "n2", &asked, "local socket", NOW + 300, NONCE)),
            "not local socket's",
        );
    }

    #[test]
    fn signed_as_another_who_is_refused() {
        // The admin's signature over bytes that say who=alice, sent as the local socket.
        let message = bytes(CLUSTER, "n2", &asked(), "alice", NOW + 300, NONCE);
        refused(&by_admin(&message), "not local socket's");
        // And who=alice itself: there is no such Identity to check it by.
        let sign = |m: &[u8]| admin().sign(m).as_ref().to_vec();
        refused(&header(sign, "alice", "n2", NOW + 300, &message), "no Identity alice");
        refused(
            &header(sign, "node:n1", "n2", NOW + 300, &message),
            "only the local socket and an Identity",
        );
    }

    #[test]
    fn signed_and_expired_is_refused() {
        let message = bytes(CLUSTER, "n2", &asked(), "local socket", NOW - 1, NONCE);
        let sign = |m: &[u8]| admin().sign(m).as_ref().to_vec();
        refused(
            &header(sign, "local socket", "n2", NOW - 1, &message),
            "expired 1 s ago",
        );
        // (To the second: one that expires now still stands.)
        let message = bytes(CLUSTER, "n2", &asked(), "local socket", NOW, NONCE);
        assert_eq!(
            check(&header(sign, "local socket", "n2", NOW, &message)),
            Ok(Caller::Admin)
        );
    }

    #[test]
    fn signed_too_far_ahead_is_refused() {
        let message = bytes(CLUSTER, "n2", &asked(), "local socket", NOW + 601, NONCE);
        let sign = |m: &[u8]| admin().sign(m).as_ref().to_vec();
        refused(
            &header(sign, "local socket", "n2", NOW + 601, &message),
            "more than 600 s",
        );
        let message = bytes(CLUSTER, "n2", &asked(), "local socket", NOW + 600, NONCE);
        assert_eq!(
            check(&header(sign, "local socket", "n2", NOW + 600, &message)),
            Ok(Caller::Admin)
        );
    }

    #[test]
    fn signed_twice_with_one_nonce_is_refused() {
        let store = store_with(admin().public_key().as_ref(), "");
        let nonces = Nonces::default();
        let once = || verify(&by_admin(&good()), CLUSTER, &["n2"], &asked(), &store, NOW, &nonces);
        assert_eq!(once(), Ok(Caller::Admin));
        assert_eq!(once(), Err("the signature was used already".into()));
        // A refused signature takes no nonce: the real one still comes in after it.
        let nonces = Nonces::default();
        let forged = by_admin(&good()).replace("sig=", "sig=AA");
        assert!(verify(&forged, CLUSTER, &["n2"], &asked(), &store, NOW, &nonces).is_err());
        assert_eq!(
            verify(&by_admin(&good()), CLUSTER, &["n2"], &asked(), &store, NOW, &nonces),
            Ok(Caller::Admin)
        );
        // Kept until it expires, and let go after.
        assert!(nonces.take("n", NOW + 10, NOW));
        assert!(!nonces.take("n", NOW + 10, NOW + 10));
        assert!(nonces.take("n", NOW + 20, NOW + 11));
    }

    #[test]
    fn signed_with_another_key_is_refused() {
        let other = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let header = header(
            |m| other.sign(m).as_ref().to_vec(),
            "local socket",
            "n2",
            NOW + 300,
            &good(),
        );
        refused(&header, "not local socket's over this request");
        // Nor is anything signed as the local socket where no Cluster has a key.
        let none = verify(
            &by_admin(&good()),
            CLUSTER,
            &["n2"],
            &asked(),
            &Store::default(),
            NOW,
            &Nonces::default(),
        );
        assert!(none.unwrap_err().contains("no Cluster has spec.adminKey"));
    }

    #[test]
    fn signed_but_malformed_is_refused() {
        let good = by_admin(&good());
        for (header, why) in [
            (good.replace("v1;", "v2;"), "not v1"),
            (good.replace("expires=", "expires=+"), "in digits"),
            (good.replace("expires=", "expires=99999999999999999999"), "too large"),
            (good.replace(NONCE, "0011"), "32 lower-case hex"),
            (good.replace(NONCE, &NONCE.to_uppercase()), "32 lower-case hex"),
            (good.replace("sig=", "sig=!"), "not base64"),
            (good.replace("; target=n2", ""), "no target"),
            (format!("{good}; who=alice"), "said twice"),
            (format!("{good}; extra=1"), "unknown"),
            (format!("{good}; who="), "empty"),
            (format!("{good}; who"), "no name=value"),
            (String::new(), "not v1"),
        ] {
            refused(&header, why);
        }
    }

    /// An Identity signs with the P-256 key its certificate was made for.
    #[test]
    fn signed_by_an_identity_is_that_identity() {
        let ca = crate::pki::Ca::create().unwrap();
        let (_, key, public) = ca.issue_user("alice").unwrap();
        let mut store = Store::default();
        let text = "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: { name: alice }\nspec: {}\n";
        let mut identity = Resource::from_source(text).unwrap().remove(0).unwrap();
        identity.spec = serde_json::json!({ "publicKey": public });
        store.apply(identity).unwrap();
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let rng = ring::rand::SystemRandom::new();
        let pair = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            der.secret_pkcs8_der(),
            &rng,
        )
        .unwrap();
        let message = bytes(CLUSTER, "n2", &asked(), "alice", NOW + 300, NONCE);
        let header = header(
            |m| pair.sign(&rng, m).unwrap().as_ref().to_vec(),
            "alice",
            "n2",
            NOW + 300,
            &message,
        );
        let said = verify(&header, CLUSTER, &["n2"], &asked(), &store, NOW, &Nonces::default());
        assert_eq!(said, Ok(Caller::Identity("alice".into())));
    }

    /// The first key is written unsigned (trust on first use); after that the key, and the
    /// setting either way, change only by a write the admin signed.
    #[test]
    fn signed_key_and_setting_change_only_signed() {
        let cluster = |spec: &str| {
            let text = format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {spec}\n");
            Resource::from_source(&text).unwrap().remove(0).unwrap()
        };
        let apply = |spec: &str| Command::Apply {
            resources: vec![cluster(spec)],
            at: 0,
        };
        let (one, two) = ("a".repeat(64), "b".repeat(64));
        let empty = Store::default();
        assert_eq!(guard(&empty, &apply(&format!("{{ adminKey: {one} }}")), false), Ok(()));
        let mut keyed = Store::default();
        keyed.apply(cluster(&format!("{{ adminKey: {one} }}"))).unwrap();
        // The same key, unsigned: nothing changes that matters here.
        assert_eq!(
            guard(&keyed, &apply(&format!("{{ adminKey: {one}, images: [] }}")), false),
            Ok(())
        );
        let changes = [
            apply(&format!("{{ adminKey: {two} }}")),
            apply("{}"),
            apply(&format!("{{ adminKey: {one}, signing: required }}")),
            Command::Delete {
                key: "Cluster/home".into(),
            },
            Command::Import {
                store: Store::default(),
            },
            Command::Rollback {
                key: "Cluster/home".into(),
                to: 99,
                at: 0,
            },
        ];
        for change in &changes {
            let said = guard(&keyed, change, false).unwrap_err();
            assert!(said.contains("adminKey"), "{said}");
            assert_eq!(guard(&keyed, change, true), Ok(()));
        }
        // Back to open, unsigned: refused too.
        let mut required = Store::default();
        required
            .apply(cluster(&format!("{{ adminKey: {one}, signing: required }}")))
            .unwrap();
        assert!(
            guard(
                &required,
                &apply(&format!("{{ adminKey: {one}, signing: open }}")),
                false
            )
            .is_err()
        );
        // What touches no Cluster is never asked.
        let other = Command::Delete {
            key: "Node/home".into(),
        };
        assert_eq!(guard(&required, &other, false), Ok(()));
    }

    /// Unsigned at the local socket under `required`: the node, which reads; nobody else.
    #[test]
    fn signed_or_the_console_reads() {
        assert!(console("GET") && console("HEAD"));
        assert!(!console("POST") && !console("DELETE") && !console("PUT"));
        let grants = crate::access::Grants::of(&Caller::Console("n1".into()), &Store::default());
        assert!(grants.may(&kith_api::kinds::Verb::Get, "Secret", Some("default"), Some("a")));
        assert!(!grants.may(&kith_api::kinds::Verb::Apply, "Workload", Some("default"), Some("a")));
        assert!(!grants.anywhere(&kith_api::kinds::Verb::Exec, None));
    }

    /// [`signature`] asks neither the clock nor the nonces (a node applying the log has neither
    /// to go by); [`verify`], the edge's, asks both still.
    #[test]
    fn signed_signature_holds_without_clock_or_nonce() {
        let store = store_with(admin().public_key().as_ref(), "");
        let good = by_admin(&good());
        for _ in 0..2 {
            let (who, read) = signature(&good, CLUSTER, &["n2"], &asked(), &store).unwrap();
            assert_eq!((who, read.nonce), (Caller::Admin, NONCE));
        }
        let nonces = Nonces::default();
        assert_eq!(
            verify(&good, CLUSTER, &["n2"], &asked(), &store, NOW, &nonces),
            Ok(Caller::Admin)
        );
        let again = verify(&good, CLUSTER, &["n2"], &asked(), &store, NOW, &nonces);
        assert_eq!(again, Err("the signature was used already".into()));
        let message = bytes(CLUSTER, "n2", &asked(), "local socket", NOW - 1000, NONCE);
        let sign = |m: &[u8]| admin().sign(m).as_ref().to_vec();
        let old = header(sign, "local socket", "n2", NOW - 1000, &message);
        assert!(signature(&old, CLUSTER, &["n2"], &asked(), &store).is_ok());
        refused(&old, "expired 1000 s ago");
        // What is not the signer's, or not for this node, does not hold here either.
        let forged = good.replace("sig=", "sig=AA");
        assert!(signature(&forged, CLUSTER, &["n2"], &asked(), &store).is_err());
        let said = signature(&good, CLUSTER, &["n3"], &asked(), &store).err().unwrap();
        assert!(said.contains("not for n3"), "{said}");
    }

    /// The leader every entry of these tests is written by.
    const LEADER: &str = "n2";

    /// A store in format 4 whose Cluster has the admin's key.
    fn signing_store() -> Store {
        let mut store = store_with(admin().public_key().as_ref(), "");
        kith_store::run(&mut store, Command::MarkChecked).unwrap();
        store
    }

    fn resource(text: &str) -> Resource {
        Resource::from_source(text).unwrap().remove(0).unwrap()
    }

    fn map(name: &str) -> Resource {
        resource(&format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: {name} }}\nspec: {{ data: {{ a: b }} }}\n"
        ))
    }

    /// The body of `POST /v1/apply` with a ConfigMap of each name.
    fn maps(names: &[&str]) -> Vec<u8> {
        serde_json::to_vec(&names.iter().map(|name| map(name)).collect::<Vec<_>>()).unwrap()
    }

    fn applies(resources: Vec<Resource>) -> Command {
        Command::Apply { resources, at: 7 }
    }

    fn nonce(n: u32) -> String {
        format!("{n:032x}")
    }

    /// A signed entry of `POST /v1/apply`: `who`'s signature (by `sign`) over `signed`, for
    /// `target`, carrying the body `carried` and `command`.
    #[allow(clippy::too_many_arguments)]
    fn entry(
        sign: impl Fn(&[u8]) -> Vec<u8>,
        who: &str,
        target: &str,
        expires: u64,
        nonce: &str,
        signed: &[u8],
        carried: &[u8],
        command: Command,
    ) -> Command {
        let asked = Asked {
            method: "POST",
            path: "/v1/apply",
            body: signed,
        };
        let message = bytes(CLUSTER, target, &asked, who, expires, nonce);
        let sig = base64::engine::general_purpose::STANDARD.encode(sign(message.as_bytes()));
        Command::Signed {
            proposed_at: None,
            header: format!("v1; who={who}; target={target}; expires={expires}; nonce={nonce}; sig={sig}"),
            method: "POST".into(),
            path: "/v1/apply".into(),
            body: base64::engine::general_purpose::STANDARD.encode(carried),
            command: Box::new(command),
        }
    }

    /// [`entry`] by the admin.
    fn by_admin_entry(
        target: &str,
        expires: u64,
        nonce: &str,
        signed: &[u8],
        carried: &[u8],
        command: Command,
    ) -> Command {
        let sign = |m: &[u8]| admin().sign(m).as_ref().to_vec();
        entry(sign, "local socket", target, expires, nonce, signed, carried, command)
    }

    /// What a node does with each entry of `log`: [`admit`], then runs it. Taken or not.
    fn feed(store: &mut Store, log: &[Command]) -> Vec<bool> {
        let leader = kith_store::node_id(LEADER);
        let taken = |store: &mut Store, command: &Command| {
            admit(store, CLUSTER, command, leader).is_ok() && kith_store::run(store, command.clone()).is_ok()
        };
        log.iter().map(|command| taken(store, command)).collect()
    }

    /// Exercise the real signing and replay hooks between independent replicas. Only
    /// the leader receives the admin apply. The follower catches up from its snapshot.
    #[tokio::test]
    async fn membership_and_access_follow_the_admin_across_a_snapshot_and_restart() {
        use crate::scratch::Scratch;
        use kith_store::openraft::storage::RaftStateMachine;
        use kith_store::openraft::{
            BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId, Membership, RaftSnapshotBuilder,
        };
        let dirs = [Scratch::new("kith-authority"), Scratch::new("kith-authority")];
        let open = |dir: &Scratch| {
            let audit = Arc::new(crate::audit::Audit::new(dir.join("audit.log")));
            kith_store::Machine::open(dir, Arc::new(|_| {}), hook(Some(CLUSTER.into()), audit)).unwrap()
        };
        let (mut leader, mut follower) = (open(&dirs[0]), open(&dirs[1]));
        let id = kith_store::node_id;
        let entry = |index, payload| Entry {
            log_id: LogId::new(CommittedLeaderId::new(1, id(LEADER)), index),
            payload,
        };
        let members = |configs| {
            let nodes = [LEADER, "second", "third"].map(|n| (id(n), BasicNode::new(n)));
            EntryPayload::Membership(Membership::new(configs, BTreeMap::from(nodes)))
        };
        let before = BTreeSet::from([id(LEADER)]);
        let after = BTreeSet::from([id(LEADER), id("second"), id("third")]);
        for replica in [&mut leader, &mut follower] {
            replica
                .apply([entry(1, members(vec![before.clone()]))])
                .await
                .unwrap()
                .remove(0)
                .unwrap();
            let mut store = required_store();
            kith_store::run(&mut store, Command::MarkWitnessed).unwrap();
            replica.state.lock().unwrap().store = store;
        }
        let mut cluster = required_store().get("Cluster/home").unwrap().clone();
        cluster.spec["voters"] = serde_json::json!([LEADER, "second", "third"]);
        let batch = vec![cluster];
        let body = serde_json::to_vec(&batch).unwrap();
        let mut signed = by_admin_entry("*", NOW, &nonce(41), &body, &body, applies(batch));
        if let Command::Signed { proposed_at, .. } = &mut signed {
            *proposed_at = Some(NOW);
        }
        let changes = [
            entry(2, EntryPayload::Normal(signed)),
            entry(3, members(vec![before, after.clone()])),
            entry(4, members(vec![after.clone()])),
        ];
        let audit = Arc::new(crate::audit::Audit::new(dirs[1].join("preview.log")));
        let verify = hook(Some(CLUSTER.into()), audit);
        {
            let before = follower.state.lock().unwrap();
            assert!(before.check_append(&changes[1..], &verify).is_err());
            before.check_append(&changes, &verify).unwrap();
            assert!(before.voter_policy().unwrap().is_empty());
        }
        for reply in leader.apply(changes).await.unwrap() {
            reply.unwrap();
        }
        let snapshot = leader.build_snapshot().await.unwrap();
        follower
            .state
            .lock()
            .unwrap()
            .check_snapshot(&snapshot, &verify)
            .unwrap();
        follower
            .install_snapshot(&snapshot.meta, snapshot.snapshot)
            .await
            .unwrap();
        drop(follower);
        let mut reopened = open(&dirs[1]);
        let votes = reopened
            .applied_state()
            .await
            .unwrap()
            .1
            .voter_ids()
            .collect::<BTreeSet<_>>();
        assert_eq!(votes, after);
        let state = reopened.state.lock().unwrap();
        assert_eq!(state.store, leader.state.lock().unwrap().store);
        assert_eq!(state.voter_policy(), Some(after));
    }

    #[test]
    fn held_admin_request_expires_at_apply_on_every_replica() {
        let body = maps(&["held"]);
        let entry = by_admin_entry("*", 1000, &nonce(1), &body, &body, applies(vec![map("held")]));
        let at = |time| {
            let mut value = entry.clone();
            let Command::Signed { proposed_at, .. } = &mut value else {
                unreachable!()
            };
            *proposed_at = Some(time);
            value
        };
        let mut a = signing_store();
        let mut b = signing_store();
        let leader = kith_store::node_id(LEADER);
        // Before the mark, entries without a time still replay as before.
        admit(&a, CLUSTER, &entry, leader).unwrap();
        for store in [&mut a, &mut b] {
            kith_store::run(store, Command::MarkTimed).unwrap();
            assert!(admit(store, CLUSTER, &entry, leader).is_err());
            let why = admit(store, CLUSTER, &at(1301), leader).unwrap_err();
            assert!(why.contains("1000") && why.contains("1301"), "{why}");
            assert_eq!(feed(store, &[at(1301), at(1300), at(1300)]), [false, true, false]);
        }
        assert_eq!(serde_json::to_value(&a).unwrap(), serde_json::to_value(&b).unwrap());
    }

    /// Two nodes fed one log, a forgery of each sort in it, take the same entries and end the
    /// same, without the forgeries; and no clock is asked: the same an hour either way.
    #[test]
    fn signed_apply_two_stores_end_equal_without_forgeries() {
        let other = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let (a, x) = (maps(&["a"]), maps(&["x"]));
        let now = kith_api::store::now();
        for expires in [NOW, now - 3600, now + 3600] {
            let good = by_admin_entry(LEADER, expires, &nonce(1), &a, &a, applies(vec![map("a")]));
            let log = [
                good.clone(),
                // Another body than was signed.
                by_admin_entry(LEADER, expires, &nonce(2), &a, &x, applies(vec![map("x")])),
                // Another command than the body says.
                by_admin_entry(LEADER, expires, &nonce(3), &a, &a, applies(vec![map("x")])),
                // The good one again.
                good,
                // Signed for another node than led the term.
                by_admin_entry("n3", expires, &nonce(5), &a, &a, applies(vec![map("a")])),
                // A key not the signer's.
                entry(
                    |m: &[u8]| other.sign(m).as_ref().to_vec(),
                    "local socket",
                    LEADER,
                    expires,
                    &nonce(6),
                    &a,
                    &a,
                    applies(vec![map("a")]),
                ),
                // For any node.
                by_admin_entry(
                    "*",
                    expires,
                    &nonce(7),
                    &maps(&["b"]),
                    &maps(&["b"]),
                    applies(vec![map("b")]),
                ),
            ];
            // (One store and its clone: two built apart can differ in the second they were stamped.)
            let mut one = signing_store();
            let mut two = one.clone();
            let taken = [true, false, false, false, false, false, true];
            assert_eq!(feed(&mut one, &log), taken, "expires {expires}");
            assert_eq!(feed(&mut two, &log), taken, "expires {expires}");
            assert_eq!(one, two);
            let names: Vec<_> = one.list(Some("ConfigMap")).map(|m| m.metadata.name.clone()).collect();
            assert_eq!(names, ["a", "b"]);
            // In format 3 none is taken: a T-0779 kithd, a member then, refuses them all.
            let mut three = store_with(admin().public_key().as_ref(), "");
            kith_store::run(&mut three, Command::MarkSigned).unwrap();
            assert_eq!(feed(&mut three, &log), [false; 7], "expires {expires}");
        }
    }

    /// What a kind's admission module may change (the spec, labels and annotations of a custom
    /// kind's resource) the carried command may differ in; nothing else.
    #[test]
    fn signed_apply_takes_what_admission_may_rewrite() {
        let mut store = signing_store();
        store
            .apply(resource(
                "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: { name: gameserver }\n\
                 spec: { group: games.example.com, version: v1, kind: GameServer, schema: { type: object }, \
                 admission: { wasm: AGFzbQEAAAA= } }\n",
            ))
            .unwrap();
        let server = |name: &str| {
            resource(&format!(
                "apiVersion: games.example.com/v1\nkind: GameServer\nmetadata: {{ name: {name} }}\nspec: {{ map: dust }}\n"
            ))
        };
        let body = serde_json::to_vec(&[server("one")]).unwrap();
        let leader = kith_store::node_id(LEADER);
        let asked = |n: u32, command: Command| {
            let entry = by_admin_entry(LEADER, NOW, &nonce(n), &body, &body, command);
            admit(&store, CLUSTER, &entry, leader)
        };
        // As admission makes it: in the default namespace, its spec and labels its own.
        let mut rewritten = server("one");
        rewritten.metadata.namespace = Some("default".into());
        rewritten.spec = serde_json::json!({ "map": "rewritten" });
        rewritten.metadata.labels.insert("by".into(), "admission".into());
        assert_eq!(asked(1, applies(vec![rewritten.clone()])), Ok(()));
        // Not another resource.
        let mut renamed = rewritten.clone();
        renamed.metadata.name = "two".into();
        assert!(asked(2, applies(vec![renamed])).is_err());
        assert!(asked(3, applies(vec![rewritten.clone(), rewritten])).is_err());
        // A built-in kind has no admission: its spec is as signed.
        let a = maps(&["a"]);
        let mut changed = map("a");
        changed.spec = serde_json::json!({ "data": { "a": "c" } });
        let entry = by_admin_entry(LEADER, NOW, &nonce(4), &a, &a, applies(vec![changed]));
        assert!(admit(&store, CLUSTER, &entry, leader).is_err());
    }

    /// A store in format 4 that says `spec.signing: required`.
    fn required_store() -> Store {
        let mut store = store_with(admin().public_key().as_ref(), ", signing: required");
        kith_store::run(&mut store, Command::MarkChecked).unwrap();
        store
    }

    /// Every bare write that changes access, and an import.
    fn bare_access() -> Vec<Command> {
        let kind = |kind: &str| {
            let mut of = map("x");
            of.kind = kind.to_string();
            of.spec = serde_json::json!({});
            of
        };
        let mut writes: Vec<Command> = ["Role", "RoleBinding", "Identity", "KindDefinition", "Cluster"]
            .iter()
            .map(|of| applies(vec![map("a"), kind(of)]))
            .collect();
        writes.push(Command::Delete { key: "Role/x".into() });
        writes.push(Command::DeleteNow {
            key: "Release/default/x".into(),
        });
        writes.push(Command::Install {
            resources: vec![map("a")],
            at: 7,
            release: "Release/default/x".into(),
            record: serde_json::Map::new(),
        });
        writes.push(Command::DeleteVolume {
            key: "Volume/default/x".into(),
        });
        writes.push(Command::Rollback {
            key: "Identity/x".into(),
            to: 1,
            at: 7,
        });
        writes.push(Command::Import {
            store: Store::default(),
        });
        writes
    }

    /// Under `required` at format 4 every node refuses a bare write that changes access, and
    /// any import, as the hook; what does not change access, and what is signed, is taken.
    /// A bare refusal is audited with what it touched, not with nothing.
    #[test]
    fn signed_bare_refusals_name_their_targets_for_the_audit() {
        let writes = bare_access();
        assert_eq!(targets(&writes[0]).len(), 2, "an apply: each resource's key");
        assert_eq!(targets(&Command::Delete { key: "Role/x".into() }), ["Role/x"]);
        assert_eq!(targets(writes.last().unwrap()), ["(the whole store)"]);
        assert!(writes.iter().all(|write| !targets(write).is_empty()));
        // A status is no spec write: not refused, so the scan of the store for `required` is not asked.
        assert_eq!(
            bare(&required_store(), &Command::Status { statuses: Vec::new() }),
            Ok(())
        );
        assert!(bare(&required_store(), &writes[0]).is_err());
    }

    #[test]
    fn signed_required_refuses_bare_access_writes_and_imports() {
        let leader = kith_store::node_id(LEADER);
        let store = required_store();
        for write in bare_access() {
            let said = admit(&store, CLUSTER, &write, leader).unwrap_err();
            assert!(said.contains("bare"), "{write:?}: {said}");
        }
        // A bare write of any spec, a ConfigMap's too (curl, kubectl), is refused as well; a status is not.
        for write in [
            applies(vec![map("a")]),
            Command::Delete {
                key: "ConfigMap/a".into(),
            },
        ] {
            let said = admit(&store, CLUSTER, &write, leader).unwrap_err();
            assert!(said.contains("writes a spec"), "{write:?}: {said}");
        }
        for write in [
            Command::Status { statuses: Vec::new() },
            Command::Patch { statuses: Vec::new() },
            Command::Report {
                node: LEADER.into(),
                statuses: Vec::new(),
            },
        ] {
            assert!(admit(&store, CLUSTER, &write, leader).is_ok(), "{write:?}");
        }
        // Signed, the same change is the admin's and is taken (the hook asks no more of it).
        let role = "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: maps}\nspec: {rules: []}\n";
        let body = serde_json::to_vec(&[resource(role)]).unwrap();
        let command = applies(vec![resource(role)]);
        let signed = by_admin_entry(LEADER, NOW, &nonce(1), &body, &body, command);
        assert!(admit(&store, CLUSTER, &signed, leader).is_ok());
        // Run in a log: the refused entries leave the store as it was, on two nodes alike.
        let log: Vec<Command> = bare_access().into_iter().chain([signed]).collect();
        // (One store and its clone: two built apart can differ in the second they were stamped.)
        let mut one = required_store();
        let mut two = one.clone();
        let taken = [vec![false; bare_access().len()], vec![true]].concat();
        assert_eq!(feed(&mut one, &log), taken);
        assert_eq!(feed(&mut two, &log), taken);
        assert_eq!(one, two);
        assert!(one.get("Role/maps").is_some() && one.get("Role/x").is_none());
    }

    /// An open cluster, or a store below format 4, takes the same bare writes as before.
    #[test]
    fn signed_open_cluster_or_old_format_takes_bare_access_writes() {
        let leader = kith_store::node_id(LEADER);
        let open = signing_store();
        let mut old = store_with(admin().public_key().as_ref(), ", signing: required");
        kith_store::run(&mut old, Command::MarkSigned).unwrap();
        assert!(!old.checking() && required(&old) && !required(&open));
        for write in bare_access() {
            assert!(admit(&open, CLUSTER, &write, leader).is_ok(), "open: {write:?}");
            assert!(admit(&old, CLUSTER, &write, leader).is_ok(), "format 3: {write:?}");
        }
    }

    /// The one place that holds every kind: under `required` a bare Apply, Delete or Rollback of
    /// each kind kith has, and of a custom kind (a wasm controller's), is refused at apply on
    /// every node; under `open` the same writes are kept; a status is neither.
    #[test]
    fn signed_required_refuses_every_bare_spec_write_of_every_kind_and_open_keeps_them() {
        let leader = kith_store::node_id(LEADER);
        let (required, open) = (required_store(), signing_store());
        let custom = "GameServer";
        let kinds = crate::own_writes::CLASSES.iter().map(|(kind, _)| *kind).chain([
            "Release",
            "Source",
            "Package",
            "Repository",
            "KindDefinition",
            custom,
        ]);
        let mut named = 0;
        for kind in kinds {
            let mut of = map("x");
            of.kind = kind.to_string();
            of.spec = serde_json::json!({});
            let writes = [
                applies(vec![of]),
                Command::Delete {
                    key: format!("{kind}/x"),
                },
                Command::Delete {
                    key: format!("{kind}/default/x"),
                },
                Command::Rollback {
                    key: format!("{kind}/x"),
                    to: 1,
                    at: 7,
                },
            ];
            for write in writes {
                let said = admit(&required, CLUSTER, &write, leader).unwrap_err();
                assert!(
                    said.contains("bare") || said.contains("writes a spec"),
                    "{kind}: {write:?}: {said}"
                );
                assert!(
                    admit(&open, CLUSTER, &write, leader).is_ok(),
                    "open keeps {kind}: {write:?}"
                );
            }
            named += 1;
        }
        assert!(named >= crate::own_writes::CLASSES.len() + 6);
        // A status is no spec write: taken under both.
        for store in [&required, &open] {
            let status = Command::Status { statuses: Vec::new() };
            assert!(admit(store, CLUSTER, &status, leader).is_ok());
        }
    }

    /// A Node's status is what its signature is checked by (`own_writes::admit` reads `certificate`
    /// from it), and `Command::Status` replaces the whole status and `Report` merges what is said:
    /// no HTTP route builds either (only the leader's own pipeline, a worker's after
    /// `worker::checked`, which refuses a Node), but a taken leader could append one. Under
    /// `required` every node refuses a bare Status or Report on a Node that changes its
    /// certificate or raft id, and takes one that leaves them (a normal report); `open` keeps both.
    #[test]
    fn signed_required_refuses_a_bare_status_or_report_that_changes_a_nodes_certificate() {
        use serde_json::json;
        let leader = kith_store::node_id(LEADER);
        let node = |status: serde_json::Value| {
            let mut store = required_store();
            let text = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: n1}\nspec: {}\n";
            store.apply(resource(text)).unwrap();
            store.set_status("Node/n1", Some(status)).unwrap();
            store
        };
        let was = json!({ "certificate": "AA", "raftId": "7", "os": "1" });
        let status = |said: serde_json::Value| Command::Status {
            statuses: vec![("Node/n1".into(), Some(said))],
        };
        let report = |said: serde_json::Value| Command::Report {
            node: "n1".into(),
            statuses: vec![("Node/n1".into(), Some(said))],
        };
        let forged = [
            status(json!({ "certificate": "BB", "raftId": "7" })),
            status(json!({ "certificate": "AA", "raftId": "8" })),
            status(json!({ "raftId": "7" })),
            report(json!({ "certificate": "BB", "raftId": "7", "os": "1" })),
            report(json!({ "raftId": "9" })),
            // (A report replaces the status: one that leaves the certificate out takes it away.)
            report(json!({ "os": "2" })),
        ];
        let required = node(was.clone());
        let open_store = {
            let mut store = store_with(admin().public_key().as_ref(), "");
            kith_store::run(&mut store, Command::MarkChecked).unwrap();
            store
                .apply(resource(
                    "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: n1}\nspec: {}\n",
                ))
                .unwrap();
            store.set_status("Node/n1", Some(was.clone())).unwrap();
            store
        };
        for write in &forged {
            let said = admit(&required, CLUSTER, write, leader).unwrap_err();
            assert!(said.contains("certificate"), "{write:?}: {said}");
            assert!(
                admit(&open_store, CLUSTER, write, leader).is_ok(),
                "open keeps {write:?}"
            );
        }
        // A normal report keeps them, and another kind's status is as before.
        let kept = [
            status(json!({ "certificate": "AA", "raftId": "7", "os": "2" })),
            report(json!({ "certificate": "AA", "raftId": "7", "os": "2" })),
        ];
        for write in &kept {
            assert!(admit(&required, CLUSTER, write, leader).is_ok(), "{write:?}");
        }
        let elsewhere = Command::Status {
            statuses: vec![("ConfigMap/a".into(), Some(json!({ "certificate": "BB" })))],
        };
        assert!(admit(&required, CLUSTER, &elsewhere, leader).is_ok());
        // Run in a log: the forgeries leave the store as it was.
        let mut one = node(was.clone());
        let log: Vec<Command> = forged.into_iter().chain(kept.iter().cloned()).collect();
        let taken = feed(&mut one, &log);
        assert_eq!(taken, [vec![false; 6], vec![true; 2]].concat());
        assert_eq!(
            one.get("Node/n1").unwrap().status.as_ref().unwrap()["certificate"],
            "AA"
        );
    }

    #[test]
    fn signed_drain_uses_the_local_node_and_checks_the_complete_operation() {
        let mut store = store_with(admin().public_key().as_ref(), ", signing: required");
        let node =
            resource("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: cedar}\nspec: {unschedulable: true}\n");
        store.apply(node).unwrap();
        let path = "/v1/drain/cedar?do=drain&revision=1&born=0";
        let derive = |store: &Store, path: &str| derived(store, &Caller::Admin, "POST", path, &[]);
        kith_store::run(&mut store, Command::MarkRegistration).unwrap();
        assert!(derive(&store, path).is_err());
        kith_store::run(&mut store, Command::MarkDrain).unwrap();
        let action = derive(&store, path).unwrap();
        let relay = Relay {
            method: "POST".into(),
            path: path.into(),
            body: axum::body::Bytes::new(),
            who: Caller::Admin,
            room: Arc::new(test_room()),
        };
        assert!(relay.carries(&action));
        assert!(!relay.carries(&applies(vec![map("other")])));
        let Command::Apply { resources, .. } = &action else {
            panic!("expected a Node apply")
        };
        let [drained] = resources.as_slice() else {
            panic!("expected one Node")
        };
        assert!(drained.status.is_none());
        assert_eq!(
            drained.metadata.revision,
            store.get("Node/cedar").unwrap().metadata.revision
        );
        assert!(drained.metadata.revision.is_some());
        assert!(crate::sched::has_record(&drained.spec, "kith.dev/drain"));
        let mut changed = drained.clone();
        changed.metadata.labels.insert("other".into(), "change".into());
        assert!(same(&store, action.clone(), &applies(vec![changed])).is_err());
        assert!(derive(&store, "/v1/drain/cedar?do=drain&dryRun=true").is_err());
        assert!(derive(&store, "/v1/drain/cedar?do=drain&do=undrain").is_err());
        assert!(derived(&store, &Caller::Admin, "POST", path, b"unexpected").is_err());
        assert!(derived(&store, &Caller::Admin, "GET", path, &[]).is_err());
        assert!(derived(&store, &Caller::Identity("alice".into()), "POST", path, &[]).is_err());
        store.apply(drained.clone()).unwrap();
        let stale = derive(&store, path).unwrap_err();
        assert!(stale.contains("changed") && stale.contains("sign again"), "{stale}");
        let undo = derive(&store, "/v1/drain/cedar?do=undrain&revision=2&born=0").unwrap();
        let Command::Apply { resources, .. } = undo else {
            unreachable!()
        };
        assert!(!crate::sched::has_record(&resources[0].spec, "kith.dev/drain"));
        assert_eq!(resources[0].spec["unschedulable"], true, "the owner's cordon stays");
    }

    #[test]
    fn a_replaced_node_at_the_same_revision_requires_a_fresh_drain() {
        let mut store = store_with(admin().public_key().as_ref(), ", signing: required");
        kith_store::run(&mut store, Command::MarkDrain).unwrap();
        let node = resource("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: cedar}\nspec: {}\n");
        let operation = |store: &Store, path: &str| derived(store, &Caller::Admin, "POST", path, &[]);
        store.entry(80);
        store.apply(node.clone()).unwrap();
        let first = "/v1/drain/cedar?do=drain&revision=1&born=80";
        assert!(operation(&store, first).is_ok());
        store.delete("Node/cedar").unwrap();
        store.entry(83);
        store.apply(node).unwrap();
        assert_eq!(store.get("Node/cedar").unwrap().metadata.revision, Some(1));
        let why = operation(&store, first).unwrap_err();
        assert!(why.contains("changed") && why.contains("sign again"), "{why}");
        assert!(operation(&store, "/v1/drain/cedar?do=drain&revision=1&born=83").is_ok());
    }

    // The resulting Apply, including the metadata, is part of format 10.
    #[test]
    fn format_ten_pins_each_cordon_and_the_handoff_to_an_update_plan() {
        use kith_api::DrainVersion;
        use serde_json::json;
        let node = |spec, revision| {
            json!({
                "apiVersion": "kith.dev/v1", "kind":"Node",
                "metadata": {"name":"cedar", "labels":{"rack":"east"}, "revision": revision},
                "spec":spec
            })
        };
        let drain = json!({"key":"kith.dev/drain","effect":"noExecute"});
        let owned = json!({"key":"kith.dev/drain","effect":"noExecute","value":"owner"});
        let update = json!({"key":"kith.dev/update","effect":"noSchedule"});
        let plan = json!({"key":"kith.dev/update","effect":"noSchedule","value":"owner;plan:summer"});
        let cases = [
            (
                json!({"roaming":true}),
                json!({"roaming":true,"unschedulable":true,"taints":[drain]}),
                json!({"roaming":true,"taints":[]}),
            ),
            (
                json!({"unschedulable":true}),
                json!({"unschedulable":true,"taints":[owned]}),
                json!({"unschedulable":true,"taints":[]}),
            ),
            (
                json!({"unschedulable":true,"taints":[update]}),
                json!({"unschedulable":true,"taints":[update,owned]}),
                json!({"unschedulable":true,"taints":[update]}),
            ),
            (
                json!({"unschedulable":true,"taints":[plan]}),
                json!({"unschedulable":true,"taints":[plan,owned]}),
                json!({"unschedulable":true,"taints":[plan]}),
            ),
        ];
        let store_at = |spec| {
            let mut store = Store::default();
            kith_store::run(&mut store, Command::MarkDrain).unwrap();
            store.entry(9);
            let mut first = node(spec, 1);
            first["metadata"].as_object_mut().unwrap().remove("revision");
            store.apply(serde_json::from_value(first).unwrap()).unwrap();
            store.set_status("Node/cedar", Some(json!({"live":true}))).unwrap();
            store
        };
        let change = |store: &Store, step, revision| {
            crate::api::drain_node(store, "cedar", step, Some(DrainVersion { revision, born: 9 })).unwrap()
        };
        for (before, drained, after) in cases {
            let mut store = store_at(before);
            let on = change(&store, "drain", 1);
            assert_eq!(serde_json::to_value(&on).unwrap(), node(drained, 1));
            store.apply(on).unwrap();
            let off = change(&store, "undrain", 2);
            assert_eq!(serde_json::to_value(&off).unwrap(), node(after, 2));
            store.apply(off).unwrap();
            assert_eq!(store.get("Node/cedar").unwrap().status, Some(json!({"live":true})));
        }
        // The drain came first. Hand responsibility for lifting its
        // cordon to the update while keeping the plan's stamp.
        let store = store_at(json!({"unschedulable":true,"taints":[drain,plan]}));
        assert_eq!(
            serde_json::to_value(change(&store, "undrain", 1)).unwrap(),
            node(
                json!({"unschedulable":true,"taints":[{"key":"kith.dev/update","effect":"noSchedule","value":"plan:summer"}]}),
                1
            )
        );
    }

    const TEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kith-store/fixtures/format-10");

    /// The two public requests just after the snapshot of entry 35.
    #[test]
    #[ignore = "writes the signed format 10 requests once"]
    fn write_signed_format_ten_requests() {
        let key = admin();
        let mut store = store_with(key.public_key().as_ref(), ", signing: required");
        kith_store::run(&mut store, Command::MarkDrain).unwrap();
        store.entry(35);
        store
            .apply(resource(
                "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: moving}\nspec: {roaming: true}\n",
            ))
            .unwrap();
        let requests = [(1, "drain"), (2, "undrain")].map(|(revision, step)| {
            let path = format!("/v1/drain/moving?do={step}&revision={revision}&born=35");
            let asked = Asked {
                method: "POST",
                path: &path,
                body: b"",
            };
            let nonce = nonce(100 + revision);
            let message = bytes(CLUSTER, "*", &asked, "local socket", NOW, &nonce);
            let sig = base64::engine::general_purpose::STANDARD.encode(key.sign(message.as_bytes()));
            let mut command = derived(&store, &Caller::Admin, "POST", &path, &[]).unwrap();
            let Command::Apply { at, .. } = &mut command else {
                unreachable!()
            };
            *at = NOW;
            let signed = Command::Signed {
                proposed_at: Some(NOW),
                header: format!("v1; who=local socket; target=*; expires={NOW}; nonce={nonce}; sig={sig}"),
                method: "POST".into(),
                path,
                body: String::new(),
                command: Box::new(command),
            };
            admit(&store, CLUSTER, &signed, 7).unwrap();
            kith_store::run(&mut store, signed.clone()).unwrap();
            signed
        });
        let file = std::fs::File::create_new(format!("{TEN}-drains.json")).unwrap();
        serde_json::to_writer_pretty(file, &(crate::pki::hex(key.public_key().as_ref()), requests)).unwrap();
    }

    #[tokio::test]
    async fn format_ten_replays_both_signed_drains_through_admission() {
        use kith_store::openraft::{EntryPayload, RaftLogReader, storage::RaftStateMachine};
        let scratch = crate::scratch::Scratch::new("kith-drain-replay");
        for file in ["snapshot.json", "log.redb"] {
            std::fs::copy(std::path::Path::new(TEN).join(file), scratch.join(file)).unwrap();
        }
        let mut log = kith_store::Log::open(&scratch.join("log.redb")).unwrap();
        let mut machine =
            kith_store::Machine::open(&scratch, Arc::new(|_| {}), verifier(Some(CLUSTER.into()), None)).unwrap();
        assert_eq!(machine.applied_state().await.unwrap().0.unwrap().index, 35);
        let tail = log.try_get_log_entries(36..).await.unwrap();
        assert_eq!(tail.len(), 2);
        for (entry, (step, revision)) in tail.into_iter().zip([("drain", 1), ("undrain", 2)]) {
            let EntryPayload::Normal(command) = &entry.payload else {
                panic!("missing signed operation")
            };
            let Command::Signed { path, .. } = command else {
                panic!("unsigned operation")
            };
            assert_eq!(path, &format!("/v1/drain/moving?do={step}&revision={revision}&born=35"));
            admit(&machine.state.lock().unwrap().store, CLUSTER, command, 7).unwrap();
            let replies = machine.apply([entry]).await.unwrap();
            assert!(replies[0].is_ok());
            let state = machine.state.lock().unwrap();
            let node = state.store.get("Node/moving").unwrap();
            assert_eq!(node.metadata.revision, Some(revision + 1));
            assert_eq!(crate::sched::has_record(&node.spec, "kith.dev/drain"), step == "drain");
            assert!(node.status.is_some());
        }
    }

    const CA_COPY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kith-store/fixtures/format-11-ca-copy");

    /// The record of a copy of the CA asked of the node `node` for `recipient`, signed by `key` for `target` with
    /// the nonce `n`; what the entry carries is `carried`, else what it is to carry.
    fn ca_entry(
        key: &Ed25519KeyPair,
        (target, node, recipient): (&str, &str, &str),
        n: u32,
        carried: Option<Command>,
    ) -> Command {
        let (path, body) = (format!("/v1/ca/backup/{node}"), serde_json::to_vec(recipient).unwrap());
        let asked = Asked {
            method: "POST",
            path: &path,
            body: &body,
        };
        let nonce = nonce(n);
        let message = bytes(CLUSTER, target, &asked, "local socket", NOW, &nonce);
        let base64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let sig = base64(key.sign(message.as_bytes()).as_ref());
        let made = || ca_record(key, node, recipient);
        Command::Signed {
            proposed_at: Some(NOW),
            header: format!("v1; who=local socket; target={target}; expires={NOW}; nonce={nonce}; sig={sig}"),
            method: "POST".into(),
            path: path.clone(),
            body: base64(&body),
            command: Box::new(carried.unwrap_or_else(made)),
        }
    }

    fn ca_record(key: &Ed25519KeyPair, node: &str, recipient: &str) -> Command {
        Command::CaCopy {
            node: node.into(),
            recipient: recipient_print(&serde_json::to_vec(recipient).unwrap()).unwrap(),
            signer: crate::pki::hex(key.public_key().as_ref()),
            digest: "9f".repeat(32),
        }
    }

    fn ca_store() -> Store {
        let mut store = store_with(admin().public_key().as_ref(), "");
        kith_store::run(&mut store, Command::MarkFields).unwrap();
        store
    }

    #[test]
    fn a_ca_copy_is_recorded_only_as_the_admin_asked_for_it() {
        let (key, recipient) = (admin(), "ab".repeat(32));
        let ask = ("*", "birch", recipient.as_str());
        let leader = kith_store::node_id("oak");
        let store = ca_store();
        let taken = |command: &Command| admit(&store, CLUSTER, command, leader);
        taken(&ca_entry(&key, ask, 1, None)).unwrap();

        // What it carries is held to the request, but for the digest, which is the node's own word.
        let carried = |change: &dyn Fn(&mut [&mut String; 4])| {
            let mut record = ca_record(&key, "birch", &recipient);
            let Command::CaCopy {
                node,
                recipient,
                signer,
                digest,
            } = &mut record
            else {
                unreachable!()
            };
            change(&mut [node, recipient, signer, digest]);
            taken(&ca_entry(&key, ask, 1, Some(record)))
        };
        carried(&|fields| *fields[3] = "00".repeat(32)).unwrap();
        for at in 0..4 {
            carried(&|fields| fields[at].push('0')).unwrap_err();
            carried(&|fields| fields[at].clear()).unwrap_err();
        }
        carried(&|fields| *fields[2] = "cd".repeat(32)).unwrap_err();
        carried(&|fields| *fields[3] = "9F".repeat(32)).unwrap_err();
        for other in [Command::MarkFields, applies(vec![map("a")])] {
            taken(&ca_entry(&key, ask, 1, Some(other))).unwrap_err();
        }

        // Signed for one node, even the one that leads or gives it: it is one entry for every node.
        for target in ["oak", "birch"] {
            taken(&ca_entry(&key, (target, "birch", &recipient), 1, None)).unwrap_err();
        }
        // The request of another node, recipient, cluster or method, sent in the place of this one.
        let Command::Signed {
            header, body, command, ..
        } = ca_entry(&key, ask, 1, None)
        else {
            unreachable!()
        };
        let other = base64::engine::general_purpose::STANDARD.encode(format!("{:?}", "cd".repeat(32)));
        let sent = |method: &str, path: &str, body: &str, command: &Command| Command::Signed {
            proposed_at: Some(NOW),
            header: header.clone(),
            method: method.into(),
            path: path.into(),
            body: body.into(),
            command: Box::new(command.clone()),
        };
        let path = "/v1/ca/backup/birch";
        taken(&sent("POST", path, &body, &command)).unwrap();
        for bad in [
            sent("GET", path, &body, &command),
            sent(
                "POST",
                "/v1/ca/backup/cedar",
                &body,
                &ca_record(&key, "cedar", &recipient),
            ),
            sent("POST", path, &other, &ca_record(&key, "birch", &"cd".repeat(32))),
            sent("POST", "/v1/store/backup/birch", &body, &command),
            sent("POST", "/v1/apply", &body, &command),
        ] {
            taken(&bad).unwrap_err();
        }
        admit(&store, &"f".repeat(64), &ca_entry(&key, ask, 1, None), leader).unwrap_err();

        // Never bare, whatever the setting.
        for store in [ca_store(), required_store()] {
            let why = admit(&store, CLUSTER, &command, leader).unwrap_err();
            assert_eq!(why, CA_COPY_UNSIGNED);
        }
        // Nor by an Identity, or a node, that signs in the admin's place.
        for who in ["ann", "node:birch"] {
            let mut entry = ca_entry(&key, ask, 1, None);
            let Command::Signed { header, .. } = &mut entry else {
                unreachable!()
            };
            *header = header.replace("who=local socket", &format!("who={who}"));
            taken(&entry).unwrap_err();
        }
    }

    /// The keys are those at its place in the log, a nonce is good once, and below format 11 it is nothing.
    #[test]
    fn a_ca_copy_is_judged_by_the_admins_keys_at_its_place_in_the_log() {
        let (key, other) = (admin(), Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap());
        let recipient = "ab".repeat(32);
        let ask = ("*", "birch", recipient.as_str());
        let cluster = |name: &str, key: &Ed25519KeyPair| {
            let public = crate::pki::hex(key.public_key().as_ref());
            resource(&format!(
                "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: {name} }}\nspec: {{ adminKey: {public} }}\n"
            ))
        };
        let mut store = ca_store();
        let entry = ca_entry(&key, ask, 1, None);
        assert_eq!(feed(&mut store, &[entry.clone(), entry]), [true, false]);
        assert_eq!(store.ca_copies().len(), 1);
        // A second Cluster has a key too: it signs as well, and the record says which one did.
        assert_eq!(feed(&mut store, &[ca_entry(&other, ask, 2, None)]), [false]);
        store.apply(cluster("second", &other)).unwrap();
        assert_eq!(feed(&mut store, &[ca_entry(&other, ask, 3, None)]), [true]);
        let signer = |key: &Ed25519KeyPair| crate::pki::hex(key.public_key().as_ref());
        assert_eq!(store.ca_copies()[1].signer, signer(&other));
        // One replaced a moment before is not taken, and a copy it signed for stays in the record.
        store.apply(cluster("home", &other)).unwrap();
        assert_eq!(feed(&mut store, &[ca_entry(&key, ask, 4, None)]), [false]);
        assert_eq!(store.ca_copies()[0].signer, signer(&key));
        assert_eq!(store.ca_copies()[0].at, NOW);

        let mut old = store_with(admin().public_key().as_ref(), "");
        kith_store::run(&mut old, Command::MarkDrain).unwrap();
        assert_eq!(feed(&mut old, &[ca_entry(&key, ask, 1, None)]), [false]);
        assert!(old.ca_copies().is_empty());
    }

    #[test]
    fn a_ca_copy_is_sent_on_as_the_entry_its_node_made() {
        let record = |node| ca_record(&admin(), node, &"ab".repeat(32));
        let relay = |path: &str| Relay {
            method: "POST".into(),
            path: path.into(),
            body: axum::body::Bytes::new(),
            who: Caller::Admin,
            room: Arc::new(test_room()),
        };
        let asked = relay("/v1/ca/backup/birch");
        assert!(asked.signs(&record("birch")) && !asked.carries(&record("birch")));
        assert!(!asked.signs(&record("cedar")) && !asked.signs(&Command::MarkFields));
        assert!(!relay("/v1/apply").signs(&record("birch")));
        assert!(made_where_asked(&asked.path) && made_where_asked("/v1/identities/ann/certificate"));
        assert!(!made_where_asked("/v1/apply") && !made_where_asked("/v1/store/backup/birch"));
    }

    /// A leader that was taken sends a snapshot with a record nobody signed for, or signed by a key that is no
    /// admin's: refused where signing is required, by the admin's keys as this node has them.
    #[tokio::test]
    async fn a_snapshot_with_a_ca_copy_that_no_admin_signed_for_is_refused() {
        use kith_store::openraft::storage::RaftStateMachine;
        use kith_store::openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftSnapshotBuilder};
        let recipient = "ab".repeat(32);
        let ask = ("*", "birch", recipient.as_str());
        let other = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let taken: kith_store::Check = Arc::new(|_, _, _| Ok(()));
        let verify = verifier(Some(CLUSTER.into()), None);
        let marked = |mark| {
            let mut store = required_store();
            kith_store::run(&mut store, mark).unwrap();
            store
        };
        let machine = |name: &str, check: &kith_store::Check, store: Store| {
            let dir = crate::scratch::Scratch::new(name);
            let machine = kith_store::Machine::open(&dir, Arc::new(|_| {}), check.clone()).unwrap();
            machine.state.lock().unwrap().store = store;
            (dir, machine)
        };
        let good = ca_entry(&admin(), ask, 1, None);
        let forged = ca_entry(&other, ask, 2, None);
        for (second, holds) in [(ca_entry(&admin(), ask, 3, None), true), (forged, false)] {
            let (_a, mut leader) = machine("kith-ca-copy-leader", &taken, marked(Command::MarkFields));
            let (_b, behind) = machine("kith-ca-copy-behind", &verify, marked(Command::MarkFields));
            let (_c, older) = machine("kith-ca-copy-older", &verify, marked(Command::MarkDrain));
            let entries = [good.clone(), second].into_iter().zip(1..).map(|(command, at)| Entry {
                log_id: LogId::new(CommittedLeaderId::new(1, 1), at),
                payload: EntryPayload::Normal(command),
            });
            for reply in leader.apply(entries.collect::<Vec<_>>()).await.unwrap() {
                reply.unwrap();
            }
            let snapshot = leader.build_snapshot().await.unwrap();
            // (One node was there for the mark of format 11, and one missed it.)
            for node in [behind, older] {
                let said = node.state.lock().unwrap().check_snapshot(&snapshot, &verify);
                assert_eq!(said.is_ok(), holds, "{said:?}");
            }
        }
    }

    /// The entry of the format 11 fixture, through the admission a started node asks of it.
    #[tokio::test]
    async fn format_eleven_replays_a_copy_of_the_ca_through_admission() {
        use kith_store::openraft::EntryPayload;
        use kith_store::openraft::storage::{RaftLogReader, RaftStateMachine};
        let scratch = crate::scratch::Scratch::new("kith-format-eleven-copy");
        for file in ["log.redb", "snapshot.json"] {
            std::fs::copy(std::path::Path::new(CA_COPY).join(file), scratch.join(file)).unwrap();
        }
        let mut log = kith_store::Log::open(&scratch.join("log.redb")).unwrap();
        let mut machine =
            kith_store::Machine::open(&scratch, Arc::new(|_| {}), verifier(Some(CLUSTER.into()), None)).unwrap();
        let after = machine.applied_state().await.unwrap().0.unwrap().index;
        let tail = log.try_get_log_entries(after + 1..).await.unwrap();
        let entries: Vec<_> = tail
            .into_iter()
            .filter(|entry| matches!(entry.payload, EntryPayload::Normal(_)))
            .collect();
        assert_eq!(entries.len(), 1);
        for reply in machine.apply(entries).await.unwrap() {
            reply.unwrap();
        }
        let state = machine.state.lock().unwrap();
        let [_, copy] = state.store.ca_copies() else {
            panic!("one of the snapshot, and this one")
        };
        assert_eq!(copy.signer, crate::pki::hex(admin().public_key().as_ref()));
        assert_eq!(copy.recipient, "9a2db2e23f1504cd");
    }

    /// The entry the certificate route writes for `name`: the admin's signature over `POST
    /// /v1/certificate` of `signed`, carrying `body` and `command`.
    fn certificate_entry(name: &str, n: u32, signed: &[u8], body: &[u8], command: Command) -> Command {
        let path = format!("/v1/identities/{name}/certificate");
        let asked = Asked {
            method: "POST",
            path: &path,
            body: signed,
        };
        let message = bytes(CLUSTER, LEADER, &asked, "local socket", NOW, &nonce(n));
        let sig = base64::engine::general_purpose::STANDARD.encode(admin().sign(message.as_bytes()));
        Command::Signed {
            proposed_at: None,
            header: format!(
                "v1; who=local socket; target={LEADER}; expires={NOW}; nonce={}; sig={sig}",
                nonce(n)
            ),
            method: "POST".into(),
            path,
            body: base64::engine::general_purpose::STANDARD.encode(body),
            command: Box::new(command),
        }
    }

    /// The Identity `name` with `public` as its key, as the route applies it.
    fn certified_identity(name: &str, public: &str) -> Command {
        let mut identity = new_identity(name);
        identity.spec["publicKey"] = public.into();
        applies(vec![identity])
    }

    #[test]
    fn witnessed_access_requires_a_request_that_covers_the_identity_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .public_key_pem();
        let mut store = required_store();
        kith_store::run(&mut store, Command::MarkWitnessed).unwrap();
        let test = |nonce, body: &[u8]| {
            let mut request = certificate_entry("alice", nonce, body, body, certified_identity("alice", &key));
            if let Command::Signed { proposed_at, .. } = &mut request {
                *proposed_at = Some(NOW);
            }
            admit(&store, CLUSTER, &request, kith_store::node_id(LEADER))
        };
        let sent = serde_json::json!({ "publicKey": key }).to_string();
        test(1, sent.as_bytes()).unwrap();
        assert!(test(2, b"").unwrap_err().contains("public key"));
    }

    /// (T-1407) A certificate for a key the person made: the admin signs the public key as the
    /// body, and the Identity taken must carry that key and no other. A body that is not a
    /// P-256 key, or an Identity with another key than the body's, is refused.
    #[test]
    fn access_certificate_route_takes_the_key_the_body_sent_and_no_other() {
        let theirs = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let theirs = theirs.public_key_pem();
        let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let other = other.public_key_pem();
        let body = serde_json::json!({ "publicKey": theirs }).to_string();
        let good = certificate_entry(
            "alice",
            1,
            body.as_bytes(),
            body.as_bytes(),
            certified_identity("alice", &theirs),
        );
        // Below KEY_SENT_FORMAT the entry is refused whatever it carries (the format gate's own test
        // says so); the key rules are those of KEY_SENT_FORMAT, asked of it directly.
        let mut one = required_store();
        assert_eq!(feed(&mut one, std::slice::from_ref(&good)), [false]);
        assert!(one.get("Identity/alice").is_none());
        let store = required_store();
        let carried = certified_identity("alice", &theirs);
        let at = |carried: &Command, body: &[u8]| {
            certified_at(KEY_SENT_FORMAT, &store, &Caller::Admin, "alice", "POST", body, carried)
        };
        assert!(at(&carried, body.as_bytes()).is_ok(), "the key sent is the key held");
        // Another key in the Identity than the body's: refused.
        assert!(at(&certified_identity("alice", &other), body.as_bytes()).is_err());
        // A body that is not a P-256 key: refused, whatever the Identity says.
        let junk = b"{\"publicKey\":\"not a key\"}";
        assert!(at(&certified_identity("alice", "not a key"), junk).is_err());
    }

    /// The certificate route's entry, signed by the admin, is taken on every node alike and
    /// the Identity has its key; a forged or changed one, or another sort of entry on its path, is not.
    #[test]
    fn access_certificate_route_writes_a_signed_identity_the_hook_takes() {
        let leader = kith_store::node_id(LEADER);
        let ca = crate::pki::Ca::create().unwrap();
        let (_, _, public) = ca.issue_user("alice").unwrap();
        let (_, _, other) = ca.issue_user("alice").unwrap();
        let good = certificate_entry("alice", 1, b"", b"", certified_identity("alice", &public));
        let mut identity = new_identity("alice");
        identity.spec = serde_json::json!({ "publicKey": public, "more": 1 });
        let forged = |entry: Command| {
            // (One store and its clone: two built apart can differ in the second they were stamped.)
            let mut one = required_store();
            let mut two = one.clone();
            let log = [entry, good.clone()];
            (feed(&mut one, &log), feed(&mut two, &log), one == two)
        };
        // Taken, where nothing else is: the Identity has its key.
        // (One store and its clone: two built apart can differ in the second they were stamped.)
        let mut one = required_store();
        let mut two = one.clone();
        assert_eq!(
            feed(&mut one, &[good.clone(), good.clone()]),
            [true, false],
            "the nonce is spent"
        );
        assert_eq!(feed(&mut two, &[good.clone(), good.clone()]), [true, false]);
        assert_eq!(one, two);
        assert_eq!(one.get("Identity/alice").unwrap().spec["publicKey"], public.as_str());
        // A key other than a P-256 public key, another field, a second resource, another name,
        // a body: refused (the good one that follows it is taken, as no nonce was spent).
        let not_a_key = certified_identity("alice", "not a key");
        let more = applies(vec![identity.clone()]);
        let two_of = applies(vec![new_identity("alice"), new_identity("bob")]);
        let bob = certified_identity("bob", &public);
        for (what, entry) in [
            ("not a key", certificate_entry("alice", 2, b"", b"", not_a_key)),
            ("another field", certificate_entry("alice", 3, b"", b"", more)),
            ("two Identities", certificate_entry("alice", 4, b"", b"", two_of)),
            ("another name", certificate_entry("alice", 5, b"", b"", bob)),
            (
                "a body",
                certificate_entry("alice", 6, b"x", b"x", certified_identity("alice", &other)),
            ),
            (
                "a ConfigMap",
                certificate_entry("alice", 7, b"", b"", applies(vec![map("a")])),
            ),
            (
                "a delete",
                certificate_entry(
                    "alice",
                    8,
                    b"",
                    b"",
                    Command::Delete {
                        key: "Identity/alice".into(),
                    },
                ),
            ),
        ] {
            let (first, second, alike) = forged(entry);
            assert_eq!(
                (first, second, alike),
                (vec![false, true], vec![false, true], true),
                "{what}"
            );
        }
        // A signature that is not the admin's, and one over another path or body.
        let Command::Signed {
            header,
            method,
            body,
            command,
            ..
        } = good.clone()
        else {
            unreachable!()
        };
        let bob_path = "/v1/identities/bob/certificate".to_string();
        let moved = Command::Signed {
            proposed_at: None,
            header: header.clone(),
            method: method.clone(),
            path: bob_path,
            body: body.clone(),
            command: command.clone(),
        };
        let forged_sig = Command::Signed {
            proposed_at: None,
            header: header.replace("sig=", "sig=AA"),
            method,
            path: "/v1/identities/alice/certificate".into(),
            body,
            command,
        };
        for (what, entry) in [("another path", moved), ("another signature", forged_sig)] {
            let (first, second, alike) = forged(entry);
            assert_eq!(
                (first, second, alike),
                (vec![false, true], vec![false, true], true),
                "{what}"
            );
        }
        // An Identity it had: its labels and the rest are kept, and only the key changes.
        let mut had = new_identity("alice");
        had.metadata.labels.insert("team".into(), "a".into());
        had.spec = serde_json::json!({ "publicKey": other, "groups": ["x"] });
        let mut store = required_store();
        store.apply(had.clone()).unwrap();
        let mut renewed = store.get("Identity/alice").unwrap().clone();
        renewed.spec["publicKey"] = public.clone().into();
        assert!(
            admit(
                &store,
                CLUSTER,
                &certificate_entry("alice", 9, b"", b"", applies(vec![renewed.clone()])),
                leader
            )
            .is_ok()
        );
        renewed.metadata.labels.clear();
        assert!(
            admit(
                &store,
                CLUSTER,
                &certificate_entry("alice", 10, b"", b"", applies(vec![renewed])),
                leader
            )
            .is_err()
        );
    }

    /// A signed request for the certificate route is written as signed, and never passed on to
    /// another node (the route is the local socket's): [`Relay::signs`], [`Relay::carries`].
    #[test]
    fn access_certificate_route_is_signed_not_relayed() {
        let relay = |method: &str, path: &str| Relay {
            method: method.into(),
            path: path.into(),
            body: axum::body::Bytes::new(),
            who: Caller::Admin,
            room: Arc::new(test_room()),
        };
        let cert = relay("POST", "/v1/identities/alice/certificate");
        let identity = certified_identity("alice", "k");
        assert!(cert.signs(&identity) && !cert.carries(&identity));
        assert!(!cert.signs(&applies(vec![map("a")])), "only its Identity");
        assert!(!cert.signs(&certified_identity("bob", "k")), "only the one it names");
        assert!(!relay("GET", "/v1/identities/alice/certificate").signs(&identity));
        let apply = relay("POST", "/v1/apply");
        assert!(apply.signs(&applies(vec![map("a")])) && apply.carries(&applies(vec![map("a")])));
    }

    /// Below format 8 a signed entry makes what the build before this one makes of it, whatever its query
    /// says of `now`: that build does not read the word, and members that took it apart would keep two
    /// stores, live and as they replay their logs. An apply and a rollback never read it. Each expectation
    /// is what that build's `derived` answers, written out.
    #[test]
    fn a_signed_query_below_format_8_makes_what_the_build_before_made() {
        let queries = [
            "",
            "?now=true",
            "?now=1",
            "?now=",
            "?now",
            "?now=yes",
            "?now=true&now=true",
            "?NOW=1&other=%zz&x",
        ];
        let body = maps(&["a"]);
        for mark in [
            Command::MarkChecked,
            Command::MarkTimed,
            Command::MarkGuarded,
            Command::MarkWitnessed,
        ] {
            let mut store = Store::default();
            kith_store::run(&mut store, mark).unwrap();
            let format = kith_store::format_of(&store);
            let made = |method: &str, path: String, body: &[u8]| {
                let made = derived(&store, &Caller::Admin, method, &path, body);
                format!(
                    "{:?}",
                    made.unwrap_or_else(|why| panic!("format {format}: {path}: {why}"))
                )
            };
            for query in queries {
                // (The bare word `Volume` names no Volume: a plain Delete, at format 6 too.)
                for key in ["Release/shop/mine", "ConfigMap/shop/x", "Volume"] {
                    let wanted = Command::Delete { key: key.into() };
                    let path = format!("/v1/resources/{key}{query}");
                    assert_eq!(
                        made("DELETE", path, b""),
                        format!("{wanted:?}"),
                        "format {format}: {query}"
                    );
                }
                let applied = made("POST", format!("/v1/apply{query}"), &body);
                assert_eq!(
                    applied,
                    made("POST", "/v1/apply".into(), &body),
                    "format {format}: {query}"
                );
                let more = query.replace('?', "&");
                let back = Command::Rollback {
                    key: "ConfigMap/shop/x".into(),
                    to: 1,
                    at: 0,
                };
                let path = format!("/v1/rollback/ConfigMap/shop/x?to=1{more}");
                assert_eq!(made("POST", path, b""), format!("{back:?}"), "format {format}: {query}");
            }
            // (What that build refuses in a query stays refused.)
            for path in [
                "/v1/resources/ConfigMap/shop/x?dryRun=1",
                "/v1/resources/ConfigMap/shop/x?to=x",
            ] {
                assert!(derived(&store, &Caller::Admin, "DELETE", path, b"").is_err(), "{path}");
            }
        }
    }

    /// `kith delete --now` of a Release, signed or passed on by a control node that does not lead, is the
    /// DELETE route's with `?now=true`: at format 8 a DeleteNow and nothing else, so that a plain delete
    /// is never taken for one, nor one for a plain delete. Below it, and of another kind, it is a Delete.
    #[test]
    fn a_signed_delete_now_is_decided_by_its_query_and_the_store_format() {
        let key = || "Release/shop/mine".to_string();
        let path = |now: &str| format!("/v1/resources/Release/shop/mine{now}");
        let relay = Relay {
            method: "DELETE".into(),
            path: path("?now=true"),
            body: axum::body::Bytes::new(),
            who: Caller::Admin,
            room: Arc::new(test_room()),
        };
        let (plain, forced) = (Command::Delete { key: key() }, Command::DeleteNow { key: key() });
        assert!(relay.signs(&forced) && relay.carries(&forced));
        let mut before = Store::default();
        kith_store::run(&mut before, Command::MarkGuarded).unwrap();
        let mut hooked = before.clone();
        kith_store::run(&mut hooked, Command::MarkHooks).unwrap();
        let takes = |store: &Store, now: &str, carried: &Command| {
            let decided = derived(store, &Caller::Admin, "DELETE", &path(now), b"").unwrap();
            same(store, decided, carried).is_ok()
        };
        assert!(takes(&hooked, "?now=true", &forced) && !takes(&hooked, "?now=true", &plain));
        assert!(takes(&hooked, "", &plain) && !takes(&hooked, "", &forced));
        assert!(takes(&before, "?now=true", &plain) && !takes(&before, "?now=true", &forced));
        let other = derived(
            &hooked,
            &Caller::Admin,
            "DELETE",
            "/v1/resources/Job/shop/x?now=true",
            b"",
        )
        .unwrap();
        assert!(matches!(other, Command::Delete { .. }));
        // From format 8 every member reads the word: one that cannot be read is refused, an apply and a
        // rollback still do not read it.
        for bad in ["?now=1", "?now=", "?now=true&now=true"] {
            let made = derived(&hooked, &Caller::Admin, "DELETE", &path(bad), b"");
            assert!(made.is_err(), "{bad}: {made:?}");
        }
        assert!(takes(&hooked, "?now=false", &plain) && takes(&hooked, "?other=1", &plain));
        let body = maps(&["a"]);
        assert!(derived(&hooked, &Caller::Admin, "POST", "/v1/apply?now=1", &body).is_ok());
        let back = "/v1/rollback/ConfigMap/shop/x?to=1&now=1";
        assert!(derived(&hooked, &Caller::Admin, "POST", back, b"").is_ok());
        // (Whoever asks is asked for the right to delete it, again where it is put in the log.)
        let eve = Caller::Identity("eve".into());
        assert!(crate::api::refused(&hooked, &eve, &forced).is_some());
    }

    /// A signed volume delete is the DELETE route's: the request signs and carries either command,
    /// and the command it makes is what the store's format decides (`derived`), so a signed request
    /// meets the command it makes at the format it is decided at. Before format 6 it is a Delete, from
    /// it a DeleteVolume; the other one is not what the request makes.
    #[test]
    fn a_signed_volume_delete_is_decided_by_the_store_format() {
        let key = "Volume/default/fast".to_string();
        let path = "/v1/resources/Volume/default/fast";
        let relay = Relay {
            method: "DELETE".into(),
            path: path.into(),
            body: axum::body::Bytes::new(),
            who: Caller::Admin,
            room: Arc::new(test_room()),
        };
        let (plain, deleting) = (
            Command::Delete { key: key.clone() },
            Command::DeleteVolume { key: key.clone() },
        );
        assert!(relay.signs(&plain) && relay.signs(&deleting));
        assert!(relay.carries(&plain) && relay.carries(&deleting));
        let mut before = Store::default();
        kith_store::run(&mut before, Command::MarkTimed).unwrap();
        let mut guarded = before.clone();
        kith_store::run(&mut guarded, Command::MarkGuarded).unwrap();
        let decided = |store: &Store| derived(store, &Caller::Admin, "DELETE", path, b"").unwrap();
        assert!(matches!(decided(&before), Command::Delete { .. }));
        assert!(matches!(decided(&guarded), Command::DeleteVolume { .. }));
        assert!(same(&before, decided(&before), &plain).is_ok());
        assert!(
            same(&before, decided(&before), &deleting).is_err(),
            "a DeleteVolume before format 6"
        );
        assert!(same(&guarded, decided(&guarded), &deleting).is_ok());
        assert!(
            same(&guarded, decided(&guarded), &plain).is_err(),
            "a plain Delete would skip the mounts"
        );
    }

    /// A signed request is written as signed, and the hook takes it, at a node of its own:
    /// the certificate route, under `required`; and a bare access write is refused there.
    #[tokio::test]
    async fn access_certificate_route_through_a_node_under_required() {
        use crate::cluster::pinned_peer::{node, shared_with};
        let ca = crate::pki::Ca::create().unwrap();
        let shared = shared_with("signed-cert", node(&ca, "cert-c"), &[]).await;
        let id = shared.raft.metrics().borrow().id;
        let one = BTreeMap::from([(id, kith_store::openraft::BasicNode::new(""))]);
        shared.raft.initialize(one).await.unwrap();
        let leads = shared.raft.wait(Some(std::time::Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let key = crate::pki::hex(admin().public_key().as_ref());
        let cluster = |signing: &str| {
            resource(&format!(
                "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key}{signing} }}\n"
            ))
        };
        shared.write(applies(vec![cluster("")])).await.unwrap();
        shared.write(Command::MarkSigned).await.unwrap();
        shared.write(Command::MarkChecked).await.unwrap();
        let cluster_id = crate::pki::fingerprint(&shared.cluster.as_ref().unwrap().me.ca).unwrap();
        let expires = now() + 300;
        let signed = |n: u32, path: &str, body: &[u8]| {
            let asked = Asked {
                method: "POST",
                path,
                body,
            };
            let message = bytes(&cluster_id, "*", &asked, "local socket", expires, &nonce(n));
            let sig = base64::engine::general_purpose::STANDARD.encode(admin().sign(message.as_bytes()));
            Signed {
                header: format!(
                    "v1; who=local socket; target=*; expires={expires}; nonce={}; sig={sig}",
                    nonce(n)
                ),
                who: Caller::Admin,
                relay: Some(Relay {
                    method: "POST".into(),
                    path: path.into(),
                    body: axum::body::Bytes::copy_from_slice(body),
                    who: Caller::Admin,
                    room: Arc::new(test_room()),
                }),
            }
        };
        // Required, by the admin's signature.
        let required = cluster(", signing: required");
        let body = serde_json::to_vec(std::slice::from_ref(&required)).unwrap();
        let flip = shared.submit_as(applies(vec![required]), Some(&Caller::Admin));
        within(Some(signed(2, "/v1/apply", &body)), flip).await.unwrap();
        assert!(requires(&shared));
        // A bare access write: refused, on the node that wrote it and so on every one.
        let bare = shared
            .submit_as(certified_identity("bob", "k"), Some(&Caller::Admin))
            .await;
        assert!(bare.is_err(), "{bare:?}");
        let path = "/v1/identities/alice/certificate";
        let signed = signed(1, path, b"");
        let (_, _, public) = ca.issue_user("alice").unwrap();
        let wrote = within(
            Some(signed),
            shared.submit_as(certified_identity("alice", &public), Some(&Caller::Admin)),
        )
        .await;
        wrote.unwrap();
        let state = shared.store.lock().unwrap();
        assert_eq!(
            state.store.get("Identity/alice").unwrap().spec["publicKey"],
            public.as_str()
        );
        assert!(state.store.get("Identity/bob").is_none());
        assert!(
            state.store.takes_nonce("local socket", expires, &nonce(1)).is_err(),
            "it was signed: its nonce is spent"
        );
    }

    /// The admin at a laptop (`kith --server`): under `required`, at format 7, a change signed with the
    /// admin's key and sent on the TLS port under the certificate of an Identity with no Role of its
    /// own is the admin's, as at a node's socket. So a taken machine's Node is deleted from there.
    #[tokio::test]
    async fn an_admins_signature_over_tls_writes_and_deletes_a_node_at_format_7() {
        use crate::cluster::pinned_peer::{at, node, shared_with};
        use crate::cluster::{Cluster, Peer, listen, node_router};
        let ca = crate::pki::Ca::create().unwrap();
        let me_there = node(&ca, "tls-c");
        let shared = shared_with("signed-tls", me_there.clone(), &[at("tls-c", "", None)]).await;
        let id = shared.raft.metrics().borrow().id;
        let one = BTreeMap::from([(id, kith_store::openraft::BasicNode::new(""))]);
        shared.raft.initialize(one).await.unwrap();
        let leads = shared.raft.wait(Some(std::time::Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let (cert, key, public) = ca.issue_user("alice").unwrap();
        let mut alice = resource("apiVersion: kith.dev/v1\nkind: Identity\nmetadata: { name: alice }\nspec: {}\n");
        alice.spec["publicKey"] = public.into();
        let hex = crate::pki::hex(admin().public_key().as_ref());
        let cluster = |more: &str| {
            resource(&format!(
                "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {hex}{more} }}\n"
            ))
        };
        let a_node = |name: &str, spec: &str| {
            resource(&format!(
                "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {spec}\n"
            ))
        };
        let first = applies(vec![alice, cluster(""), a_node("taken", "{}")]);
        shared.write(first).await.unwrap();
        shared.write(Command::MarkWitnessed).await.unwrap();

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, crate::pki::server_config(&me_there).unwrap()).unwrap();
        let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let laptop = crate::pki::Identity {
            name: "alice".into(),
            ca: ca.cert.clone(),
            cert,
            key,
        };
        let client = Cluster::new(laptop, None).unwrap().to(&at("tls-c", &address, None));
        let client = client.unwrap();
        let cluster_id = crate::pki::fingerprint(&ca.cert).unwrap();
        let expires = now() + 300;
        let by = |signer: &Ed25519KeyPair, n: u32, method: &str, path: &str, body: &[u8]| {
            let asked = Asked { method, path, body };
            let message = bytes(&cluster_id, "*", &asked, "local socket", expires, &nonce(n));
            let sig = base64::engine::general_purpose::STANDARD.encode(signer.sign(message.as_bytes()));
            format!(
                "v1; who=local socket; target=*; expires={expires}; nonce={}; sig={sig}",
                nonce(n)
            )
        };
        let send = async |method: &str, path: &str, body: &[u8], header: Option<String>| {
            let ask = client.request(method.parse().unwrap(), format!("https://{address}{path}"));
            let ask = ask.header("content-type", "application/json").body(body.to_vec());
            let ask = header.into_iter().fold(ask, |ask, header| ask.header(SIGNED, header));
            let reply = ask.send().await.unwrap();
            (reply.status().as_u16(), reply.text().await.unwrap())
        };
        let signed = async |n: u32, method: &str, path: &str, body: &[u8]| {
            send(method, path, body, Some(by(&admin(), n, method, path, body))).await
        };
        let held = |key: &str| shared.store.lock().unwrap().store.get(key).cloned();
        let batch = |resource: Resource| serde_json::to_vec(&[resource]).unwrap();

        // While the cluster is open a signature that does not hold is none: alice's Roles decide, and the
        // audit log says that one came.
        let config = batch(map("open"));
        let other = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let (code, said) = send(
            "POST",
            "/v1/apply",
            &config,
            Some(by(&other, 90, "POST", "/v1/apply", &config)),
        )
        .await;
        assert!(code == 403 && said.contains("no Role"), "{code} {said}");
        let log = shared.audit.tail(10).unwrap();
        let bad = log.iter().find(|line| line["verb"] == "signed").expect("it is audited");
        assert!(bad["who"] == "alice" && bad["ok"] == false, "{bad}");

        // The turn to `required` is itself the admin's to sign, while the cluster is open.
        let (code, said) = send("GET", "/v1/signing", b"", None).await;
        assert_eq!(code, 200, "{said}");
        let status: serde_json::Value = serde_json::from_str(&said).unwrap();
        assert_eq!(
            status,
            serde_json::json!({ "clusterId": cluster_id, "signing": "open", "bareRefused": false, "current":true })
        );
        let (code, said) = signed(1, "POST", "/v1/apply", &batch(cluster(", signing: required"))).await;
        assert_eq!(code, 200, "{said}");
        let status: serde_json::Value = serde_json::from_str(&send("GET", "/v1/signing", b"", None).await.1).unwrap();
        assert_eq!(
            status,
            serde_json::json!({ "clusterId": cluster_id, "signing": "required", "bareRefused": true, "current":true })
        );

        shared.lost_majority.store(true, std::sync::atomic::Ordering::SeqCst);
        let isolated: serde_json::Value = serde_json::from_str(&send("GET", "/v1/signing", b"", None).await.1).unwrap();
        assert_eq!(isolated["current"], false);
        shared.lost_majority.store(false, std::sync::atomic::Ordering::SeqCst);

        // Alice alone may nothing, signed or not by a key that is not the admin's.
        let new = batch(a_node("spare", "{ unschedulable: true }"));
        let (code, said) = send("POST", "/v1/apply", &new, None).await;
        assert!(code == 403 && held("Node/spare").is_none(), "{code} {said}");
        let forged = by(&other, 2, "POST", "/v1/apply", &new);
        let (code, said) = send("POST", "/v1/apply", &new, Some(forged)).await;
        assert!(code == 401 && said.contains("not local socket's"), "{code} {said}");

        // Signed by the admin: an apply, once and for that body alone; a rollback; and a change of
        // access, which format 7 takes only where every replica can check it in a snapshot.
        let header = by(&admin(), 3, "POST", "/v1/apply", &new);
        let another = batch(a_node("other", "{}"));
        let (code, said) = send("POST", "/v1/apply", &another, Some(header.clone())).await;
        assert!(code == 401 && held("Node/other").is_none(), "{code} {said}");
        let (code, said) = send("POST", "/v1/apply", &new, Some(header.clone())).await;
        assert_eq!(code, 200, "{said}");
        let (code, said) = send("POST", "/v1/apply", &new, Some(header)).await;
        assert!(code == 401 && said.contains("used already"), "{code} {said}");
        let (code, said) = signed(4, "POST", "/v1/apply", &batch(a_node("spare", "{}"))).await;
        assert_eq!(code, 200, "{said}");
        let (code, said) = signed(5, "POST", "/v1/rollback/Node/spare?to=1", b"").await;
        assert_eq!(code, 200, "{said}");
        assert_eq!(held("Node/spare").unwrap().spec["unschedulable"], true);
        let role = resource("apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: r }\nspec: { rules: [] }\n");
        let (code, said) = signed(6, "POST", "/v1/apply", &batch(role)).await;
        assert!(code == 200 && held("Role/r").is_some(), "{code} {said}");

        // The taken machine is shut out.
        let (code, said) = send("DELETE", "/v1/resources/Node/taken", b"", None).await;
        assert!(code == 403 && held("Node/taken").is_some(), "{code} {said}");
        let (code, said) = signed(7, "DELETE", "/v1/resources/Node/taken", b"").await;
        assert!(code == 200 && held("Node/taken").is_none(), "{code} {said}");

        // A restore is asked with the admin's rights too (there is no such Backup).
        let restore = "/v1/backups/default/none/restore";
        assert_eq!(send("POST", restore, b"", None).await.0, 403);
        assert_eq!(signed(8, "POST", restore, b"").await.0, 404);
        // And by alice's own Roles, unsigned, once she has them: a restore writes no spec.
        let mut roles = Vec::new();
        for text in [
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: keeper}\nspec: {rules: [{kinds: [Backup, Volume], verbs: [apply]}]}\n",
            "apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: alice-keeps}\nspec: {role: keeper, subjects: [alice]}\n",
        ] {
            roles.push(resource(text));
        }
        let (code, said) = signed(9, "POST", "/v1/apply", &serde_json::to_vec(&roles).unwrap()).await;
        assert_eq!(code, 200, "{said}");
        assert_eq!(send("POST", restore, b"", None).await.0, 404);

        // This store knows format 7. The TLS route carries exactly
        // the signed drain but its application still needs format 10.
        let before = held("Node/spare").unwrap();
        let (code, said) = signed(19, "POST", "/v1/drain/spare?do=drain&revision=3&born=0", b"").await;
        assert!(code == 422 && said.contains("format 10"), "{code} {said}");
        assert_eq!(held("Node/spare").unwrap().spec, before.spec);

        // Anywhere else the admin's signature is refused, whoever brings it: a node that was sent one for
        // every node (a `kith run`'s) has no use of it here. It is not so much as read.
        for (n, method, path) in [
            (20, "POST", "/v1/run"),
            (21, "POST", "/v1/tokens"),
            (22, "POST", "/v1/drain/spare?do=plan"),
            (23, "POST", "/v1/lock/spare?do=wipe"),
            (24, "PUT", "/v1/blobs?namespace=default"),
            (25, "POST", "/v1/backups/default/none/now"),
            (26, "GET", "/v1/resources"),
            (27, "GET", "/v1/exec/default/p?command=sh"),
        ] {
            let (code, said) = signed(n, method, path, b"").await;
            assert!(
                code == 403 && said.contains("the admin's signature is taken only with"),
                "{method} {path}: {code} {said}"
            );
        }
        // Nor is more read than an apply takes.
        let large = vec![b' '; PER_IDENTITY + 1];
        let (code, said) = signed(28, "POST", "/v1/apply", &large).await;
        assert!(code == 413 && said.contains("at most 16 MiB"), "{code} {said}");

        // The log says under whose certificate the admin's signature came.
        let log = shared.audit.tail(100).unwrap();
        let came = |who: &str, verb: &str| {
            log.iter().any(|line| {
                line["who"] == who
                    && line["verb"] == verb
                    && line["ok"] == true
                    && line["what"][0].as_str().is_some_and(|what| what.contains("Node/taken"))
            })
        };
        assert!(came("alice", "signed") && came("local socket", "delete"), "{log:?}");
    }

    /// Under `required` a store below format 4 still takes a change nobody signed: `kith --server` is told,
    /// and asks for no passphrase it does not need.
    #[tokio::test]
    async fn signing_says_whether_a_bare_change_is_refused_yet() {
        let dir = crate::scratch::Scratch::new("kithd-signing-says");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300));
        let shared = shared.await.unwrap();
        let said = async || signing(State(shared.clone())).await.0;
        assert_eq!(said().await["bareRefused"], false);
        shared.store.lock().unwrap().store = store_with(admin().public_key().as_ref(), ", signing: required");
        let early = said().await;
        assert!(
            early["signing"] == "required" && early["bareRefused"] == false,
            "{early}"
        );
        kith_store::run(&mut shared.store.lock().unwrap().store, Command::MarkChecked).unwrap();
        assert_eq!(said().await["bareRefused"], true);
    }

    /// Held by a test that fills the room all Identities share, or counts what is left of it: it is the whole
    /// process's, and the tests run beside each other.
    static ROOM_OF_ALL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// An Identity that stalls as many bodies as it may holds its own share alone: another Identity's
    /// signed request is read, and a node's, and the admin's socket's.
    #[tokio::test]
    async fn an_identity_that_stalls_holds_no_room_of_anyone_else() {
        let _alone = ROOM_OF_ALL.lock().await;
        let stalls = tokio::spawn(async {
            let rooms = Rooms::identity("room-staller", Some("16777216"));
            let each = || read(stalled("100663296"), &rooms);
            tokio::join!(each(), each(), each(), each(), each(), each())
        });
        let share = Rooms::identity("room-staller", Some("16777216")).node.unwrap();
        while share.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        for rooms in [
            Rooms::identity("room-other", Some("16777216")),
            Rooms::peer("room-node"),
            Rooms::local(),
        ] {
            let soon = std::time::Duration::from_secs(2);
            let read = tokio::time::timeout(soon, read(sent("POST", Some("3"), Body::from("abc")), &rooms));
            assert!(read.await.expect("it waits for no one").is_ok());
        }
        assert!(
            IDENTITIES.available_permits() >= IDENTITIES_ROOM - 2 * (PER_IDENTITY >> 20),
            "one Identity holds its share and no more"
        );
        stalls.abort();
    }

    /// What the header says of itself is asked first: with a body that never comes, one that could not hold is
    /// answered at once, and so is a pod's. While large bodies fill their room, a small change is read.
    #[tokio::test]
    async fn a_header_that_cannot_hold_is_refused_before_its_body_is_waited_for() {
        let _alone = ROOM_OF_ALL.lock().await;
        let dir = crate::scratch::Scratch::new("kithd-header-first");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300));
        let shared = shared.await.unwrap();
        shared.store.lock().unwrap().store = required_store();
        let alice = Caller::Identity("header-alice".into());
        let ask = async |who: &str, target: &str, expires: u64, person: bool| {
            let mut request = stalled("16777216");
            let header = format!(
                "v1; who={who}; target={target}; expires={expires}; nonce={}; sig=AAAA",
                nonce(70)
            );
            request.headers_mut().insert(SIGNED, header.parse().unwrap());
            let soon = std::time::Duration::from_millis(500);
            tokio::time::timeout(soon, direct(&shared, &alice, person, request)).await
        };
        for (who, target, expires, person, status, why) in [
            ("alice", "*", now() + 60, true, 401, "only the admin's signature"),
            (
                "local socket",
                "elsewhere",
                now() + 60,
                true,
                401,
                "signed for elsewhere",
            ),
            ("local socket", "*", now() - 60, true, 401, "expired"),
            (
                "local socket",
                "*",
                now() + 6000,
                true,
                401,
                "lasts past this node's clock",
            ),
            ("local socket", "*", now() + 60, false, 403, "not a pod's"),
        ] {
            let (_, said) = ask(who, target, expires, person).await.expect("it waits for no body");
            let (code, said) = said.expect_err("refused");
            assert!(code.as_u16() == status && said.contains(why), "{code} {said}");
        }
        // One that could hold is read for: and here its body does not come.
        assert!(ask("local socket", "*", now() + 60, true).await.is_err());

        let large = |name: &str| Rooms::identity(name, Some("16777216"));
        let mut full = Vec::new();
        for name in ["fill-a", "fill-b", "fill-c", "fill-d"] {
            full.push(tokio::time::timeout(std::time::Duration::from_millis(500), large(name).hold(16)).await);
        }
        let small = Rooms::identity("fill-e", Some("3"));
        let read = read(sent("POST", Some("3"), Body::from("abc")), &small);
        let read = tokio::time::timeout(std::time::Duration::from_millis(500), read).await;
        assert!(read.expect("a small change waits for no large one").is_ok());
        assert_eq!(held(Some("1048576"), small.most), (1, 1 << 20));
        drop((full, small));
        // Nobody holds those shares now: they are let go when the next is asked for.
        drop(large("fill-last"));
        let shares = SHARES.lock().unwrap();
        assert!(
            !shares
                .keys()
                .any(|name| name.starts_with("Identity fill-") && !name.contains("last"))
        );
    }

    /// A Node's apply and deletion signed by the admin, with a change of access beside them, hold in a
    /// snapshot at format 7: a replica that missed them all checks it, takes it and has no such Node.
    #[tokio::test]
    async fn a_signed_node_deletion_reaches_a_replica_by_snapshot_at_format_7() {
        use crate::scratch::Scratch;
        use kith_store::openraft::storage::RaftStateMachine;
        use kith_store::openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftSnapshotBuilder};
        let dirs = [Scratch::new("kith-node-gone"), Scratch::new("kith-node-gone")];
        let open = |dir: &Scratch| {
            let audit = Arc::new(crate::audit::Audit::new(dir.join("audit.log")));
            kith_store::Machine::open(dir, Arc::new(|_| {}), hook(Some(CLUSTER.into()), audit)).unwrap()
        };
        let (mut leader, mut follower) = (open(&dirs[0]), open(&dirs[1]));
        let a_node = |name: &str| {
            resource(&format!(
                "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{}}\n"
            ))
        };
        for replica in [&leader, &follower] {
            let mut store = required_store();
            store.apply(a_node("taken")).unwrap();
            kith_store::run(&mut store, Command::MarkWitnessed).unwrap();
            replica.state.lock().unwrap().store = store;
        }
        let role = resource("apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: r }\nspec: { rules: [] }\n");
        let batch = vec![a_node("spare"), role];
        let body = serde_json::to_vec(&batch).unwrap();
        let applied = by_admin_entry("*", NOW, &nonce(51), &body, &body, applies(batch));
        let path = "/v1/resources/Node/taken";
        let asked = Asked {
            method: "DELETE",
            path,
            body: b"",
        };
        let message = bytes(CLUSTER, "*", &asked, "local socket", NOW, &nonce(52));
        let sig = base64::engine::general_purpose::STANDARD.encode(admin().sign(message.as_bytes()));
        let deleted = Command::Signed {
            proposed_at: None,
            header: format!(
                "v1; who=local socket; target=*; expires={NOW}; nonce={}; sig={sig}",
                nonce(52)
            ),
            method: "DELETE".into(),
            path: path.into(),
            body: String::new(),
            command: Box::new(Command::Delete {
                key: "Node/taken".into(),
            }),
        };
        let entries = [applied, deleted].into_iter().enumerate().map(|(at, mut command)| {
            if let Command::Signed { proposed_at, .. } = &mut command {
                *proposed_at = Some(NOW);
            }
            Entry {
                log_id: LogId::new(CommittedLeaderId::new(1, kith_store::node_id(LEADER)), at as u64 + 1),
                payload: EntryPayload::Normal(command),
            }
        });
        for reply in leader.apply(entries.collect::<Vec<_>>()).await.unwrap() {
            reply.unwrap();
        }
        let snapshot = leader.build_snapshot().await.unwrap();
        let verify = verifier(Some(CLUSTER.into()), None);
        follower
            .state
            .lock()
            .unwrap()
            .check_snapshot(&snapshot, &verify)
            .unwrap();
        follower
            .install_snapshot(&snapshot.meta, snapshot.snapshot)
            .await
            .unwrap();
        let state = follower.state.lock().unwrap();
        assert!(state.store.get("Node/taken").is_none());
        assert!(state.store.get("Node/spare").is_some() && state.store.get("Role/r").is_some());
    }

    /// A signer is held to its Roles where the entry is applied, as the store then stands.
    #[test]
    fn signed_apply_asks_the_signers_rights() {
        let ca = crate::pki::Ca::create().unwrap();
        let (_, key, public) = ca.issue_user("alice").unwrap();
        let mut store = signing_store();
        let mut identity = resource("apiVersion: kith.dev/v1\nkind: Identity\nmetadata: { name: alice }\nspec: {}\n");
        identity.spec = serde_json::json!({ "publicKey": public });
        store.apply(identity).unwrap();
        for text in [
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: maps}\nspec: {rules: [{kinds: [ConfigMap], verbs: [apply]}]}\n",
            "apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: alice-writes}\nspec: {role: maps, subjects: [alice]}\n",
        ] {
            store.apply(resource(text)).unwrap();
        }
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let rng = ring::rand::SystemRandom::new();
        let pair = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            der.secret_pkcs8_der(),
            &rng,
        )
        .unwrap();
        let by_alice = |n: u32, resources: Vec<Resource>| {
            let body = serde_json::to_vec(&resources).unwrap();
            let sign = |m: &[u8]| pair.sign(&rng, m).unwrap().as_ref().to_vec();
            entry(sign, "alice", LEADER, NOW, &nonce(n), &body, &body, applies(resources))
        };
        let leader = kith_store::node_id(LEADER);
        assert_eq!(admit(&store, CLUSTER, &by_alice(1, vec![map("a")]), leader), Ok(()));
        let secret = resource("apiVersion: kith.dev/v1\nkind: Secret\nmetadata: { name: s }\nspec: { data: {} }\n");
        let said = admit(&store, CLUSTER, &by_alice(2, vec![secret]), leader).unwrap_err();
        assert!(said.contains("may not"), "{said}");
    }

    /// A signed apply of a NodeKey is refused where the entry is admitted, as `/v1/apply` refuses
    /// it: each node checks a signed entry on its own, so a control node that passes one on is not
    /// the only check on a node's key (T-1339).
    #[test]
    fn signed_apply_of_a_node_key_is_refused() {
        let key = resource("apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata: { name: n9 }\nspec: { id: QUFB }\n");
        let body = serde_json::to_vec(&vec![key]).unwrap();
        let why = derived(
            &signing_store(),
            &crate::access::Caller::Admin,
            "POST",
            "/v1/apply",
            &body,
        )
        .unwrap_err();
        assert!(why.contains("kith node lock"), "{why}");
    }

    /// A signed rollback of a Repository goes back as an apply of its earlier revision, as a
    /// Package's does, and not as a Rollback command: `derived` and `rolled_back` name the writers'
    /// kinds, which include a Repository (api.rs `WRITER_KINDS`).
    #[test]
    fn signed_repository_rollback_is_an_apply_of_its_earlier_revision() {
        let mut store = signing_store();
        for url in ["a", "b"] {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: Repository\nmetadata: {{ name: hub }}\nspec: {{ url: 'oci://127.0.0.1:1/{url}' }}\n"
            );
            store.apply(resource(&text)).unwrap();
        }
        let back = "/v1/rollback/Repository/hub?to=1";
        let command = derived(&store, &crate::access::Caller::Admin, "POST", back, b"").unwrap();
        assert!(
            matches!(command, Command::Apply { .. }),
            "a Repository rollback is not an apply"
        );
    }

    /// A signer's book of nonces holds at most [`SIGNED_NONCES`] at once: past that its entries
    /// are refused, nothing taken, until a later `expires` lets the old ones go.
    #[test]
    fn raft_write_refuses_past_a_signers_nonce_cap() {
        use kith_api::store::{SIGNED_NONCES, SIGNED_SKEW};
        let mut store = signing_store();
        for n in 0..SIGNED_NONCES as u32 {
            store.nonce("local socket", NOW, &nonce(n)).unwrap();
        }
        let full = nonce(SIGNED_NONCES as u32);
        let said = store.takes_nonce("local socket", NOW, &full).unwrap_err().to_string();
        assert!(said.contains("full"), "{said}");
        let before = store.clone();
        assert!(store.nonce("local socket", NOW, &full).is_err());
        assert_eq!(store, before, "nothing taken");
        // Another signer's book is its own; and later, the old ones go.
        assert_eq!(store.nonce("alice", NOW, &full), Ok(()));
        assert_eq!(store.nonce("local socket", NOW + SIGNED_SKEW, &full), Ok(()));
    }

    /// The leader writes a signed request it applies as a signed entry once the store is in
    /// format 4, and bare before (in 3 a member may refuse every signed entry); one whose
    /// command is not what its body says is nothing.
    #[tokio::test]
    async fn signed_wrap_at_format_4_and_bare_below() {
        use crate::cluster::pinned_peer::{node, shared_with};
        let ca = crate::pki::Ca::create().unwrap();
        let shared = shared_with("signed-wrap", node(&ca, "wrap-c"), &[]).await;
        let id = shared.raft.metrics().borrow().id;
        let one = BTreeMap::from([(id, kith_store::openraft::BasicNode::new(""))]);
        shared.raft.initialize(one).await.unwrap();
        let leads = shared.raft.wait(Some(std::time::Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let key = crate::pki::hex(admin().public_key().as_ref());
        let cluster = resource(&format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n"
        ));
        shared.write(applies(vec![cluster])).await.unwrap();
        let id = crate::pki::fingerprint(&shared.cluster.as_ref().unwrap().me.ca).unwrap();
        let expires = now() + 300;
        let signed = |n: u32, body: &[u8]| {
            let asked = Asked {
                method: "POST",
                path: "/v1/apply",
                body,
            };
            let message = bytes(&id, "*", &asked, "local socket", expires, &nonce(n));
            let sig = base64::engine::general_purpose::STANDARD.encode(admin().sign(message.as_bytes()));
            let n = nonce(n);
            Signed {
                header: format!("v1; who=local socket; target=*; expires={expires}; nonce={n}; sig={sig}"),
                who: Caller::Admin,
                relay: Some(Relay {
                    method: "POST".into(),
                    path: "/v1/apply".into(),
                    body: axum::body::Bytes::copy_from_slice(body),
                    who: Caller::Admin,
                    room: Arc::new(test_room()),
                }),
            }
        };
        let apply = |n: u32, body: &[&str], written: &str| {
            let command = applies(vec![map(written)]);
            within(
                Some(signed(n, &maps(body))),
                shared.submit_as(command, Some(&Caller::Admin)),
            )
        };
        let book = |n: u32| {
            let state = shared.store.lock().unwrap();
            state.store.takes_nonce("local socket", expires, &nonce(n)).is_ok()
        };
        // Format 1: written bare (a signed entry would be refused there).
        apply(1, &["a"], "a").await.unwrap();
        // Format 3: bare too, a member may be a T-0779 kithd that refuses every signed entry.
        shared.write(Command::MarkSigned).await.unwrap();
        assert!(book(1), "below format 3 no nonce is taken");
        apply(4, &["d"], "d").await.unwrap();
        assert!(book(4), "at format 3 the entry is bare, and no nonce taken");
        shared.write(Command::MarkChecked).await.unwrap();
        apply(2, &["b"], "b").await.unwrap();
        assert!(!book(2), "at format 4 the entry is signed, and its nonce taken");
        assert_eq!(shared.store.lock().unwrap().store.entry_time(), None);
        shared.write(Command::MarkTimed).await.unwrap();
        let before = now();
        apply(5, &["e"], "e").await.unwrap();
        let time = shared.store.lock().unwrap().store.entry_time().unwrap();
        assert!((before..=now()).contains(&time));
        assert!(!book(5));
        // Its command is not what its body says: refused on every node, and written down.
        assert!(apply(3, &["c"], "x").await.is_err());
        let state = shared.store.lock().unwrap();
        assert!(state.store.get("ConfigMap/default/x").is_none() && state.store.get("ConfigMap/x").is_none());
        drop(state);
        let tail = shared.audit.tail(20).unwrap();
        let refused = tail.iter().any(|line| line["verb"] == "signed" && line["ok"] == false);
        assert!(refused, "{tail:?}");
    }
}
