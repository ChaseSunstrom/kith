//! The resource store: apply, diff and per-resource revision history.
//!
//! Everything is in memory. `kith --store FILE` keeps it in one JSON file; kithd keeps
//! it behind `kith-store` (Raft, its log in redb), which applies each change to one of these.
// ponytail: whole-file JSON under a file lock for the CLI's own file: for trying things
// out. Not here: field ownership (server-side apply).

use crate::Resource;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Revisions kept per resource; older ones are dropped.
pub const HISTORY_LIMIT: usize = 100;
pub const PACKAGE_HISTORY_LIMIT: usize = 3;

// The resources `Store::list` has walked on this thread: what a test of a list's cost reads.
#[cfg(test)]
thread_local! {
    pub(crate) static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Error {
    Invalid(String),
    NotFound(String),
    /// The resource changed since the revision the caller based its edit on.
    Conflict(String),
    Io(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Invalid(msg) | Error::Io(msg) | Error::Conflict(msg) => f.write_str(msg),
            Error::NotFound(what) => write!(f, "{what} not found"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Revision {
    /// Seconds since the Unix epoch.
    pub at: u64,
    pub resource: Resource,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    Created,
    Updated,
    Unchanged,
}

/// What applying a resource does, or would do.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub action: Action,
    pub before: Option<Resource>,
    pub after: Resource,
}

impl Change {
    /// Unified diff of live against desired; empty when nothing changes.
    pub fn diff(&self) -> String {
        if self.action == Action::Unchanged {
            return String::new();
        }
        // The revision always moves, so it would only be noise in the diff.
        let yaml = |r: &Resource| {
            let mut r = r.clone();
            r.metadata.revision = None;
            r.to_yaml()
        };
        let key = self.after.key();
        let old = self.before.as_ref().map(yaml).unwrap_or_default();
        let new = yaml(&self.after);
        let (from, to) = match self.action {
            Action::Created => ("/dev/null".to_string(), format!("{key} (new)")),
            _ => (format!("{key} (live)"), format!("{key} (desired)")),
        };
        similar::TextDiff::from_lines(&old, &new)
            .unified_diff()
            .context_radius(3)
            .header(&from, &to)
            .to_string()
    }
}

/// What a key's history was before a batch changed it; none: it was not there.
type Undo = BTreeMap<String, Option<Vec<Revision>>>;

/// How long before a signer's newest `expires` one of its signed entries may say, in seconds:
/// one older is refused, and the nonces that old are dropped.
#[cfg(feature = "signing")]
pub const SIGNED_SKEW: u64 = 300;

/// The most nonces one signer's book holds at once: past it the signer's entries are refused
/// until a later `expires` lets the old ones go. A signer's own flood fills its book, not the
/// store (T-0783).
#[cfg(feature = "signing")]
pub const SIGNED_NONCES: usize = 4096;

/// One signer's book: the newest `expires` its signed entries said, and the nonces taken
/// (each with its `expires`) not yet [`SIGNED_SKEW`] older than that. (Written as a pair,
/// `[newest, {nonce: expires}]`: named fields cost kith 4 KB more of serde, T-0779.)
#[cfg(feature = "signing")]
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Signer(u64, BTreeMap<String, u64>);

/// A sealed copy of the CA's key that may have left the node that holds it (T-1844): what the signed entry
/// before it said ([`Store::ca_copied`]).
#[cfg(feature = "signing")]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaCopy {
    /// Seconds since 1970, by the leader's clock.
    pub at: u64,
    /// Where in the log its entry is.
    pub entry: u64,
    /// The node that gave it.
    pub node: String,
    /// The print of the key it is sealed for: the first 16 hex digits of the SHA-256 of the key's bytes.
    pub recipient: String,
    /// The admin's key that signed for it, as a Cluster's `spec.adminKey` has it.
    pub signer: String,
    /// The SHA-256 of the sealed file. The node's own word: the admin signed before the file was made.
    pub digest: String,
}

/// The most copies the book holds. None is ever dropped for a later one, so past it none is made.
#[cfg(feature = "signing")]
pub const CA_COPIES: usize = 256;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Store {
    /// Revisions per resource key, oldest first. The last one is live.
    resources: BTreeMap<String, Vec<Revision>>,
    /// How many times each kind has changed here ([`Store::changes`]). Not in a snapshot:
    /// [`Store::continue_changes`] carries them over a store that replaces this one whole.
    #[serde(skip)]
    changes: BTreeMap<String, u64>,
    /// When the next changes happen, if not now: replicas replaying a change must agree on it.
    #[serde(skip)]
    clock: Option<u64>,
    /// When each resource was first made ([`Store::born`]), kept apart from its history,
    /// which is trimmed. `None` until [`Store::mark`]: a store from before has none, and is
    /// written as it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    born: Option<BTreeMap<String, (u64, u64)>>,
    /// The nonces each signer's signed entries were taken with ([`Store::nonce`]). `None`
    /// until [`Store::sign`]: a store from before has none, and is written as it was.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signers: Option<BTreeMap<String, Signer>>,
    /// Whether every node checks signed entries at apply ([`Store::check`]): until then
    /// none is run. Not written while false: a store from before is written as it was.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "<&bool as std::ops::Not>::not")]
    checked: bool,
    /// Latest leader time of a signed entry whose nonce was taken. Absent before format 5.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry_time: Option<u64>,
    /// Whether the rules of format 6 run ([`Store::guard`]): until then none of them is. Not
    /// written while false, so a store from before is written as it was.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "<&bool as std::ops::Not>::not")]
    guarded: bool,
    /// Format 7 records the admin requests behind changes to access and voters.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "<&bool as std::ops::Not>::not")]
    witnessed: bool,
    /// Whether the rules of format 8 run ([`Store::hook`]). Not written while false, as `guarded`.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "<&bool as std::ops::Not>::not")]
    hooks: bool,
    /// Atomic roaming registration is active after the format 9 mark.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "<&bool as std::ops::Not>::not")]
    registration: bool,
    /// Each replica verifies a signed drain after the format 10 mark.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "<&bool as std::ops::Not>::not")]
    signed_drain: bool,
    /// Every member knows the fields of format 11, and a Package's file kept as a blob, after its mark.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "<&bool as std::ops::Not>::not")]
    fields: bool,
    /// Every copy of the CA's key that may have left, oldest first ([`Store::ca_copied`]). In no resource, so
    /// that whoever may delete those cannot take one out. Not written while there is none.
    #[cfg(feature = "signing")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ca_copies: Vec<CaCopy>,
    /// Where in the log the next changes are ([`Store::entry`]).
    #[serde(skip)]
    entry: u64,
}

/// The same store when it holds the same resources, histories, clock and marks (what says its format):
/// the change counts are not compared (a store from a snapshot counts none, and is the same store).
/// A new field of `Store` must be added here too, unless it is a count or derived from one.
impl PartialEq for Store {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "signing")]
        {
            let marks = |store: &Store| {
                (
                    store.checked,
                    store.entry_time,
                    store.guarded,
                    store.witnessed,
                    store.hooks,
                    store.registration,
                    store.signed_drain,
                    store.fields,
                )
            };
            if self.signers != other.signers || marks(self) != marks(other) || self.ca_copies != other.ca_copies {
                return false;
            }
        }
        self.resources == other.resources
            && self.clock == other.clock
            && self.born == other.born
            && self.entry == other.entry
    }
}

/// The kind a resource key names: `Kind` of `Kind/ns/name` or `Kind/name`.
fn kind_of(key: &str) -> &str {
    key.split('/').next().unwrap_or(key)
}

/// A snapshot for one upload. The store checks again in the log's order before
/// admitting a new Blob. The number of replicas does not change its charge.
pub struct BlobQuota {
    limit: u64,
    used: u64,
    largest: u64,
}

impl BlobQuota {
    /// Until we have the digest, a file no larger than the largest held blob
    /// might turn out to be a duplicate even in a full namespace.
    pub fn check_stream(&self, namespace: &str, size: u64) -> Result<(), Error> {
        if size <= self.largest {
            return Ok(());
        }
        self.check_new(namespace, size)
    }

    pub fn check_new(&self, namespace: &str, size: u64) -> Result<(), Error> {
        if size > self.limit.saturating_sub(self.used) {
            return Err(Error::Invalid(format!(
                "Namespace/{namespace}: blob quota is {} bytes, already holding {} bytes, cannot add {size} bytes",
                self.limit, self.used
            )));
        }
        Ok(())
    }
}

impl Store {
    /// How many times `kind` has changed here: an apply that changes a resource of it, a delete,
    /// a status write that changes one, a put or a removal. A write that changes nothing moves none.
    /// (Whole-store replacements carry the counts on: see [`Store::continue_changes`].)
    pub fn changes(&self, kind: &str) -> u64 {
        self.changes.get(kind).copied().unwrap_or(0)
    }

    fn bump(&mut self, kind: &str) {
        *self.changes.entry(kind.to_string()).or_default() += 1;
    }

    /// Carry on from `before`, the store this one replaces whole: every kind either holds moves
    /// past what it was in `before`, so a reader that saw `before`'s counts sees a change.
    pub fn continue_changes(&mut self, before: &Store) {
        let kinds: std::collections::BTreeSet<&str> = [self.resources.keys(), before.resources.keys()]
            .into_iter()
            .flatten()
            .map(|key| kind_of(key))
            .chain(self.changes.keys().map(String::as_str))
            .chain(before.changes.keys().map(String::as_str))
            .collect();
        let counts: Vec<(String, u64)> = kinds
            .into_iter()
            .map(|kind| (kind.to_string(), before.changes(kind).max(self.changes(kind)) + 1))
            .collect();
        self.changes.extend(counts);
    }

    /// Skip the scan for namespaces without an upload limit.
    pub fn blob_quota(&self, namespace: &str) -> Result<Option<BlobQuota>, Error> {
        let Some(raw) = self
            .get(&format!("Namespace/{namespace}"))
            .and_then(|ns| ns.spec.get("blobs"))
        else {
            return Ok(None);
        };
        let limit = raw
            .as_str()
            .and_then(|s| crate::kinds::Quantity::try_from(s.to_string()).ok())
            .and_then(|q| q.bytes())
            .ok_or_else(|| Error::Invalid(format!("Namespace/{namespace}: invalid blob quota")))?;
        let mut quota = BlobQuota {
            limit,
            used: 0,
            largest: 0,
        };
        // The store is ordered by resource key. Visit just this namespace's Blobs.
        let prefix = format!("Blob/{namespace}/");
        for (key, history) in self.resources.range(prefix.clone()..) {
            if !key.starts_with(&prefix) {
                break;
            }
            let Some(blob) = history.last().map(|revision| &revision.resource) else {
                continue;
            };
            let size = blob.spec["size"]
                .as_u64()
                .ok_or_else(|| Error::Invalid(format!("{}: missing blob size", blob.key())))?;
            quota.used = quota.used.saturating_add(size);
            quota.largest = quota.largest.max(size);
        }
        Ok(Some(quota))
    }

    fn admit_blob(&self, blob: &Resource, before: Option<&Resource>) -> Result<(), Error> {
        let namespace = blob.metadata.namespace.as_deref().unwrap_or(crate::DEFAULT_NAMESPACE);
        if let Some(live) = before {
            // Editing copies never changes the content or frees space.
            if live.spec["size"] != blob.spec["size"] && self.blob_quota(namespace)?.is_some() {
                return Err(Error::Invalid(format!(
                    "{}: a blob's size belongs to its content",
                    blob.key()
                )));
            }
            return Ok(());
        }
        // The public apply path refuses new Blobs. Generated image layers and
        // backup archives count toward usage but do not consume an upload permit.
        if matches!(
            blob.metadata.annotations.get("kith.dev/made-by").map(String::as_str),
            Some("backup" | "image")
        ) {
            return Ok(());
        }
        if let Some(quota) = self.blob_quota(namespace)? {
            quota.check_new(
                namespace,
                blob.spec["size"]
                    .as_u64()
                    .ok_or_else(|| Error::Invalid("missing blob size".into()))?,
            )?;
        }
        Ok(())
    }

    /// Validate `desired` and work out what applying it would change.
    /// `apply` owns labels, annotations and spec; status stays with the controllers,
    /// so a `status` in `desired` is ignored.
    pub fn plan(&self, desired: Resource) -> Result<Change, Error> {
        let mut after = desired.validated().map_err(Error::Invalid)?;
        match after.kind.as_str() {
            "KindDefinition" => self.definable(&after)?,
            kind if crate::kind(kind).is_none() => self.custom(&mut after)?,
            _ => {}
        }
        let before = self.get(&after.key()).cloned();
        let live_revision = before.as_ref().and_then(|b| b.metadata.revision).unwrap_or(0);
        if let Some(based_on) = after.metadata.revision.filter(|r| *r != live_revision) {
            let key = after.key();
            return Err(Error::Conflict(format!(
                "{key} is at revision {live_revision}, but this edit is based on revision {based_on}; fetch it again or drop metadata.revision"
            )));
        }
        if after.kind == "Blob" {
            self.admit_blob(&after, before.as_ref())?;
        }
        after.status = before.as_ref().and_then(|b| b.status.clone());
        after.metadata.revision = Some(live_revision);
        let action = match &before {
            None => Action::Created,
            Some(live) if *live == after => Action::Unchanged,
            Some(_) => Action::Updated,
        };
        if action != Action::Unchanged {
            after.metadata.revision = Some(live_revision + 1);
        }
        Ok(Change { action, before, after })
    }

    /// Stamp the changes that follow with `at` (seconds since the epoch) instead of the clock.
    pub fn at(&mut self, at: Option<u64>) {
        self.clock = at;
    }

    /// The changes that follow are those of the log's entry `index`: replicas replaying it
    /// agree on that too, and no clock says it.
    pub fn entry(&mut self, index: u64) {
        self.entry = index;
    }

    /// The log's entry that changes are of now ([`Store::entry`]; 0 outside the log).
    pub fn entry_index(&self) -> u64 {
        self.entry
    }

    /// Keep from here on when each resource is first made; of those there are, the time of
    /// the oldest revision kept (all that is left to say it). Done once: again, nothing.
    pub fn mark(&mut self) {
        if self.born.is_none() {
            let oldest = |(key, history): (&String, &Vec<Revision>)| Some((key.clone(), (0, history.first()?.at)));
            self.born = Some(self.resources.iter().filter_map(oldest).collect());
        }
    }

    /// Whether [`Store::mark`] was done.
    pub fn marked(&self) -> bool {
        self.born.is_some()
    }

    /// Keep from here on the nonces of signed entries ([`Store::nonce`]). Done once: again,
    /// nothing.
    #[cfg(feature = "signing")]
    pub fn sign(&mut self) {
        self.signers.get_or_insert_with(BTreeMap::new);
    }

    /// Whether [`Store::sign`] was done.
    #[cfg(feature = "signing")]
    pub fn signing(&self) -> bool {
        self.signers.is_some()
    }

    /// From here on every node checks a signed entry before it runs it (format 4): the
    /// leader writes signed requests as signed entries only then. Done once: again, nothing.
    #[cfg(feature = "signing")]
    pub fn check(&mut self) {
        self.checked = true;
    }

    /// Whether [`Store::check`] was done.
    #[cfg(feature = "signing")]
    pub fn checking(&self) -> bool {
        self.checked
    }

    /// Latest signed entry time, starting at zero with the format 5 mark.
    #[cfg(feature = "signing")]
    pub fn entry_time(&self) -> Option<u64> {
        self.entry_time
    }

    /// Record the format mark (zero), or the proposal time after consuming a nonce.
    #[cfg(feature = "signing")]
    pub fn record_entry_time(&mut self, time: u64) {
        self.entry_time = Some(time.max(self.entry_time.unwrap_or_default()));
    }

    /// Only the log and the store decide this, including when a replica replays an old log.
    #[cfg(feature = "signing")]
    pub fn check_entry_time(&self, proposed_at: Option<u64>, expires: u64) -> Result<(), Error> {
        let Some(latest) = self.entry_time else {
            return Ok(());
        };
        let Some(time) = proposed_at else {
            return Err(Error::Invalid(
                "a signed entry without the leader's time in format 5".into(),
            ));
        };
        if expires.saturating_add(SIGNED_SKEW) < time {
            return Err(Error::Invalid(format!(
                "signature expired at {expires}, proposed at {time}"
            )));
        }
        if time.saturating_add(SIGNED_SKEW) < latest {
            return Err(Error::Invalid(format!(
                "entry proposed at {time}, latest signed entry at {latest}"
            )));
        }
        Ok(())
    }

    /// From here on the rules of format 6 run (the mark, [`Store::guard`]'s caller, is once).
    #[cfg(feature = "signing")]
    pub fn guard(&mut self) {
        self.guarded = true;
    }

    /// Whether [`Store::guard`] was done.
    #[cfg(feature = "signing")]
    pub fn guarded(&self) -> bool {
        self.guarded
    }

    /// From here on the rules of format 8 run: a Release's delete hooks (the mark is once).
    #[cfg(feature = "signing")]
    pub fn hook(&mut self) {
        self.hooks = true;
    }

    /// Whether [`Store::hook`] was done.
    #[cfg(feature = "signing")]
    pub fn hooked(&self) -> bool {
        self.hooks
    }

    /// Begin writing roaming Nodes with their initial status in one entry.
    #[cfg(feature = "signing")]
    pub fn mark_registration(&mut self) {
        self.registration = true;
    }

    #[cfg(feature = "signing")]
    pub fn registering(&self) -> bool {
        self.registration
    }

    #[cfg(feature = "signing")]
    pub fn mark_fields(&mut self) {
        self.fields = true;
    }

    #[cfg(feature = "signing")]
    pub fn fields(&self) -> bool {
        self.fields
    }

    #[cfg(feature = "signing")]
    pub fn mark_drain(&mut self) {
        self.signed_drain = true;
    }

    #[cfg(feature = "signing")]
    pub fn signed_drain(&self) -> bool {
        self.signed_drain
    }

    /// Write `copy` in the book, unless the book is full. Nothing takes one out again.
    #[cfg(feature = "signing")]
    pub fn ca_copied(&mut self, copy: CaCopy) -> Result<(), Error> {
        if self.ca_copies.len() >= CA_COPIES {
            return Err(Error::Invalid(format!(
                "this cluster has a record of {CA_COPIES} copies of its CA's key, which is all it keeps: none is dropped, so no other is made"
            )));
        }
        self.ca_copies.push(copy);
        Ok(())
    }

    #[cfg(feature = "signing")]
    pub fn ca_copies(&self) -> &[CaCopy] {
        &self.ca_copies
    }

    /// Keep the signers' books, format and entry time of `from`, and its record of the CA's copies: what an
    /// import brings in is a store, not the cluster's record of what was signed.
    #[cfg(feature = "signing")]
    pub fn keep_signers(&mut self, from: Store) {
        self.signers = from.signers;
        self.checked = from.checked;
        self.entry_time = from.entry_time;
        self.guarded = from.guarded;
        self.witnessed = from.witnessed;
        self.hooks = from.hooks;
        self.registration = from.registration;
        self.signed_drain = from.signed_drain;
        self.fields = from.fields;
        self.ca_copies = from.ca_copies;
    }

    /// From the format 7 mark on, keep the signed requests with the replicated state.
    #[cfg(feature = "signing")]
    pub fn witness(&mut self) {
        self.witnessed = true;
    }

    #[cfg(feature = "signing")]
    pub fn witnessed(&self) -> bool {
        self.witnessed
    }

    /// Every access revision, including ones a later rollback could select, must
    /// follow from the follower's own state and the requests it verified. A status
    /// is controller-owned. Compare the actual map keys as well as their contents.
    #[cfg(feature = "signing")]
    pub fn verify_access(&self, expected: &Store, kinds: &[&str]) -> Result<(), String> {
        for (key, history) in self.resources.iter().chain(&expected.resources) {
            if !kinds.contains(&kind_of(key)) && !history.iter().any(|r| kinds.contains(&r.resource.kind.as_str())) {
                continue;
            }
            let same = self
                .resources
                .get(key)
                .zip(expected.resources.get(key))
                .is_some_and(|(a, b)| {
                    a.len() == b.len()
                        && a.iter().zip(b).all(|(a, b)| {
                            let (a, b) = (&a.resource, &b.resource);
                            a.kind == b.kind
                                && a.api_version == b.api_version
                                && a.metadata == b.metadata
                                && a.spec == b.spec
                        })
                });
            if !same {
                return Err(format!(
                    "{key}: snapshot changes access without the local admin's authorization"
                ));
            }
        }
        if self.entry_time < expected.entry_time || (expected.checked && !self.checked) {
            return Err("snapshot would turn back signed entry checks".into());
        }
        for (who, old) in expected.signers.iter().flatten() {
            let new = self.signers.as_ref().and_then(|s| s.get(who));
            if !new.is_some_and(|new| {
                new.0 >= old.0
                    && old.1.iter().all(|(nonce, expires)| {
                        expires.saturating_add(SIGNED_SKEW) <= new.0 || new.1.get(nonce) == Some(expires)
                    })
            }) {
                return Err("snapshot would forget signed requests".into());
            }
        }
        Ok(())
    }

    /// Would [`Store::nonce`] take `nonce`? The same refusals, nothing changed.
    #[cfg(feature = "signing")]
    pub fn takes_nonce(&self, who: &str, expires: u64, nonce: &str) -> Result<(), Error> {
        let Some(signers) = self.signers.as_ref() else {
            return Err(Error::Invalid("a signed entry before the store is in format 3".into()));
        };
        let book = signers.get(who);
        let newest = book.map_or(0, |book| book.0);
        if expires.saturating_add(SIGNED_SKEW) <= newest {
            return Err(Error::Invalid(format!(
                "a signed entry of {who} expiring at {expires}, five minutes or more before one already taken"
            )));
        }
        if book.is_some_and(|book| book.1.contains_key(nonce)) {
            return Err(Error::Invalid(format!("the nonce {nonce} of {who} was seen already")));
        }
        // What the book would keep with this one in: past the cap, refused.
        let newest = newest.max(expires);
        let kept = book.map_or(0, |book| {
            let kept = book.1.values().filter(|e| e.saturating_add(SIGNED_SKEW) > newest);
            kept.count()
        });
        if kept >= SIGNED_NONCES {
            return Err(Error::Invalid(format!(
                "the nonce book of {who} is full ({SIGNED_NONCES} signed entries within {SIGNED_SKEW} s of each other)"
            )));
        }
        Ok(())
    }

    /// Take `nonce` for a signed entry of `who` that says `expires`. Refused, and nothing
    /// changed, when the store does not keep nonces, when `who` took it already, when
    /// `expires` is [`SIGNED_SKEW`] or more before the newest `who` said (its nonce may be
    /// one dropped), or when `who`'s book holds [`SIGNED_NONCES`] already. Deterministic:
    /// every input is the entry's, or the store's.
    #[cfg(feature = "signing")]
    pub fn nonce(&mut self, who: &str, expires: u64, nonce: &str) -> Result<(), Error> {
        self.takes_nonce(who, expires, nonce)?;
        let signers = self
            .signers
            .as_mut()
            .expect("takes_nonce refuses a store that keeps none");
        let book = signers.entry(who.to_string()).or_default();
        book.0 = book.0.max(expires);
        book.1.insert(nonce.to_string(), expires);
        let newest = book.0;
        book.1.retain(|_, expires| expires.saturating_add(SIGNED_SKEW) > newest);
        Ok(())
    }

    /// When `key` was first made: the log's entry that made it, and the time that entry
    /// says. Set once, whatever is changed or trimmed after, and gone when it is deleted
    /// (made again, it is new). One there was before [`Store::mark`] is of entry 0, at the
    /// time of the oldest revision kept then: before all made after. `None`: not marked, or
    /// no such resource.
    pub fn born(&self, key: &str) -> Option<(u64, u64)> {
        self.born.as_ref()?.get(key).copied()
    }

    pub fn apply(&mut self, desired: Resource) -> Result<Change, Error> {
        self.apply_logged(desired, &mut Undo::new())
    }

    /// [`Store::apply`], first keeping in `undo` the history of the key it changes.
    fn apply_logged(&mut self, desired: Resource, undo: &mut Undo) -> Result<Change, Error> {
        let change = self.plan(desired)?;
        if change.action != Action::Unchanged {
            self.bump(&change.after.kind);
            let key = change.after.key();
            undo.entry(key.clone())
                .or_insert_with(|| self.resources.get(&key).cloned());
            let at = self.clock.unwrap_or_else(now);
            if let (Action::Created, Some(born)) = (change.action, &mut self.born) {
                born.insert(key.clone(), (self.entry, at));
            }
            let history = self.resources.entry(key).or_default();
            let resource = change.after.clone();
            history.push(Revision { at, resource });
            // A Package carries its files (up to 4 MB), so it keeps few revisions. A NodeKey
            // keeps its live one alone: a key the cluster forgot is in no earlier revision
            // (and [`Store::cut_node_key_histories`] cuts what a store from before kept).
            let limit = match change.after.kind.as_str() {
                "Package" => PACKAGE_HISTORY_LIMIT,
                "NodeKey" => 1,
                _ => HISTORY_LIMIT,
            };
            while history.len() > limit {
                history.remove(0);
            }
        }
        Ok(change)
    }

    /// Cut every NodeKey's history to its live revision, as a store loaded from before that
    /// limit may hold more: whether one was cut. Two copies that cut at different times stay
    /// the same store: nothing reads a NodeKey's earlier revisions (it is not rolled back).
    pub fn cut_node_key_histories(&mut self) -> bool {
        let mut cut = false;
        for history in self.resources.values_mut() {
            if history.len() > 1 && history.last().is_some_and(|r| r.resource.kind == "NodeKey") {
                history.drain(..history.len() - 1);
                cut = true;
            }
        }
        cut
    }

    /// Take every NodeKey out, with its history: whether there was one. For a copy of the
    /// store that is kept aside (the replicated store holds the NodeKeys, and forgets them).
    pub fn drop_node_keys(&mut self) -> bool {
        let before = self.resources.len();
        self.resources
            .retain(|_, history| !history.iter().any(|r| r.resource.kind == "NodeKey"));
        let resources = &self.resources;
        if let Some(born) = &mut self.born {
            born.retain(|key, _| resources.contains_key(key));
        }
        let gone = self.resources.len() != before;
        if gone {
            self.bump("NodeKey");
        }
        gone
    }

    /// Apply several resources, all or nothing: if one is refused the store is left as it was.
    pub fn apply_all(&mut self, desired: Vec<Resource>) -> Result<Vec<Change>, Error> {
        self.staged(desired, false)
    }

    /// What [`Store::apply_all`] would do, the store left as it was either way.
    pub fn dry_run(&mut self, desired: Vec<Resource>) -> Result<Vec<Change>, Error> {
        self.staged(desired, true)
    }

    /// Apply one after the other (a later one sees the earlier), keeping the histories they
    /// change, and put those back if one is refused or `back`. Copies the keys it touches,
    /// not the store: at 10 000 resources a copy of it cost 18 ms (T-0080).
    fn staged(&mut self, desired: Vec<Resource>, back: bool) -> Result<Vec<Change>, Error> {
        let mut undo = Undo::new();
        let counts = self.changes.clone();
        let changes: Result<Vec<Change>, Error> =
            desired.into_iter().map(|r| self.apply_logged(r, &mut undo)).collect();
        if back || changes.is_err() {
            for (key, history) in undo {
                match history {
                    Some(history) => self.resources.insert(key, history),
                    None => self.forget(&key),
                };
            }
            // (The histories are back as they were, so the counts are too.)
            self.changes = counts;
        }
        changes
    }

    pub fn get(&self, key: &str) -> Option<&Resource> {
        self.resources.get(key)?.last().map(|r| &r.resource)
    }

    /// Live resources, optionally of one kind, sorted by key.
    pub fn list<'a>(&'a self, kind: Option<&'a str>) -> impl Iterator<Item = &'a Resource> {
        // Keys are `Kind/ns/name`, so one kind's are a run of the map from `Kind/` on, and the run ends
        // at its first key that is not of it. (No kind: the prefix is empty, and every key is in the run.)
        let prefix = kind.map(|kind| format!("{kind}/")).unwrap_or_default();
        let run = self.resources.range(prefix.clone()..);
        let run = run.take_while(move |(key, _)| key.starts_with(&prefix));
        #[cfg(test)]
        let run = run.inspect(|_| VISITS.with(|n| n.set(n.get() + 1)));
        let live = run.filter_map(|(_, history)| history.last()).map(|r| &r.resource);
        live.filter(move |r| kind.is_none_or(|k| r.kind == k))
    }

    /// The Nodes that serve DNS or ingress, for other code to route to. Left out: a Node that is
    /// unreachable, one with no LAN address to reach it at, and one that says it serves neither.
    pub fn serving(&self) -> Vec<&Resource> {
        self.list(Some("Node"))
            .filter(|node| {
                let Some(status) = node.status.as_ref() else {
                    return false;
                };
                let serves = &status["serves"];
                let answers = serves["dns"].is_u64() || serves["ingress"] == true;
                answers && status["state"] != "unreachable" && node.lan_address().is_some()
            })
            .collect()
    }

    /// The `KindDefinition` that makes `kind` (named exactly), if one does.
    pub fn definition(&self, kind: &str) -> Option<&Resource> {
        self.list(Some("KindDefinition"))
            .find(|definition| definition.spec["kind"] == kind)
    }

    /// May this `KindDefinition` be? One per kind, and its scope stays while resources
    /// of the kind are there (their keys say it).
    fn definable(&self, definition: &Resource) -> Result<(), Error> {
        let kind = definition.spec["kind"].as_str().unwrap_or_default();
        // (In any capitals: commands take a kind's name in any.)
        let same = |other: &&Resource| {
            let theirs = other.spec["kind"].as_str().unwrap_or_default();
            theirs.eq_ignore_ascii_case(kind) && other.metadata.name != definition.metadata.name
        };
        if let Some(other) = self.list(Some("KindDefinition")).find(same) {
            let theirs = other.spec["kind"].as_str().unwrap_or_default();
            return Err(Error::Invalid(format!(
                "spec.kind: {} already defines `{theirs}`",
                other.key()
            )));
        }
        let scope = |definition: &Resource| definition.spec["namespaced"] != false;
        let before = self.get(&definition.key());
        if let Some(before) = before.filter(|before| before.spec["kind"] != kind || scope(before) != scope(definition))
        {
            let was = before.spec["kind"].as_str().unwrap_or_default();
            let there = self.list(Some(was)).count();
            if there > 0 {
                return Err(Error::Conflict(format!(
                    "{}: {there} `{was}` resources exist: its kind and scope stay until they are deleted",
                    definition.key()
                )));
            }
        }
        Ok(())
    }

    /// Check a resource whose kind is not kith's own against the `KindDefinition` that
    /// makes it: its apiVersion, where it lives, and its spec against the schema.
    fn custom(&self, resource: &mut Resource) -> Result<(), Error> {
        let kind = &resource.kind;
        let invalid = |message: String| Err(Error::Invalid(message));
        let Some(definition) = self.definition(kind) else {
            return invalid(format!(
                "unknown kind `{kind}`: no KindDefinition makes it (`kith import k8s` translates Kubernetes manifests)"
            ));
        };
        let text = |field: &str| definition.spec[field].as_str().unwrap_or_default();
        let named = |version: &str| format!("{}/{version}", text("group"));
        let others = definition.spec["versions"].as_array().into_iter().flatten();
        let mut versions = vec![(named(text("version")), &definition.spec["schema"])];
        versions.extend(others.map(|other| (named(other["version"].as_str().unwrap_or_default()), &other["schema"])));
        let Some((_, schema)) = versions.iter().find(|(version, _)| *version == resource.api_version) else {
            let versions: Vec<String> = versions.iter().map(|(version, _)| format!("`{version}`")).collect();
            return invalid(format!(
                "apiVersion: {kind} is {}, not `{}`",
                versions.join(" or "),
                resource.api_version
            ));
        };
        match (&resource.metadata.namespace, definition.spec["namespaced"] != false) {
            (Some(_), false) => return invalid(format!("{kind} is cluster-scoped and takes no namespace")),
            (None, true) => resource.metadata.namespace = Some(crate::DEFAULT_NAMESPACE.into()),
            _ => {}
        }
        let mut wrong = Vec::new();
        crate::schema::check(schema, &resource.spec, "spec", &mut wrong);
        match wrong.is_empty() {
            true => Ok(()),
            false => invalid(wrong.join("; ")),
        }
    }

    /// Removes the resource together with its history. (A `KindDefinition` stays while
    /// resources of its kind are there.)
    pub fn delete(&mut self, key: &str) -> Result<Resource, Error> {
        if let Some(definition) = self.get(key).filter(|resource| resource.kind == "KindDefinition") {
            let kind = definition.spec["kind"].as_str().unwrap_or_default();
            let there = self.list(Some(kind)).count();
            if there > 0 {
                return Err(Error::Conflict(format!(
                    "{key}: {there} `{kind}` resources exist: delete them first"
                )));
            }
        }
        let mut history = self.forget(key).ok_or_else(|| Error::NotFound(key.into()))?;
        // A hand-edited store can hold an empty history.
        history
            .pop()
            .map(|r| r.resource)
            .ok_or_else(|| Error::NotFound(key.into()))
    }

    /// Keep `resource` as it is given, as its only revision: how a view of another node's
    /// store is kept. It was checked where it was applied, and its history is not sent.
    pub fn put(&mut self, resource: Resource) {
        if self.get(&resource.key()) != Some(&resource) {
            self.bump(&resource.kind);
        }
        let at = self.clock.unwrap_or_else(now);
        self.resources.insert(resource.key(), vec![Revision { at, resource }]);
    }

    /// Let go of `key`, whatever else is there. Was it there?
    pub fn remove(&mut self, key: &str) -> bool {
        self.forget(key).is_some()
    }

    /// Take `key` out, and when it was first made with it.
    fn forget(&mut self, key: &str) -> Option<Vec<Revision>> {
        if let Some(born) = &mut self.born {
            born.remove(key);
        }
        let gone = self.resources.remove(key);
        if gone.is_some() {
            self.bump(kind_of(key));
        }
        gone
    }

    pub fn history(&self, key: &str) -> Result<&[Revision], Error> {
        self.resources
            .get(key)
            .map(Vec::as_slice)
            .ok_or_else(|| Error::NotFound(key.into()))
    }

    /// Re-apply an earlier revision's content as a new revision.
    pub fn rollback(&mut self, key: &str, to: u64) -> Result<Change, Error> {
        let old = self
            .history(key)?
            .iter()
            .find(|r| r.resource.metadata.revision == Some(to));
        let old = old.ok_or_else(|| Error::NotFound(format!("{key} revision {to}")))?;
        let mut desired = old.resource.clone();
        desired.metadata.revision = None;
        self.apply(desired)
    }

    /// Controllers report here. Status is not versioned: no new revision.
    pub fn set_status(&mut self, key: &str, status: Option<serde_json::Value>) -> Result<(), Error> {
        let live = self
            .resources
            .get_mut(key)
            .and_then(|h| h.last_mut())
            .ok_or_else(|| Error::NotFound(key.into()))?;
        if live.resource.status == status {
            return Ok(());
        }
        let kind = live.resource.kind.clone();
        live.resource.status = status;
        self.bump(&kind);
        Ok(())
    }
}

/// Seconds since the epoch.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A [`Store`] in a JSON file.
pub struct FileStore {
    pub store: Store,
    path: PathBuf,
    /// Held by writers, so two of them never interleave. Readers need no lock:
    /// `save` replaces the file atomically, so they always see a whole store.
    _lock: Option<File>,
}

/// `store.json` -> `store.json.lock`
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

impl FileStore {
    /// Read the store at `path`; a missing file is an empty store. Creates nothing.
    pub fn read(path: &Path) -> Result<FileStore, Error> {
        let store = match std::fs::read(path) {
            // A store we can't read is an error, never silently replaced by an empty one.
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| Error::Io(format!("{} is not a kith store: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Store::default(),
            Err(e) => return Err(Error::Io(format!("reading {}: {e}", path.display()))),
        };
        Ok(FileStore {
            store,
            path: path.into(),
            _lock: None,
        })
    }

    /// Open the store for changing it. Another process changing it is waited for,
    /// briefly: one that keeps it (kithd) is a conflict, not something to wait out.
    pub fn open(path: &Path) -> Result<FileStore, Error> {
        Self::open_within(path, std::time::Duration::from_secs(10))
    }

    /// Like [`FileStore::open`], for something that keeps the store open for good.
    /// The short wait covers a `kith --store` that is just finishing.
    pub fn open_owned(path: &Path) -> Result<FileStore, Error> {
        Self::open_within(path, std::time::Duration::from_secs(2))
    }

    fn open_within(path: &Path, patience: std::time::Duration) -> Result<FileStore, Error> {
        let io = |what: &str, e: std::io::Error| Error::Io(format!("{what} {}: {e}", path.display()));
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| io("creating the directory for", e))?;
        }
        let lock = File::create(sibling(path, ".lock")).map_err(|e| io("locking", e))?;
        let began = std::time::Instant::now();
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::Error(e)) => return Err(io("locking", e)),
                Err(std::fs::TryLockError::WouldBlock) if began.elapsed() < patience => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(Error::Conflict(format!(
                        "{} is in use by another kithd or kith",
                        path.display()
                    )));
                }
            }
        }
        Ok(FileStore {
            _lock: Some(lock),
            ..FileStore::read(path)?
        })
    }

    /// Write to a temporary file, sync it, then rename over the store, so a crash
    /// or a full disk leaves the old store or the new one, never part of one.
    pub fn save(&self) -> Result<(), Error> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let io = |e: std::io::Error| Error::Io(format!("writing {}: {e}", self.path.display()));
        let bytes = serde_json::to_vec(&self.store).map_err(|e| io(e.into()))?;
        let tmp = sibling(&self.path, ".tmp");
        let _ = std::fs::remove_file(&tmp);
        // Owner-only: the store holds Secrets in the clear until §4.3's encryption lands.
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(io)?;
        file.write_all(&bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
        std::fs::rename(&tmp, &self.path).map_err(io)?;
        // The rename is in the directory, not the file: synced so a power cut keeps the new one.
        crate::sync_parent(&self.path).map_err(io)
    }
}

/// `2026-11-12T09:30:00Z` from seconds since the epoch.
pub fn rfc3339(secs: u64) -> String {
    // Days-to-civil from Howard Hinnant's date algorithms.
    let (days, rem) = (secs / 86400, secs % 86400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}
