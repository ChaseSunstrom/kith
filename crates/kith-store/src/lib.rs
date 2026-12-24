//! The replicated resource store (PLAN.md §4.3): every kithd keeps its own copy of
//! the resources, and Raft (`openraft`) keeps the copies the same.
//!
//! A change is a [`Command`]. The leader puts it in the log, a majority of voters
//! write it to disk (`redb`), and then every node runs it against its own
//! [`kith_api::store::Store`]. The store itself lives in memory: a node that restarts
//! loads the last snapshot file and replays the log after it.
//
// ponytail: redb commits (an fsync each) run on the caller's thread, so a slow disk
// stalls a single-threaded kithd for that long. Move the log to its own thread if
// ci/bench.py's API stall number says so.

// openraft's storage error is what its traits return; boxing it here would only move it.
#![allow(clippy::result_large_err)]

mod authority;
mod backup;
pub mod fields;
mod log;
mod machine;
#[cfg(test)]
mod tests;

pub use authority::{ACCESS_KINDS, Continuity, NodeAccess, required};
pub use backup::{BackupError, CopySummary, verify_copy};
pub use log::{Log, PreviewError};
pub use machine::{Machine, State};
pub use openraft;

use kith_api::Resource;
use kith_api::store::{CaCopy, Change, Error, Store};
use serde::{Deserialize, Serialize};
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// The format of the two files a replica is on disk, the log and the snapshot. It goes up
/// when a build writes what an earlier build would misread; a file with no number is 1.
/// `fixtures/format-N` is a state as format N's builds wrote it, and stays readable.
///
/// This is the newest a build reads. What it writes is [`format_of`] its store: 1 until the
/// cluster's one [`Command::Mark`], so a kithd started on a format 1 state leaves it one an
/// older kithd reads, and going back is possible until every member has the newer. Format 3
/// is the same after [`Command::MarkSigned`], 4 after [`Command::MarkChecked`], 5 after
/// [`Command::MarkTimed`], 6 after [`Command::MarkGuarded`], 7 after [`Command::MarkWitnessed`],
/// 8 after [`Command::MarkHooks`], 9 after [`Command::MarkRegistration`],
/// 10 after [`Command::MarkDrain`] and 11 after [`Command::MarkFields`].
pub const FORMAT: u32 = 11;

/// The first format in which a Package's file may be a blob (`kith_packages::artifact::kept`), and in
/// which the fields that came since format 10 are taken. A build before it renders the one as text and
/// refuses the others at apply, so its store would part from the rest.
pub const FIELDS: u32 = 11;

/// The first format in which an admin may sign a drain or undrain.
pub const SIGNED_DRAIN: u32 = 10;

/// The first format that admits a roaming Node with its initial status.
pub const REGISTRATION: u32 = 9;

/// The first format that retains authority for snapshots and voter changes.
pub const WITNESSED: u32 = 7;

/// The format of a Release's delete hooks ([`Command::MarkHooks`], K-38): what a Delete of a Release does at
/// apply, [`Command::Install`] and [`Command::DeleteNow`]. Below it every member decides as before them.
pub const HOOKS_FORMAT: u32 = 8;

/// The format that brings the rules of format 6 into force ([`Command::MarkGuarded`]).
pub const GUARDED: u32 = 6;

/// The format `store` is written in: 11 once every member knows the fields that came with it,
/// 10 once it verifies signed drains,
/// 9 once it admits roaming Nodes in one write,
/// 8 once it runs a Release's delete hooks ([`Command::MarkHooks`]),
/// 7 once it keeps signed requests for snapshots,
/// 6 once it runs the rules of format 6 ([`Command::MarkGuarded`]),
/// 5 once it keeps leader proposal times,
/// 4 once every node checks signed entries (a format 3
/// build refuses every one, and would part from the others on the first: T-0783), 3 once it
/// keeps the nonces of signed entries (an older build would drop them, and could not run one),
/// 2 once it keeps when each resource was first made (an older build would drop that, and
/// order by what is left), 1 before.
pub fn format_of(store: &Store) -> u32 {
    if store.fields() {
        return FIELDS;
    }
    if store.signed_drain() {
        return SIGNED_DRAIN;
    }
    if store.registering() {
        return REGISTRATION;
    }
    if store.hooked() {
        return HOOKS_FORMAT;
    }
    if store.witnessed() {
        return WITNESSED;
    }
    if store.guarded() {
        return GUARDED;
    }
    if store.entry_time().is_some() {
        return 5;
    }
    match (store.checking(), store.signing(), store.marked()) {
        (true, ..) => 4,
        (false, true, _) => 3,
        (false, false, true) => 2,
        (false, false, false) => 1,
    }
}

/// What a node's state machine asks of each entry once the store is in format 3, before it
/// runs it: the store as it is then, the entry's command, and the node that led the term
/// that wrote it. Refused, the entry is nothing on every node, its answer the refusal.
/// Deterministic, as [`run`] is: it reads nothing but what it is given (no clock, no file,
/// nothing random), and it is called with the state locked, so it never locks it.
pub type Check = Arc<dyn Fn(&Store, &Command, NodeId) -> Result<(), Error> + Send + Sync>;

/// A signed request's header (`v1; who=..; target=..; expires=..; nonce=..; sig=..`), read.
/// Its signature is left as it came (base64): what checks it decodes it.
pub struct Header<'a> {
    pub who: &'a str,
    pub target: &'a str,
    pub expires: u64,
    pub nonce: &'a str,
    pub sig: &'a str,
    /// A node's signature carries the P-256 point of its key (base64): the store keeps only its print.
    pub key: Option<&'a str>,
}

/// Read a signed request's header: what kithd checks a request by, and what a signed entry
/// carries. Each refusal begins `x-kith-signed: `.
pub fn header(header: &str) -> Result<Header<'_>, String> {
    let bad = |why: String| format!("x-kith-signed: {why}");
    let mut parts = header.split(';').map(str::trim);
    if parts.next() != Some("v1") {
        return Err(bad("not v1".into()));
    }
    let mut fields = std::collections::BTreeMap::new();
    for part in parts {
        let Some((name, value)) = part.split_once('=') else {
            return Err(bad(format!("{part:?} is no name=value")));
        };
        let known = matches!(name, "who" | "target" | "expires" | "nonce" | "sig" | "key");
        if !known || value.is_empty() || fields.insert(name, value).is_some() {
            return Err(bad(format!("{name:?} is unknown, empty or said twice")));
        }
    }
    let field = |name: &str| fields.get(name).copied().ok_or_else(|| bad(format!("no {name}")));
    let expires = field("expires")?;
    let expires = match expires.bytes().all(|b| b.is_ascii_digit()) {
        true => expires.parse().map_err(|_| bad("expires is too large".into()))?,
        false => return Err(bad("expires is seconds since 1970, in digits".into())),
    };
    let nonce = field("nonce")?;
    if nonce.len() != 32 || !nonce.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(bad("nonce is 32 lower-case hex".into()));
    }
    let sig = field("sig")?;
    Ok(Header {
        who: field("who")?,
        target: field("target")?,
        expires,
        nonce,
        sig,
        key: fields.get("key").copied(),
    })
}

/// A file in a format this build does not know is refused, never read as if it were its own.
fn known(format: u32, file: &Path) -> Result<(), String> {
    refuse_newer(file, format, FORMAT)
}

/// The same for the other files of a node's state (audit, volume keys, the lock record, the
/// image index), each with its own number: `format` is the file's, `reads` the newest this build
/// reads of that kind. A file with no number is format 1, and read.
pub fn refuse_newer(file: &Path, format: u32, reads: u32) -> Result<(), String> {
    if format > reads {
        let file = file.display();
        return Err(format!(
            "{file} is in format {format} and this kithd reads up to format {reads}: start the kithd that wrote it, or a newer one"
        ));
    }
    Ok(())
}

/// [`refuse_newer`] for a JSON note that names its format in `"format"` (no field: format 1;
/// one past `u32`: refused).
pub fn refuse_newer_json(file: &Path, note: &serde_json::Value, reads: u32) -> Result<(), String> {
    let format = note["format"]
        .as_u64()
        .map_or(1, |n| u32::try_from(n).unwrap_or(u32::MAX));
    refuse_newer(file, format, reads)
}

/// One change to the store. Everything a replica needs to repeat it exactly is in here,
/// the time included.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Command {
    /// All or nothing.
    Apply {
        resources: Vec<Resource>,
        at: u64,
    },
    Delete {
        key: String,
    },
    Rollback {
        key: String,
        to: u64,
        at: u64,
    },
    /// What controllers report. A key that is gone is skipped.
    Status {
        statuses: Vec<(String, Option<serde_json::Value>)>,
    },
    /// Set some fields of a status and leave the others: two writers of one status (a
    /// node's address, its state) do not undo each other. A key that is gone is skipped.
    Patch {
        statuses: Vec<(String, serde_json::Map<String, serde_json::Value>)>,
    },
    /// What `node` says of the resources it runs units of (see [`reported`]); `None`
    /// when it runs none of one any more. A key that is gone is skipped.
    Report {
        node: String,
        statuses: Vec<(String, Option<serde_json::Value>)>,
    },
    /// Replace everything: how a store from before replication comes in.
    Import {
        store: Store,
    },
    /// From here on the store keeps when each resource is first made ([`Store::mark`]), and
    /// is in format 2. Once in a cluster's life, proposed by the leader when every member's
    /// kithd reads it: a build from before reads neither this entry nor what follows it.
    Mark,
    /// A request a signer signed, and what it asks: run once the store keeps the nonces
    /// ([`Command::MarkSigned`]) and the node's [`Check`] lets it, its nonce taken first
    /// ([`Store::nonce`]). What was signed is all here: the header as it came, the method,
    /// the path and query, and the body (base64), as [`Check`] needs them.
    Signed {
        /// Seconds since the epoch, supplied by the proposing leader in format 5.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proposed_at: Option<u64>,
        header: String,
        method: String,
        path: String,
        body: String,
        command: Box<Command>,
    },
    /// From here on the store keeps the nonces of signed entries ([`Store::sign`]), marked
    /// first if it was not, and is in format 3: once, as [`Command::Mark`] is.
    MarkSigned,
    /// From here on every node checks a signed entry before it runs it ([`Store::check`]),
    /// the store keeping nonces first if it did not, and is in format 4: once, as
    /// [`Command::Mark`] is. Only then does the leader write signed entries.
    MarkChecked,
    /// From this entry, signed proposals carry a time checked by every replica.
    MarkTimed,
    /// From here on the rules of format 6 run: [`Command::DeleteVolume`] and the rules kithd
    /// keeps for a node's own signed writes. Once, after [`Command::MarkTimed`] (it brings that
    /// in too, if the store lacks it), proposed by the leader when every member reads format 6.
    MarkGuarded,
    /// All members can now check snapshot authority and signed voter changes.
    MarkWitnessed,
    /// Delete a Volume, unless a Workload, Job, CronJob or NodeWorkload in its namespace uses it, by
    /// any name kithd resolves (see `mounted_by`): decided here, in the log's order, so a mount and a
    /// removal racing from two clients end in one of the two, never a mount without its Volume.
    /// Format 6 only. [`Command::Delete`] is unchanged, and kithd's own deletes (a prune, a claim that
    /// is gone, a controller's cleanup) stay plain Deletes, as before format 6.
    DeleteVolume {
        key: String,
    },
    /// From here on the rules of format 8 run (a Release's delete hooks). Once, after the marks before it.
    MarkHooks,
    /// Format 9. Enable CA-signed registration for new roaming Nodes
    /// once every member reads it. Interrupted earlier joins can still
    /// finish with a status patch.
    MarkRegistration,
    /// Format 11. The fields that came with it are taken, and a Package's big file may be a blob, once
    /// every member knows them.
    MarkFields,
    /// The node `node` gives a sealed copy of the CA's key to whoever holds the key `recipient` is the print of,
    /// on the word of the admin's key `signer`: put in the log before a byte of it leaves, and only as a
    /// signed entry. `digest` is the node's word alone. Format 11, which the fields and the kept files have too:
    /// no build of format 11 without this command ran on a store that is kept.
    CaCopy {
        node: String,
        recipient: String,
        signer: String,
        digest: String,
    },
    /// Admit signed drains once all members know the operation.
    MarkDrain,
    /// A new roaming Node with its initial status and public key print.
    Register {
        node: Box<Resource>,
        at: u64,
    },
    /// What the leader puts in for the Release `release`, all or nothing, and in the same entry the
    /// delete hooks of the version it is of (`record`, fields of the Release's status): so what a
    /// deletion runs first is always of the version whose resources are there. Refused where the
    /// Release is gone or being deleted: nothing more is made for it. Format 8 only.
    Install {
        resources: Vec<Resource>,
        at: u64,
        release: String,
        record: serde_json::Map<String, serde_json::Value>,
    },
    /// Delete a Release without its delete hooks (`kith delete --now`): the owner's word that what it
    /// holds may go without them, said in the log. Format 8 only.
    DeleteNow {
        key: String,
    },
}

/// The deepest an object a command stores may nest, in levels of its JSON (a resource's own JSON, its
/// fields counted in). The log wraps a command around each resource (seven levels in an entry, nine
/// when signed) and the snapshot wraps more, and all of them are read back at serde_json's 128: a
/// deeper object would be an entry no replica can read, a storage error of the whole log. So a
/// command that would store one is refused where it is proposed ([`Command::check_depth`]), and the
/// levels left over cover every wrapping. Objects stored before this bound that still read are read as before.
pub const MAX_OBJECT_DEPTH: usize = 64;

/// The levels of nesting in `value`: 0 for a scalar, one more for each container around it.
pub fn depth(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        serde_json::Value::Object(fields) => map_depth(fields),
        _ => 0,
    }
}

fn map_depth(fields: &serde_json::Map<String, serde_json::Value>) -> usize {
    1 + fields.values().map(depth).max().unwrap_or(0)
}

impl Command {
    /// The resources this command applies, itself or as what somebody signed.
    pub fn applied(&self) -> &[Resource] {
        match self {
            Command::Apply { resources, .. } | Command::Install { resources, .. } => resources,
            Command::Signed { command, .. } => command.applied(),
            _ => &[],
        }
    }

    /// Refused, with what it is and how deep, if what this command would store nests deeper than
    /// [`MAX_OBJECT_DEPTH`]. Asked of every command a node proposes, whichever way it came in (an
    /// apply, a kube request, a patch, a status, a rollback, an import, a signed write, which is asked
    /// as the command it carries). A delete or a rollback stores no object, so it is never refused here.
    pub fn check_depth(&self) -> Result<(), String> {
        let over = |what: String, levels: usize| match levels > MAX_OBJECT_DEPTH {
            true => Err(format!(
                "{what} nests {levels} levels deep, and at most {MAX_OBJECT_DEPTH} are stored: make it shallower"
            )),
            false => Ok(()),
        };
        let resource = |resource: &Resource| -> Result<(), String> {
            let value = serde_json::to_value(resource).map_err(|e| e.to_string())?;
            over(resource.key(), depth(&value))
        };
        match self {
            Command::Apply { resources, .. } => resources.iter().try_for_each(resource),
            Command::Register { node, .. } => resource(node),
            Command::Install {
                resources,
                release,
                record,
                ..
            } => {
                over(format!("the status of {release}"), map_depth(record))?;
                resources.iter().try_for_each(resource)
            }
            Command::Import { store } => store.list(None).try_for_each(resource),
            Command::Status { statuses } | Command::Report { statuses, .. } => {
                statuses.iter().try_for_each(|(name, value)| match value {
                    Some(value) => over(format!("the status of {name}"), depth(value)),
                    None => Ok(()),
                })
            }
            Command::Patch { statuses } => statuses
                .iter()
                .try_for_each(|(name, fields)| over(format!("the status of {name}"), map_depth(fields))),
            Command::Signed { command, .. } => command.check_depth(),
            _ => Ok(()),
        }
    }
}

/// The format a node must read to read `command`: the one that brought its variant. A kithd
/// that does not know a variant reads its entry as a reading error (serde_json), so the leader
/// sends one only once every member reads that format (kithd's `mark`, which reads this). No
/// wildcard: a variant added, renamed or removed stops this compiling until it is placed here,
/// and the test in `tests.rs` holds FORMAT to the newest of them (T-0219).
pub fn came_in(command: &Command) -> u32 {
    match command {
        Command::Apply { .. }
        | Command::Delete { .. }
        | Command::Rollback { .. }
        | Command::Status { .. }
        | Command::Patch { .. }
        | Command::Report { .. }
        | Command::Import { .. } => 1,
        Command::Mark => 2,
        Command::MarkSigned => 3,
        // (A signed entry runs only once the store keeps nonces: format 3. What it carries came in when it did.)
        Command::Signed {
            command, proposed_at, ..
        } => came_in(command).max(if proposed_at.is_some() { 5 } else { 3 }),
        Command::MarkTimed => 5,
        Command::MarkChecked => 4,
        Command::MarkGuarded | Command::DeleteVolume { .. } => 6,
        Command::MarkWitnessed => WITNESSED,
        Command::MarkHooks | Command::Install { .. } | Command::DeleteNow { .. } => HOOKS_FORMAT,
        Command::MarkRegistration | Command::Register { .. } => REGISTRATION,
        Command::MarkDrain => SIGNED_DRAIN,
        Command::MarkFields | Command::CaCopy { .. } => FIELDS,
    }
}

/// The format `store` was in at the least when the log ran `command` on it: the one the command came in at, or a
/// field of what it writes.
pub(crate) fn needs(store: &Store, command: &Command) -> u32 {
    let written = match inner(command) {
        Command::Rollback { key, to, .. } => {
            let mut was = store.history(key).unwrap_or_default().iter();
            let was = was.find(|was| was.resource.metadata.revision == Some(*to));
            was.map_or(0, |was| fields::newest(std::slice::from_ref(&was.resource)))
        }
        _ => fields::newest(command.applied()),
    };
    came_in(command).max(written)
}

/// Move `store` on to the format `to`, one of those from [`WITNESSED`] on, by its mark. Nothing where it is there.
pub(crate) fn advance(store: &mut Store, to: u32) -> Result<(), Error> {
    let marks = [
        Command::MarkWitnessed,
        Command::MarkHooks,
        Command::MarkRegistration,
        Command::MarkDrain,
        Command::MarkFields,
    ];
    if format_of(store) < to
        && let Some(mark) = marks.into_iter().find(|mark| came_in(mark) >= to)
    {
        run(store, mark)?;
    }
    Ok(())
}

/// What a command that worked gives back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Done {
    Changes(Vec<Change>),
    Deleted(Box<Resource>),
    Registered { key: String, born: u64 },
    Nothing,
}

pub type Reply = Result<Done, Error>;

openraft::declare_raft_types!(
    pub TypeConfig:
        D = Command,
        R = Reply,
);

pub type Raft = openraft::Raft<TypeConfig>;
pub type NodeId = u64;

/// Is `release` being deleted: marked by a Delete, and kept until its delete hooks ran?
pub fn deleting(release: &Resource) -> bool {
    release.status.as_ref().is_some_and(|status| status["deleting"] == true)
}

/// May the Release `release` go at once, as one that has no delete hooks? Only two things say so: the
/// record of the version that is installed (`deleteJobs`, by [`Command::Install`]) names none, or nothing
/// was ever installed. No record beside something installed is not known, and not known is not none.
fn hookless(store: &Store, release: &Resource) -> bool {
    let status = release.status.as_ref();
    if let Some(record) = status.and_then(|status| status.get("deleteJobs")) {
        return record.as_array().is_some_and(Vec::is_empty);
    }
    // (A hook Job of an install that was refused is no part of a version, and goes with the Release.)
    let key = release.key();
    let made = |resource: &Resource| {
        let notes = &resource.metadata.annotations;
        notes.get("kith.dev/owned-by") == Some(&key) && !notes.contains_key("kith.dev/hook")
    };
    status.is_none_or(|status| status["version"].is_null()) && !store.list(None).any(made)
}

/// What a Delete does where the log applies it. At [`HOOKS_FORMAT`] a Release that is not [`hookless`] is
/// marked and kept, for the leader to run its hooks (kithd's `releases::plan_deletion`), and a Delete of
/// one so marked changes nothing until the leader has said that nothing but the Release is left
/// (`hooksFinished`). The mark says at which entry it was made: what is older is not of this deletion.
/// All else, and everything below that format, is removed.
fn delete_or_mark(store: &mut Store, key: &str) -> Result<Resource, Error> {
    let release = store.get(key).filter(|resource| resource.kind == "Release");
    let Some(release) = release.filter(|_| format_of(store) >= HOOKS_FORMAT) else {
        return store.delete(key);
    };
    let status = release.status.as_ref();
    if deleting(release) {
        return match status.is_some_and(|status| status["hooksFinished"] == true) {
            true => store.delete(key),
            false => Ok(release.clone()),
        };
    }
    if hookless(store, release) {
        return store.delete(key);
    }
    let mut status = status
        .and_then(|status| status.as_object().cloned())
        .unwrap_or_default();
    status.insert("deleting".into(), true.into());
    status.insert("deletingEntry".into(), store.entry_index().into());
    for field in ["hooksDone", "hookNotes", "hooksFinished", "hold"] {
        status.remove(field);
    }
    store.set_status(key, Some(status.into()))?;
    store.get(key).cloned().ok_or_else(|| Error::NotFound(key.into()))
}

/// [`Command::Install`]: `resources` made at `at` for `release`, and `record` in its status.
fn install(
    store: &mut Store,
    release: &str,
    (resources, at): (Vec<Resource>, u64),
    record: serde_json::Map<String, serde_json::Value>,
) -> Reply {
    if format_of(store) < HOOKS_FORMAT {
        return Err(Error::Invalid("an install before the store is in format 8".into()));
    }
    let live = store.get(release).filter(|live| live.kind == "Release");
    if deleting(live.ok_or_else(|| Error::NotFound(release.into()))?) {
        let why = format!("{release} is being deleted: nothing more is made for it");
        return Err(Error::Conflict(why));
    }
    fields::known(store, &resources).map_err(Error::Invalid)?;
    store.at(Some(at));
    let changes = store.apply_all(resources);
    store.at(None);
    let changes = changes?;
    patch(store, release, record);
    Ok(Done::Changes(changes))
}

/// Set `fields` of the status of `key` and leave the others. A key that is gone is skipped.
fn patch(store: &mut Store, key: &str, mut fields: serde_json::Map<String, serde_json::Value>) {
    let mut status = match store.get(key).and_then(|r| r.status.clone()) {
        Some(serde_json::Value::Object(status)) => status,
        _ => serde_json::Map::new(),
    };
    // Replay older leave records verbatim, including an explicit null.
    if store.registering() && key.starts_with("Node/") && fields.get("mesh").is_some_and(serde_json::Value::is_null) {
        fields.remove("mesh");
        status.remove("mesh");
    }
    status.extend(fields);
    let _ = store.set_status(key, Some(status.into()));
}

/// Check before making the Node. Replaying a completed admission returns
/// its original index without reapplying the first status over live state.
pub fn registration(store: &Store, node: &Resource) -> Result<Option<u64>, Error> {
    use std::net::SocketAddrV6;
    if !store.registering() {
        return Err(Error::Invalid("a roaming registration before store format 9".into()));
    }
    let key = node.key();
    let invalid = || {
        Error::Invalid(format!(
            "{key}: expected the complete initial registration of a roaming Node"
        ))
    };
    let spec = node.spec.as_object().ok_or_else(invalid)?;
    let worker = node.spec["trust"] == "worker";
    if node.kind != "Node"
        || node.metadata.namespace.is_some()
        || node.metadata.revision.is_some()
        || !node.metadata.annotations.is_empty()
        || !node.metadata.labels.is_empty()
        || node.spec["roaming"] != true
        || !spec.iter().all(|(k, v)| match k.as_str() {
            "roaming" => true,
            "trust" => worker,
            "ingress" => worker && v == true,
            _ => false,
        })
    {
        return Err(invalid());
    }
    let status = node.status.as_ref().ok_or_else(invalid)?;
    let mesh = &status["mesh"];
    let address = status["address"]
        .as_str()
        .and_then(|s| s.parse::<SocketAddrV6>().ok())
        .ok_or_else(invalid)?;
    let hex = |field: &serde_json::Value| {
        field
            .as_str()
            .is_some_and(|text| text.len() == 64 && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
    };
    let raft_id = node_id(&node.metadata.name).to_string();
    if !status.as_object().is_some_and(|s| s.len() == 4 + usize::from(worker))
        || !mesh.as_object().is_some_and(|m| m.len() == 3)
        || !hex(&status["certificate"])
        || !hex(&mesh["key"])
        || status["raftId"].as_str() != Some(raft_id.as_str())
        || mesh["address"] != address.ip().to_string()
        || address.port() == 0
        || !matches!(mesh["port"].as_u64(), Some(1..=65535))
        || (worker && status["view"] != true)
    {
        return Err(invalid());
    }
    if let Some(live) = store.get(&key) {
        if let Some(held) = &live.status
            && live.spec == node.spec
            && held["certificate"] == status["certificate"]
            && held["mesh"]["key"] == mesh["key"]
            && held["raftId"] == status["raftId"]
            && let Some((born, _)) = store.born(&key)
        {
            return Ok(Some(born));
        }
        return Err(Error::Conflict(format!("{key} already exists")));
    }
    if store.list(Some("Node")).any(|other| {
        other.status.as_ref().is_some_and(|s| {
            s["mesh"]["key"] == mesh["key"] || s["mesh"]["next"] == mesh["key"] || s["raftId"] == status["raftId"]
        })
    }) {
        return Err(Error::Conflict(format!(
            "{key}: the mesh key or raft id is already in use"
        )));
    }
    Ok(None)
}

fn register(store: &mut Store, mut node: Resource, at: u64) -> Reply {
    let key = node.key();
    if let Some(born) = registration(store, &node)? {
        return Ok(Done::Registered { key, born });
    }
    let status = node.status.take();
    let born = store.entry_index();
    store.at(Some(at));
    let applied = store.apply(node);
    store.at(None);
    applied?;
    // The only error from set_status is a missing key. This validated
    // Node was created just above, under the same exclusive borrow.
    store.set_status(&key, status)?;
    Ok(Done::Registered { key, born })
}

/// Run `command` against `store`. Deterministic: the same store and command give the
/// same store and reply on every node.
pub fn run(store: &mut Store, command: Command) -> Reply {
    match command {
        Command::Apply { resources, at } => {
            fields::known(store, &resources).map_err(Error::Invalid)?;
            store.at(Some(at));
            let changes = store.apply_all(resources);
            store.at(None);
            changes.map(Done::Changes)
        }
        Command::Delete { key } => delete_or_mark(store, &key).map(|gone| Done::Deleted(Box::new(gone))),
        Command::Rollback { key, to, at } => {
            let mut was = store.history(&key).unwrap_or_default().iter();
            if let Some(was) = was.find(|was| was.resource.metadata.revision == Some(to)) {
                fields::known(store, std::slice::from_ref(&was.resource)).map_err(Error::Invalid)?;
            }
            store.at(Some(at));
            let change = store.rollback(&key, to);
            store.at(None);
            change.map(|change| Done::Changes(vec![change]))
        }
        Command::Status { statuses } => {
            for (key, status) in statuses {
                let _ = store.set_status(&key, status);
            }
            Ok(Done::Nothing)
        }
        Command::Patch { statuses } => {
            for (key, fields) in statuses {
                patch(store, &key, fields);
            }
            Ok(Done::Nothing)
        }
        Command::Report { node, statuses } => {
            for (key, said) in statuses {
                let old = store.get(&key).and_then(|r| r.status.clone());
                let _ = store.set_status(&key, Some(reported(old, &node, said)));
            }
            Ok(Done::Nothing)
        }
        Command::Import { store: imported } => {
            // (What comes in is from before replication, and so from before the mark.)
            let before = std::mem::replace(store, imported);
            store.continue_changes(&before);
            store.cut_node_key_histories();
            if before.marked() {
                store.mark();
            }
            store.keep_signers(before);
            Ok(Done::Nothing)
        }
        Command::Mark => {
            store.mark();
            Ok(Done::Nothing)
        }
        Command::MarkSigned => {
            store.mark();
            store.sign();
            Ok(Done::Nothing)
        }
        Command::MarkTimed => {
            run(store, Command::MarkChecked)?;
            store.record_entry_time(0);
            Ok(Done::Nothing)
        }
        Command::MarkChecked => {
            store.mark();
            store.sign();
            store.check();
            Ok(Done::Nothing)
        }
        Command::MarkWitnessed => {
            run(store, Command::MarkGuarded)?;
            store.witness();
            Ok(Done::Nothing)
        }
        Command::MarkGuarded => {
            run(store, Command::MarkTimed)?;
            store.guard();
            Ok(Done::Nothing)
        }
        Command::DeleteVolume { key } => {
            if format_of(store) < GUARDED {
                return Err(Error::Invalid("a volume delete before the store is in format 6".into()));
            }
            if let Some(user) = mounted_by(store, &key)? {
                return Err(Error::Conflict(format!("{key} is mounted by {user}")));
            }
            store.delete(&key).map(|gone| Done::Deleted(Box::new(gone)))
        }
        Command::Register { node, at } => register(store, *node, at),
        Command::CaCopy { .. } => Err(Error::Invalid(
            "a copy of the CA's key without the signed request for it".into(),
        )),
        Command::MarkFields => {
            run(store, Command::MarkDrain)?;
            store.mark_fields();
            Ok(Done::Nothing)
        }
        Command::MarkDrain => {
            run(store, Command::MarkRegistration)?;
            store.mark_drain();
            Ok(Done::Nothing)
        }
        Command::MarkRegistration => {
            run(store, Command::MarkHooks)?;
            store.mark_registration();
            Ok(Done::Nothing)
        }
        Command::MarkHooks => {
            run(store, Command::MarkWitnessed)?;
            store.hook();
            Ok(Done::Nothing)
        }
        Command::Install {
            resources,
            at,
            release,
            record,
        } => install(store, &release, (resources, at), record),
        Command::DeleteNow { key } => {
            if format_of(store) < HOOKS_FORMAT {
                let why = "a delete without its hooks before the store is in format 8";
                return Err(Error::Invalid(why.into()));
            }
            if !key.starts_with("Release/") {
                let why = format!("{key} is no Release: it has no delete hooks to go without");
                return Err(Error::Invalid(why));
            }
            store.delete(&key).map(|gone| Done::Deleted(Box::new(gone)))
        }
        Command::Signed {
            header,
            command,
            proposed_at,
            ..
        } => {
            if !store.signing() {
                return Err(Error::Invalid("a signed entry before the store is in format 3".into()));
            }
            if matches!(*command, Command::Signed { .. }) {
                return Err(Error::Invalid("a signed entry inside another".into()));
            }
            let signed = self::header(&header).map_err(Error::Invalid)?;
            store.check_entry_time(proposed_at, signed.expires)?;
            store.nonce(signed.who, signed.expires, signed.nonce)?;
            if let (Some(_), Some(time)) = (store.entry_time(), proposed_at) {
                store.record_entry_time(time);
            }
            match *command {
                Command::CaCopy {
                    node,
                    recipient,
                    signer,
                    digest,
                } => {
                    if format_of(store) < FIELDS {
                        return Err(Error::Invalid(
                            "a copy of the CA's key before the store is in format 11".into(),
                        ));
                    }
                    // (The time of this entry, not the latest of any: a node that proves the record from the
                    // requests of a snapshot has seen fewer entries, and must come to the same one.)
                    store.ca_copied(CaCopy {
                        at: proposed_at.unwrap_or_default(),
                        entry: store.entry_index(),
                        node,
                        recipient,
                        signer,
                        digest,
                    })?;
                    Ok(Done::Nothing)
                }
                command => run(store, command),
            }
        }
    }
}

/// The first object in the namespace of the Volume `key` that uses it, if one does: a Workload, Job,
/// CronJob or NodeWorkload whose spec names it, the way kithd resolves a name a container uses
/// (`kithd::volumes`). A name is the Volume of that name, or a VolumeClaim of that name that is bound
/// to it. A claim with no recorded binding may bind this Volume, so it counts (refusing is the safe
/// answer, and the claim's binding is written by the scheduler). A per-replica mount (`perReplica:
/// true`) uses `data-0`, `data-1`, ..., so a name with a replica's number after it counts too; a plain
/// mount does not. A Job that is over holds nothing and counts for nothing. The answer names the user,
/// and the claim it goes through. `key` that is no Volume is refused; one not there is for
/// [`Store::delete`] to say.
fn mounted_by(store: &Store, key: &str) -> Result<Option<String>, Error> {
    let Some(volume) = store.get(key) else {
        return Ok(None);
    };
    if volume.kind != "Volume" {
        return Err(Error::Invalid(format!("{key} is not a Volume")));
    }
    let name = volume.metadata.name.as_str();
    let namespace = &volume.metadata.namespace;
    let users = ["Workload", "Job", "CronJob", "NodeWorkload"]
        .into_iter()
        .flat_map(|kind| store.list(Some(kind)))
        .filter(|user| &user.metadata.namespace == namespace && !is_over(user));
    for user in users {
        for used in uses(&user.spec) {
            if reaches(name, &used) {
                return Ok(Some(user.key()));
            }
            for claim in store
                .list(Some("VolumeClaim"))
                .filter(|c| &c.metadata.namespace == namespace)
            {
                let bound = claim.status.as_ref().and_then(|status| status["volume"].as_str());
                if reaches(&claim.metadata.name, &used) && bound.is_none_or(|bound| bound == name) {
                    // (The answer names the claim the match goes through, and says when it is not bound.)
                    let unbound = match bound {
                        Some(_) => "",
                        None => ", which is not bound yet",
                    };
                    return Ok(Some(format!("{} through {}{unbound}", user.key(), claim.key())));
                }
            }
        }
    }
    Ok(None)
}

/// Whether a Job is over, as `sched::wants` says it is: its status says so for its current revision.
/// It holds nothing, so it uses no Volume either.
fn is_over(resource: &Resource) -> bool {
    resource.kind == "Job"
        && resource.status.as_ref().is_some_and(|status| {
            status["observedRevision"].as_u64() == resource.metadata.revision
                && status["state"] != "running"
                && !status["state"].is_null()
        })
}

/// A volume name a spec uses: the one a mount or a VM disk names, and whether it is a per-replica
/// mount (`perReplica: true`), whose volumes and claims are numbered (`name-0`, `name-1`...). Only a
/// mount can be per replica: a VM disk is one volume.
struct Used {
    name: String,
    each: bool,
}

/// The volume names a spec uses: each `volumeMounts` entry's, and each VM disk's, at any depth of it.
fn uses(spec: &serde_json::Value) -> Vec<Used> {
    use serde_json::Value;
    fn walk(value: &Value, found: &mut Vec<Used>) {
        match value {
            Value::Object(fields) => {
                for (field, value) in fields {
                    let each = match field.as_str() {
                        "volumeMounts" => Some(true),
                        "disks" => Some(false),
                        _ => None,
                    };
                    if let Some(each) = each {
                        for item in value.as_array().into_iter().flatten() {
                            if let Some(name) = item["volume"].as_str() {
                                let each = each && item["perReplica"] == true;
                                found.push(Used {
                                    name: name.to_string(),
                                    each,
                                });
                            }
                        }
                    }
                    walk(value, found);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| walk(item, found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(spec, &mut found);
    found
}

/// Whether a Volume or claim `name` is what `used` reaches: the name itself, or for a per-replica
/// mount, a numbered one (`data-0` for `data`).
fn reaches(name: &str, used: &Used) -> bool {
    if name == used.name {
        return true;
    }
    let number = name
        .strip_prefix(used.name.as_str())
        .and_then(|rest| rest.strip_prefix('-'));
    used.each && number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// What `command` asks, under the signature it may be wrapped in.
fn inner(command: &Command) -> &Command {
    match command {
        Command::Signed { command, .. } => command,
        command => command,
    }
}

/// The keys `command` changes that it names itself (those of a status), or `None` for the
/// one that replaces the store. What an apply, a delete or a rollback changed is read from
/// its answer ([`changed`]): a resource that names no namespace is kept under the default one.
pub fn keys(command: &Command) -> Option<Vec<String>> {
    let named = |statuses: &mut dyn Iterator<Item = &String>| statuses.cloned().collect();
    Some(match command {
        Command::Signed { command, .. } => return keys(command),
        Command::Import { .. } => return None,
        Command::Status { statuses } | Command::Report { statuses, .. } => {
            named(&mut statuses.iter().map(|(key, _)| key))
        }
        Command::Patch { statuses } => named(&mut statuses.iter().map(|(key, _)| key)),
        // (No resource: whoever shows the book reads it again when a Cluster changed, so each of them did.)
        Command::CaCopy { .. } => return None,
        // (What it makes is in its answer, as an Apply's is.)
        Command::Install { release, .. } => vec![release.clone()],
        // (The mark: what there is keeps the order it had, by its oldest kept revision.)
        Command::Apply { .. }
        | Command::Delete { .. }
        | Command::Rollback { .. }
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
        | Command::Register { .. }
        | Command::DeleteNow { .. }
        | Command::DeleteVolume { .. } => Vec::new(),
    })
}

/// The keys an answer says were changed (none where the command was refused).
pub fn changed(reply: &Reply) -> Vec<String> {
    match reply {
        Ok(Done::Changes(changes)) => changes.iter().map(|change| change.after.key()).collect(),
        Ok(Done::Deleted(gone)) => vec![gone.key()],
        Ok(Done::Registered { key, .. }) => vec![key.clone()],
        Ok(Done::Nothing) | Err(_) => Vec::new(),
    }
}

/// The wrapped key a NodeKey holds; `None` for one that holds none (wiped, forgotten), or
/// another kind. Public so that what writes a NodeKey can be held to what this reads.
pub fn wrapped(key: &Resource) -> Option<&str> {
    let wrapped = key.spec["wrapped"].as_str().filter(|wrapped| !wrapped.is_empty());
    wrapped.filter(|_| key.kind == "NodeKey")
}

/// The wrapped keys `command` carries in the log (`(NodeKey, wrapped key)`): those of the
/// NodeKeys it applies, and of every revision of every NodeKey in a store it brings in.
fn carried(command: &Command) -> Vec<(String, String)> {
    let pair = |key: &Resource| wrapped(key).map(|wrapped| (key.key(), wrapped.to_string()));
    match inner(command) {
        Command::Apply { resources, .. } | Command::Install { resources, .. } => {
            resources.iter().filter_map(pair).collect()
        }
        Command::Import { store } => store
            .list(Some("NodeKey"))
            .flat_map(|live| store.history(&live.key()).unwrap_or_default())
            .filter_map(|revision| pair(&revision.resource))
            .collect(),
        _ => Vec::new(),
    }
}

/// The wrapped keys `store` holds now (`(NodeKey, wrapped key)`).
fn held(store: &Store) -> Vec<(String, String)> {
    let pair = |key: &Resource| wrapped(key).map(|wrapped| (key.key(), wrapped.to_string()));
    store.list(Some("NodeKey")).filter_map(pair).collect()
}

/// The first NodeKey of `carried` whose wrapped key `store` no longer has: a refused write,
/// a revision cut, or one replaced since.
fn left(store: &Store, carried: &[(String, String)]) -> Option<String> {
    let held = |key: &str| store.list(Some("NodeKey")).any(|live| wrapped(live) == Some(key));
    carried.iter().find(|(_, key)| !held(key)).map(|(name, _)| name.clone())
}

/// The NodeKey whose wrapped key an answer says went out of the store (wiped, forgotten,
/// replaced or deleted): the store keeps no earlier revision of one, and the node that
/// applied it then snapshots and drops its log up to there ([`scrub`]).
fn drops_a_key(reply: &Reply) -> Option<String> {
    match reply {
        Ok(Done::Changes(changes)) => changes
            .iter()
            .find(|change| {
                let before = change.before.as_ref().and_then(wrapped);
                before.is_some() && before != wrapped(&change.after)
            })
            .map(|change| change.after.key()),
        Ok(Done::Deleted(gone)) => wrapped(gone).map(|_| gone.key()),
        Ok(Done::Nothing | Done::Registered { .. }) | Err(_) => None,
    }
}

/// Snapshot the store at the log's `index` or later, then drop the log up to there: the
/// wrapped key of `key` that the write at `index` took out of the store (or that it carried,
/// refused) is then in no file Raft keeps on this node. openraft drops a follower's log at
/// once and a leader's once no replication still reads it: it is asked again until it has,
/// or Raft stops. (Never given up: a drop still asked for when a later snapshot is built
/// would be moved back by openraft's own, which a debug build stops on.) A node that stops
/// first does it at its next start: as it applies that write again or, the snapshot having
/// it already, as it finds the log holds a key the store does not ([`open`]).
async fn scrub(raft: &Raft, index: u64, key: &str) {
    type Metrics = openraft::RaftMetrics<NodeId, openraft::BasicNode>;
    let built = |m: &Metrics| m.snapshot.is_some_and(|s| s.index >= index);
    let purged = |m: &Metrics| m.purged.is_some_and(|p| p.index >= index);
    let wait = || raft.wait(Some(std::time::Duration::from_secs(10)));
    for round in 1.. {
        if round == 11 {
            eprintln!(
                "kith-store: the log up to {index}, which holds a key of {key} the cluster forgot, is not dropped yet"
            );
        }
        let has = built(&raft.metrics().borrow());
        // (An error: Raft has stopped.)
        if !has && raft.trigger().snapshot().await.is_err() {
            return;
        }
        if wait().metrics(built, "a snapshot").await.is_err() {
            continue;
        }
        let dropped = purged(&raft.metrics().borrow());
        if !dropped && raft.trigger().purge_log(index).await.is_err() {
            return;
        }
        if wait().metrics(purged, "the log dropped").await.is_ok() {
            eprintln!("kith-store: dropped the log up to {index}, which held a key of {key} the store no longer has");
            return;
        }
    }
}

/// The status of a resource after `node` said `said` of it. Several nodes run replicas of
/// one Workload: each node's `containers` are kept apart by their `node` and replaced only
/// by that node, `ready` is counted over all of them, and what the scheduler wrote (`nodes`,
/// `unschedulable`) and the leader's `asleep` stay. Every other field is as the node says, so it must be one that
/// every node says the same (it follows from the spec) or the resource must be run by one
/// node (a Job: its status has a `state`). `None` takes the node's containers out.
///
/// This runs at every replica's apply ([`run`]), so its rule may change only behind a format mark,
/// as [`came_in`] does for a command: a build that keeps the old rule would store another status
/// for the same entry. `reported_keeps_the_scheduler_and_the_leaders_fields_pinned` pins it.
pub fn reported(old: Option<serde_json::Value>, node: &str, said: Option<serde_json::Value>) -> serde_json::Value {
    use serde_json::{Map, Value};
    let object = |value: Option<Value>| match value {
        Some(Value::Object(object)) => Some(object),
        _ => None,
    };
    let (old, said) = (object(old).unwrap_or_default(), object(said));
    let units = |status: &Map<String, Value>| {
        let units = status.get("containers").and_then(Value::as_array).cloned();
        units
            .unwrap_or_default()
            .into_iter()
            .filter_map(|unit| object(Some(unit)))
    };
    let mut containers: Vec<_> = units(&old)
        // (One with no node is from before nodes were named: whoever reports now runs it.)
        .filter(|unit| unit.get("node").is_some_and(|other| other != node))
        .collect();
    for mut unit in said.iter().flat_map(units) {
        unit.insert("node".into(), node.into());
        containers.push(unit);
    }
    let place = |unit: &Map<String, Value>| {
        let text = |field: &str| unit.get(field).map(Value::to_string);
        (unit.get("replica").and_then(Value::as_u64), text("node"))
    };
    // Stable: the units of one replica stay in the order its node gave them.
    kith_sort::by_key(&mut containers, place);
    let mut status = said.unwrap_or_else(|| old.clone());
    // (`migrations` and `off` are there from format 11 on only ([`FIELDS`]), and no build that takes its mark drops
    // them: batches C3 and C5 are both on main before an image is built.)
    for kept in ["nodes", "unschedulable", "asleep", "migrations", "off"] {
        match old.get(kept) {
            Some(value) => status.insert(kept.into(), value.clone()),
            None => status.remove(kept),
        };
    }
    if !status.contains_key("state") {
        let mut ready = std::collections::BTreeMap::new();
        // A replica two nodes say they run (it is moving) is ready when both say so.
        for unit in &containers {
            *ready.entry(place(unit).0).or_insert(true) &= unit.get("ready") == Some(&true.into());
        }
        status.insert("ready".into(), ready.values().filter(|ready| **ready).count().into());
    }
    status.insert("containers".into(), containers.into());
    status.into()
}

/// A node's id in Raft, from its name (FNV-1a): every node works it out the same way.
pub fn node_id(name: &str) -> NodeId {
    let mix = |hash: u64, byte: &u8| (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
    name.as_bytes().iter().fold(0xcbf2_9ce4_8422_2325, mix)
}

/// A node's copy of the store.
pub struct Replica {
    pub raft: Raft,
    /// The same database as Raft's, for reading the not-yet-applied prefix.
    pub log: Log,
    /// What has been applied here so far: read from it, change it only through `raft`.
    pub state: Arc<Mutex<State>>,
    /// This node in Raft: the `id` it was first opened with.
    pub id: NodeId,
}

/// Raft's settings. Every field is said here: openraft's `Default` reads its own with a
/// command line parser, which a node would then run, deep on its stack, each time it starts
/// (the test `settings_are_openrafts_but_for_ours` holds the rest to openraft's).
#[allow(deprecated)] // (`send_snapshot_timeout`: a field still, and so said.)
fn settings() -> openraft::Config {
    openraft::Config {
        cluster_name: "kith".into(),
        // Slow enough for a node behind a home uplink, fast enough that a dead leader is
        // replaced within a few seconds.
        heartbeat_interval: 250,
        election_timeout_min: 1000,
        election_timeout_max: 2000,
        // Status updates are log entries too: keep the log short.
        snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(1000),
        max_in_snapshot_log_to_keep: 100,
        install_snapshot_timeout: 200,
        send_snapshot_timeout: 0,
        max_payload_entries: 300,
        replication_lag_threshold: 5000,
        snapshot_max_chunk_size: 3 * 1024 * 1024,
        purge_batch_size: 1,
        enable_tick: true,
        enable_heartbeat: true,
        enable_elect: true,
    }
}

/// Open (or create) the replica kept in `dir` and start Raft on it. A new directory
/// becomes node `id`; an old one stays the node it was. `changed` is called with every
/// change to the state, while the state is locked, with the keys it changed (`None`: not known);
/// `check` with each entry once the store
/// is in format 3 ([`Check`]).
pub async fn open<N>(
    dir: &Path,
    id: NodeId,
    network: N,
    changed: Arc<dyn Fn(Option<Vec<String>>) + Send + Sync>,
    check: Check,
) -> Result<Replica, String>
where
    N: openraft::RaftNetworkFactory<TypeConfig>,
{
    std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let id_file = dir.join("id");
    let id = match std::fs::read_to_string(&id_file) {
        Ok(text) => text.trim().parse().map_err(|e| format!("{}: {e}", id_file.display()))?,
        Err(_) => {
            // Whole or not at all: a node that lost power with an empty id file would never start again.
            let new = dir.join("id.new");
            let written = (|| {
                use std::io::Write;
                let mut file = std::fs::File::create(&new)?;
                file.write_all(id.to_string().as_bytes())?;
                file.sync_all()?;
                std::fs::rename(&new, &id_file)?;
                kith_api::sync_parent(&id_file)
            })();
            written.map_err(|e: std::io::Error| format!("writing {}: {e}", id_file.display()))?;
            id
        }
    };
    let mut log = Log::open(&dir.join("log.redb"))?;
    let machine = Machine::open(dir, changed, check)?;
    log.until_saved(&machine);
    let mut forgotten = machine.forgot.subscribe();
    let state = machine.state.clone();
    // The snapshot may have a forget in it (or have cut a key from before) whose log this
    // node stopped before dropping. (Entries past it are applied again, and seen then.)
    let started = {
        use openraft::storage::RaftLogReader;
        let index = state.lock().expect("nothing runs on it yet").index();
        let entries = log.try_get_log_entries(..=index).await;
        let entries = entries.map_err(|e| format!("reading the log in {}: {e}", dir.display()))?;
        let state = state.lock().expect("nothing runs on it yet");
        let left = entries.iter().find_map(|entry| match &entry.payload {
            openraft::EntryPayload::Normal(command) => left(&state.store, &carried(command)),
            _ => None,
        });
        left.map(|key| (index, key))
    };
    let end = state.lock().expect("nothing runs on it yet").end();
    let reading = |e| format!("reading the log in {}: {e}", dir.display());
    let gone = log.last_purged().map_err(|e| reading(e.to_string()))?;
    if let Some(gone) = gone.filter(|gone| end.is_none_or(|end| gone.index > end.index)) {
        return Err(format!(
            "{}: the store saved here ends at entry {}, and its log begins after entry {}: this node stopped while it \
             took over a snapshot, before kithd kept the log until that was saved. What is missing is not on this \
             machine, so it does not start. Do not empty it if it holds the cluster's CA key. What to do is in the \
             guide, under `If a node says that its log begins after its store ends` (docs/guide/cluster.md)",
            dir.display(),
            end.map_or(0, |end| end.index),
            gone.index
        ));
    }
    // (Stopped after a snapshot was saved and before the log it took the place of was dropped.)
    if let Some(end) = end.filter(|end| !log.holds(end)) {
        log.drop_upto(end).map_err(|e| reading(e.to_string()))?;
    }
    let config = Arc::new(settings().validate().map_err(|e| format!("raft settings: {e}"))?);
    let raft = Raft::new(id, config, network, log.clone(), machine).await;
    let raft = raft.map_err(|e| format!("starting the store in {}: {e}", dir.display()))?;
    let scrubbing = raft.clone();
    // (Ends when Raft drops the machine, which holds the sender.)
    tokio::spawn(async move {
        if let Some((index, key)) = started {
            scrub(&scrubbing, index, &key).await;
        }
        while forgotten.changed().await.is_ok() {
            let (index, key) = forgotten.borrow_and_update().clone();
            scrub(&scrubbing, index, &key).await;
        }
    });
    Ok(Replica { raft, log, state, id })
}
