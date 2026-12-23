//! The state machine: the resource store in memory, and its snapshot file.

use crate::{Reply, TypeConfig, run};
use kith_api::store::Store;
use openraft::storage::RaftStateMachine;
use openraft::{
    AnyError, BasicNode, Entry, EntryPayload, LogId, OptionalSend, RaftSnapshotBuilder, Snapshot, SnapshotMeta,
    StorageError, StorageIOError, StoredMembership,
};
use serde::{Deserialize, Serialize};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

type Failed = StorageError<u64>;

/// What a node knows: the resources, and how far into the log that is.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct State {
    pub store: Store,
    #[serde(default, skip_serializing_if = "crate::authority::Authority::empty")]
    pub(crate) authority: crate::authority::Authority,
    applied: Option<LogId<u64>>,
    pub(crate) membership: StoredMembership<u64, BasicNode>,
    /// (Not in a snapshot: a node that starts, or is sent one, knows of no change before it.)
    #[serde(skip)]
    touched: Touched,
}

/// How many changed keys are kept: a reader further behind than that reads everything.
/// (Entries are counted, not distinct keys: one command that changes more than this many
/// makes every reader read everything once.)
const TOUCHED: usize = 4096;

/// The keys the last commands changed, oldest first, each with the index of the log it
/// was changed at: what a reader that follows the store reads, instead of all of it.
#[derive(Debug, Default, Clone)]
struct Touched {
    /// Earliest cut known to have the current access decisions and Node
    /// identities. Ordinary readiness and address changes leave this alone.
    access_since: u64,
    nodes: std::collections::BTreeMap<String, crate::NodeAccess>,
    /// Nothing is known of what changed at this index or before.
    floor: u64,
    keys: std::collections::VecDeque<(u64, String)>,
}

impl State {
    /// Run one write. Also used by the membership preview, which must see exactly
    /// the same successful writes and the same refusals as apply.
    fn execute(
        &mut self,
        id: LogId<u64>,
        command: crate::Command,
        check: &crate::Check,
        keys: &mut Option<Vec<String>>,
    ) -> Reply {
        let leader = id.leader_id.node_id;
        // Before format 3 nothing is asked: old logs apply as before.
        if crate::format_of(&self.store) >= 3
            && let Err(refused) = check(&self.store, &command, leader)
        {
            *keys = Some(Vec::new());
            return Err(refused);
        }
        let signed = matches!(command, crate::Command::Signed { .. });
        let witness = crate::authority::witness(&self.store, &command);
        self.store.entry(id.index);
        let reply = run(&mut self.store, command);
        self.store.entry(0);
        if reply.is_ok()
            && let Some(request) = witness
        {
            self.authority.record(id.index, leader, request);
            self.touched.access_since = id.index;
        }
        // A refused signed entry changed no keys. Its readers read nothing again.
        if signed && reply.is_err() {
            *keys = Some(Vec::new());
        }
        reply
    }

    /// Preview a contiguous batch starting at or before the next unapplied entry.
    pub fn check_append(&self, entries: &[Entry<TypeConfig>], check: &crate::Check) -> Result<(), String> {
        self.preview_membership(None, entries, check)
            .map(drop)
            .map_err(|e| e.to_string())
    }

    /// OpenRaft uses a configuration before apply. Include local entries between
    /// apply and the incoming batch. False asks Raft to negotiate a shorter prefix.
    pub fn preview(
        &self,
        log: &crate::Log,
        prev: Option<LogId<u64>>,
        entries: &[Entry<TypeConfig>],
        check: &crate::Check,
    ) -> Result<bool, crate::PreviewError> {
        let mut expected = prev.map_or(Some(0), |id| id.index.checked_add(1));
        for entry in entries {
            if expected != Some(entry.log_id.index) {
                return Err(crate::PreviewError::Rejected(
                    "append entries must immediately follow their prefix".into(),
                ));
            }
            expected = entry.log_id.index.checked_add(1);
        }
        let start = entries.partition_point(|entry| self.applied.is_some_and(|id| entry.log_id.index <= id.index));
        // A retained applied record may be checked but never replaced.
        log.check_overlap(&entries[..start])
            .map_err(|e| crate::PreviewError::Rejected(e.to_string()))?;
        let fresh = &entries[start..];
        if fresh.is_empty() {
            return Ok(true);
        }
        if let (Some(applied), Some(preceding)) = (
            self.applied,
            entries.get(..start).and_then(|s| s.last()).map(|e| e.log_id).or(prev),
        ) && preceding.index == applied.index
            && preceding != applied
        {
            return Ok(false);
        }
        log.check_overlap(fresh)?;
        self.preview_membership(prev.map(|id| (log, id)), fresh, check)
    }

    fn preview_membership(
        &self,
        prefix: Option<(&crate::Log, LogId<u64>)>,
        entries: &[Entry<TypeConfig>],
        check: &crate::Check,
    ) -> Result<bool, crate::PreviewError> {
        let applied = self.index();
        let Some(last) = entries
            .iter()
            .rposition(|e| e.log_id.index > applied && matches!(e.payload, EntryPayload::Membership(_)))
        else {
            return Ok(true);
        };
        let mut view = self.clone();
        let mut visit = |entry: Entry<TypeConfig>| {
            match entry.payload {
                EntryPayload::Blank => {}
                EntryPayload::Normal(command) => {
                    // A refusal applies nothing, just as it will in the real log.
                    let _ = view.execute(entry.log_id, command, check, &mut None);
                }
                EntryPayload::Membership(next) => view.accept_membership(entry.log_id, next)?,
            }
            Ok(())
        };
        if let Some((log, prev)) = prefix
            && prev.index > applied
            && !log.prefix(applied + 1, prev, &mut visit)?
        {
            return Ok(false);
        }
        for entry in &entries[..=last] {
            // A new leader may retransmit committed configurations. They were
            // admitted in their own position, under the policy at that position.
            if entry.log_id.index > applied {
                visit(entry.clone())?;
            }
        }
        Ok(true)
    }

    /// Refuse a bad snapshot before handing its membership or bytes to Raft. The
    /// state machine checks again when installing, against its then current state.
    pub fn check_snapshot(&self, snapshot: &Snapshot<TypeConfig>, check: &crate::Check) -> Result<(), String> {
        if !crate::required(&self.store) {
            return Ok(());
        }
        let mut next: State =
            serde_json::from_slice(snapshot.snapshot.get_ref()).map_err(|e| format!("reading snapshot: {e}"))?;
        self.authorize(&snapshot.meta, &mut next, check)
    }

    fn authorize(
        &self,
        meta: &SnapshotMeta<u64, BasicNode>,
        next: &mut State,
        check: &crate::Check,
    ) -> Result<(), String> {
        if !crate::required(&self.store) {
            return Ok(());
        }
        if next.applied != meta.last_log_id || next.membership != meta.last_membership {
            return Err("snapshot membership or position differs from its description".into());
        }
        crate::authority::check_snapshot(self, next, check)
    }

    /// How far into the log this state is.
    pub fn index(&self) -> u64 {
        self.applied.map_or(0, |id| id.index)
    }

    /// The keys changed after the index `after`: what a reader that saw this state at `after`
    /// has to read again. `None` when that is further back than is kept, or the store was
    /// replaced since: it reads everything.
    pub fn touched(&self, after: u64) -> Option<std::collections::BTreeSet<&str>> {
        let since = self.touched.keys.iter().filter(|(at, _)| *at > after);
        (after >= self.touched.floor).then(|| since.map(|(_, key)| key.as_str()).collect())
    }

    /// Earliest cut whose access records are still represented by this state.
    pub fn access_since(&self) -> u64 {
        self.touched.access_since
    }

    /// Keep the keys the command at `index` changes; `None`: it replaced the store.
    fn note(&mut self, index: u64, keys: Option<Vec<String>>) {
        let Some(keys) = keys else { return self.forget() };
        for key in &keys {
            if let Some(name) = key.strip_prefix("Node/") {
                let node = self.store.get(key).map(crate::NodeAccess::of);
                let known = &mut self.touched.nodes;
                if node.as_ref() != known.get(name) {
                    if let Some(value) = node {
                        known.insert(name.to_owned(), value);
                    } else {
                        known.remove(name);
                    }
                    self.touched.access_since = index;
                }
            } else if crate::authority::access(key) {
                self.touched.access_since = index;
            }
        }
        self.touched.keys.extend(keys.into_iter().map(|key| (index, key)));
        while self.touched.keys.len() > TOUCHED {
            let gone = self.touched.keys.pop_front().expect("it is longer than that");
            self.touched.floor = gone.0;
        }
    }

    /// Nothing is known of what changed up to here.
    fn forget(&mut self) {
        self.touched = Touched {
            access_since: self.index(),
            nodes: self
                .store
                .list(Some("Node"))
                .map(|n| (n.metadata.name.clone(), crate::NodeAccess::of(n)))
                .collect(),
            floor: self.index(),
            keys: Default::default(),
        };
    }
}

/// The snapshot file: a state and the description Raft keeps of it.
#[derive(Serialize, Deserialize)]
pub(crate) struct Saved {
    /// [`crate::FORMAT`] when it was written.
    #[serde(default = "first")]
    format: u32,
    meta: SnapshotMeta<u64, BasicNode>,
    state: State,
}

fn first() -> u32 {
    1
}

/// Why a snapshot that a sender sent cannot be taken by a build that reads formats up to `reads`:
/// the store it holds is in a newer format, which opening a snapshot file refuses too (`refuse_newer`,
/// with the same message). None: it may be taken.
pub(crate) fn newer_than(state: &State, file: &Path, reads: u32) -> Option<String> {
    crate::refuse_newer(file, crate::format_of(&state.store), reads).err()
}

/// The snapshot in `bytes`, if this build knows its format. The number is read on its own
/// first: the rest of a newer file may not read at all, or worse, may.
fn read(bytes: &[u8], file: &Path) -> Result<Saved, String> {
    #[derive(Deserialize)]
    struct Stamp {
        #[serde(default = "first")]
        format: u32,
    }
    let reading = |e: serde_json::Error| format!("reading {}: {e}", file.display());
    let stamp: Stamp = serde_json::from_slice(bytes).map_err(reading)?;
    crate::known(stamp.format, file)?;
    serde_json::from_slice(bytes).map_err(reading)
}

/// How far the snapshot file goes, or why no more is to come: what the log waits for before it drops what a
/// snapshot covers ([`crate::Log::until_saved`]).
#[derive(Default)]
pub(crate) struct Kept {
    pub upto: Option<u64>,
    pub failed: Option<String>,
    /// Raft runs: a snapshot may be on its way.
    pub running: bool,
}

#[derive(Clone)]
pub struct Machine {
    pub state: Arc<Mutex<State>>,
    file: PathBuf,
    /// How far the snapshot file goes. Held while it is written: Raft may build one
    /// snapshot while it installs another, and the older must not replace the newer.
    saved: Arc<Mutex<Option<LogId<u64>>>>,
    pub(crate) kept: Arc<tokio::sync::watch::Sender<Kept>>,
    /// Called after each batch of entries is applied, with the keys the batch changed (what
    /// [`State::touched`] keeps); `None` when it replaced the store, or Raft cannot say which keys.
    changed: Arc<dyn Fn(Option<Vec<String>>) + Send + Sync>,
    /// What each entry is asked once the store is in format 3 ([`crate::Check`]).
    check: crate::Check,
    /// The index of the last write applied here whose log entry holds a wrapped key the
    /// store no longer has, and that key's NodeKey (see [`crate::scrub`]).
    pub(crate) forgot: Arc<tokio::sync::watch::Sender<(u64, String)>>,
}

impl Machine {
    /// Start from the snapshot in `dir`, or empty. One from before a NodeKey kept one
    /// revision is cut, and written so at once.
    pub fn open(
        dir: &Path,
        changed: Arc<dyn Fn(Option<Vec<String>>) + Send + Sync>,
        check: crate::Check,
    ) -> Result<Machine, String> {
        let file = dir.join("snapshot.json");
        let mut saved = match std::fs::read(&file) {
            Ok(bytes) => Some(read(&bytes, &file)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("reading {}: {e}", file.display())),
        };
        let cut = saved
            .as_mut()
            .is_some_and(|saved| saved.state.store.cut_node_key_histories());
        let mut state = saved.as_ref().map_or_else(State::default, |saved| saved.state.clone());
        state.forget();
        let machine = Machine {
            saved: Arc::new(Mutex::new(state.applied)),
            kept: Arc::new(tokio::sync::watch::Sender::new(Kept {
                upto: state.applied.map(|id| id.index),
                failed: None,
                running: false,
            })),
            state: Arc::new(Mutex::new(state)),
            file,
            changed,
            check,
            forgot: Arc::new(tokio::sync::watch::Sender::new((0, String::new()))),
        };
        if let Some(mut saved) = saved.filter(|_| cut) {
            saved.format = crate::format_of(&saved.state.store);
            machine.save(&saved).map_err(|e| e.to_string())?;
        }
        Ok(machine)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("nothing panics holding the state")
    }

    /// Replace the snapshot file, whole or not at all.
    fn save(&self, saved: &Saved) -> Result<(), Failed> {
        let failed = |e: &dyn std::fmt::Display| -> Failed {
            StorageIOError::write_snapshot(Some(saved.meta.signature()), AnyError::error(e)).into()
        };
        let bytes = serde_json::to_vec(saved).map_err(|e| failed(&e))?;
        // (Read back as a load reads it, or not saved: a snapshot nobody can read stops every install.)
        serde_json::from_slice::<Saved>(&bytes).map_err(|e| failed(&e))?;
        let mut on_disk = self.saved.lock().expect("nothing panics holding the snapshot");
        if saved.meta.last_log_id < *on_disk {
            return Ok(());
        }
        let partial = self.file.with_extension("json.partial");
        let written = (|| {
            use std::io::Write;
            let mut file = std::fs::File::create(&partial)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&partial, &self.file)?;
            // The rename too has to be on disk before Raft drops the log entries the snapshot covers.
            kith_api::sync_parent(&self.file)
        })();
        written.map_err(|e| failed(&e))?;
        *on_disk = saved.meta.last_log_id;
        self.kept.send_modify(|kept| kept.upto = on_disk.map(|id| id.index));
        Ok(())
    }

    fn load(&self) -> Result<Option<Saved>, Failed> {
        let failed =
            |e: &dyn std::fmt::Display| -> Failed { StorageIOError::read_snapshot(None, AnyError::error(e)).into() };
        match std::fs::read(&self.file) {
            Ok(bytes) => read(&bytes, &self.file).map(Some).map_err(|e| failed(&e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(failed(&e)),
        }
    }
}

fn snapshot(saved: Saved) -> Result<Snapshot<TypeConfig>, Failed> {
    let failed = |e: serde_json::Error| -> Failed { StorageIOError::read_state_machine(AnyError::error(e)).into() };
    let bytes = serde_json::to_vec(&saved.state).map_err(failed)?;
    Ok(Snapshot {
        meta: saved.meta,
        snapshot: Box::new(Cursor::new(bytes)),
    })
}

impl State {
    pub(crate) fn position(&self) -> Option<LogId<u64>> {
        self.applied
    }

    pub(crate) fn saved(self) -> Saved {
        let state = self;
        let id = state
            .applied
            .map_or("empty".to_string(), |id| format!("{}-{}", id.leader_id, id.index));
        let meta = SnapshotMeta {
            last_log_id: state.applied,
            last_membership: state.membership.clone(),
            snapshot_id: id,
        };
        Saved {
            format: crate::format_of(&state.store),
            meta,
            state,
        }
    }
}

pub(crate) fn copy_position(bytes: &[u8], file: &Path) -> Result<LogId<u64>, String> {
    let saved = read(bytes, file)?;
    if saved.state.membership != saved.meta.last_membership
        || saved.state.applied != saved.meta.last_log_id
        || saved.format != crate::format_of(&saved.state.store)
    {
        return Err("inconsistent backup snapshot".into());
    }
    saved.state.applied.ok_or_else(|| "missing snapshot index".into())
}

impl RaftSnapshotBuilder<TypeConfig> for Machine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>, Failed> {
        let saved = self.state().clone().saved();
        self.save(&saved)?;
        snapshot(saved)
    }
}

impl RaftStateMachine<TypeConfig> for Machine {
    type SnapshotBuilder = Machine;

    async fn applied_state(&mut self) -> Result<(Option<LogId<u64>>, StoredMembership<u64, BasicNode>), Failed> {
        let state = self.state();
        Ok((state.applied, state.membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<Reply>, Failed>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut replies = Vec::new();
        let mut forgot = None;
        // The keys this batch changed, for `changed`: `None` once one entry replaced the store.
        let mut moved = Some(Vec::new());
        {
            let mut state = self.state();
            for entry in entries {
                state.applied = Some(entry.log_id);
                replies.push(match entry.payload {
                    EntryPayload::Blank => Ok(crate::Done::Nothing),
                    EntryPayload::Normal(command) => {
                        let mut keys = crate::keys(&command);
                        let mut carried = crate::carried(&command);
                        // (A store brought in replaces this one: the keys this one holds are
                        // in the log's earlier entries, and count like the ones it carries.)
                        if matches!(crate::inner(&command), crate::Command::Import { .. }) {
                            carried.extend(crate::held(&state.store));
                        }
                        let reply = state.execute(entry.log_id, command, &self.check, &mut keys);
                        let keys: Option<Vec<String>> =
                            keys.map(|named| named.into_iter().chain(crate::changed(&reply)).collect());
                        match (&keys, moved.as_mut()) {
                            (Some(named), Some(all)) => all.extend(named.iter().cloned()),
                            _ => moved = None,
                        }
                        state.note(entry.log_id.index, keys);
                        // (The entry is in the log as it was sent: refused, or a revision of
                        // what it brought in cut, its wrapped key is there still.)
                        let dropped = crate::drops_a_key(&reply);
                        if let Some(key) = dropped.or_else(|| crate::left(&state.store, &carried)) {
                            forgot = Some((entry.log_id.index, key));
                        }
                        reply
                    }
                    EntryPayload::Membership(membership) => state
                        .accept_membership(entry.log_id, membership)
                        .map(|()| crate::Done::Nothing)
                        .map_err(kith_api::store::Error::Invalid),
                });
            }
            (self.changed)(moved);
        }
        if let Some(forgot) = forgot {
            self.forgot.send_replace(forgot);
        }
        Ok(replies)
    }

    async fn get_snapshot_builder(&mut self) -> Machine {
        self.clone()
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<Cursor<Vec<u8>>>, Failed> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), Failed> {
        let installed = self.install(meta, snapshot.get_ref());
        let why = match &installed {
            Err(e) => Some(e.to_string()),
            // (An older one than the file has is not written over it.)
            Ok(()) if self.kept.borrow().upto < meta.last_log_id.map(|id| id.index) => {
                Some("the file has another that ends before it".into())
            }
            Ok(()) => None,
        };
        if why.is_some() {
            self.kept.send_modify(|kept| kept.failed = why);
        }
        installed
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<Snapshot<TypeConfig>>, Failed> {
        self.load()?.map(snapshot).transpose()
    }
}

impl Machine {
    fn install(&self, meta: &SnapshotMeta<u64, BasicNode>, snapshot: &[u8]) -> Result<(), Failed> {
        let failed = |e: serde_json::Error| -> Failed {
            StorageIOError::read_snapshot(Some(meta.signature()), AnyError::error(e)).into()
        };
        let mut state: State = serde_json::from_slice(snapshot).map_err(failed)?;
        // A snapshot in a format this build does not read is refused, as opening a file is (the stamp
        // it would be saved with is derived from the store, so it is the one the store is in).
        if let Some(why) = newer_than(&state, &self.file, crate::FORMAT) {
            return Err(StorageIOError::read_snapshot(
                Some(meta.signature()),
                AnyError::error(std::io::Error::other(why)),
            )
            .into());
        }
        // (From a node on a build from before a NodeKey kept one revision.)
        state.store.cut_node_key_histories();
        // Check the file before copying any fields from its description.
        self.state()
            .authorize(meta, &mut state, &self.check)
            .map_err(|why| -> Failed {
                StorageIOError::read_snapshot(Some(meta.signature()), AnyError::error(std::io::Error::other(why)))
                    .into()
            })?;
        state.applied = meta.last_log_id;
        state.membership = meta.last_membership.clone();
        let saved = Saved {
            format: crate::format_of(&state.store),
            meta: meta.clone(),
            state,
        };
        self.save(&saved)?;
        let mut state = self.state();
        let mut next = saved.state;
        next.store.continue_changes(&state.store);
        *state = next;
        state.forget();
        (self.changed)(None);
        Ok(())
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;
    use openraft::{SnapshotMeta, StoredMembership};

    /// A snapshot holding an object `levels` deep is saved when a load reads it back, and not otherwise:
    /// at 64 it is saved and reads back; at 127 the save is refused and no snapshot file is written.
    #[test]
    fn a_snapshot_is_saved_only_when_a_load_reads_it_back() {
        for (levels, saved) in [(64usize, true), (127, false)] {
            let dir = std::env::temp_dir().join(format!("kith-snapshot-depth-{}-{levels}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let machine = Machine::open(&dir, Arc::new(|_| {}), crate::tests::any()).unwrap();
            let mut state = State::default();
            state.store.apply(crate::tests::deep(levels)).unwrap();
            let snapshot = Saved {
                format: crate::format_of(&state.store),
                meta: SnapshotMeta {
                    last_log_id: None,
                    last_membership: StoredMembership::default(),
                    snapshot_id: "depth".into(),
                },
                state,
            };
            let result = machine.save(&snapshot);
            assert_eq!(result.is_ok(), saved, "{levels} levels: save");
            assert_eq!(machine.file.exists(), saved, "{levels} levels: the file");
            if saved {
                let bytes = std::fs::read(&machine.file).unwrap();
                assert!(
                    read(&bytes, &machine.file).is_ok(),
                    "{levels} levels: the saved snapshot reads back"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
