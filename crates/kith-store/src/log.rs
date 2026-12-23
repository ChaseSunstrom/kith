//! The Raft log, the vote and the committed index, in one redb file.

use crate::TypeConfig;
use openraft::storage::{LogFlushed, LogState, RaftLogStorage};
use openraft::{AnyError, Entry, LogId, OptionalSend, RaftLogReader, StorageError, StorageIOError, Vote};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::cmp::Ordering;
use std::fmt::Debug;
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

/// Entries by index, as JSON.
const LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("log");
/// `vote`, `committed` and `purged`, as JSON.
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

type Failed = StorageError<u64>;

/// A missing prefix calls for negotiation. A backed-up state machine
/// needs time instead. An unequal retained record needs Raft's conflict
/// handling and may only be discarded above the committed index.
#[derive(Debug)]
pub enum PreviewError {
    Rejected(String),
    Backlog,
    Different(LogId<u64>),
}

impl From<String> for PreviewError {
    fn from(why: String) -> Self {
        Self::Rejected(why)
    }
}

impl std::fmt::Display for PreviewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(why) => f.write_str(why),
            Self::Backlog => f.write_str("waiting for the local store to apply the retained prefix"),
            Self::Different(id) => write!(f, "entry {} differs from its retained log ID", id.index),
        }
    }
}

fn reading(e: impl std::fmt::Display) -> Failed {
    StorageIOError::read_logs(AnyError::error(e)).into()
}

fn writing(e: impl std::fmt::Display) -> Failed {
    StorageIOError::write_logs(AnyError::error(e)).into()
}

#[derive(Clone)]
pub struct Log {
    db: Arc<Database>,
    /// The first entry the snapshot file does not cover, where there is one ([`Log::until_saved`]).
    saved: Option<Arc<AtomicU64>>,
    /// Up to where entries are to be dropped once that covers them.
    owed: Arc<Mutex<Option<LogId<u64>>>>,
}

/// Two entries that are not in one log: the one a message names, and one that is committed in this.
pub struct Contradiction {
    pub theirs: LogId<u64>,
    pub ours: LogId<u64>,
}

/// May `id` be another than what a log with `committed` in it has? (One ahead of it, and in order, is not known yet.)
fn doubtful(id: &LogId<u64>, committed: &LogId<u64>) -> bool {
    id != committed && (id.index <= committed.index || apart(id, committed))
}

/// Can no log hold both? (See [`Log::contradicts`].)
fn apart(a: &LogId<u64>, b: &LogId<u64>) -> bool {
    let leaders = a.leader_id.cmp(&b.leader_id);
    match a.index.cmp(&b.index) {
        Ordering::Equal => leaders != Ordering::Equal,
        places => leaders == places.reverse(),
    }
}

impl Log {
    pub fn open(path: &Path) -> Result<Log, String> {
        let failed = |e: &dyn std::fmt::Display| format!("opening {}: {e}", path.display());
        let db = Database::create(path).map_err(|e| match e {
            redb::DatabaseError::DatabaseAlreadyOpen => format!("{} is in use by another kithd", path.display()),
            e => failed(&e),
        })?;
        fn text(e: impl std::fmt::Display) -> String {
            e.to_string()
        }
        // Reading a table that was never written is an error: make both now, and say
        // which format this is. A file with no number is from before they were numbered.
        let stamped = (|| {
            let txn = db.begin_write().map_err(text)?;
            let format = {
                let mut meta = txn.open_table(META).map_err(text)?;
                let old = meta.get("format").map_err(text)?;
                let old = old.map(|value| serde_json::from_slice::<u32>(value.value()));
                let format = old.transpose().map_err(text)?.unwrap_or(1);
                if format > crate::FORMAT {
                    // Nothing is committed: a newer file is left as it was.
                    return Ok(format);
                }
                // (Its number stays: the file is the newer format only once it holds what
                // an older build would not read, and `put` says so then.)
                meta.insert("format", format.to_string().as_bytes()).map_err(text)?;
                format
            };
            txn.open_table(LOG).map_err(text)?;
            txn.commit().map_err(text)?;
            Ok(format)
        })();
        crate::known(stamped.map_err(|e: String| failed(&e))?, path)?;
        Ok(Log {
            db: Arc::new(db),
            saved: None,
            owed: Arc::default(),
        })
    }

    fn meta<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, Failed> {
        let txn = self.db.begin_read().map_err(reading)?;
        let table = txn.open_table(META).map_err(reading)?;
        let Some(value) = table.get(key).map_err(reading)? else {
            return Ok(None);
        };
        serde_json::from_slice(value.value()).map(Some).map_err(reading)
    }

    /// One durable transaction.
    fn write(&self, change: impl FnOnce(&redb::WriteTransaction) -> Result<(), Failed>) -> Result<(), Failed> {
        let txn = self.db.begin_write().map_err(writing)?;
        change(&txn)?;
        txn.commit().map_err(writing)
    }

    /// Raft retains entries at matching log IDs, including their payloads.
    /// Compare the overlap before admission, stopping at the first ID Raft
    /// will replace. A normal append reads only the first missing key.
    pub(crate) fn check_overlap(&self, entries: &[Entry<TypeConfig>]) -> Result<(), PreviewError> {
        if entries.is_empty() {
            return Ok(());
        }
        let read = |e: &dyn std::fmt::Display| format!("reading the retained log: {e}");
        self.pay().map_err(|e| read(&e))?;
        let txn = self.db.begin_read().map_err(|e| read(&e))?;
        let table = txn.open_table(LOG).map_err(|e| read(&e))?;
        for entry in entries {
            let Some(value) = table.get(entry.log_id.index).map_err(|e| read(&e))? else {
                break;
            };
            let held: Entry<TypeConfig> = serde_json::from_slice(value.value()).map_err(|e| read(&e))?;
            if held.log_id != entry.log_id {
                break;
            }
            // Normalize defaults on older records through the same reader.
            let bytes = |e: &Entry<TypeConfig>| serde_json::to_vec(e).map_err(|e| read(&e));
            if bytes(&held)? != bytes(entry)? {
                let committed = self
                    .meta::<Option<LogId<u64>>>("committed")
                    .map_err(|e| read(&e))?
                    .flatten();
                if committed.is_some_and(|id| id.index >= entry.log_id.index) {
                    return Err(PreviewError::Rejected(format!(
                        "entry {} differs from the committed log",
                        entry.log_id.index
                    )));
                }
                return Err(PreviewError::Different(entry.log_id));
            }
        }
        Ok(())
    }

    /// One of `ids` that is in no log with `committed` in it: there is one entry at each place, and none is of an
    /// earlier leader than the one before it. So one ahead of `committed` can be told too, and one purged into the
    /// snapshot where its leader is later than the last purged one's. None where this log cannot tell: a purged
    /// entry is not known by its id any more. (`committed` itself is in memory: a quiet heartbeat reads nothing.)
    ///
    /// What this log holds is asked first, and that very entry is let through: one that was taken with a later
    /// term than its leader's, before that was refused, is out of order with all that came after it.
    pub fn contradicts(
        &self,
        committed: LogId<u64>,
        ids: impl IntoIterator<Item = LogId<u64>>,
    ) -> Result<Option<Contradiction>, String> {
        let read = |e: &dyn std::fmt::Display| format!("reading the committed log: {e}");
        let ids: Vec<_> = ids.into_iter().filter(|id| doubtful(id, &committed)).collect();
        if ids.is_empty() {
            return Ok(None);
        }
        let owed = self.pay().map_err(|e| read(&e))?;
        // (In one transaction: a purge between the two would hide a place.)
        let txn = self.db.begin_read().map_err(|e| read(&e))?;
        let (log, meta) = (txn.open_table(LOG), txn.open_table(META));
        let (log, meta) = (log.map_err(|e| read(&e))?, meta.map_err(|e| read(&e))?);
        let purged = meta.get("purged").map_err(|e| read(&e))?;
        let purged = purged.map(|id| serde_json::from_slice::<LogId<u64>>(id.value()));
        let purged = owed.or(purged.transpose().map_err(|e| read(&e))?);
        for id in ids {
            let entry = log.get(id.index).map_err(|e| read(&e))?;
            let entry = entry.map(|entry| serde_json::from_slice::<Entry<TypeConfig>>(entry.value()));
            let held = entry.transpose().map_err(|e| read(&e))?.map(|entry| entry.log_id);
            let held = held.filter(|held| owed.is_none_or(|owed| held.index > owed.index));
            let ours = Log::against(id, committed, held, purged);
            if let Some(ours) = ours {
                return Ok(Some(Contradiction { theirs: id, ours }));
            }
        }
        Ok(None)
    }

    /// [`Log::contradicts`] for one: what is against `id` in a log that has `held` at its place, and ends its purged
    /// part with `purged`.
    pub fn against(
        id: LogId<u64>,
        committed: LogId<u64>,
        held: Option<LogId<u64>>,
        purged: Option<LogId<u64>>,
    ) -> Option<LogId<u64>> {
        if held == Some(id) || !doubtful(&id, &committed) {
            return None;
        }
        // (What is held ahead of `committed` is not committed: it says nothing against `id`.)
        let held = held.filter(|held| held.index <= committed.index).or(purged);
        let mut ours = [held, Some(committed)].into_iter().flatten();
        ours.find(|ours| apart(&id, ours))
    }

    /// Does this log hold the entry `id`, or end its purged part with it? (A log that cannot be read holds none.)
    pub fn holds(&self, id: &LogId<u64>) -> bool {
        let held = || -> Option<bool> {
            if let Some(owed) = self.pay().ok()?.filter(|owed| id.index <= owed.index) {
                return Some(owed == *id);
            }
            let txn = self.db.begin_read().ok()?;
            let table = txn.open_table(LOG).ok()?;
            let entry = table.get(id.index).ok()??;
            let entry: Entry<TypeConfig> = serde_json::from_slice(entry.value()).ok()?;
            Some(entry.log_id == *id)
        };
        held().unwrap_or(false) || self.meta::<LogId<u64>>("purged").ok().flatten().as_ref() == Some(id)
    }

    /// Read a single consistent prefix. A different term or a short log means
    /// Raft must negotiate the preceding entry before we can judge this batch.
    pub(crate) fn prefix(
        &self,
        first: u64,
        last: LogId<u64>,
        mut visit: impl FnMut(Entry<TypeConfig>) -> Result<(), String>,
    ) -> Result<bool, PreviewError> {
        let read = |e: &dyn std::fmt::Display| format!("reading the membership prefix: {e}");
        self.pay().map_err(|e| read(&e))?;
        let txn = self.db.begin_read().map_err(|e| read(&e))?;
        let table = txn.open_table(LOG).map_err(|e| read(&e))?;
        let Some(end) = table.get(last.index).map_err(|e| read(&e))? else {
            return Ok(false);
        };
        let end: Entry<TypeConfig> = serde_json::from_slice(end.value()).map_err(|e| read(&e))?;
        if end.log_id != last {
            return Ok(false);
        }
        // Backpressure while apply drains a very long queue. Heartbeats
        // still advance the commit point so the next attempt can proceed.
        if last.index - first >= 65_536 {
            return Err(PreviewError::Backlog);
        }
        // Bound temporary space to one entry in addition to the final one.
        let mut wanted = first;
        for item in table.range(first..last.index).map_err(|e| read(&e))? {
            let (index, value) = item.map_err(|e| read(&e))?;
            if index.value() != wanted {
                return Ok(false);
            }
            let entry = serde_json::from_slice(value.value()).map_err(|e| read(&e))?;
            visit(entry)?;
            wanted += 1;
        }
        if wanted != last.index {
            return Ok(false);
        }
        visit(end)?;
        Ok(true)
    }

    /// Write `entries`, durably.
    pub(crate) fn put(&self, entries: impl IntoIterator<Item = Entry<TypeConfig>>) -> Result<(), Failed> {
        self.write(|txn| {
            let mut table = txn.open_table(LOG).map_err(writing)?;
            for entry in entries {
                // (With the entry, or not at all: a build from before cannot read the entry,
                // and is told the format, not a line of JSON. Never lowered: a Mark after
                // the store is in format 3 leaves the file in format 3. Only the marks raise it:
                // a signed entry before MarkSigned is refused at apply, and the store stays in
                // format 2, T-0779.)
                let format = match &entry.payload {
                    // A signed Register also needs the new reader for the inner command.
                    openraft::EntryPayload::Normal(command) if crate::came_in(command) >= crate::REGISTRATION => {
                        crate::came_in(command)
                    }
                    openraft::EntryPayload::Normal(crate::Command::Mark) => 2,
                    openraft::EntryPayload::Normal(crate::Command::MarkSigned) => 3,
                    openraft::EntryPayload::Normal(crate::Command::MarkChecked) => 4,
                    openraft::EntryPayload::Normal(crate::Command::MarkTimed) => 5,
                    openraft::EntryPayload::Normal(crate::Command::MarkGuarded) => 6,
                    openraft::EntryPayload::Normal(crate::Command::MarkWitnessed) => crate::WITNESSED,
                    // (A command of format 6 raises the file too: a file that holds it is read by no build below 6.)
                    openraft::EntryPayload::Normal(crate::Command::DeleteVolume { .. }) => 6,
                    openraft::EntryPayload::Normal(
                        crate::Command::MarkHooks | crate::Command::Install { .. } | crate::Command::DeleteNow { .. },
                    ) => crate::HOOKS_FORMAT,
                    _ => 0,
                };
                if format > 1 {
                    let mut meta = txn.open_table(META).map_err(writing)?;
                    let old = meta.get("format").map_err(writing)?;
                    let old = old.and_then(|value| serde_json::from_slice::<u32>(value.value()).ok());
                    if old.is_none_or(|old| old < format) {
                        meta.insert("format", format.to_string().as_bytes()).map_err(writing)?;
                    }
                }
                let value = serde_json::to_vec(&entry).map_err(writing)?;
                // (Read back as a replica reads it, or not written: an entry no one can read is a
                // storage error for every reader after, so it is refused here, whole.)
                serde_json::from_slice::<Entry<TypeConfig>>(&value).map_err(writing)?;
                table.insert(entry.log_id.index, value.as_slice()).map_err(writing)?;
            }
            Ok(())
        })
    }

    fn set_meta(&self, key: &str, value: &impl Serialize) -> Result<(), Failed> {
        let value = serde_json::to_vec(value).map_err(writing)?;
        self.write(|txn| {
            let mut table = txn.open_table(META).map_err(writing)?;
            table.insert(key, value.as_slice()).map_err(writing)?;
            Ok(())
        })
    }
}

impl RaftLogReader<TypeConfig> for Log {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, Failed> {
        let txn = self.db.begin_read().map_err(reading)?;
        let table = txn.open_table(LOG).map_err(reading)?;
        let mut entries = Vec::new();
        for item in table.range(range).map_err(reading)? {
            let (_, value) = item.map_err(reading)?;
            entries.push(serde_json::from_slice(value.value()).map_err(reading)?);
        }
        Ok(entries)
    }
}

impl RaftLogStorage<TypeConfig> for Log {
    type LogReader = Log;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, Failed> {
        self.pay()?;
        let last_purged_log_id: Option<LogId<u64>> = self.meta("purged")?;
        let txn = self.db.begin_read().map_err(reading)?;
        let table = txn.open_table(LOG).map_err(reading)?;
        let last = match table.last().map_err(reading)? {
            Some((_, value)) => {
                let entry: Entry<TypeConfig> = serde_json::from_slice(value.value()).map_err(reading)?;
                Some(entry.log_id)
            }
            None => last_purged_log_id,
        };
        Ok(LogState {
            last_purged_log_id,
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Log {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), Failed> {
        self.set_meta("vote", vote)
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, Failed> {
        self.meta("vote")
    }

    async fn save_committed(&mut self, committed: Option<LogId<u64>>) -> Result<(), Failed> {
        self.settled()?;
        self.set_meta("committed", &committed)
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, Failed> {
        Ok(self.meta::<Option<LogId<u64>>>("committed")?.flatten())
    }

    async fn append<I>(&mut self, entries: I, callback: LogFlushed<TypeConfig>) -> Result<(), Failed>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        self.settled()?;
        self.put(entries)?;
        // The commit in there is the flush.
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), Failed> {
        self.settled()?;
        self.write(|txn| {
            let mut table = txn.open_table(LOG).map_err(writing)?;
            table.retain_in(log_id.index.., |_, _| false).map_err(writing)
        })
    }

    /// openraft asks for this as soon as it has begun to install a snapshot. A node that stopped before that was
    /// saved had neither the snapshot nor the entries, and never started again. So what the file does not cover yet
    /// is owed, and dropped with the next write to the log, or by who reads it. (Not waited for: openraft's one
    /// loop asks this, and hears no leader until it has the answer. It writes nothing before the install is done.)
    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), Failed> {
        self.settled()?;
        *self.owed.lock().expect("nothing panics holding what is owed") = Some(log_id);
        self.pay().map(|_| ())
    }
}

impl Log {
    /// From now on no entry is dropped before `machine` has saved a snapshot that covers it.
    pub fn until_saved(&mut self, machine: &crate::Machine) {
        self.saved = Some(machine.reaches.clone());
    }

    /// Drops what is owed, if it is covered by now; else up to where it still is. (Those entries are there no more
    /// for who reads the log: a snapshot has taken their place, and they may be of another leader.)
    fn pay(&self) -> Result<Option<LogId<u64>>, Failed> {
        let mut owed = self.owed.lock().expect("nothing panics holding what is owed");
        if let Some(upto) = *owed {
            if self
                .saved
                .as_ref()
                .is_some_and(|saved| saved.load(SeqCst) <= upto.index)
            {
                return Ok(Some(upto));
            }
            self.drop_upto(upto)?;
            *owed = None;
        }
        Ok(None)
    }

    /// Before a write: with entries still owed, it would come after a gap, and a gap is not started from.
    fn settled(&self) -> Result<(), Failed> {
        match self.pay()? {
            Some(upto) => Err(writing(format!(
                "the snapshot that covers the log up to {upto} is not saved"
            ))),
            None => Ok(()),
        }
    }

    /// The last entry that was dropped.
    pub(crate) fn last_purged(&self) -> Result<Option<LogId<u64>>, Failed> {
        self.meta("purged")
    }

    pub(crate) fn drop_upto(&self, log_id: LogId<u64>) -> Result<(), Failed> {
        let purged = serde_json::to_vec(&log_id).map_err(writing)?;
        self.write(|txn| {
            // In one transaction: a crash never leaves entries gone that `purged` does not cover.
            let mut meta = txn.open_table(META).map_err(writing)?;
            meta.insert("purged", purged.as_slice()).map_err(writing)?;
            let mut table = txn.open_table(LOG).map_err(writing)?;
            table.retain_in(..=log_id.index, |_, _| false).map_err(writing)
        })
    }
}

impl Log {
    /// Read the high-water mark and the records it covers in one transaction.
    /// The state machine may have advanced since its clone. Compaction past
    /// that clone or a missing entry means the caller needs a new cut.
    pub(crate) fn committed_suffix(
        &self,
        applied: LogId<u64>,
        mut append: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<u64, String> {
        let bad = "committed log unavailable or changed during backup";
        let txn = self.db.begin_read().map_err(|_| bad)?;
        let meta = txn.open_table(META).map_err(|_| bad)?;
        let id = |key: &str| -> Result<Option<LogId<u64>>, String> {
            match meta.get(key).map_err(|_| bad)? {
                Some(raw) => serde_json::from_slice(raw.value()).map_err(|_| bad.into()),
                None => Ok(None),
            }
        };
        let end = id("committed")?.ok_or(bad)?;
        if end.index < applied.index || end.index - applied.index > crate::backup::MAX_TAIL {
            return Err(bad.into());
        }
        let table = txn.open_table(LOG).map_err(|_| bad)?;
        let entry = |index| -> Result<_, String> {
            let bytes = table.get(index).map_err(|_| bad)?.ok_or(bad)?;
            let record: Entry<TypeConfig> = serde_json::from_slice(bytes.value()).map_err(|_| bad)?;
            if record.log_id.index != index {
                return Err(bad.into());
            }
            Ok((record.log_id, bytes))
        };
        if id("purged")? != Some(applied) && entry(applied.index)?.0 != applied {
            return Err(bad.into());
        }
        append(&serde_json::to_vec(&end).map_err(|_| bad)?)?;
        let mut last = applied;
        while last.index < end.index {
            let (next, bytes) = entry(last.index + 1)?;
            if next.leader_id < last.leader_id {
                return Err(bad.into());
            }
            append(bytes.value())?;
            last = next;
        }
        if last != end {
            return Err(bad.into());
        }
        Ok(end.index)
    }
}
