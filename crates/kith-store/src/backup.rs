//! One applied snapshot, committed position and contiguous log tail. Each
//! line is its normal on-disk JSON, without another layer of JSON nesting.
//! Nothing writes to the source database or changes its compaction point.

use crate::{Check, Log, Machine, State, TypeConfig};
use openraft::storage::{RaftLogReader, RaftLogStorage, RaftStateMachine};
use openraft::{Entry, LogId, RaftSnapshotBuilder};
use std::{io::Write, path::Path, sync::Arc};

pub(crate) const MAX_TAIL: u64 = 65_536;

/// Fixed categories only. A serialization error must never expose store data.
#[derive(Debug, PartialEq, Eq)]
pub enum BackupError {
    TooLarge,
    Unavailable,
}

struct Limited<'a> {
    bytes: &'a mut Vec<u8>,
    limit: usize,
    overflow: bool,
}

impl Write for Limited<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.limit.saturating_sub(self.bytes.len()) {
            self.overflow = true;
            return Err(std::io::Error::other("store backup too large"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl State {
    pub fn has_voter(&self, voter: u64) -> bool {
        self.membership.membership().voter_ids().any(|id| id == voter)
    }
}

impl Log {
    /// Append a bounded copy of this voter's committed store. Discard the
    /// buffer on error. The caller clones the state under the admission lock.
    pub fn backup(&self, state: State, voter: u64, bytes: &mut Vec<u8>, limit: usize) -> Result<u64, BackupError> {
        let applied = state.position().ok_or(BackupError::Unavailable)?;
        if !state.has_voter(voter) {
            return Err(BackupError::Unavailable);
        }
        let mut out = Limited {
            bytes,
            limit,
            overflow: false,
        };
        // Preserve the size error whether the snapshot or a log record hit the cap.
        serde_json::to_writer(&mut out, &state.saved())
            .map_err(|_| String::from("cannot encode snapshot"))
            .and_then(|()| {
                self.committed_suffix(applied, |line| {
                    out.write_all(b"\n")
                        .and_then(|()| out.write_all(line))
                        .map_err(|e| e.to_string())
                })
            })
            .map_err(|_| {
                if out.overflow {
                    BackupError::TooLarge
                } else {
                    BackupError::Unavailable
                }
            })
    }
}

/// Only counts and positions are safe to report to the terminal.
pub struct CopySummary {
    pub format: u32,
    pub index: u64,
    pub resources: usize,
    pub voters: usize,
}

/// Restore a trusted, authenticated copy into an empty private scratch
/// directory. There is no vote or node identity and no Raft server.
pub async fn verify_copy(bytes: &[u8], voter: u64, dir: &Path, check: Check) -> Result<CopySummary, String> {
    let bad = "invalid store backup";
    let io = "could not restore the store in the scratch directory";
    if std::fs::read_dir(dir).map_err(|_| io)?.next().is_some() {
        return Err(io.into());
    }
    let mut lines = bytes.split(|b| *b == b'\n');
    let snapshot = lines.next().ok_or(bad)?;
    let file = dir.join("snapshot.json");
    let first = crate::machine::copy_position(snapshot, &file).map_err(|_| bad)?;
    let end: LogId<u64> = serde_json::from_slice(lines.next().ok_or(bad)?).map_err(|_| bad)?;
    if end.index < first.index || end.index - first.index > MAX_TAIL {
        return Err(bad.into());
    }
    let mut last = first;
    let mut entries = Vec::new();
    for line in lines {
        let entry: Entry<TypeConfig> = serde_json::from_slice(line).map_err(|_| bad)?;
        if last.index >= end.index || entry.log_id.index != last.index + 1 || entry.log_id.leader_id < last.leader_id {
            return Err(bad.into());
        }
        last = entry.log_id;
        entries.push(entry);
    }
    if last != end {
        return Err(bad.into());
    }
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(file)
        .and_then(|mut f| f.write_all(snapshot))
        .map_err(|_| io)?;
    let open = || Machine::open(dir, Arc::new(|_| {}), check.clone()).map_err(|_| bad);
    let mut machine = open()?;
    let path = dir.join("log.redb");
    {
        let mut log = Log::open(&path).map_err(|_| io)?;
        log.purge(first).await.map_err(|_| io)?;
        log.put(entries).map_err(|_| io)?;
        log.save_committed(Some(end)).await.map_err(|_| io)?;
    }
    let mut log = Log::open(&path).map_err(|_| io)?;
    if log.read_committed().await.map_err(|_| io)? != Some(end) {
        return Err(bad.into());
    }
    if first != end {
        let tail = log
            .try_get_log_entries(first.index + 1..=end.index)
            .await
            .map_err(|_| io)?;
        machine.apply(tail).await.map_err(|_| bad)?;
    }
    let (at, members) = machine.applied_state().await.map_err(|_| bad)?;
    if at != Some(end) || !members.membership().voter_ids().any(|id| id == voter) {
        return Err(bad.into());
    }
    machine.build_snapshot().await.map_err(|_| io)?;
    let mut again = open()?;
    if again.applied_state().await.map_err(|_| bad)? != (at, members.clone()) {
        return Err(bad.into());
    }
    let before = machine.state.lock().unwrap();
    let after = again.state.lock().unwrap();
    if before.store != after.store {
        return Err(bad.into());
    }
    Ok(CopySummary {
        format: crate::format_of(&after.store),
        index: end.index,
        resources: after.store.list(None).count(),
        voters: members.membership().voter_ids().count(),
    })
}
