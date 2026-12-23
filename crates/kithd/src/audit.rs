//! The audit log: who changed what, when, and who was refused. One JSON object a line
//! in the node's state directory, written by the node that was asked:
//! `{"at": seconds, "who": "alice", "verb": "apply", "what": ["Workload/web/site"], "ok": true}`
//! and `"error"` with the reason when `ok` is false.
//
// ponytail: each node keeps its own file, of what was asked of it. One log for the
// cluster means writing it through the store (every write twice); ship the files instead.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

/// At this size the file is moved aside (`audit.log.1`; the numbered ones before it move up).
const CAP: u64 = 4 << 20;
/// How many moved-aside files are kept: `audit.log.1` (the newest) to `audit.log.4`.
const KEPT: u32 = 4;
/// The format of an entry, written as its `"format"` (an entry with none is 1). It goes up when
/// a build writes what an earlier one would misread; a file with an entry of a newer one is
/// refused by [`Audit::open_tail`] (T-0219).
pub const FORMAT: u32 = 1;
/// Most lines one read gives.
pub const MOST: u64 = 1000;

/// Most of each thing named in an entry: a path is as long as its sender likes.
const LONGEST: usize = 200;
/// Most items of `what` one entry names: the rest are counted in `whatLeftOut`.
pub const WHAT: usize = 100;
/// Most refusals written in a minute. More are counted, and the count written with the
/// next entry: whoever is refused in a loop does not push what others did out of the log.
const REFUSALS: u32 = 60;

struct Log {
    path: PathBuf,
    /// The minute (of the clock) refusals are being counted in, how many were written
    /// in it, and how many were not written since the last entry.
    minute: u64,
    refused: u32,
    unwritten: u64,
    /// The minute a refusal of someone with no certificate was last written in.
    stranger: u64,
}

pub struct Audit(Mutex<Log>);

impl Audit {
    pub fn new(path: PathBuf) -> Audit {
        Audit(Mutex::new(Log {
            path,
            minute: 0,
            refused: 0,
            unwritten: 0,
            stranger: 0,
        }))
    }

    /// Is a refusal of someone with no certificate to be written? One a minute is:
    /// anyone at all can be refused so, and is not to fill the log or use up what is
    /// kept for the refusals of those the cluster knows.
    pub fn stranger(&self) -> bool {
        let minute = kith_api::store::now() / 60;
        let mut log = self.0.lock().expect("nothing panics holding the audit log");
        minute != std::mem::replace(&mut log.stranger, minute)
    }

    /// Write down that `who` did `verb` to `what`, or why not.
    // A log that cannot be written is said on stderr and the request goes on: a full disk
    // must not be what keeps an admin from making room.
    pub fn record(&self, who: &impl std::fmt::Display, verb: &str, what: Vec<String>, outcome: Result<(), String>) {
        self.record_checked(who, verb, what, outcome);
    }

    /// Backups may leave this machine only after their audit entry was written.
    pub fn record_checked(
        &self,
        who: &impl std::fmt::Display,
        verb: &str,
        what: Vec<String>,
        outcome: Result<(), String>,
    ) -> bool {
        let at = kith_api::store::now();
        let mut log = self.0.lock().expect("nothing panics holding the audit log");
        if outcome.is_err() {
            if log.minute != at / 60 {
                (log.minute, log.refused) = (at / 60, 0);
            }
            log.refused += 1;
            if log.refused > REFUSALS {
                log.unwritten += 1;
                return false;
            }
        }
        let short = |text: &String| match text.char_indices().nth(LONGEST) {
            Some((cut, _)) => format!("{}…", &text[..cut]),
            None => text.clone(),
        };
        let left = what.len().saturating_sub(WHAT);
        let what: Vec<String> = what.iter().take(WHAT).map(short).collect();
        let mut line = serde_json::json!({
            "format": FORMAT, "at": at, "who": who.to_string(), "verb": verb, "what": what, "ok": outcome.is_ok(),
        });
        if let Err(why) = outcome {
            line["error"] = short(&why).into();
        }
        if left > 0 {
            line["whatLeftOut"] = left.into();
        }
        if log.unwritten > 0 {
            line["refusalsNotWritten"] = std::mem::take(&mut log.unwritten).into();
        }
        let path = &log.path;
        if std::fs::metadata(path).is_ok_and(|file| file.len() >= CAP) {
            rotate(path);
        }
        if let Err(e) = append(path, &line) {
            eprintln!(
                "kithd: writing the audit log {}: {e} (the entry: {line})",
                path.display()
            );
            return false;
        }
        true
    }

    /// The last `lines` entries (at most [`MOST`]), oldest first: from the file moved
    /// aside too, when the one being written is short of them. The daemon reads through
    /// [`Audit::open_tail`] and [`TailFiles::read`]; this one-call form is for the tests.
    #[cfg(test)]
    pub fn tail(&self, lines: u64) -> std::io::Result<Vec<serde_json::Value>> {
        self.open_tail()?.read(lines)
    }

    /// The files a tail reads, opened now (see [`TailFiles`]): a tail opened, then read, shows the log as
    /// it was when it was opened, whatever `record` has done since (a rename does not move an open file).
    /// Opened under the lock, so no rotation falls between the opens.
    pub fn open_tail(&self) -> std::io::Result<TailFiles> {
        let log = self.0.lock().expect("nothing panics holding the audit log");
        let mut files = vec![open_if_there(&log.path)?];
        for n in 1..=KEPT {
            files.push(open_if_there(&numbered(&log.path, n))?);
        }
        Ok(TailFiles {
            path: log.path.clone(),
            files,
        })
    }
}

/// The files of the audit log that a tail reads: the one being written and the ones moved aside.
pub struct TailFiles {
    path: PathBuf,
    files: Vec<Option<std::fs::File>>,
}

impl TailFiles {
    /// The last `lines` entries (at most [`MOST`]), oldest first: from the files moved aside too, when
    /// the one being written is short of them. Read off the lock: `record` is not kept waiting for it.
    pub fn read(self, lines: u64) -> std::io::Result<Vec<serde_json::Value>> {
        use std::io::Read;
        let log = self.path.clone();
        let lines = lines.min(MOST);
        let read = |path: &std::path::Path,
                    file: Option<std::fs::File>,
                    lines: u64|
         -> std::io::Result<Vec<serde_json::Value>> {
            // The whole file is read: an entry can be longer than any window of it. Lines back from the
            // end are taken until `lines` entries are read, so a torn line is passed over, not counted.
            let Some(mut file) = file else {
                return Ok(Vec::new());
            };
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let mut entries: Vec<serde_json::Value> = Vec::new();
            let mut unread = 0;
            for line in text.lines().rev() {
                if entries.len() as u64 >= lines {
                    break;
                }
                match serde_json::from_str(line) {
                    Ok(entry) => entries.push(entry),
                    // (A torn line, cut short by a failed write, is said of and not read.)
                    Err(_) => unread += 1,
                }
            }
            entries.reverse();
            if unread > 0 {
                eprintln!(
                    "kithd: the audit log {}: {unread} line(s) could not be read",
                    path.display()
                );
            }
            // (Refused, not skipped: an entry this kithd cannot read is not one it may drop.)
            for entry in &entries {
                kith_store::refuse_newer_json(path, entry, FORMAT).map_err(std::io::Error::other)?;
            }
            Ok(entries)
        };
        let mut files = self.files.into_iter();
        let mut entries = read(&log, files.next().flatten(), lines)?;
        for n in 1..=KEPT {
            let missing = lines.saturating_sub(entries.len() as u64);
            if missing == 0 {
                break;
            }
            let mut older = read(&numbered(&log, n), files.next().flatten(), missing)?;
            older.append(&mut entries);
            entries = older;
        }
        Ok(entries)
    }
}

/// Appends `line` as a line of its own. A line cut short by a failed write has no newline at its
/// end: one is written first, so the entry is not joined to it (and lost with it).
fn append(path: &std::path::Path, line: &serde_json::Value) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)?;
    let mut text = String::new();
    if file.metadata()?.len() > 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0u8];
        file.read_exact(&mut last)?;
        if last[0] != b'\n' {
            text.push('\n');
        }
    }
    text += &format!("{line}\n");
    file.write_all(text.as_bytes())
}

/// `path` opened, or none when it is not there (nothing written yet, or nothing moved aside).
fn open_if_there(path: &std::path::Path) -> std::io::Result<Option<std::fs::File>> {
    match std::fs::File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The moved-aside file `n` back from `path`: `audit.log.1`, `audit.log.2`…
fn numbered(path: &std::path::Path, n: u32) -> PathBuf {
    path.with_extension(format!("log.{n}"))
}

/// Moves the full file aside: each numbered file one further back, the oldest dropped.
fn rotate(path: &std::path::Path) {
    let _ = std::fs::remove_file(numbered(path, KEPT));
    for n in (1..KEPT).rev() {
        let _ = std::fs::rename(numbered(path, n), numbered(path, n + 1));
    }
    let _ = std::fs::rename(path, numbered(path, 1));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::Caller;

    /// An entry carries the format it is written in, and a file with an entry of a newer format
    /// than this kithd reads is refused, not read as if it were its own (T-0219).
    #[test]
    fn state_file_format_audit_newer_is_refused() {
        let path = std::env::temp_dir().join(format!("kith-audit-format-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let audit = Audit::new(path.clone());
        audit.record(&Caller::Admin, "apply", vec!["Workload/default/a".into()], Ok(()));
        assert_eq!(audit.tail(10).unwrap()[0]["format"], FORMAT);
        // (A line with no number is from before: format 1, and read.)
        let mut text = std::fs::read_to_string(&path).unwrap();
        text += "{\"at\":1,\"who\":\"x\",\"verb\":\"old\",\"what\":[],\"ok\":true}\n";
        std::fs::write(&path, &text).unwrap();
        assert_eq!(audit.tail(10).unwrap().len(), 2);
        text += &format!("{{\"format\":{},\"at\":2}}\n", FORMAT + 1);
        std::fs::write(&path, text).unwrap();
        let said = audit.tail(10).unwrap_err().to_string();
        let newer = FORMAT + 1;
        assert!(
            said.contains(&format!("format {newer}")) && said.contains(&format!("up to format {FORMAT}")),
            "{said}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_entries_are_kept_in_order() {
        let path = std::env::temp_dir().join(format!("kith-audit-{}.log", std::process::id()));
        let audit = Audit::new(path.clone());
        assert!(audit.tail(10).unwrap().is_empty());
        audit.record(&Caller::Admin, "apply", vec!["Workload/default/a".into()], Ok(()));
        let refused = Err("alice may not delete Node".to_string());
        audit.record(
            &Caller::Identity("alice".into()),
            "delete",
            vec!["Node/n1".into()],
            refused,
        );
        let entries = audit.tail(10).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["who"], "local socket");
        assert_eq!(
            (&entries[1]["who"], &entries[1]["ok"]),
            (&"alice".into(), &false.into())
        );
        assert_eq!(entries[1]["error"], "alice may not delete Node");
        assert_eq!(audit.tail(1).unwrap()[0]["verb"], "delete");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);

        // Refused in a loop: sixty a minute are written, the rest counted with the next entry.
        // (The two above were in this minute or the one before: either way most of 100 are not written.)
        let long = "x".repeat(5000);
        for _ in 0..100 {
            audit.record(
                &Caller::Identity("mallory".into()),
                "GET",
                vec![long.clone()],
                Err("no".into()),
            );
        }
        audit.record(&Caller::Admin, "apply", vec!["Workload/default/b".into()], Ok(()));
        let entries = audit.tail(1000).unwrap();
        assert!(entries.len() <= 2 + 60 + 1, "{}", entries.len());
        let last = entries.last().unwrap();
        assert_eq!(last["what"][0], "Workload/default/b");
        assert!(last["refusalsNotWritten"].as_u64().unwrap() >= 39);
        assert!(entries[2]["what"][0].as_str().unwrap().chars().count() <= 201);

        // What was moved aside is still read.
        std::fs::rename(&path, path.with_extension("log.1")).unwrap();
        audit.record(&Caller::Admin, "delete", vec!["Workload/default/b".into()], Ok(()));
        let entries = audit.tail(3).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(
            (&entries[1]["verb"], &entries[2]["verb"]),
            (&"apply".into(), &"delete".into())
        );
        std::fs::remove_file(path.with_extension("log.1")).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    /// A tail that is opened and read later shows the log as it was when opened: a rotation between the
    /// two (the file renamed aside, a new one begun) does not repeat or drop an entry.
    #[test]
    fn audit_an_opened_tail_is_read_as_it_was_opened() {
        let path = std::env::temp_dir().join(format!("kith-audit-opened-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("log.1"));
        let audit = Audit::new(path.clone());
        let entry = |verb: &str| {
            format!(
                "{}\n",
                serde_json::json!({"at": 1, "who": "x", "verb": verb, "what": [], "ok": true})
            )
        };
        std::fs::write(&path, format!("{}{}", entry("a"), entry("b"))).unwrap();
        let files = audit.open_tail().unwrap();
        std::fs::rename(&path, path.with_extension("log.1")).unwrap();
        std::fs::write(&path, entry("c")).unwrap();
        let verbs: Vec<String> = files
            .read(10)
            .unwrap()
            .iter()
            .map(|e| e["verb"].as_str().unwrap().to_string())
            .collect();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("log.1"));
        assert_eq!(verbs, ["a", "b"]);
    }

    /// A torn line in the last lines is passed over, and the entries before it are still read: the
    /// window is entries, not raw lines.
    #[test]
    fn audit_tail_passes_over_a_torn_line_in_its_window() {
        let path = std::env::temp_dir().join(format!("kith-audit-window-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let audit = Audit::new(path.clone());
        let entry = |verb: &str| {
            format!(
                "{}\n",
                serde_json::json!({"at": 1, "who": "x", "verb": verb, "what": [], "ok": true})
            )
        };
        std::fs::write(
            &path,
            format!(
                "{}{}{{\"at\":1,\"verb\":\"torn\"\n{}",
                entry("a"),
                entry("b"),
                entry("c")
            ),
        )
        .unwrap();
        let verbs: Vec<String> = audit
            .tail(3)
            .unwrap()
            .iter()
            .map(|e| e["verb"].as_str().unwrap().to_string())
            .collect();
        let _ = std::fs::remove_file(&path);
        assert_eq!(verbs, ["a", "b", "c"]);
    }

    /// An entry an older kithd wrote with thousands of names is longer than the reader's window
    /// once it is the one before the newest: the newest must still be the last one read.
    #[test]
    fn audit_tail_after_a_long_entry_still_ends_with_the_newest() {
        let path = std::env::temp_dir().join(format!("kith-audit-long-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let audit = Audit::new(path.clone());
        let what: Vec<String> = (0..5000)
            .map(|n| format!("ConfigMap/default/{n:05}-{}", "x".repeat(60)))
            .collect();
        let old = serde_json::json!({"format": FORMAT, "at": 1, "who": "x", "verb": "apply", "what": what, "ok": true});
        std::fs::write(&path, format!("{old}\n")).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 256 << 10);
        audit.record(&Caller::Admin, "apply", vec!["Workload/default/small".into()], Ok(()));
        let entries = audit.tail(10).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1]["what"][0], "Workload/default/small");
        let _ = std::fs::remove_file(&path);
    }

    /// An entry names at most [`WHAT`] things; the rest are counted, not written.
    #[test]
    fn audit_record_caps_the_names_it_writes_and_counts_the_rest() {
        let path = std::env::temp_dir().join(format!("kith-audit-cap-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let audit = Audit::new(path.clone());
        let what: Vec<String> = (0..5000).map(|n| format!("Pod/default/p{n}")).collect();
        audit.record(&Caller::Admin, "apply", what, Ok(()));
        let entry = &audit.tail(1).unwrap()[0];
        assert_eq!(entry["what"].as_array().unwrap().len(), WHAT);
        assert_eq!(entry["whatLeftOut"], 5000 - WHAT as u64);
        let _ = std::fs::remove_file(&path);
    }

    /// A write cut short leaves a line with no newline: the next entry must not be joined to it.
    #[test]
    fn audit_an_entry_after_a_torn_line_is_not_swallowed() {
        let path = std::env::temp_dir().join(format!("kith-audit-torn-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let audit = Audit::new(path.clone());
        std::fs::write(&path, "{\"format\":1,\"at\":1,\"who\":\"x\",\"ver").unwrap();
        audit.record(&Caller::Admin, "apply", vec!["Workload/default/a".into()], Ok(()));
        let entries = audit.tail(10).unwrap();
        assert_eq!(
            entries.last().map(|e| e["verb"].clone()),
            Some("apply".into()),
            "{entries:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_files_are_numbered_and_read_back() {
        let path = std::env::temp_dir().join(format!("kith-audit-numbered-{}.log", std::process::id()));
        let audit = Audit::new(path.clone());
        // Each round fills the file past the cap with a line that is no entry, then writes
        // two entries after it (the reader looks at the last megabyte only), then records a
        // third: that one starts the next file, and the full one moves aside.
        let write = |text: String| {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&path)
                .unwrap();
            file.write_all(text.as_bytes()).unwrap();
        };
        let entry = |verb: &str| {
            format!(
                "{}\n",
                serde_json::json!({"at": 1, "who": "local socket", "verb": verb, "what": [], "ok": true})
            )
        };
        for round in 1..=6 {
            write(format!("{}\n", " ".repeat(CAP as usize)));
            write(entry(&format!("a{round}")));
            write(entry(&format!("b{round}")));
            audit.record(&Caller::Admin, &format!("t{round}"), vec![], Ok(()));
        }

        // Four moved-aside files are kept (the newest is `.1`); the fifth back is gone.
        let holds = |n: u32, verb: &str| {
            let text = std::fs::read_to_string(numbered(&path, n)).unwrap_or_default();
            text.contains(&format!("\"verb\":\"{verb}\""))
        };
        assert!(holds(1, "a6") && holds(1, "b6") && holds(2, "a5") && holds(3, "a4") && holds(4, "a3"));
        assert!(!holds(4, "a2") && !numbered(&path, 5).exists());
        assert!(std::fs::read_to_string(&path).unwrap().contains("\"verb\":\"t6\""));

        // Read back across the moved-aside files, oldest first.
        for (n, verb) in [(3, "old"), (2, "mid"), (1, "new")] {
            std::fs::write(numbered(&path, n), entry(verb)).unwrap();
        }
        std::fs::write(&path, entry("now")).unwrap();
        let verbs: Vec<String> = audit
            .tail(10)
            .unwrap()
            .iter()
            .map(|e| e["verb"].as_str().unwrap().to_string())
            .collect();
        // The last ten lines of all the files: the seven entries there are, the oldest of them
        // from the file moved aside furthest. (The reader used to stop at the last megabyte of
        // each file, and so dropped `t2`, `a3` and `b3`, which are in the last ten.)
        assert_eq!(verbs, ["t2", "a3", "b3", "old", "mid", "new", "now"]);

        std::fs::remove_file(&path).unwrap();
        for n in 1..=4 {
            let _ = std::fs::remove_file(numbered(&path, n));
        }
    }
}
