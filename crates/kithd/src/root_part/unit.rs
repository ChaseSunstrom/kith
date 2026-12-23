//! A unit as the controller has it: the runtime's own handle where kithd is one process, and what
//! the root part said of it where that is a process of its own (`--split`), which keeps the handle.

use super::socket::{Facts, Held};
use kith_runtime::{Handle, ImageStore, Runtime};
use std::path::{Path, PathBuf};

/// A unit made. Dropping it does not stop it, as with the runtime's [`Handle`].
pub enum Made {
    Here(Box<Handle>),
    There(There),
}

/// A unit of the root part's, by its id.
pub struct There {
    pub held: Held,
    facts: Facts,
    /// It has ended, and how was taken.
    reaped: bool,
}

impl From<Handle> for Made {
    fn from(handle: Handle) -> Made {
        Made::Here(Box::new(handle))
    }
}

impl Made {
    pub fn there(held: Held, facts: Facts) -> Made {
        Made::There(There {
            held,
            facts,
            reaped: false,
        })
    }

    /// The runtime's handle, which only the process that made the unit has.
    pub fn handle(&self) -> Result<&Handle, String> {
        match self {
            Made::Here(handle) => Ok(handle),
            Made::There(there) => Err(there.not_here()),
        }
    }

    pub fn handle_mut(&mut self) -> Result<&mut Handle, String> {
        match self {
            Made::Here(handle) => Ok(handle),
            Made::There(there) => Err(there.not_here()),
        }
    }

    pub fn pid(&self) -> i32 {
        match self {
            Made::Here(handle) => handle.pid(),
            Made::There(there) => there.facts.pid,
        }
    }

    /// The first of the node's ids its user namespace maps 0 to, where it has one of its own.
    pub fn range(&self) -> Option<u32> {
        match self {
            Made::Here(handle) => handle.range(),
            Made::There(there) => there.facts.range,
        }
    }

    pub fn upper(&self) -> Option<PathBuf> {
        match self {
            Made::Here(handle) => handle.upper(),
            Made::There(there) => there.facts.upper.clone(),
        }
    }

    pub fn cgroup(&self) -> &Path {
        match self {
            Made::Here(handle) => &handle.cgroup,
            Made::There(there) => &there.facts.cgroup,
        }
    }

    pub fn note(&self) -> Option<&str> {
        match self {
            Made::Here(handle) => handle.note,
            Made::There(there) => there.facts.note.as_deref(),
        }
    }

    pub fn is_reaped(&self) -> bool {
        match self {
            Made::Here(handle) => handle.is_reaped(),
            Made::There(there) => there.reaped,
        }
    }

    /// Whether the process with this unit's pid is of this unit still, by the cgroup it is in: a pid is
    /// given again once the unit's process is gone.
    pub fn runs(&self) -> bool {
        let own = std::fs::read_to_string(format!("/proc/{}/cgroup", self.pid())).unwrap_or_default();
        let of = self.cgroup().strip_prefix("/sys/fs/cgroup").ok();
        let within =
            |path: &str| of.is_some_and(|of| Path::new(path).strip_prefix("/").is_ok_and(|path| path.starts_with(of)));
        // (An empty name would be the root of them all, which every process is in.)
        !self.is_reaped()
            && of.is_some_and(|of| !of.as_os_str().is_empty())
            && own.lines().filter_map(|line| line.strip_prefix("0::")).any(within)
    }

    /// How it ended, if it has. The root part tells of each end once (`split::Event::Ended`), and
    /// this one is of the process the unit was made with, not of one before it under its id.
    pub fn try_wait(&mut self) -> Result<Option<i32>, String> {
        match self {
            Made::Here(handle) => handle.try_wait().map_err(|e| e.to_string()),
            Made::There(there) => {
                // (One that was over when it was taken back was told with it, and is told of once.)
                let ended = crate::split::ended(&there.held.0, there.facts.pid).or(there.facts.ended.take());
                there.reaped |= ended.is_some();
                Ok(ended)
            }
        }
    }

    /// When its process started, in clock ticks since the machine did.
    pub fn started(&self) -> Option<u64> {
        match self {
            Made::Here(handle) => {
                let stat = std::fs::read_to_string(format!("/proc/{}/stat", handle.pid())).ok()?;
                crate::controller::starttime_of(&stat)
            }
            // (A serving part's /proc shows it no process but its own.)
            Made::There(there) => there.facts.started,
        }
    }

    /// What the serving part is told of it.
    pub fn facts(&self) -> Facts {
        match self {
            Made::There(there) => there.facts.clone(),
            Made::Here(handle) => Facts {
                pid: handle.pid(),
                range: handle.range(),
                upper: handle.upper(),
                cgroup: handle.cgroup.clone(),
                note: handle.note.map(String::from),
                started: self.started(),
                ended: None,
            },
        }
    }
}

impl There {
    fn not_here(&self) -> String {
        format!("the unit `{}` is the root part's: no handle of it is here", self.held.0)
    }
}

/// What makes and keeps units and images: the runtime, where this process is the one that has it.
pub struct Engine {
    pub images: ImageStore,
    pub here: Option<Runtime>,
}

impl From<Runtime> for Engine {
    fn from(runtime: Runtime) -> Engine {
        Engine {
            images: runtime.images.clone(),
            here: Some(runtime),
        }
    }
}
