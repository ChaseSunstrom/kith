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

    /// How it ended, if it has. The root part tells of each end once (`split::Event::Ended`), and
    /// this one is of the process the unit was made with, not of one before it under its id.
    pub fn try_wait(&mut self) -> Result<Option<i32>, String> {
        match self {
            Made::Here(handle) => handle.try_wait().map_err(|e| e.to_string()),
            Made::There(there) => {
                let ended = crate::split::ended(&there.held.0, there.facts.pid);
                there.reaped |= ended.is_some();
                Ok(ended)
            }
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
