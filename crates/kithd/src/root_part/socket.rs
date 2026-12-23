//! The root part over a socket pair (docs/adr-privilege.md, "The transport"): [`Socket`] is the
//! serving part's end, a [`Root`] that sends each call as one message (JSON, at most
//! [`MAX_REQUEST`], with the files that go beside it as descriptors), and [`serve`] is the root
//! part's, which reads each message, does it with a [`Direct`] (so [`check`] and the Book are the
//! same as in one process) and answers.
//!
//! The root part's end is made for a peer it does not trust: one reader thread takes each message
//! whole (or refuses it, and the descriptors that came with it are closed), a queue of
//! [`Limits::queue`] holds what the one worker has not done yet (a request that finds it full is
//! told so at once), a request that waited past [`Limits::wait`] is refused unread by the worker,
//! a reply that the peer does not take within [`Limits::reply`] closes the socket, and so do
//! [`Limits::bad`] messages in a row that are not requests.
//!
//! A serving part that is a process has three of these ([`Lane`]), so that an image being unpacked
//! holds back neither a kill nor a connection: each has a reader, a worker and a call in flight of
//! its own, and the units made are held by all three together ([`Units`]). To such a peer the root
//! part gives no descriptor of a directory and takes none ([`Limits::confined`]): one leads out of
//! the mount namespace the peer is confined to.
//
// ponytail: one worker a lane. A pool of them is for when that is measured to matter (T-0812).

use super::*;
use crate::update::system::Ask as System;
use kith_dm_sys::{MOST_FDS, recv_fds, send_fds};
use std::io::ErrorKind;
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixDatagram;
use std::sync::OnceLock;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

/// How long the serving part waits for the root part's answer to one call (an unpack: ten times).
pub const DEADLINE: Duration = Duration::from_secs(30);

/// A call that was not sent: the one before it took all of its time, or nearly.
const BUSY: &str = "the root part's call in flight did not end in time";
const UNSENT: &str = "the root part's call in flight ended too late to send this one";
/// A call whose answer was not waited for longer: it may be done all the same.
const UNANSWERED: &str = "the root part did not answer in time";
/// A call that the root part has not begun.
const FULL: &str = "the root part is busy: its queue is full";
const PAST: &str = "past its deadline";

/// Whether `why` is of the time a call took, and not of what it asked.
pub fn late(why: &str) -> bool {
    [BUSY, UNSENT, UNANSWERED, FULL].contains(&why) || why.ends_with(PAST)
}

/// How long a unit's volumes may take to be given to its user, as a request of its own: what the runtime
/// lets one walk take (`GiveLimit`), and the wait for its descriptors.
const GIVE: Duration = Duration::from_secs(960);
/// How long a call waits for a unit that another lane has in hand: a kill, a tune, a device given.
const IN_HAND: Duration = Duration::from_secs(1);
/// More than the root part takes for a program entered into a container that hangs: its wait for the
/// container's program, and for its own helper.
const ENTER: Duration = Duration::from_secs(75);
/// How long is waited for the end of a unit whose making was not answered, where nothing waits for it.
const LET_GO: Duration = Duration::from_secs(2);

/// The root part of this node as a second end of a socket pair, once `--split` has made one:
/// what [`Direct::new`] and [`Direct::today`] send a request to, in place of acting on it.
pub static SPLIT: OnceLock<Socket> = OnceLock::new();

/// What a peer may take of the root part's time and memory.
pub struct Limits {
    /// Requests read and not yet begun.
    pub queue: usize,
    /// How long one waits in the queue before it is refused as too old to be wanted.
    pub wait: Duration,
    /// How long the peer has to take one reply.
    pub reply: Duration,
    /// Messages in a row that are no request before the peer is closed.
    pub bad: usize,
    /// The peer is a serving part confined to its own mount namespace: no directory crosses, and
    /// what a unit is made from is what the root part has for the names it gives.
    pub confined: bool,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            queue: 16,
            wait: DEADLINE,
            reply: Duration::from_secs(10),
            bad: 8,
            confined: false,
        }
    }
}

/// Which of a serving part's sockets a call goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    /// What is done at once: a kill, sockets, the mesh, a table, a file.
    Quick,
    /// What waits for a process or a disk: a unit made, started or deleted.
    Units,
    /// A program run in a container: a probe waits no longer for another container that is made than its
    /// own limit lets it.
    Enter,
    /// A volume given to its container's user: minutes, for a big one, in which all else goes on.
    Give,
    /// What takes as long as it is big: an image, a removal, a count, a render.
    Bulk,
}

impl Lane {
    /// Whether what is asked of the node's system writes an image, or reads one.
    pub fn is_long(ask: &System) -> bool {
        matches!(ask, System::Take { .. } | System::Stage | System::Withdraw)
    }

    fn of(call: &Call) -> Lane {
        match call {
            Call::Create { .. } | Call::Exec { .. } | Call::Adopt | Call::Start { .. } => Lane::Units,
            Call::Give { .. } => Lane::Give,
            Call::Request(request) => match request {
                Request::Delete { .. } | Request::Pod { .. } | Request::Volume { .. } => Lane::Units,
                Request::Unpack { .. }
                | Request::Drop { .. }
                | Request::Packages { .. }
                | Request::VolumeGone { .. } => Lane::Bulk,
                Request::More(more) => match **more {
                    More::Enter { .. } => Lane::Enter,
                    More::PodBack { .. } | More::Volume(_) | More::Lock(_) => Lane::Units,
                    More::RemoveGone
                    | More::Aside { sweep: true, .. }
                    | More::Count { .. }
                    | More::Unused { .. }
                    | More::Render => Lane::Bulk,
                    More::System(ref ask) if Lane::is_long(ask) => Lane::Bulk,
                    _ => Lane::Quick,
                },
                _ => Lane::Quick,
            },
        }
    }
}

/// The units the root part made and holds for its serving part, by id.
pub struct Units<M> {
    held: Mutex<BTreeMap<String, M>>,
    /// What is told of each to a serving part that is started beside them ([`take_again`]).
    known: Mutex<BTreeMap<String, Known>>,
    /// A serving part was told of them before: the next takes back what is held, not what an earlier
    /// kithd left.
    taken: std::sync::atomic::AtomicBool,
    /// Held (to read) by whoever has a unit in hand, or makes one: its process is in no list then, and
    /// is not to be collected as one that nobody waits for.
    in_hand: std::sync::RwLock<()>,
}

/// What a unit was made and started as.
#[derive(Default)]
struct Known {
    /// None: it was not started.
    mark: Option<String>,
    devices: Vec<PathBuf>,
    /// How it ended, once it has: its serving part may be gone before it heard.
    code: Option<i32>,
}

impl<M> Default for Units<M> {
    fn default() -> Units<M> {
        Units {
            held: Mutex::default(),
            known: Mutex::default(),
            taken: Default::default(),
            in_hand: std::sync::RwLock::default(),
        }
    }
}

impl<M> Units<M> {
    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, M>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every unit there is is held, and stays so for as long as this is: none is in another lane's hand,
    /// or being made. `None` while one is.
    pub fn still(&self) -> Option<std::sync::RwLockWriteGuard<'_, ()>> {
        match self.in_hand.try_write() {
            Ok(still) => Some(still),
            Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// For as long as a call has a unit in hand.
    pub(super) fn in_hand(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.in_hand.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn has(&self, id: &str) -> bool {
        self.held().contains_key(id)
    }

    /// `ask` of the unit `id`, if it is held: a call another lane has in hand is not.
    pub fn with<T>(&self, id: &str, ask: impl FnOnce(&M) -> T) -> Option<T> {
        self.held().get(id).map(ask)
    }

    /// `ask` of each unit held now.
    pub fn each(&self, mut ask: impl FnMut(&str, &mut M)) {
        self.held().iter_mut().for_each(|(id, made)| ask(id, made));
    }

    /// (A unit another lane has in hand is not here for that long, and is put back.)
    fn take(&self, id: &str) -> Option<M> {
        self.held().remove(id)
    }

    /// [`Units::take`], waiting for one another lane has in hand: `there` says whether the unit is made
    /// here at all. `Err`: whether it is there still, and only in that other hand.
    fn take_back(&self, id: &str, there: impl Fn() -> bool) -> Result<M, bool> {
        let until = Instant::now() + IN_HAND;
        loop {
            // (Asked first: one put back or deleted in between is then seen at the next look.)
            let is = there();
            match self.take(id) {
                Some(made) => return Ok(made),
                None if is && Instant::now() < until => std::thread::sleep(Duration::from_millis(5)),
                None => return Err(is),
            }
        }
    }

    fn put(&self, id: String, made: M) {
        self.held().insert(id, made);
    }

    fn known(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Known>> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One that is new here, with its device nodes and, if it was started, what it was started as.
    fn put_new(&self, id: String, made: M, devices: Vec<PathBuf>, mark: Option<String>) {
        self.put_known(
            id,
            made,
            Known {
                mark,
                devices,
                code: None,
            },
        );
    }

    fn put_known(&self, id: String, made: M, known: Known) {
        self.known().insert(id.clone(), known);
        self.put(id, made);
    }

    /// It ended with `code`. (Said while it is held: [`Units::each`].)
    pub fn over(&self, id: &str, code: i32) {
        self.known().entry(id.into()).or_default().code = Some(code);
    }

    /// It was started as `mark`.
    fn started(&self, id: &str, mark: String) {
        self.known().entry(id.into()).or_default().mark = Some(mark);
    }
}

/// One call, as the serving part sends it. `seq` is the serving part's own count: the reply to
/// it carries it back, so that a reply that came late is not taken for the next call's.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ask {
    seq: u64,
    call: Call,
}

/// What is asked. The files beside the message: a `Create` and an `Exec` bring the unit's output
/// and error (two), a `Create` also the descriptor of each volume it holds (`volumes`: which of
/// the unit's mounts, in order, each after the two), an `Unpack` its layers, and nothing else any.
#[derive(Serialize, Deserialize)]
enum Call {
    Request(Request),
    Create {
        id: String,
        image: Box<Image>,
        unit: Unit,
        volumes: Vec<usize>,
        /// Its volumes were given to its user already ([`Call::Give`]).
        #[serde(default)]
        given: bool,
    },
    /// The volumes of a unit that is to be made given to its user, where that is long ([`Answer::Give`]):
    /// while it goes on other units are made and started. Nothing is held of it.
    Give {
        id: String,
        image: Box<Image>,
        unit: Unit,
    },
    Exec {
        id: String,
        unit: Unit,
    },
    Adopt,
    Start {
        id: String,
        mark: String,
    },
}

impl Call {
    /// What `kept` is of this call where it is refused and nothing of it was done.
    fn left_undone(&self) -> bool {
        matches!(self, Call::Request(Request::Delete { .. }))
    }
}

/// The root part's word on one call. `kept`: a `Delete` that failed, or was not begun, and left the unit,
/// which the caller's handle still is. Without it the unit is gone, and may be made on another node.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Back {
    seq: u64,
    kept: bool,
    said: Result<Answer, String>,
}

/// [`Reply`] on the wire, with the descriptors a reply has beside the message and what a unit's
/// verb gives back.
#[derive(Serialize, Deserialize)]
enum Answer {
    Done,
    /// A Volume's directory as it was taken, with its descriptor beside the message: the path is
    /// for the peer to read, the descriptor is what it uses.
    Dir(PathBuf),
    Usage(Option<(u64, u64, u64)>),
    Freed(Option<u64>),
    Packages(crate::scan::Found),
    /// One descriptor beside the message.
    Socket,
    /// This many descriptors beside the message.
    Sockets(usize),
    Pod(Given),
    Key(kith_mesh::Key),
    Seen(Vec<kith_mesh::Seen>),
    /// What could not be written of a unit's arrangement.
    Notes(Vec<String>),
    /// A unit made.
    Made(Facts),
    /// None was made: its volumes are to be given to its user first, by a call of its own.
    Give,
    /// The units taken back and those an earlier run left that would not go ([`Taken`]), in a file beside
    /// the message: a node has more of them than a message has room for.
    Adopted,
    /// What a [`More`] came to, with this many descriptors beside the message.
    More(Box<Said>, usize),
}

/// What the serving part is told of a unit it has made: what it says of it in a status, and by what
/// it is found among the node's processes. None of it is asked back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    pub pid: i32,
    /// The first of the node's ids its users are, where they are not the node's.
    pub range: Option<u32>,
    pub upper: Option<PathBuf>,
    pub cgroup: PathBuf,
    pub note: Option<String>,
    /// When its process started, in clock ticks since the machine did.
    #[serde(default)]
    pub started: Option<u64>,
    /// How it ended, of one taken back that ended while no serving part ran: no event tells of it again.
    #[serde(default)]
    pub ended: Option<i32>,
}

/// What an earlier run left that the start's sweep could not remove, by id.
pub type Remains = BTreeMap<String, (Vec<PathBuf>, Facts)>;

/// The units taken back, by id with the mark each was started as; and those an earlier run left that would
/// not go, with the device nodes each still has.
type Taken = (BTreeMap<String, (String, Facts)>, Remains);
/// The most that is, as JSON.
const MOST_TAKEN: u64 = 64 << 20;

/// The other lanes of a serving part's socket.
struct Beside {
    units: Box<Socket>,
    enter: Box<Socket>,
    give: Box<Socket>,
    bulk: Box<Socket>,
}

/// A unit made at the root part, as the serving part has it: the id alone (the handle is the
/// root part's own, and is asked of by this).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held(pub String);

/// The serving part's end: [`Root`] for a root part that is on the other side of a socket pair.
pub struct Socket {
    end: UnixDatagram,
    /// The count of calls, held for the whole of one: a call is the only one in flight.
    call: Mutex<u64>,
    /// (The tests set it, to make a call give up while a slow one is done.)
    pub(super) deadline: Duration,
    /// The least time a call may have left once it holds the lock: with less, a unit made or
    /// started would be done at the root part with no one left to hear it. (The tests set it.)
    pub(super) floor: Duration,
    beside: Option<Beside>,
    /// What was said of each unit made, till it is taken ([`Socket::facts`]).
    facts: Mutex<BTreeMap<String, Facts>>,
    remains: Mutex<Remains>,
    /// The units whose making was not answered in time: the root part may hold each, and nobody here
    /// does ([`Socket::let_go`]).
    unanswered: Mutex<BTreeSet<String>>,
}

impl Socket {
    pub fn new(end: OwnedFd, deadline: Duration) -> Socket {
        let end = UnixDatagram::from(end);
        // (A refusal leaves a send that waits; the peer's end is the one that is not trusted.)
        let _ = end.set_write_timeout(Some(deadline));
        Socket {
            end,
            call: Mutex::new(0),
            deadline,
            floor: Duration::from_secs(1),
            beside: None,
            facts: Mutex::default(),
            remains: Mutex::default(),
            unanswered: Mutex::default(),
        }
    }

    /// A serving part's five lanes as one: each call goes by its own ([`Lane`]).
    pub fn lanes([quick, units, enter, give, bulk]: [OwnedFd; 5]) -> Socket {
        // (What is bulky takes its time: an unpack, a render, the count of a big disk.)
        let (units, bulk) = (Socket::new(units, DEADLINE * 2), Socket::new(bulk, DEADLINE * 10));
        Socket {
            beside: Some(Beside {
                units: Box::new(units),
                // (Sent only with all of that time left, however long the one before it took: a program
                // entered after its caller gave up would run on with nobody to end it.)
                enter: Box::new(Socket {
                    floor: ENTER,
                    ..Socket::new(enter, ENTER * 2)
                }),
                give: Box::new(Socket::new(give, GIVE)),
                bulk: Box::new(bulk),
            }),
            ..Socket::new(quick, DEADLINE)
        }
    }

    fn lane(&self, lane: Lane) -> &Socket {
        match (&self.beside, lane) {
            (Some(beside), Lane::Units) => &beside.units,
            (Some(beside), Lane::Enter) => &beside.enter,
            (Some(beside), Lane::Give) => &beside.give,
            (Some(beside), Lane::Bulk) => &beside.bulk,
            _ => self,
        }
    }

    /// This end, and the root part's to give to [`serve`].
    #[cfg(test)]
    pub fn pair(deadline: Duration) -> std::io::Result<(Socket, OwnedFd)> {
        let (mine, theirs) = kith_dm_sys::socketpair()?;
        Ok((Socket::new(mine, deadline), theirs))
    }

    /// What the root part said of the unit `id` when it made it, once.
    pub fn facts(&self, id: &str) -> Facts {
        let mut facts = self.facts.lock().unwrap_or_else(|e| e.into_inner());
        facts.remove(id).unwrap_or_default()
    }

    /// What an earlier run left that would not go, as the last [`Root::adopt`] was told.
    pub fn remains(&self) -> Remains {
        std::mem::take(&mut self.remains.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// The call lock, held: a call in flight that does not end. (For the tests.)
    #[cfg(test)]
    pub(super) fn stuck(&self) -> std::sync::MutexGuard<'_, u64> {
        self.call.lock().unwrap()
    }

    /// One call: sent with `fds` beside it, and the answer to it (and its descriptors) waited for
    /// as long as `wait`. A reply to an earlier call, that gave up, is read and let go.
    fn ask(&self, call: Call, fds: &[BorrowedFd], wait: Duration) -> Result<(Back, Vec<OwnedFd>), String> {
        let lane = self.lane(Lane::of(&call));
        // (A lane of its own has a deadline of its own.)
        let wait = if std::ptr::eq(lane, self) {
            wait
        } else {
            wait.max(lane.deadline)
        };
        lane.ask_here(call, fds, wait)
    }

    /// How long a call of `lane` may take, and what of that has to be left when it is sent.
    #[cfg(test)]
    pub(super) fn times(&self, lane: Lane) -> (Duration, Duration) {
        let lane = self.lane(lane);
        (lane.deadline, lane.floor.min(lane.deadline / 2))
    }

    fn ask_here(&self, call: Call, fds: &[BorrowedFd], wait: Duration) -> Result<(Back, Vec<OwnedFd>), String> {
        // (One time for the whole call: the wait for the call in flight, a stuck one holds the lock,
        // and the wait for the answer share `wait`, and the send is bounded by the socket's own.)
        let until = Instant::now() + wait;
        // ponytail: a 5 ms poll of try_lock (std's Mutex has no timed lock); it runs only under
        // --split, and one call waits at most `wait`. A Condvar with a timeout if the polling shows.
        let mut count = loop {
            match self.call.try_lock() {
                Ok(count) => break count,
                Err(std::sync::TryLockError::Poisoned(e)) => break e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Err(BUSY.into());
                }
            }
        };
        // (A call whose lock came near its deadline sends nothing: a Create, Start or Unpack sent
        // now is done at the root part while this one gives up, and the unit is left unheld.)
        // The floor is no more than half of `wait`, so a short wait is not refused always.
        if until.saturating_duration_since(Instant::now()) < self.floor.min(wait / 2) {
            return Err(UNSENT.into());
        }
        *count += 1;
        let seq = *count;
        let bytes = serde_json::to_vec(&Ask { seq, call }).map_err(|e| format!("the root part's request: {e}"))?;
        if bytes.len() > MAX_REQUEST {
            return Err(format!("request of {} bytes: at most {MAX_REQUEST}", bytes.len()));
        }
        send_fds(self.end.as_fd(), &bytes, fds).map_err(|e| format!("asking the root part: {e}"))?;
        let mut buf = vec![0u8; MAX_REQUEST];
        loop {
            let left = until
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or(UNANSWERED)?;
            self.end
                .set_read_timeout(Some(left))
                .map_err(|e| format!("the root part's socket: {e}"))?;
            match recv_fds(self.end.as_fd(), &mut buf, MOST_FDS) {
                Ok((0, _)) => return Err("the root part closed the socket".into()),
                Ok((n, fds)) => match serde_json::from_slice::<Back>(&buf[..n]) {
                    Ok(back) if back.seq == seq => return Ok((back, fds)),
                    // (An answer to a call that gave up: its descriptors are closed here.)
                    Ok(_) => {}
                    Err(e) => return Err(format!("the root part's answer: {e}")),
                },
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Err(UNANSWERED.into());
                }
                Err(e) => return Err(format!("the root part's answer: {e}")),
            }
        }
    }

    /// A call that brings no file and takes none back.
    fn said(&self, call: Call) -> Result<Answer, String> {
        self.ask(call, &[], self.deadline)?.0.said
    }

    /// `made` is the unit `id`: what is asked of by an id is not done to another unit's.
    fn bound(made: &Held, id: &str) -> Result<(), String> {
        match made.0 == id {
            true => Ok(()),
            false => Err(format!("this handle is not the unit `{id}`")),
        }
    }

    /// A unit made at the root part by `call`, with `fds` for its output and error; `None`: its volumes
    /// are to be given first.
    fn made(&self, call: Call, fds: &[BorrowedFd], id: &str) -> Result<Option<Held>, String> {
        self.let_go(Some(id), self.lane(Lane::Units).deadline)?;
        let (back, _) = self.ask(call, fds, self.deadline).inspect_err(|_| {
            // (Made all the same, or still being made: nobody here holds it.)
            self.unanswered().insert(id.into());
        })?;
        match back.said? {
            Answer::Made(facts) => {
                let mut held = self.facts.lock().unwrap_or_else(|e| e.into_inner());
                held.insert(id.into(), facts);
                Ok(Some(Held(id.into())))
            }
            Answer::Give => Ok(None),
            _ => Err("the root part answered a creation with another reply".into()),
        }
    }

    fn unanswered(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.unanswered.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Each unit whose making was not answered deleted, by its id: the root part may have made it since,
    /// and would refuse to make it again. An error where `id`, which is to be made now, is one that may
    /// still be there. (One that is not there is what was wanted.)
    fn let_go(&self, id: Option<&str>, wait: Duration) -> Result<(), String> {
        let ids = self.unanswered().clone();
        for left in ids {
            let delete = Call::Request(Request::Delete { id: left.clone() });
            let gone = match self.lane(Lane::Units).ask_here(delete, &[], wait) {
                Ok((Back { kept: true, said, .. }, _)) => Err(said.err().unwrap_or_default()),
                Ok(_) => Ok(()),
                Err(why) => Err(why),
            };
            match gone {
                Ok(()) => drop(self.unanswered().remove(&left)),
                Err(why) if id == Some(left.as_str()) => {
                    return Err(format!(
                        "`{left}` was not made in time before, and is not deleted yet: {why}"
                    ));
                }
                // (Asked again with the next.)
                Err(_) => {}
            }
        }
        Ok(())
    }
}

/// What came back as [`Reply`], with the descriptors that came beside it: each answer takes as
/// many as it says, and a reply with another number is no reply.
fn reply(answer: Answer, fds: Vec<OwnedFd>) -> Result<Reply, String> {
    let odd = || "the root part's reply came with the wrong files".to_string();
    Ok(match answer {
        Answer::Socket => match <[OwnedFd; 1]>::try_from(fds) {
            Ok([fd]) => Reply::Socket(fd),
            Err(_) => return Err(odd()),
        },
        Answer::Dir(real) => match <[OwnedFd; 1]>::try_from(fds) {
            Ok([fd]) => Reply::Dir(crate::volumes::VolumeDir::from_parts(fd, real)),
            Err(_) => return Err(odd()),
        },
        Answer::Sockets(n) if n == fds.len() => Reply::Sockets(fds),
        Answer::Sockets(_) => return Err(odd()),
        Answer::More(said, n) if n == fds.len() => Reply::More(*said, fds),
        Answer::More(..) => return Err(odd()),
        _ if !fds.is_empty() => return Err(odd()),
        Answer::Done => Reply::Done,
        Answer::Usage(usage) => Reply::Usage(usage),
        Answer::Freed(freed) => Reply::Freed(freed),
        Answer::Packages(found) => Reply::Packages(found),
        Answer::Pod(given) => Reply::Pod(given),
        Answer::Key(key) => Reply::Key(key),
        Answer::Seen(seen) => Reply::Seen(seen),
        Answer::Notes(_) | Answer::Adopted | Answer::Made(_) | Answer::Give => {
            return Err("the root part answered a request with a unit's reply".into());
        }
    })
}

impl Root for Socket {
    type Made = Held;

    fn request(&self, request: Request) -> Result<Reply, String> {
        self.request_with(request, Vec::new())
    }

    fn request_with(&self, request: Request, files: Vec<File>) -> Result<Reply, String> {
        let wait = match request {
            Request::Unpack { .. } => self.deadline * 10,
            _ => self.deadline,
        };
        // (The pods changed: a Workload may be gone whose unit nobody asks for again.)
        if let Request::More(more) = &request
            && matches!(**more, More::PodsKeep { .. })
        {
            let _ = self.let_go(None, LET_GO);
        }
        let fds: Vec<BorrowedFd> = files.iter().map(File::as_fd).collect();
        let (back, fds) = self.ask(Call::Request(request), &fds, wait)?;
        reply(back.said?, fds)
    }

    fn create(&self, create: Create) -> Result<Held, String> {
        let Create {
            id,
            image,
            unit,
            out,
            err,
        } = create;
        // A held volume's descriptor goes beside the unit (it is no JSON): the root part is handed
        // the directory itself, and the path in the unit is only a name for it.
        let held: Vec<(usize, BorrowedFd)> = unit
            .mounts
            .iter()
            .enumerate()
            .filter_map(|(n, mount)| mount.held.as_ref().map(|held| (n, held.fd())))
            .collect();
        if held.len() > MOST_FDS - 2 {
            return Err(format!(
                "a unit holds {} volumes, more than one call may bring",
                held.len()
            ));
        }
        let call = |given: bool| Call::Create {
            id: id.into(),
            image: Box::new(image.clone()),
            unit: unit.clone(),
            volumes: held.iter().map(|(n, _)| *n).collect(),
            given,
        };
        let fds: Vec<BorrowedFd> = [out.as_fd(), err.as_fd()]
            .into_iter()
            .chain(held.iter().map(|(_, fd)| *fd))
            .collect();
        if let Some(made) = self.made(call(false), &fds, id)? {
            return Ok(made);
        }
        let give = Call::Give {
            id: id.into(),
            image: Box::new(image.clone()),
            unit: unit.clone(),
        };
        // (One that was not answered goes on at the root part, and the next finds it further or done.)
        self.ask(give, &[], GIVE)
            .and_then(|(back, _)| back.said)
            .map_err(|e| format!("giving `{id}` its volumes: {e}"))?;
        self.made(call(true), &fds, id)?
            .ok_or_else(|| "the root part asks again for what was given".into())
    }

    fn exec(&self, id: &str, unit: &Unit, out: File, err: File) -> Result<Held, String> {
        let call = Call::Exec {
            id: id.into(),
            unit: unit.clone(),
        };
        self.made(call, &[out.as_fd(), err.as_fd()], id)?
            .ok_or_else(|| "the root part answered an exec unit with another reply".into())
    }

    fn adopt(&self) -> BTreeMap<String, (Held, String)> {
        let taken =
            self.ask(Call::Adopt, &[], self.deadline)
                .and_then(|(back, mut fds)| match (back.said?, fds.pop()) {
                    (Answer::Adopted, Some(taken)) => super::more::read_whole::<Taken>(taken.into(), MOST_TAKEN),
                    _ => Err("it answered with another reply".into()),
                });
        match taken {
            Ok((taken, remains)) => {
                *self.remains.lock().unwrap_or_else(|e| e.into_inner()) = remains;
                let mut facts = self.facts.lock().unwrap_or_else(|e| e.into_inner());
                let mut adopted = BTreeMap::new();
                for (id, (mark, said)) in taken {
                    facts.insert(id.clone(), said);
                    adopted.insert(id.clone(), (Held(id), mark));
                }
                adopted
            }
            Err(why) => {
                eprintln!("kithd: taking units back from the root part: {why}");
                // (It holds them all the same, and would refuse to make each again: both parts start anew,
                // and what runs goes on.)
                if crate::split::serving() {
                    std::process::exit(1);
                }
                BTreeMap::new()
            }
        }
    }

    fn start(&self, made: Held, id: &str, mark: &str) -> Result<Held, (Held, String)> {
        let asked = Socket::bound(&made, id).and_then(|()| {
            self.said(Call::Start {
                id: id.into(),
                mark: mark.into(),
            })
        });
        match asked {
            Ok(_) => Ok(made),
            Err(why) => Err((made, why)),
        }
    }

    fn kill(&self, made: &mut Held, id: &str) -> Result<(), String> {
        Socket::bound(made, id)?;
        self.said(Call::Request(Request::Kill { id: id.into() })).map(drop)
    }

    fn delete(&self, made: Held, id: &str) -> Result<(), (Option<Held>, String)> {
        if let Err(why) = Socket::bound(&made, id) {
            return Err((Some(made), why));
        }
        // (A call that got no answer may or may not have deleted: the handle is kept to ask again.)
        match self.ask(Call::Request(Request::Delete { id: id.into() }), &[], self.deadline) {
            Ok((Back { said: Ok(_), .. }, _)) => Ok(()),
            Ok((
                Back {
                    said: Err(why), kept, ..
                },
                _,
            )) => Err((kept.then_some(made), why)),
            Err(why) => Err((Some(made), why)),
        }
    }

    fn tune(
        &self,
        made: &Held,
        id: &str,
        guaranteed: Option<u64>,
        cpu_millis: Option<u64>,
        idle: Option<Idle>,
    ) -> Result<Vec<String>, String> {
        Socket::bound(made, id)?;
        let tune = Request::Tune {
            id: id.into(),
            guaranteed,
            cpu_millis,
            idle,
        };
        match self.said(Call::Request(tune))? {
            Answer::Notes(notes) => Ok(notes),
            _ => Err("the root part answered a tune with another reply".into()),
        }
    }

    fn plug(&self, made: &Held, id: &str, device: &Path) -> Result<(), String> {
        Socket::bound(made, id)?;
        let (id, device) = (id.into(), device.into());
        self.said(Call::Request(Request::Plug { id, device })).map(drop)
    }

    fn unplug(&self, made: &Held, id: &str, device: &Path) -> Result<(), String> {
        Socket::bound(made, id)?;
        let (id, device) = (id.into(), device.into());
        self.said(Call::Request(Request::Unplug { id, device })).map(drop)
    }
}

/// One message read, and when.
struct Job {
    ask: Ask,
    fds: Vec<OwnedFd>,
    at: Instant,
}

/// Closes the socket (both ways) when it goes: the other thread's read ends, and so does the peer's.
struct Hangup<'a>(&'a UnixDatagram);

impl Drop for Hangup<'_> {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

/// One reply sent (its descriptors beside it), within the socket's send timeout.
fn tell(end: &UnixDatagram, back: &Back, fds: &[OwnedFd]) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(back).map_err(std::io::Error::other)?;
    if bytes.len() > MAX_REQUEST {
        let said = Err(format!("a reply of {} bytes: at most {MAX_REQUEST}", bytes.len()));
        let long = Back {
            seq: back.seq,
            kept: back.kept,
            said,
        };
        let bytes = serde_json::to_vec(&long).map_err(std::io::Error::other)?;
        return send_fds(end.as_fd(), &bytes, &[]);
    }
    let fds: Vec<BorrowedFd> = fds.iter().map(AsFd::as_fd).collect();
    send_fds(end.as_fd(), &bytes, &fds)
}

/// The reader: each message of the peer, whole, onto the queue; one that finds the queue full is
/// told so here, and one that is no request is told and counted. Ends, and closes the socket, when
/// the peer has gone, when too many in a row were no request, or when a reply could not be sent.
fn read(end: &UnixDatagram, queue: SyncSender<Job>, limits: &Limits) {
    let _hangup = Hangup(end);
    let mut buf = vec![0u8; MAX_REQUEST];
    let mut bad = 0;
    loop {
        // (The seq a refusal is told under: the message's own when it was read, else 0.)
        let (mut seq, mut kept) = (0, false);
        let why = match recv_fds(end.as_fd(), &mut buf, MOST_FDS) {
            Ok((0, _)) => return,
            Ok((n, fds)) => match serde_json::from_slice::<Ask>(&buf[..n]) {
                // (More files than the call takes: refused here, closed with `fds`, not queued
                // holding them; counted as a bad message.)
                Ok(ask) if fds.len() > most_fds(&ask.call) => {
                    (seq, kept) = (ask.seq, ask.call.left_undone());
                    format!(
                        "{} files come with a call that takes at most {}",
                        fds.len(),
                        most_fds(&ask.call)
                    )
                }
                Ok(ask) => {
                    bad = 0;
                    match queue.try_send(Job {
                        ask,
                        fds,
                        at: Instant::now(),
                    }) {
                        Ok(()) => continue,
                        Err(TrySendError::Full(job)) => {
                            let said = Err(FULL.into());
                            let back = Back {
                                seq: job.ask.seq,
                                kept: job.ask.call.left_undone(),
                                said,
                            };
                            match tell(end, &back, &[]) {
                                Ok(()) => continue,
                                Err(_) => return,
                            }
                        }
                        Err(TrySendError::Disconnected(_)) => return,
                    }
                }
                Err(e) => format!("request: {e}"),
            },
            // (Longer than the room, or with more descriptors than may come: closed whole.)
            Err(e) if e.kind() == ErrorKind::InvalidData => format!("request: {e}"),
            Err(_) => return,
        };
        bad += 1;
        let back = Back {
            seq,
            kept,
            said: Err(why),
        };
        if tell(end, &back, &[]).is_err() || bad >= limits.bad {
            return;
        }
    }
}

/// What one call came to: the answer or what refused it, the descriptors that go beside it, and
/// whether the unit is still here (a `Delete` that failed).
struct Out {
    said: Result<Answer, String>,
    fds: Vec<OwnedFd>,
    kept: bool,
}

impl Out {
    fn ok(answer: Answer) -> Out {
        Out {
            said: Ok(answer),
            fds: Vec::new(),
            kept: false,
        }
    }

    fn err(why: impl Into<String>) -> Out {
        Out {
            said: Err(why.into()),
            fds: Vec::new(),
            kept: false,
        }
    }

    fn of<T>(done: Result<T, String>, answer: impl FnOnce(T) -> Answer) -> Out {
        done.map_or_else(Out::err, |done| Out::ok(answer(done)))
    }
}

/// The two files of a `Create` or an `Exec`: the unit's output and its error, and no others.
/// Each is a regular file or a pipe: not a socket, a directory or a device node, which a unit's
/// output is never and which the runtime would write to.
fn two(fds: Vec<OwnedFd>) -> Result<(File, File), String> {
    use std::os::unix::fs::FileTypeExt;
    let [out, err] =
        <[OwnedFd; 2]>::try_from(fds).map_err(|fds| format!("a unit comes with two files, not {}", fds.len()))?;
    let (out, err) = (File::from(out), File::from(err));
    for file in [&out, &err] {
        let kind = file
            .metadata()
            .map_err(|e| format!("a unit's output: {e}"))?
            .file_type();
        // (Not a socket: a unit outlives the serving part that made it, and would hold on to one of its own,
        // the admin's or the root part's among them.)
        if !(kind.is_file() || kind.is_fifo()) {
            return Err("a unit's output is not a file or a pipe".into());
        }
    }
    Ok((out, err))
}

/// The directories that came with a `Create`, one for each mount of `volumes` (strictly rising,
/// each a mount the unit has), put in the mounts as what they are held by. Each is a directory:
/// anything else is not a volume. Whether it is the directory its mount names is `check_mount`'s.
fn take_held(unit: &mut Unit, volumes: &[usize], dirs: Vec<OwnedFd>) -> Result<(), String> {
    if volumes.len() != dirs.len() {
        return Err(format!(
            "a unit names {} held volumes and brings {} directories",
            volumes.len(),
            dirs.len()
        ));
    }
    let mut last = None;
    for (n, dir) in volumes.iter().zip(dirs) {
        if last.is_some_and(|last| last >= *n) {
            return Err("a unit's held volumes are not each a mount of its own, in order".into());
        }
        last = Some(*n);
        let Some(mount) = unit.mounts.get_mut(*n) else {
            return Err(format!("a unit holds volume {n} and has {} mounts", unit.mounts.len()));
        };
        let file = File::from(dir);
        if !file.metadata().map_err(|e| format!("a held volume: {e}"))?.is_dir() {
            return Err(format!(
                "the held volume at `{}` is not a directory",
                mount.container.escape_debug()
            ));
        }
        mount.held = Some(kith_runtime::Held::new(file.into()));
    }
    Ok(())
}

/// How many descriptors a call may come with: two for a unit's output and error (and a directory
/// for each volume a create holds), a layer each for an unpack, none for the rest.
fn most_fds(call: &Call) -> usize {
    match call {
        Call::Create { volumes, .. } => 2 + volumes.len(),
        Call::Exec { .. } => 2,
        Call::Request(Request::Unpack { .. }) => MOST_LAYERS,
        Call::Request(Request::More(more)) => super::more::files_of(more),
        _ => 0,
    }
}

/// What a confined peer's unit is made from, put in place of what the peer said: the image's root is
/// where this node's store has that digest, and what each mount is of is held by a descriptor opened
/// here, once: that is what is judged, given and mounted, and the path is not looked up again. The
/// peer has directories of its own in the state directory, and would put a link there in between. No
/// unit is the serving part's own user, whose files and process it would then have. `hostpaths`:
/// whether the node's policy lets a mount be of anything outside kithd's directories.
pub(super) fn own_grounds(
    state: &Path,
    hostpaths: bool,
    image: &mut Image,
    unit: &mut Unit,
    volumes: &[usize],
) -> Result<(), String> {
    if !volumes.is_empty() {
        return Err("a confined serving part brings no directory".into());
    }
    let hex = kith_runtime::sha256_hex(&image.digest).map_err(|e| e.to_string())?;
    let root = state.join("runtime").join("images").join(hex).join("rootfs");
    if !root.is_dir() {
        return Err(format!("the image {} is not on this node", image.digest));
    }
    image.rootfs = root;
    not_the_serving_user(unit, image.user.as_deref())?;
    for mount in &mut unit.mounts {
        let held = match crate::volumes::held_under(state, &mount.host)? {
            Some(volume) => volume,
            None => source(state, hostpaths, &mount.host)?,
        };
        mount.held = Some(kith_runtime::Held::new(held));
    }
    Ok(())
}

/// What `host`, no Volume's, is, open: in one of kithd's directories, by the names it says and no link
/// on the way; anywhere else only with `hostpaths`, and then where it leads must not be one of them.
fn source(state: &Path, hostpaths: bool, host: &Path) -> Result<OwnedFd, String> {
    let failed = |e: std::io::Error| format!("mount of {}: {e}", host.display());
    let memory = crate::files::memory_dir();
    let bases: Vec<PathBuf> = [Some(state), memory.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(|base| base.canonicalize().ok())
        .collect();
    if let Some((base, rest)) = bases
        .iter()
        .find_map(|base| Some((base, host.strip_prefix(base).ok()?)))
    {
        let base = crate::by_fd::open(base).map_err(failed)?;
        let rest = rest.to_str().ok_or("a path that is no text")?;
        return kith_dm_sys::there(base.as_fd(), rest).map_err(failed);
    }
    let refused = |why: &str| Err(format!("mount of {}: {why}", host.display()));
    if !hostpaths {
        return refused("not a directory a unit's mounts are made from (hostPaths is off)");
    }
    // (An admin's path may have links of theirs on the way: opened once, wherever it leads.)
    let held = File::options()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_PATH.bits())
        .open(host)
        .map(OwnedFd::from)
        .map_err(failed)?;
    let real = std::fs::read_link(format!("/proc/self/fd/{}", held.as_raw_fd())).map_err(failed)?;
    match bases.iter().any(|base| real.starts_with(base)) {
        true => refused("a link into kithd's own directories"),
        false => Ok(held),
    }
}

fn not_the_serving_user(unit: &Unit, image: Option<&str>) -> Result<(), String> {
    let id = crate::confine::SERVING_ID;
    let named = image.filter(|_| unit.user.is_none()).map(|user| {
        let user = user.split(':').next().unwrap_or_default();
        user.parse::<u32>().is_ok_and(|user| user == id)
    });
    match unit.user == Some(id) || named == Some(true) {
        true => Err(format!(
            "user {id} is the one kithd's serving part runs as: no unit is given it"
        )),
        false => Ok(()),
    }
}

/// That a confined peer may write what it sends for a unit's output: the root part gives it to the
/// unit's user, and would else give away whatever file of the node's the peer can open to read. (All
/// but its own files are mounted read only for it, so none of them is open for writing.)
fn its_own_output(files: &(File, File)) -> Result<(), String> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    for file in [&files.0, &files.1] {
        let flags = fcntl(file.as_raw_fd(), FcntlArg::F_GETFL).map_err(|e| format!("a unit's output: {e}"))?;
        let flags = OFlag::from_bits_retain(flags);
        let writes = [OFlag::O_WRONLY, OFlag::O_RDWR].contains(&(flags & OFlag::O_ACCMODE));
        if flags.contains(OFlag::O_PATH) || !writes {
            return Err("a unit's output is not open for writing".into());
        }
    }
    Ok(())
}

/// The two files of a unit's output, as they came with it.
fn output(fds: Vec<OwnedFd>, confined: bool) -> Result<(File, File), String> {
    let files = two(fds)?;
    if confined {
        its_own_output(&files)?;
    }
    Ok(files)
}

/// One call done by `root`, which holds the units it made (by id) in `held`. `confined`: see
/// [`Limits::confined`].
fn handle<H: Hands>(root: &Direct<H>, held: &Units<H::Made>, confined: bool, call: Call, fds: Vec<OwnedFd>) -> Out {
    // (To the end of the call: what it takes or makes is held again by then, or gone.)
    let _in_hand = match &call {
        Call::Create { .. } | Call::Exec { .. } | Call::Adopt | Call::Start { .. } => Some(held.in_hand()),
        Call::Request(
            Request::Kill { .. }
            | Request::Delete { .. }
            | Request::Tune { .. }
            | Request::Plug { .. }
            | Request::Unplug { .. },
        ) => Some(held.in_hand()),
        Call::Give { .. } | Call::Request(_) => None,
    };
    let grounds = |image: &mut Image, unit: &mut Unit, volumes: &[usize]| {
        let state = root
            .book
            .state()
            .ok_or_else(|| "this root part has no state directory".to_string())?;
        own_grounds(&state, root.policy().allows("hostPaths"), image, unit, volumes)
    };
    match call {
        Call::Create {
            id,
            mut image,
            mut unit,
            volumes,
            given,
        } => {
            let mut fds = fds;
            if fds.len() < 2 + volumes.len() {
                return Out::err(format!(
                    "a unit comes with two files and a directory for each held volume, not {}",
                    fds.len()
                ));
            }
            let dirs = fds.split_off(2);
            let (out, err) = match output(fds, confined) {
                Ok(files) => files,
                Err(why) => return Out::err(why),
            };
            if let Err(why) = take_held(&mut unit, &volumes, dirs) {
                return Out::err(why);
            }
            if confined && let Err(why) = grounds(&mut image, &mut unit, &volumes) {
                return Out::err(why);
            }
            if held.has(&id) {
                return Out::err(format!("`{id}` is a unit held here already"));
            }
            // (Walked here, a big volume would hold every other unit's making and end: it is given by a
            // call of its own first. A peer that says it was and did not ask has its unit not given it.)
            if confined && given {
                unit.mounts.iter_mut().for_each(|mount| mount.give = false);
            } else if confined {
                match root.hands.gives_long(&image, &unit) {
                    Ok(false) => {}
                    Ok(true) => return Out::ok(Answer::Give),
                    Err(why) => return Out::err(why),
                }
            }
            let create = Create {
                id: &id,
                image: &image,
                unit: &unit,
                out,
                err,
            };
            let devices = unit.devices.clone();
            Out::of(root.create(create), |made| {
                let facts = root.hands.facts(&made);
                held.put_new(id, made, devices, None);
                Answer::Made(facts)
            })
        }
        Call::Give {
            id,
            mut image,
            mut unit,
        } => {
            if !confined {
                return Out::err("only a confined serving part has volumes given before a unit is made");
            }
            // (Checked as the unit it is of.)
            let given = grounds(&mut image, &mut unit, &[]).and_then(|()| root.give(&id, &image, &unit));
            Out::of(given, |()| Answer::Done)
        }
        Call::Exec { id, unit } => {
            let (out, err) = match output(fds, confined) {
                Ok(files) => files,
                Err(why) => return Out::err(why),
            };
            if held.has(&id) {
                return Out::err(format!("`{id}` is a unit held here already"));
            }
            // (The controller asks the node's policy this where it is the one that runs it: here the
            // asker is not taken at its word.)
            if confined && !unit.mounts.is_empty() {
                return Out::err("an exec unit mounts nothing");
            }
            if confined && let Some(why) = root.policy().refusal("execUnits") {
                return Out::err(why);
            }
            Out::of(root.exec(&id, &unit, out, err), |made| {
                let facts = root.hands.facts(&made);
                held.put_new(id, made, Vec::new(), None);
                Answer::Made(facts)
            })
        }
        _ if !fds.is_empty() && !matches!(call, Call::Request(Request::Unpack { .. } | Request::More(_))) => {
            Out::err("only an unpack, a create and an exec come with files")
        }
        Call::Adopt => {
            let again = held.taken.swap(true, std::sync::atomic::Ordering::Relaxed);
            let taken: Taken = match again {
                true => take_again(root, held),
                false => take_first(root, held),
            };
            match super::more::carried(&taken) {
                Ok(file) => Out {
                    fds: vec![file.into()],
                    ..Out::ok(Answer::Adopted)
                },
                Err(why) => Out::err(why),
            }
        }
        Call::Start { id, mark } => {
            let made = match held.take_back(&id, || root.made_here(&id)) {
                Ok(made) => made,
                Err(true) => return Out::err(format!("the unit `{id}` is in another call's hand")),
                Err(false) => return Out::err(format!("no unit `{id}` is held here")),
            };
            match root.start(made, &id, &mark) {
                Ok(made) => {
                    held.started(&id, mark);
                    held.put(id, made);
                    Out::ok(Answer::Done)
                }
                // (Not started: it is still a unit here, and the caller deletes it.)
                Err((made, why)) => {
                    held.put(id, made);
                    Out::err(why)
                }
            }
        }
        Call::Request(Request::Volume { .. } | Request::Open { .. } | Request::Restore { .. }) if confined => {
            Out::err("no directory of the node's is given to a confined serving part")
        }
        Call::Request(request) => unit_or_request(root, held, request, fds),
    }
}

/// The units an earlier kithd left, taken back or removed.
fn take_first<H: Hands>(root: &Direct<H>, held: &Units<H::Made>) -> Taken {
    let mut marks = BTreeMap::new();
    for (id, (made, mark)) in root.adopt() {
        marks.insert(id.clone(), (mark.clone(), root.hands.facts(&made)));
        held.put_new(id, made, Vec::new(), Some(mark));
    }
    let mut remains = BTreeMap::new();
    for (id, devices, made) in root.hands.sweep(&marks.keys().cloned().collect()) {
        if let Err(why) = root.keep(&id) {
            eprintln!("kithd: {why}");
            continue;
        }
        remains.insert(id.clone(), (devices.clone(), root.hands.facts(&made)));
        held.put_new(id, made, devices, None);
    }
    (marks, remains)
}

/// The units held here, for a serving part started after one that ended (T-0568): those that run are taken
/// back by what they were started as, as a kithd takes back what one before it started, and so are those that
/// ended while nobody served, with how: a Job's unit that is done is not run again. What was not started is
/// removed, and made again where it is wanted.
fn take_again<H: Hands>(root: &Direct<H>, held: &Units<H::Made>) -> Taken {
    let (mut marks, mut remains) = (BTreeMap::new(), BTreeMap::new());
    let ids: Vec<String> = held.held().keys().cloned().collect();
    for id in ids {
        let Some(made) = held.take(&id) else { continue };
        let known = held.known().remove(&id).unwrap_or_default();
        if let Some(mark) = &known.mark {
            let facts = Facts {
                ended: known.code,
                ..root.hands.facts(&made)
            };
            marks.insert(id.clone(), (mark.clone(), facts));
            held.put_known(id, made, known);
            continue;
        }
        let devices = known.devices;
        match root.delete(made, &id) {
            Ok(()) => {}
            Err((Some(made), why)) => {
                eprintln!("kithd: {id}: left by the serving part before: {why}");
                remains.insert(id.clone(), (devices.clone(), root.hands.facts(&made)));
                held.put_new(id, made, devices, None);
            }
            Err((None, why)) => eprintln!("kithd: {id}: left by the serving part before: {why}"),
        }
    }
    (marks, remains)
}

/// Every unit held here ended and removed, as a serving part does it when kithd stops: for a stop that finds
/// no serving part. What will not go is said, and left.
pub fn end_all<H: Hands>(root: &Direct<H>, held: &Units<H::Made>) {
    let _in_hand = held.in_hand();
    let ids: Vec<String> = held.held().keys().cloned().collect();
    for id in ids {
        let Some(made) = held.take(&id) else { continue };
        match root.delete(made, &id) {
            Ok(()) => drop(held.known().remove(&id)),
            Err((made, why)) => {
                eprintln!("kithd: {id}: {why}");
                if let Some(made) = made {
                    held.put(id, made);
                }
            }
        }
    }
}

/// A request: of the Units family, done with the handle held for the id (a unit that is not held
/// is asked as a request, which counts and refuses it as [`Direct`] does); any other, as it is.
fn unit_or_request<H: Hands>(root: &Direct<H>, held: &Units<H::Made>, request: Request, fds: Vec<OwnedFd>) -> Out {
    let id = match &request {
        Request::Kill { id }
        | Request::Delete { id }
        | Request::Tune { id, .. }
        | Request::Plug { id, .. }
        | Request::Unplug { id, .. } => Some(id.clone()),
        _ => None,
    };
    if let Some(id) = id {
        let mut made = match held.take_back(&id, || root.made_here(&id)) {
            Ok(made) => made,
            // (It runs, and is only not free now: no answer that it is gone.)
            Err(true) => {
                return Out {
                    kept: matches!(request, Request::Delete { .. }),
                    ..Out::err(format!("the unit `{id}` is in another call's hand"))
                };
            }
            // (The same count, check and refusal as for a unit this part did not make.)
            Err(false) => {
                return Out::err(
                    root.request(request)
                        .err()
                        .unwrap_or_else(|| format!("no unit `{id}` is held here")),
                );
            }
        };
        let out = match request {
            Request::Kill { .. } => Out::of(root.kill(&mut made, &id), |()| Answer::Done),
            Request::Tune {
                guaranteed,
                cpu_millis,
                idle,
                ..
            } => Out::of(root.tune(&made, &id, guaranteed, cpu_millis, idle), Answer::Notes),
            Request::Plug { device, .. } => Out::of(root.plug(&made, &id, &device), |()| Answer::Done),
            Request::Unplug { device, .. } => Out::of(root.unplug(&made, &id, &device), |()| Answer::Done),
            _ => {
                // A delete: the handle comes back only if the unit is still here.
                return match root.delete(made, &id) {
                    Ok(()) => {
                        held.known().remove(&id);
                        Out::ok(Answer::Done)
                    }
                    Err((Some(made), why)) => {
                        held.put(id, made);
                        Out {
                            kept: true,
                            ..Out::err(why)
                        }
                    }
                    Err((None, why)) => Out::err(why),
                };
            }
        };
        held.put(id, made);
        return out;
    }
    let files: Vec<File> = fds.into_iter().map(File::from).collect();
    // A layer is read to its end by the one worker: a pipe or a socket of the peer's would hold it for ever.
    let plain = files
        .iter()
        .all(|file| file.metadata().is_ok_and(|meta| meta.is_file()));
    if matches!(request, Request::Unpack { .. }) && !plain {
        return Out::err("a layer is not a regular file");
    }
    match root.request_with(request, files) {
        Ok(Reply::Socket(fd)) => Out {
            fds: vec![fd],
            ..Out::ok(Answer::Socket)
        },
        Ok(Reply::Sockets(fds)) => Out {
            said: Ok(Answer::Sockets(fds.len())),
            fds,
            kept: false,
        },
        Ok(Reply::Done) => Out::ok(Answer::Done),
        Ok(Reply::Dir(dir)) => {
            let (fd, real) = dir.into_parts();
            Out {
                said: Ok(Answer::Dir(real)),
                fds: vec![fd],
                kept: false,
            }
        }
        Ok(Reply::Usage(usage)) => Out::ok(Answer::Usage(usage)),
        Ok(Reply::Freed(freed)) => Out::ok(Answer::Freed(freed)),
        Ok(Reply::Packages(found)) => Out::ok(Answer::Packages(found)),
        Ok(Reply::Pod(given)) => Out::ok(Answer::Pod(given)),
        Ok(Reply::Key(key)) => Out::ok(Answer::Key(key)),
        Ok(Reply::Seen(seen)) => Out::ok(Answer::Seen(seen)),
        Ok(Reply::More(said, fds)) => Out {
            said: Ok(Answer::More(Box::new(said), fds.len())),
            fds,
            kept: false,
        },
        Err(why) => Out::err(why),
    }
}

/// The root part's end of the socket pair: serves `end` with `root` on this thread, until the peer
/// has gone or has been closed on. A reader thread takes each message and one worker (this
/// thread) does them in turn, so one peer holds at most one request, a queue and a reply.
#[cfg(test)]
pub fn serve<H: Hands>(root: &Direct<H>, end: OwnedFd, limits: &Limits) {
    serve_units(root, end, limits, &Units::default());
}

/// [`serve`], with the units made held in `held`, which the peer's other lanes hold them in too.
pub fn serve_units<H: Hands>(root: &Direct<H>, end: OwnedFd, limits: &Limits, held: &Units<H::Made>) {
    let end = UnixDatagram::from(end);
    // The reply's own deadline, for both threads' sends. (If it cannot be set a peer that takes
    // no reply holds a thread: the socket is not served.)
    if end.set_write_timeout(Some(limits.reply)).is_err() {
        return;
    }
    let (queue, jobs) = sync_channel(limits.queue.max(1));
    std::thread::scope(|scope| {
        let _hangup = Hangup(&end);
        scope.spawn(|| read(&end, queue, limits));
        for Job { ask, fds, at } in jobs {
            let waited = at.elapsed();
            let out = match waited > limits.wait {
                // (Not done: the unit of a delete is still here, and its handle is not to be let go.)
                true => Out {
                    kept: ask.call.left_undone(),
                    ..Out::err(format!("waited {} s in the queue: {PAST}", waited.as_secs()))
                },
                false => handle(root, held, limits.confined, ask.call, fds),
            };
            let back = Back {
                seq: ask.seq,
                kept: out.kept,
                said: out.said,
            };
            if tell(&end, &back, &out.fds).is_err() {
                break;
            }
        }
    });
}
