//! The link between two kithds: one connection that carries many streams. A stream is
//! one client's connection to a Service passed on to a replica on the other node, and the
//! link is the connection between the nodes that every such stream shares, so that
//! requests of many clients that wait at once go out in one write (one segment, one
//! encrypted packet on the mesh) where a connection for each client wrote each of them
//! alone (T-0326).
//!
//! On the wire a frame is a stream number (u32), a kind (u8), a length (u16) and that many
//! bytes: `Open` (the opener's numbers are odd or even, as the two ends agreed in
//! [`link`]), `Data` (1 to [`MAX_DATA`] bytes), `End` (the sender writes no more; the
//! stream goes on the other way), `Reset` (the stream is over, both ways, whatever was in
//! flight is dropped) and `Credit` (4 bytes: that many bytes of the stream were read on
//! and may be sent). One writer task takes every frame that waits, of every stream, into
//! one write; one reader task hands each frame to its stream.
//!
//! A stream is held back by its own window and by nothing else: a sender may have
//! [`WINDOW`] bytes of a stream sent and not yet given back, and waits for credit for the
//! next; a receiver gives credit back once a quarter of its window has been read on (not
//! once per read), and a credit for bytes the writer has not yet sent is a protocol error
//! that resets the stream. A stream nobody reads thus holds at most its
//! window in memory, on the far side, and its sender waits on its own semaphore while the
//! other streams' frames pass. A peer that sends past a window (or frames this does not
//! know) has that stream reset, or the link taken down for a malformed frame; and a link
//! with more control frames waiting for its writer than [`MAX_QUEUED`], or more data than
//! [`MAX_QUEUED_BYTES`] (a peer that reads nothing while its streams are read), is taken down too.
//
// ponytail: the link lives until its connection ends or [`Link::close`]; a window is one
// size for every stream; a `Tx` dropped without [`Tx::end`] ends nothing (the stream is
// reset when its `Rx` goes too).

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::AbortHandle;

/// Bytes of a stream that may be sent and not yet read on.
pub const WINDOW: usize = 64 * 1024;
/// The most bytes in one `Data` frame.
const MAX_DATA: usize = 16 * 1024;
/// Streams open on one link at a time, and opened by the other end and not yet accepted.
const MAX_STREAMS: usize = 4096;
/// Opened by the other end and not yet accepted: as many as the accepting side takes at once. A
/// burst of opens lands in one read, which that side cannot empty until the read is done.
const ACCEPTING: usize = super::receive::STREAMS;
const HEADER: usize = 7;
/// The most frames the writer takes into one write.
const BATCH: usize = 256;
/// The most control frames (every kind but `Data`) that may wait for the writer. A peer that reads
/// nothing has them wait: a credit for each quarter window read, a reset for each stream it opens and
/// is refused. Past it the link is taken down. (`Data` is bounded by its bytes, below: a window's
/// bytes are sent in as many frames as they come in, and honest streams may send them small.)
const MAX_QUEUED: usize = 8 * MAX_STREAMS;
/// What a waiting `Data` frame is charged beyond its bytes: its slot in the queue (the frame's stream,
/// kind and buffer, about 40 bytes) and the allocation of its bytes (at least 32 bytes). So a frame of
/// one byte is charged about as much memory as 64 bytes of data.
const DATA_CHARGE: usize = 64;
/// The most `Data` bytes (each frame charged its bytes and [`DATA_CHARGE`]) that may wait for the
/// writer: a window for each stream the other end may hold open here (`receive::STREAMS`), in frames
/// of one byte. Past it the link is taken down. No honest load reaches it, since each stream's window
/// bounds its bytes.
const MAX_QUEUED_BYTES: usize = super::receive::STREAMS * WINDOW * (1 + DATA_CHARGE);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum Kind {
    Open,
    Data,
    End,
    Reset,
    Credit,
}

impl Kind {
    fn from(byte: u8) -> Option<Kind> {
        [Kind::Open, Kind::Data, Kind::End, Kind::Reset, Kind::Credit]
            .into_iter()
            .find(|kind| *kind as u8 == byte)
    }

    /// How long this kind's bytes may be.
    fn lengths(self) -> std::ops::RangeInclusive<usize> {
        match self {
            Kind::Data => 1..=MAX_DATA,
            Kind::Credit => 4..=4,
            _ => 0..=0,
        }
    }
}

struct Frame {
    stream: u32,
    kind: Kind,
    bytes: Vec<u8>,
    /// The stream of a `Data` frame: its bytes are not sent once it is reset.
    gauge: Option<Arc<Gauge>>,
}

fn encode(out: &mut Vec<u8>, stream: u32, kind: Kind, bytes: &[u8]) {
    out.extend_from_slice(&stream.to_be_bytes());
    out.push(kind as u8);
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

enum Event {
    Data(Vec<u8>),
    End,
    Reset,
}

/// What the writer and a stream share about the stream's bytes: whether it is still wanted (a reset
/// stream's bytes that wait for the writer are not sent), and how many of its bytes the writer has taken
/// to send. A credit for more than that is for bytes the far end cannot have read yet.
struct Gauge {
    alive: AtomicBool,
    taken: AtomicUsize,
}

/// What the reader hands a stream, and what it keeps of it.
struct Entry {
    events: mpsc::UnboundedSender<Event>,
    /// Bytes this side may still send.
    window: Arc<Semaphore>,
    /// Bytes received and not yet taken by the stream's reader.
    queued: Arc<AtomicUsize>,
    gauge: Arc<Gauge>,
    /// Bytes the far end has given back as credit so far.
    credited: usize,
    local_end: bool,
    remote_end: bool,
}

struct State {
    streams: HashMap<u32, Entry>,
    /// The number of the next stream opened here.
    next: u32,
    closed: bool,
}

struct Shared {
    state: Mutex<State>,
    frames: mpsc::UnboundedSender<Frame>,
    /// Frames and writes made, to see how many share one.
    counts: (AtomicU64, AtomicU64),
    /// Frames that arrived from the other end, of any stream: a link that is moving bytes is not
    /// stuck, whatever one of its streams is waiting for.
    heard: AtomicU64,
    /// Control frames (every kind but `Data`) queued and not yet taken by the writer (see [`MAX_QUEUED`]).
    queued: AtomicUsize,
    /// `Data` bytes queued and not yet taken by the writer (see [`MAX_QUEUED_BYTES`]).
    queued_bytes: AtomicUsize,
    /// The most `Data` bytes that may wait here (see [`MAX_QUEUED_BYTES`]; a test makes it smaller).
    max_bytes: usize,
    tasks: Mutex<Vec<AbortHandle>>,
}

fn reset_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "the stream was reset")
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn send(&self, stream: u32, kind: Kind, bytes: Vec<u8>) {
        self.enqueue(Frame {
            stream,
            kind,
            bytes,
            gauge: None,
        });
    }

    /// A `Data` frame of `gauge`'s stream, for the writer.
    fn send_data(&self, stream: u32, gauge: Arc<Gauge>, bytes: Vec<u8>) {
        self.enqueue(Frame {
            stream,
            kind: Kind::Data,
            bytes,
            gauge: Some(gauge),
        });
    }

    /// Queues a frame for the writer. Control frames are counted, `Data` is charged its bytes: the link
    /// goes down when more wait for the writer than a link may hold, of either.
    fn enqueue(&self, frame: Frame) {
        let (control, charge) = match frame.kind {
            Kind::Data => (0, frame.bytes.len() + DATA_CHARGE),
            _ => (1, 0),
        };
        let waiting = self.queued.fetch_add(control, Ordering::Relaxed) + control;
        let waiting_bytes = self.queued_bytes.fetch_add(charge, Ordering::Relaxed) + charge;
        if waiting > MAX_QUEUED || waiting_bytes > self.max_bytes {
            return self.down();
        }
        // (Failing, the link is down: its streams have been told.)
        let _ = self.frames.send(frame);
    }

    /// A stream's two halves, entered in the table. The caller holds the table's lock.
    fn stream(self: &Arc<Self>, state: &mut State, id: u32) -> Stream {
        let (events, inbox) = mpsc::unbounded_channel();
        let (window, queued) = (Arc::new(Semaphore::new(WINDOW)), Arc::new(AtomicUsize::new(0)));
        let gauge = Arc::new(Gauge {
            alive: AtomicBool::new(true),
            taken: AtomicUsize::new(0),
        });
        let entry = Entry {
            events,
            window: window.clone(),
            queued: queued.clone(),
            gauge: gauge.clone(),
            credited: 0,
            local_end: false,
            remote_end: false,
        };
        state.streams.insert(id, entry);
        let guard = Arc::new(Guard {
            shared: self.clone(),
            id,
        });
        Stream {
            tx: Tx {
                guard: guard.clone(),
                window,
                gauge,
                ended: false,
            },
            rx: Rx {
                guard,
                inbox,
                queued,
                owed: 0,
                done: None,
            },
        }
    }

    /// The stream is over both ways, if it was not already: its halves fail, and the other
    /// end is told. `drop_waiting` says the far end no longer wants the bytes this side has queued for
    /// it (it sent a Reset, or broke the protocol): they are then not sent. Otherwise, as when this side
    /// resets, the queued bytes go out first and the Reset after them. Either way they stay counted until
    /// the writer takes them.
    fn reset(&self, id: u32, drop_waiting: bool) {
        let gone = self.state().streams.remove(&id);
        if let Some(entry) = gone {
            if drop_waiting {
                entry.gauge.alive.store(false, Ordering::SeqCst);
            }
            entry.window.close();
            let _ = entry.events.send(Event::Reset);
            self.send(id, Kind::Reset, Vec::new());
        }
    }

    /// The link is down: every stream is reset and no more are opened.
    fn down(&self) {
        let mut state = self.state();
        state.closed = true;
        for (_, entry) in state.streams.drain() {
            entry.gauge.alive.store(false, Ordering::SeqCst);
            entry.window.close();
            let _ = entry.events.send(Event::Reset);
        }
        drop(state);
        for task in self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
        {
            task.abort();
        }
    }

    /// A frame from the other end. Never waits.
    fn arrived(self: &Arc<Self>, id: u32, kind: Kind, bytes: Vec<u8>, accepting: &mpsc::Sender<Stream>) {
        let mut state = self.state();
        match kind {
            Kind::Open => {
                // The other end's numbers have the other parity than ours (`next` keeps its).
                let ours = id & 1 == state.next & 1;
                if id == 0 || ours || state.streams.contains_key(&id) || state.streams.len() >= MAX_STREAMS {
                    drop(state);
                    return self.send(id, Kind::Reset, Vec::new());
                }
                let stream = self.stream(&mut state, id);
                // (A stream not taken is dropped, and so reset, with the lock let go.)
                let refused = accepting.try_send(stream).err();
                drop(state);
                drop(refused);
            }
            Kind::Data => {
                let Some(entry) = state.streams.get(&id) else { return };
                let queued = entry.queued.fetch_add(bytes.len(), Ordering::SeqCst) + bytes.len();
                if entry.remote_end || queued > WINDOW {
                    drop(state);
                    return self.reset(id, true);
                }
                let _ = entry.events.send(Event::Data(bytes));
            }
            Kind::End => {
                let Some(entry) = state.streams.get_mut(&id) else {
                    return;
                };
                if std::mem::replace(&mut entry.remote_end, true) {
                    drop(state);
                    return self.reset(id, true);
                }
                let _ = entry.events.send(Event::End);
                if entry.local_end {
                    state.streams.remove(&id);
                }
            }
            Kind::Reset => {
                if let Some(entry) = state.streams.remove(&id) {
                    entry.gauge.alive.store(false, Ordering::SeqCst);
                    entry.window.close();
                    let _ = entry.events.send(Event::Reset);
                }
            }
            Kind::Credit => {
                let Some(entry) = state.streams.get_mut(&id) else {
                    return;
                };
                let more = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
                // Credit is for bytes the far end has read, so for bytes the writer took to send: more than
                // that is forged (a protocol error), as is more than the window can hold.
                let taken = entry.gauge.taken.load(Ordering::SeqCst);
                if entry.credited + more > taken || entry.window.available_permits() + more > WINDOW {
                    drop(state);
                    return self.reset(id, true);
                }
                entry.credited += more;
                entry.window.add_permits(more);
            }
        }
    }
}

/// Resets the stream when its last half goes, if it was not finished both ways.
struct Guard {
    shared: Arc<Shared>,
    id: u32,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.shared.reset(self.id, false);
    }
}

/// One end of a link: opens streams. Clones are the same link.
#[derive(Clone)]
pub struct Link(Arc<Shared>);

/// The streams the other end opens, as they come.
pub struct Incoming(mpsc::Receiver<Stream>);

/// One stream, as the two halves that go to the tasks that write and read it.
pub struct Stream {
    pub tx: Tx,
    pub rx: Rx,
}

/// The writing half: bytes go to the other end's reader, in order.
pub struct Tx {
    guard: Arc<Guard>,
    window: Arc<Semaphore>,
    gauge: Arc<Gauge>,
    ended: bool,
}

/// The reading half.
pub struct Rx {
    guard: Arc<Guard>,
    inbox: mpsc::UnboundedReceiver<Event>,
    queued: Arc<AtomicUsize>,
    /// Bytes read and not yet given back as credit: given back once a quarter window is owed.
    owed: usize,
    done: Option<bool>,
}

/// A link over `io`, which the other end makes a link of too, with `odd` here and not there.
pub fn link<T: AsyncRead + AsyncWrite + Send + 'static>(io: T, odd: bool) -> (Link, Incoming) {
    link_with_bytes(io, odd, MAX_QUEUED_BYTES)
}

/// [`link`] with the most `Data` bytes that may wait for the writer given (`max_bytes`).
fn link_with_bytes<T: AsyncRead + AsyncWrite + Send + 'static>(io: T, odd: bool, max_bytes: usize) -> (Link, Incoming) {
    let (read, write) = tokio::io::split(io);
    let (frames, waits) = mpsc::unbounded_channel();
    let (accepting, incoming) = mpsc::channel(ACCEPTING);
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            streams: HashMap::new(),
            next: if odd { 1 } else { 2 },
            closed: false,
        }),
        frames,
        counts: Default::default(),
        heard: AtomicU64::new(0),
        queued: AtomicUsize::new(0),
        queued_bytes: AtomicUsize::new(0),
        max_bytes,
        tasks: Mutex::new(Vec::new()),
    });
    let writer = tokio::spawn(write_frames(shared.clone(), write, waits));
    let reader = tokio::spawn(read_frames(shared.clone(), read, accepting));
    *shared.tasks.lock().unwrap() = vec![writer.abort_handle(), reader.abort_handle()];
    (Link(shared), Incoming(incoming))
}

/// The one writer: whatever waits, of every stream, in one write.
async fn write_frames<W: AsyncWrite + Unpin>(
    shared: Arc<Shared>,
    mut to: W,
    mut waits: mpsc::UnboundedReceiver<Frame>,
) {
    let (mut frames, mut out) = (Vec::new(), Vec::new());
    while waits.recv_many(&mut frames, BATCH).await > 0 {
        out.clear();
        for frame in frames.drain(..) {
            if frame.kind == Kind::Data {
                shared
                    .queued_bytes
                    .fetch_sub(frame.bytes.len() + DATA_CHARGE, Ordering::Relaxed);
                // A stream reset while its bytes waited here is not sent: the far end is told it is over.
                let Some(gauge) = frame.gauge.as_ref().filter(|gauge| gauge.alive.load(Ordering::SeqCst)) else {
                    continue;
                };
                gauge.taken.fetch_add(frame.bytes.len(), Ordering::SeqCst);
            } else {
                shared.queued.fetch_sub(1, Ordering::Relaxed);
            }
            encode(&mut out, frame.stream, frame.kind, &frame.bytes);
            shared.counts.0.fetch_add(1, Ordering::Relaxed);
        }
        shared.counts.1.fetch_add(1, Ordering::Relaxed);
        if to.write_all(&out).await.is_err() {
            break;
        }
    }
    shared.down();
}

async fn read_frames<R: AsyncRead + Unpin>(shared: Arc<Shared>, from: R, accepting: mpsc::Sender<Stream>) {
    let _ = pump(&shared, from, accepting).await;
    shared.down();
}

/// Frames from the other end to the streams, until the connection ends or a frame is not one.
async fn pump<R: AsyncRead + Unpin>(shared: &Arc<Shared>, from: R, accepting: mpsc::Sender<Stream>) -> io::Result<()> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "not a frame of the link");
    let mut from = BufReader::new(from);
    loop {
        let mut head = [0; HEADER];
        from.read_exact(&mut head).await?;
        let id = u32::from_be_bytes(head[..4].try_into().unwrap());
        let kind = Kind::from(head[4]).ok_or_else(bad)?;
        let len = usize::from(u16::from_be_bytes([head[5], head[6]]));
        if !kind.lengths().contains(&len) {
            return Err(bad());
        }
        let mut bytes = vec![0; len];
        from.read_exact(&mut bytes).await?;
        shared.heard.fetch_add(1, Ordering::Relaxed);
        shared.arrived(id, kind, bytes, &accepting);
    }
}

impl Link {
    /// A stream to the other end's [`Incoming`]. Fails when the link is down or has as
    /// many streams as it holds.
    pub fn open(&self) -> io::Result<Stream> {
        let mut state = self.0.state();
        if state.closed || state.streams.len() >= MAX_STREAMS {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the link is down or full",
            ));
        }
        let id = state.next;
        let Some(next) = id.checked_add(2) else {
            // (A link with no numbers left is down: the next client is on a new one.)
            drop(state);
            self.0.down();
            return Err(io::Error::other("the link has no stream numbers left"));
        };
        state.next = next;
        let stream = self.0.stream(&mut state, id);
        drop(state);
        self.0.send(id, Kind::Open, Vec::new());
        Ok(stream)
    }

    /// Whether the link is down (closed here, or its connection ended).
    pub fn is_down(&self) -> bool {
        self.0.state().closed
    }

    /// Takes the link down: every stream is reset.
    pub fn close(&self) {
        self.0.down();
    }

    /// Frames that have arrived from the other end so far (of any stream).
    pub fn heard(&self) -> u64 {
        self.0.heard.load(Ordering::Relaxed)
    }

    /// Frames and writes so far: how many frames share a write.
    #[cfg(test)]
    pub fn counts(&self) -> (u64, u64) {
        (
            self.0.counts.0.load(Ordering::Relaxed),
            self.0.counts.1.load(Ordering::Relaxed),
        )
    }

    /// Streams not yet over both ways.
    pub fn streams(&self) -> usize {
        self.0.state().streams.len()
    }
}

impl Incoming {
    /// The next stream the other end opened; none once the link is down.
    pub async fn accept(&mut self) -> Option<Stream> {
        self.0.recv().await
    }
}

impl Tx {
    /// Sends `bytes`; waits while the stream's window is full. Fails once the stream is
    /// ended (here) or reset (anywhere).
    pub async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        for chunk in bytes.chunks(MAX_DATA) {
            if self.ended {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let credit = self
                .window
                .acquire_many(chunk.len() as u32)
                .await
                .map_err(|_| reset_error())?;
            credit.forget();
            self.guard
                .shared
                .send_data(self.guard.id, self.gauge.clone(), chunk.to_vec());
        }
        Ok(())
    }

    /// No more bytes from here; the stream goes on the other way.
    pub fn end(&mut self) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        let (shared, id) = (&self.guard.shared, self.guard.id);
        let mut state = shared.state();
        let Some(entry) = state.streams.get_mut(&id) else {
            return;
        };
        entry.local_end = true;
        if entry.remote_end {
            state.streams.remove(&id);
        }
        drop(state);
        shared.send(id, Kind::End, Vec::new());
    }

    /// The stream is over, both ways, for both ends.
    pub fn reset(&self) {
        self.guard.shared.reset(self.guard.id, false);
    }
}

impl Rx {
    /// The next bytes, or none at the other end's end. The bytes read are given back as credit once a
    /// quarter of the window is owed, at the start of a call (so the last bytes' window comes back when
    /// the next call is made). An error once the stream is reset.
    pub async fn read(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self.done {
            Some(true) => return Ok(None),
            Some(false) => return Err(reset_error()),
            None => {}
        }
        // Credit goes back a quarter window at a time: a sender's window is then never empty while the
        // reader waits, since the bytes it sent are read on before it waits for more (a reader that
        // reads small pieces would otherwise send a frame for each).
        if self.owed >= WINDOW / 4 {
            let owed = std::mem::take(&mut self.owed);
            self.guard
                .shared
                .send(self.guard.id, Kind::Credit, (owed as u32).to_be_bytes().to_vec());
        }
        match self.inbox.recv().await {
            Some(Event::Data(bytes)) => {
                self.queued.fetch_sub(bytes.len(), Ordering::SeqCst);
                self.owed += bytes.len();
                Ok(Some(bytes))
            }
            Some(Event::End) => {
                self.done = Some(true);
                Ok(None)
            }
            // (No event at all: the entry went with the link.)
            Some(Event::Reset) | None => {
                self.done = Some(false);
                Err(reset_error())
            }
        }
    }

    /// The stream is over, both ways, for both ends.
    pub fn reset(&self) {
        self.guard.shared.reset(self.guard.id, false);
    }
}

impl Stream {
    /// Passes `local`'s bytes to the other end and the other end's to it, until both ways
    /// have ended or the stream is reset; a reset (or the link going down) ends `local` too.
    pub async fn join<T: AsyncRead + AsyncWrite + Send + Unpin>(self, local: T) {
        let (mut read, mut write) = tokio::io::split(local);
        let Stream { mut tx, mut rx } = self;
        let up = async {
            let mut chunk = vec![0; MAX_DATA];
            loop {
                match read.read(&mut chunk).await {
                    Ok(n @ 1..) => {
                        if tx.write(&chunk[..n]).await.is_err() {
                            return;
                        }
                    }
                    Ok(0) => return tx.end(),
                    Err(_) => return tx.reset(),
                }
            }
        };
        let down = async {
            loop {
                match rx.read().await {
                    Ok(Some(bytes)) => {
                        if write.write_all(&bytes).await.is_err() {
                            rx.reset();
                            return false;
                        }
                    }
                    Ok(None) => {
                        let _ = write.shutdown().await;
                        return true;
                    }
                    Err(_) => return false,
                }
            }
        };
        // A reset or a dead link ends the client's connection at once, not when it next speaks;
        // the other end's clean end leaves the way up open.
        tokio::pin!(up, down);
        tokio::select! {
            _ = &mut up => { down.await; }
            clean = &mut down => { if clean { up.await; } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    fn frame(stream: u32, kind: Kind, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(&mut out, stream, kind, bytes);
        out
    }

    /// A link counts the frames that arrive from its other end, of any stream: a moving link is told
    /// from a stuck one even while the stream that waits hears nothing.
    #[tokio::test]
    async fn a_link_counts_the_frames_that_arrive_from_its_other_end() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let (link, _incoming) = link(near, true);
        assert_eq!(link.heard(), 0);
        far.write_all(&frame(2, Kind::Data, b"abc")).await.unwrap();
        far.write_all(&frame(4, Kind::Data, b"de")).await.unwrap();
        timeout(WAIT, async {
            while link.heard() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(link.heard(), 2);
    }

    const WAIT: Duration = Duration::from_secs(20);

    /// Both ends of one link over a pipe of a small size (so the writer has to wait, and
    /// frames gather behind it, as on a busy connection).
    fn pair() -> ((Link, Incoming), (Link, Incoming)) {
        let (a, b) = tokio::io::duplex(8192);
        (link(a, true), link(b, false))
    }

    /// Everything a stream is sent until its end.
    async fn all(rx: &mut Rx) -> std::io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        while let Some(more) = rx.read().await? {
            bytes.extend_from_slice(&more);
        }
        Ok(bytes)
    }

    /// A link that has used its last stream number is down, so a client that finds it so dials a new one.
    #[tokio::test]
    async fn a_link_with_no_stream_numbers_left_goes_down() {
        let ((near, _), _far) = pair();
        near.0.state().next = u32::MAX - 2;
        assert!(near.open().is_ok());
        assert!(!near.is_down());
        assert!(near.open().is_err());
        assert!(near.is_down());
    }

    #[tokio::test]
    async fn many_clients_bytes_arrive_in_order_for_each_stream_never_mixed() {
        const STREAMS: u32 = 40;
        const CHUNKS: u32 = 150;
        let ((near, _), (_far, mut incoming)) = pair();
        // The far side reads each stream it is given to its end, and checks it.
        let reader = tokio::spawn(async move {
            let mut readers = Vec::new();
            for _ in 0..STREAMS {
                let Stream { tx, mut rx } = incoming.accept().await.unwrap();
                readers.push(tokio::spawn(async move {
                    let _tx = tx;
                    let bytes = all(&mut rx).await.unwrap();
                    // A chunk is its stream's number, its own number and filler of its own size.
                    let mut at = 0;
                    let (mut which, mut next) = (None, 0);
                    while at < bytes.len() {
                        let id = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
                        let seq = u32::from_be_bytes(bytes[at + 4..at + 8].try_into().unwrap());
                        let size = usize::from(bytes[at + 8]);
                        assert_eq!(*which.get_or_insert(id), id, "another stream's bytes");
                        assert_eq!(seq, next, "out of order");
                        assert!(bytes[at + 9..at + 9 + size].iter().all(|&b| b == id as u8));
                        (at, next) = (at + 9 + size, next + 1);
                    }
                    assert_eq!(next, CHUNKS);
                    which.unwrap()
                }));
            }
            let mut got = Vec::new();
            for reader in readers {
                got.push(reader.await.unwrap());
            }
            got.sort();
            got
        });
        for id in 0..STREAMS {
            let Stream { mut tx, .. } = near.open().unwrap();
            tokio::spawn(async move {
                for seq in 0..CHUNKS {
                    let size = (seq * 37 + id) % 200;
                    let mut chunk = [id.to_be_bytes().as_slice(), &seq.to_be_bytes(), &[size as u8]].concat();
                    chunk.resize(chunk.len() + size as usize, id as u8);
                    tx.write(&chunk).await.unwrap();
                }
                tx.end();
            });
        }
        let got = timeout(WAIT, reader).await.expect("a stream that never ended").unwrap();
        assert_eq!(got, (0..STREAMS).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn a_stream_not_read_holds_its_window_and_holds_back_no_other() {
        let ((near, _), (_far, mut incoming)) = pair();
        let (mut slow, _slow_rx) = {
            let Stream { tx, rx } = near.open().unwrap();
            (tx, rx)
        };
        let Stream {
            tx: _slow_far_tx,
            rx: mut slow_far,
        } = incoming.accept().await.unwrap();
        let Stream {
            tx: mut busy,
            rx: mut busy_rx,
        } = near.open().unwrap();
        let Stream {
            tx: mut busy_far,
            rx: mut busy_far_rx,
        } = incoming.accept().await.unwrap();

        // The slow stream's sender: as much as it can, in chunks, counted as they pass.
        let sent = Arc::new(AtomicUsize::new(0));
        let sender = {
            let sent = sent.clone();
            tokio::spawn(async move {
                for _ in 0..(3 * WINDOW / 1000) {
                    slow.write(&[1; 1000]).await.unwrap();
                    sent.fetch_add(1000, Ordering::SeqCst);
                }
                slow.end();
            })
        };
        // It stops at its window (never past it) and waits: nobody reads it.
        let held = WINDOW / 1000 * 1000;
        timeout(WAIT, async {
            while sent.load(Ordering::SeqCst) < held {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("it stopped short of its window");

        // Another stream on the same link answers at once meanwhile, both ways.
        timeout(WAIT, async {
            for turn in 0..50u8 {
                busy.write(&[turn; 100]).await.unwrap();
                assert_eq!(busy_far_rx.read().await.unwrap().unwrap(), [turn; 100]);
                busy_far.write(&[turn; 10]).await.unwrap();
                assert_eq!(busy_rx.read().await.unwrap().unwrap(), [turn; 10]);
            }
        })
        .await
        .expect("a stream not read held back another");
        assert_eq!(sent.load(Ordering::SeqCst), held, "it went on past its window");

        // Read, and it goes on to its end, all of it.
        let bytes = timeout(WAIT, all(&mut slow_far))
            .await
            .expect("no credit given back")
            .unwrap();
        assert_eq!(bytes.len(), 3 * WINDOW / 1000 * 1000);
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn a_peer_that_sends_past_a_window_has_its_stream_reset() {
        let (raw, theirs) = tokio::io::duplex(1 << 20);
        let (_link, mut incoming) = link(theirs, false);
        let (mut raw_read, mut raw_write) = tokio::io::split(raw);
        let mut frames = frame(1, Kind::Open, &[]);
        for _ in 0..(WINDOW / MAX_DATA + 1) {
            frames.extend(frame(1, Kind::Data, &[9; MAX_DATA]));
        }
        raw_write.write_all(&frames).await.unwrap();
        let Stream { mut rx, .. } = incoming.accept().await.unwrap();
        // Nobody reads: the window's worth is kept, and the stream is reset at the next.
        let mut header = [0; HEADER];
        timeout(WAIT, async {
            loop {
                raw_read.read_exact(&mut header).await.unwrap();
                if header[4] == Kind::Reset as u8 {
                    break;
                }
            }
        })
        .await
        .expect("no reset for a stream past its window");
        assert_eq!(&header[..4], &1u32.to_be_bytes());
        let mut kept = 0;
        while let Ok(Some(bytes)) = rx.read().await {
            kept += bytes.len();
        }
        assert!(kept <= WINDOW, "{kept} bytes kept");
        assert!(rx.read().await.is_err());
    }

    #[tokio::test]
    async fn an_end_is_passed_on_and_the_other_way_goes_on() {
        let ((near, _), (_far, mut incoming)) = pair();
        let Stream { mut tx, mut rx } = near.open().unwrap();
        let Stream {
            tx: mut far_tx,
            rx: mut far_rx,
        } = incoming.accept().await.unwrap();
        tx.write(b"request").await.unwrap();
        tx.end();
        assert_eq!(timeout(WAIT, all(&mut far_rx)).await.unwrap().unwrap(), b"request");
        // The far side's end of the stream is open still: an answer, then its own end.
        far_tx.write(b"answer").await.unwrap();
        far_tx.end();
        assert_eq!(timeout(WAIT, all(&mut rx)).await.unwrap().unwrap(), b"answer");
        assert!(rx.read().await.unwrap().is_none());
        // Written on after its end: refused, and not passed on.
        assert!(tx.write(b"more").await.is_err());
    }

    #[tokio::test]
    async fn a_reset_is_passed_on_to_both_halves_and_no_other_stream() {
        let ((near, _), (_far, mut incoming)) = pair();
        let Stream { mut tx, mut rx } = near.open().unwrap();
        let Stream {
            tx: mut far_tx,
            rx: mut far_rx,
        } = incoming.accept().await.unwrap();
        let Stream {
            tx: mut other,
            rx: mut other_rx,
        } = near.open().unwrap();
        let Stream {
            tx: mut other_far,
            rx: mut other_far_rx,
        } = incoming.accept().await.unwrap();
        tx.write(b"some").await.unwrap();
        tx.reset();
        // Its own side and the far side: errors, not an end.
        assert!(rx.read().await.is_err());
        assert!(tx.write(b"more").await.is_err());
        let far_ends = timeout(WAIT, async {
            while far_rx.read().await?.is_some() {}
            Ok::<(), std::io::Error>(())
        });
        assert!(far_ends.await.unwrap().is_err());
        assert!(far_tx.write(b"answer").await.is_err());
        // The other stream goes on.
        other.write(b"a").await.unwrap();
        assert_eq!(other_far_rx.read().await.unwrap().unwrap(), b"a");
        other_far.write(b"b").await.unwrap();
        assert_eq!(other_rx.read().await.unwrap().unwrap(), b"b");
    }

    #[tokio::test]
    async fn a_stream_dropped_before_its_end_resets_the_far_side_and_a_finished_one_does_not() {
        let ((near, _), (far, mut incoming)) = pair();
        let gone = near.open().unwrap();
        let Stream { rx: mut far_rx, .. } = incoming.accept().await.unwrap();
        drop(gone);
        assert!(timeout(WAIT, all(&mut far_rx)).await.unwrap().is_err());
        // Both ends passed: dropping then sends nothing, and the streams are forgotten.
        let Stream { mut tx, mut rx } = near.open().unwrap();
        let Stream {
            tx: mut far_tx,
            rx: mut far_rx,
        } = incoming.accept().await.unwrap();
        tx.end();
        far_tx.end();
        assert!(all(&mut far_rx).await.unwrap().is_empty() && all(&mut rx).await.unwrap().is_empty());
        timeout(WAIT, async {
            while near.streams() + far.streams() > 0 {
                tokio::task::yield_now().await
            }
        })
        .await
        .expect("a finished stream kept in the table");
    }

    #[tokio::test]
    async fn a_link_that_goes_down_resets_its_streams_and_opens_no_more() {
        let (a, b) = tokio::io::duplex(8192);
        let (near, _) = link(a, true);
        let Stream { mut tx, mut rx } = near.open().unwrap();
        drop(b);
        assert!(timeout(WAIT, rx.read()).await.unwrap().is_err());
        assert!(tx.write(b"x").await.is_err());
        assert!(near.open().is_err());
    }

    #[tokio::test]
    async fn streams_are_capped_and_the_far_side_refuses_what_it_has_no_room_for() {
        let ((near, _), (_far, _incoming)) = pair();
        // Nobody accepts on the far side: its queue of waiting streams is short, the rest are reset.
        let mut opened = Vec::new();
        for _ in 0..(ACCEPTING + 10) {
            opened.push(near.open().unwrap());
        }
        for Stream { rx, .. } in &mut opened[ACCEPTING..] {
            assert!(timeout(WAIT, rx.read()).await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn one_writer_takes_what_waits_of_many_streams_in_one_write() {
        let ((near, _), (far, mut incoming)) = pair();
        let mut readers = Vec::new();
        for _ in 0..20 {
            let Stream { mut tx, .. } = near.open().unwrap();
            let Stream { rx: mut far_rx, .. } = incoming.accept().await.unwrap();
            readers.push(tokio::spawn(async move { all(&mut far_rx).await.unwrap().len() }));
            tokio::spawn(async move {
                for _ in 0..200 {
                    tx.write(&[3; 100]).await.unwrap();
                }
                tx.end();
            });
        }
        for reader in readers {
            assert_eq!(timeout(WAIT, reader).await.unwrap().unwrap(), 200 * 100);
        }
        let (frames, writes) = near.counts();
        assert!(
            frames >= 20 * 200 && frames > writes * 2,
            "{frames} frames in {writes} writes"
        );
        let _ = far;
    }

    #[tokio::test]
    async fn a_socket_joined_to_a_stream_is_passed_both_ways_to_its_end() {
        use tokio::net::{TcpListener, TcpStream};
        let ((near, _), (_far, mut incoming)) = pair();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        // The far side's socket echoes; the near side's clients are five sockets.
        tokio::spawn(async move {
            while let Some(stream) = incoming.accept().await {
                tokio::spawn(async move {
                    stream.join(TcpStream::connect(at).await.unwrap()).await;
                });
            }
        });
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = client.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_at = echo.local_addr().unwrap();
        let near2 = near.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = echo.accept().await {
                near2.open().unwrap().join(client).await;
            }
        });
        let mut clients = Vec::new();
        for n in 0..5u8 {
            clients.push(tokio::spawn(async move {
                let mut to = TcpStream::connect(echo_at).await.unwrap();
                let sent: Vec<u8> = (0..200_000u32).map(|i| (i as u8) ^ n).collect();
                let (mut read, mut write) = to.split();
                let send = async {
                    write.write_all(&sent).await.unwrap();
                    write.shutdown().await.unwrap();
                };
                let mut got = Vec::new();
                let (_, read) = tokio::join!(send, read.read_to_end(&mut got));
                read.unwrap();
                assert!(got == sent, "client {n} got other bytes");
            }));
        }
        for client in clients {
            timeout(WAIT, client).await.expect("a client that got no end").unwrap();
        }
    }

    /// A peer that reads nothing, and sends one byte at a time to a stream whose reader reads each
    /// of them: the credits for them wait for the writer, which its full pipe stops, and are a credit
    /// a quarter window, not one for each read, so what waits stays bounded and the link stays up.
    #[tokio::test]
    async fn a_peer_that_never_reads_cannot_grow_the_credits_queued_to_it_without_end() {
        const BYTES: usize = 200_000;
        let (near_io, mut far) = tokio::io::duplex(8192);
        let (near, mut incoming) = link(near_io, true);
        far.write_all(&frame(2, Kind::Open, b"")).await.unwrap();
        let mut stream = timeout(WAIT, incoming.accept()).await.unwrap().unwrap();
        let read = Arc::new(AtomicUsize::new(0));
        let counted = read.clone();
        tokio::spawn(async move {
            while let Ok(Some(bytes)) = stream.rx.read().await {
                counted.fetch_add(bytes.len(), Ordering::SeqCst);
            }
        });
        let one = frame(2, Kind::Data, b"x");
        for _ in 0..BYTES {
            far.write_all(&one).await.unwrap();
        }
        timeout(WAIT, async {
            while read.load(Ordering::SeqCst) < BYTES {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("every byte is read");
        assert!(
            !near.is_down(),
            "a peer that reads nothing, sending small data, is not a flood"
        );
        let queued = near.0.queued.load(Ordering::Relaxed);
        assert!(
            queued <= BYTES / (WINDOW / 4) + 1,
            "{queued} credits wait: one for each quarter window"
        );
    }

    /// The next frame the far end is sent, as its stream, kind and bytes.
    async fn read_frame(far: &mut tokio::io::DuplexStream) -> (u32, Kind, Vec<u8>) {
        let mut head = [0; HEADER];
        far.read_exact(&mut head).await.unwrap();
        let kind = Kind::from(head[4]).expect("a frame of the link");
        let mut bytes = vec![0; usize::from(u16::from_be_bytes([head[5], head[6]]))];
        far.read_exact(&mut bytes).await.unwrap();
        (u32::from_be_bytes(head[..4].try_into().unwrap()), kind, bytes)
    }

    /// A far end that reads nothing for a while, while many streams send small frames each within
    /// its window: the frames wait for the writer, and that is no flood, so the link stays up and,
    /// once the far end reads, every byte of every stream arrives in order (T-1415).
    #[tokio::test]
    async fn a_stalled_writer_with_many_small_honest_streams_keeps_the_link_up_and_loses_nothing() {
        const STREAMS: usize = 256;
        const FRAMES: usize = 200;
        const SIZE: usize = 64;
        let (near_io, mut far) = tokio::io::duplex(8192);
        let (near, _incoming) = link(near_io, true);
        let mut opened = Vec::new();
        for _ in 0..STREAMS {
            opened.push(near.open().unwrap());
        }
        for round in 0..FRAMES {
            for (n, stream) in opened.iter_mut().enumerate() {
                stream.tx.write(&[(n as u8) ^ (round as u8); SIZE]).await.unwrap();
            }
        }
        // (Nothing has been read at the far end: the writer is stalled, and the frames wait.)
        assert!(!near.is_down(), "a stalled writer does not take the link down");
        let mut got = vec![Vec::new(); STREAMS];
        let mut seen = 0;
        while seen < STREAMS * FRAMES * SIZE {
            let (stream, kind, bytes) = timeout(WAIT, read_frame(&mut far)).await.expect("a frame in time");
            if kind == Kind::Data {
                seen += bytes.len();
                got[(stream as usize - 1) / 2].extend(bytes);
            }
        }
        for (n, bytes) in got.iter().enumerate() {
            let want: Vec<u8> = (0..FRAMES)
                .flat_map(|round| [(n as u8) ^ (round as u8); SIZE])
                .collect();
            assert!(*bytes == want, "stream {n} lost or reordered bytes");
        }
        assert!(!near.is_down(), "the link is up after the stall");
    }

    /// A reader gives credit back a quarter window at a time, not for each read: small reads cost the
    /// peer no credit until a quarter window is read on (T-1415).
    #[tokio::test]
    async fn a_reader_gives_credit_a_quarter_window_at_a_time_not_per_read() {
        let (near_io, mut far) = tokio::io::duplex(65536);
        let (_near, mut incoming) = link(near_io, true);
        far.write_all(&frame(2, Kind::Open, b"")).await.unwrap();
        let mut stream = timeout(WAIT, incoming.accept()).await.unwrap().unwrap();
        for _ in 0..64 {
            far.write_all(&frame(2, Kind::Data, b"x")).await.unwrap();
        }
        for _ in 0..64 {
            assert_eq!(stream.rx.read().await.unwrap().unwrap().len(), 1);
        }
        let mut credits = 0;
        while let Ok((_, kind, _)) = timeout(Duration::from_millis(200), read_frame(&mut far)).await {
            credits += usize::from(kind == Kind::Credit);
        }
        assert_eq!(credits, 0, "64 bytes read is under a quarter window: no credit yet");
        for _ in 0..17 {
            far.write_all(&frame(2, Kind::Data, &[7; 1024])).await.unwrap();
        }
        for _ in 0..17 {
            stream.rx.read().await.unwrap().unwrap();
        }
        let (_, kind, _) = timeout(WAIT, read_frame(&mut far))
            .await
            .expect("a credit once a quarter is read");
        assert_eq!(kind, Kind::Credit);
    }

    /// Stops the writer in a write: a far end that reads nothing, and one frame of 16 KiB on stream 1
    /// (more than the pipe holds), which the writer has taken and is writing when this returns.
    async fn stalled_writer(near: &Link) -> Stream {
        let mut first = near.open().unwrap();
        first.tx.write(&[1; 16 * 1024]).await.unwrap();
        timeout(WAIT, async {
            while near.counts().1 < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the writer took the frame");
        first
    }

    /// A far end that reads nothing forges credit for bytes this end's writer has not taken yet: that is
    /// a protocol error, and resets the stream it is for. (A window check alone lets a forged credit
    /// refill the window again and again, so this end sends without end; K-05 review.)
    #[tokio::test]
    async fn a_credit_for_bytes_the_writer_has_not_taken_resets_its_stream() {
        let (near_io, mut far) = tokio::io::duplex(8192);
        let (near, _incoming) = link(near_io, true);
        let _first = stalled_writer(&near).await;
        // Stream 3 queues 1 KiB that the stalled writer has not taken, and the far end credits it.
        let mut second = near.open().unwrap();
        second.tx.write(&[2; 1024]).await.unwrap();
        far.write_all(&frame(3, Kind::Credit, &1024u32.to_be_bytes()))
            .await
            .unwrap();
        let read = timeout(WAIT, second.rx.read())
            .await
            .expect("the forged credit resets the stream at once");
        assert!(read.is_err(), "a credit for bytes not taken is refused");
        assert!(!near.is_down(), "the link stays up: one stream is reset");
    }

    /// A Reset received from the far end drops the bytes this side has queued for that stream: they are not
    /// sent after it (the far end does not want them). K-05 review.
    #[tokio::test]
    async fn a_reset_received_from_the_far_end_drops_the_bytes_queued_for_its_stream() {
        let (near_io, mut far) = tokio::io::duplex(8192);
        let (near, _incoming) = link(near_io, true);
        let _first = stalled_writer(&near).await;
        let mut second = near.open().unwrap();
        second.tx.write(&[2; 1024]).await.unwrap();
        far.write_all(&frame(3, Kind::Reset, b"")).await.unwrap();
        // (Processed before the writer goes on: the stream reads as reset.)
        assert!(timeout(WAIT, second.rx.read()).await.unwrap().is_err());
        // A sentinel stream queued after it: once its byte arrives, the writer has passed the reset stream's.
        let mut sentinel = near.open().unwrap();
        sentinel.tx.write(b"x").await.unwrap();
        let mut sent = 0;
        loop {
            let (stream, kind, bytes) = timeout(WAIT, read_frame(&mut far)).await.expect("a frame in time");
            if stream == 3 && kind == Kind::Data {
                sent += bytes.len();
            }
            if stream == 5 && kind == Kind::Data {
                break;
            }
        }
        assert_eq!(
            sent, 0,
            "a reset stream's bytes that waited for the writer are dropped, not sent"
        );
    }

    /// This side resets a stream whose `+` is queued behind a stalled writer: the `+` goes out first, and
    /// then the Reset, so the far end knows the reply was given before the stream is over. The opener
    /// relies on it (services.rs: before its `+`, a stream resets for nothing else). K-05 review.
    #[tokio::test]
    async fn a_local_reset_sends_the_bytes_queued_before_it() {
        let (near_io, mut far) = tokio::io::duplex(8192);
        let (near, _incoming) = link(near_io, true);
        let _first = stalled_writer(&near).await;
        let mut second = near.open().unwrap();
        second.tx.write(b"+").await.unwrap();
        second.tx.reset();
        let mut got = Vec::new();
        loop {
            let (stream, kind, bytes) = timeout(WAIT, read_frame(&mut far)).await.expect("a frame in time");
            if stream == 3 && kind == Kind::Data {
                got.extend(bytes);
            }
            if stream == 3 && kind == Kind::Reset {
                break;
            }
        }
        assert_eq!(got, b"+", "the `+` goes out before the Reset");
    }

    /// A far end that never reads, and opens and resets streams in a loop while this end writes a window
    /// into each: what waits for the writer is bounded, so the link goes down at the bound (K-05 review).
    #[tokio::test]
    async fn a_far_end_that_opens_and_resets_in_a_loop_takes_the_link_down_at_the_bound() {
        const BOUND: usize = 1 << 20;
        let (near_io, mut far) = tokio::io::duplex(8192);
        let (near, _incoming) = link_with_bytes(near_io, true, BOUND);
        // The writer is stalled first, so that nothing the loop queues is taken: the bytes of each reset
        // stream stay counted for as long as the link lives.
        let _first = stalled_writer(&near).await;
        let mut cycles = 0usize;
        // (Kept, so that this end does not reset them itself: only the far end's reset does.)
        let mut kept = Vec::new();
        while let Ok(mut stream) = near.open() {
            if stream.tx.write(&[0; WINDOW]).await.is_err() {
                break;
            }
            // (`_first` is stream 1, so the loop's streams are 3, 5, ...)
            let id = 2 * cycles as u32 + 3;
            if far.write_all(&frame(id, Kind::Reset, b"")).await.is_err() {
                break;
            }
            // The Reset is processed before the next open: the stream reads as reset (or the link is down).
            timeout(WAIT, stream.rx.read())
                .await
                .expect("the Reset is processed")
                .ok();
            kept.push(stream);
            cycles += 1;
        }
        assert!(near.is_down(), "{cycles} cycles, and the link is still up");
        assert!(
            cycles <= BOUND / WINDOW + 1,
            "the link went down past the bound: {cycles} cycles"
        );
    }

    /// The bound is sized from the streams a link holds at most (`receive::STREAMS`), each with a window,
    /// each of its bytes charged its allocation besides (K-05 review).
    #[test]
    fn the_byte_bound_is_sized_from_the_streams_a_link_holds() {
        assert_eq!(
            MAX_QUEUED_BYTES,
            crate::services::receive::STREAMS * WINDOW * (1 + DATA_CHARGE)
        );
    }
}
