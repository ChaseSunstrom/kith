//! The UDP and TCP servers and the forwarder.

use crate::cache::{Cache, Key};
use crate::wire::{self, Query, REFUSED};
use crate::{Answer, Chase, Cidr, Zones, answer, servfail};
use std::collections::{BTreeSet, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::time::{sleep, timeout};

/// How long each upstream gets to answer.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
/// How long an answer of ours waits for the upstreams to add to it.
const CHASE_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a TCP client gets to send a query, or to take a reply.
const IDLE: Duration = Duration::from_secs(10);
const MAX_TCP_CONNECTIONS: usize = 64;
/// UDP queries being forwarded at once; more are dropped.
const MAX_FORWARDS: usize = 128;
/// Open TCP connections from one client IP.
pub(crate) const TCP_PER_IP: usize = 8;
/// Forwards in flight (UDP and TCP) for one client IP.
const FORWARDS_PER_IP: usize = 16;
/// A TCP connection ends after this long in all, or after this many queries.
const TCP_LIFETIME: Duration = Duration::from_secs(60);
pub(crate) const TCP_QUERIES: usize = 100;

type ZonesRx = watch::Receiver<Arc<Zones>>;

/// How many of something each client IP holds. An entry lives only while it is held.
#[derive(Clone, Default)]
pub(crate) struct PerIp(Arc<Mutex<HashMap<IpAddr, usize>>>);

/// One unit held for `ip`; dropping it gives the unit back.
pub(crate) struct Held(PerIp, IpAddr);

impl PerIp {
    /// A unit for `ip`, unless it already holds `max`.
    pub(crate) fn take(&self, ip: IpAddr, max: usize) -> Option<Held> {
        let ip = ip.to_canonical();
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(ip).or_default();
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(Held(self.clone(), ip))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut m = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// Whether a client may use the forwarder: one in `allowed`, or, when that is empty, one on a
/// loopback, private, link-local or unique-local address.
/// The local networks, for a list that is to hold them and more: a list takes their place.
pub const LOCAL_NETWORKS: [&str; 8] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

pub(crate) fn may_forward(ip: IpAddr, allowed: &[Cidr]) -> bool {
    let ip = ip.to_canonical();
    if !allowed.is_empty() {
        return allowed.iter().any(|n| n.contains(ip));
    }
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local(),
    }
}

#[derive(Clone)]
struct Shared {
    zones: ZonesRx,
    upstreams: watch::Receiver<Arc<[SocketAddr]>>,
    forwarders: Arc<[Cidr]>,
    forwards: PerIp,
    slot_log: Arc<Throttle>,
    cache: Arc<Cache>,
}

/// What the cache has for a query that is to go upstream, and the key to keep the reply under.
struct Cached {
    key: Option<Key>,
    /// The cache's generation when the question was looked up, before any upstream is asked.
    generation: u64,
    hit: Option<Vec<u8>>,
}

/// `at`, where an IPv4 address in IPv6's clothes is the IPv4 one it is.
fn plain(at: SocketAddr) -> SocketAddr {
    SocketAddr::new(at.ip().to_canonical(), at.port())
}

impl Shared {
    /// The resolvers to ask now for `from`: not another server of ours for one of those.
    fn upstreams(&self, from: IpAddr) -> Arc<[SocketAddr]> {
        let all = self.upstreams.borrow().clone();
        let peers = &self.zones.borrow().peers;
        let from = from.to_canonical();
        if !peers.iter().any(|peer| peer.ip() == from) {
            return all;
        }
        all.iter().copied().filter(|up| !peers.contains(&plain(*up))).collect()
    }

    /// Looks `query` up in the cache.
    fn cached(&self, query: &[u8]) -> Cached {
        // A question with options of its own goes to the upstreams with them, and what comes
        // back may be for that client alone (its subnet) or echo what is its own (a cookie):
        // it is neither looked up nor kept.
        let key = Query::parse(query).filter(|q| !q.edns_options).map(|q| Key::new(&q));
        let generation = self.cache.generation();
        let hit = key.as_ref().and_then(|k| self.cache.get(k, query, Instant::now()));
        Cached { key, generation, hit }
    }

    /// Keeps an upstream's `reply` under `key`, asked under `generation` (the cache takes only what
    /// it should, and not what was asked before it was last cleared).
    fn keep(&self, key: Option<Key>, generation: u64, reply: &[u8]) {
        if let Some(key) = key {
            self.cache.put_since(key, reply, Instant::now(), generation);
        }
    }
}

/// Serves DNS on `udp` and `tcp` until the task is dropped. Names outside `zones` go to each of
/// `upstreams` in turn, for clients in `forwarders` (or, when empty, on local networks), and what
/// they answer is kept in `cache`; the zones and the upstreams in their watch channels can be
/// replaced while it runs.
pub async fn serve(
    udp: UdpSocket,
    tcp: TcpListener,
    zones: ZonesRx,
    upstreams: watch::Receiver<Arc<[SocketAddr]>>,
    forwarders: Vec<Cidr>,
    cache: Arc<Cache>,
) {
    let shared = shared(zones, upstreams.clone(), forwarders, cache.clone());
    tokio::join!(
        serve_udp(udp, shared.clone()),
        serve_tcp(tcp, shared),
        forget_on_change(upstreams, cache)
    );
}

/// Empties the cache when the resolvers change: what it holds was asked of the old ones, and a node
/// that moves to another network must not be told them. A list told again unchanged is no change.
/// Lives as long as [`serve`] does.
async fn forget_on_change(mut upstreams: watch::Receiver<Arc<[SocketAddr]>>, cache: Arc<Cache>) {
    let mut last = upstreams.borrow().clone();
    while upstreams.changed().await.is_ok() {
        let now = upstreams.borrow_and_update().clone();
        if now != last {
            cache.clear();
            last = now;
        }
    }
    std::future::pending::<()>().await
}

/// Serves DNS on one more UDP socket (the house address's: see kithd's home), the same zones
/// and upstreams as `serve`, until the task is dropped.
pub async fn serve_udp_on(
    udp: UdpSocket,
    zones: ZonesRx,
    upstreams: watch::Receiver<Arc<[SocketAddr]>>,
    forwarders: Vec<Cidr>,
    cache: Arc<Cache>,
) {
    serve_udp(udp, shared(zones, upstreams, forwarders, cache)).await;
}

fn shared(
    zones: ZonesRx,
    upstreams: watch::Receiver<Arc<[SocketAddr]>>,
    forwarders: Vec<Cidr>,
    cache: Arc<Cache>,
) -> Shared {
    Shared {
        zones,
        upstreams,
        forwarders: forwarders.into(),
        forwards: PerIp::default(),
        slot_log: Arc::default(),
        cache,
    }
}

async fn serve_udp(sock: UdpSocket, sh: Shared) {
    let sock = Arc::new(sock);
    let slots = Arc::new(Semaphore::new(MAX_FORWARDS));
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
            sleep(Duration::from_millis(50)).await;
            continue;
        };
        let zs = sh.zones.borrow().clone();
        match answer(&buf[..n], from.ip(), &zs, true) {
            Answer::Drop => {}
            Answer::Reply(r) => {
                let _ = sock.send_to(&r, from).await;
            }
            Answer::Forward if !may_forward(from.ip(), &sh.forwarders) => {
                let _ = sock.send_to(&wire::failure(&buf[..n], REFUSED), from).await;
            }
            Answer::Chase(c) => {
                // Asking upstream costs a forward slot; with none to spare (or for a client that
                // may not forward) the CNAME goes out alone.
                let allowed = may_forward(from.ip(), &sh.forwarders);
                let held = allowed
                    .then(|| {
                        slots
                            .clone()
                            .try_acquire_owned()
                            .ok()
                            .zip(sh.forwards.take(from.ip(), FORWARDS_PER_IP))
                    })
                    .flatten();
                let Some(held) = held else {
                    if allowed {
                        sh.slot_log.no_slot(from.ip());
                    }
                    let _ = sock.send_to(&c.plain(), from).await;
                    continue;
                };
                let (sock, upstreams) = (sock.clone(), sh.upstreams(from.ip()));
                tokio::spawn(async move {
                    let _ = sock.send_to(&chase(&c, &upstreams, false).await, from).await;
                    drop(held);
                });
            }
            Answer::Forward => {
                let limit = Query::parse(&buf[..n]).map_or(512, |q| q.udp_limit());
                // A name asked lately is answered here, with no slot and nothing sent upstream.
                let Cached { key, generation, hit } = sh.cached(&buf[..n]);
                if let Some(hit) = hit {
                    let _ = sock.send_to(&wire::truncate(hit, limit), from).await;
                    continue;
                }
                let (Ok(permit), Some(held)) = (
                    slots.clone().try_acquire_owned(),
                    sh.forwards.take(from.ip(), FORWARDS_PER_IP),
                ) else {
                    continue;
                };
                let zones = sh.zones.borrow().clone();
                let (query, sock, upstreams, sh) =
                    (buf[..n].to_vec(), sock.clone(), sh.upstreams(from.ip()), sh.clone());
                tokio::spawn(async move {
                    let (reply, _) = forward(&query, &upstreams, &zones.peers, false, UPSTREAM_TIMEOUT).await;
                    sh.keep(key, generation, &reply);
                    let _ = sock.send_to(&wire::truncate(reply, limit), from).await;
                    drop((permit, held));
                });
            }
        }
    }
}

async fn serve_tcp(listener: TcpListener, sh: Shared) {
    let slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    let conns = PerIp::default();
    loop {
        let Ok((stream, from)) = listener.accept().await else {
            sleep(Duration::from_millis(50)).await;
            continue;
        };
        let (Ok(permit), Some(held)) = (slots.clone().try_acquire_owned(), conns.take(from.ip(), TCP_PER_IP)) else {
            continue;
        };
        let sh = sh.clone();
        tokio::spawn(async move {
            let _ = timeout(TCP_LIFETIME, tcp_connection(stream, from, sh)).await;
            drop((permit, held));
        });
    }
}

/// Fails with TimedOut when `f` takes over `IDLE`.
async fn within<T>(f: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(IDLE, f)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// Answers queries on one connection until the client stops, errs, goes idle or sends `TCP_QUERIES`.
async fn tcp_connection(mut s: TcpStream, from: SocketAddr, sh: Shared) -> io::Result<()> {
    for _ in 0..TCP_QUERIES {
        let query = within(read_frame(&mut s)).await?;
        let zs = sh.zones.borrow().clone();
        let reply = match answer(&query, from.ip(), &zs, false) {
            Answer::Drop => return Ok(()),
            Answer::Reply(r) => r,
            Answer::Chase(c) => {
                let allowed = may_forward(from.ip(), &sh.forwarders);
                match allowed.then(|| sh.forwards.take(from.ip(), FORWARDS_PER_IP)).flatten() {
                    Some(_held) => chase(&c, &sh.upstreams(from.ip()), true).await,
                    None => {
                        if allowed {
                            sh.slot_log.no_slot(from.ip());
                        }
                        c.plain()
                    }
                }
            }
            Answer::Forward if !may_forward(from.ip(), &sh.forwarders) => wire::failure(&query, REFUSED),
            Answer::Forward => match sh.cached(&query) {
                Cached { hit: Some(hit), .. } => hit,
                Cached { key, generation, .. } => match sh.forwards.take(from.ip(), FORWARDS_PER_IP) {
                    Some(_held) => {
                        let upstreams = sh.upstreams(from.ip());
                        let (reply, _) = forward(&query, &upstreams, &zs.peers, true, UPSTREAM_TIMEOUT).await;
                        sh.keep(key, generation, &reply);
                        reply
                    }
                    None => servfail(&query),
                },
            },
        };
        within(write_frame(&mut s, &reply)).await?;
    }
    Ok(())
}

/// One message with its 2-byte length. Anything shorter than a header ends the connection.
async fn read_frame(s: &mut (impl AsyncReadExt + Unpin)) -> io::Result<Vec<u8>> {
    let mut len = [0; 2];
    s.read_exact(&mut len).await?;
    let mut msg = vec![0; usize::from(u16::from_be_bytes(len))];
    if msg.len() < 12 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    s.read_exact(&mut msg).await?;
    Ok(msg)
}

async fn write_frame(s: &mut (impl AsyncWriteExt + Unpin), msg: &[u8]) -> io::Result<()> {
    let len = u16::try_from(msg.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut frame = len.to_be_bytes().to_vec();
    frame.extend(msg);
    s.write_all(&frame).await
}

/// A random 16-bit id, from the keys std seeds its hash maps with.
fn random_id() -> u16 {
    RandomState::new().hash_one(0u8) as u16
}

/// Asks each upstream in turn (over TCP when the client used it, so no truncation) and returns
/// the first reply, or SERVFAIL. Each ask has its own random id; the reply gets the client's back.
/// (SERVFAIL of one of `peers`, the servers of ours, says that it may not ask further: the next is asked.)
async fn forward(
    query: &[u8],
    upstreams: &[SocketAddr],
    peers: &BTreeSet<SocketAddr>,
    tcp: bool,
    wait: Duration,
) -> (Vec<u8>, Option<SocketAddr>) {
    for &up in upstreams {
        let Some(sent) = wire::for_upstream(query, random_id()) else {
            break;
        };
        let ask = async {
            if tcp {
                ask_tcp(&sent, up).await
            } else {
                ask_udp(&sent, up).await
            }
        };
        match timeout(wait, ask).await {
            Ok(Ok(reply)) if reply.get(3).is_some_and(|flags| flags & 0xF == 2) && peers.contains(&plain(up)) => {}
            Ok(Ok(mut reply)) => {
                reply[..2].copy_from_slice(&query[..2]);
                return (reply, Some(up));
            }
            failed if SILENT.ready(Instant::now()) => {
                eprintln!("{}", unanswered(up, wait, failed.ok().and_then(Result::err)));
            }
            _ => {}
        }
    }
    (servfail(query), None)
}

/// Holds the line about an upstream that gave nothing to one a minute, all upstreams together.
static SILENT: Throttle = Throttle(Mutex::new(None));

/// What is said (on stderr) of an upstream that gave no answer: which one, and why.
pub(crate) fn unanswered(up: SocketAddr, wait: Duration, why: Option<io::Error>) -> String {
    let waited = match wait < Duration::from_secs(1) {
        true => format!("{} ms", wait.as_millis()),
        false => format!("{} s", wait.as_secs()),
    };
    let why = why.map_or(format!("no answer in {waited}"), |e| e.to_string());
    format!("kith-dns: upstream {up}: {why}: the next is asked, or the answer is SERVFAIL (said once a minute)")
}

/// The head start an upstream gets before the next one is asked, while it has not answered.
const HEAD_START: Duration = Duration::from_millis(250);

/// What one upstream has said to a chase's ask.
enum Said {
    /// Not asked yet, or asked and no answer yet.
    Pending,
    /// The ask failed: it could not be sent, or the connection broke.
    Failed,
    /// SERVFAIL, REFUSED or another error: passed over while others are open, and kept as the last resort.
    Bad(Vec<u8>),
    /// NXDOMAIN, or NOERROR with no records: a later upstream must not beat it while an earlier one is in time.
    Empty(Vec<u8>),
    /// NOERROR with records, or a reply cut short (TC): the chase asks that upstream again over TCP.
    Good(Vec<u8>),
}

impl Said {
    fn of(reply: Vec<u8>) -> Said {
        // `answers` has checked the reply is at least a header long.
        let (rcode, records) = (reply[3] & 0x0F, u16::from_be_bytes([reply[6], reply[7]]));
        let truncated = reply[2] & 0x02 != 0;
        match rcode {
            0 if records > 0 || truncated => Said::Good(reply),
            0 | 3 => Said::Empty(reply),
            _ => Said::Bad(reply),
        }
    }

    fn reply(self) -> Option<Vec<u8>> {
        match self {
            Said::Bad(r) | Said::Empty(r) | Said::Good(r) => Some(r),
            Said::Pending | Said::Failed => None,
        }
    }
}

/// What the answers so far settle, in configured order.
enum Pick {
    /// The upstream at this index: its answer is the chase's.
    Take(usize),
    /// An earlier upstream is still in its time.
    Wait,
    /// Nothing is pending and nothing is usable: only the last resort is left.
    Done,
}

fn pick(said: &[Said], out_of_time: bool) -> Pick {
    let mut blocked = false;
    for (i, s) in said.iter().enumerate() {
        match s {
            // Records from a later upstream are taken as they come, even while an earlier one is in its time.
            Said::Good(_) => return Pick::Take(i),
            // An empty answer waits for every earlier upstream still in its time.
            Said::Empty(_) if !blocked => return Pick::Take(i),
            Said::Pending if !out_of_time => blocked = true,
            _ => {}
        }
    }
    match blocked {
        true => Pick::Wait,
        false => Pick::Done,
    }
}

/// The reply of `said`, with the client's id back, and the upstream that gave it.
fn taken(query: &[u8], said: Said, up: SocketAddr) -> (Vec<u8>, Option<SocketAddr>) {
    let mut reply = said.reply().unwrap_or_default();
    reply[..2].copy_from_slice(&query[..2]);
    (reply, Some(up))
}

/// Asks the upstreams in their configured order, until `deadline`, and returns the reply the chase uses
/// and the upstream that gave it (SERVFAIL, with none, when none did). Each upstream after the first is asked
/// a head start after the one before, or at once when that one fails, so a silent one does not hold back the
/// next. Records are taken as they come; an empty answer waits for the earlier upstreams still in their time;
/// SERVFAIL and REFUSED are passed over, and kept as the last resort. Each ask has its own random id.
/// `silent` is given each upstream that had its head start and no answer yet when the chase was settled, and
/// how long it had: a later one's answer does not hide that it says nothing.
pub(crate) async fn ask_together(
    query: &[u8],
    upstreams: &[SocketAddr],
    tcp: bool,
    deadline: tokio::time::Instant,
    silent: &mut impl FnMut(SocketAddr, Duration),
) -> (Vec<u8>, Option<SocketAddr>) {
    let mut asks = tokio::task::JoinSet::new();
    let mut said: Vec<Said> = upstreams.iter().map(|_| Said::Pending).collect();
    let mut asked_at: Vec<Option<tokio::time::Instant>> = vec![None; upstreams.len()];
    let mut next = 0;
    let mut next_at = tokio::time::Instant::now();
    while tokio::time::Instant::now() < deadline {
        // Nothing left to ask and nothing in flight: no reason to wait out the deadline.
        if next == upstreams.len() && asks.is_empty() {
            break;
        }
        let now = tokio::time::Instant::now();
        if next < upstreams.len() && now >= next_at {
            let Some(sent) = wire::for_upstream(query, random_id()) else {
                break;
            };
            let (i, up) = (next, upstreams[next]);
            asks.spawn(async move {
                let reply = match tcp {
                    true => ask_tcp(&sent, up).await,
                    false => ask_udp(&sent, up).await,
                };
                (i, reply)
            });
            asked_at[i] = Some(now);
            next += 1;
            next_at = now + HEAD_START;
        }
        let wake = match next < upstreams.len() {
            true => next_at.min(deadline),
            false => deadline,
        };
        tokio::select! {
            done = asks.join_next(), if !asks.is_empty() => {
                if let Some(Ok((i, reply))) = done {
                    said[i] = match reply {
                        Ok(reply) => Said::of(reply),
                        Err(e) => {
                            let waited = asked_at[i].map_or(Duration::ZERO, |at| deadline.saturating_duration_since(at));
                            if SILENT.ready(Instant::now()) {
                                eprintln!("{}", unanswered(upstreams[i], waited, Some(e)));
                            }
                            Said::Failed
                        }
                    };
                    if matches!(said[i], Said::Failed | Said::Bad(_)) && i + 1 == next {
                        next_at = tokio::time::Instant::now();
                    }
                }
            }
            _ = tokio::time::sleep_until(wake) => {}
        }
        match pick(&said, false) {
            Pick::Take(i) => {
                // (Those before it only: one asked after it lost by the order, not by its silence.)
                let now = tokio::time::Instant::now();
                for (before, s) in said.iter().enumerate().take(i) {
                    let had = asked_at[before].map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
                    if matches!(s, Said::Pending) && had >= HEAD_START {
                        silent(upstreams[before], had);
                    }
                }
                return taken(query, said.swap_remove(i), upstreams[i]);
            }
            Pick::Wait => {}
            Pick::Done => break,
        }
    }
    // The deadline: the upstreams that never answered are said so, and the answers so far are taken, the
    // pending ones out of their time.
    for (i, s) in said.iter().enumerate() {
        if let (Said::Pending, Some(at)) = (s, asked_at[i]) {
            silent(upstreams[i], deadline.saturating_duration_since(at));
        }
    }
    if let Pick::Take(i) = pick(&said, true) {
        return taken(query, said.swap_remove(i), upstreams[i]);
    }
    match said.into_iter().enumerate().find(|(_, s)| matches!(s, Said::Bad(_))) {
        Some((i, s)) => taken(query, s, upstreams[i]),
        None => (servfail(query), None),
    }
}

/// The zone's answer with what the upstreams say for its CNAME's target (one question, over TCP
/// when the client used it, or when the UDP answer came back truncated); the CNAME alone when
/// they say nothing useful.
async fn chase(c: &Chase, upstreams: &[SocketAddr], tcp: bool) -> Vec<u8> {
    let ask = c.ask();
    // (One deadline for the whole chase: the answer and a TCP retry share it. The CNAME is ours to give:
    // it does not wait on every upstream's full patience.)
    let deadline = tokio::time::Instant::now() + CHASE_TIMEOUT;
    // (Through the one throttle: a dead resolver costs every chase its head start, and is said once a minute.)
    let mut silent = |up, had| {
        if SILENT.ready(Instant::now()) {
            eprintln!("{}", unanswered(up, had, None));
        }
    };
    let (reply, answered) = ask_together(&ask, upstreams, tcp, deadline, &mut silent).await;
    let Some(up) = answered else {
        return c.plain();
    };
    // TC: the rest did not fit in a datagram. It is asked again over TCP of the upstream that answered,
    // with the time that is left; if that does not answer, what UDP gave stays.
    if !tcp && reply[2] & 0x02 != 0 {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (whole, _) = forward(&ask, &[up], &BTreeSet::new(), true, left).await;
        if u16::from(whole[3] & 0xF) != wire::SERVFAIL {
            return c.finish(&whole);
        }
    }
    c.finish(&reply)
}

/// Lets a message through at most once a minute.
#[derive(Default)]
pub(crate) struct Throttle(Mutex<Option<Instant>>);

impl Throttle {
    pub(crate) fn ready(&self, now: Instant) -> bool {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let due = last.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(60));
        if due {
            *last = Some(now);
        }
        due
    }

    /// Says (on stderr) that a chase from `ip` went out as the CNAME alone for want of a slot.
    fn no_slot(&self, ip: IpAddr) {
        if self.ready(Instant::now()) {
            eprintln!("kith-dns: no forward slot for {ip}: answering a CNAME chase without its target's records");
        }
    }
}

/// Whether `reply` answers `sent`: a response with the same id and the same question.
fn answers(sent: &[u8], reply: &[u8]) -> bool {
    let ask = |b: &[u8]| wire::question(b).map(|q| (q.0, q.1, q.2));
    reply.len() >= 12
        && reply[..2] == sent[..2]
        && reply[2] & 0x80 != 0
        && ask(sent).is_some()
        && ask(sent) == ask(reply)
}

async fn ask_udp(query: &[u8], up: SocketAddr) -> io::Result<Vec<u8>> {
    // A fresh socket on a random port, connected so the kernel drops datagrams from anyone else.
    let sock = UdpSocket::bind(if up.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    sock.connect(up).await?;
    sock.send(query).await?;
    let mut buf = vec![0; usize::from(u16::MAX)];
    loop {
        let n = sock.recv(&mut buf).await?;
        if answers(query, &buf[..n]) {
            return Ok(buf[..n].to_vec());
        }
    }
}

async fn ask_tcp(query: &[u8], up: SocketAddr) -> io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(up).await?;
    write_frame(&mut s, query).await?;
    let reply = read_frame(&mut s).await?;
    if answers(query, &reply) {
        Ok(reply)
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}
