//! Nodes talking to nodes: the API over TLS on TCP, where both ends show a
//! certificate from the cluster CA, and how a new node gets one.
//!
//! ```text
//! GET  /v1/ca                          -> the CA certificate (PEM)     no certificate needed
//! GET  /v1/ca/mdns                     -> the .kith.local root (PEM)   local socket only (`kith ca export --mdns`)
//! GET  /v1/ca/lan                      -> the LAN CA certificate (PEM)   local socket only (`kith ca export`)
//! POST /v1/join {token, name, port}    -> {ca, cert, key}              no certificate needed
//! POST /v1/claim {token, name, publicKey?} -> {ca, cert, key?}        no certificate needed
//! POST /v1/tokens                      -> {token}                      local socket, or an Identity that may apply Nodes, Roles and RoleBindings
//! POST /v1/identities/<name>/certificate {publicKey?} -> {ca, cert, key?}   local socket only
//! GET  /v1/cluster                    -> {node, leader, voters, learners, applied, mesh}   local socket only
//! GET  /v1/clock                       -> this node's time, microseconds since 1970   members only (`clock`)
//! ```
//! Raft (`raft.rs`), which gives every node its own copy of the store, is for members
//! only. The resource API is for members and for Identities with a certificate, who
//! may do what their Roles allow (`access.rs`).
//

use crate::pki::{self, Identity};
use crate::{Shared, api};
use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::serve::IncomingStream;
use axum::{Json, Router};
use kith_store::Command;
use kith_store::openraft::error::{CheckIsLeaderError, RaftError};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_rustls::server::TlsStream;

/// This node as a member of a cluster.
pub struct Cluster {
    /// As this node was made or joined. Its certificate is the one it began with: what it shows
    /// now is `live` (the same key, so every print of it is the same).
    pub me: Identity,
    /// The certificate this node shows, as a server and as a client: swapped when it is renewed
    /// (`renew`), with no restart.
    pub live: Arc<pki::Live>,
    /// Held by the node that can admit others.
    pub ca: Option<pki::Ca>,
    pub tokens: pki::Tokens,
    /// Tokens of another use: who sends one becomes the cluster's first admin (`--claim`).
    pub claims: pki::Tokens,
    joining: tokio::sync::Mutex<()>,
    /// Calls other nodes as this one: any node of the cluster is taken at the address. Only for
    /// calls that carry nothing for one node alone; the rest go through [`Cluster::to`].
    pub client: reqwest::Client,
    /// The clients [`Cluster::to`] made, by node name: each with the print it was pinned to.
    pinned: std::sync::Mutex<std::collections::HashMap<String, (Option<String>, reqwest::Client)>>,
    /// What the voters this node last knew said of a node it has not heard of, by its name and
    /// the print of its key ([`vouched`]).
    vouched: std::sync::Mutex<std::collections::HashMap<(String, String), Kept>>,
    /// The keys `POST /v1/peers` is making here and has made lately (`people.rs`).
    pub keys: crate::people::Making,
}

type Fallible<T> = Result<T, String>;

fn client(ca: &str, me: Option<Arc<pki::Live>>) -> Fallible<reqwest::Client> {
    client_for(ca, me, None)
}

/// A client that calls one node as `me`: no other node's certificate is taken at its address.
pub(crate) fn client_for(ca: &str, me: Option<Arc<pki::Live>>, pin: Option<pki::Held>) -> Fallible<reqwest::Client> {
    timed_client(ca, me, pin, Duration::from_secs(5))
}

fn timed_client(
    ca: &str,
    me: Option<Arc<pki::Live>>,
    pin: Option<pki::Held>,
    connect: Duration,
) -> Fallible<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .use_preconfigured_tls(pki::client_config(ca, me, pin)?)
        .connect_timeout(connect)
        .no_proxy();
    builder.build().map_err(|e| format!("setting up the node client: {e}"))
}

impl Cluster {
    pub fn new(me: Identity, ca: Option<pki::Ca>) -> Fallible<Cluster> {
        let live = pki::Live::new(&me)?;
        Ok(Cluster {
            client: client(&me.ca, Some(live.clone()))?,
            live,
            me,
            ca,
            tokens: pki::Tokens::default(),
            claims: pki::Tokens::default(),
            joining: tokio::sync::Mutex::new(()),
            pinned: Default::default(),
            vouched: Default::default(),
            keys: Default::default(),
        })
    }

    /// A client that calls the node `to` and no other: its certificate must be that node's by
    /// name, and by the key its Node names where it names one. One per node (a new one when
    /// the key changes), so a connection kept open is not made again for each call.
    pub fn to(&self, to: &crate::view::Upstream) -> Fallible<reqwest::Client> {
        self.to_name(&to.name, to.certificate.clone())
    }

    /// [`Cluster::to`] of the node called `name` whose Node names the key `print`, if it does.
    pub fn to_name(&self, name: &str, print: Option<String>) -> Fallible<reqwest::Client> {
        self.pin_to(
            name.to_string(),
            pki::Who::Name(name.to_string()),
            print,
            Duration::from_secs(5),
        )
    }

    /// Establish the pinned session before the comparison's request
    /// deadline. A late HTTP reply must never count as a missing voter.
    pub(crate) fn for_comparison(&self, name: &str, print: String) -> Fallible<reqwest::Client> {
        self.pin_to(
            format!("/{name}"),
            pki::Who::Name(name.to_string()),
            Some(print),
            Duration::from_millis(750),
        )
    }

    /// A client that calls the voter whose id in Raft is `id`, for a voter that has no Node in
    /// the store: its certificate must be for a node name that gives that id. That is weaker than
    /// [`Cluster::to`]: any name the CA issued whose id it is will do, and a Node of a name
    /// that is not the voter's cannot have it, as `join` refuses an id that is taken.
    pub fn to_voter(&self, id: kith_store::NodeId) -> Fallible<reqwest::Client> {
        // (Not a node name, so `forget_but` knows these apart.)
        self.pin_to(format!("#{id}"), pki::Who::Id(id), None, Duration::from_secs(5))
    }

    fn pin_to(
        &self,
        key: String,
        who: pki::Who,
        print: Option<String>,
        connect: Duration,
    ) -> Fallible<reqwest::Client> {
        let mut made = self.pinned.lock().expect("nothing panics holding the pinned clients");
        if let Some((kept, client)) = made.get(&key)
            && *kept == print
        {
            return Ok(client.clone());
        }
        let client = timed_client(
            &self.me.ca,
            Some(self.live.clone()),
            Some((who, print.clone())),
            connect,
        )?;
        made.insert(key, (print, client.clone()));
        Ok(client)
    }

    /// Forget the clients of nodes that are no more (`is_node` says which are), so what [`Cluster::to`]
    /// holds is as big as the nodes there are, whatever Nodes came and went. (The clients of a
    /// voter, by id, are left as they are: one for each id Raft has ever had as a member, which
    /// only an admin's changes make.)
    pub fn forget_but(&self, is_node: impl Fn(&str) -> bool) {
        let mut made = self.pinned.lock().expect("nothing panics holding the pinned clients");
        made.retain(|key, _| key.starts_with('#') || is_node(key.strip_prefix('/').unwrap_or(key)));
    }
}

/// An error with what caused it: a refused certificate is the last of the chain, and names
/// the node that was called and who answered.
pub fn why(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

/// Whether our certificate check refused what answered (a certificate that is not the one
/// called): not a node that is not up yet, or a handshake cut short, which may be asked again.
fn refused_tls(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(e) = cause {
        if let Some(tls) = e.downcast_ref::<rustls::Error>() {
            // (The pinned check refuses with General; the CA's check with InvalidCertificate.)
            return matches!(tls, rustls::Error::InvalidCertificate(_) | rustls::Error::General(_));
        }
        // (An io::Error's source skips the error it wraps, and the handshake's error comes
        // wrapped twice: step into each.)
        cause = match e.downcast_ref::<std::io::Error>() {
            Some(io) => io.get_ref().map(|inner| inner as &(dyn std::error::Error + 'static)),
            None => e.source(),
        };
    }
    false
}

/// Who is on the other end of a TCP connection.
#[derive(Clone, Debug)]
pub struct Peer {
    pub addr: SocketAddr,
    /// Whose certificate it showed; `None` when it showed none.
    pub subject: Option<pki::Subject>,
    pub(crate) comparison: Option<Arc<ComparisonDeadline>>,
}

type Timer = Pin<Box<tokio::time::Sleep>>;

/// Shared by the connection and its peer. Only a comparison needs a
/// timer. Ordinary node traffic need not lock or poll one.
#[derive(Debug, Default)]
pub(crate) struct ComparisonDeadline {
    timer: std::sync::OnceLock<std::sync::Mutex<Option<Timer>>>,
}

impl ComparisonDeadline {
    pub(crate) fn set(&self, duration: Option<Duration>) {
        *self
            .timer
            .get_or_init(Default::default)
            .lock()
            .expect("comparison deadline") = duration.map(|d| Box::pin(tokio::time::sleep(d)));
    }

    fn expired(&self, cx: &mut Context<'_>) -> bool {
        self.timer.get().is_some_and(|timer| {
            timer
                .lock()
                .expect("comparison deadline")
                .as_mut()
                .is_some_and(|t| t.as_mut().poll(cx).is_ready())
        })
    }
}

/// A TLS connection. One from a caller without a certificate (a guest) keeps one of the
/// few guest slots and is cut off after `GUEST_TIME`: a join is two short requests.
pub struct Connection {
    stream: TlsStream<TcpStream>,
    guest: Option<(Slot, Timer)>,
    /// A node's: when the certificate it began with ends, or is as old as one may be; [`LATE_LINK`] where it
    /// was so from the start. It calls again, with its next one, or as one that is out of its time
    /// ([`late`]): held open, a connection (a stream on it) would outlast it. One for who reads and one for
    /// who writes ([`Side`]): they may be two tasks, and a timer wakes the last that asked it alone.
    until: Option<[Timer; 2]>,
    comparison: Option<Arc<ComparisonDeadline>>,
}

/// Which half of a connection asks.
#[derive(Clone, Copy)]
enum Side {
    Read,
    Write,
}

impl Connection {
    /// An error once a guest has outstayed its time, or a node's certificate has ended. And a node has
    /// a time limit while the transport holds a comparison, even if it is still making slow progress.
    fn check(&mut self, side: Side, cx: &mut Context<'_>) -> std::io::Result<()> {
        let guest = self.guest.as_mut().map(|(_, deadline)| deadline);
        let until = self.until.as_mut().map(|both| &mut both[side as usize]);
        let mut deadlines = guest.into_iter().chain(until);
        let late = deadlines.any(|deadline| deadline.as_mut().poll(cx).is_ready());
        if late || self.comparison.as_ref().is_some_and(|timer| timer.expired(cx)) {
            Err(std::io::ErrorKind::TimedOut.into())
        } else {
            Ok(())
        }
    }
}

impl AsyncRead for Connection {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        self.check(Side::Read, cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        self.check(Side::Write, cx)?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    // Let HTTP keep the original buffers queued until TLS consumes them.
    // Flattening a comparison would release its reservation on the copy.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.check(Side::Write, cx)?;
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.check(Side::Write, cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Accepts TCP connections and hands them on once TLS is up.
pub struct TlsListener {
    ready: mpsc::Receiver<(Connection, Peer)>,
    local: SocketAddr,
}

/// Handshakes in progress plus guest connections at once; more wait for a slot (`LINE` times as many).
/// Members are not counted: they are trusted, and few.
const GUESTS: usize = 64;
/// How long a handshake may take, and how long a guest connection may last.
const GUEST_TIME: Duration = Duration::from_secs(15);
/// How long a handshake may take once it has a slot (a connection waits `GUEST_TIME` for one first).
const SHAKE_TIME: Duration = Duration::from_secs(5);

/// Of the [`GUESTS`] slots, how many one address may hold: a host that opens connections
/// and says nothing fills its own share, and nobody else's.
const GUESTS_EACH: u32 = GUESTS as u32 / 8;

/// Extra handshakes for mesh nodes when ordinary slots are busy, two per node.
const MESH_SLOTS: usize = 8;

/// The handshakes of the people (peers of the people's device) have slots of their own, so that
/// a crowd of them leaves the others' [`GUESTS`] free (docs/adr-people.md, slice E2b).
const PEOPLE_GUESTS: usize = 16;

/// Of the [`PEOPLE_GUESTS`], how many one peer holds: eight peers fill the pool, not one.
const PEOPLE_GUESTS_EACH: u32 = 2;

/// How many slots each address holds now, how much of an IPv6 address is one (64 bits: a /64 is
/// one host's to hand out; a peer of the people has an address of its own, 128), and the most
/// one holds.
struct Crowd(
    std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, u32>>,
    u32,
    u32,
);

impl Crowd {
    fn new(bits: u32, each: u32) -> Crowd {
        Crowd(Default::default(), bits, each)
    }
}

/// The ordinary slots, the mesh reserve, and the people's pool on a node with `--people`.
struct Pools {
    others: Pool,
    members: Pool,
    people: Option<(std::net::Ipv6Addr, Pool)>,
}

/// One pool of slots, the line of connections that wait for one, and who holds what.
struct Pool {
    room: Arc<Semaphore>,
    line: Arc<Semaphore>,
    crowd: Arc<Crowd>,
}

/// How many times a pool's size may wait for a slot: a burst of trusted callers (a member's
/// requests, all at once, from one address) waits for its turn rather than being reset, and
/// what waits is still bounded.
const LINE: usize = 4;

impl Pool {
    fn new(size: usize, bits: u32, each: u32) -> Pool {
        Pool {
            room: Arc::new(Semaphore::new(size)),
            line: Arc::new(Semaphore::new(size * LINE)),
            crowd: Arc::new(Crowd::new(bits, each)),
        }
    }

    fn seat(&self, from: std::net::IpAddr) -> Option<Seat> {
        let place = self.crowd.place(from)?;
        Some(Seat {
            room: self.room.clone(),
            _line: self.line.clone().try_acquire_owned().ok()?,
            place,
        })
    }
}

impl Pools {
    fn new(people64: Option<std::net::Ipv6Addr>) -> Pools {
        Pools {
            others: Pool::new(GUESTS, 64, GUESTS_EACH),
            members: Pool::new(MESH_SLOTS, 128, 2),
            people: people64.map(|net| (net, Pool::new(PEOPLE_GUESTS, 128, PEOPLE_GUESTS_EACH))),
        }
    }

    fn people(&self, from: std::net::IpAddr) -> Option<&Pool> {
        self.people
            .as_ref()
            .and_then(|(net, pool)| crate::people::holds(*net, from).then_some(pool))
    }

    fn seat(&self, from: std::net::IpAddr) -> Option<Seat> {
        self.people(from).unwrap_or(&self.others).seat(from)
    }

    /// Pick a line without waiting in the accept loop. Only the first address of a node's /80
    /// may borrow the reserve. This buys time for TLS, never an identity.
    fn handshake(&self, mesh: Option<Ipv6Addr>, from: std::net::IpAddr) -> Option<(Seat, Option<Ipv6Addr>)> {
        let ordinary = self.seat(from);
        if ordinary.as_ref().is_none_or(|seat| seat.room.available_permits() == 0)
            && let (Some(mesh), std::net::IpAddr::V6(ip)) = (mesh, from)
            && kith_mesh::in_mesh(mesh, ip)
            && !kith_mesh::is_service_address(mesh, ip)
            && ip.octets()[10..] == [0, 0, 0, 0, 0, 1]
            && self.people(from).is_none()
            && let Some(seat) = self.members.seat(from)
        {
            return Some((seat, Some(ip)));
        }
        ordinary.map(|seat| (seat, None))
    }
}

/// Only the matching node certificate can finish a reserved handshake. Node admission
/// and authorization still take place at the request as on every other connection.
fn matches_member(ip: Ipv6Addr, subject: Option<&pki::Subject>) -> bool {
    let node = match subject {
        Some(pki::Subject::Late { node, .. }) => Some(&**node),
        subject => subject,
    };
    matches!(node, Some(pki::Subject::Node(name, ..)) if kith_mesh::node_address(ip, name) == ip)
}

/// A place in a pool's line.
struct Seat {
    room: Arc<Semaphore>,
    _line: OwnedSemaphorePermit,
    place: Place,
}

impl Seat {
    /// The slot, once there is one (the line is given up with it).
    async fn slot(self) -> Option<Slot> {
        Some((self.room.acquire_owned().await.ok()?, self.place))
    }
}

/// A guest slot and its address's hold on it.
type Slot = (OwnedSemaphorePermit, Place);

/// One address's hold on a slot, given back when dropped.
struct Place(Arc<Crowd>, Option<std::net::IpAddr>);

impl Crowd {
    /// A place for a connection from `from`, unless that address holds its share already.
    /// An IPv6 /64 is one address here (it is one host's to hand out), and this machine's
    /// own are not counted: only what runs on it can use them.
    fn place(self: &Arc<Crowd>, from: std::net::IpAddr) -> Option<Place> {
        use std::net::IpAddr;
        let from = from.to_canonical();
        if from.is_loopback() {
            return Some(Place(self.clone(), None));
        }
        let from = match from {
            IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << (128 - self.1))).into()),
            v4 => v4,
        };
        let mut held = self.0.lock().expect("nothing panics holding the crowd");
        let count = held.entry(from).or_default();
        if *count >= self.2 {
            return None;
        }
        *count += 1;
        Some(Place(self.clone(), Some(from)))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let Some(from) = self.1 else { return };
        let mut held = self.0.0.lock().expect("nothing panics holding the crowd");
        if let Some(count) = held.get_mut(&from) {
            *count -= 1;
            if *count == 0 {
                held.remove(&from);
            }
        }
    }
}

/// Has the kernel probe a connection that has been quiet for 15 s, three times 15 s apart, and
/// drop it when none is answered: a peer that vanished (powered off) ends what it held, such as
/// a run's tunnel (reqwest does the same for the connections this node makes). Best effort.
fn keep_alive(stream: &tokio::net::TcpStream) {
    use nix::sys::socket::{setsockopt, sockopt};
    let _ = setsockopt(stream, sockopt::KeepAlive, &true);
    let _ = setsockopt(stream, sockopt::TcpKeepIdle, &15);
    let _ = setsockopt(stream, sockopt::TcpKeepInterval, &15);
    let _ = setsockopt(stream, sockopt::TcpKeepCount, &3);
}

/// Whether a connection that came in to `local` on a socket bound to every address is one this
/// node answers: to an IPv4 address (or an IPv4 one in IPv6's clothes), to loopback, or to its own
/// address on the mesh (`mesh`). Not to another IPv6 address of the machine: a global one that
/// the router forwards to it has not been opened to the world by the IPv4 NAT it sat behind.
pub fn may_answer(local: SocketAddr, mesh: Ipv6Addr) -> bool {
    match local.ip().to_canonical() {
        IpAddr::V4(_) => true,
        IpAddr::V6(ip) => ip.is_loopback() || ip == mesh,
    }
}

/// Whether a connection is hung up on at once: the address it called (asked of the socket, not
/// the peer) is one [`may_answer`] refuses, or is not known, which is a no too. Never when
/// `mesh` is `None`: the socket is bound to one address.
fn hung_up_on(called: std::io::Result<SocketAddr>, mesh: Option<Ipv6Addr>) -> bool {
    mesh.is_some_and(|mesh| !called.is_ok_and(|to| may_answer(to, mesh)))
}

/// Listens for the node API, hanging up at once on a connection to an address of this machine that
/// [`may_answer`] refuses, when the socket is bound to every address and `mesh` is this node's
/// address on the mesh (`None`: no filter). With `people64` (given with `--people`), the people of
/// that /64 have a pool of handshakes of their own.
pub fn listen_on(
    tcp: TcpListener,
    config: Arc<rustls::ServerConfig>,
    mesh: Option<Ipv6Addr>,
    people64: Option<Ipv6Addr>,
) -> std::io::Result<TlsListener> {
    listen_pools(tcp, config, Pools::new(people64), mesh, LATE_LINK)
}

/// How long a connection lasts that began with a certificate out of its time: as one in its time may. Each
/// request on it is asked about ([`late`]), but one that goes on (a stream) only when it begins, and the node
/// asked may be cut off after that. (Not some hours: a volume's copy goes on for as long as it takes, and
/// begins again from nothing.)
const LATE_LINK: Duration = pki::NODE_LIFE;

/// How long a connection may last that began at `now` with the certificate `cert` of `subject`: of nodes
/// alone, and by the certificate.
fn lasts(
    subject: Option<&pki::Subject>,
    cert: Option<&rustls::pki_types::CertificateDer<'_>>,
    now: u64,
    late: Duration,
) -> Option<Duration> {
    match subject? {
        pki::Subject::Node(..) => pki::validity(cert?).map(|(from, to)| pki::counts_for(from, to, now)),
        pki::Subject::Late { .. } => Some(late),
        _ => None,
    }
}

fn listen_pools(
    tcp: TcpListener,
    config: Arc<rustls::ServerConfig>,
    pools: Pools,
    mesh: Option<Ipv6Addr>,
    late: Duration,
) -> std::io::Result<TlsListener> {
    let local = tcp.local_addr()?;
    let filter = mesh.filter(|_| local.ip().is_unspecified());
    let (tx, ready) = mpsc::channel(GUESTS + PEOPLE_GUESTS + MESH_SLOTS);
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    tokio::spawn(async move {
        loop {
            // Accepted before any slot is asked for: a crowd of the others holding every slot of
            // theirs must not keep a person's connection from being picked up.
            let Ok((stream, addr)) = tcp.accept().await else {
                // Out of file descriptors, most likely: let some close.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            keep_alive(&stream);
            // (Asked of the socket, not the peer: which of this machine's addresses it called.)
            if hung_up_on(stream.local_addr(), filter) {
                continue;
            }
            // An address that holds its share already, or a line that is full, is hung up on: it
            // waits for itself. The rest wait for a slot in their own task, not in this loop.
            let Some((seat, reserved)) = pools.handshake(mesh, addr.ip()) else {
                continue;
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                if let Some((slot, stream)) = served(seat, acceptor.accept(stream)).await {
                    let certs = stream.get_ref().1.peer_certificates();
                    let subject = certs.and_then(|certs| pki::shown_at(certs.first()?, kith_api::store::now()));
                    if reserved.is_some_and(|ip| !matches_member(ip, subject.as_ref())) {
                        return;
                    }
                    // Whoever the CA vouches for gives the slot back; a guest keeps it, for a short while.
                    // (An Identity or a node this node knows to be revoked never got here: `revoked`, in the handshake.)
                    let guest = subject
                        .is_none()
                        .then(|| (slot, Box::pin(tokio::time::sleep(GUEST_TIME))));
                    let cert = stream.get_ref().1.peer_certificates().and_then(|certs| certs.first());
                    let until = lasts(subject.as_ref(), cert, kith_api::store::now(), late);
                    let until = until.map(|left| [left; 2].map(|left| Box::pin(tokio::time::sleep(left))));
                    // (A voter's whose certificate is out of its time compares too.)
                    let comparison = matches!(&subject, Some(pki::Subject::Node(..) | pki::Subject::Late { .. }))
                        .then(|| Arc::new(ComparisonDeadline::default()));
                    let connection = Connection {
                        stream,
                        guest,
                        until,
                        comparison: comparison.clone(),
                    };
                    let _ = tx
                        .send((
                            connection,
                            Peer {
                                addr,
                                subject,
                                comparison,
                            },
                        ))
                        .await;
                }
            });
        }
    });
    Ok(TlsListener { ready, local })
}

/// Waits for the seat's slot (at most `GUEST_TIME`), then runs `shake` (the handshake) with a
/// fresh `SHAKE_TIME` of its own: one that waited its turn is not left without time to speak, and a
/// client that connects and says nothing holds a slot only that long.
//
// ponytail: loopback is not capped by address (`Crowd::place`), only by the line, so a process
// of this machine can fill the others' line; it is the machine's own.
async fn served<T>(seat: Seat, shake: impl Future<Output = std::io::Result<T>>) -> Option<(Slot, T)> {
    let slot = tokio::time::timeout(GUEST_TIME, seat.slot()).await.ok()??;
    Some((slot, tokio::time::timeout(SHAKE_TIME, shake).await.ok()?.ok()?))
}

impl axum::serve::Listener for TlsListener {
    type Io = Connection;
    type Addr = Peer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(accepted) => accepted,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Peer> {
        Ok(Peer {
            comparison: None,
            addr: self.local,
            subject: None,
        })
    }
}

impl Connected<IncomingStream<'_, TlsListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Peer {
        stream.remote_addr().clone()
    }
}

type Refusal = (StatusCode, Json<serde_json::Value>);

pub(crate) fn refuse(status: StatusCode, why: impl std::fmt::Display) -> Refusal {
    (status, Json(serde_json::json!({ "error": why.to_string() })))
}

fn cluster(shared: &Shared) -> Result<&Cluster, Refusal> {
    let none = || {
        refuse(
            StatusCode::NOT_FOUND,
            "this kithd is not part of a cluster (start it with --listen)",
        )
    };
    shared.cluster.as_ref().ok_or_else(none)
}

pub const EVICTED: &str = "this certificate is not a node of this cluster's any more: its Node was deleted, or the \
     name has joined again with another";

/// Set when the node API listens on every IPv6 address (the mesh's too): the node says so under
/// `status.mesh.api`, and the leader may then move its address onto the mesh (`raft::to_mesh`).
pub static SERVES_MESH: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by `--admit-deleted-nodes`: [`admitted`] says yes to every node certificate.
pub static ADMIT_DELETED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Does the certificate for the key `key` (DER) still stand for the node `name`? Its Node
/// has to be in the store this node has, admitted (a Node made by hand never joined), and
/// to name that key: a name that joined again got another. A Node from before certificates
/// were written down names none, and stands by its name.
pub fn admitted(shared: &Shared, name: &str, key: &[u8]) -> bool {
    if ADMIT_DELETED.load(std::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    let state = shared.store.lock().expect("a handler panicked holding the store");
    stands(&state.store, name, &pki::key_print(key))
}

/// Is the certificate `cert` one this node knows to be revoked: a node's whose Node was deleted
/// (or joined again with another key), an Identity's whose `publicKey` is another now? Asked in
/// the TLS handshake ([`pki::served`]), so one that is revoked is refused before a request is
/// read, and not only when its request is checked ([`members_only`], [`crate::access`]). It says
/// yes only on what this node's store shows: a node that is not caught up yet (it has not heard
/// of the Node, [`behind`]) or an Identity it has not heard of says no, and the request is
/// checked as before. A Workload's pod certificate lasts two hours and is checked per request.
pub fn revoked(shared: &Shared, cert: &rustls::pki_types::CertificateDer<'_>) -> bool {
    if ADMIT_DELETED.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    let Some(cluster) = &shared.cluster else {
        return false;
    };
    // (Read before the store, as in `catching_up`.)
    let applied = applied(shared);
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let store = &state.store;
    match pki::subject_of(cert) {
        Some(pki::Subject::Node(name, key, born)) => match store.get(&node_key(&name)) {
            None => !behind(store, &cluster.me.name, applied, &name, born),
            Some(node) => {
                let named = node.status.as_ref().and_then(|status| status["certificate"].as_str());
                named.is_some_and(|named| named != pki::key_print(&key))
            }
        },
        Some(pki::Subject::User(name, key)) => store.get(&format!("Identity/{name}")).is_some_and(|identity| {
            !identity.spec["publicKey"]
                .as_str()
                .is_some_and(|pem| pki::same_key(pem, &key))
        }),
        _ => false,
    }
}

/// [`admitted`], asked of a store, for the key whose print is `print`.
pub(crate) fn stands(store: &kith_api::store::Store, name: &str, print: &str) -> bool {
    let node = store.get(&node_key(name));
    let Some(status) = node.and_then(|node| node.status.as_ref()) else {
        return false;
    };
    let joined = status["raftId"].is_string();
    joined && status["certificate"].as_str().is_none_or(|named| named == print)
}

/// What the leader sends a node to bring its store up to date, and what asks for its vote:
/// the only routes a node this one has not heard of is let into ([`unheard`]).
const CATCHING_UP: [&str; 3] = ["/v1/raft/append", "/v1/raft/vote", "/v1/raft/snapshot"];

/// Is `path` one of those routes, is there no Node `name` in the store of the node `me`,
/// which has applied its log up to `applied`, and can this node not know that one was deleted? A node that was away while
/// another joined must take what that one sends it (it may lead by now), or it would never
/// catch up. A certificate from a join says by which index of the store its Node was there
/// (`born`): a store that is past it had the Node, and it is gone. One that says none (the
/// node the cluster started on, whose Node is older than every join; a certificate from
/// before this) is unheard of only by a node that has not heard of itself: one that has
/// just joined, or the one that was deleted.
fn unheard(store: &kith_api::store::Store, me: &str, applied: u64, path: &str, name: &str, born: Option<u64>) -> bool {
    CATCHING_UP.contains(&path) && behind(store, me, applied, name, born)
}

/// [`unheard`] on any route: whether the store of `me` is too far behind to know of `name`.
fn behind(store: &kith_api::store::Store, me: &str, applied: u64, name: &str, born: Option<u64>) -> bool {
    store.get(&node_key(name)).is_none()
        && match born {
            Some(born) => applied < born,
            None => store.get(&node_key(me)).is_none(),
        }
}

/// The index of the store this node has applied.
fn applied(shared: &Shared) -> u64 {
    shared.raft.metrics().borrow().last_applied.map_or(0, |log| log.index)
}

/// [`unheard`], asked of this node.
fn catching_up(shared: &Shared, path: &str, name: &str, born: Option<u64>) -> bool {
    let Some(cluster) = &shared.cluster else {
        return false;
    };
    // (Read before the store: an index that is a moment old only says "behind" a moment longer.)
    let applied = applied(shared);
    let state = shared.store.lock().expect("a handler panicked holding the store");
    unheard(&state.store, &cluster.me.name, applied, path, name, born)
}

/// How long the voters are given to say whether a node stands.
const ASKING: Duration = Duration::from_secs(2);
/// How long a voter's "no" is kept, and the most a "yes" is. (Tests keep every answer for as
/// long as they run, however slow the machine: what they count does not lapse midway.)
const KEPT: Duration = Duration::from_secs(if cfg!(test) { 600 } else { 30 });
/// How long no word is kept: the voters may be back in a moment.
const QUIET: Duration = Duration::from_secs(if cfg!(test) { 600 } else { 5 });
/// How many senders' answers are kept: a node is led by one at a time, and sent a store by it.
const VOUCHED: usize = 16;

type Asking = futures_util::future::Shared<futures_util::future::BoxFuture<'static, Option<bool>>>;

/// What the voters said of one sender, and until when it holds.
struct Kept {
    word: Word,
    until: std::time::Instant,
    /// The index its certificate says its Node was there by: a "yes" holds until this node is past it.
    born: Option<u64>,
}

enum Word {
    /// Being asked: what else that node sends meanwhile waits for the same answer.
    Asking(Asking),
    Yes,
    /// One said no, or none said either.
    No,
}

/// Forget what no longer holds at `now`, for a store applied up to `applied`.
fn keep(kept: &mut std::collections::HashMap<(String, String), Kept>, now: std::time::Instant, applied: u64) {
    kept.retain(|_, kept| {
        let past = matches!(kept.word, Word::Yes) && kept.born.is_some_and(|born| applied >= born);
        now < kept.until && !past
    });
}

/// Keep what the voters said (`said`, [`verdict`]) of `id`, at `now`, if what is kept of it is
/// still the asking that was to lapse at `until`: one that took longer was dropped by [`keep`],
/// and the asking that took its place has its own answer coming.
fn answered(
    kept: &mut std::collections::HashMap<(String, String), Kept>,
    id: &(String, String),
    until: std::time::Instant,
    said: Option<bool>,
    now: std::time::Instant,
) {
    let Some(kept) = kept.get_mut(id) else {
        return;
    };
    if matches!(kept.word, Word::Asking(_)) && kept.until == until {
        kept.word = if said == Some(true) { Word::Yes } else { Word::No };
        kept.until = now + if said.is_some() { KEPT } else { QUIET };
    }
}

/// Does a voter this node last knew say the node `name`, of the key `key`, stands, and none that
/// it does not? Asked of a node this one has not heard of ([`unheard`]): it was away, and the
/// sender joined since (it may lead by now) or was deleted since (it must not lead this node,
/// nor send it a store). Each sender is asked about once, whatever it sends meanwhile, and the
/// answer kept; a voter that does not answer, answers "not yet", or is of a build with no such
/// question says nothing either way. A node that knows of no voter at all (it has just joined)
/// takes the sender, as before: it has no one to ask.
async fn vouched(shared: &Arc<Shared>, name: &str, key: &[u8], born: Option<u64>) -> bool {
    let Some(cluster) = &shared.cluster else {
        return false;
    };
    let id = (name.to_string(), pki::key_print(key));
    let asking = {
        let mut kept = cluster.vouched.lock().expect("nothing panics holding what was vouched");
        let now = std::time::Instant::now();
        keep(&mut kept, now, applied(shared));
        match kept.get(&id).map(|kept| &kept.word) {
            Some(Word::Yes) => return true,
            Some(Word::No) => return false,
            Some(Word::Asking(asking)) => asking.clone(),
            None if kept.len() >= VOUCHED => return false,
            None => {
                let (shared, asked) = (shared.clone(), id.clone());
                let until = now + 2 * ASKING;
                // (A task of its own: a sender that hangs up does not leave it half asked.)
                let asked = tokio::spawn(async move {
                    // (Each voter is given ASKING, its answer read and all: no more is waited.)
                    let said = ask(&shared, &asked.0, &asked.1, born).await;
                    let cluster = shared.cluster.as_ref().expect("asked by a node of a cluster");
                    let mut kept = cluster.vouched.lock().expect("nothing panics holding what was vouched");
                    answered(&mut kept, &asked, until, said, std::time::Instant::now());
                    said
                });
                use futures_util::FutureExt;
                let asked = asked.map(|done| done.ok().flatten()).boxed().shared();
                let word = Word::Asking(asked.clone());
                kept.insert(id, Kept { word, until, born });
                asked
            }
        }
    };
    asking.await == Some(true)
}

/// What the voters this node last knew (not itself, and not the sender, whose word for itself is
/// worth nothing) say of the node `name` whose key has the print `print`: [`verdict`].
async fn ask(shared: &Shared, name: &str, print: &str, born: Option<u64>) -> Option<bool> {
    let me = kith_store::node_id(&shared.cluster.as_ref()?.me.name);
    let sender = kith_store::node_id(name);
    // Raft says which voters it has only once it has started: until then it seems to know none,
    // and that would take the sender. A call it answers comes after that.
    let started = shared.raft.with_raft_state(|_| ());
    if tokio::time::timeout(ASKING, started).await.is_err() {
        return None;
    }
    let voters: Vec<_> = {
        let metrics = shared.raft.metrics().borrow().clone();
        let membership = metrics.membership_config.membership();
        if membership.voter_ids().next().is_none() {
            return Some(true);
        }
        let asked = |id: &kith_store::NodeId| *id != me && *id != sender;
        let at = |id| Some((id, membership.get_node(&id)?.addr.clone()));
        membership.voter_ids().filter(asked).filter_map(at).collect()
    };
    let asked = voters.into_iter().map(|(id, address)| async move {
        // (Held to the voter's name, and to its key where this node's store names one.)
        let (client, _) = crate::raft::to_voter(shared, id).ok()?;
        let mut url = reqwest::Url::parse(&format!("https://{address}/v1/raft/stands")).ok()?;
        url.query_pairs_mut()
            .append_pair("name", name)
            .append_pair("key", print);
        if let Some(born) = born {
            url.query_pairs_mut().append_pair("born", &born.to_string());
        }
        let answer = client.get(url).timeout(ASKING).send().await.ok()?;
        answer.error_for_status().ok()?.json::<String>().await.ok()
    });
    verdict(&futures_util::future::join_all(asked).await)
}

/// No if any voter said so, yes if one did and none said no, and otherwise nothing.
fn verdict(said: &[Option<String>]) -> Option<bool> {
    let any = |word: &str| said.iter().any(|said| said.as_deref() == Some(word));
    if any("no") {
        Some(false)
    } else {
        any("yes").then_some(true)
    }
}

#[derive(Deserialize)]
struct Standing {
    name: String,
    key: String,
    born: Option<u64>,
}

/// Whether the certificate of the node `name` for the key whose print is `key` stands in this
/// node's store: "yes", "no", or "not yet" where this store is too far behind to know (as by
/// [`behind`]). Asked by a node that was away and is sent Raft's messages by a node it has not
/// heard of ([`vouched`]); answered only to a node that stands here (`members_only`).
async fn standing(State(shared): State<Arc<Shared>>, Query(asked): Query<Standing>) -> Json<&'static str> {
    let me = shared.cluster.as_ref().map_or("", |cluster| cluster.me.name.as_str());
    let applied = applied(&shared);
    let state = shared.store.lock().expect("a handler panicked holding the store");
    Json(if stands(&state.store, &asked.name, &asked.key) {
        "yes"
    } else if behind(&state.store, me, applied, &asked.name, asked.born) {
        "not yet"
    } else {
        "no"
    })
}

/// What a worker (`spec.trust`) is refused among the nodes' routes: the second hop of
/// `kith run`, the one hop for a pod (`kubectl exec`, `cp` and `port-forward`) and Raft's own messages, which only one that votes or leads sends.
const CONTROL_ONLY: [&str; 6] = [
    crate::continuity::PATH,
    "/v1/raft/append",
    "/v1/raft/vote",
    "/v1/raft/snapshot",
    RUN_HOP,
    POD_HOP,
];
const RUN_HOP: &str = "/v1/run-hop";
pub(crate) const POD_HOP: &str = "/v1/pod-hop";

/// Whether the Node `name` votes in the membership this node has. Raft's messages are taken
/// from a worker for as long as it does (it hands its vote over itself, `raft::next_change`):
/// refusing them the moment a voter is made a worker would cut a store's only voter off from
/// the others, with nothing left that could agree on putting it right.
pub(crate) fn votes(shared: &Shared, name: &str) -> bool {
    // (Its id in Raft is made from the name its certificate has: nothing a node can write.)
    let id = kith_store::node_id(name);
    let metrics = shared.raft.metrics().borrow().clone();
    metrics
        .membership_config
        .membership()
        .voter_ids()
        .any(|voter| voter == id)
}

/// What a node whose certificate is out of its time may ask wherever its Node stands: what brings the
/// nodes together again (Raft's messages, the pings and what a voter compares before it counts), the
/// time, and the next certificate.
const LATE: [&str; 8] = [
    "/v1/raft/append",
    "/v1/raft/vote",
    "/v1/raft/snapshot",
    "/v1/raft/stands",
    "/v1/ping",
    crate::continuity::PATH,
    "/v1/clock",
    crate::renew::PATH,
];
/// And what is asked by whoever has no certificate yet: a node that is out of its time is nobody there.
const OPEN: [&str; 5] = ["/v1/ca", "/v1/join", "/v1/claim", "/v1/unlock", "/v1/forget"];

const TOO_LATE: &str = "this node's certificate is out of its time, and no Node stands here with its key";
/// (Said with a 503: a node that hands on a write of its own asks again then, and takes a 401 for the end of it.
/// Who signed a write that is handed on, and whoever writes through a worker, is told, and asks again himself.)
const NOT_NOW: &str = "this node's certificate is out of its time, and the node asked is not in contact with a \
     majority just now, so it does not know the cluster's latest word on it: ask again";

/// What this node's store says of the Node of a certificate that is out of its time.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Here {
    /// It stands, with the key of the certificate.
    Stands,
    /// This node may be too far behind to have heard of it ([`behind`]).
    Unheard,
    /// It is gone, or names another key.
    Gone,
}

/// What a certificate that is out of its time comes to ([`takes_late`]).
#[derive(Debug, PartialEq)]
enum Taken {
    /// It is the node it names, held to all that node's requests are.
    Node,
    /// It would be, were this node current.
    NotNow,
    Nobody,
}

/// The one place that says where a certificate out of its time counts: a node's ([`pki::Subject::Late`]),
/// where its Node stands in this node's store (`here`), for [`LATE`]; and for the rest of what nodes ask
/// while this node is `current` by its own contact with a majority. Never anyone else's, and never where no
/// certificate is asked for ([`OPEN`]). One this node may not have heard of counts for [`CATCHING_UP`] alone,
/// where the voters are asked about it as about one in its time ([`vouched`]).
///
/// So a deleted node's is refused by whoever heard of the delete; and by whoever cannot hear of it, once its
/// days are over, for all but [`LATE`]. Not so where the deleted node still makes this one current: a voter,
/// if this node and it are a majority of the voters this node knows, or the control node a worker has its
/// view from. That lasts for as long as this node is cut off from the others: it cannot tell them from a
/// cluster whose issuer is dead and whose survivors are these two, and that one has to go on.
fn takes_late(subject: Option<&pki::Subject>, path: &str, here: Here, current: impl FnOnce() -> bool) -> Taken {
    let node = matches!(subject, Some(pki::Subject::Late { node, .. }) if matches!(**node, pki::Subject::Node(..)));
    if !node || OPEN.contains(&path) {
        return Taken::Nobody;
    }
    match here {
        Here::Stands if LATE.contains(&path) || current() => Taken::Node,
        Here::Stands => Taken::NotNow,
        Here::Unheard if CATCHING_UP.contains(&path) => Taken::Node,
        Here::Unheard | Here::Gone => Taken::Nobody,
    }
}

/// Whether the Node of the node certificate `subject` stands in `store` with the key it is for. (Unlike
/// [`stands`], not where the Node names no key.)
fn holds(store: &kith_api::store::Store, subject: &pki::Subject) -> bool {
    let pki::Subject::Node(name, key, _) = subject else {
        return false;
    };
    let status = store.get(&node_key(name)).and_then(|node| node.status.as_ref());
    status.is_some_and(|status| status["raftId"].is_string() && status["certificate"] == *pki::key_print(key))
}

/// What this node's store says of `node`, whose certificate has `ended` or is only as old as an ended one: an
/// ended one is held to the very key its Node names. (One that has years left is held to what it was before
/// there were short ones, [`admitted`]: a Node from before the keys were written down names none.)
fn here(shared: &Shared, node: &pki::Subject, ended: bool) -> Here {
    let pki::Subject::Node(name, key, born) = node else {
        return Here::Gone;
    };
    if !ended && admitted(shared, name, key) {
        return Here::Stands;
    }
    let me = shared.cluster.as_ref().map_or("", |cluster| cluster.me.name.as_str());
    // (Read before the store, as in `catching_up`.)
    let applied = applied(shared);
    let state = shared.store.lock().expect("a handler panicked holding the store");
    if holds(&state.store, node) {
        Here::Stands
    } else if behind(&state.store, me, applied, name, *born) {
        Here::Unheard
    } else {
        Here::Gone
    }
}

/// Whether the node certificate `cert`, shown in a handshake out of its time, is let through it: every
/// request is asked about then ([`late`]).
pub fn known(shared: &Shared, cert: &rustls::pki_types::CertificateDer<'_>) -> bool {
    pki::subject_of(cert).is_some_and(|subject| here(shared, &subject, true) != Here::Gone)
}

/// Is this node's store the cluster's latest, by what this node found out itself: a majority of the voters
/// answered calls it made to them? (Not by what anyone tells it of them.)
pub fn current_itself(shared: &Shared) -> bool {
    // (A worker that runs from a view called the control node that sends it, which is current itself.)
    if shared.view.borrow().is_some() {
        return crate::view::fresh(shared);
    }
    if !crate::raft::current(shared) {
        return false;
    }
    let metrics = shared.raft.metrics().borrow().clone();
    // (A leader's word is its voters' answers to its own appends, `raft::current_by`.)
    if metrics.current_leader == Some(metrics.id) {
        return true;
    }
    let voters: Vec<_> = metrics.membership_config.membership().voter_ids().collect();
    let answered = shared.members.answered(crate::raft::CURRENT);
    let reached = |id: &&kith_store::NodeId| **id == metrics.id || answered.contains(*id);
    crate::raft::majority_of(voters.len(), voters.iter().filter(reached).count())
}

/// Every request's first question: is it from a node whose certificate is out of its time, and is that taken
/// here ([`takes_late`])? Then it is from the node it names, and is held to all that node's requests are.
async fn late(State(shared): State<Arc<Shared>>, mut request: Request, next: Next) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<Peer>>()
        .map(|peer| peer.0.clone());
    if let Some(peer) = peer
        && let Some(pki::Subject::Late { node, ended }) = &peer.subject
    {
        let here = here(&shared, node, *ended);
        let current = || current_itself(&shared);
        match takes_late(peer.subject.as_ref(), request.uri().path(), here, current) {
            Taken::Node => {
                let subject = Some((**node).clone());
                // (All else the connection says of itself goes along.)
                request.extensions_mut().insert(ConnectInfo(Peer { subject, ..peer }));
            }
            Taken::NotNow => return refuse(StatusCode::SERVICE_UNAVAILABLE, NOT_NOW).into_response(),
            Taken::Nobody => {}
        }
    }
    next.run(request).await
}

async fn members_only(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    // A worker that runs from a view keeps no store: nothing of Raft's is its to take.
    let viewing = shared.view.borrow().is_some();
    if viewing && path.starts_with("/v1/raft/") {
        let why = "this node is a worker: it keeps a view of the store and takes no part in it";
        return refuse(StatusCode::FORBIDDEN, why).into_response();
    }
    // A node this one has not heard of is taken once a voter this one last knew vouches for it.
    let (known, unheard) = match &peer.subject {
        Some(pki::Subject::Node(name, key, born)) => {
            let known = admitted(&shared, name, key);
            (known, !known && catching_up(&shared, path, name, *born))
        }
        _ => (false, false),
    };
    let let_in = match &peer.subject {
        Some(pki::Subject::Node(name, key, born)) if unheard => vouched(&shared, name, key, *born).await,
        _ => known,
    };
    let (status, why) = match &peer.subject {
        Some(pki::Subject::Node(name, ..)) if let_in => {
            // A worker does not vote, is not followed, and its word for who asked is not taken.
            let worker = CONTROL_ONLY.contains(&path) && crate::access::worker(&shared, name);
            if worker
                && (path == RUN_HOP || path == POD_HOP || path == crate::continuity::PATH || !votes(&shared, name))
            {
                let why = format!("node {name} is a worker: only a control node sends this");
                if shared.audit.stranger() {
                    let who = crate::access::Caller::Node(name.clone());
                    let refused = Err(why.clone());
                    shared
                        .audit
                        .record(&who, request.method().as_str(), vec![path.to_string()], refused);
                }
                return refuse(StatusCode::FORBIDDEN, why).into_response();
            }
            // (What Raft's caller hears with every answer: the store format this kithd reads.)
            if !path.starts_with("/v1/raft/") {
                return next.run(request).await;
            }
            // Only lock the store on a trial boot, when the old slot may still
            // need to read it. Apply the same limit before decoding each chunk.
            let store = || {
                let state = shared.store.lock().expect("nothing panics holding the store");
                kith_store::format_of(&state.store)
            };
            let reads = crate::raft::reads(store, crate::os::on_trial());
            let mut answer = if path == "/v1/raft/snapshot"
                && let Err((status, why)) = crate::raft::check_snapshot_format(request.headers(), reads)
            {
                refuse(status, why).into_response()
            } else {
                crate::terms::SENDER.scope(name.clone(), next.run(request)).await
            };
            answer.headers_mut().insert(crate::raft::READS, reads.into());
            return answer;
        }
        Some(pki::Subject::Node(name, ..)) => {
            // (One a minute, as on the API.)
            if shared.audit.stranger() {
                let who = crate::access::Caller::Node(name.clone());
                let refused = Err(EVICTED.to_string());
                shared
                    .audit
                    .record(&who, request.method().as_str(), vec![path.to_string()], refused);
            }
            // (Unheard of and not vouched for: as a node it is, but not to be followed.)
            let status = if unheard {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::UNAUTHORIZED
            };
            (status, EVICTED)
        }
        Some(pki::Subject::Late { .. }) => (StatusCode::UNAUTHORIZED, TOO_LATE),
        Some(pki::Subject::User(..) | pki::Subject::Workload { .. }) => (
            StatusCode::FORBIDDEN,
            "this is for the cluster's nodes, not for an Identity",
        ),
        None => (
            StatusCode::UNAUTHORIZED,
            "a certificate from this cluster's CA is needed",
        ),
    };
    refuse(status, why).into_response()
}

/// What is served on the TCP port.
pub fn node_router(shared: Arc<Shared>) -> Router {
    let open = Router::new()
        .route("/v1/ca", get(ca))
        .route("/v1/join", post(join))
        .route("/v1/claim", post(claim))
        .route("/v1/unlock", post(crate::crypt::unlock))
        .route("/v1/forget", post(crate::crypt::forget))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(shared.clone());
    let ping = Router::new().route("/v1/ping", post(crate::members::ping));
    let ping = ping.layer(DefaultBodyLimit::max(64 << 10)).with_state(shared.clone());
    let callers = axum::middleware::from_fn_with_state(shared.clone(), crate::access::caller);
    let api = api::router(shared.clone()).layer(callers);
    // (The second hop of `kith run`: the caller was checked on the first node.)
    let hop = Router::new()
        .route("/v1/run-hop", post(api::run::hop))
        .route(POD_HOP, post(crate::pod_exec::hop))
        .route("/v1/raft/stands", get(standing))
        .route(
            crate::continuity::PATH,
            get(crate::continuity::serve).post(crate::continuity::readback::observed),
        )
        .route(crate::renew::PATH, post(crate::renew::issue))
        .route("/v1/clock", get(crate::clock::serve))
        .route("/v1/view", get(crate::view::serve))
        .route("/v1/node-metrics", get(crate::metrics::node))
        .route(
            "/v1/blob-copy/{name}",
            // (A package's files are 4 MB at most in all.)
            get(crate::blobs::copy)
                .put(crate::blobs::take)
                .layer(DefaultBodyLimit::max(8 << 20)),
        )
        // (A list of 32 bytes a piece: see `delta::PIECES`.)
        .route(
            "/v1/volume-copy/{namespace}/{name}",
            get(crate::replicas::copy)
                .post(crate::replicas::changes)
                .layer(DefaultBodyLimit::max(crate::delta::PIECES * 32)),
        )
        .route(
            "/v1/volume-key/{namespace}/{name}",
            get(crate::encrypted::get).put(crate::encrypted::put),
        )
        .route(
            "/v1/workload-certificate/{namespace}/{name}/{replica}",
            post(crate::workload_identity::issue),
        )
        .with_state(shared.clone());
    let members = crate::raft::router(shared.clone()).merge(ping).merge(hop);
    let late = axum::middleware::from_fn_with_state(shared.clone(), late);
    let members_only = axum::middleware::from_fn_with_state(shared, members_only);
    open.merge(crate::ui::pages())
        .merge(api)
        .merge(members.layer(members_only))
        .layer(late)
}

/// What only the local socket serves.
pub fn admin_router(shared: Arc<Shared>) -> Router {
    let admin = Router::new().route("/v1/identities/{name}/certificate", post(certificate));
    // The two public roots are distinct. The cluster identity CA is never exported here.
    let admin = admin
        .route("/v1/ca/lan", get(lan_ca))
        .route("/v1/ca/mdns", get(mdns_ca));
    admin.route("/v1/cluster", get(status)).with_state(shared)
}

/// Only the public root for Services that opt in to NAME.kith.local.
async fn mdns_ca(State(shared): State<Arc<Shared>>) -> Result<String, Refusal> {
    let Some(ca) = &cluster(&shared)?.ca else {
        return Err(refuse(StatusCode::CONFLICT, CA_ELSEWHERE));
    };
    ca.lan_root()
        .map(|root| root.cert.clone())
        .map_err(|e| refuse(StatusCode::UNPROCESSABLE_ENTITY, e))
}

/// The certificate of the LAN CA, made on first asking (`kith ca export`). Only the node that
/// holds the cluster CA key has the LAN CA's.
async fn lan_ca(State(shared): State<Arc<Shared>>) -> Result<String, Refusal> {
    let Some(ca) = &cluster(&shared)?.ca else {
        return Err(refuse(StatusCode::CONFLICT, CA_ELSEWHERE));
    };
    let domains = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        crate::ingress::lan_domains(&state.store)
    };
    let lan = ca
        .lan(&domains)
        .map_err(|e| refuse(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    Ok(lan.cert.clone())
}

pub(crate) const CA_ELSEWHERE: &str =
    "only the node that holds the cluster CA key can do this: the one the cluster was started on";

/// A certificate for the Identity `name`, which is made if it is not there. Its `publicKey`
/// becomes the key the admin sent in the body (`{"publicKey": PEM}`: a key the person made, which
/// never leaves them, so the reply has no key), or else a key this node makes, which the reply
/// carries (a request with no body, as older clients make). A certificate it had before stops
/// standing for it.
async fn certificate(
    State(shared): State<Arc<Shared>>,
    axum::extract::Path(name): axum::extract::Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Joined>, Refusal> {
    // Refuse the compatibility path before generating a key the caller
    // cannot sign for. The proposal check also covers a concurrent upgrade.
    if body.is_empty() {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        if state.store.witnessed() && kith_store::required(&state.store) {
            return Err(refuse(
                StatusCode::CONFLICT,
                crate::access_sign::CERTIFICATE_KEY_REQUIRED,
            ));
        }
    }
    let public = match body.is_empty() {
        true => None,
        false => Some(certificate_key(&body).map_err(|e| refuse(StatusCode::UNPROCESSABLE_ENTITY, e))?),
    };
    let caller = crate::access::Caller::Admin;
    issue(&shared, &name, Vec::new(), caller, "certificate", public.as_deref()).await
}

/// The `publicKey` a certificate request's body names: the one field, a string.
pub(crate) fn certificate_key(body: &[u8]) -> Result<String, String> {
    let said: serde_json::Value = serde_json::from_slice(body).map_err(|e| format!("the body is not JSON: {e}"))?;
    let fields: Vec<(&String, &serde_json::Value)> = said.as_object().map_or(Vec::new(), |o| o.iter().collect());
    match fields.as_slice() {
        [(name, key)] if name.as_str() == "publicKey" => match key.as_str() {
            Some(key) => Ok(key.to_string()),
            None => Err("publicKey is not a string".into()),
        },
        _ => Err("the body is {\"publicKey\": PEM}, or nothing".into()),
    }
}

#[derive(Deserialize)]
struct ClaimRequest {
    token: String,
    name: String,
    /// The key the claimant made (PEM), if it made one: none makes a key here.
    #[serde(default, rename = "publicKey")]
    public_key: Option<String>,
}

/// The cluster's first admin, on a node nobody can log in to (kith OS): whoever sends the
/// token kithd printed at its start (`--claim`) is given a certificate for a new Identity
/// that may do everything. The token is good once.
async fn claim(State(shared): State<Arc<Shared>>, Json(request): Json<ClaimRequest>) -> Result<Json<Joined>, Refusal> {
    let cluster = cluster(&shared)?;
    // The token first: someone without one learns nothing about the cluster.
    let refused = "the claim token is wrong, already used, or older than an hour";
    if cluster.claims.good(&request.token, false).is_none() {
        return Err(refuse(StatusCode::FORBIDDEN, refused));
    }
    pki::valid_name(&request.name).map_err(|e| refuse(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    // A key the claimant sent is checked before the token is spent: a malformed one is refused with
    // the token still good.
    if let Some(public) = &request.public_key {
        pki::Ca::check_user_key(public).map_err(|e| refuse(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    }
    // Only a cluster nobody administers yet: a token printed before the socket's admin
    // made an Identity must not give that Identity's name, or a Role, to someone else.
    if claimed(&shared) {
        let why = "this cluster has an Identity already: its admin gives out certificates (`kith identity cert`)";
        return Err(refuse(StatusCode::CONFLICT, why));
    }
    // (Spent here, and once: of two who send it together, one is refused.)
    if cluster.claims.good(&request.token, true).is_none() {
        return Err(refuse(StatusCode::FORBIDDEN, refused));
    }
    let grant = serde_json::json!([
        { "apiVersion": kith_api::API_VERSION, "kind": "Role", "metadata": { "name": "cluster-admin" },
          "spec": { "rules": [{ "kinds": ["*"], "verbs": ["get", "list", "watch", "apply", "delete", "exec"] }] } },
        { "apiVersion": kith_api::API_VERSION, "kind": "RoleBinding",
          "metadata": { "name": format!("cluster-admin-{}", request.name) },
          "spec": { "role": "cluster-admin", "subjects": [request.name] } },
    ]);
    let grant = kith_yaml::from_value(&grant).expect("a Role and a RoleBinding with valid names");
    let caller = crate::access::Caller::Identity(request.name.clone());
    let public = request.public_key.as_deref();
    let done = issue(&shared, &request.name, grant, caller, "claim", public).await;
    // (The token is spent: where nothing came of it, the console gets another.)
    let done = done.inspect_err(|_| offer_claim(&shared))?;
    eprintln!("kithd: {} claimed this cluster: it may do everything", request.name);
    Ok(done)
}

fn claimed(shared: &Shared) -> bool {
    let state = shared.store.lock().expect("a handler panicked holding the store");
    state.store.list(Some("Identity")).next().is_some()
}

/// `--claim`: while the cluster has no Identity, say how its first admin is made.
pub fn offer_claim(shared: &Shared) {
    let Some(Cluster {
        ca: Some(ca), claims, ..
    }) = &shared.cluster
    else {
        return eprintln!("kithd: --claim is for the node the cluster was started on: this one cannot make its admin");
    };
    if claimed(shared) {
        return;
    }
    match claims.mint(&ca.cert, None, pki::Lets::Control) {
        Ok(token) => eprintln!(
            "kithd: nobody administers this cluster from outside yet. For an hour, whoever sends this token to /v1/claim does: {token}"
        ),
        Err(e) => eprintln!("kithd: no claim token: {e}"),
    }
}

/// What a certificate request answers when its entry is refused for a nonce used already, after a
/// retry: the first try may have been logged, so it is success where the Identity holds the key that
/// was sent, and says so where it does not. Any other refusal is said as it is.
pub(crate) fn settled_after_retry(
    store: &kith_api::store::Store,
    name: &str,
    public: &str,
    error: &str,
) -> Result<(), String> {
    if !error.contains("was seen already") {
        return Err(error.to_string());
    }
    let held = store
        .get(&format!("Identity/{name}"))
        .and_then(|identity| identity.spec["publicKey"].as_str());
    match held == Some(public) {
        true => Ok(()),
        false => Err(format!(
            "{error}: the first try may have taken effect, and {name} does not hold the key sent yet here: \
             run the command again to see"
        )),
    }
}

/// A certificate for Identity `name`, applied together with `more` (what it is granted). For the
/// key `public` (PEM) a person made, it is signed and the reply has no key; else a key is made here.
async fn issue(
    shared: &Arc<Shared>,
    name: &str,
    more: Vec<kith_api::Resource>,
    caller: crate::access::Caller,
    what: &str,
    public: Option<&str>,
) -> Result<Json<Joined>, Refusal> {
    let cluster = cluster(shared)?;
    let Some(ca) = &cluster.ca else {
        return Err(refuse(StatusCode::CONFLICT, CA_ELSEWHERE));
    };
    // A signed request's key is an entry the members take only from KEY_SENT_FORMAT: refused here,
    // before anything is written, while this cluster is below it. (An unsigned request is a bare
    // Apply, which every build decides alike: it is not refused.)
    if public.is_some() && crate::access_sign::current().is_some() {
        let format = kith_store::format_of(&shared.store.lock().expect("a handler panicked holding the store").store);
        if format < crate::access_sign::KEY_SENT_FORMAT {
            return Err(refuse(
                StatusCode::CONFLICT,
                crate::access_sign::key_sent_refusal(format),
            ));
        }
    }
    let (cert, key, public) = match public {
        Some(public) => {
            let cert = ca.issue_user_key(name, public);
            (
                cert.map_err(|e| refuse(StatusCode::UNPROCESSABLE_ENTITY, e))?,
                None,
                public.to_string(),
            )
        }
        None => {
            let issued = ca.issue_user(name);
            let (cert, key, public) = issued.map_err(|e| refuse(StatusCode::UNPROCESSABLE_ENTITY, e))?;
            (cert, Some(key), public)
        }
    };
    let key_of = format!("Identity/{name}");
    let identity = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        state.store.get(&key_of).cloned()
    };
    let mut identity = identity.unwrap_or_else(|| crate::access_sign::new_identity(name));
    identity.spec["publicKey"] = public.clone().into();
    let resources = std::iter::once(identity).chain(more).collect();
    // (As the admin's, not this node's own: a control node that is not the leader passes it on,
    // and the leader holds a node's own writes to what it holds. `claim` cannot be the Identity's
    // own write, as the Role it grants is not there until this one is in; its console token is
    // this node's admin's, as `certificate` is. The caller is still the audit's.)
    let admin = crate::access::Caller::Admin;
    let done = shared
        .submit_as(
            Command::Apply {
                resources,
                at: kith_api::store::now(),
            },
            Some(&admin),
        )
        .await;
    // A nonce used already is a retry whose first try may have been logged: settled by the key the
    // Identity holds, else said as it may be. The audit records what the caller is told, so it is
    // recorded after this, not as the first try's refusal.
    let settled = match &done {
        Ok(_) => Ok(()),
        Err(e) => {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            settled_after_retry(&state.store, name, &public, &e.to_string())
        }
    };
    shared.audit.record(&caller, what, vec![key_of], settled.clone());
    settled.map_err(|why| refuse(StatusCode::INTERNAL_SERVER_ERROR, why))?;
    let ca = cluster.me.ca.clone();
    Ok(Json(Joined {
        ca,
        cert,
        key: key.unwrap_or_default(),
        peers: Vec::new(),
        view: None,
    }))
}

/// Who leads the store and who votes, as this node sees it. Nodes are named where a
/// Node says which Raft id is whose, and shown as that id otherwise.
async fn status(State(shared): State<Arc<Shared>>) -> Json<serde_json::Value> {
    let metrics = shared.raft.metrics().borrow().clone();
    let (names, format, required, copies, admin_keys) = {
        let store = shared.store.lock().expect("a handler panicked holding the store");
        let named = |node: &kith_api::Resource| {
            let id = node.status.as_ref()?["raftId"].as_str()?;
            Some((id.to_string(), node.metadata.name.clone()))
        };
        let names: std::collections::BTreeMap<String, String> =
            crate::resource_index(store.store.list(Some("Node")).filter_map(named));
        (
            names,
            kith_store::format_of(&store.store),
            kith_store::required(&store.store),
            // (Said here too, and not in a Cluster alone: whoever has the admin's key can delete that.)
            serde_json::json!(store.store.ca_copies()),
            serde_json::json!(crate::access_sign::admin_keys_by_cluster(&store.store)),
        )
    };
    let me = shared.cluster.as_ref().map_or("this node", |cluster| &cluster.me.name);
    let name = |id: u64| match names.get(&id.to_string()) {
        Some(name) => name.clone(),
        None if id == metrics.id => me.to_string(),
        None => id.to_string(),
    };
    // What a signer needs (kith's passphrase key is salted with the cluster id): the id is the
    // print of the CA, and `signing` says whether writes must be signed.
    let id = shared
        .cluster
        .as_ref()
        .and_then(|cluster| crate::pki::fingerprint(&cluster.me.ca).ok());
    let signing = match required {
        true => "required",
        false => "open",
    };
    let membership = metrics.membership_config.membership();
    let voters: Vec<u64> = membership.voter_ids().collect();
    let by_name = |ids: Vec<u64>| {
        let mut names: Vec<String> = ids.into_iter().map(name).collect();
        kith_sort::all(&mut names);
        names
    };
    let learners = membership.nodes().map(|(id, _)| *id).filter(|id| !voters.contains(id));
    // A worker that runs from a view: the index its view is at, and whom it is sent by.
    if let Some(at) = *shared.view.borrow() {
        let upstream = shared.upstream.lock().expect("nothing panics holding the upstream");
        return Json(serde_json::json!({
            "node": me,
            "clusterId": id,
            "signing": signing,
            "view": { "applied": at, "from": upstream.as_ref().map(|(address, _)| address) },
            "certificates": crate::renew::shown(&shared, kith_api::store::now()),
            "mesh": shared.mesh.lock().expect("nothing panics holding the mesh").clone(),
        }));
    }
    Json(serde_json::json!({
        "node": name(metrics.id),
        "clusterId": id,
        "signing": signing,
        "storeFormat": format,
        "caCopies": copies,
        "adminKeys": admin_keys,
        "leader": metrics.current_leader.map(name),
        "learners": by_name(learners.collect()),
        "voters": by_name(voters),
        "accessWarning": shared.recovery.warning(),
        "certificates": crate::renew::shown(&shared, kith_api::store::now()),
        "applied": metrics.last_applied.map_or(0, |log| log.index),
        "mesh": shared.mesh.lock().expect("nothing panics holding the mesh").clone(),
    }))
}

async fn ca(State(shared): State<Arc<Shared>>) -> Result<String, Refusal> {
    Ok(cluster(&shared)?.me.ca.clone())
}

/// A join token: for the local socket, and for an Identity that may apply Nodes, Roles
/// and RoleBindings (a node nobody can log in to has no socket to ask). A node may do
/// everything, so who brings one in must be someone who could give itself every right
/// anyway. Not for a node: one that is taken over must not be able to bring others in.
pub async fn token(
    State(shared): State<Arc<Shared>>,
    axum::Extension(caller): axum::Extension<crate::access::Caller>,
    axum::extract::Query(asked): axum::extract::Query<std::collections::BTreeMap<String, String>>,
) -> axum::response::Response {
    no_store(made(shared, caller, asked).await)
}

/// An answer that holds a secret (a join token, a recovery key): no browser or proxy keeps it.
pub(crate) fn no_store(mut answer: Response) -> Response {
    answer.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    answer
}

async fn made(
    shared: Arc<Shared>,
    caller: crate::access::Caller,
    asked: std::collections::BTreeMap<String, String>,
) -> Response {
    use axum::response::IntoResponse;
    if caller.node().is_some() {
        return refuse(StatusCode::FORBIDDEN, "a node may not make join tokens").into_response();
    }
    let node = |_: &_| {
        ["Node", "Role", "RoleBinding"]
            .map(|kind| (kind.to_string(), None))
            .to_vec()
    };
    if let Err(refused) = api::permit(&shared, &caller, kith_api::kinds::Verb::Apply, node) {
        return refused.into_response();
    }
    // `?trust=worker`: the node it lets in is one (`spec.trust`), from its first moment, and
    // is sent a view of the store; `&store=whole`: it serves ingress (`spec.ingress`), and its
    // view holds the certificates of the exposed hosts too. (The words are from when such a
    // worker was sent the whole store: a control node from then still makes that token of them.)
    let said = |field: &str| asked.get(field).map(String::as_str);
    let lets = match (said("trust"), said("store")) {
        (None | Some("control"), None) => pki::Lets::Control,
        (Some("worker"), None) => pki::Lets::Worker,
        (Some("worker"), Some("whole")) => pki::Lets::WorkerIngress,
        (trust, store) => {
            let (trust, store) = (trust.unwrap_or("control"), store.unwrap_or_default());
            let why = format!(
                "trust is `control` or `worker` (not `{trust}`), and store is `whole` for a worker or left out (not `{store}`)"
            );
            return refuse(StatusCode::UNPROCESSABLE_ENTITY, why).into_response();
        }
    };
    let minted = mint(&shared, lets);
    let said = minted.as_ref().map(drop).map_err(|_| "no token".to_string());
    shared.audit.record(&caller, "token", vec!["Node".into()], said);
    minted.into_response()
}

/// `/v1/netboot`: GET says whether this node answers machines that start from the
/// network; PUT turns it on (the body is the network boot file; `?macs=` the cards'
/// addresses, with commas, `minutes=`, `disk=` and `card=` the one card that answers); DELETE
/// turns it off. See netboot.rs.
/// It makes join tokens and has machines erase their disks: for who may make tokens.
pub async fn netboot(
    State(shared): State<Arc<Shared>>,
    axum::Extension(caller): axum::Extension<crate::access::Caller>,
    method: axum::http::Method,
    axum::extract::Query(asked): axum::extract::Query<std::collections::BTreeMap<String, String>>,
    image: axum::body::Body,
) -> Response {
    use crate::netboot;
    if caller.node().is_some() {
        return refuse(StatusCode::FORBIDDEN, "a node may not turn netboot on or off").into_response();
    }
    let node = |_: &_| {
        ["Node", "Role", "RoleBinding"]
            .map(|kind| (kind.to_string(), None))
            .to_vec()
    };
    if let Err(refused) = api::permit(&shared, &caller, kith_api::kinds::Verb::Apply, node) {
        return refused.into_response();
    }
    let waited = |mut status: serde_json::Value| {
        let waited = shared
            .cluster
            .as_ref()
            .map(|cluster| cluster.tokens.waited_for())
            .unwrap_or_default();
        let machine = |one: pki::Waited| {
            let asked: Vec<_> = one
                .asked
                .iter()
                .map(|(name, from)| serde_json::json!({ "name": name, "from": from }))
                .collect();
            serde_json::json!({ "mac": one.machine, "approved": one.approved, "shown": one.shown, "asked": asked })
        };
        status["waiting"] = waited.into_iter().map(machine).collect();
        status
    };
    if method == axum::http::Method::GET {
        return Json(waited(netboot::status())).into_response();
    }
    let done = if method == axum::http::Method::POST {
        // The code a machine shows, said by who may make tokens: it joins now.
        let said = |what: &str| asked.get(what).map(String::as_str).unwrap_or_default();
        let mac = netboot::mac(said("mac")).ok_or(format!("`{}` is not a network card's address", said("mac")));
        let tokens = cluster(&shared)
            .map(|cluster| &cluster.tokens)
            .map_err(|_| CA_ELSEWHERE.to_string());
        mac.and_then(|mac| tokens?.say(&netboot::written(&mac), said("code")))
            .map(|()| netboot::status())
    } else if method == axum::http::Method::DELETE {
        // (Waited for: a netboot that is off has let its sockets go before the answer says so.)
        netboot::off_and_wait().await;
        Ok(netboot::status())
    } else if crate::split::serving() {
        // (Its DHCP and TFTP take ports only root may have, and a socket on the card.)
        Err(crate::split::lacks("netboot"))
    } else {
        async {
            // (Read only now: who may not turn it on has sent 96 MB to nobody.)
            let image = axum::body::to_bytes(image, 96 << 20).await;
            let image = image.map_err(|_| "the boot file did not arrive whole, or is more than 96 MB")?;
            let ca = cluster(&shared)
                .ok()
                .and_then(|cluster| Some((cluster, cluster.ca.as_ref()?)));
            let (cluster, ca) = ca.ok_or(CA_ELSEWHERE)?;
            let macs = asked.get("macs").map(String::as_str).unwrap_or_default();
            let mut machines = Vec::new();
            for mac in macs.split(',').filter(|mac| !mac.is_empty()) {
                let card =
                    netboot::mac(mac).ok_or(format!("`{mac}` is not a network card's address (52:54:00:12:34:56)"))?;
                machines.push(card);
            }
            let minutes = asked.get("minutes").map_or(Ok(30), |minutes| minutes.parse());
            let minutes = minutes.map_err(|_| "minutes is a number")?;
            let disk = asked.get("disk").map_or("only", String::as_str);
            let encrypt = asked.get("encrypt").is_some_and(|encrypt| encrypt == "true");
            // (Only a node started with `--mesh`: a machine given the flag could not follow the Cluster's switch.)
            let mesh = shared.mesh_flag.load(std::sync::atomic::Ordering::Relaxed);
            // (`card=` names the one card netboot answers on; without it, every card with an address does.
            // An empty name is no card: netboot refuses it, rather than answering on all of them.)
            let card = asked.get("card").map(String::as_str);
            let install = netboot::Install { disk, encrypt, mesh };
            // (The boot file crosses the network in the clear, so its token does: held back until the code on the
            // machine's console is said, unless nobody is there to read one.)
            let unattended = asked.get("unattended").is_some_and(|unattended| unattended == "true");
            let next = std::sync::atomic::AtomicUsize::new(0);
            let macs = machines.clone();
            netboot::on(image.to_vec(), machines, minutes, install, card, || {
                let token = cluster.tokens.mint(&ca.cert, Some(&cluster.me), pki::Lets::Control)?;
                // (One token for each machine, in their order.)
                let nth = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Some(mac) = macs.get(nth).filter(|_| !unattended) {
                    cluster.tokens.hold(&token, &netboot::written(mac));
                }
                Ok(token)
            })
            .await
        }
        .await
    };
    let said = done.as_ref().map(drop).map_err(String::clone);
    shared.audit.record(
        &caller,
        "netboot",
        vec![format!(
            "{method} {}",
            asked.get("macs").or(asked.get("mac")).map_or("", String::as_str)
        )],
        said,
    );
    match done {
        Ok(status) => Json(waited(status)).into_response(),
        Err(why) => refuse(StatusCode::BAD_REQUEST, why).into_response(),
    }
}

fn mint(shared: &Shared, lets: pki::Lets) -> Result<Json<serde_json::Value>, Refusal> {
    let cluster = cluster(shared)?;
    let Some(ca) = &cluster.ca else {
        return Err(refuse(StatusCode::CONFLICT, CA_ELSEWHERE));
    };
    let token = cluster.tokens.mint(&ca.cert, Some(&cluster.me), lets);
    let token = token.map_err(|e| refuse(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::json!({ "token": token, "expiresInSeconds": 3600 })))
}

#[derive(Serialize, Deserialize)]
struct JoinRequest {
    /// Highest store format this binary can read. Older joiners omit it.
    #[serde(default)]
    format: Option<u32>,
    token: String,
    name: String,
    /// The port the new node serves its API on, at the address this request comes from.
    port: u16,
    /// From a node that roams: it is to be reached on the mesh, and this is its key there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mesh: Option<OnMesh>,
    /// It can run from a view if it is let in as a worker (a kithd from before views says
    /// nothing, and one from before ingress workers said no if it served ingress). What it is
    /// sent is its token's to say.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    view: bool,
    /// It serves ingress (`--ingress`): a worker token has to say so too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ingress: bool,
    /// What this machine shows on its console ([`pki::code`]): asked for where its token was sent over the
    /// network in the clear.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
}

impl JoinRequest {
    /// A view worker does not replay the log. Check control readers before
    /// admission and again after an awaited Apply, before assigning an id.
    fn check_reader(&self, store: &kith_api::store::Store, worker: bool) -> Result<(), Refusal> {
        let format = kith_store::format_of(store);
        if !worker
            && self
                .format
                .map_or(format >= kith_store::REGISTRATION, |reads| reads < format)
        {
            return Err(refuse(
                StatusCode::CONFLICT,
                format!("this control node needs a kithd that reads store format {format}, update it before joining"),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub struct OnMesh {
    /// The public key, in hex.
    pub key: String,
    pub port: u16,
}

#[derive(Serialize, Deserialize)]
pub struct Joined {
    pub ca: String,
    pub cert: String,
    /// Empty where the key was the person's own (a certificate for the key they sent): not sent.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// For a node that roams: the nodes on the mesh (`name`, `key`, `endpoint`), to call
    /// before it has the store.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<serde_json::Value>,
    /// For a worker that runs from a view: the node that let it in, which it asks for its first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<pki::Pin>,
}

fn node_key(name: &str) -> String {
    format!("Node/{name}")
}

/// How long [`register_first`] waits for the store to hold what the cluster committed.
const WAIT_FOR_STORE: Duration = Duration::from_secs(30);

/// Whether a node that is not the leader has applied all its log holds, and that is of the term it
/// is in, with a leader known: a restart in the same term leaves what it applied (up to its
/// snapshot) in that term too, with entries of the term behind it, a delete of its Node among them.
fn applied_what_it_holds(
    m: &kith_store::openraft::RaftMetrics<kith_store::NodeId, kith_store::openraft::BasicNode>,
) -> bool {
    let applied = |log: &kith_store::openraft::LogId<_>| {
        log.leader_id.term == m.current_term && Some(log.index) >= m.last_log_index
    };
    m.current_leader.is_some() && m.last_applied.as_ref().is_some_and(applied)
}

/// A write that changes nothing, put in the log through the leader (a follower sends it on), and
/// waited for here, giving the index it is at: the leader's log up to it is this node's store, so a
/// delete committed there is in it. The leader's own read index is not asked of a follower; this
/// is what stands for it. A leader that refuses this node says so at once, in the error.
async fn leader_barrier(shared: &Shared) -> Result<u64, kith_api::store::Error> {
    let unsaid = |e: &dyn std::fmt::Display| kith_api::store::Error::Io(format!("the leader did not confirm: {e}"));
    let barrier = shared.write_at(Command::Patch { statuses: vec![] });
    let (_, index) = tokio::time::timeout(WAIT_FOR_STORE, barrier)
        .await
        .map_err(|e| unsaid(&e))??;
    let wait = shared.raft.wait(Some(WAIT_FOR_STORE));
    let applied = wait.applied_index_at_least(Some(index), "the leader's barrier applied");
    applied.await.map_err(|e| unsaid(&e))?;
    Ok(index)
}

/// Before registering something once, make sure a committed registration cannot
/// still be missing from this control node's local view.
pub(crate) async fn committed_here(shared: &Shared) -> Result<(), kith_api::store::Error> {
    let unsaid =
        |e: &dyn std::fmt::Display| kith_api::store::Error::Io(format!("no leader to say what the store holds: {e}"));
    // The leader: its store has what a quorum says is committed once the read index is applied.
    let read = tokio::time::timeout(WAIT_FOR_STORE, shared.raft.ensure_linearizable());
    match read.await.map_err(|e| unsaid(&e))? {
        Ok(_) => {}
        // Not the leader (yet): wait for the log it holds to be applied, with a leader known.
        Err(RaftError::APIError(CheckIsLeaderError::ForwardToLeader(_))) => {
            let wait = shared.raft.wait(Some(WAIT_FOR_STORE));
            wait.metrics(applied_what_it_holds, "everything its log holds applied")
                .await
                .map_err(|e| unsaid(&e))?;
            // The leader may have committed more than this log holds (a delete of its Node among it):
            // a write through the leader is at an index past all that, and this store has applied it.
            leader_barrier(shared).await?;
        }
        Err(e) => return Err(unsaid(&e)),
    }
    Ok(())
}

/// [`register`] for the node the cluster started on, at each start, and the only way it is called for it:
/// it makes its Node only while the store holds no Node at all (the start that made the cluster, or one
/// that ended before its Node was in), so a node deleted stays deleted across its restart. False: its Node
/// is gone, or is a joiner's under the name (another certificate), and nothing was written.
/// It waits first for the store to have applied what the cluster committed (on the leader, Raft's
/// linearizable read; on any other node, all the log it holds, of the term it is in, and then a
/// barrier write through the leader, applied here): until then a
/// Node that is there may not show, and one deleted may.
pub async fn register_first(
    shared: &Shared,
    name: &str,
    address: &str,
    id: u64,
    print: &str,
    more: serde_json::Value,
    follow: bool,
) -> Result<bool, kith_api::store::Error> {
    // On restart the first DHCP offer can be for a different card.
    // Let the lease follower choose the endpoint of an existing node.
    if follow {
        let state = shared.store.lock().expect("nothing panics holding the store");
        if state
            .store
            .get(&node_key(name))
            .and_then(|n| n.status.as_ref())
            .is_some_and(|s| s["certificate"] == print && endpoint(s).is_some())
        {
            return Ok(true);
        }
    }
    committed_here(shared).await?;
    let (has_none, own) = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let own = state.store.get(&node_key(name)).map(|node| {
            let said = node.status.as_ref().and_then(|status| status["certificate"].as_str());
            said.is_some_and(|said| said != print)
        });
        (state.store.list(Some("Node")).next().is_none(), own)
    };
    if !has_none && own.is_none() {
        eprintln!(
            "kithd: node {name} was deleted, or never registered: it does not put itself back; join again with a token to be a node"
        );
        return Ok(false);
    }
    // A Node of the name that holds another certificate is a joiner's, made after the delete: not written over.
    if own == Some(true) {
        eprintln!("kithd: node {name}: the Node of that name holds another node's certificate: not written over");
        return Ok(false);
    }
    register(shared, name, address, id, print, more).await.map(|()| true)
}

/// Put `Node/<name>` in the store: reachable at `address`, `id` in Raft (as text: not
/// every JSON reader keeps 64 bits), and holding the certificate whose key's print is
/// `print` ([`admitted`]), with what it says of itself on the mesh if it joined there, all
/// in one entry: no entry makes it half a node. The leader then starts sending it the store.
/// `more` is what else its status says from the start: `ca` (it is the node that holds the CA
/// key, which no change may make a worker), `view` (a worker that is sent a view instead).
async fn register(
    shared: &Shared,
    name: &str,
    address: &str,
    id: u64,
    print: &str,
    more: serde_json::Value,
) -> Result<(), kith_api::store::Error> {
    let node = serde_json::json!({
        "apiVersion": kith_api::API_VERSION, "kind": "Node", "metadata": { "name": name }, "spec": {},
    });
    let node: kith_api::Resource = kith_yaml::from_value(&node).expect("a Node with a valid name");
    let known = {
        let store = shared.store.lock().expect("a handler panicked holding the store");
        store.store.get(&node_key(name)).is_some()
    };
    if !known {
        let (resources, at) = (vec![node], kith_api::store::now());
        shared.submit_node(Command::Apply { resources, at }).await?;
    }
    let status = serde_json::json!({ "address": address, "raftId": id.to_string(), "certificate": print });
    let serde_json::Value::Object(mut status) = status else {
        unreachable!("an object")
    };
    if let serde_json::Value::Object(more) = more {
        status.extend(more);
    }
    let statuses = vec![(node_key(name), status)];
    // (Signed by this node's key, where callers sign: a bare Patch of a certificate or raft id is refused.)
    shared.submit_node(Command::Patch { statuses }).await.map(drop)
}

/// The endpoint this replica published, bound to the same node key and
/// physical card across reboots. An interface index is local to one boot.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
struct Published {
    certificate: String,
    mac: [u8; 6],
    address: SocketAddr,
    /// The card the node was at before this one, which had no lease: it goes back there once it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    left: Option<[u8; 6]>,
}

/// The lease of the card `mac`; none where two cards say they are it.
fn only(live: &[crate::init::Lease], mac: [u8; 6]) -> Option<crate::init::Lease> {
    let mut cards = live.iter().filter(|card| card.mac == mac);
    let found = *cards.next()?;
    cards.next().is_none().then_some(found)
}

/// The card to go back to, `left` until now, once the node goes by `card`: the recorded one where that has no
/// lease. Forgotten when the cluster has the node (`held`) at that card's address (`at`), and not when it is chosen:
/// a report of the other card's may still be on its way.
fn still_left(
    left: Option<[u8; 6]>,
    saved: Option<&Published>,
    card: &crate::init::Lease,
    live: &[crate::init::Lease],
    held: SocketAddr,
    at: SocketAddr,
) -> Option<[u8; 6]> {
    let gone = saved.filter(|saved| live.iter().all(|card| card.mac != saved.mac));
    left.or(gone.map(|saved| saved.mac))
        .filter(|mac| *mac != card.mac || held != at)
}

fn selected_lease(
    old: Option<&Published>,
    held: SocketAddr,
    port: u16,
    live: &[crate::init::Lease],
) -> Option<crate::init::Lease> {
    if !held.is_ipv4() || held.port() != port {
        return None;
    }
    // On the first boot with tracking, identify the card by the address
    // that actually reached the cluster. Behind NAT it may match none.
    let old = old.filter(|p| live.iter().any(|card| card.mac == p.mac));
    let mut matching = live.iter().filter(|card| match old {
        None => held.ip() == card.ip,
        Some(known) => card.mac == known.mac && (held == known.address || held.ip() == card.ip),
    });
    let found = *matching.next()?;
    if matching.next().is_some() || live.iter().filter(|x| x.mac == found.mac).count() != 1 {
        return None;
    }
    Some(found)
}

fn publishing_card(
    saved: Option<&Published>,
    held: SocketAddr,
    port: u16,
    live: &[crate::init::Lease],
    founder: bool,
    asking: bool,
) -> Option<crate::init::Lease> {
    let recorded = saved.filter(|p| live.iter().any(|card| card.mac == p.mac));
    // A card which has yet to answer is not a missing card. Keep its
    // record until the boot DHCP clients have had their first chance.
    if asking && recorded.is_none() && (founder || saved.is_some()) {
        return None;
    }
    selected_lease(recorded, held, port, live).or_else(|| {
        // A founder has no issuer to observe its address. As
        // at first boot use the first DHCP card if its old
        // card is gone or the record cannot identify one.
        // (One that is there is the node's, whatever the cluster has: a late report of another's, say.)
        if !founder || recorded.is_some_and(|p| p.address == held) {
            return None;
        }
        let known = recorded.and_then(|p| only(live, p.mac));
        known.or(live.first().copied())
    })
}

pub(crate) fn endpoint(status: &serde_json::Value) -> Option<(&'static str, SocketAddr)> {
    let active = status["address"].as_str()?.parse::<SocketAddr>().ok()?;
    if active.is_ipv6()
        && let Some(lan) = status["lan"].as_str()
    {
        return Some(("lan", lan.parse().ok()?));
    }
    Some(("address", active))
}

/// Use the saved registration to reach the leader even before catch-up. Recheck
/// after a write and on the slow tick: the leader can move the endpoint
/// between address and lan without the DHCP client hearing anything.
pub async fn follow_lease(
    shared: &Shared,
    name: &str,
    port: u16,
    advertise: Option<SocketAddr>,
    state: &std::path::Path,
    mut leased: tokio::sync::watch::Receiver<Vec<crate::init::Lease>>,
    mut stopping: tokio::sync::watch::Receiver<bool>,
) {
    let Some(cluster) = shared.cluster.as_ref() else { return };
    let Ok(print) = pki::print_of(&cluster.me.cert) else {
        return;
    };
    let key = node_key(name);
    let file = state.join("published-lease.json");
    let mut saved = std::fs::read(&file)
        .ok()
        .and_then(|b| serde_json::from_slice::<Published>(&b).ok())
        .filter(|p| p.certificate == print);
    let mut delay = Duration::from_secs(1);
    let mut retry_now = true;
    let mut reported = None;
    let mut round = 0usize;
    let mut just_wrote = false;
    // The recorded card, where the node went on to another because this one had no lease.
    let mut left = saved.as_ref().and_then(|saved| saved.left);
    while !*stopping.borrow() {
        if !retry_now {
            just_wrote = false;
            tokio::select! {
                changed=leased.changed() => if changed.is_err() {return},
                _=stopping.changed() => return,
                ()=tokio::time::sleep(delay) => {}
            }
        }
        retry_now = false;
        let ((field, held), founder) = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let Some(node) = state.store.get(&key) else { continue };
            if node.spec["roaming"] == true || node.spec["trust"] == "worker" {
                return;
            }
            let Some(status) = node.status.as_ref() else { continue };
            if status["certificate"] != print {
                return;
            }
            let Some(endpoint) = endpoint(status) else { continue };
            (endpoint, status["ca"] == true)
        };
        delay = Duration::from_secs(30);
        let wanted = if let Some(at) = advertise {
            at
        } else {
            let asking = crate::split::awaiting_boot_lease().await;
            let live = leased.borrow_and_update().clone();
            // (Back to it once it has one: the other may be on a network that no other node is on.)
            let back = left.and_then(|mac| only(&live, mac));
            let card = back.or_else(|| publishing_card(saved.as_ref(), held, port, &live, founder, asking));
            let Some(card) = card else {
                if asking {
                    // A cable timeout may expire without a lease event.
                    delay = Duration::from_secs(1);
                }
                continue;
            };
            let at = SocketAddr::from((card.ip, port));
            left = still_left(left, saved.as_ref(), &card, &live, held, at);
            if held == at {
                let current = Published {
                    certificate: print.clone(),
                    mac: card.mac,
                    address: at,
                    left,
                };
                if saved.as_ref() != Some(&current) {
                    let bytes = serde_json::to_vec(&current).expect("a lease serializes");
                    if let Err(e) = pki::write_whole(&file, &bytes) {
                        eprintln!("kithd: saving the advertised lease: {e}");
                        // (Not back yet, by the record: the way back is not forgotten.)
                        left = saved.as_ref().and_then(|saved| saved.left);
                        continue;
                    }
                    saved = Some(current);
                }
            }
            at
        };
        // A previous report can have committed just before a restart
        // without ever reaching this store. Report once on every start.
        if held == wanted && reported == Some(wanted) && crate::raft::current(shared) {
            round = 0;
            continue;
        }
        if just_wrote {
            // A reply alone does not prove that the cluster learned the
            // address. Rotate the first peer while waiting for replication.
            delay = Duration::from_secs(2);
            continue;
        }
        let write = shared.report_endpoint(field, wanted, round);
        round = round.wrapping_add(1);
        let result = tokio::select! {
            result=write => result,
            _=stopping.changed() => return,
        };
        match result {
            Err(e) => {
                delay = Duration::from_secs(2);
                eprintln!("kithd: reporting the advertised address: {e}");
            }
            Ok(_) => {
                // Do not record the move until it has applied locally. A
                // racing mesh change may still have kept the old endpoint.
                reported = Some(wanted);
                just_wrote = true;
                retry_now = true;
            }
        }
    }
}

/// Why `name` may not be a node: its Raft id ([`kith_store::node_id`]) is the one a Node of the
/// store says it has, or one of the members of the cluster.
fn taken_raft_id(shared: &Shared, name: &str) -> Option<String> {
    let id = kith_store::node_id(name);
    let text = id.to_string();
    let has = |node: &&kith_api::Resource| {
        node.status
            .as_ref()
            .is_some_and(|status| status["raftId"].as_str() == Some(&text))
    };
    let other = {
        let store = shared.store.lock().expect("a handler panicked holding the store");
        store
            .store
            .list(Some("Node"))
            .find(has)
            .map(|node| node.metadata.name.clone())
    };
    if let Some(other) = other {
        return Some(format!(
            "the name `{name}` gives the Raft id {id}, which node `{other}` has: pick another --name"
        ));
    }
    let metrics = shared.raft.metrics().borrow().clone();
    let member = metrics
        .membership_config
        .membership()
        .nodes()
        .any(|(member, _)| *member == id);
    // A member with no Node of that name is the node of this name, deleted and not yet out of the
    // membership (the id is the name's): a rejoin right after `kith delete node/X`.
    member.then(|| format!("the node `{name}` that was deleted has not left the cluster yet: try again in a moment"))
}

/// Whether `node` is one a join was cut off after: its status has no raft id and no certificate
/// (a join writes the Node, then `register` gives them), its spec is `spec`, the one this join
/// writes, and it has no labels or annotations (a join writes none). An empty Node made by hand
/// is one too: the guide says a hand-made empty Node does not reserve its name.
fn cut_off(node: &kith_api::Resource, spec: &serde_json::Value) -> bool {
    let has = |key: &str| node.status.as_ref().is_some_and(|status| !status[key].is_null());
    !has("raftId")
        && !has("certificate")
        && node.spec == *spec
        && node.metadata.labels.is_empty()
        && node.metadata.annotations.is_empty()
}

/// The 403 of a join whose token is no good: it is good once, and for an hour.
const JOIN_TOKEN_WRONG: &str = "the join token is wrong, already used, or older than an hour. \
    If the issuer restarted or the reply was lost, check the Node, delete only \
    the unfinished join and ask for a new token";

/// Budget for the join reply, allowing two legacy writes or a retry
/// of a single registration. Leave time to issue and return the certificate.
pub const JOIN_WAIT: Duration = Duration::from_secs(45);

async fn join(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Json(request): Json<JoinRequest>,
) -> Result<Json<Joined>, Refusal> {
    // The token first, before the task waits for the joining lock: a caller with no good token
    // waits for nothing and queues nothing. (It is checked again under the lock, where it is spent.)
    let cluster = cluster(&shared)?;
    if cluster.tokens.good(&request.token, false).is_none() {
        return Err(refuse(StatusCode::FORBIDDEN, JOIN_TOKEN_WRONG));
    }
    // (Before anything is kept of it: the admin's terminal shows who asked, and a name has letters, digits and `-` alone.)
    pki::valid_name(&request.name).map_err(|e| refuse(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let code = request.code.as_deref();
    let passes = cluster
        .tokens
        .passes(&request.token, &request.name, peer.addr.ip(), code);
    if let Err(why) = passes {
        return Err(refuse(NOT_YET, why));
    }
    // On a task of its own, as the writes are (raft.rs): a joiner that hangs up between the writes
    // below (its own timeout) does not leave its Node without a certificate.
    let done = tokio::spawn(join_admitted(shared, peer, request));
    done.await
        .unwrap_or_else(|_| Err(refuse(StatusCode::INTERNAL_SERVER_ERROR, "the join was cut off")))
}

/// Check the exact clock refusal. Other validation failures must never
/// select the old two-entry join path.
fn registration_clock(e: &kith_api::store::Error) -> Option<String> {
    let kith_api::store::Error::Invalid(reason) = e else {
        return None;
    };
    // The issuer may have led no term at all. Its own previously signed
    // expiry can still be ahead of its corrected clock in the nonce book.
    if let Some((who, expires)) = reason
        .strip_suffix(", five minutes or more before one already taken")
        .and_then(|s| s.split_once("a signed entry of node:"))
        .and_then(|(_, s)| s.split_once(" expiring at "))
        && !who.is_empty()
        && expires.parse::<u64>().is_ok()
    {
        return Some("the issuer clock must catch up to its previous signatures".into());
    }
    let (time, latest) = reason
        .split_once("entry proposed at ")?
        .1
        .split_once(", latest signed entry at ")?;
    let time = time.parse::<u64>().ok()?;
    let earliest = latest.parse::<u64>().ok()?.saturating_sub(kith_api::store::SIGNED_SKEW);
    (time < earliest).then(|| format!("the leader clock must reach Unix time {earliest}"))
}

/// An open-signing control node can report its own address over
/// authenticated TLS when a corrected clock prevents a fresh signature.
pub(crate) fn endpoint_clock(e: &kith_api::store::Error) -> bool {
    let kith_api::store::Error::Invalid(reason) = e else {
        return false;
    };
    if let Some((expires, proposed)) = reason
        .split_once("signature expired at ")
        .and_then(|(_, rest)| rest.split_once(", proposed at "))
        && let (Ok(expires), Ok(proposed)) = (expires.parse::<u64>(), proposed.parse::<u64>())
    {
        return expires.saturating_add(kith_api::store::SIGNED_SKEW) < proposed;
    }
    registration_clock(e).is_some()
}

/// Every attempt carries the same Node and key. The issuer signs afresh.
/// A retry after a lost answer returns the original registration index.
async fn try_registration<F, Fut>(deadline: tokio::time::Instant, mut send: F) -> Result<u64, kith_api::store::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<kith_store::Done, kith_api::store::Error>>,
{
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(crate::raft::unavailable(
                "registration may still commit. Retry with the same token, name and mesh key. If the issuer restarted, check the Node, delete the unfinished join and get a new token",
            ));
        }
        let until = deadline.min(now + crate::raft::PATIENCE + Duration::from_secs(1));
        match tokio::time::timeout_at(until, send()).await {
            Ok(Ok(kith_store::Done::Registered { born, .. })) => return Ok(born),
            Ok(Ok(_)) => {
                return Err(kith_api::store::Error::Invalid(
                    "no birth returned for the roaming registration".into(),
                ));
            }
            Ok(Err(e)) if !crate::raft::is_unavailable(&e) => return Err(e),
            _ => tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + Duration::from_millis(200))).await,
        }
    }
}

async fn join_admitted(shared: Arc<Shared>, peer: Peer, request: JoinRequest) -> Result<Json<Joined>, Refusal> {
    let deadline = tokio::time::Instant::now() + JOIN_WAIT - Duration::from_secs(3);
    let cluster = cluster(&shared)?;
    let Some(ca) = &cluster.ca else {
        return Err(refuse(
            StatusCode::CONFLICT,
            "this node cannot admit nodes: it does not hold the CA key",
        ));
    };
    // One join at a time: a token is checked here and spent at the end, and is good once.
    let _one = tokio::time::timeout_at(deadline, cluster.joining.lock())
        .await
        .map_err(|_| {
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "another join is still in progress, retry this join",
            )
        })?;
    // The token first: someone without one learns nothing about the cluster.
    let Some(lets) = cluster.tokens.good(&request.token, false) else {
        return Err(refuse(StatusCode::FORBIDDEN, JOIN_TOKEN_WRONG));
    };
    // A worker runs from a view, and whether it serves ingress (and is sent the certificates
    // of the exposed hosts) is its token's maker's to say: the joiner has to say the same.
    let (worker, ingress) = (lets != pki::Lets::Control, lets == pki::Lets::WorkerIngress);
    let mismatch = match (worker, ingress, request.view, request.ingress) {
        (true, _, false, _) => Some(
            "this token lets in a worker, which runs from a view of the store, and this node's kithd is older \
             than views: update it, or ask for a token without --worker",
        ),
        (true, false, _, true) => Some(
            "this token lets in a worker that serves no ingress: ask for a token with \
             `kith node token --worker --ingress`, or join it without --ingress",
        ),
        (true, true, _, false) => Some(
            "this token lets in a worker that serves ingress: join it with --ingress, or ask for a token \
             with `kith node token --worker`",
        ),
        _ => None,
    };
    if let Some(why) = mismatch {
        return Err(refuse(StatusCode::CONFLICT, why));
    }
    pki::valid_name(&request.name).map_err(|e| refuse(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let mesh_key = request.mesh.as_ref().map(|mesh| mesh.key.as_str());
    let pending = cluster
        .tokens
        .registration_key(&request.token, &request.name, mesh_key, false)
        .map_err(|e| refuse(StatusCode::CONFLICT, e))?;
    let print = |key: &rcgen::KeyPair| pki::key_print(&rcgen::PublicKeyData::subject_public_key_info(key));
    let pending_print = pending.as_deref().map(print);
    // The spec of the Node this join admits.
    let mut spec = match &request.mesh {
        Some(_) => serde_json::json!({ "roaming": true }),
        None => serde_json::json!({}),
    };
    // (Its token's maker says so, not the node.)
    if worker {
        spec["trust"] = "worker".into();
    }
    if ingress {
        spec["ingress"] = true.into();
    }
    // A Node a join was cut off after (see `cut_off`) is this join's to finish: it is there already,
    // so it is not written again (own_writes admits a new name only), and the join goes on with it.
    // Any other Node of the name is taken.
    let (taken, resumed, retry) = {
        let store = shared.store.lock().expect("a handler panicked holding the store");
        request.check_reader(&store.store, worker)?;
        let there = store.store.get(&node_key(&request.name));
        let resumed = there.is_some_and(|node| cut_off(node, &spec));
        let retry = there.is_some_and(|node| {
            node.spec == spec
                && node.status.as_ref().is_some_and(|status| {
                    pending_print
                        .as_ref()
                        .is_some_and(|print| status["certificate"] == *print)
                        && status["mesh"]["key"].as_str() == mesh_key
                        && status["raftId"].as_str().and_then(|id| id.parse::<u64>().ok())
                            == Some(kith_store::node_id(&request.name))
                })
        });
        (there.is_some() && !resumed && !retry, resumed, retry)
    };
    if taken {
        let why = format!(
            "a node named `{0}` is already in the cluster: pick another --name, or `kith delete node/{0}` first \
             (if the issuer restarted or a completed reply was lost, check the Node before deleting it and request a new token)",
            request.name
        );
        return Err(refuse(StatusCode::CONFLICT, why));
    }
    // A discovered Device's name is the node's with the longest name that starts it: a name
    // that would take one from the node that has it is not the joiner's to choose.
    let takes = {
        let store = shared.store.lock().expect("a handler panicked holding the store");
        crate::devices::taken_by(&store.store, &request.name)
    };
    if let Some((key, of)) = takes {
        let why = format!(
            "the name `{}` would take {key} from node `{of}` (a discovered Device's name is the node's with the \
             longest name that starts it): pick another --name",
            request.name
        );
        return Err(refuse(StatusCode::CONFLICT, why));
    }
    // A Raft id comes from a name too: a name whose id a Node or a member already has would be
    // taken for that voter by a link that knows its voter by the id.
    if !retry && let Some(why) = taken_raft_id(&shared, &request.name) {
        return Err(refuse(StatusCode::CONFLICT, why));
    }
    // Mesh addresses come from names: two names with the same ones cannot both be nodes (the
    // name's own cut-off Node, which this join finishes, is not another one).
    let net = |name: &str| kith_mesh::node_net(crate::mesh::prefix(&cluster.me.ca), name);
    let clash = {
        let store = shared.store.lock().expect("a handler panicked holding the store");
        let mut names = store.store.list(Some("Node")).map(|node| node.metadata.name.clone());
        names.find(|name| *name != request.name && net(name) == net(&request.name))
    };
    if let Some(other) = clash {
        let why = format!(
            "the name `{}` gets the mesh addresses node `{other}` has: pick another --name",
            request.name
        );
        return Err(refuse(StatusCode::CONFLICT, why));
    }
    // A node that roams is reached on the mesh, wherever it is: the nodes it can call there.
    let mesh_address = kith_mesh::node_address(crate::mesh::prefix(&cluster.me.ca), &request.name);
    let peers: Vec<serde_json::Value> = if let Some(said) = &request.mesh {
        if crate::mesh::key_of(&said.key).is_none() || said.port == 0 {
            return Err(refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "that is not a mesh key and port",
            ));
        }
        let store = shared.store.lock().expect("a handler panicked holding the store");
        // (Two nodes with one key are both left out of the mesh: a key that is taken is refused.)
        let has = |node: &kith_api::Resource| {
            !(retry && node.metadata.name == request.name)
                && node
                    .status
                    .as_ref()
                    .is_some_and(|status| status["mesh"]["key"] == said.key || status["mesh"]["next"] == said.key)
        };
        if store.store.list(Some("Node")).any(has) {
            return Err(refuse(
                StatusCode::CONFLICT,
                "a node of this cluster already has that mesh key",
            ));
        }
        let peer = |node: &kith_api::Resource| {
            let status = node.status.as_ref()?;
            // (Its LAN address when the leader has moved `address` onto the mesh: a mesh peer is not called through the mesh.)
            let at: SocketAddr = node.node_addresses().next()?.parse().ok()?;
            let port = u16::try_from(status["mesh"]["port"].as_u64()?).ok()?;
            let (name, key) = (&node.metadata.name, status["mesh"]["key"].as_str()?);
            let stays = node.spec["roaming"] != true;
            stays.then(|| serde_json::json!({ "name": name, "key": key, "endpoint": SocketAddr::new(at.ip(), port) }))
        };
        store.store.list(Some("Node")).filter_map(peer).collect()
    } else {
        Vec::new()
    };
    if request.mesh.is_some() && peers.is_empty() {
        let why = "no node of this cluster is on the mesh (--mesh), and a node that roams is reached there";
        return Err(refuse(StatusCode::CONFLICT, why));
    }
    // (What a roaming node says of itself on the mesh goes in with the rest: the other
    // nodes take it as a peer by this key, and it calls them.)
    let mut more = serde_json::Map::new();
    let address = match &request.mesh {
        // (An IPv4 machine on a socket that takes both is `::ffff:a.b.c.d`: kept as a.b.c.d.)
        None => SocketAddr::new(peer.addr.ip().to_canonical(), request.port),
        Some(said) => {
            let mesh = serde_json::json!({ "key": said.key, "address": mesh_address.to_string(), "port": said.port });
            more.insert("mesh".into(), mesh);
            SocketAddr::new(mesh_address.into(), request.port)
        }
    };
    // A worker runs from a view and is never sent the store: its Node says so from the start.
    if worker {
        more.insert("view".into(), true.into());
    }
    let address = address.to_string();
    let id = kith_store::node_id(&request.name);
    let unavailable = |e| refuse(StatusCode::SERVICE_UNAVAILABLE, e);
    let failed = |e| refuse(StatusCode::INTERNAL_SERVER_ERROR, e);
    let node = serde_json::json!({
        "apiVersion": kith_api::API_VERSION, "kind": "Node",
        "metadata": { "name": request.name }, "spec": spec,
    });
    let mut node: kith_api::Resource = kith_yaml::from_value(&node).expect("a Node with a valid name");
    let together = request.mesh.is_some()
        && shared
            .store
            .lock()
            .expect("a handler panicked holding the store")
            .store
            .registering();
    let check_reader = || {
        let state = shared.store.lock().expect("nothing panics holding the store");
        request.check_reader(&state.store, worker)
    };
    let (cert, key) = if together {
        // Only the public print goes in the entry. The certificate
        // includes the actual log index returned by the state machine.
        let key = cluster
            .tokens
            .registration_key(&request.token, &request.name, mesh_key, true)
            .map_err(failed)?
            .ok_or_else(|| failed("no registration key".into()))?;
        let print = print(&key);
        more.insert("address".into(), address.clone().into());
        more.insert("raftId".into(), id.to_string().into());
        more.insert("certificate".into(), print.into());
        let born = if resumed {
            // An interrupted join from before the mark already has its
            // spec. Complete the initial registration without a new Apply.
            check_reader()?;
            let statuses = vec![(node_key(&request.name), more)];
            crate::raft::as_node(shared.write_at(Command::Patch { statuses }))
                .await
                .map_err(unavailable)?
                .1
        } else {
            node.status = Some(more.into());
            // An open-signing fallback may already have committed the
            // Patch. Match the full pending registration against the store,
            // including the certificate and mesh key, before reusing its birth.
            let committed = {
                let state = shared.store.lock().expect("nothing panics holding the store");
                if retry && !kith_store::required(&state.store) {
                    kith_store::registration(&state.store, &node).map_err(unavailable)?
                } else {
                    None
                }
            };
            let command = Command::Register {
                node: Box::new(node),
                at: kith_api::store::now(),
            };
            let written = match committed {
                Some(born) => Ok(born),
                None => try_registration(deadline, || shared.submit_node(command.clone())).await,
            };
            match written {
                Ok(born) => born,
                Err(e) => {
                    let Some(wait) = registration_clock(&e) else {
                        return Err(unavailable(e));
                    };
                    let required = {
                        let state = shared.store.lock().expect("nothing panics holding the store");
                        kith_store::required(&state.store)
                    };
                    if required || retry {
                        return Err(unavailable(kith_api::store::Error::Io(format!(
                            "{wait} before a signed registration, then retry this join"
                        ))));
                    }
                    // Only open signing can take the older Apply and Patch
                    // path when a previously fast clock blocks a signature.
                    let Command::Register { mut node, at } = command else {
                        unreachable!()
                    };
                    let initial = node.status.take().expect("the initial status was set above");
                    let resources = vec![*node];
                    let (_, born) = crate::raft::as_node(shared.write_at(Command::Apply { resources, at }))
                        .await
                        .map_err(unavailable)?;
                    check_reader()?;
                    let fields = initial.as_object().expect("initial fields").clone();
                    let statuses = vec![(node_key(&request.name), fields)];
                    shared
                        .submit_node(Command::Patch { statuses })
                        .await
                        .map_err(unavailable)?;
                    born
                }
            }
        };
        let cert = ca.node_for(&request.name, Some(born), &key).map_err(failed)?;
        (cert, key.serialize_pem())
    } else {
        // Earlier stores and fixed-address nodes keep the original join.
        let born = if resumed {
            applied(&shared)
        } else {
            let resources = vec![node];
            let at = kith_api::store::now();
            crate::raft::as_node(shared.write_at(Command::Apply { resources, at }))
                .await
                .map_err(unavailable)?
                .1
        };
        let (cert, key) = ca.issue_born(&request.name, born).map_err(failed)?;
        let print = pki::print_of(&cert).map_err(failed)?;
        check_reader()?;
        register(&shared, &request.name, &address, id, &print, more.into())
            .await
            .map_err(unavailable)?;
        (cert, key)
    };
    cluster.tokens.good(&request.token, true);
    eprintln!(
        "kithd: node {} joined from {}, to be reached at {address}",
        request.name,
        peer.addr.ip()
    );
    Ok(Json(Joined {
        ca: ca.cert.clone(),
        cert,
        key,
        peers,
        view: worker.then(|| (cluster.me.name.clone(), pki::print_of(&cluster.me.cert).ok())),
    }))
}

/// What each joiner of a test showed on its console: its name (one for each test: they run side by side) and
/// its code.
#[cfg(test)]
static SHOWN: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

/// How a join is answered whose token is held back until its machine's code is said: asked again.
const NOT_YET: StatusCode = StatusCode::TOO_EARLY;
/// How long a machine that shows its code asks a node that does not answer: until its token is over in any case.
const WAITS: Duration = Duration::from_secs(if cfg!(test) { 6 } else { pki::TOKEN_LIFE.as_secs() + 300 });

/// Trade a join token for an identity, at the node `address`. Let in as a worker, it runs
/// from a view; `ingress`: it serves ingress (`--ingress`).
pub async fn request_join(
    address: &str,
    token: &str,
    name: &str,
    port: u16,
    mesh: Option<OnMesh>,
    ingress: bool,
) -> Fallible<Joined> {
    pki::valid_name(name)?;
    let (secret, pinned, maker) = pki::token_parts(token)?;
    // (The whole cause: a refused certificate says who was called and who answered.)
    let failed = |what: &str, e: reqwest::Error| format!("{what} {address}: {}", why(&e));
    // The node that made the token is the one called, by its name and key: any other node of
    // the cluster that answers at `address` is sent nothing. The CA it hands over has to be the
    // one the token names. A token from before tokens named their maker is taken from whoever
    // answers, as it was.
    let held = maker.map(|(name, print)| (pki::Who::Name(name.into()), Some(print.to_string())));
    if maker.is_none() {
        eprintln!(
            "kithd: this token names no node (it was made before tokens did): any node of its cluster that answers at {address} is sent it"
        );
    }
    let anyone = reqwest::Client::builder()
        .use_preconfigured_tls(pki::maker_config(maker)?)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .no_proxy();
    let anyone = anyone.build().map_err(|e| failed("setting up to reach", e))?;
    // (A machine that has just started may have no address yet, and the node may be starting
    // too: giving up at once restarts a kith OS machine, over and over.)
    let mut tries = 0;
    let reply = loop {
        let reply = anyone.get(format!("https://{address}/v1/ca")).send().await;
        match reply.and_then(reqwest::Response::error_for_status) {
            // (A refused certificate is not tried again: what answers there is not the maker.)
            Err(e) if e.is_connect() && !refused_tls(&e) && tries < 60 => {
                if tries == 0 {
                    eprintln!("kithd: {address} cannot be reached yet ({e}): trying for a minute");
                }
                tokio::time::sleep(Duration::from_secs(1)).await
            }
            reply => break reply,
        }
        tries += 1;
    };
    let ca = reply.map_err(|e| failed("reaching", e))?.text().await;
    let ca = ca.map_err(|e| failed("reading the CA from", e))?;
    if pki::fingerprint(&ca).ok().as_deref() != Some(pinned) {
        return Err(format!(
            "the node at {address} is not from the cluster this token is for: its CA does not match the token"
        ));
    }
    let request = JoinRequest {
        format: Some(kith_store::FORMAT),
        // What a node that admits checks is the secret and the CA: the form every kithd reads.
        token: format!("kith1.{secret}.{pinned}"),
        name: name.into(),
        port,
        mesh,
        view: true,
        ingress,
        code: Some(pki::code()),
    };
    let member = client_for(&ca, None, held)?;
    let mut shown: Option<tokio::time::Instant> = None;
    let reply = loop {
        let join = member.post(format!("https://{address}/v1/join")).json(&request);
        let reply = join.timeout(JOIN_WAIT).send().await;
        // (Once it is shown, a node that is away for a moment is waited for too: its token lasts an hour. One
        // that answers says itself when that is over.)
        let reply = match reply {
            Err(e) if shown.is_some_and(|since| since.elapsed() > WAITS) => {
                let why = failed("joining through", e);
                return Err(format!(
                    "{why}: its token is over by now, so install this machine again"
                ));
            }
            Err(_) if shown.is_some() => None,
            reply => Some(reply.map_err(|e| failed("joining through", e))?),
        };
        match reply {
            Some(reply) if reply.status() != NOT_YET => break reply,
            Some(reply) if shown.is_none() && request.code.is_some() => {
                let refusal: serde_json::Value = reply.json().await.unwrap_or_default();
                let why = refusal["error"].as_str().unwrap_or("it waits to be let in");
                let code = request.code.as_deref().unwrap_or_default();
                #[cfg(test)]
                SHOWN.lock().unwrap().push((name.to_string(), code.to_string()));
                eprintln!("kithd: {why}\nkithd: the code of this machine is {code}");
                shown = Some(tokio::time::Instant::now());
            }
            _ => {}
        }
        tokio::time::sleep(Duration::from_secs(if cfg!(test) { 1 } else { 3 })).await;
    };
    if !reply.status().is_success() {
        let refusal: serde_json::Value = reply.json().await.unwrap_or_default();
        let why = refusal["error"].as_str().unwrap_or("it refused without saying why");
        return Err(format!("{address} did not let this node join: {why}"));
    }
    let joined: Joined = reply.json().await.map_err(|e| failed("reading the reply of", e))?;
    // What is kept is what the token pinned, nothing the reply slipped in.
    if pki::fingerprint(&joined.ca).ok().as_deref() != Some(pinned) {
        return Err(format!("{address} answered with a CA the token is not for"));
    }
    Ok(joined)
}

/// What the tests of a call to one node need: nodes of one CA, and one that counts what it is sent.
/// [`listen_on`] with no filter: a socket of one address.
#[cfg(test)]
pub fn listen(tcp: TcpListener, config: Arc<rustls::ServerConfig>) -> std::io::Result<TlsListener> {
    listen_on(tcp, config, None, None)
}

#[cfg(test)]
pub(crate) mod pinned_peer {
    use super::*;
    use crate::view::Upstream;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub fn node(ca: &pki::Ca, name: &str) -> Identity {
        let (cert, key) = ca.issue(name).unwrap();
        Identity {
            name: name.into(),
            ca: ca.cert.clone(),
            cert,
            key,
        }
    }

    /// Serves, on a loopback port, as the node `me`: whatever is asked is counted, and answered `{}`.
    /// The address, and how many requests got through.
    pub async fn answering_as(me: &Identity) -> (String, Arc<AtomicUsize>) {
        answering_as_saying(me, serde_json::json!({})).await
    }

    /// [`answering_as`], answering `said` instead of `{}`.
    pub async fn answering_as_saying(me: &Identity, said: serde_json::Value) -> (String, Arc<AtomicUsize>) {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(me).unwrap()).unwrap();
        let sent = Arc::new(AtomicUsize::new(0));
        let counted = sent.clone();
        let app = Router::new().fallback(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Json(said.clone()))
        });
        tokio::spawn(async move { drop(axum::serve(listener, app.into_make_service()).await) });
        (address, sent)
    }

    /// `node` as a Node would say it is called at `address`, its key printed or not.
    pub fn at(node: &str, address: &str, certificate: Option<String>) -> Upstream {
        Upstream {
            name: node.into(),
            address: address.into(),
            certificate,
        }
    }

    /// The state of the node `me`, whose store has a Node for each of `nodes`, called where they say.
    pub async fn shared_with(tag: &str, me: Identity, nodes: &[Upstream]) -> Arc<Shared> {
        shared_of(tag, Cluster::new(me, None).unwrap(), nodes).await
    }

    /// [`shared_with`] of a cluster already made.
    pub async fn shared_of(tag: &str, cluster: Cluster, nodes: &[Upstream]) -> Arc<Shared> {
        let dir = crate::scratch::Scratch::new(&format!("kithd-pinned-{tag}"));
        let shared = crate::replica(Some(cluster), &dir, Duration::from_secs(300)).await;
        let shared = shared.unwrap();
        // The directory goes when the last hold of the state does.
        assert!(shared.scratch.set(dir).is_ok());
        for node in nodes {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{name: {}}}\nspec: {{}}\n",
                node.name
            );
            let resource = kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap();
            let status = serde_json::json!({
                "address": node.address, "certificate": node.certificate, "state": "ready", "raftId": "1",
            });
            let mut state = shared.store.lock().unwrap();
            state.store.apply(resource).unwrap();
            let key = format!("Node/{}", node.name);
            state.store.set_status(&key, Some(status)).unwrap();
        }
        shared
    }

    #[tokio::test]
    async fn ca_export_mdns_selects_only_the_root_of_the_service() {
        use hyper::service::Service;
        use hyper_util::service::TowerToHyperService;

        let ca = pki::Ca::create().unwrap();
        let control = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("mdns-export", control, &[]).await;
        let ca = shared.cluster.as_ref().unwrap().ca.as_ref().unwrap();
        let mdns = ca.lan_root().unwrap();
        let lan = ca.lan(&[]).unwrap();
        assert_ne!(mdns.cert, lan.cert);
        assert_ne!(mdns.cert, ca.cert);
        let (leaf, _) = mdns.issue("web").unwrap();
        let service = TowerToHyperService::new(admin_router(shared.clone()));
        for (path, expected) in [("/v1/ca/mdns", &mdns.cert), ("/v1/ca/lan", &lan.cert)] {
            let request = hyper::Request::get(path).body(axum::body::Body::empty()).unwrap();
            let reply = service.call(request).await.unwrap();
            assert_eq!(reply.status(), StatusCode::OK);
            let body = axum::body::to_bytes(reply.into_body(), 8192).await.unwrap();
            assert_eq!(body.as_ref(), expected.as_bytes());
            let pem = std::str::from_utf8(&body).unwrap();
            assert_eq!(
                pki::lan::verified_under(pem, &leaf, "web.kith.local"),
                path == "/v1/ca/mdns"
            );
        }
    }

    #[tokio::test]
    async fn a_node_certificate_is_refused_on_tokens() {
        let ca = pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "a"), node(&ca, "b"));
        let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&a).unwrap()).unwrap();
        let server = at("a", &address, Some(pki::print_of(&a.cert).unwrap()));
        let member = at("b", "", Some(pki::print_of(&b.cert).unwrap()));
        let shared = shared_of("node-token", Cluster::new(a, Some(ca)).unwrap(), &[member]).await;
        let app = node_router(shared).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });

        let client = Cluster::new(b, None).unwrap().to(&server).unwrap();
        let answer = client
            .post(format!("https://{address}/v1/tokens"))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
        assert_eq!(answer.headers()[axum::http::header::CACHE_CONTROL], "no-store");
        assert!(answer.text().await.unwrap().contains("a node may not make join tokens"));
    }

    #[tokio::test]
    async fn pinned_peer_is_the_node_named_and_no_other() {
        let ca = pki::Ca::create().unwrap();
        let (a, b, x) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "x"));
        let cluster = Cluster::new(a, None).unwrap();
        let (taken, to_x) = answering_as(&x).await;
        let (home, to_b) = answering_as(&b).await;
        let (print_b, print_x) = (pki::print_of(&b.cert).unwrap(), pki::print_of(&x.cert).unwrap());
        let call = |address: &str, print: Option<String>| {
            let client = cluster.to(&at("b", address, print)).unwrap();
            client
                .post(format!("https://{address}/v1/secret"))
                .body("hunter2")
                .send()
        };

        // Another node of the cluster answers at the address of b: refused in the handshake, so
        // nothing of the request is sent, and the error says who was called and who answered.
        for print in [Some(print_b.clone()), None] {
            let said = why(&call(&taken, print).await.unwrap_err());
            assert!(said.contains("node b was called, and node x answered"), "{said}");
        }
        assert_eq!(to_x.load(Ordering::SeqCst), 0);
        // The right name with another key than its Node names: refused.
        let said = why(&call(&home, Some(print_x)).await.unwrap_err());
        assert!(said.contains("node b answered with another key"), "{said}");
        // A Node that names no key is held to its name alone; one that does, to both.
        assert_eq!(to_b.load(Ordering::SeqCst), 0);
        for print in [None, Some(print_b.clone())] {
            assert!(call(&home, print).await.unwrap().status().is_success());
        }
        assert_eq!(to_b.load(Ordering::SeqCst), 2);
        // One client for a node, replaced when its key changes: the map is as big as the nodes called.
        assert_eq!(cluster.pinned.lock().unwrap().len(), 1);
        // A node whose Node is deleted is forgotten, and the others are not.
        cluster.to(&at("c", &home, None)).unwrap();
        cluster.forget_but(|name| name == "c");
        assert_eq!(cluster.pinned.lock().unwrap().keys().collect::<Vec<_>>(), ["c"]);
        // The plain client takes any node of the cluster: it is not for what is meant for one.
        let any = cluster.client.post(format!("https://{taken}/v1/secret")).send().await;
        assert!(any.unwrap().status().is_success() && to_x.load(Ordering::SeqCst) == 1);
    }

    fn leased_card(id: u8, ip: std::net::Ipv4Addr) -> crate::init::Lease {
        crate::init::Lease { mac: [id; 6], ip }
    }

    #[test]
    fn a_slow_boot_card_keeps_its_published_lease_when_another_answers_first() {
        use std::net::Ipv4Addr;
        let held = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
        let first = leased_card(2, Ipv4Addr::from(u32::from(Ipv4Addr::LOCALHOST) + 1));
        let slow = leased_card(1, Ipv4Addr::from(u32::from(Ipv4Addr::LOCALHOST) + 2));
        let saved = Published {
            certificate: "node".into(),
            mac: slow.mac,
            address: held,
            left: None,
        };
        let pick =
            |live: &[crate::init::Lease], asking| publishing_card(Some(&saved), held, held.port(), live, true, asking);
        assert_eq!(pick(&[first], true), None);
        assert_eq!(pick(&[first, slow], false), Some(slow));
        assert_eq!(pick(&[first], false), Some(first));
    }

    /// The report of the other card's address is taken and not in the store here yet when the recorded card
    /// gets its lease: the way back is not forgotten for that, nor lost once the report has come.
    #[test]
    fn a_late_report_of_the_other_card_does_not_keep_the_node_there() {
        use std::net::Ipv4Addr;
        let ip = |last: u8| Ipv4Addr::new(127, 0, 0, last);
        let held = |last: u8| SocketAddr::from((ip(last), 7000));
        let (one, other) = (leased_card(1, ip(3)), leased_card(2, ip(2)));
        let saved = Published {
            certificate: "node".into(),
            mac: one.mac,
            address: held(1),
            left: None,
        };
        let left = still_left(None, Some(&saved), &other, &[other], held(1), held(2));
        assert_eq!(left, Some(one.mac));
        let both = [other, one];
        let left = still_left(left, Some(&saved), &one, &both, held(1), held(3));
        assert_eq!(left, Some(one.mac), "forgotten before the cluster has it back there");
        assert_eq!(
            still_left(left, Some(&saved), &one, &both, held(2), held(3)),
            Some(one.mac)
        );
        assert_eq!(still_left(left, Some(&saved), &one, &both, held(3), held(3)), None);
        // Even where it was: the recorded card is there, and is the node's rather than the first with a lease.
        let pick = |live: &[crate::init::Lease]| publishing_card(Some(&saved), held(2), 7000, live, true, false);
        assert_eq!(pick(&both), Some(one));
        // Two cards that say they are it are none.
        assert_eq!(only(&[one, other, leased_card(1, ip(4))], one.mac), None);
        assert_eq!(only(&both, one.mac), Some(one));
        // A record of a kithd before this one has no card that was left.
        let text = r#"{"certificate":"node","mac":[1,1,1,1,1,1],"address":"127.0.0.1:7000"}"#;
        assert!(serde_json::from_str::<Published>(text).unwrap() == saved);
    }

    #[test]
    fn a_replacement_card_can_follow_a_matching_lease() {
        let card = leased_card(2, std::net::Ipv4Addr::LOCALHOST);
        let held = SocketAddr::from((card.ip, 7000));
        let old = Published {
            certificate: "previous".into(),
            mac: [1; 6],
            address: held,
            left: None,
        };
        assert!(selected_lease(Some(&old), held, 7000, &[card]).is_some());
    }

    #[tokio::test]
    async fn a_founder_without_a_lease_record_publishes_its_current_card() {
        use std::net::Ipv4Addr;
        let ca = pki::Ca::create().unwrap();
        let shared = shared_of("lease-founder", Cluster::new(node(&ca, "a"), Some(ca)).unwrap(), &[]).await;
        let dir = crate::scratch::Scratch::new("founder");
        let port = 7000;
        let card = leased_card(2, Ipv4Addr::LOCALHOST);
        let new = SocketAddr::from((card.ip, port));
        let old = SocketAddr::from((Ipv4Addr::from(u32::from(card.ip) + 1), port));
        let print = pki::print_of(&shared.cluster.as_ref().unwrap().me.cert).unwrap();
        register(
            &shared,
            "a",
            &old.to_string(),
            kith_store::node_id("a"),
            &print,
            serde_json::json!({"ca": true}),
        )
        .await
        .unwrap();
        let (lease, hears) = tokio::sync::watch::channel(vec![card]);
        drop(lease);
        let (_stop, stopping) = tokio::sync::watch::channel(false);
        follow_lease(&shared, "a", port, None, &dir, hears, stopping).await;
        let state = shared.store.lock().unwrap();
        let status = state.store.get("Node/a").unwrap().status.as_ref().unwrap();
        assert_eq!(status["address"], new.to_string());
    }

    #[tokio::test]
    async fn initial_lease_does_not_replace_a_translated_address_or_another_cards_address() {
        use std::net::Ipv4Addr;
        let ca = pki::Ca::create().unwrap();
        let shared = shared_of("lease-other", Cluster::new(node(&ca, "a"), Some(ca)).unwrap(), &[]).await;
        let dir = crate::scratch::Scratch::new("lease");
        let port = 7000;
        let first = Ipv4Addr::LOCALHOST;
        let joined = SocketAddr::from((Ipv4Addr::from(u32::from(first) + 1), port)).to_string();
        let print = pki::print_of(&shared.cluster.as_ref().unwrap().me.cert).unwrap();
        register(
            &shared,
            "a",
            &joined,
            kith_store::node_id("a"),
            &print,
            serde_json::json!({}),
        )
        .await
        .unwrap();
        let (lease, hears) = tokio::sync::watch::channel(vec![leased_card(1, first)]);
        drop(lease);
        let (_stop, stopping) = tokio::sync::watch::channel(false);
        follow_lease(&shared, "a", port, None, &dir, hears, stopping).await;
        assert!(!dir.join("published-lease.json").exists());
        let chosen = SocketAddr::from((first, port + 1));
        {
            let state = shared.store.lock().unwrap();
            let status = state.store.get("Node/a").unwrap().status.as_ref().unwrap();
            assert_eq!(status["address"], joined, "a first lease is not a move");
        }
        let (lease, hears) = tokio::sync::watch::channel(vec![]);
        drop(lease);
        let (_stop, stopping) = tokio::sync::watch::channel(false);
        follow_lease(&shared, "a", port, Some(chosen), &dir, hears, stopping).await;
        let state = shared.store.lock().unwrap();
        let status = state.store.get("Node/a").unwrap().status.as_ref().unwrap();
        assert_eq!(status["address"], chosen.to_string());
    }

    #[tokio::test]
    async fn lease_retry_stops_without_registering_a_missing_node_or_changing_a_replacement() {
        use std::net::Ipv4Addr;
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("lease-missing", cluster, &[]).await;
        let old = Ipv4Addr::LOCALHOST;
        let new = Ipv4Addr::from(u32::from(old) + 1);
        let dir = crate::scratch::Scratch::new("lease");
        let port = 7000;
        let (leased, hears) = tokio::sync::watch::channel(vec![leased_card(1, new)]);
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let timeout = Duration::from_secs(5);
        let drive = async {
            tokio::task::yield_now().await;
            stop.send_replace(true);
        };
        tokio::time::timeout(timeout, async {
            tokio::join!(biased; follow_lease(&shared, "a", port, None, &dir, hears, stopping), drive);
        })
        .await
        .expect("shutdown interrupts a pending retry");
        assert!(shared.store.lock().unwrap().store.get("Node/a").is_none());

        let replacement = SocketAddr::from((old, port)).to_string();
        register(
            &shared,
            "a",
            &replacement,
            kith_store::node_id("a"),
            "another-key",
            serde_json::json!({}),
        )
        .await
        .unwrap();
        let (_stop, stopping) = tokio::sync::watch::channel(false);
        tokio::time::timeout(
            timeout,
            follow_lease(&shared, "a", port, None, &dir, leased.subscribe(), stopping),
        )
        .await
        .expect("the old owner must stop");
        let state = shared.store.lock().unwrap();
        let status = state.store.get("Node/a").unwrap().status.as_ref().unwrap();
        assert_eq!(status["address"], replacement);
        assert_eq!(status["certificate"], "another-key");
    }

    #[derive(PartialEq)]
    enum Return {
        Direct,
        Mesh,
        MatchesLocal,
        OpenClock,
        RequiredClock,
    }

    #[tokio::test]
    async fn a_lease_reaches_the_leader_before_the_returning_replica_catches_up() {
        returning_lease("lease-direct", Return::Direct).await;
        returning_lease("lease-over-mesh", Return::Mesh).await;
    }

    #[tokio::test]
    async fn a_lease_matching_only_the_returning_store_is_reported_on_restart() {
        returning_lease("lease-same", Return::MatchesLocal).await;
    }

    #[tokio::test]
    async fn a_lease_can_reach_an_open_leader_after_a_clock_correction() {
        returning_lease("lease-clock", Return::OpenClock).await;
    }

    #[tokio::test]
    async fn a_lease_report_keeps_required_signing_after_a_clock_correction() {
        returning_lease("lease-required", Return::RequiredClock).await;
    }

    #[test]
    fn an_expired_endpoint_signature_only_allows_retry_for_a_real_clock_gap() {
        let blocked = |s: &str| endpoint_clock(&kith_api::store::Error::Invalid(s.into()));
        assert!(blocked(
            "refused: a signed entry: signature expired at 1000, proposed at 1301"
        ));
        assert!(!blocked("signature expired at 1000, proposed at 1300"));
        assert!(!blocked("the nonce was seen already"));
    }

    async fn returning_lease(tag: &str, case: Return) {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let tunneled = case == Return::Mesh;
        let ca = pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "a"), node(&ca, "b"));
        let (pa, pb) = (pki::print_of(&a.cert).unwrap(), pki::print_of(&b.cert).unwrap());
        let leader = shared_of(tag, Cluster::new(a.clone(), Some(ca)).unwrap(), &[]).await;
        let home = serving(leader.clone(), &a).await;
        let port = 7000;
        let old = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let card = leased_card(1, Ipv4Addr::from(u32::from(Ipv4Addr::LOCALHOST) + 1));
        let wanted = SocketAddr::from((card.ip, port));
        let mesh = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        register(
            &leader,
            "a",
            &home,
            kith_store::node_id("a"),
            &pa,
            serde_json::json!({"ca":true}),
        )
        .await
        .unwrap();
        let (active, extra) = if tunneled {
            (mesh, serde_json::json!({"lan":old.to_string(),"mesh":{"api":true}}))
        } else {
            (old, serde_json::json!({}))
        };
        register(&leader, "b", &active.to_string(), kith_store::node_id("b"), &pb, extra)
            .await
            .unwrap();
        leader.write_at(Command::MarkRegistration).await.unwrap();
        if matches!(case, Return::OpenClock | Return::RequiredClock) {
            leader
                .store
                .lock()
                .unwrap()
                .store
                .record_entry_time(kith_api::store::now() + 3600);
        }
        let local = if case == Return::MatchesLocal { wanted } else { old };
        // No leader in this replica's Raft, no AppendEntries, and no
        // knowledge of a mesh switch that happened while it was off.
        let returning = shared_with(
            tag,
            b,
            &[at("a", &home, Some(pa)), at("b", &local.to_string(), Some(pb.clone()))],
        )
        .await;
        {
            let mut state = returning.store.lock().unwrap();
            state.store.check();
            for name in ["a", "b"] {
                let key = node_key(name);
                let mut status = state.store.get(&key).unwrap().status.clone().unwrap();
                status["raftId"] = kith_store::node_id(name).to_string().into();
                state.store.set_status(&key, Some(status)).unwrap();
            }
        }
        if case == Return::RequiredClock {
            // An open leader would take a bare endpoint. This replica's
            // stricter policy must prevent sending the second request.
            let policy = serde_json::json!({"apiVersion":"kith.dev/v1","kind":"Cluster",
                "metadata":{"name":"home"},"spec":{"adminKey":"ab".repeat(32),"signing":"required"}});
            returning
                .store
                .lock()
                .unwrap()
                .store
                .apply(serde_json::from_value(policy).unwrap())
                .unwrap();
            let err = returning.report_endpoint("address", wanted, 0).await.unwrap_err();
            assert!(endpoint_clock(&err));
            let state = leader.store.lock().unwrap();
            let held = state.store.get("Node/b").unwrap().status.as_ref().unwrap();
            assert_eq!(held["address"], old.to_string());
            return;
        }
        let dir = crate::scratch::Scratch::new(tag);
        let record = Published {
            certificate: pb,
            mac: card.mac,
            address: local,
            left: None,
        };
        std::fs::write(dir.join("published-lease.json"), serde_json::to_vec(&record).unwrap()).unwrap();
        let (_lease, hears) = tokio::sync::watch::channel(vec![card]);
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let drive = async {
            tokio::time::timeout(Duration::from_secs(12), async {
                loop {
                    let status = leader
                        .store
                        .lock()
                        .unwrap()
                        .store
                        .get("Node/b")
                        .unwrap()
                        .status
                        .clone()
                        .unwrap();
                    if endpoint(&status).is_some_and(|(_, seen)| seen == wanted) {
                        if tunneled {
                            assert_eq!(status["address"], mesh.to_string());
                        }
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the old address cannot take a barrier");
            stop.send_replace(true);
        };
        tokio::join!(follow_lease(&returning, "b", port, None, &dir, hears, stopping), drive);
    }

    #[tokio::test]
    async fn a_lease_report_that_already_matches_the_leader_does_not_extend_the_log() {
        let ca = pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "a"), node(&ca, "b"));
        let (pa, pb) = (pki::print_of(&a.cert).unwrap(), pki::print_of(&b.cert).unwrap());
        let leader = shared_of("lease-noop-a", Cluster::new(a.clone(), Some(ca)).unwrap(), &[]).await;
        let home = serving(leader.clone(), &a).await;
        let old = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 7000));
        let next = SocketAddr::from((old.ip(), old.port() + 1));
        for (name, address, pin) in [("a", home.clone(), &pa), ("b", old.to_string(), &pb)] {
            register(
                &leader,
                name,
                &address,
                kith_store::node_id(name),
                pin,
                serde_json::json!({}),
            )
            .await
            .unwrap();
        }
        leader.write_at(Command::MarkRegistration).await.unwrap();
        let other = shared_with("lease-noop-b", b, &[at("a", &home, Some(pa))]).await;
        {
            let mut state = other.store.lock().unwrap();
            state.store.check();
            let mut status = state.store.get("Node/a").unwrap().status.clone().unwrap();
            status["raftId"] = kith_store::node_id("a").to_string().into();
            state.store.set_status("Node/a", Some(status)).unwrap();
        }
        let last = || leader.raft.metrics().borrow().last_log_index.unwrap();
        let before = last();
        leader
            .report_endpoint("address", home.parse().unwrap(), 0)
            .await
            .unwrap();
        let local = last();
        other.report_endpoint("address", old, 0).await.unwrap();
        let remote = last();
        other.report_endpoint("address", next, 0).await.unwrap();
        let moved = last();
        other.report_endpoint("address", next, 0).await.unwrap();
        assert_eq!(local, before, "the leader repeated its own address");
        assert_eq!(remote, before, "a returning member repeated its address");
        assert_eq!(moved, before + 1, "the new address must commit once");
        assert_eq!(last(), moved, "a repeated report after a move");
        let state = leader.store.lock().unwrap();
        let status = state.store.get("Node/b").unwrap().status.as_ref().unwrap();
        assert_eq!(endpoint(status), Some(("address", next)));
    }

    #[tokio::test]
    async fn a_lease_report_tries_another_peer_until_the_log_confirms_it() {
        let ca = pki::Ca::create().unwrap();
        let (a, b, c) = (node(&ca, "a"), node(&ca, "b"), node(&ca, "c"));
        let answer = serde_json::json!([{"Ok":"Nothing"},0]);
        let (first, seen_first) = answering_as_saying(&a, answer.clone()).await;
        let (other, seen_other) = answering_as_saying(&c, answer).await;
        let here = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 7000));
        let pin = |who: &Identity| Some(pki::print_of(&who.cert).unwrap());
        let peers = [
            at("a", &first, pin(&a)),
            at("b", &here.to_string(), pin(&b)),
            at("c", &other, pin(&c)),
        ];
        let returning = shared_with("lease-round", b, &peers).await;
        {
            let mut state = returning.store.lock().unwrap();
            for name in ["a", "b", "c"] {
                let key = node_key(name);
                let mut status = state.store.get(&key).unwrap().status.clone().unwrap();
                status["raftId"] = kith_store::node_id(name).to_string().into();
                state.store.set_status(&key, Some(status)).unwrap();
            }
        }
        let dir = crate::scratch::Scratch::new("lease-round");
        let wanted = SocketAddr::from((here.ip(), here.port() + 1));
        let (_lease, hears) = tokio::sync::watch::channel(Vec::new());
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let drive = async {
            tokio::time::timeout(Duration::from_secs(15), async {
                while seen_first.load(Ordering::SeqCst) == 0 || seen_other.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("one unconfirmed reply cannot prevent contact with the next control node");
            stop.send_replace(true);
        };
        tokio::join!(
            follow_lease(&returning, "b", here.port(), Some(wanted), &dir, hears, stopping),
            drive
        );
    }

    #[tokio::test]
    async fn a_moved_lease_updates_the_lan_fallback_while_the_api_uses_the_mesh() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("lease-fallback", cluster, &[]).await;
        let dir = crate::scratch::Scratch::new("lease");
        let port = 7000;
        let old = Ipv4Addr::LOCALHOST;
        let new = Ipv4Addr::from(u32::from(old) + 1);
        let mesh = SocketAddr::from((Ipv6Addr::LOCALHOST, port)).to_string();
        let at = |ip: Ipv4Addr| SocketAddr::from((ip, port)).to_string();
        let print = pki::print_of(&shared.cluster.as_ref().unwrap().me.cert).unwrap();
        register(
            &shared,
            "a",
            &mesh,
            kith_store::node_id("a"),
            &print,
            serde_json::json!({"lan":at(old),"mesh":{"api":true}}),
        )
        .await
        .unwrap();
        let other = leased_card(2, Ipv4Addr::from(13));
        let (_stop, stopping) = tokio::sync::watch::channel(false);
        for ip in [old, new] {
            let (lease, hears) = tokio::sync::watch::channel(vec![other, leased_card(1, ip)]);
            drop(lease);
            follow_lease(&shared, "a", port, None, &dir, hears, stopping.clone()).await;
            let saved: Published =
                serde_json::from_slice(&std::fs::read(dir.join("published-lease.json")).unwrap()).unwrap();
            assert_eq!(saved.mac, [1; 6]);
            assert_eq!(saved.address.to_string(), at(ip));
        }
        let state = shared.store.lock().unwrap();
        let status = state.store.get("Node/a").unwrap().status.as_ref().unwrap();
        assert_eq!(status["address"], mesh);
        assert_eq!(status["mesh"]["api"], true);
        assert_eq!(status["lan"], at(new));
        assert_eq!(status["certificate"], print);
    }

    /// A router that comes up long after the node: the node is at its other card's address until the recorded
    /// card has a lease again, and then at that one's, not for good on a network that may be nobody's.
    #[tokio::test]
    async fn a_node_goes_back_to_its_recorded_card_once_that_has_a_lease() {
        goes_back("lease-back", false).await;
    }

    /// The owner starts a node again that nobody reaches: the other card is the recorded one by then.
    #[tokio::test]
    async fn a_node_started_again_goes_back_to_the_card_it_left() {
        goes_back("lease-back-again", true).await;
    }

    async fn goes_back(name: &str, started_again: bool) {
        use std::net::Ipv4Addr;
        let ca = pki::Ca::create().unwrap();
        let shared = shared_of(name, Cluster::new(node(&ca, "a"), Some(ca)).unwrap(), &[]).await;
        let dir = crate::scratch::Scratch::new("lease");
        let port = 7000;
        let ip = |last: u8| Ipv4Addr::new(127, 0, 0, last);
        let at = |last: u8| SocketAddr::from((ip(last), port));
        let print = pki::print_of(&shared.cluster.as_ref().unwrap().me.cert).unwrap();
        let id = kith_store::node_id("a");
        register(
            &shared,
            "a",
            &at(1).to_string(),
            id,
            &print,
            serde_json::json!({ "ca": true }),
        )
        .await
        .unwrap();
        let record = Published {
            certificate: print.clone(),
            mac: [1; 6],
            address: at(1),
            left: None,
        };
        let file = dir.join("published-lease.json");
        std::fs::write(&file, serde_json::to_vec(&record).unwrap()).unwrap();
        // (The recorded card has none, and is waited for no more: none is in this process.)
        let (leased, hears) = tokio::sync::watch::channel(vec![leased_card(2, ip(2))]);
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let settles = async |card: u8, last: u8| {
            let there = async {
                loop {
                    let node = shared.store.lock().unwrap().store.get("Node/a").unwrap().clone();
                    let said = node.status.unwrap()["address"] == at(last).to_string();
                    let kept = std::fs::read(&file).ok();
                    let kept = kept.and_then(|text| serde_json::from_slice::<Published>(&text).ok());
                    if said && kept.is_some_and(|kept| kept.mac == [card; 6] && kept.address == at(last)) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), there)
                .await
                .unwrap_or_else(|_| panic!("not at card {card}'s address"));
        };
        if started_again {
            let (stop, stopping) = tokio::sync::watch::channel(false);
            let first = async {
                settles(2, 2).await;
                stop.send_replace(true);
            };
            let hears = leased.subscribe();
            tokio::join!(follow_lease(&shared, "a", port, None, &dir, hears, stopping), first);
        }
        let drive = async {
            settles(2, 2).await;
            // (It is there a while: the card it left has no lease yet.)
            tokio::time::sleep(Duration::from_millis(300)).await;
            settles(2, 2).await;
            leased.send_replace(vec![leased_card(2, ip(2)), leased_card(1, ip(3))]);
            settles(1, 3).await;
            let kept: Published = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            assert_eq!(kept.left, None, "it is back");
            // Back there it stays, whatever the other card gets.
            leased.send_replace(vec![leased_card(2, ip(4)), leased_card(1, ip(3))]);
            tokio::time::sleep(Duration::from_millis(300)).await;
            settles(1, 3).await;
            stop.send_replace(true);
        };
        tokio::join!(follow_lease(&shared, "a", port, None, &dir, hears, stopping), drive);
    }

    #[tokio::test]
    async fn a_moved_lease_is_told_to_the_cluster() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("lease-moved", cluster, &[]).await;
        let id = kith_store::node_id("a");
        let dir = crate::scratch::Scratch::new("lease");
        let port = 7000;
        let at = |addr: Ipv4Addr| SocketAddr::from((addr, port)).to_string();
        let old = Ipv4Addr::LOCALHOST;
        let new = Ipv4Addr::from(u32::from(old) + 1);
        let print = pki::print_of(&shared.cluster.as_ref().unwrap().me.cert).unwrap();
        register(&shared, "a", &at(old), id, &print, serde_json::json!({}))
            .await
            .unwrap();
        let (leased, hears) = tokio::sync::watch::channel(vec![leased_card(1, old)]);
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let drive = async {
            tokio::time::timeout(Duration::from_secs(10), async {
                while !dir.join("published-lease.json").exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            leased.send_replace(vec![leased_card(1, new)]);
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let node = shared.store.lock().unwrap().store.get("Node/a").unwrap().clone();
                    let status = node.status.unwrap();
                    if status["address"] == at(new) {
                        assert_eq!(status["certificate"], print);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the new lease must replace the old address");
            let mesh = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
            let live = [leased_card(1, new)];
            assert!(selected_lease(None, mesh, port, &live).is_none());
            assert!(selected_lease(None, SocketAddr::from((new, port + 1)), port, &live).is_none());
            assert!(selected_lease(None, SocketAddr::from((new, port)), port, &live).is_some());
            stop.send_replace(true);
        };
        tokio::join!(follow_lease(&shared, "a", port, None, &dir, hears, stopping), drive);
    }

    /// The node a cluster started on makes its Node when the store holds none at all (the start
    /// that made the cluster, or one that died before the first Node was in), and later only
    /// says where it is.
    #[tokio::test]
    async fn first_node_makes_its_node_when_the_store_has_none_and_then_only_its_address() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("first-node", cluster, &[]).await;
        let address = |shared: &Shared| {
            let state = shared.store.lock().unwrap();
            let node = state.store.get("Node/a").map(|node| node.status.clone().unwrap());
            node.map(|status| status["address"].as_str().unwrap().to_string())
        };
        assert!(
            register_first(&shared, "a", "127.0.0.1:1", 1, "p", serde_json::Value::Null, false)
                .await
                .unwrap()
        );
        assert_eq!(address(&shared).as_deref(), Some("127.0.0.1:1"));
        assert!(
            register_first(&shared, "a", "127.0.0.1:2", 1, "p", serde_json::Value::Null, false)
                .await
                .unwrap()
        );
        assert_eq!(address(&shared).as_deref(), Some("127.0.0.1:2"));
    }

    /// With another node's Node in the store and its own gone, it is deleted: nothing is written.
    #[tokio::test]
    async fn first_node_deleted_is_not_made_again() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("first-node-deleted", cluster, &[at("b", "127.0.0.1:3", None)]).await;
        for _ in 0..2 {
            let put = register_first(&shared, "a", "127.0.0.1:1", 1, "p", serde_json::Value::Null, false);
            assert!(!put.await.unwrap());
            assert!(shared.store.lock().unwrap().store.get("Node/a").is_none());
        }
    }

    /// A Node of its name that holds another certificate is a joiner's, made after the delete: its
    /// status is not written over.
    #[tokio::test]
    async fn first_node_leaves_a_node_that_holds_another_certificate_alone() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let others = [at("a", "127.0.0.1:9", Some("joiner".into()))];
        let shared = shared_of("first-node-joiner", cluster, &others).await;
        let put = register_first(&shared, "a", "127.0.0.1:1", 1, "p", serde_json::Value::Null, false);
        assert!(!put.await.unwrap());
        let state = shared.store.lock().unwrap();
        let status = state.store.get("Node/a").unwrap().status.clone().unwrap();
        assert_eq!(
            (status["address"].as_str(), status["certificate"].as_str()),
            (Some("127.0.0.1:9"), Some("joiner"))
        );
    }

    /// A name whose Raft id a Node has is refused at the join (it would be taken for that Node's
    /// voter), the token is not spent, and a name with a free id is not refused for it.
    #[tokio::test]
    async fn join_refuses_a_taken_raft_id() {
        let ca = pki::Ca::create().unwrap();
        let a = node(&ca, "a");
        let cluster = Cluster::new(a, Some(ca)).unwrap();
        let token = cluster
            .tokens
            .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Control)
            .unwrap();
        // Node/other has the id the name `joiner` gives (found by no search: it is set).
        let shared = shared_of("join-id", cluster, &[at("other", "127.0.0.1:1", None)]).await;
        let id = kith_store::node_id("joiner");
        let status = serde_json::json!({ "address": "127.0.0.1:1", "state": "ready", "raftId": id.to_string() });
        let set = shared
            .store
            .lock()
            .unwrap()
            .store
            .set_status("Node/other", Some(status));
        set.unwrap();
        let peer = Peer {
            comparison: None,
            addr: "127.0.0.1:2".parse().unwrap(),
            subject: None,
        };
        let join = |name: &str| {
            let request = JoinRequest {
                format: Some(kith_store::FORMAT),
                token: token.clone(),
                name: name.into(),
                port: 7000,
                mesh: None,
                view: false,
                ingress: false,
                code: None,
            };
            join(State(shared.clone()), ConnectInfo(peer.clone()), Json(request))
        };
        let (status, Json(said)) = join("joiner").await.err().expect("a taken id is refused");
        assert_eq!(status, StatusCode::CONFLICT);
        let said = said["error"].as_str().unwrap();
        assert!(
            said.contains("gives the Raft id") && said.contains("node `other`"),
            "{said}"
        );
        assert!(said.contains("pick another --name"), "{said}");
        let cluster = shared.cluster.as_ref().unwrap();
        assert!(
            cluster.tokens.good(&token, false).is_some(),
            "the refusal spent the token"
        );
        assert!(shared.store.lock().unwrap().store.get("Node/joiner").is_none());
        // A member of Raft with no Node of its name (this node's own, here) is a node deleted and not
        // yet out: the same name is told to wait, not to pick another.
        let (status, Json(said)) = join("a").await.err().expect("a member's id is refused");
        let said = said["error"].as_str().unwrap();
        assert!(
            status == StatusCode::CONFLICT && said.contains("has not left the cluster yet"),
            "{said}"
        );
        // A free id is let in.
        let other = join("someone-else").await.map(drop);
        assert_eq!(
            other.map_err(|(status, Json(said))| format!("{status}: {said}")),
            Ok(())
        );
    }

    /// A name that would take a discovered Device from the node that has it is refused at the
    /// join, the token is not spent, and the Device stays that node's.
    #[tokio::test]
    async fn join_refuses_a_longest_name_that_takes_a_nodes_device() {
        let ca = pki::Ca::create().unwrap();
        let a = node(&ca, "a");
        let cluster = Cluster::new(a, Some(ca)).unwrap();
        let token = cluster
            .tokens
            .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Worker)
            .unwrap();
        let shared = shared_of("join-name", cluster, &[at("w", "127.0.0.1:1", None)]).await;
        let device: kith_api::Resource = serde_json::from_value(serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "Device",
            "metadata": { "name": "w-gpu-card0", "labels": { "kith.dev/discovered": "true", "kith.dev/node": "w" } },
            "spec": { "node": "w", "class": "gpu", "path": "/dev/dri/card0" },
        }))
        .unwrap();
        shared.store.lock().unwrap().store.apply(device).unwrap();
        let peer = Peer {
            comparison: None,
            addr: "127.0.0.1:2".parse().unwrap(),
            subject: None,
        };
        let request = JoinRequest {
            format: Some(kith_store::FORMAT),
            token: token.clone(),
            name: "w-gpu".into(),
            port: 7000,
            mesh: None,
            view: true,
            ingress: false,
            code: None,
        };
        let refused = join(State(shared.clone()), ConnectInfo(peer), Json(request)).await;
        let (status, Json(said)) = refused.err().expect("a name that takes a Device is refused");
        let said = said["error"].as_str().unwrap();
        assert_eq!(status, StatusCode::CONFLICT, "{said}");
        assert!(
            said.contains("would take Device/w-gpu-card0 from node `w`") && said.contains("pick another --name"),
            "{said}"
        );
        let cluster = shared.cluster.as_ref().unwrap();
        assert!(
            cluster.tokens.good(&token, false).is_some(),
            "the refusal spent the token"
        );
        let store = shared.store.lock().unwrap();
        assert!(store.store.get("Node/w-gpu").is_none() && store.store.get("Device/w-gpu-card0").is_some());
    }

    #[tokio::test]
    async fn join_rechecks_the_reader_when_format_advances_between_apply_and_patch() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let token = cluster
            .tokens
            .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Control)
            .unwrap();
        let shared = shared_of("join-reader-race", cluster, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(15)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let peer = Peer {
            comparison: None,
            addr: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 7123)),
            subject: None,
        };
        let request =
            serde_json::from_value(serde_json::json!({"name":"older","port":7123,"token":token,"format":8})).unwrap();
        // Poll the join to its first pending write. While it waits for
        // the Node spec the format changes, before the member has an id.
        let mut admitted = std::pin::pin!(join_admitted(shared.clone(), peer, request));
        tokio::select! {
            biased;
            _ = &mut admitted => panic!("the join did not wait for its Apply"),
            () = std::future::ready(()) => {}
        }
        shared.write_at(Command::MarkRegistration).await.unwrap();
        let Err((code, why)) = admitted.await else {
            panic!("a format 8 member was given a raft id")
        };
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(why.0.to_string().contains("format 9"));
        assert!(shared.cluster.as_ref().unwrap().tokens.good(&token, false).is_some());
        assert!(
            shared
                .store
                .lock()
                .unwrap()
                .store
                .get("Node/older")
                .unwrap()
                .status
                .is_none()
        );
    }

    #[tokio::test]
    async fn join_checks_the_control_nodes_reader_before_spending_its_token() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let token = cluster
            .tokens
            .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Control)
            .unwrap();
        let shared = shared_of("join-format", cluster, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(15)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        shared.write_at(Command::MarkRegistration).await.unwrap();
        for version in [None, Some(8)] {
            let mut body = serde_json::json!({"name":"older","port":7123,"token":token});
            if let Some(version) = version {
                body["format"] = version.into();
            }
            let peer = Peer {
                comparison: None,
                addr: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 7123)),
                subject: None,
            };
            let reply = join(
                State(shared.clone()),
                ConnectInfo(peer),
                Json(serde_json::from_value(body).unwrap()),
            )
            .await;
            let Err((code, why)) = reply else {
                panic!("an old reader was admitted")
            };
            assert_eq!(code, StatusCode::CONFLICT);
            assert!(why.0.to_string().contains("format 9"));
            assert!(shared.cluster.as_ref().unwrap().tokens.good(&token, false).is_some());
            assert!(shared.store.lock().unwrap().store.get("Node/older").is_none());
        }
    }

    #[tokio::test]
    async fn roaming_join_retries_the_issuers_entry_after_a_lost_answer() {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        for (tag, fallback) in [("join-late-reply", false), ("join-late-fallback", true)] {
            let ca = pki::Ca::create().unwrap();
            let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
            let token = cluster
                .tokens
                .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Control)
                .unwrap();
            let shared = shared_of(tag, cluster, &[]).await;
            let id = shared.raft.metrics().borrow().id;
            shared
                .raft
                .wait(Some(Duration::from_secs(30)))
                .current_leader(id, "leads")
                .await
                .unwrap();
            let addr = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 7000));
            let peer = Peer {
                addr,
                subject: None,
                comparison: None,
            };
            let original =
                kith_api::Resource::from_source("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: a}\nspec: {}\n")
                    .unwrap()
                    .remove(0)
                    .unwrap();
            {
                let mut state = shared.store.lock().unwrap();
                state.store.apply(original).unwrap();
                let pin = pki::print_of(&shared.cluster.as_ref().unwrap().me.cert).unwrap();
                let status = serde_json::json!({"address":addr.to_string(), "certificate":pin,"ca":true,
                "raftId":id.to_string(),"mesh":{"key":"12".repeat(32),"port":7002}});
                state.store.set_status("Node/a", Some(status)).unwrap();
            }
            let (_, before) = shared.write_at(Command::MarkRegistration).await.unwrap();
            let cluster = shared.cluster.as_ref().unwrap();
            let mesh = "34".repeat(32);
            let key = cluster
                .tokens
                .registration_key(&token, "moving", Some(&mesh), true)
                .unwrap()
                .unwrap();
            let print = pki::key_print(&rcgen::PublicKeyData::subject_public_key_info(key.as_ref()));
            let address = kith_mesh::node_address(crate::mesh::prefix(&cluster.me.ca), "moving");
            let resource = serde_json::json!({
                "apiVersion":"kith.dev/v1", "kind":"Node", "metadata":{"name":"moving"},"spec":{"roaming":true},
                "status":{"address":SocketAddr::new(address.into(),7000).to_string(),
                    "certificate":print,"raftId":kith_store::node_id("moving").to_string(),
                    "mesh":{"address":address,"key":mesh,"port":7001}}
            });
            let born = if fallback {
                // The fallback committed both legacy writes but the reply
                // never arrived. Its birth is the Apply, not the Patch.
                let mut node: kith_api::Resource = serde_json::from_value(resource).unwrap();
                let status = node.status.take().unwrap();
                let statuses = vec![(node.key(), status.as_object().unwrap().clone())];
                let (_, born) = crate::raft::as_node(shared.write_at(Command::Apply {
                    resources: vec![node],
                    at: kith_api::store::now(),
                }))
                .await
                .unwrap();
                shared.submit_node(Command::Patch { statuses }).await.unwrap();
                born
            } else {
                let command = Command::Register {
                    node: serde_json::from_value(resource).unwrap(),
                    at: kith_api::store::now(),
                };
                let mut n = 0;
                let born = try_registration(tokio::time::Instant::now() + Duration::from_secs(12), || {
                    n += 1;
                    let first = n == 1;
                    let write = shared.submit_node(command.clone());
                    async move {
                        let applied = write.await?;
                        if first {
                            Err(crate::raft::unavailable("lost reply after commit"))
                        } else {
                            Ok(applied)
                        }
                    }
                })
                .await
                .unwrap();
                assert_eq!((n, born), (2, before + 1));
                born
            };
            assert!(
                cluster
                    .tokens
                    .registration_key(&token, "other", Some(&mesh), false)
                    .is_err()
            );
            assert!(
                cluster
                    .tokens
                    .registration_key(&token, "moving", Some("other"), false)
                    .is_err()
            );
            if fallback {
                shared
                    .store
                    .lock()
                    .unwrap()
                    .store
                    .record_entry_time(kith_api::store::now() + 3600);
            }
            // A later HTTP attempt, with the original token still unspent.
            let request = JoinRequest {
                format: Some(kith_store::FORMAT),
                token: token.clone(),
                name: "moving".into(),
                port: 7000,
                mesh: Some(OnMesh {
                    key: mesh.clone(),
                    port: 7001,
                }),
                ingress: false,
                view: true,
                code: None,
            };
            let joined = join(State(shared.clone()), ConnectInfo(peer), Json(request))
                .await
                .map_err(|(code, _)| code)
                .unwrap();
            let der = CertificateDer::from_pem_slice(joined.cert.as_bytes()).unwrap();
            assert!(matches!(pki::subject_of(&der),Some(pki::Subject::Node(_,_,Some(issued))) if issued == born));
            assert_eq!(pki::print_of(&joined.cert).unwrap(), print);
            assert!(cluster.tokens.good(&token, false).is_none());
            assert!(
                cluster
                    .tokens
                    .registration_key(&token, "moving", Some(&mesh), false)
                    .is_err()
            );
            assert_eq!(shared.store.lock().unwrap().store.born("Node/moving").unwrap().0, born);
        }
    }

    #[tokio::test]
    async fn roaming_join_uses_the_older_path_only_for_open_signing_after_a_clock_step() {
        for (tag, required, nonce) in [
            ("join-clock", false, false),
            ("join-signed-clock", true, false),
            ("join-nonce", false, true),
            ("join-signed-nonce", true, true),
        ] {
            let ca = pki::Ca::create().unwrap();
            let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
            let token = cluster
                .tokens
                .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Control)
                .unwrap();
            let shared = shared_of(tag, cluster, &[]).await;
            let id = shared.raft.metrics().borrow().id;
            shared
                .raft
                .wait(Some(Duration::from_secs(30)))
                .current_leader(id, "leads")
                .await
                .unwrap();
            let addr = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 7000));
            let peer = Peer {
                addr,
                subject: None,
                comparison: None,
            };
            let original =
                kith_api::Resource::from_source("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: a}\nspec: {}\n")
                    .unwrap()
                    .remove(0)
                    .unwrap();
            {
                let mut state = shared.store.lock().unwrap();
                state.store.apply(original).unwrap();
                let pin = pki::print_of(&shared.cluster.as_ref().unwrap().me.cert).unwrap();
                let status = serde_json::json!({"address":addr.to_string(), "certificate":pin,"ca":true,
                "raftId":id.to_string(),"mesh":{"key":"12".repeat(32),"port":7002}});
                state.store.set_status("Node/a", Some(status)).unwrap();
            }
            shared.write_at(Command::MarkRegistration).await.unwrap();
            let ahead = kith_api::store::now() + 3600;
            {
                let mut state = shared.store.lock().unwrap();
                if required {
                    let cluster = serde_json::json!({"apiVersion":"kith.dev/v1","kind":"Cluster",
                    "metadata":{"name":"home"},"spec":{"adminKey":"ab".repeat(32),"signing":"required"}});
                    state.store.apply(serde_json::from_value(cluster).unwrap()).unwrap();
                }
                if nonce {
                    state.store.nonce("node:a", ahead, "already").unwrap();
                } else {
                    state.store.record_entry_time(ahead);
                }
            }
            let request = JoinRequest {
                format: Some(kith_store::FORMAT),
                token: token.clone(),
                name: "moving".into(),
                port: 7000,
                mesh: Some(OnMesh {
                    key: "34".repeat(32),
                    port: 7001,
                }),
                ingress: false,
                view: true,
                code: None,
            };
            let result = join(State(shared.clone()), ConnectInfo(peer), Json(request)).await;
            if required {
                let Err((code, why)) = result else {
                    panic!("required signing was lost")
                };
                assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
                if nonce {
                    assert!(why.0.to_string().contains("issuer clock"));
                } else {
                    assert!(
                        why.0
                            .to_string()
                            .contains(&(ahead - kith_api::store::SIGNED_SKEW).to_string())
                    );
                }
                assert!(shared.store.lock().unwrap().store.get("Node/moving").is_none());
                assert!(shared.cluster.as_ref().unwrap().tokens.good(&token, false).is_some());
            } else {
                let joined = result.map_err(|(code, _)| code).unwrap();
                let state = shared.store.lock().unwrap();
                let status = state.store.get("Node/moving").unwrap().status.as_ref().unwrap();
                assert_eq!(status["certificate"], pki::print_of(&joined.cert).unwrap());
                assert_eq!(status["mesh"]["key"], "34".repeat(32));
            }
        }
    }

    #[tokio::test]
    async fn a_roaming_node_is_born_in_the_entry_that_completed_its_join() {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        for (tag, interrupted) in [("join-one-entry", false), ("join-from-eight", true)] {
            let ca = pki::Ca::create().unwrap();
            let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
            let token = cluster
                .tokens
                .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Worker)
                .unwrap();
            let shared = shared_of(tag, cluster, &[]).await;
            let id = shared.raft.metrics().borrow().id;
            shared
                .raft
                .wait(Some(Duration::from_secs(30)))
                .current_leader(id, "leads")
                .await
                .unwrap();
            let addr = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 7000));
            let peer = Peer {
                addr,
                subject: None,
                comparison: None,
            };
            let original =
                kith_api::Resource::from_source("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: a}\nspec: {}\n")
                    .unwrap()
                    .remove(0)
                    .unwrap();
            {
                let mut state = shared.store.lock().unwrap();
                state.store.apply(original).unwrap();
                let pin = pki::print_of(&shared.cluster.as_ref().unwrap().me.cert).unwrap();
                let status = serde_json::json!({"address":addr.to_string(), "certificate":pin,"ca":true,
                "raftId":id.to_string(),"mesh":{"key":"12".repeat(32),"port":7002}});
                state.store.set_status("Node/a", Some(status)).unwrap();
            }
            if interrupted {
                let old = serde_json::json!({"apiVersion":"kith.dev/v1","kind":"Node","metadata":{"name":"moving"},"spec":{"roaming":true,"trust":"worker"}});
                let resource = serde_json::from_value(old).unwrap();
                shared
                    .write_at(Command::Apply {
                        resources: vec![resource],
                        at: 1,
                    })
                    .await
                    .unwrap();
            }
            let (_, before) = shared.write_at(Command::MarkRegistration).await.unwrap();
            let request = JoinRequest {
                format: Some(kith_store::FORMAT),
                token,
                name: "moving".into(),
                port: 7000,
                mesh: Some(OnMesh {
                    key: "34".repeat(32),
                    port: 7001,
                }),
                view: true,
                ingress: false,
                code: None,
            };
            let joined = join(State(shared.clone()), ConnectInfo(peer), Json(request))
                .await
                .map_err(|(code, _)| code)
                .unwrap();
            let der = CertificateDer::from_pem_slice(joined.cert.as_bytes()).unwrap();
            let Some(pki::Subject::Node(name, public, Some(born))) = pki::subject_of(&der) else {
                panic!("missing birth")
            };
            assert_eq!(name, "moving");
            let state = shared.store.lock().unwrap();
            let node = state.store.get("Node/moving").unwrap();
            let status = node.status.as_ref().unwrap();
            assert_eq!(status["mesh"]["key"], "34".repeat(32));
            assert_eq!(status["certificate"], pki::key_print(&public));
            assert_eq!(status["view"], true);
            if !interrupted {
                assert_eq!(state.store.born("Node/moving").unwrap().0, born);
            }
            assert_eq!(born, before + 1);
            assert_eq!(
                state.index(),
                born,
                "the Node and its initial status must be one log entry"
            );
        }
    }

    /// A join cut off after its Node was written (no status) is finished by the same name with a
    /// good token: the Node is written again and gets its certificate. A joined name is still taken
    /// (409, the token unspent), and so is a cut-off Node whose spec is not the one this join writes.
    #[tokio::test]
    async fn a_join_cut_off_after_its_node_is_finished_under_the_same_name() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let mint = |lets| cluster.tokens.mint(&cluster.me.ca, Some(&cluster.me), lets).unwrap();
        let (token, other) = (mint(pki::Lets::Control), mint(pki::Lets::Control));
        let shared = shared_of("join-cut-off", cluster, &[]).await;
        let peer = Peer {
            comparison: None,
            addr: "127.0.0.1:2".parse().unwrap(),
            subject: None,
        };
        let apply = |text: &str| {
            let resource = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
            shared.store.lock().unwrap().store.apply(resource).unwrap();
        };
        // What a join cut off after its first write leaves: a Node with the spec a join writes, no status.
        apply("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: x}\nspec: {}\n");
        let join = |token: &str, name: &str| {
            let request = JoinRequest {
                format: Some(kith_store::FORMAT),
                token: token.into(),
                name: name.into(),
                port: 7000,
                mesh: None,
                view: false,
                ingress: false,
                code: None,
            };
            join(State(shared.clone()), ConnectInfo(peer.clone()), Json(request))
        };
        let refusal = |said: Result<Json<Joined>, Refusal>| {
            let (status, Json(said)) = said.err().expect("refused");
            assert_eq!(status, StatusCode::CONFLICT);
            said["error"].as_str().unwrap().to_string()
        };

        // The same name finishes the join: its certificate and raft id are in its status.
        let _ = join(&token, "x")
            .await
            .map_err(|(_, Json(said))| said)
            .expect("a cut-off join is finished under the same name");
        let node = shared.store.lock().unwrap().store.get("Node/x").cloned().unwrap();
        let status = node.status.as_ref().unwrap();
        assert!(
            status["certificate"].is_string() && status["raftId"].is_string(),
            "{status}"
        );
        assert!(
            shared.cluster.as_ref().unwrap().tokens.good(&token, false).is_none(),
            "the token is spent"
        );

        // A joined name is taken, and its refusal does not spend the token.
        let said = refusal(join(&other, "x").await);
        assert!(said.contains("already in the cluster"), "{said}");
        assert!(shared.cluster.as_ref().unwrap().tokens.good(&other, false).is_some());

        // A cut-off Node with another spec (a worker's) is taken too: it is not this join's Node.
        apply("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: y}\nspec: {trust: worker}\n");
        let said = refusal(join(&other, "y").await);
        assert!(said.contains("already in the cluster"), "{said}");
        assert!(shared.cluster.as_ref().unwrap().tokens.good(&other, false).is_some());
    }

    /// A Node with labels or annotations is not a cut-off join's (a join writes neither), so a join
    /// under its name is refused: an empty Node made by hand with a label is the operator's.
    #[tokio::test]
    async fn a_node_with_labels_or_annotations_is_taken_not_finished() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let token = cluster
            .tokens
            .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Control)
            .unwrap();
        let shared = shared_of("join-labelled", cluster, &[]).await;
        for text in [
            "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: l, labels: {owner: ops}}\nspec: {}\n",
            "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: n, annotations: {note: hand}}\nspec: {}\n",
        ] {
            let resource = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
            shared.store.lock().unwrap().store.apply(resource).unwrap();
        }
        let peer = Peer {
            comparison: None,
            addr: "127.0.0.1:2".parse().unwrap(),
            subject: None,
        };
        for name in ["l", "n"] {
            let request = JoinRequest {
                format: Some(kith_store::FORMAT),
                token: token.clone(),
                name: name.into(),
                port: 7000,
                mesh: None,
                view: false,
                ingress: false,
                code: None,
            };
            let refused = join(State(shared.clone()), ConnectInfo(peer.clone()), Json(request)).await;
            let (status, Json(said)) = refused.err().expect("a Node with labels is taken");
            assert_eq!(status, StatusCode::CONFLICT, "{said}");
            assert!(
                said["error"].as_str().unwrap().contains("already in the cluster"),
                "{said}"
            );
        }
        let cluster = shared.cluster.as_ref().unwrap();
        assert!(
            cluster.tokens.good(&token, false).is_some(),
            "a refusal does not spend the token"
        );
    }

    /// A caller with no good token is refused before its join waits for the joining lock: with the
    /// lock held, the refusal still comes at once, and it says a join whose reply was lost spent
    /// its token.
    #[tokio::test]
    async fn join_refuses_a_bad_token_before_it_waits_for_the_joining_lock() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("join-token-first", cluster, &[]).await;
        let peer = Peer {
            comparison: None,
            addr: "127.0.0.1:2".parse().unwrap(),
            subject: None,
        };
        let request = JoinRequest {
            format: Some(kith_store::FORMAT),
            token: "kith1.nope.nope".into(),
            name: "w".into(),
            port: 7000,
            mesh: None,
            view: false,
            ingress: false,
            code: None,
        };
        let held = shared.cluster.as_ref().unwrap().joining.lock().await;
        let refused = tokio::time::timeout(
            Duration::from_secs(5),
            join(State(shared.clone()), ConnectInfo(peer), Json(request)),
        )
        .await
        .expect("a refusal that waited for the joining lock");
        drop(held);
        let (status, Json(said)) = refused.err().expect("refused");
        assert_eq!(status, StatusCode::FORBIDDEN, "{said}");
        assert!(said["error"].as_str().unwrap().contains("reply was lost"), "{said}");
    }

    /// The joiner waits longer than the join's two writes (each held to PATIENCE), so a reply that
    /// takes both is not given up on by the joiner.
    #[test]
    fn the_joiner_waits_longer_than_the_two_writes() {
        assert!(
            JOIN_WAIT > 2 * crate::raft::PATIENCE,
            "the joiner waits {JOIN_WAIT:?}, the two writes {:?}",
            2 * crate::raft::PATIENCE
        );
    }

    /// A machine that joins over IPv4 to a socket that takes both is seen as `::ffff:a.b.c.d`:
    /// its Node is reached at `a.b.c.d`, the form every reader of `status.address` expects.
    #[tokio::test]
    async fn joined_from_a_mapped_address_is_stored_at_its_ipv4() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let token = cluster
            .tokens
            .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Worker)
            .unwrap();
        let shared = shared_of("join-mapped", cluster, &[]).await;
        let peer = Peer {
            comparison: None,
            addr: "[::ffff:192.0.2.7]:40000".parse().unwrap(),
            subject: None,
        };
        let request = JoinRequest {
            format: Some(kith_store::FORMAT),
            token,
            name: "w".into(),
            port: 7000,
            mesh: None,
            view: true,
            ingress: false,
            code: None,
        };
        let joined = join(State(shared.clone()), ConnectInfo(peer), Json(request)).await;
        let _joined = joined.map_err(|(_, Json(said))| said).unwrap();
        let node = shared.store.lock().unwrap().store.get("Node/w").cloned().unwrap();
        assert_eq!(node.status.unwrap()["address"], "192.0.2.7:7000");
    }

    /// A token for an ingress worker lets in a worker that runs from a view, and the node that
    /// admits it writes `spec.ingress` on its Node (the joiner never does). The joiner has to say
    /// what its token says; a refusal does not spend the token.
    #[tokio::test]
    async fn join_lets_in_an_ingress_worker_to_a_view_its_node_saying_ingress() {
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let mint = |lets| cluster.tokens.mint(&cluster.me.ca, Some(&cluster.me), lets).unwrap();
        let (edge, plain) = (mint(pki::Lets::WorkerIngress), mint(pki::Lets::Worker));
        let shared = shared_of("join-ingress", cluster, &[]).await;
        let peer = Peer {
            comparison: None,
            addr: "127.0.0.1:2".parse().unwrap(),
            subject: None,
        };
        let join = |token: &str, name: &str, view: bool, ingress: bool| {
            let request = JoinRequest {
                format: Some(kith_store::FORMAT),
                token: token.into(),
                name: name.into(),
                port: 7000,
                mesh: None,
                view,
                ingress,
                code: None,
            };
            join(State(shared.clone()), ConnectInfo(peer.clone()), Json(request))
        };
        let refusal = |said: Result<Json<Joined>, Refusal>| {
            let (status, Json(said)) = said.err().expect("refused");
            assert_eq!(status, StatusCode::CONFLICT);
            said["error"].as_str().unwrap().to_string()
        };
        // An ingress joiner with a token that does not say ingress, and the other way round.
        let said = refusal(join(&plain, "w", true, true).await);
        assert!(said.contains("kith node token --worker --ingress"), "{said}");
        let said = refusal(join(&edge, "w", true, false).await);
        assert!(said.contains("join it with --ingress"), "{said}");
        // A kithd from before views cannot run from one.
        let said = refusal(join(&edge, "w", false, true).await);
        assert!(said.contains("update it"), "{said}");
        let cluster = shared.cluster.as_ref().unwrap();
        assert!(cluster.tokens.good(&edge, false).is_some() && cluster.tokens.good(&plain, false).is_some());

        let joined = join(&edge, "edge", true, true)
            .await
            .map_err(|(_, Json(said))| said)
            .unwrap();
        assert_eq!(joined.0.view.as_ref().map(|(name, _)| name.as_str()), Some("a"));
        let edge = shared.store.lock().unwrap().store.get("Node/edge").cloned().unwrap();
        assert_eq!(
            (&edge.spec["trust"], &edge.spec["ingress"]),
            (&"worker".into(), &true.into())
        );
        assert_eq!(edge.status.as_ref().unwrap()["view"], true);
        // A worker without it: no `ingress` on its Node.
        let _ = join(&plain, "w", true, false)
            .await
            .map_err(|(_, Json(said))| said)
            .unwrap();
        let store = shared.store.lock().unwrap();
        assert!(store.store.get("Node/w").unwrap().spec.get("ingress").is_none());
    }

    /// Only our certificate check's refusal ends a join's asking; a handshake cut short (an alert)
    /// or a node not up yet is asked again.
    #[test]
    fn only_a_refused_certificate_is_not_asked_again() {
        use std::io::{Error, ErrorKind};
        // (As hyper-rustls hands it on: an io::Error around an io::Error around the TLS error.)
        let wrapped = |tls: rustls::Error| Error::other(Error::new(ErrorKind::InvalidData, tls));
        assert!(refused_tls(&wrapped(rustls::Error::General(
            "node a was called".into()
        ))));
        assert!(refused_tls(&wrapped(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))));
        assert!(!refused_tls(&wrapped(rustls::Error::AlertReceived(
            rustls::AlertDescription::HandshakeFailure
        ))));
        assert!(!refused_tls(&Error::from(ErrorKind::ConnectionRefused)));
    }

    /// (T-1649) A machine that shows its code gives up on a node that is gone, once its token is over too.
    #[tokio::test]
    async fn join_that_waits_for_its_code_gives_up_on_a_node_that_is_gone() {
        let ca = pki::Ca::create().unwrap();
        let a = node(&ca, "a");
        let token = pki::Tokens::default()
            .mint(&a.ca, Some(&a), pki::Lets::Control)
            .unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let home = tcp.local_addr().unwrap().to_string();
        let asked = Arc::new(AtomicUsize::new(0));
        let (cert, count) = (a.ca.clone(), asked.clone());
        // (It says once that it waits, and from then on every connection to it breaks.)
        let app = Router::new().route("/v1/ca", get(move || async move { cert })).route(
            "/v1/join",
            post(move || async move {
                if count.fetch_add(1, Ordering::SeqCst) > 0 {
                    std::panic::resume_unwind(Box::new("gone"));
                }
                (NOT_YET, Json(serde_json::json!({ "error": "it waits" })))
            }),
        );
        let listener = listen(tcp, pki::server_config(&a).unwrap()).unwrap();
        let app = app.into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let joining = request_join(&home, &token, "left-alone", 7000, None, false);
        let said = tokio::time::timeout(WAITS * 5, joining)
            .await
            .expect("it asks for ever");
        let why = said.err().expect("no node answered");
        assert!(why.contains("its token is over by now"), "{why}");
        assert!(asked.load(Ordering::SeqCst) > 2, "it did not wait at all");
    }

    /// (T-1649) A token that crossed the network in the clear lets in the machine alone whose code was said, and
    /// not who read the token there and asked first.
    #[tokio::test]
    async fn join_with_a_token_from_the_network_waits_for_the_code_on_the_console() {
        let ca = pki::Ca::create().unwrap();
        let a = node(&ca, "a");
        let cluster = Cluster::new(a.clone(), Some(ca)).unwrap();
        let mint = || {
            cluster
                .tokens
                .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Control)
                .unwrap()
        };
        let (token, other) = (mint(), mint());
        let mac = "52:54:00:12:34:56";
        cluster.tokens.hold(&token, mac);
        let shared = shared_of("join-held", cluster, &[]).await;
        let home = serving(shared.clone(), &a).await;
        // The machine, and a host that read the same token on the wire, each with a code of its own.
        let machine = tokio::spawn({
            let (home, token) = (home.clone(), token.clone());
            async move { request_join(&home, &token, "machine", 7000, None, false).await }
        });
        let thief = tokio::spawn({
            let (home, token) = (home.clone(), token.clone());
            async move { request_join(&home, &token, "thief", 7000, None, false).await }
        });
        let tokens = &shared.cluster.as_ref().unwrap().tokens;
        for _ in 0..100 {
            if tokens.waited_for()[0].asked.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(tokens.waited_for()[0].asked.len(), 2, "both asked");
        // A name that would write a line of its own on the admin's terminal is refused, and not kept.
        let forged = JoinRequest {
            format: Some(kith_store::FORMAT),
            token: token.clone(),
            name: "x\n  52:54:00:12:34:56  joins once you say: --approve".into(),
            port: 7000,
            mesh: None,
            view: true,
            ingress: false,
            code: Some("22222222".into()),
        };
        let from = Peer {
            comparison: None,
            addr: "127.0.0.1:9".parse().unwrap(),
            subject: None,
        };
        let refused = join(State(shared.clone()), ConnectInfo(from), Json(forged)).await;
        assert_eq!(refused.err().unwrap().0, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(tokens.waited_for()[0].asked.len(), 2, "a forged name was kept");
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let has = |name: &str| shared.store.lock().unwrap().store.get(&node_key(name)).is_some();
        assert!(!machine.is_finished() && !thief.is_finished() && !has("machine") && !has("thief"));
        // Another code lets neither in. (The machine's is on its console alone: read here where it is shown.)
        tokens.say(mac, "22222222").unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!has("machine") && !has("thief"));
        // (Shown once the machine has read that it is to wait, which is after it was counted as one that asked.)
        let shown = || {
            let all = SHOWN.lock().unwrap();
            let of = all.iter().find(|(name, _)| name == "machine");
            of.map(|(_, code)| code.clone())
        };
        for _ in 0..200 {
            if shown().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let code = shown().expect("the machine's code on its console");
        tokens.say(mac, &code).unwrap();
        let joined = tokio::time::timeout(Duration::from_secs(20), machine)
            .await
            .unwrap()
            .unwrap();
        assert!(joined.is_ok_and(|joined| pki::print_of(&joined.cert).is_ok()) && has("machine"));
        // The token was good once: the other is told so, and is no node.
        let refused = tokio::time::timeout(Duration::from_secs(20), thief)
            .await
            .unwrap()
            .unwrap();
        assert!(refused.is_err_and(|why| why.contains("did not let this node join")) && !has("thief"));
        // A token nobody held back needs no code, as ever.
        assert!(request_join(&home, &other, "plain", 7000, None, false).await.is_ok());
    }

    /// A join token names the node that made it, and a joiner talks to that node alone: another node
    /// of the CA that answers at the --join address is refused in the handshake and asked nothing
    /// (not even for the CA), and the error says who was called and who answered. A token from
    /// before, which names no node, is still taken; what is sent is the token in its old form.
    #[tokio::test]
    async fn join_pinned_to_the_node_that_made_the_token() {
        let ca = pki::Ca::create().unwrap();
        let (a, x) = (node(&ca, "a"), node(&ca, "x"));
        let cluster = Cluster::new(a.clone(), Some(ca)).unwrap();
        let token = cluster
            .tokens
            .mint(&cluster.me.ca, Some(&cluster.me), pki::Lets::Control)
            .unwrap();
        let (secret, of_ca, maker) = pki::token_parts(&token).unwrap();
        let print = pki::print_of(&a.cert).unwrap();
        assert_eq!(maker, Some(("a", print.as_str())));
        let old_form = format!("kith1.{secret}.{of_ca}");
        let shared = shared_of("join-pinned", cluster, &[]).await;
        let home = serving(shared.clone(), &a).await;
        let (taken, to_x) = answering_as(&x).await;

        // (Refused at once: a refused certificate is not asked again for a minute.)
        let started = std::time::Instant::now();
        let said = request_join(&taken, &token, "joiner", 7000, None, false)
            .await
            .err()
            .unwrap();
        assert!(
            said.contains("node a was called, and a certificate naming x answered"),
            "{said}"
        );
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
        assert_eq!(
            to_x.load(Ordering::SeqCst),
            0,
            "the node in the middle was asked something"
        );

        // Nor one outside the CA that names itself after the maker.
        let (posing, to_posing) = answering_as(&node(&pki::Ca::create().unwrap(), "a")).await;
        let said = request_join(&posing, &token, "joiner", 7000, None, false)
            .await
            .err()
            .unwrap();
        assert!(
            said.contains("node a was called, and a certificate naming a answered, with another key"),
            "{said}"
        );
        assert_eq!(to_posing.load(Ordering::SeqCst), 0, "the impostor was asked something");

        // What is sent is the token as an admitting side from before reads one (`kith1.SECRET.CA`).
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_side = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&a).unwrap()).unwrap();
        let (ca_pem, sent) = (a.ca.clone(), Arc::new(std::sync::Mutex::new(String::new())));
        let kept = sent.clone();
        let keep = move |Json(body): Json<serde_json::Value>| {
            *kept.lock().unwrap() = body["token"].as_str().unwrap_or_default().to_string();
            std::future::ready(StatusCode::FORBIDDEN)
        };
        let app = Router::new()
            .route("/v1/ca", get(move || std::future::ready(ca_pem)))
            .route("/v1/join", post(keep));
        tokio::spawn(async move { drop(axum::serve(listener, app.into_make_service()).await) });
        assert!(
            request_join(&old_side, &token, "joiner", 7000, None, false)
                .await
                .is_err()
        );
        assert_eq!(*sent.lock().unwrap(), old_form);

        // At its maker the token is taken (nothing of it reached anyone else).
        let joined = request_join(&home, &token, "joiner", 7000, None, false).await.unwrap();
        assert!(joined.ca == a.ca && shared.store.lock().unwrap().store.get("Node/joiner").is_some());
        // A token from before names no node, and is still taken.
        let cluster = shared.cluster.as_ref().unwrap();
        let old = cluster.tokens.mint(&cluster.me.ca, None, pki::Lets::Control).unwrap();
        assert_eq!(pki::token_parts(&old).unwrap().2, None);
        assert!(request_join(&home, &old, "other", 7000, None, false).await.is_ok());
    }

    /// Serves `node_router(shared)` on a loopback port, as the node `me`: the address.
    async fn serving(shared: Arc<Shared>, me: &Identity) -> String {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(me).unwrap()).unwrap();
        let app = node_router(shared).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        address
    }

    /// A malformed body distinguishes reaching the decoder (422) from being refused
    /// before Raft can receive even the first snapshot chunk.
    #[tokio::test]
    async fn snapshot_format_checked_before_reading_a_chunk() {
        let ca = pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "a"), node(&ca, "b"));
        let shared = shared_with("snapshot-format", b.clone(), &[at("a", "", None)]).await;
        let home = serving(shared, &b).await;
        let slot = crate::os::test_slot::hold();
        slot.set(false, false);
        let client = client_for(&a.ca, Some(pki::Live::new(&a).unwrap()), None).unwrap();
        let current = kith_store::FORMAT.to_string();
        let future = (kith_store::FORMAT + 1).to_string();
        for (formats, expected) in [
            (vec![future.as_str()], 409),
            (vec!["0"], 400),
            (vec!["not-a-number"], 400),
            (vec!["+1"], 400),
            (vec!["4294967296"], 400),
            (vec!["1", &future], 400),
            (vec![], 422),
            (vec!["1"], 422),
            (vec![current.as_str()], 422),
        ] {
            let mut request = client.post(format!("https://{home}/v1/raft/snapshot"));
            for &format in &formats {
                request = request.header("x-kith-snapshot-format", format);
            }
            let answer = request.json(&serde_json::json!({})).send().await.unwrap();
            assert_eq!(answer.status().as_u16(), expected, "{formats:?}");
            assert_eq!(answer.headers()[crate::raft::READS], current);
        }
        // This binary understands format 2, but the trial slot must leave
        // the existing format-1 store readable if the machine rolls back.
        slot.set(true, false);
        let answer = client
            .post(format!("https://{home}/v1/raft/snapshot"))
            .header("x-kith-snapshot-format", "2")
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status().as_u16(), 409);
        assert_eq!(answer.headers()[crate::raft::READS], "1");
    }

    #[tokio::test]
    async fn activity_route_for_an_identity() {
        use kith_store::openraft::BasicNode;
        let ca = pki::Ca::create().unwrap();
        let me = node(&ca, "a");
        let shared = shared_with("seat-activity", me.clone(), &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .initialize(std::collections::BTreeMap::from([(id, BasicNode::new(""))]))
            .await
            .unwrap();
        shared
            .raft
            .wait(Some(Duration::from_secs(20)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let source = "
apiVersion: kith.dev/v1
kind: Seat
metadata: { name: desk }
spec: { node: a, devices: [] }
---
apiVersion: kith.dev/v1
kind: Role
metadata: { name: session }
spec: { rules: [{ kinds: [Seat], verbs: [apply] }] }
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: { name: session }
spec: { role: session, subjects: [alice] }
";
        let mut resources: Vec<_> = kith_api::Resource::from_source(source)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        let mut person = |name: &str| {
            let (cert, key, public) = ca.issue_user(name).unwrap();
            let spec = serde_json::json!({"publicKey":public});
            let text = format!("apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {{name: {name}}}\nspec: {spec}\n");
            resources.push(kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap());
            Identity {
                name: name.into(),
                ca: ca.cert.clone(),
                cert,
                key,
            }
        };
        let (alice, bob) = (person("alice"), person("bob"));
        shared.submit(Command::Apply { resources, at: 1 }).await.unwrap();
        let address = serving(shared.clone(), &me).await;
        let endpoint = format!("https://{address}/v1/seats/desk/activity");
        let (status, _) = call_as(&alice, |client| client.post(format!("{endpoint}?state=fullscreen"))).await;
        assert_eq!(status, 200);
        assert_eq!(
            call_as(&bob, |client| client.post(format!("{endpoint}?state=idle")))
                .await
                .0,
            403
        );
        let state = shared.store.lock().unwrap();
        assert_eq!(
            state.store.get("Seat/desk").unwrap().status.as_ref().unwrap()["activity"],
            "fullscreen"
        );
    }

    /// A call to `address` as `who`: its status, and what it said.
    async fn call_as(
        who: &Identity,
        request: impl FnOnce(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> (u16, String) {
        let client = client_for(&who.ca, Some(pki::Live::new(who).unwrap()), None).unwrap();
        let answer = request(&client).send().await.unwrap();
        (answer.status().as_u16(), answer.text().await.unwrap())
    }

    /// Serves, on a loopback port, as the voter `me`: `/v1/raft/stands` says what `words` has for
    /// the name asked, or `otherwise`, and is counted. `words` None is a build that has no such
    /// route (404 to all).
    async fn voter_saying(
        me: &Identity,
        words: Option<&'static [(&'static str, &'static str)]>,
        otherwise: &'static str,
    ) -> (String, Arc<AtomicUsize>) {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(me).unwrap()).unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        let app = match words {
            None => Router::new(),
            Some(words) => Router::new().route(
                "/v1/raft/stands",
                get(
                    move |axum::extract::Query(query): axum::extract::Query<HashMap<String, String>>| {
                        counted.fetch_add(1, Ordering::SeqCst);
                        let name = query.get("name").map(String::as_str);
                        let word = words.iter().find(|(of, _)| Some(*of) == name);
                        std::future::ready(Json(word.map_or(otherwise, |(_, word)| *word)))
                    },
                ),
            ),
        };
        tokio::spawn(async move { drop(axum::serve(listener, app.into_make_service()).await) });
        (address, asked)
    }

    use std::collections::HashMap;

    /// A node that was away is sent Raft's messages by nodes it has not heard of. It takes them
    /// once a voter it last knew says the node stands, and refuses them (403, and Raft never sees
    /// them) when one says it does not, or none says either: asked once per sender, the answer kept.
    #[tokio::test]
    async fn vouched_lets_in_a_joiner_and_not_a_deleted_node() {
        use kith_store::openraft::raft::VoteRequest;
        use kith_store::openraft::{BasicNode, Vote};
        let ca = pki::Ca::create().unwrap();
        let born = |name: &str| {
            let (cert, key) = ca.issue_born(name, 50).unwrap();
            Identity {
                name: name.into(),
                ca: ca.cert.clone(),
                cert,
                key,
            }
        };
        let (gamma, alpha, beta) = (node(&ca, "gamma"), node(&ca, "alpha"), node(&ca, "beta"));
        // alpha has heard of d and f, knows x was deleted, and has not caught up to n; beta is of a
        // build that has no such question, and carol does not answer.
        let words: &'static [_] = &[("d", "yes"), ("e", "yes"), ("f", "yes"), ("n", "not yet")];
        let (to_alpha, asked) = voter_saying(&alpha, Some(words), "no").await;
        let (to_beta, _) = voter_saying(&beta, None, "").await;
        let shared = shared_with("vouched", gamma.clone(), &[]).await;
        let id = kith_store::node_id;
        let members = std::collections::BTreeMap::from([
            (id("gamma"), BasicNode::new("")),
            (id("alpha"), BasicNode::new(&to_alpha)),
            (id("beta"), BasicNode::new(&to_beta)),
            (id("carol"), BasicNode::new("127.0.0.1:1")),
        ]);
        shared.raft.initialize(members).await.unwrap();
        let address = serving_late(shared.clone(), &gamma).await;
        let send = |who: Identity, what: &'static str| {
            let address = address.clone();
            async move {
                let vote = VoteRequest::new(Vote::new(1000, id(&who.name)), None);
                let body = if what == "vote" {
                    serde_json::to_value(vote).unwrap()
                } else {
                    serde_json::json!({})
                };
                call_as(&who, |client| {
                    client.post(format!("https://{address}/v1/raft/{what}")).json(&body)
                })
                .await
            }
        };
        let asked_now = || asked.load(Ordering::SeqCst);

        // A voter it knew says x is gone: refused, as evicted, and Raft never sees it (a body
        // that is not Raft's would be refused by Raft's own handler with another status).
        let (x, d) = (born("x"), born("d"));
        let (status, said) = send(x.clone(), "vote").await;
        assert!(status == 403 && said.contains(EVICTED), "{status} {said}");
        assert_eq!(asked_now(), 1);
        for what in ["append", "snapshot", "vote"] {
            let (status, said) = send(x.clone(), what).await;
            assert!(status == 403 && said.contains(EVICTED), "{what}: {status} {said}");
        }
        assert_eq!(asked_now(), 1, "the answer was not kept");

        // A joiner that leads by now: let in, after one asking however many messages it sends.
        let sent: Vec<_> = (0..5).map(|_| send(d.clone(), "vote")).collect();
        for (status, said) in futures_util::future::join_all(sent).await {
            assert_eq!(status, 200, "{said}");
        }
        assert_eq!(asked_now(), 2);

        // The same of both once their certificates have ended: a leader that nobody is left to make a new one
        // for has to be followed, and the voters' word on a deleted node is as good. Nothing else is its to ask.
        let now = kith_api::store::now();
        let ended = |who: &Identity| made(&ca, who, Some(50), now - 40 * 24 * 3600, pki::NODE_LIFE);
        assert_eq!(send(ended(&d), "vote").await.0, 200);
        let (status, said) = send(ended(&x), "vote").await;
        assert!(status == 403 && said.contains(EVICTED), "{status} {said}");
        assert_eq!(asked_now(), 2, "asked again of the same node and key");
        let (status, said) = send(ended(&d), "stands").await;
        assert!(status == 401 && said.contains(TOO_LATE), "{status} {said}");

        // "Not yet", no such route, and no answer are no word: refused.
        let (status, said) = send(born("n"), "append").await;
        assert!(status == 403 && said.contains(EVICTED), "{status} {said}");
        assert_eq!(asked_now(), 3);

        // The answers kept are for 16 senders: then one that would be let in is not even asked.
        for n in 0..13 {
            let (status, _) = send(born(&format!("s{n}")), "append").await;
            assert_eq!(status, 403);
        }
        assert_eq!(asked_now(), 16);
        let (status, _) = send(born("f"), "vote").await;
        assert_eq!((status, asked_now()), (403, 16));
    }

    /// What the handshake refuses ([`revoked`]): a node whose Node is gone or names another key,
    /// an Identity whose `publicKey` is another now; and not what this node cannot tell (a node it
    /// has not caught up to, an Identity it has not heard of) nor what stands.
    #[tokio::test]
    async fn revoked_is_what_the_store_shows_gone_or_replaced() {
        let ca = pki::Ca::create().unwrap();
        let (alpha, beta, rejoined) = (node(&ca, "alpha"), node(&ca, "beta"), node(&ca, "beta"));
        let print = |who: &Identity| Some(pki::print_of(&who.cert).unwrap());
        let nodes = [
            at("alpha", "127.0.0.1:1", print(&alpha)),
            at("beta", "127.0.0.1:2", print(&rejoined)),
        ];
        let shared = shared_with("revoked", alpha.clone(), &nodes).await;
        use rustls::pki_types::pem::PemObject;
        let cert = |pem: &str| rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        // alpha stands; beta joined again with another key, so the first is replaced.
        assert!(!revoked(&shared, &cert(&alpha.cert)));
        assert!(!revoked(&shared, &cert(&rejoined.cert)));
        assert!(revoked(&shared, &cert(&beta.cert)));
        // A node with no Node: deleted, but one born past what this node has applied is not
        // known to be (it may be a joiner this node has not heard of yet).
        let gone = ca.issue("gone").unwrap().0;
        assert!(revoked(&shared, &cert(&gone)));
        let joiner = ca.issue_born("joiner", 1_000_000).unwrap().0;
        assert!(!revoked(&shared, &cert(&joiner)));
        // An Identity: not heard of, standing, then given another key.
        let (alice, _, key) = ca.issue_user("alice").unwrap();
        assert!(!revoked(&shared, &cert(&alice)));
        let identity = |key: &str| {
            let spec = serde_json::json!({ "publicKey": key });
            let text = format!("apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {{name: alice}}\nspec: {spec}\n");
            kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap()
        };
        shared.store.lock().unwrap().store.apply(identity(&key)).unwrap();
        assert!(!revoked(&shared, &cert(&alice)));
        let other = ca.issue_user("alice").unwrap().2;
        shared.store.lock().unwrap().store.apply(identity(&other)).unwrap();
        assert!(revoked(&shared, &cert(&alice)));
        // A Workload's pod certificate is checked per request, not here.
        let public = rcgen::PublicKeyData::subject_public_key_info(&rcgen::KeyPair::generate().unwrap());
        let now = kith_api::store::now();
        let pod = ca
            .issue_workload("gateway", ("web", "proxy"), "alpha", &public, now)
            .unwrap();
        assert!(!revoked(&shared, &cert(&pod)));
    }

    /// The forge route (a leader that appends what it was not asked for, forge.rs) is in a build
    /// with the cargo feature `forge` and in no other: a release has no `/v1/forge`, for an
    /// Identity or a node, and says no more of it than of any path it has not.
    #[tokio::test]
    async fn forge_is_in_no_release_build() {
        let forge = cfg!(feature = "forge");
        assert_eq!(crate::access::for_identities("/v1/forge"), forge);
        let ca = pki::Ca::create().unwrap();
        let alpha = node(&ca, "alpha");
        let shared = shared_with("forge-route", alpha.clone(), &[at("alpha", "127.0.0.1:1", None)]).await;
        let address = serving(shared, &alpha).await;
        let (status, said) = call_as(&alpha, |client| {
            client.post(format!("https://{address}/v1/forge")).json(&"Mark")
        })
        .await;
        // (Not found, as any path it has not; with the feature, the route is there: a node's
        // call does not pass for the admin's.)
        assert_eq!(status == 404, !forge, "{status} {said}");
        let (status, said) = call_as(&alpha, |client| {
            client.post(format!("https://{address}/v1/nope")).json(&"Mark")
        })
        .await;
        assert_eq!(status, 404, "{said}");
    }

    /// With the feature, the forge route appends what it is given to the log as the leader's own
    /// write, and says whether applying it here took: a Signed entry no node can check is not.
    #[cfg(feature = "forge")]
    #[tokio::test]
    async fn forge_appends_and_says_what_applying_it_came_to() {
        use axum::extract::State;
        let ca = pki::Ca::create().unwrap();
        let alpha = node(&ca, "alpha");
        let shared = shared_with("forge-append", alpha.clone(), &[]).await;
        let id = kith_store::node_id;
        let alone = kith_store::openraft::BasicNode::new("127.0.0.1:1");
        let members = std::collections::BTreeMap::from([(id("alpha"), alone)]);
        shared.raft.initialize(members).await.unwrap();
        let send = |entry: kith_store::Command| {
            let shared = shared.clone();
            async move {
                let sent = crate::forge::append(
                    State(shared),
                    axum::Extension(crate::access::Caller::Admin),
                    Json(entry),
                );
                sent.await.map(|Json(said)| said)
            }
        };
        let forged = kith_store::Command::Signed {
            proposed_at: None,
            header: "v1; who=local socket; target=*; expires=1; nonce=00; sig=AA==".into(),
            method: "POST".into(),
            path: "/v1/apply".into(),
            body: String::new(),
            command: Box::new(kith_store::Command::Mark),
        };
        // (A one-voter cluster elects itself: asked until it leads.)
        let mut said = None;
        for _ in 0..100 {
            match send(forged.clone()).await {
                Ok(answer) => {
                    said = Some(answer);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        let said = said.expect("the node led within ten seconds");
        assert_eq!(said["applied"], false, "{said}");
        assert!(said["error"].as_str().unwrap().contains("signed entry"), "{said}");
        let said = send(kith_store::Command::Mark).await.ok().expect("a leader appends");
        assert_eq!(said["applied"], true, "{said}");
    }

    /// A Raft answer to a member on trial carries the store's format it reads, as READS; off trial
    /// it carries this build's (the store's no-lock path is in raft's reads_header test).
    #[tokio::test]
    async fn reads_header_on_trial_over_the_wire() {
        let ca = pki::Ca::create().unwrap();
        let (alpha, d) = (node(&ca, "alpha"), node(&ca, "d"));
        let print_d = pki::print_of(&d.cert).unwrap();
        let nodes = [
            at("alpha", "127.0.0.1:1", None),
            at("d", "127.0.0.1:1", Some(print_d.clone())),
        ];
        let shared = shared_with("reads-header-wire", alpha.clone(), &nodes).await;
        let format = kith_store::format_of(&shared.store.lock().unwrap().store);
        let address = serving(shared, &alpha).await;
        let url = format!("https://{address}/v1/raft/vote");
        let client = client_for(&d.ca, Some(pki::Live::new(&d).unwrap()), None).unwrap();
        let read_header = || async {
            let answer = client.post(&url).json(&serde_json::json!({})).send().await.unwrap();
            answer
                .headers()
                .get(crate::raft::READS)
                .map(|v| v.to_str().unwrap().to_string())
        };
        let held = crate::os::test_slot::hold();
        held.set(true, false);
        assert_eq!(
            read_header().await,
            Some(format.to_string()),
            "on trial: the store's format"
        );
        held.set(true, true);
        assert_eq!(
            read_header().await,
            Some(kith_store::FORMAT.to_string()),
            "good: this build's"
        );
    }

    /// `/v1/raft/stands` says yes, no or not yet of a name and key, to a node of this cluster only.
    #[tokio::test]
    async fn stands_route_answers_only_a_node_that_stands() {
        let ca = pki::Ca::create().unwrap();
        let (alpha, d, x) = (node(&ca, "alpha"), node(&ca, "d"), node(&ca, "x"));
        let (print_d, print_x) = (pki::print_of(&d.cert).unwrap(), pki::print_of(&x.cert).unwrap());
        let nodes = [
            at("alpha", "127.0.0.1:1", None),
            at("d", "127.0.0.1:1", Some(print_d.clone())),
        ];
        let shared = shared_with("stands-route", alpha.clone(), &nodes).await;
        let address = serving(shared, &alpha).await;
        let ask = |who: &Identity, query: String| {
            let url = format!("https://{address}/v1/raft/stands?{query}");
            let who = who.clone();
            async move { call_as(&who, |client| client.get(url)).await }
        };
        for (query, word) in [
            (format!("name=d&key={print_d}"), "yes"),
            (format!("name=d&key={print_x}"), "no"),
            // Born after what this node has: it cannot know yet.
            (format!("name=x&key={print_x}&born=1000"), "not yet"),
            (format!("name=x&key={print_x}&born=0"), "no"),
            // No index, and this node has heard of itself: it would know.
            (format!("name=x&key={print_x}"), "no"),
        ] {
            assert_eq!(ask(&d, query.clone()).await, (200, format!("\"{word}\"")), "{query}");
        }
        // A node whose Node is not there (deleted), and an Identity: refused.
        let (status, said) = ask(&x, format!("name=d&key={print_d}")).await;
        assert!(status == 401 && said.contains(EVICTED), "{status} {said}");
        let (cert, key, _) = ca.issue_user("carol").unwrap();
        let carol = Identity {
            name: "carol".into(),
            ca: ca.cert.clone(),
            cert,
            key,
        };
        assert_eq!(ask(&carol, format!("name=d&key={print_d}")).await.0, 403);
    }

    fn above_tests(text: &str) -> &str {
        // A test-only helper can sit between two production functions.
        for (offset, attr) in text.match_indices("#[cfg(test)]") {
            if !text[..offset].rsplit('\n').next().unwrap().trim().is_empty() {
                continue;
            }
            let item = text[offset + attr.len()..].trim_start();
            if item.starts_with("mod ") || item.starts_with("pub(crate) mod ") || item.starts_with("pub mod ") {
                return &text[..offset];
            }
        }
        text
    }

    #[test]
    fn above_tests_keeps_a_test_only_item_above_the_module() {
        let code = "// #[cfg(test)] mod in a comment\nfn first() {}\n#[cfg(test)]\nfn helper() {}\nfn second() {}\n";
        assert_eq!(above_tests(code), code);
        for module in ["mod tests {}", "pub(crate) mod pinned_peer {}", "pub mod fixture;"] {
            assert_eq!(above_tests(&format!("{code}#[cfg(test)]\n{module}\n")), code);
        }
    }

    fn sources(dir: &std::path::Path, into: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            // (Nor does a file of tests do anything: `crypt/tests.rs`, and those under `crypt/tests`.)
            if path.file_stem().is_some_and(|name| name == "tests") {
            } else if path.is_dir() {
                sources(&path, into);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                // What a file does is above its first test module.
                let code = above_tests(&text).to_string();
                let name = path.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap();
                into.push((name.display().to_string().replace('\\', "/"), code));
            }
        }
    }

    /// [`serving`], where every node's certificate that is out of its time gets through the handshake: what is
    /// asked of each request ([`late`]) is all there is.
    async fn serving_late(shared: Arc<Shared>, me: &Identity) -> String {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let anyone: pki::Revoked = Arc::new(|_| true);
        let config = pki::served_late(&me.ca, pki::Live::new(me).unwrap(), None, Some(anyone)).unwrap();
        let app = node_router(shared).into_make_service_with_connect_info::<Peer>();
        let listener = listen(tcp, config).unwrap();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        address
    }

    /// `me` with a certificate `ca` made at `at`, to last `life`.
    fn made(ca: &pki::Ca, me: &Identity, born: Option<u64>, at: u64, life: Duration) -> Identity {
        use rustls::pki_types::pem::PemObject;
        let der = rustls::pki_types::CertificateDer::from_pem_slice(me.cert.as_bytes()).unwrap();
        let Some(pki::Subject::Node(name, key, _)) = pki::subject_of(&der) else {
            panic!("a node's certificate");
        };
        Identity {
            cert: ca.renew_node(&name, born, &key, at, life).unwrap(),
            ..me.clone()
        }
    }

    /// (T-0731) A certificate that ends in years and was made three weeks ago is worth what an ended one is: a
    /// node that cannot know whether its node was deleted answers it only what brings nodes back together. An
    /// ended one is held to the very key its Node names. And a worker with a view is current by that alone.
    #[tokio::test]
    async fn late_an_old_one_counts_as_ended_and_an_ended_one_needs_its_key() {
        let ca = pki::Ca::create().unwrap();
        let [me, b, unnamed, other] = ["late-a", "late-b", "late-n", "late-o"].map(|name| node(&ca, name));
        let print = |who: &Identity| Some(pki::print_of(&who.cert).unwrap());
        let nodes = [
            at("late-a", "", print(&me)),
            at("late-b", "", print(&b)),
            at("late-n", "", None),
            at("late-o", "", print(&b)),
        ];
        let shared = shared_with("late-old", me.clone(), &nodes).await;
        let address = serving_late(shared.clone(), &me).await;
        let ask = async |who: &Identity, path: &str| {
            let (status, said) = call_as(who, |client| client.get(format!("https://{address}{path}"))).await;
            let why = [(401, TOO_LATE), (503, NOT_NOW)].map(|(no, why)| status == no && said.contains(why));
            assert!(status == 200 || why.contains(&true), "{path}: {status} {said}");
            status
        };
        let (now, day) = (kith_api::store::now(), 24 * 3600);
        let old = |who: &Identity| made(&ca, who, None, now - 20 * day, pki::FIRST_LIFE);
        let ended = |who: &Identity| made(&ca, who, None, now - 20 * day, pki::NODE_LIFE);
        let (clock, metrics) = ("/v1/clock", "/v1/node-metrics");
        assert!(!current_itself(&shared));
        assert_eq!(
            (ask(&b, clock).await, ask(&b, metrics).await),
            (200, 200),
            "in its time"
        );
        assert_eq!((ask(&old(&b), clock).await, ask(&old(&b), metrics).await), (200, 503));
        assert_eq!(
            (ask(&ended(&b), clock).await, ask(&ended(&b), metrics).await),
            (200, 503)
        );
        // A Node that names no key: as before for one that has years left, not for an ended one.
        assert_eq!(
            (ask(&old(&unnamed), clock).await, ask(&ended(&unnamed), clock).await),
            (200, 401)
        );
        // One that names another key.
        assert_eq!(
            (ask(&ended(&other), clock).await, ask(&old(&other), clock).await),
            (401, 401)
        );

        // A worker: once the control node it has its view from sent a line of it, and until it is silent.
        shared.view.send_replace(Some(1));
        assert_eq!(ask(&ended(&b), metrics).await, 503, "no line of a view was sent");
        let heard = |ago| *shared.view_heard.lock().unwrap() = Some(std::time::Instant::now() - ago);
        heard(Duration::ZERO);
        assert_eq!(ask(&ended(&b), metrics).await, 200);
        heard(Duration::from_secs(60));
        assert_eq!(ask(&ended(&b), metrics).await, 503, "its view is a minute old");
    }

    /// (T-0731) A connection ends with the certificate it began with, a stream on it too: the node calls again
    /// with its next one. One that began out of its time ends after as many days ([`LATE_LINK`]; some seconds here).
    #[tokio::test]
    async fn late_a_stream_ends_with_the_certificate_and_a_late_one_after_as_long() {
        use futures_util::StreamExt;
        let ca = pki::Ca::create().unwrap();
        let (me, b) = (node(&ca, "link-a"), node(&ca, "link-b"));
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", tcp.local_addr().unwrap());
        let anyone: pki::Revoked = Arc::new(|_| true);
        let config = pki::served_late(&me.ca, pki::Live::new(&me).unwrap(), None, Some(anyone)).unwrap();
        let link = Duration::from_secs(4);
        let listener = listen_pools(tcp, config, Pools::new(None), None, link).unwrap();
        // (A word at once, and then no end.)
        let word =
            || futures_util::stream::iter([Ok::<_, std::io::Error>("on")]).chain(futures_util::stream::pending());
        let app = Router::new().route("/", get(move || async move { axum::body::Body::from_stream(word()) }));
        let app = app.into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });

        let now = kith_api::store::now();
        let day = 24 * 3600;
        let lasting = [
            ("in its time", made(&ca, &b, None, now, pki::NODE_LIFE), false),
            // Ten years, and as old as one may be in a few seconds.
            (
                "of an age",
                made(&ca, &b, None, now + 3600 + 5 - 16 * day, pki::FIRST_LIFE),
                true,
            ),
            (
                "ends in seconds",
                made(&ca, &b, None, now, Duration::from_secs(5)),
                true,
            ),
            ("ended", made(&ca, &b, None, now - 20 * day, pki::NODE_LIFE), true),
            (
                "of ten years, old",
                made(&ca, &b, None, now - 20 * day, pki::FIRST_LIFE),
                true,
            ),
        ];
        let streams = lasting.iter().map(|(what, who, ends)| {
            let client = client_for(&who.ca, Some(pki::Live::new(who).unwrap()), None).unwrap();
            let sent = client.get(&url).send();
            async move {
                let mut body = sent.await.unwrap().bytes_stream();
                assert_eq!(body.next().await.unwrap().unwrap(), "on", "{what}");
                let over = tokio::time::timeout(Duration::from_secs(12), body.next()).await;
                assert_eq!(matches!(over, Ok(None | Some(Err(_)))), *ends, "{what}");
            }
        });
        futures_util::future::join_all(streams).await;
    }

    /// The two halves of a stream are held by two tasks (a forwarded port): the one that waits for what never
    /// comes is told of the end too, though the other asked last.
    #[tokio::test]
    async fn late_a_reader_that_waits_ends_with_the_certificate_though_the_writer_asked_last() {
        use axum::serve::Listener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ca = pki::Ca::create().unwrap();
        let (me, b) = (node(&ca, "half-a"), node(&ca, "half-b"));
        let b = made(&ca, &b, None, kith_api::store::now(), Duration::from_secs(5));
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", tcp.local_addr().unwrap());
        let mut listener = listen(tcp, pki::server_config(&me).unwrap()).unwrap();
        let client = client_for(&b.ca, Some(pki::Live::new(&b).unwrap()), None).unwrap();
        let asks = tokio::spawn(async move { client.get(url).send().await });
        let (connection, _) = listener.accept().await;
        let (mut reads, mut writes) = tokio::io::split(connection);
        let reader = tokio::spawn(async move {
            let mut buffer = [0; 1024];
            while reads.read(&mut buffer).await? > 0 {}
            Ok::<_, std::io::Error>(())
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        // (An answer that never ends, so the other side hangs up on nothing.)
        let begun = b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc";
        writes.write_all(begun).await.unwrap();
        writes.flush().await.unwrap();
        let answer = asks.await.unwrap().unwrap();
        let over = tokio::time::timeout(Duration::from_secs(12), reader).await;
        let over = over.expect("the reader waits still").unwrap();
        assert_eq!(over.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        drop((answer, writes));
    }

    /// (T-0731) Every kind of caller against every kind of route: a certificate out of its time counts only for
    /// a node whose Node stands here with its key, never where none is asked for, and beyond what brings
    /// nodes back together only while this node is current.
    #[test]
    fn late_every_caller_and_every_kind_of_route() {
        let node = pki::Subject::Node("b".into(), vec![1], None);
        let user = pki::Subject::User("alice".into(), vec![2]);
        let pod = pki::Subject::Workload {
            identity: "web".into(),
            namespace: "default".into(),
            name: "web".into(),
            node: "b".into(),
        };
        let late = |subject: &pki::Subject| {
            Some(pki::Subject::Late {
                node: Box::new(subject.clone()),
                ended: true,
            })
        };
        let callers = [
            ("a node, late", late(&node), true),
            ("a node, in time", Some(node.clone()), false),
            ("a user", Some(user.clone()), false),
            ("a user, late", late(&user), false),
            ("a pod", Some(pod.clone()), false),
            ("a pod, late", late(&pod), false),
            ("late twice", late(&late(&node).unwrap()), false),
            ("a guest", None, false),
        ];
        // (The route, and whether it is one that brings nodes back together.)
        let routes = [
            ("/v1/raft/append", Some(true)),
            ("/v1/raft/vote", Some(true)),
            ("/v1/raft/snapshot", Some(true)),
            ("/v1/raft/stands", Some(true)),
            ("/v1/ping", Some(true)),
            (crate::continuity::PATH, Some(true)),
            ("/v1/clock", Some(true)),
            ("/v1/renew-certificate", Some(true)),
            ("/v1/raft/write", Some(false)),
            ("/v1/raft/append/", Some(false)),
            ("/v1/view", Some(false)),
            ("/v1/apply", Some(false)),
            ("/v1/run-hop", Some(false)),
            ("/v1/volume-key/default/data", Some(false)),
            ("/v1/workload-certificate/default/web/0", Some(false)),
            ("/v1/tokens", Some(false)),
            ("/v1/ca", None),
            ("/v1/join", None),
            ("/v1/claim", None),
            ("/v1/unlock", None),
            ("/v1/forget", None),
        ];
        for (who, subject, may) in &callers {
            for (path, back) in routes {
                for current in [false, true] {
                    for here in [Here::Stands, Here::Unheard, Here::Gone] {
                        // (What a leader sends a store that is behind, and no more.)
                        let sent = ["/v1/raft/append", "/v1/raft/vote", "/v1/raft/snapshot"].contains(&path);
                        let wanted = match (*may, here, back) {
                            (true, Here::Stands, Some(back)) if back || current => Taken::Node,
                            (true, Here::Stands, Some(_)) => Taken::NotNow,
                            (true, Here::Unheard, _) if sent => Taken::Node,
                            _ => Taken::Nobody,
                        };
                        let got = takes_late(subject.as_ref(), path, here, || current);
                        assert_eq!(got, wanted, "{who} asks {path}, {here:?}, current: {current}");
                    }
                }
            }
        }
    }

    /// A call that carries what is meant for one node goes through `Cluster::to`, which pins the
    /// peer to its name and key. Every other way a client is made or used here (the cluster's plain
    /// client, which takes any node of the cluster; a client of one's own; the TLS settings of one)
    /// is on this list, each with its reason, and no others.
    #[test]
    fn every_call_to_a_node_is_pinned_or_on_the_short_list() {
        let short_list = [
            // The upload to a bucket: a client of the world outside, by the name it was given.
            ("src/backups.rs", 1),
            // A blob fetched by digest and checked against it, whoever sends it (two calls).
            ("src/blobs.rs", 2),
            // A public HTTPS blocklist, fetched from vetted addresses without proxies or redirects.
            ("src/blocklist.rs", 1),
            // The boot-time unlock: only a key wrapped under the disk's own secret goes.
            ("src/crypt.rs", 1),
            // `client_for` (the pinned clients and the plain one) and the join, which the token's
            // hash of the CA makes safe: its client takes any certificate, and the CA it is handed
            // has to be the token's.
            ("src/cluster.rs", 3),
            // The TLS settings of a client, which `client_for` is given a pin for.
            ("src/pki.rs", 1),
            // The world outside: registries, images, ACME, the update, the installer.
            ("src/registry.rs", 2),
            ("src/acme.rs", 3),
            ("src/update.rs", 1),
            ("src/install.rs", 1),
            // The vulnerability scan's OSV query: package names and versions only, no proxy, no redirect.
            ("src/scan.rs", 1),
        ];
        let mut files = Vec::new();
        sources(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        assert!(files.len() > 20, "the sources were not found");
        for (file, code) in &files {
            // (`.client` takes in `cluster.client` and an alias of it: `&c.client`, a closure.)
            // (Not `.clients`, a field of its own: what follows the name is not a letter.)
            let field = code
                .split(".client")
                .skip(1)
                .filter(|after| !after.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
                .count();
            let plain = code.matches("Client::builder").count() + code.matches("client_config(").count() + field;
            let allowed = short_list.iter().find(|(name, _)| name == file).map_or(0, |(_, n)| *n);
            assert_eq!(
                plain, allowed,
                "{file} makes or uses a client {plain} times; the short list says {allowed}"
            );
            // The key a Node names is only ever put in a pin here and in `to`.
            if file != "src/cluster.rs" && file != "src/pki.rs" {
                assert!(!code.contains("client_for("), "{file} builds its own pinned client");
            }
        }
        // And what is pinned is: each relay goes through `to`.
        for relay in [
            "src/crypt.rs",
            "src/volume_files.rs",
            "src/backups.rs",
            "src/api/run.rs",
            "src/api.rs",
            "src/encrypted.rs",
            "src/replicas.rs",
            "src/view.rs",
            "src/raft.rs",
            "src/blobs.rs",
            "src/members.rs",
        ] {
            let (_, code) = files.iter().find(|(name, _)| name == relay).unwrap();
            assert!(code.contains("cluster.to("), "{relay} does not pin");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::Caller;
    use axum::body::{Body, Bytes};
    use futures_util::stream;

    /// (T-1407) A certificate request's body names one key: `{"publicKey": PEM}`, and nothing else
    /// is read as one (a body with another field is refused, not taken for the key alone).
    /// (Retry) A nonce used already, after a retry, is success where the Identity holds the key that
    /// was sent (the first try was logged), and says the first try may have taken effect where it
    /// does not hold it yet. Another refusal is said as it is.
    #[test]
    fn a_used_nonce_after_a_retry_is_success_only_where_the_key_is_held() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .public_key_pem();
        let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .public_key_pem();
        let quoted = serde_json::to_string(&key).unwrap();
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {{name: alice}}\nspec: {{publicKey: {quoted}}}\n"
        );
        let mut store = kith_api::store::Store::default();
        store
            .apply(kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap())
            .unwrap();
        let used =
            "refused: a signed entry: the nonce 00112233445566778899aabbccddee01 of local socket was seen already";
        assert!(
            settled_after_retry(&store, "alice", &key, used).is_ok(),
            "held: success"
        );
        let unsettled = settled_after_retry(&store, "alice", &other, used).unwrap_err();
        assert!(unsettled.contains("may have taken effect"), "{unsettled}");
        assert_eq!(
            settled_after_retry(&store, "alice", &key, "not a nonce").unwrap_err(),
            "not a nonce"
        );
    }

    #[test]
    fn a_certificate_request_names_exactly_its_public_key() {
        assert_eq!(certificate_key(br#"{"publicKey":"PEM"}"#).unwrap(), "PEM");
        assert!(certificate_key(br#"{"publicKey":"PEM","name":"mallory"}"#).is_err());
        assert!(certificate_key(br#"{"publicKey":7}"#).is_err());
        assert!(certificate_key(b"PEM").is_err());
        assert!(certificate_key(br#"{"key":"PEM"}"#).is_err());
    }
    use std::collections::BTreeMap;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The slot of a seat if there is one now (kept out of `Seat`: the call-pinning test reads
    /// the code above the first test attribute).
    fn try_slot(seat: Seat) -> Option<Slot> {
        Some((seat.room.try_acquire_owned().ok()?, seat.place))
    }

    #[test]
    fn a_node_bound_to_every_address_answers_only_the_ones_it_means_to() {
        let mesh = kith_mesh::node_address(kith_mesh::prefix(b"test"), "alpha");
        let to = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 7443);
        assert!(may_answer(to("10.9.0.1"), mesh), "an IPv4 address");
        assert!(may_answer(to("::ffff:10.9.0.1"), mesh), "an IPv4 one in IPv6's clothes");
        assert!(may_answer(to("::1"), mesh), "loopback");
        assert!(
            may_answer(SocketAddr::new(mesh.into(), 7443), mesh),
            "its own mesh address"
        );
        let other = kith_mesh::node_address(kith_mesh::prefix(b"test"), "beta");
        assert!(
            !may_answer(SocketAddr::new(other.into(), 7443), mesh),
            "another node's mesh address"
        );
        assert!(!may_answer(to("2001:db8::7"), mesh), "a global IPv6 address");
        assert!(!may_answer(to("fe80::1"), mesh), "a link-local address");
        assert!(hung_up_on(Ok(to("2001:db8::7")), Some(mesh)));
        assert!(!hung_up_on(Ok(to("10.9.0.1")), Some(mesh)));
        assert!(!hung_up_on(Ok(to("2001:db8::7")), None), "a socket of one address");
        let unknown = Err(std::io::Error::other("no local address"));
        assert!(
            hung_up_on(unknown, Some(mesh)),
            "not knowing which address it called is a no"
        );
    }
    use std::task::Poll;

    /// A node that restarts in the term it left (a leader comes back as leader at once, in the same
    /// term) has applied only up to its snapshot until Raft applies the log it holds past it: a Node
    /// deleted in that log is not to be put back on what the snapshot says.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_same_term_restart_does_not_bring_back_a_deleted_node() {
        // What a follower restarted in term 1 shows before Raft applies the 501 entries its log
        // holds past its snapshot (the delete of its Node among them): a leader, and an applied
        // entry of this term, which is the snapshot's. (A leader's restart in one term cannot be
        // held there by a test: Raft applies its log as it starts, before `replica` returns.)
        let at = |term, index| {
            Some(kith_store::openraft::LogId::new(
                kith_store::openraft::CommittedLeaderId::new(term, 1),
                index,
            ))
        };
        let mut m = kith_store::openraft::RaftMetrics::new_initial(1);
        (m.current_term, m.current_leader, m.last_log_index) = (1, Some(2), Some(505));
        m.last_applied = at(1, 4);
        assert!(
            !applied_what_it_holds(&m),
            "the snapshot's entry is of the term, with the log behind it"
        );
        m.last_applied = at(1, 505);
        assert!(applied_what_it_holds(&m));
        m.current_leader = None;
        assert!(!applied_what_it_holds(&m), "no leader known");
        (m.current_leader, m.current_term) = (Some(2), 2);
        assert!(
            !applied_what_it_holds(&m),
            "the entry applied is of a term before this one"
        );

        let ca = pki::Ca::create().unwrap();
        let a = pinned_peer::node(&ca, "a");
        let dir = crate::scratch::Scratch::new("kithd-same-term");
        async fn put(shared: &Shared) -> Result<bool, kith_api::store::Error> {
            register_first(shared, "a", "127.0.0.1:1", 1, "p", serde_json::Value::Null, false).await
        }
        let open = |ca| async {
            let cluster = Cluster::new(a.clone(), Some(ca)).unwrap();
            crate::replica(Some(cluster), &dir, Duration::from_secs(300))
                .await
                .unwrap()
        };
        let shared = open(ca).await;
        assert!(put(&shared).await.unwrap());
        // Another Node, so the store is not empty (the one case where it is made again), a snapshot
        // that has both, and past it the delete of its own and a long run of writes.
        let other = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: b}\nspec: {}\n";
        let other = kith_api::Resource::from_source(other).unwrap().remove(0).unwrap();
        let apply = Command::Apply {
            resources: vec![other],
            at: kith_api::store::now(),
        };
        shared.submit(apply).await.unwrap();
        let at = shared.raft.metrics().borrow().last_applied.unwrap().index;
        shared.raft.trigger().snapshot().await.unwrap();
        let wait = shared.raft.wait(Some(Duration::from_secs(20)));
        let built = |m: &kith_store::openraft::RaftMetrics<_, _>| m.snapshot.is_some_and(|s| s.index >= at);
        wait.metrics(built, "a snapshot").await.unwrap();
        let delete = Command::Delete { key: "Node/a".into() };
        shared.submit(delete).await.unwrap();
        // (Fewer than the 1000 that make Raft snapshot by itself, which would take the delete in.)
        for n in 0..500 {
            let statuses = vec![(
                "Node/b".to_string(),
                serde_json::Map::from_iter([("n".into(), n.into())]),
            )];
            shared.submit(Command::Patch { statuses }).await.unwrap();
        }
        shared.raft.shutdown().await.unwrap();
        drop(shared);

        let shared = open(pki::Ca::create().unwrap()).await;
        assert!(!put(&shared).await.unwrap());
        assert!(shared.store.lock().unwrap().store.get("Node/a").is_none());
    }

    /// The barrier a follower asks of the leader before it decides (`register_first`): it comes
    /// back only once this node has applied the entry the barrier is at, which is past everything
    /// the leader had committed, and it changes nothing in the store.
    #[tokio::test]
    async fn a_barrier_comes_back_once_its_entry_is_applied() {
        use pinned_peer::{at, node, shared_of};
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("barrier-wait", cluster, &[at("b", "127.0.0.1:3", None)]).await;
        let before = shared.raft.metrics().borrow().last_applied.map_or(0, |l| l.index);
        let index = leader_barrier(&shared).await.unwrap();
        let applied = shared.raft.metrics().borrow().last_applied.map_or(0, |l| l.index);
        assert!(index > before && applied >= index, "{before} {index} {applied}");
        assert!(shared.store.lock().unwrap().store.get("Node/b").is_some());
    }

    #[test]
    fn an_evicted_nodes_key_stands_for_no_node() {
        let mut store = kith_api::store::Store::default();
        let stands = |store: &kith_api::store::Store, name: &str, key: &[u8]| stands(store, name, &pki::key_print(key));
        // A node that has not heard of itself has not heard of the others: it is being sent
        // the store, and takes it from a node whose certificate says no index.
        let unheard = |store: &kith_api::store::Store, applied, name: &str, born| {
            unheard(store, "a", applied, "/v1/raft/append", name, born)
        };
        assert!(!stands(&store, "b", b"key") && unheard(&store, 0, "b", None));
        // On the routes that bring it up to date, and on no other: not to write, not to run.
        for (path, let_in) in [
            ("/v1/raft/snapshot", true),
            ("/v1/raft/vote", true),
            ("/v1/raft/write", false),
        ] {
            assert_eq!(super::unheard(&store, "a", 0, path, "b", None), let_in, "{path}");
        }
        assert!(!super::unheard(&store, "a", 0, "/v1/run-hop", "b", Some(5)));
        for name in ["a", "b", "old", "made"] {
            let node = format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{}}\n");
            let node = kith_api::Resource::from_source(&node).unwrap().remove(0);
            store.apply(node.unwrap()).unwrap();
        }
        let joined = |print: Option<String>| serde_json::json!({ "raftId": "7", "certificate": print });
        store.set_status("Node/a", Some(joined(None))).unwrap();
        store
            .set_status("Node/b", Some(joined(Some(pki::key_print(b"key")))))
            .unwrap();
        // (A Node from before certificates were written down: by its name.)
        store.set_status("Node/old", Some(joined(None))).unwrap();
        assert!(stands(&store, "b", b"key") && stands(&store, "old", b"any"));
        // Another key under the name, a Node made by hand, and one that is not there.
        assert!(!stands(&store, "b", b"another") && !stands(&store, "made", b"key"));
        assert!(!stands(&store, "gone", b"key"));
        // A Node that is there is not unheard of, whatever its certificate says.
        assert!(!unheard(&store, 0, "b", Some(5)) && !unheard(&store, 0, "made", None));
        store.delete("Node/b").unwrap();
        assert!(!stands(&store, "b", b"key"));
        // A certificate from a join says by which index its Node was there: a node that is
        // past it knows the Node was deleted; one that was away and is not there yet takes
        // what it sends (it may lead by now, and would be the one to send this node the store).
        assert!(!unheard(&store, 9, "b", Some(5)) && !unheard(&store, 5, "b", Some(5)));
        assert!(unheard(&store, 4, "b", Some(5)));
        // One that says no index, to a node that has heard of itself: deleted.
        assert!(!unheard(&store, 0, "b", None));
    }

    /// One voter's no outweighs any yes; "not yet", no answer and no such route are no word.
    /// A no is kept 30 seconds; a yes until this node is past the index its Node was there by.
    #[test]
    fn vouched_answers_are_weighed_and_kept_for_a_while() {
        let said = |words: &[Option<&str>]| verdict(&words.iter().map(|w| w.map(String::from)).collect::<Vec<_>>());
        assert_eq!(said(&[Some("yes"), None, Some("not yet")]), Some(true));
        assert_eq!(said(&[Some("yes"), Some("no")]), Some(false));
        assert_eq!(said(&[None, Some("not yet"), Some("maybe")]), None);
        assert_eq!(said(&[]), None);
        let now = std::time::Instant::now();
        let mut kept = std::collections::HashMap::new();
        let at = |word, until, born| Kept { word, until, born };
        kept.insert(("x".to_string(), "k".to_string()), at(Word::No, now + KEPT, Some(5)));
        kept.insert(("d".to_string(), "k".to_string()), at(Word::Yes, now + KEPT, Some(5)));
        keep(&mut kept, now + KEPT - Duration::from_secs(1), 4);
        assert_eq!(kept.len(), 2);
        keep(&mut kept, now, 5);
        assert!(kept.keys().all(|(name, _)| name == "x"), "a yes outlived the index");
        keep(&mut kept, now + KEPT, 0);
        assert!(kept.is_empty());
    }

    /// An asking that took longer than it was given was dropped, and another asked in its place:
    /// the late answer is not written over that one, nor over what it said.
    #[test]
    fn a_late_answer_is_not_kept_over_a_later_asking() {
        use futures_util::FutureExt;
        let asking = || Word::Asking(futures_util::future::ready(None).boxed().shared());
        let (now, id) = (std::time::Instant::now(), ("d".to_string(), "k".to_string()));
        let (first, second) = (now + 2 * ASKING, now + 5 * ASKING);
        let mut kept = std::collections::HashMap::new();
        let at = |word, until| Kept {
            word,
            until,
            born: None,
        };
        kept.insert(id.clone(), at(asking(), second));
        answered(&mut kept, &id, first, Some(true), now);
        assert!(matches!(kept[&id].word, Word::Asking(_)) && kept[&id].until == second);
        answered(&mut kept, &id, second, Some(false), now);
        assert!(matches!(kept[&id].word, Word::No) && kept[&id].until == now + KEPT);
        answered(&mut kept, &id, second, Some(true), now);
        assert!(matches!(kept[&id].word, Word::No), "an answer was kept over an answer");
        // No word at all is kept a short while; an id that was dropped stays dropped.
        kept.insert(id.clone(), at(asking(), first));
        answered(&mut kept, &id, first, None, now);
        assert!(matches!(kept[&id].word, Word::No) && kept[&id].until == now + QUIET);
        answered(&mut kept, &("e".to_string(), "k".to_string()), first, Some(true), now);
        assert_eq!(kept.len(), 1);
    }

    /// `/v1/netboot` refuses an Identity that may not apply Nodes before it reads the body:
    /// the body here says when it is read, and it is never.
    #[tokio::test]
    async fn netboot_refuses_a_roleless_identity_before_reading_its_body() {
        let dir = crate::scratch::Scratch::new("kithd-netboot-refused");
        let shared = crate::replica(None, &dir, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let read = Arc::new(AtomicBool::new(false));
        let said = read.clone();
        let image = Body::from_stream(stream::poll_fn(move |_| {
            said.store(true, Ordering::SeqCst);
            Poll::Ready(Some(Ok::<_, Infallible>(Bytes::from_static(b"kith-netboot"))))
        }));
        let refused = netboot(
            State(shared),
            axum::Extension(Caller::Identity("carol".into())),
            axum::http::Method::PUT,
            axum::extract::Query(BTreeMap::new()),
            image,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let why = axum::body::to_bytes(refused.into_body(), 4096).await.unwrap();
        assert!(String::from_utf8_lossy(&why).contains("carol may not apply Node"));
        assert!(!read.load(Ordering::SeqCst), "the body was read before the refusal");
    }

    /// What the web UI shows once: the token's answer, and a refusal of it, are kept by no cache;
    /// and an Identity with no right to apply Nodes, Roles and RoleBindings gets a 403 from the
    /// token and from netboot's PUT and DELETE (the page says the server's sentence as it is).
    #[tokio::test]
    async fn no_store_on_the_token_and_403_for_who_may_not() {
        use super::pinned_peer::{node, shared_of};
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("no-store", cluster, &[]).await;
        let kept = |answer: &Response| {
            answer.headers()[axum::http::header::CACHE_CONTROL]
                .to_str()
                .unwrap()
                .to_string()
        };
        let ask = |caller: Caller| token(State(shared.clone()), axum::Extension(caller), Query(BTreeMap::new()));
        let made = ask(Caller::Admin).await;
        assert_eq!(made.status(), StatusCode::OK);
        assert_eq!(kept(&made), "no-store");
        let body = axum::body::to_bytes(made.into_body(), 4096).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("\"token\":\"kith1."));
        let refused = ask(Caller::Identity("carol".into())).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert_eq!(kept(&refused), "no-store");
        for method in [axum::http::Method::PUT, axum::http::Method::DELETE] {
            let refused = netboot(
                State(shared.clone()),
                axum::Extension(Caller::Identity("carol".into())),
                method,
                Query(BTreeMap::new()),
                Body::empty(),
            )
            .await;
            assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        }
    }

    /// `who` may apply `kinds`, by a Role of its own and a binding.
    fn grant(shared: &Shared, who: &str, kinds: &[&str]) {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {{name: r-{who}}}\nspec: {{rules: [{{kinds: [{}], verbs: [apply]}}]}}\n\
             ---\napiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {{name: b-{who}}}\nspec: {{role: r-{who}, subjects: [{who}]}}\n\
             ---\napiVersion: kith.dev/v1\nkind: Identity\nmetadata: {{name: {who}}}\nspec: {{}}\n",
            kinds.join(", ")
        );
        let mut state = shared.store.lock().unwrap();
        for resource in kith_api::Resource::from_source(&text).unwrap() {
            state.store.apply(resource.unwrap()).unwrap();
        }
    }

    /// The Install part's three writes (a join token, netboot on, netboot off) are for an
    /// Identity bound to a Role that may apply Nodes, Roles and RoleBindings: one without a
    /// binding, or with a Role that lacks one of the three kinds, gets a 403 from each (and
    /// from a node), and the one with the Role is let through to the call itself.
    #[tokio::test]
    async fn install_part_refuses_tokens_and_netboot_without_the_role() {
        use super::pinned_peer::{node, shared_of};
        let ca = pki::Ca::create().unwrap();
        let cluster = Cluster::new(node(&ca, "a"), Some(ca)).unwrap();
        let shared = shared_of("install-part", cluster, &[]).await;
        grant(&shared, "dana", &["Node", "Role", "RoleBinding"]);
        grant(&shared, "erin", &["Node", "Role"]);
        let status = |caller: &str, method: axum::http::Method, query: &[(&str, &str)]| {
            let caller = match caller {
                "node" => Caller::Node("b".into()),
                who => Caller::Identity(who.into()),
            };
            let asked: BTreeMap<String, String> = query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let (shared, caller) = (shared.clone(), axum::Extension(caller));
            async move {
                match method {
                    axum::http::Method::POST => token(State(shared), caller, Query(asked)).await.status(),
                    method => netboot(State(shared), caller, method, Query(asked), Body::empty())
                        .await
                        .status(),
                }
            }
        };
        let (post, put, delete) = (
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
        );
        for who in ["carol", "erin", "node"] {
            for method in [&post, &put, &delete] {
                let got = status(who, method.clone(), &[]).await;
                assert_eq!(got, StatusCode::FORBIDDEN, "{who} {method}");
            }
        }
        // (The Role holder: a token is made; a PUT with a minutes that is
        // no number is refused by the call, after the permit, before anything is turned on.)
        assert_eq!(
            status("dana", post.clone(), &[("trust", "worker")]).await,
            StatusCode::OK
        );
        assert_eq!(
            status("dana", put, &[("minutes", "soon")]).await,
            StatusCode::BAD_REQUEST
        );
        // The Role holder's reads and its netboot off are let through as well (netboot is off already).
        assert_eq!(status("dana", axum::http::Method::GET, &[]).await, StatusCode::OK);
        assert_eq!(status("dana", delete, &[]).await, StatusCode::OK);
    }

    /// A new recovery key, read as the web UI reads it (the answer of `POST /v1/lock/NAME/recovery`
    /// from the node that made it), says `no-store`; so does the refusal of one who may not
    /// apply NodeKeys, and a Role of Nodes alone is no such right.
    #[tokio::test]
    async fn recovery_no_store_on_the_key_the_page_shows() {
        use super::pinned_peer::{answering_as_saying, at, node, shared_with};
        let ca = pki::Ca::create().unwrap();
        let (a, b) = (node(&ca, "a"), node(&ca, "b"));
        let (home, _) = answering_as_saying(&b, serde_json::json!({ "recovery": "AAAA-BBBB" })).await;
        let there = at("b", &home, Some(pki::print_of(&b.cert).unwrap()));
        let shared = shared_with("recovery-no-store-ui", a, &[there]).await;
        grant(&shared, "dana", &["NodeKey"]);
        grant(&shared, "erin", &["Node"]);
        let ask = |caller: Caller| {
            crate::crypt::recovery(
                State(shared.clone()),
                axum::Extension(caller),
                axum::extract::Path("b".to_string()),
            )
        };
        for (who, status) in [
            (Caller::Admin, StatusCode::OK),
            (Caller::Identity("dana".into()), StatusCode::OK),
            (Caller::Identity("erin".into()), StatusCode::FORBIDDEN),
            (Caller::Identity("carol".into()), StatusCode::FORBIDDEN),
        ] {
            let answer = ask(who.clone()).await;
            assert_eq!(answer.status(), status, "{who}");
            let kept = answer.headers().get(axum::http::header::CACHE_CONTROL);
            assert_eq!(kept.map(|kept| kept.to_str().unwrap()), Some("no-store"), "{who}");
            let body = axum::body::to_bytes(answer.into_body(), 4096).await.unwrap();
            assert_eq!(
                String::from_utf8_lossy(&body).contains("AAAA-BBBB"),
                status == StatusCode::OK
            );
        }
    }

    #[test]
    fn guests_of_one_address_hold_only_their_share() {
        let crowd = Arc::new(Crowd::new(64, GUESTS_EACH));
        let from = |text: &str| -> std::net::IpAddr { text.parse().unwrap() };
        // One host fills its share and no more; another host is not kept out by it.
        let mut held: Vec<_> = (0..GUESTS_EACH)
            .map(|_| crowd.place(from("203.0.113.9")).unwrap())
            .collect();
        assert!(crowd.place(from("203.0.113.9")).is_none());
        assert!(
            crowd.place(from("::ffff:203.0.113.9")).is_none(),
            "the same host, as IPv6 sees it"
        );
        assert!(crowd.place(from("203.0.113.10")).is_some());
        // A place given back is one more to take.
        held.pop();
        let again = crowd.place(from("203.0.113.9"));
        assert!(again.is_some() && crowd.place(from("203.0.113.9")).is_none());
        drop((held, again));
        assert!(
            crowd.0.lock().unwrap().is_empty(),
            "nothing is remembered of who has left"
        );
        // A /64 is one host's to hand out; this machine itself is not counted.
        let _held: Vec<_> = (0..GUESTS_EACH)
            .map(|n| crowd.place(from(&format!("2001:db8::{n:x}"))).unwrap())
            .collect();
        assert!(crowd.place(from("2001:db8::ffff")).is_none());
        assert!(crowd.place(from("2001:db8:0:1::1")).is_some());
        let local: Vec<_> = (0..GUESTS).filter_map(|_| crowd.place(from("127.0.0.1"))).collect();
        assert_eq!(local.len(), GUESTS);
        assert!(crowd.place(from("::1")).is_some());
    }

    /// The people's handshakes have 16 places of their own, each peer holds PEOPLE_GUESTS_EACH of
    /// them by its own address (two of one /64 apart), and a full pool leaves the others' 64 free.
    #[test]
    fn people_serving_handshakes_have_a_small_pool_of_their_own() {
        let people64: std::net::Ipv6Addr = "fd12:3456:789a:1::".parse().unwrap();
        let from = |text: &str| -> std::net::IpAddr { text.parse().unwrap() };
        let pools = Pools::new(Some(people64));
        let pick = |text: &str| pools.seat(from(text)).and_then(try_slot);
        let mut held = Vec::new();
        for peer in 0..PEOPLE_GUESTS as u32 / PEOPLE_GUESTS_EACH {
            for _ in 0..PEOPLE_GUESTS_EACH {
                held.push(pick(&format!("100.89.0.{}", peer + 2)).expect("a peer holds its share"));
            }
        }
        assert_eq!(held.len(), PEOPLE_GUESTS);
        assert!(
            pick("100.89.0.2").is_none() && pick("100.89.0.99").is_none(),
            "the pool of 16 is full"
        );
        assert_eq!(
            pools.others.room.available_permits(),
            GUESTS,
            "a full people pool takes none of the others'"
        );
        let other = pick("2001:db8::1").expect("a stranger is still taken");
        assert_eq!(pools.others.room.available_permits(), GUESTS - 1);
        let mesh = pick("fd00:1:2:3::1").expect("so is the mesh");
        drop((held, other, mesh));
        // One peer holds PEOPLE_GUESTS_EACH, not the pool: a 3rd is refused, another peer is not.
        let one: Vec<_> = (0..PEOPLE_GUESTS_EACH).map(|_| pick("100.89.0.2")).collect();
        assert!(one.iter().all(Option::is_some));
        assert!(pick("100.89.0.2").is_none());
        assert!(pick("100.89.0.3").is_some());
        // Peers of one /64 are counted apart: a neighbour has a share of its own.
        let six: Vec<_> = (0..PEOPLE_GUESTS_EACH).map(|_| pick("fd12:3456:789a:1::2")).collect();
        assert!(six.iter().all(Option::is_some));
        assert!(pick("fd12:3456:789a:1::2").is_none());
        assert!(pick("fd12:3456:789a:1::3").is_some());
        // Another /64 is not the people's: it is taken from the others' pool, by its /64.
        assert!(pick("fd12:3456:789a:2::2").is_some());
        // Without --people nothing is the people's.
        let none = Pools::new(None);
        let slot = none.seat(from("100.89.0.2")).and_then(try_slot);
        assert_eq!(none.others.room.available_permits(), GUESTS - 1);
        drop(slot);
        assert_eq!(none.others.room.available_permits(), GUESTS);
    }

    /// More of the others than slots (a member's burst of requests, say) wait for a slot and are
    /// served as slots free; the line is bounded, and a person's pool is not behind it.
    #[tokio::test]
    async fn a_burst_of_the_others_beyond_the_slots_waits_for_a_slot() {
        let pools = Pools::new(Some("fd12:3456:789a:1::".parse().unwrap()));
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let seats: Vec<_> = (0..GUESTS * 2)
            .map(|_| pools.seat(loopback).expect("a seat in line"))
            .collect();
        let mut waiting = tokio::task::JoinSet::new();
        for seat in seats {
            waiting.spawn(async move {
                let slot = seat.slot().await.expect("a slot");
                tokio::time::sleep(Duration::from_millis(20)).await;
                drop(slot);
            });
        }
        let all = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(done) = waiting.join_next().await {
                done.unwrap();
            }
        });
        all.await.expect("every one waiting got its turn");
        assert_eq!(pools.others.room.available_permits(), GUESTS);
        // The line is bounded: beyond LINE times the slots, a connection is hung up on.
        let line: Vec<_> = (0..GUESTS * LINE)
            .map(|_| pools.seat(loopback).expect("in line"))
            .collect();
        assert!(pools.seat(loopback).is_none(), "a full line hangs up");
        assert!(
            pools.seat("100.89.0.2".parse().unwrap()).is_some(),
            "a person is not in that line"
        );
        drop(line);
        assert!(pools.seat(loopback).is_some());
    }

    /// A connection that waited nearly all of `GUEST_TIME` for its slot still has its own time to
    /// shake hands; one that waited longer is let go, with its line, its place and nothing else held.
    #[tokio::test(start_paused = true)]
    async fn a_seat_waits_and_then_shakes_hands_each_in_its_own_time() {
        let pools = Pools::new(Some("fd12:3456:789a:1::".parse().unwrap()));
        let mut full = pools.others.room.clone().try_acquire_many_owned(GUESTS as u32).unwrap();
        let stranger: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let shake = || async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok::<_, std::io::Error>(())
        };
        // The per-address cap counts the seats that wait: 8 in line, the 9th is hung up on.
        let seats: Vec<_> = (0..GUESTS_EACH)
            .map(|_| pools.seat(stranger).expect("a seat"))
            .collect();
        assert!(pools.seat(stranger).is_none());
        let mut seats = seats.into_iter();
        let served_late = tokio::spawn(served(seats.next().unwrap(), shake()));
        let timed_out: Vec<_> = seats.map(|seat| tokio::spawn(served(seat, shake()))).collect();
        tokio::time::sleep(GUEST_TIME - Duration::from_secs(1)).await;
        // One slot frees at 14 s: its seat is served, with 2 s of handshake after 14 s of waiting.
        drop(full.split(1));
        assert!(
            served_late.await.unwrap().is_some(),
            "the handshake has a time of its own"
        );
        // The rest were waiting for a slot that never came: after GUEST_TIME they let go.
        for seat in timed_out {
            assert!(seat.await.unwrap().is_none());
        }
        assert_eq!(
            pools.others.line.available_permits(),
            GUESTS * LINE,
            "the line is given back"
        );
        assert!(
            pools.others.crowd.0.lock().unwrap().is_empty(),
            "so is the address's place"
        );
    }

    #[test]
    fn mesh_handshake_reserve_requires_the_matching_member() {
        let mesh = kith_mesh::node_address(kith_mesh::prefix(b"test"), "alpha");
        let peer = kith_mesh::node_address(mesh, "beta").into();
        let pools = Pools::new(None);
        let _full = pools.others.room.try_acquire_many(GUESTS as u32).unwrap();
        let _line = pools.others.line.try_acquire_many((GUESTS * LINE) as u32).unwrap();
        let (seat, reserved) = pools
            .handshake(Some(mesh), peer)
            .expect("a mesh member can still get in line");
        let _slot = try_slot(seat).expect("a mesh member has a slot at once");
        let ip = reserved.expect("certificate required");
        assert_eq!(peer, std::net::IpAddr::V6(ip));
        let node = |name: &str| pki::Subject::Node(name.into(), vec![], None);
        assert!(matches_member(ip, Some(&node("beta"))));
        assert!(!matches_member(ip, Some(&node("alpha"))));
        assert!(!matches_member(ip, Some(&pki::Subject::User("beta".into(), vec![]))));
        assert!(!matches_member(ip, None));
        assert!(pools.handshake(None, peer).is_none());
        let elsewhere = kith_mesh::node_address(kith_mesh::prefix(b"elsewhere"), "beta");
        assert!(pools.handshake(Some(mesh), elsewhere.into()).is_none());
        let mut service = ip.octets();
        service[6..10].fill(0xff);
        assert!(pools.handshake(Some(mesh), Ipv6Addr::from(service).into()).is_none());
        let pod = Ipv6Addr::from(u128::from(ip) + 1);
        assert!(pools.handshake(Some(mesh), pod.into()).is_none());
    }

    #[test]
    fn mesh_handshake_limits_release_and_leave_the_normal_lines_intact() {
        let mesh = kith_mesh::prefix(b"test");
        let peer = kith_mesh::node_address(mesh, "beta").into();
        let pools = Pools::new(None);
        let connect = |ip| pools.handshake(Some(mesh), ip);
        assert!(connect(peer).unwrap().1.is_none(), "ordinary slots first");
        let held: Vec<_> = (0..GUESTS_EACH).map(|_| pools.seat(peer).unwrap()).collect();
        let first = connect(peer).unwrap();
        let second = connect(peer).unwrap();
        assert!(first.1.is_some() && second.1.is_some());
        assert!(connect(peer).is_none(), "only two extra places per address");
        drop(first);
        assert!(connect(peer).unwrap().1.is_some());
        drop((second, held));
        let full = pools.others.room.try_acquire_many(GUESTS as u32).unwrap();
        let mut slots = Vec::new();
        for i in 0..MESH_SLOTS {
            let address = kith_mesh::node_address(mesh, &format!("node-{i}"));
            let (seat, reserved) = connect(address.into()).unwrap();
            assert_eq!(reserved, Some(address));
            slots.push(try_slot(seat).expect("a free reserved slot"));
        }
        assert_eq!(pools.members.room.available_permits(), 0);
        let waiting: Vec<_> = (0..MESH_SLOTS * LINE)
            .map(|i| {
                let address = kith_mesh::node_address(mesh, &format!("waiting-{i}"));
                let pending = connect(address.into()).unwrap();
                assert_eq!(pending.1, Some(address));
                pending
            })
            .collect();
        assert!(connect(peer).unwrap().1.is_none(), "the ordinary line still works");
        drop((slots, waiting, full));
        assert_eq!(pools.members.room.available_permits(), MESH_SLOTS);
        assert_eq!(pools.members.line.available_permits(), MESH_SLOTS * LINE);
        assert!(pools.members.crowd.0.lock().unwrap().is_empty());
        assert_eq!(pools.others.line.available_permits(), GUESTS * LINE);
    }

    #[test]
    fn mesh_handshake_never_borrows_for_the_people_pool() {
        let mesh = kith_mesh::prefix(b"test");
        let person = kith_mesh::node_address(mesh, "overlap");
        let pools = Pools::new(Some(person));
        let connect = || pools.handshake(Some(mesh), person.into());
        let first = connect().unwrap();
        let second = connect().unwrap();
        assert!(first.1.is_none() && second.1.is_none());
        assert!(connect().is_none());
    }

    /// With every slot of the others' taken, a person's seat still gets a slot at once.
    #[tokio::test]
    async fn a_person_is_seated_while_the_others_pool_is_stalled() {
        let pools = Pools::new(Some("fd12:3456:789a:1::".parse().unwrap()));
        let _full = pools.others.room.clone().try_acquire_many_owned(GUESTS as u32).unwrap();
        let _waiting: Vec<_> = (0..GUESTS * LINE)
            .map(|_| pools.seat("127.0.0.1".parse().unwrap()))
            .collect();
        let person = pools.seat("100.89.0.2".parse().unwrap()).and_then(try_slot);
        assert!(person.is_some());
    }

    /// With every slot of the others' taken, a connection of theirs waits in its own task, not in
    /// the accept loop: so a person's, behind it, is picked up and shakes hands at once.
    #[tokio::test]
    async fn people_serving_full_others_slots_do_not_stall_the_accept_loop() {
        let ca = pki::Ca::create().unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = tcp.local_addr().unwrap();
        let me = pinned_peer::node(&ca, "a");
        let people: std::net::Ipv6Addr = "fd12:3456:789a:1::".parse().unwrap();
        let pools = Pools::new(Some(people));
        let _full = pools.others.room.clone().try_acquire_many_owned(GUESTS as u32).unwrap();
        let line = pools.others.line.clone();
        let _listener = listen_pools(tcp, pki::server_config(&me).unwrap(), pools, None, LATE_LINK).unwrap();
        // Three of the others, behind a full pool: each is picked up (a seat in the line) and
        // waits for its slot, neither hung up on nor holding the loop.
        let mut strangers = Vec::new();
        for _ in 0..3 {
            strangers.push(tokio::net::TcpStream::connect(at).await.unwrap());
        }
        let seated = tokio::time::timeout(Duration::from_secs(5), async {
            while line.available_permits() != GUESTS * LINE - 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            seated.is_ok(),
            "the loop took all three: {} left",
            line.available_permits()
        );
        let mut byte = [0u8; 1];
        let waits = tokio::time::timeout(
            Duration::from_millis(200),
            tokio::io::AsyncReadExt::read(&mut strangers[0], &mut byte),
        )
        .await;
        assert!(
            waits.is_err(),
            "a stranger waits for a slot, it is not hung up on: {waits:?}"
        );
    }
}
