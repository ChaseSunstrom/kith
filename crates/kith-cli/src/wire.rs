//! The line kith talks to kithd over: the Unix socket, or with `--server` a TLS connection to a
//! node's `--listen` port (cargo feature `remote`). The node's certificate must be signed by the
//! cluster CA in the identity directory and name `kith`; kith shows the identity's own certificate
//! (T-0404). Both kinds read and write like a socket, so the callers do not know which they have.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;
#[cfg(feature = "remote")]
use std::{
    net::{TcpStream, ToSocketAddrs},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};

/// Where kithd is: its Unix socket, or a node's `--listen` address and the identity to show it.
#[derive(Clone)]
pub enum Route {
    Socket(PathBuf),
    Node { server: String, identity: PathBuf },
}

impl Route {
    pub fn name(&self) -> String {
        match self {
            Route::Socket(path) => path.display().to_string(),
            Route::Node { server, .. } => server.clone(),
        }
    }
}

/// One connection to kithd. A `Node` is shared between the threads that read and write it.
pub enum Wire {
    Socket(UnixStream),
    #[cfg(feature = "remote")]
    Node(Arc<Node>),
}

/// The longest nap before another try at a socket that is not ready (the lock is let go for it).
#[cfg(feature = "remote")]
const POLL: Duration = Duration::from_millis(20);

/// The most one write takes into the TLS buffer, so that a write of a big body waits for the socket.
#[cfg(feature = "remote")]
const PIECE: usize = 16 << 10;

impl Wire {
    /// kithd, open. `patience` is how long it may stay silent (None: as long as it likes). A TLS
    /// handshake waits as long as that, or half a minute if there is no patience.
    pub fn connect(route: &Route, patience: Option<Duration>) -> io::Result<Wire> {
        match route {
            Route::Socket(path) => {
                // Linux sun_path holds 108 bytes including the terminating NUL.
                let bytes = path.as_os_str().len();
                if bytes > 107 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "the socket path is {bytes} bytes long (Linux accepts 107 at most). \
                             From its directory, use a relative path such as --socket ./kithd.sock"
                        ),
                    ));
                }
                let socket = UnixStream::connect(path)?;
                socket.set_read_timeout(patience)?;
                socket.set_write_timeout(patience)?;
                Ok(Wire::Socket(socket))
            }
            #[cfg(feature = "remote")]
            Route::Node { server, identity } => dial(server, identity, patience),
            #[cfg(not(feature = "remote"))]
            Route::Node { server, identity } => Err(io::Error::other(format!(
                "cannot reach {server} with {}: this kith was built without the remote feature (cargo build --features remote)",
                identity.display()
            ))),
        }
    }

    /// Another handle on the same connection, for the thread that writes while this one reads.
    pub fn dup(&self) -> io::Result<Wire> {
        match self {
            Wire::Socket(socket) => Ok(Wire::Socket(socket.try_clone()?)),
            #[cfg(feature = "remote")]
            Wire::Node(node) => Ok(Wire::Node(node.clone())),
        }
    }

    /// Both ways shut: a read on another handle ends too.
    pub fn end(&self) {
        match self {
            Wire::Socket(socket) => drop(socket.shutdown(Shutdown::Both)),
            #[cfg(feature = "remote")]
            Wire::Node(node) => drop(node.closer.shutdown(Shutdown::Both)),
        }
    }

    /// No more to send: the peer's reads end, and ours go on. A TLS link is only flushed, not
    /// half-closed: its close_notify and FIN read to kithd as the client gone, and it hangs up
    /// before it has answered.
    pub fn shutdown_write(&self) -> io::Result<()> {
        match self {
            Wire::Socket(socket) => socket.shutdown(Shutdown::Write),
            #[cfg(feature = "remote")]
            Wire::Node(node) => node.flush(),
        }
    }

    /// How long it may stay silent from now on (None: as long as it likes).
    pub fn set_patience(&self, patience: Option<Duration>) -> io::Result<()> {
        match self {
            Wire::Socket(socket) => {
                socket.set_read_timeout(patience)?;
                socket.set_write_timeout(patience)
            }
            #[cfg(feature = "remote")]
            Wire::Node(node) => {
                let mut link = node.lock();
                link.patience = patience;
                link.quiet_since = Instant::now();
                Ok(())
            }
        }
    }
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Wire::Socket(socket) => socket.read(buf),
            #[cfg(feature = "remote")]
            Wire::Node(node) => node.read(buf),
        }
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Wire::Socket(socket) => socket.write(buf),
            #[cfg(feature = "remote")]
            Wire::Node(node) => node.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Wire::Socket(socket) => socket.flush(),
            #[cfg(feature = "remote")]
            Wire::Node(node) => node.flush(),
        }
    }
}

/// A TLS connection to a node. The socket is never waited on under the lock: an operation takes
/// what the socket has at once, and a wait for it sleeps with the lock let go, so a read and a
/// write on two threads cannot wait on each other.
#[cfg(feature = "remote")]
pub struct Node {
    link: Mutex<Link>,
    /// The same socket, for the shutdowns, which must not wait on the lock.
    closer: TcpStream,
}

#[cfg(feature = "remote")]
struct Link {
    tls: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    patience: Option<Duration>,
    /// When anything last moved: the patience counts from here.
    quiet_since: Instant,
}

#[cfg(feature = "remote")]
fn is_poll(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

#[cfg(feature = "remote")]
impl Link {
    /// Called when the socket was not ready: silent for longer than the patience, kithd is gone.
    fn silent(&self) -> io::Result<()> {
        match self.patience {
            Some(patience) if self.quiet_since.elapsed() >= patience => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "kithd has said nothing for too long",
            )),
            _ => Ok(()),
        }
    }

    /// Sends what rustls holds, as far as the socket takes it: WouldBlock if it is full. Each
    /// send that moves bytes is progress, and the patience counts from the last one.
    fn send(&mut self) -> io::Result<()> {
        while self.tls.conn.wants_write() {
            if self.tls.conn.write_tls(&mut self.tls.sock)? == 0 {
                break;
            }
            self.quiet_since = Instant::now();
        }
        Ok(())
    }

    /// Takes in what kithd has sent, as far as the socket has it; 0 when kithd has closed.
    fn take(&mut self) -> io::Result<usize> {
        let n = self.tls.conn.read_tls(&mut self.tls.sock)?;
        if n > 0 {
            self.quiet_since = Instant::now();
            self.tls.conn.process_new_packets().map_err(io::Error::other)?;
        }
        Ok(n)
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // Waiting for kithd's reply sends what a write left in TLS: kithd answers only once it
            // has all of the request. A send that fails is left to the reads, which still take
            // whatever kithd sent before it refused.
            let _ = self.send();
            match self.tls.conn.reader().read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                done => return done,
            }
            // The socket ended with no close_notify: kithd closes a finished connection with one
            // (its TLS stream shuts down), so this one was cut. Tunnels end this way too, and drop it.
            if self.take()? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "kithd closed the connection without closing TLS",
                ));
            }
        }
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // What was buffered goes first, and a write waits for the socket before it takes more:
        // rustls would otherwise hold the whole body in memory, and the waiting would be deferred.
        self.send()?;
        let n = self.tls.conn.writer().write(&buf[..buf.len().min(PIECE)])?;
        // Sent now if the socket takes it; otherwise the next write or flush sends it.
        match self.send() {
            Err(e) if !is_poll(&e) => Err(e),
            _ => Ok(n),
        }
    }
}

#[cfg(feature = "remote")]
impl Node {
    fn lock(&self) -> std::sync::MutexGuard<'_, Link> {
        self.link.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `op` under the lock, which is let go whenever the socket is not ready: the nap before
    /// the next try doubles from 50 µs up to POLL, and the lock is free for the other direction.
    fn step<T>(&self, mut op: impl FnMut(&mut Link) -> io::Result<T>) -> io::Result<T> {
        let mut nap = Duration::from_micros(50);
        loop {
            {
                let mut link = self.lock();
                match op(&mut link) {
                    Err(e) if is_poll(&e) => link.silent()?,
                    done => return done,
                }
            }
            std::thread::sleep(nap);
            nap = (nap * 2).min(POLL);
        }
    }

    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.step(|link| link.read(buf))
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        self.step(|link| link.write(buf))
    }

    fn flush(&self) -> io::Result<()> {
        self.step(|link| link.send())
    }
}

/// The first address of `server` that takes a connection within `timeout`.
#[cfg(feature = "remote")]
fn connect_to(server: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, format!("{server} has no address"));
    for addr in server.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The TLS handshake to `server`, presenting the identity; the node must check out against the
/// cluster CA and be named `kith`. A refusal comes back as the handshake's error.
#[cfg(feature = "remote")]
fn dial(server: &str, identity: &Path, patience: Option<Duration>) -> io::Result<Wire> {
    let config = client_config(identity)?;
    let name = rustls::pki_types::ServerName::try_from("kith").map_err(io::Error::other)?;
    let handshake = patience.unwrap_or(Duration::from_secs(30));
    // Every try within the one handshake's time, not each a whole one of its own.
    let deadline = Instant::now() + handshake;
    let (tcp, conn) = again(handshake, || {
        let left = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(10));
        let mut tcp = connect_to(server, left)?;
        tcp.set_read_timeout(Some(left))?;
        tcp.set_write_timeout(Some(left))?;
        let mut conn = rustls::ClientConnection::new(config.clone(), name.clone()).map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        Ok((tcp, conn))
    })?;
    let closer = tcp.try_clone()?;
    // Not waited on: an operation takes what the socket has, and Node::step naps between tries.
    tcp.set_nonblocking(true)?;
    let link = Link {
        tls: rustls::StreamOwned::new(conn, tcp),
        patience,
        quiet_since: Instant::now(),
    };
    Ok(Wire::Node(Arc::new(Node {
        link: Mutex::new(link),
        closer,
    })))
}

/// `once` (a handshake), again after a nap while the node hangs up on it before TLS is up and
/// `within` has time left. A node hangs up on the handshakes past one address's share (kithd's
/// `GUESTS_EACH`, 8), so a burst of commands from one machine (a test runner's execs) gets in
/// a moment later instead of failing. A refusal of the identity is TLS's, said at once.
#[cfg(feature = "remote")]
fn again<T>(within: Duration, mut once: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    let start = Instant::now();
    let mut nap = Duration::from_millis(20);
    loop {
        match once() {
            Err(e)
                if matches!(
                    e.kind(),
                    ConnectionReset | ConnectionAborted | UnexpectedEof | BrokenPipe
                ) =>
            {
                // Apart, so a burst does not come back all at once (the clock's nanoseconds).
                let apart = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |t| t.subsec_nanos());
                let nap_now = nap + nap.mul_f64(f64::from(apart) / 1e9);
                if start.elapsed() + nap_now >= within {
                    return Err(e);
                }
                std::thread::sleep(nap_now);
                nap = (nap * 2).min(Duration::from_secs(1));
            }
            done => return done,
        }
    }
}

/// The client's TLS settings for `identity`, built once and then reused by every connection to it
/// (the ui opens one per browser request). A changed identity directory is built afresh.
#[cfg(feature = "remote")]
static CONFIG: Mutex<Option<(PathBuf, Arc<rustls::ClientConfig>)>> = Mutex::new(None);

#[cfg(feature = "remote")]
fn client_config(identity: &Path) -> io::Result<Arc<rustls::ClientConfig>> {
    let mut built = CONFIG.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, config)) = built.as_ref().filter(|(dir, _)| dir == identity) {
        return Ok(config.clone());
    }
    let (roots, chain, key) = identity_files(identity)?;
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            // TLS 1.3 only: kithd's server speaks it, and 1.2's code is most of what the remote build adds.
            .with_protocol_versions(&[&rustls::version::TLS13])
            .and_then(|builder| builder.with_root_certificates(roots).with_client_auth_cert(chain, key))
            .map_err(io::Error::other)?,
    );
    *built = Some((identity.to_path_buf(), config.clone()));
    Ok(config)
}

/// The id of the cluster the identity in `dir` is of, from the CA certificate a node's own is
/// checked against ([`dial`]): what is signed for it holds in no other cluster, whatever the node says.
#[cfg(feature = "remote")]
pub fn cluster_id(dir: &Path) -> io::Result<String> {
    cluster_ca(dir).map(|ca| crate::signing::sha256(&ca))
}

#[cfg(not(feature = "remote"))]
pub fn cluster_id(_: &std::path::Path) -> io::Result<String> {
    Err(io::Error::other("this kith was built without the remote feature"))
}

/// The cluster's CA certificate in `dir`: exactly one, as kithd's own reading of its CA (a second one
/// would be trusted without being named).
#[cfg(feature = "remote")]
fn cluster_ca(dir: &Path) -> io::Result<rustls::pki_types::CertificateDer<'static>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let path = dir.join("ca.crt");
    // (Said by its name: this is found while a node is being called, and is none of the node's doing.)
    let unread = |e| io::Error::other(format!("{}, the cluster's CA certificate: {e}", path.display()));
    let cas = CertificateDer::pem_file_iter(&path)
        .map_err(unread)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(unread)?;
    let [ca] = cas.as_slice() else {
        return Err(io::Error::other(format!(
            "{} needs exactly one certificate (the cluster CA), found {}",
            path.display(),
            cas.len()
        )));
    };
    Ok(ca.clone())
}

/// The identity directory `kith identity` leaves: the cluster's ca.crt, and one NAME.crt with
/// its NAME.key. A key that anyone but its owner can read is refused, and named.
#[cfg(feature = "remote")]
fn identity_files(
    dir: &Path,
) -> io::Result<(
    rustls::RootCertStore,
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
)> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let mut keys = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "key") {
            keys.push(path);
        }
    }
    let [key] = keys.as_slice() else {
        let found = keys.len();
        return Err(io::Error::other(format!(
            "identity {} needs exactly one NAME.key, found {found}",
            dir.display()
        )));
    };
    let mode = std::fs::metadata(key)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is readable by others (mode {mode:o}): a key others can read is no secret; run: chmod 600 {}",
                key.display(),
                key.display()
            ),
        ));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cluster_ca(dir)?).map_err(io::Error::other)?;
    let chain = CertificateDer::pem_file_iter(key.with_extension("crt"))
        .map_err(io::Error::other)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(io::Error::other)?;
    Ok((roots, chain, key))
}

#[cfg(all(test, feature = "remote"))]
mod tests {
    use super::*;

    /// A node hangs up on the handshakes past its share from one address (a burst of execs);
    /// those are tried again, and a TLS refusal is not.
    #[test]
    fn a_handshake_the_node_hung_up_on_is_tried_again() {
        let mut tries = 0;
        let done = again(Duration::from_secs(5), || {
            tries += 1;
            match tries {
                1 => Err(io::Error::from(io::ErrorKind::ConnectionReset)),
                2 => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                _ => Ok(tries),
            }
        });
        assert_eq!(done.unwrap(), 3);

        let mut tries = 0;
        let refused = again(Duration::from_secs(5), || {
            tries += 1;
            Err::<(), _>(io::Error::new(io::ErrorKind::InvalidData, "bad certificate"))
        });
        assert!(refused.is_err());
        assert_eq!(tries, 1, "a refusal is said at once");

        let start = Instant::now();
        let gone = again(Duration::from_millis(300), || {
            Err::<(), _>(io::Error::from(io::ErrorKind::ConnectionReset))
        });
        assert!(gone.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "the tries end with the patience"
        );
    }

    /// A write takes what the socket has: when it is full, the rest of its piece waits in TLS. Only
    /// the next write sends that, so a request whose last piece is left there waits for a reply
    /// that kithd cannot send without it. A read (the wait for the reply) must send it first.
    #[test]
    fn a_read_sends_what_a_write_left_in_tls() {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
        use std::net::{TcpListener, TcpStream};

        // A cluster CA and a node certificate for `kith`, as the remote tests make them.
        let ca_params = || {
            let mut params = rcgen::CertificateParams::default();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
            ];
            params
        };
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params().self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params(), &ca_key);
        let node_key = rcgen::KeyPair::generate().unwrap();
        let node = rcgen::CertificateParams::new(vec!["kith".to_string()])
            .unwrap()
            .signed_by(&node_key, &issuer)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = Arc::new(
            ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![node.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(node_key.serialize_der())),
                )
                .unwrap(),
        );
        let client = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        // kithd: it takes the handshake, then reads nothing until the test says so.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (drain, go) = std::sync::mpsc::channel::<()>();
        let kithd = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = ServerConnection::new(server).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).unwrap();
            }
            let mut tls = StreamOwned::new(conn, tcp);
            go.recv().unwrap();
            let (mut total, mut buf) = (0, vec![0u8; 64 << 10]);
            while let Ok(n) = tls.read(&mut buf) {
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });

        let mut tcp = TcpStream::connect(addr).unwrap();
        let mut conn = ClientConnection::new(client, ServerName::try_from("kith").unwrap()).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).unwrap();
        }
        tcp.set_nonblocking(true).unwrap();
        let mut link = Link {
            tls: StreamOwned::new(conn, tcp),
            patience: None,
            quiet_since: Instant::now(),
        };

        // Writes until one leaves part of its piece in TLS: nothing reads, so the socket fills.
        let piece = vec![7u8; PIECE];
        let mut written = 0;
        for _ in 0..4096 {
            written += link.write(&piece).unwrap();
            if link.tls.conn.wants_write() {
                break;
            }
        }
        assert!(
            link.tls.conn.wants_write(),
            "the socket never filled, so nothing was left to send"
        );

        // kithd reads again; the wait for its reply must send what is left.
        drain.send(()).unwrap();
        let started = Instant::now();
        let mut reply = [0u8; 1];
        while link.tls.conn.wants_write() && started.elapsed() < Duration::from_secs(5) {
            let _ = link.read(&mut reply);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !link.tls.conn.wants_write(),
            "a read left part of the request in TLS, unsent"
        );
        drop(link);
        assert_eq!(kithd.join().unwrap(), written, "kithd got every byte kith wrote");
    }
}
