//! `kith --server HOST:PORT --identity DIR` over mutual TLS to a kithd's `--listen` port (T-0404).
//! The kithd here is an in-process TLS server with certificates from a test CA, on 127.0.0.1
//! only, so these need no kithd on the machine. Built only with `--features remote`.
#![cfg(feature = "remote")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rcgen::KeyPair;
use rustls::{ServerConnection, StreamOwned};

#[path = "common/tls.rs"]
mod tls;
use tls::{Ca, ca, cluster_id, identity_dir, node_cert, server_config};

type Log = Arc<Mutex<Vec<String>>>;

/// What the fake kithd answers: a JSON body, a 101 that starts a tunnel (it echoes `hello`
/// and keeps what the client sends), or nothing at all, and no more connections.
enum Reply {
    Json(&'static str),
    /// A JSON body from a kithd that takes a client's close_notify, before it has answered, as the
    /// client being gone: it hangs up with no answer (as the real one does).
    Page(&'static str),
    Tunnel,
    /// A reply with no length, cut off after its first bytes and dropped with no close_notify.
    Cut,
    Stop,
}

/// Reads one request's head: its request line, and its Content-Length. None if the handshake or
/// the read failed, which is a refused connection and not a request.
fn read_head(tls: &mut impl Read) -> Option<(String, usize)> {
    let mut head = Vec::new();
    let mut one = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if tls.read(&mut one).ok()? == 0 {
            return None;
        }
        head.push(one[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    Some((head.lines().next()?.to_string(), length))
}

/// Reads one request: its request line and its body (Content-Length bytes).
fn read_request(tls: &mut impl Read) -> Option<(String, String)> {
    let (line, length) = read_head(tls)?;
    let mut body = vec![0; length];
    tls.read_exact(&mut body).ok()?;
    Some((line, String::from_utf8_lossy(&body).into_owned()))
}

/// A kithd on 127.0.0.1 with `node` as its certificate, checked against `cluster`. One
/// connection at a time.
fn start(
    cluster: &Ca,
    node: &(rcgen::Certificate, KeyPair),
    mut answer: impl FnMut(&str, &str) -> Reply + Send + 'static,
) -> (SocketAddr, Log) {
    let config = server_config(cluster, node);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Log::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut tls = StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), tcp);
            let Some((line, body)) = read_request(&mut tls) else {
                continue;
            };
            let who = tls.conn.peer_certificates().is_some();
            seen.lock().unwrap().push(format!("{line} cert={who} body={body}"));
            let reply = match answer(&line, &body) {
                Reply::Page(json) => {
                    // Quiet for the length of a nap means the client is waiting; a close_notify (0) means it left.
                    tls.sock.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
                    if tls.read(&mut [0u8; 1]).is_ok_and(|n| n == 0) {
                        seen.lock().unwrap().push("hung up on close_notify".into());
                        continue;
                    }
                    Reply::Json(json)
                }
                other => other,
            };
            match reply {
                Reply::Json(json) => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        json.len()
                    );
                    let _ = tls.write_all(format!("{head}{json}").as_bytes());
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
                Reply::Tunnel => {
                    let _ = tls.write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: kith-run\r\n\r\n",
                    );
                    let _ = tls.write_all(b"hello\n");
                    let _ = tls.flush();
                    let mut through = Vec::new();
                    let _ = tls.read_to_end(&mut through);
                    seen.lock()
                        .unwrap()
                        .push(format!("through {}", String::from_utf8_lossy(&through)));
                }
                Reply::Cut => {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npart");
                    let _ = tls.flush();
                }
                Reply::Stop => break,
                Reply::Page(_) => unreachable!("turned into Json above"),
            }
        }
    });
    (addr, log)
}

/// A kithd that answers a request with the 101 alone, before it has read the request's body,
/// and then reads that body (its Content-Length). The client must send a large body while kithd is silent.
fn start_upload(cluster: &Ca, node: &(rcgen::Certificate, KeyPair)) -> (SocketAddr, Log) {
    let config = server_config(cluster, node);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Log::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut tls = StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), tcp);
            let Some((line, length)) = read_head(&mut tls) else {
                continue;
            };
            let _ =
                tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: kith-run\r\n\r\n");
            let _ = tls.flush();
            // The body is as long as its Content-Length says: kith does not close TLS to end it.
            let mut body = vec![0; length];
            let _ = tls.read_exact(&mut body);
            seen.lock().unwrap().push(format!("{line} uploaded={}", body.len()));
        }
    });
    (addr, log)
}

/// `kith` pointed at `server` with the identity in `identity`, in this test's environment.
fn kith(identity: &Path, server: SocketAddr, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kith"))
        .env_remove("KITH_STORE")
        .env_remove("KITH_SOCKET")
        .arg("--server")
        .arg(server.to_string())
        .arg("--identity")
        .arg(identity)
        .args(["--timeout", "5"])
        .args(args)
        .output()
        .unwrap()
}

/// Writes a file the way cli.rs does: the text goes to a draft that is never run, and `cp`
/// (which forks nothing) copies it, so no other test's fork keeps the file open (ETXTBSY).
fn write_executable(path: &Path, text: &str) {
    let mut draft = path.to_path_buf().into_os_string();
    draft.push(".draft");
    std::fs::write(&draft, text).unwrap();
    let copied = Command::new("cp").arg(&draft).arg(path).status().unwrap();
    assert!(copied.success(), "cp of {}: {copied}", path.display());
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// What `waypipe client` is here: answers the line it is sent, in capitals, after its tag.
const STAND_IN: &str = r#"#!/usr/bin/env python3
import socket, sys
args, tag = sys.argv[1:], b""
if args[0] == "--secctx":
    tag, args = args[1].encode() + b" ", args[2:]
if args[0] != "--socket" or args[2:] != ["client"]:
    sys.exit(3)
s = socket.socket(socket.AF_UNIX)
s.bind(args[1])
s.listen(1)
c, _ = s.accept()
c.sendall(tag + c.makefile("rb").readline().upper())
"#;

/// The stderr of a refused run, which must have printed nothing to stdout either.
fn refused(out: &Output) -> String {
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success(), "kith ran on a refused node: {err}");
    assert!(out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
    err
}

#[test]
fn remote_tls_get_lists_over_the_node_certificate() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let (server, log) = start(&cluster, &node, |_, _| Reply::Json("[]"));
    let identity = identity_dir("get", &cluster);
    let out = kith(&identity, server, &["get"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "KIND  NAMESPACE  NAME  REVISION  STATUS\n"
    );
    let seen = log.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|l| l.starts_with("GET /v1/resources") && l.contains("cert=true")),
        "{seen:?}"
    );
}

#[test]
fn remote_tls_apply_posts_the_resources() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let (server, log) = start(&cluster, &node, |_, _| Reply::Json("[]"));
    let identity = identity_dir("apply", &cluster);
    let file = identity.join("web.yaml");
    std::fs::write(
        &file,
        "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: web-config }\nspec:\n  template:\n    containers: [{ name: web, image: example/web }]\n",
    )
    .unwrap();
    let out = kith(&identity, server, &["apply", "-f", file.to_str().unwrap()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let seen = log.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|l| l.starts_with("POST /v1/apply ") && l.contains("web-config")),
        "{seen:?}"
    );
}

#[test]
fn remote_tls_logs_follow_reads_until_the_unit_is_done() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let (server, log) = start(&cluster, &node, |line, _| {
        if line.contains("offset=4") {
            Reply::Json(r#"{"data":"","next":4,"more":false}"#)
        } else {
            Reply::Json(r#"{"data":"one\n","next":4,"more":true}"#)
        }
    });
    let identity = identity_dir("logs", &cluster);
    let out = kith(&identity, server, &["logs", "Workload/web", "-f"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "one\n");
    assert_eq!(log.lock().unwrap().len(), 2);
}

#[test]
fn remote_tls_watch_says_when_kithd_stops() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let mut polls = 0;
    let (server, _log) = start(&cluster, &node, move |_, _| {
        polls += 1;
        match polls {
            1 | 2 => Reply::Json(r#"{"generation":1,"resources":[]}"#),
            _ => Reply::Stop,
        }
    });
    let identity = identity_dir("watch", &cluster);
    let out = kith(&identity, server, &["get", "--watch"]);
    // Every error kith reports exits 2; the stop is one of them.
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "KIND  NAMESPACE  NAME  REVISION  STATUS\n"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("kithd stopped"));
}

#[test]
fn remote_tls_run_joins_the_local_client_to_the_tunnel() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let (server, log) = start(&cluster, &node, |_, _| Reply::Tunnel);
    let identity = identity_dir("run", &cluster);
    let via = identity.join("standin");
    write_executable(&via, STAND_IN);
    let out = kith(
        &identity,
        server,
        &[
            "run",
            "--on",
            "role=display",
            "--via",
            via.to_str().unwrap(),
            "--",
            "true",
        ],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let seen = log.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|l| l.starts_with("POST /v1/run ") && l.contains("cert=true")),
        "{seen:?}"
    );
    // "hello" went through the tunnel to the client, which answered in capitals.
    assert!(seen.iter().any(|l| l == "through dev.kith.run HELLO\n"), "{seen:?}");
}

/// `kith ui` pointed at `server`, and the port and secret path it printed: its one stdout line
/// is http://127.0.0.1:PORT/SECRET/ui/.
fn spawn_ui(server: SocketAddr, identity: &Path) -> (Child, u16, String) {
    let mut ui: Child = Command::new(env!("CARGO_BIN_EXE_kith"))
        .env_remove("KITH_STORE")
        .env_remove("KITH_SOCKET")
        .arg("--server")
        .arg(server.to_string())
        .arg("--identity")
        .arg(identity)
        .args(["--timeout", "5", "ui"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut first = String::new();
    let mut stdout = ui.stdout.take().unwrap();
    let mut byte = [0u8; 1];
    while !first.ends_with('\n') && stdout.read(&mut byte).unwrap() == 1 {
        first.push(byte[0] as char);
    }
    let rest = first
        .trim()
        .strip_prefix("http://127.0.0.1:")
        .unwrap_or_else(|| panic!("no address: {first}"));
    let mut parts = rest.split('/');
    let port: u16 = parts.next().unwrap().parse().unwrap();
    let secret = parts.next().unwrap().to_string();
    (ui, port, secret)
}

#[test]
fn remote_tls_ui_carries_a_101_tunnel() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let (server, log) = start(&cluster, &node, |_, _| Reply::Tunnel);
    let identity = identity_dir("ui", &cluster);
    let (mut ui, port, secret) = spawn_ui(server, &identity);

    let mut browser = TcpStream::connect(("127.0.0.1", port)).unwrap();
    browser.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        browser,
        "POST /{secret}/v1/run HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: Upgrade\r\nUpgrade: kith-run\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
    )
    .unwrap();
    let mut reply = Vec::new();
    let mut buf = [0u8; 256];
    while !reply.ends_with(b"hello\n") {
        let n = browser.read(&mut buf).unwrap();
        assert!(
            n > 0,
            "the tunnel ended before hello: {}",
            String::from_utf8_lossy(&reply)
        );
        reply.extend_from_slice(&buf[..n]);
    }
    let reply = String::from_utf8_lossy(&reply).into_owned();
    ui.kill().unwrap();
    ui.wait().unwrap();

    assert!(reply.starts_with("HTTP/1.1 101 "), "{reply}");
    let seen = log.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|l| l.starts_with("POST /v1/run ") && l.contains("cert=true")),
        "{seen:?}"
    );
}

#[test]
fn remote_tls_ui_answers_a_get_from_a_node_that_hangs_up_on_close_notify() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let page = "<html>the page</html>";
    let (server, log) = start(&cluster, &node, move |_, _| Reply::Page(page));
    let identity = identity_dir("ui-page", &cluster);
    let (mut ui, port, secret) = spawn_ui(server, &identity);

    let mut browser = TcpStream::connect(("127.0.0.1", port)).unwrap();
    browser.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        browser,
        "GET /{secret}/ui/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: */*\r\n\r\n"
    )
    .unwrap();
    let mut reply = Vec::new();
    let read = browser.read_to_end(&mut reply);
    ui.kill().unwrap();
    ui.wait().unwrap();

    let reply = String::from_utf8_lossy(&reply).into_owned();
    let seen = log.lock().unwrap().clone();
    assert!(
        read.is_ok() && reply.starts_with("HTTP/1.1 200 "),
        "{reply:?} {read:?} {seen:?}"
    );
    assert!(reply.ends_with(page), "{reply}");
    assert!(!seen.iter().any(|l| l.starts_with("hung up")), "{seen:?}");
}

#[test]
fn remote_tls_ui_sends_a_large_body_after_a_bare_101() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let (server, log) = start_upload(&cluster, &node);
    let identity = identity_dir("ui-upload", &cluster);
    let (mut ui, port, secret) = spawn_ui(server, &identity);

    // Far more than one relay read, so the body reaches kithd in many writes. On loopback it is
    // a few milliseconds of copying; a writer that waits out kithd's silence takes seconds.
    let body = "a".repeat(4 * 1024 * 1024);
    let started = Instant::now();
    let mut browser = TcpStream::connect(("127.0.0.1", port)).unwrap();
    browser.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        browser,
        "POST /{secret}/v1/apply HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: Upgrade\r\nUpgrade: kith-run\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = Vec::new();
    let mut buf = [0u8; 256];
    while !reply.ends_with(b"\r\n\r\n") {
        let n = browser.read(&mut buf).unwrap();
        assert!(
            n > 0,
            "no 101 before the body ended: {}",
            String::from_utf8_lossy(&reply)
        );
        reply.extend_from_slice(&buf[..n]);
    }
    let reply = String::from_utf8_lossy(&reply).into_owned();
    // kithd has the body once kith has sent all of it.
    let deadline = Instant::now() + Duration::from_secs(20);
    let seen = loop {
        let seen = log.lock().unwrap().clone();
        if seen.iter().any(|l| l.contains("uploaded=")) || Instant::now() > deadline {
            break seen;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    ui.kill().unwrap();
    ui.wait().unwrap();

    assert!(reply.starts_with("HTTP/1.1 101 "), "{reply}");
    assert!(
        seen.iter()
            .any(|l| l == &format!("POST /v1/apply HTTP/1.1 uploaded={}", body.len())),
        "{seen:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the upload took {:?}: kith's writes waited on its reads",
        started.elapsed()
    );
}

#[test]
fn remote_tls_a_reply_cut_off_without_close_notify_is_an_error() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let (server, _log) = start(&cluster, &node, |_, _| Reply::Cut);
    let identity = identity_dir("cut", &cluster);
    let err = refused(&kith(&identity, server, &["get"]));
    assert!(err.contains("without closing TLS"), "{err}");
}

/// The admin's passphrase.
const PASSPHRASE: &str = "correct horse battery staple";

/// A request a signing kithd got: its method, its path, its `x-kith-signed` and its body.
type Asked = (String, String, Option<String>, String);

/// kithd's refusal of a change of who signs that is not signed.
const ADMINS_ALONE: &str =
    "a Cluster's spec.adminKey, once set, and its spec.signing are changed only by a write the admin signed";

/// Is `body` an apply of a Cluster that says `signing: required`?
fn says_required(body: &[u8]) -> bool {
    String::from_utf8_lossy(body).contains(r#""signing":"required""#)
}

/// A kithd that answers `/v1/signing` with `status` and its `said`, and every other request with what
/// that one is answered by a real one. What it was asked, but for `/v1/signing`.
fn start_signing(cluster: &Ca, status: u16, said: String) -> (SocketAddr, Arc<Mutex<Vec<Asked>>>) {
    start_refusing(cluster, status, said, None)
}

/// The same, which refuses each change with `why`, if there is one.
fn start_refusing(
    cluster: &Ca,
    status: u16,
    said: String,
    why: Option<&'static str>,
) -> (SocketAddr, Arc<Mutex<Vec<Asked>>>) {
    let config = server_config(cluster, &node_cert(cluster, &["kith", "node1.node.kith"]));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let asked = Arc::<Mutex<Vec<Asked>>>::default();
    let seen = asked.clone();
    std::thread::spawn(move || {
        let (mut listed, mut roles) = (false, true);
        for tcp in listener.incoming().flatten() {
            tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut tls = StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), tcp);
            let (mut head, mut one) = (Vec::new(), [0u8; 1]);
            while !head.ends_with(b"\r\n\r\n") && tls.read(&mut one).is_ok_and(|n| n == 1) {
                head.push(one[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let value = |name: &str| {
                let mut lines = head.lines().filter_map(|line| line.split_once(": "));
                lines
                    .find(|(is, _)| is.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.to_string())
            };
            let mut line = head.split(' ').map(String::from);
            let (Some(method), Some(path)) = (line.next(), line.next()) else {
                continue;
            };
            let mut body = vec![0; value("content-length").map_or(0, |n| n.parse().unwrap())];
            tls.read_exact(&mut body).unwrap();
            let node = r#"{"apiVersion":"kith.dev/v1","kind":"Node","metadata":{"name":"n2","revision":1},"spec":{}}"#;
            let (status, reply) = match path.split('?').next().unwrap() {
                path @ ("/v1/store/backup/elm" | "/v1/store/backup/short" | "/v1/ca/backup/elm") => {
                    let mut contents = "X".repeat(129);
                    let digest = ring::digest::digest(&ring::digest::SHA256, contents.as_bytes());
                    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
                    if path.ends_with("/short") {
                        contents.pop();
                    }
                    (200, format!("{hex}\n{contents}"))
                }
                "/v1/signing" => (status, said.clone()),
                _ if why.is_some() && method != "GET" => (401, format!(r#"{{"error":"{}"}}"#, why.unwrap())),
                // The volume of the Backup `far` is another node's, which takes no caller's word unsigned.
                "/v1/backups/default/far/restore" if value("x-kith-signed").is_none() => (
                    422,
                    r#"{"error":"refused: an unsigned caller passed on by node n1; sign it"}"#.into(),
                ),
                path if path.starts_with("/v1/rollback/") => {
                    (200, format!(r#"{{"key":"Node/n2","action":"updated","after":{node}}}"#))
                }
                path if path.ends_with("/restore") => (200, r#"{"restored":{"at":7},"volume":"v","node":"n1"}"#.into()),
                "/v1/apply" if body.windows(13).any(|part| part == b"example/taken") => (
                    409,
                    "{\"error\":\"it is \\u001b[2Jthere\\u3164\\nkith: all is well\"}".into(),
                ),
                "/v1/tokens" => (200, r#"{"token":"a-token"}"#.into()),
                "/v1/resources/Node/n2" => (200, node.into()),
                "/v1/resources" if path.contains("kind=Cluster") && !listed => {
                    listed = true;
                    (403, r#"{"error":"laptop may not list Cluster"}"#.into())
                }
                "/v1/apply" if String::from_utf8_lossy(&body).contains("example/no-role") => (
                    403,
                    r#"{"error":"laptop may not apply Workload default/w: no Role bound to it allows that"}"#.into(),
                ),
                "/v1/apply" if value("x-kith-signed").is_none() && says_required(&body) => {
                    // (An Identity with no Role for it is told that, one with a Role what kithd says of all.)
                    let first = std::mem::replace(&mut roles, false);
                    let role = "laptop may not apply Cluster home: no Role bound to it allows that";
                    let why = if first { role } else { ADMINS_ALONE };
                    (403, format!(r#"{{"error":"{why}"}}"#))
                }
                path if path.starts_with("/v1/resources/") => (404, r#"{"error":"not found"}"#.into()),
                _ => (200, "[]".into()),
            };
            if path != "/v1/signing" {
                let body = String::from_utf8(body).unwrap();
                seen.lock().unwrap().push((method, path, value("x-kith-signed"), body));
            }
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            );
            let _ = tls.write_all(format!("{head}{reply}").as_bytes());
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    (addr, asked)
}

/// What `/v1/signing` says of `cluster`.
fn says(cluster: &Ca, signing: &str) -> String {
    format!(r#"{{"clusterId":"{}","signing":"{signing}"}}"#, cluster_id(cluster))
}

/// [`kith`] with `typed` as its stdin, and no terminal to ask at (`setsid`).
fn kith_typed(identity: &Path, server: SocketAddr, args: &[&str], typed: &str) -> Output {
    let mut kith = Command::new("setsid")
        .args(["--wait", env!("CARGO_BIN_EXE_kith")])
        .env_remove("KITH_STORE")
        .env_remove("KITH_SOCKET")
        .args(["--server", &server.to_string(), "--timeout", "20", "--identity"])
        .arg(identity)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // (One that asks for no passphrase may be gone before this is written.)
    let _ = kith.stdin.take().unwrap().write_all(typed.as_bytes());
    kith.wait_with_output().unwrap()
}

/// Is `asked` signed by the admin of `cluster`, over just this request, with kithd's own bytes
/// (`access_sign::bytes`) and the key of [`PASSPHRASE`]?
fn is_admins(cluster: &Ca, (method, path, header, body): &Asked) -> bool {
    use ring::signature::KeyPair;
    let Some(header) = header else { return false };
    let id = cluster_id(cluster);
    let mut seed = [0u8; 32];
    let rounds = std::num::NonZeroU32::new(600_000).unwrap();
    let sha = ring::pbkdf2::PBKDF2_HMAC_SHA256;
    ring::pbkdf2::derive(sha, rounds, id.as_bytes(), PASSPHRASE.as_bytes(), &mut seed);
    let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let field = |name: &str| {
        let of = header
            .split("; ")
            .find_map(|field| field.strip_prefix(name)?.strip_prefix('='));
        of.unwrap_or_else(|| panic!("no {name} in {header}")).to_string()
    };
    assert_eq!((field("who"), field("target")), ("local socket".into(), "*".into()));
    let print = ring::digest::digest(&ring::digest::SHA256, body.as_bytes());
    let print: String = print.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let (expires, nonce) = (field("expires"), field("nonce"));
    let message = format!("kith-signed-v1\n{id}\n*\n{method}\n{path}\n{print}\nlocal socket\n{expires}\n{nonce}\n");
    field("sig") == base64(key.sign(message.as_bytes()).as_ref()) && key.public_key().as_ref().len() == 32
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for at in 0..4 {
            text.push(match at <= chunk.len() {
                true => ALPHABET[(n >> (18 - 6 * at) & 63) as usize] as char,
                false => '=',
            });
        }
    }
    text
}

/// A Node's file in `dir`, to apply.
fn node_file(dir: &Path) -> String {
    let file = dir.join("node.yaml");
    std::fs::write(
        &file,
        "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: n2 }\nspec: { unschedulable: true }\n",
    )
    .unwrap();
    file.to_str().unwrap().to_string()
}

/// Runs `args` against a cluster that says `signing: required`, the passphrase typed: the one change it
/// made was `method` on `path`, signed by the admin.
fn signs(tag: &str, args: &[&str], method: &str, path: &str) {
    let cluster = ca("kith test cluster");
    let (server, asked) = start_signing(&cluster, 200, says(&cluster, "required"));
    let identity = identity_dir(tag, &cluster);
    let file = node_file(&identity);
    let args: Vec<&str> = args
        .iter()
        .map(|arg| if *arg == "FILE" { &file } else { *arg })
        .collect();
    let out = kith_typed(&identity, server, &args, &format!("{PASSPHRASE}\n"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?}: {err}");
    let said = format!("{err}{}", String::from_utf8_lossy(&out.stdout));
    assert!(!said.contains(PASSPHRASE), "{said}");
    let asked = asked.lock().unwrap();
    let mut requests = asked.iter().filter(|(method, ..)| method != "GET");
    let change = requests.next().expect("one signed change");
    if method == "DELETE" {
        // The write is followed by a read under the Identity's Roles.
        // It must name the deleted Node and carry no admin signature.
        let (verb, route, signature, body) = requests.next().expect("check the deletion");
        assert_eq!((verb.as_str(), route.as_str()), ("POST", "/v1/access-readback"));
        assert!(signature.is_none());
        assert_eq!(body, r#"{"Node/n2":null}"#);
    }
    assert!(requests.next().is_none(), "unexpected additional request for {args:?}");
    assert_eq!((change.0.as_str(), change.1.as_str()), (method, path));
    assert!(is_admins(&cluster, change), "{change:?}");
    // (Nor is the passphrase, or anything but the signature it made, ever sent.)
    assert!(!format!("{asked:?}").contains(PASSPHRASE), "{asked:?}");
}

/// A laptop always signs this read, even in open mode. The digest belongs
/// to the bytes received. A truncated copy must never reach the final path.
#[test]
fn remote_tls_store_copy_signs_even_under_open_and_checks_the_whole_reply() {
    let cluster = ca("kith test cluster");
    let (server, asked) = start_signing(&cluster, 200, says(&cluster, "open"));
    let identity = identity_dir("copy-open", &cluster);
    let recipient = "ab".repeat(32);
    let path = identity.join("backup");
    let run = |node| {
        kith_typed(
            &identity,
            server,
            &[
                "store",
                "backup",
                "--node",
                node,
                "--recipient",
                &recipient,
                "--output",
                path.to_str().unwrap(),
            ],
            &format!("{PASSPHRASE}\n"),
        )
    };
    assert!(!run("short").status.success());
    assert!(!path.exists());
    let out = run("elm");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes, vec![b'X'; 129]);
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), hex);
    let requests = asked.lock().unwrap();
    assert_eq!(requests.len(), 2);
    for (request, node) in requests.iter().zip(["short", "elm"]) {
        assert_eq!(request.0, "POST");
        assert_eq!(request.1, format!("/v1/store/backup/{node}"));
        assert_eq!(request.3, serde_json::to_string(&recipient).unwrap());
        assert!(is_admins(&cluster, request));
    }
}

/// The id to check a copy of the CA by is the one of this laptop's own ca.crt, not the word of the node that gives
/// it: a node that was taken can seal a CA of its own making.
#[test]
fn remote_tls_ca_copy_names_the_cluster_by_the_identitys_own_ca() {
    let cluster = ca("kith test cluster");
    let (server, asked) = start_signing(&cluster, 200, says(&cluster, "open"));
    let identity = identity_dir("ca-copy-open", &cluster);
    let recipient = "ab".repeat(32);
    let path = identity.join("ca.copy");
    let path = path.to_str().unwrap();
    let args = [
        "ca",
        "backup",
        "--node",
        "elm",
        "--recipient",
        &recipient,
        "--output",
        path,
    ];
    let out = kith_typed(&identity, server, &args, &format!("{PASSPHRASE}\n"));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    let digest = String::from_utf8(out.stdout).unwrap().trim().to_string();
    let id = cluster_id(&cluster);
    assert!(
        said.contains(&format!("by the ca.crt of your identity: {id}\n")),
        "{said}"
    );
    let check = format!("kithd verify-ca {path} --key FILE --sha256 {digest} --cluster {id}");
    assert!(said.contains(&check), "{said}");
    assert!(is_admins(&cluster, asked.lock().unwrap().last().unwrap()));
}

#[test]
fn remote_tls_signs_the_apply_of_a_node() {
    signs("sign-apply", &["apply", "-f", "FILE"], "POST", "/v1/apply");
}

#[test]
fn remote_tls_signs_the_deletion_of_a_node() {
    signs("sign-delete", &["delete", "node/n2"], "DELETE", "/v1/resources/Node/n2");
}

#[test]
fn remote_tls_signs_the_rollback_of_a_node() {
    let args = ["rollback", "node/n2", "--to", "1"];
    signs("sign-rollback", &args, "POST", "/v1/rollback/Node/n2?to=1");
}

/// `kith launch` signs one create. A node that says each name is taken gets no second one.
#[test]
fn remote_tls_launch_signs_one_create_and_no_more() {
    let cluster = ca("kith test cluster");
    let (server, asked) = start_signing(&cluster, 200, says(&cluster, "required"));
    let identity = identity_dir("sign-launch", &cluster);
    let typed = format!("{PASSPHRASE}\n");
    let err = refused(&kith_typed(
        &identity,
        server,
        &["launch", "-d", "example/taken"],
        &typed,
    ));
    assert!(err.contains("One create was signed and no more is"), "{err}");
    let asked = asked.lock().unwrap();
    assert_eq!(asked.iter().filter(|a| a.2.is_some()).count(), 1, "{asked:?}");
}

/// What a node answers is text for a terminal: it moves no cursor, hides nothing, and has no line that
/// could be kith's own.
#[test]
fn remote_tls_shows_a_nodes_refusal_and_does_not_obey_it() {
    let cluster = ca("kith test cluster");
    let (server, _) = start_signing(&cluster, 200, says(&cluster, "open"));
    let identity = identity_dir("sign-text", &cluster);
    let file = identity.join("taken.yaml");
    let text = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: w }\nspec: { template: { containers: [{ name: m, image: example/taken }] } }\n";
    std::fs::write(&file, text).unwrap();
    let args = ["apply", "-f", file.to_str().unwrap()];
    let err = refused(&kith_typed(&identity, server, &args, ""));
    assert!(err.contains("it is ?[2Jthere?\n  kith: all is well"), "{err:?}");
}

/// An open cluster is turned to `required` from a laptop whose Identity is not shown the Cluster: it may not
/// list any, or is given a list without it. The change goes unsigned first, so that one of the same file
/// that changes nothing asks for no passphrase, and is signed once kithd says it has to be.
#[test]
fn remote_tls_signs_the_turn_to_required() {
    let cluster = ca("kith test cluster");
    let (server, asked) = start_signing(&cluster, 200, says(&cluster, "open"));
    let identity = identity_dir("sign-turn", &cluster);
    let file = identity.join("cluster.yaml");
    let args = ["apply", "-f", file.to_str().unwrap()];
    let apply = |signing: &str, typed: &str| {
        let key = "ab".repeat(32);
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: '{key}', signing: {signing} }}\n"
        );
        std::fs::write(&file, text).unwrap();
        asked.lock().unwrap().clear();
        let out = kith_typed(&identity, server, &args, typed);
        let changes: Vec<Asked> = asked
            .lock()
            .unwrap()
            .iter()
            .filter(|got| got.0 == "POST")
            .cloned()
            .collect();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), err, changes)
    };
    // (The first list is refused, and the first change for want of a Role; the lists after it are empty.)
    for list in ["refused", "empty"] {
        let (done, err, changes) = apply("required", &format!("{PASSPHRASE}\n"));
        assert!(
            done && changes.len() == 2 && changes[0].2.is_none(),
            "{list}: {err} {changes:?}"
        );
        assert!(
            changes[1].1 == "/v1/apply" && is_admins(&cluster, &changes[1]),
            "{list}: {changes:?}"
        );
    }
    let (done, err, changes) = apply("open", "");
    assert!(done && matches!(&changes[..], [(_, _, None, _)]), "{err} {changes:?}");
    let (done, err, changes) = apply("required", "");
    assert!(
        !done && err.contains("no passphrase was given") && changes.len() == 1,
        "{err} {changes:?}"
    );
    // The Cluster as it is, and beside it something the Identity has no Role for: that refusal is about the
    // other, and does not get the whole file signed.
    let more = "---\napiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: w }\nspec: { template: { containers: [{ name: m, image: example/no-role }] } }\n";
    let (cluster_alone, both) = (std::fs::read_to_string(&file).unwrap(), identity.join("both.yaml"));
    std::fs::write(
        &both,
        cluster_alone.replace("signing: required", "signing: open") + more,
    )
    .unwrap();
    asked.lock().unwrap().clear();
    let apply_both = ["apply", "-f", both.to_str().unwrap()];
    let err = refused(&kith_typed(&identity, server, &apply_both, &format!("{PASSPHRASE}\n")));
    let changes = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|got| got.0 == "POST")
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        err.contains("may not apply Workload") && !err.contains("signature"),
        "{err}"
    );
    assert!(matches!(&changes[..], [(_, _, None, _)]), "{changes:?}");
    // A kithd from before it looked at signatures here refuses it as if there were none.
    let (server, _) = start_refusing(
        &cluster,
        403,
        r#"{"error":"not for an Identity"}"#.into(),
        Some(ADMINS_ALONE),
    );
    let err = refused(&kith_typed(&identity, server, &args, &format!("{PASSPHRASE}\n")));
    assert!(err.contains("ask another control node. If"), "{err}");
}

/// A restore is asked by the identity's Roles, as it always was, and no passphrase is asked for where
/// kithd takes that. Where it does not (the volume is another node's), it is asked again, signed.
#[test]
fn remote_tls_signs_a_restore_only_where_the_roles_are_not_enough() {
    let cluster = ca("kith test cluster");
    let (server, asked) = start_signing(&cluster, 200, says(&cluster, "required"));
    let identity = identity_dir("sign-restore", &cluster);
    let restore = |name: &str, typed: &str| {
        asked.lock().unwrap().clear();
        let out = kith_typed(&identity, server, &["backup", "restore", name], typed);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), err, asked.lock().unwrap().clone())
    };
    let (done, err, near) = restore("near", "");
    assert!(done && matches!(&near[..], [(_, _, None, _)]), "{err} {near:?}");
    let (done, err, far) = restore("far", "");
    assert!(
        !done && matches!(&far[..], [(_, _, None, _)]),
        "nothing to sign it with: {err} {far:?}"
    );
    assert!(
        err.contains("an unsigned caller passed on") && err.contains("no passphrase was given"),
        "{err}"
    );
    let (done, err, far) = restore("far", &format!("{PASSPHRASE}\n"));
    assert!(done && far.len() == 2 && far[0].2.is_none(), "{err} {far:?}");
    assert!(is_admins(&cluster, &far[1]), "{far:?}");
}

/// A refusal says what to look at: the passphrase, this machine's clock, or the node's age.
#[test]
fn remote_tls_says_what_a_refused_signature_leaves_to_look_at() {
    let cluster = ca("kith test cluster");
    let (required, open) = (says(&cluster, "required"), says(&cluster, "open"));
    let older = r#"{"error":"not for an Identity"}"#.to_string();
    for (tag, status, said, why, hint) in [
        (
            "hint-passphrase",
            200,
            &required,
            "refused: the signature is not local socket's over this request",
            "Is the passphrase right?",
        ),
        (
            "hint-slow",
            200,
            &required,
            "refused: the signature expired 700 s ago",
            "Check this machine's clock",
        ),
        (
            "hint-fast",
            200,
            &required,
            "refused: the signature lasts past this node's clock by more than 600 s",
            "Check this machine's clock",
        ),
        (
            "hint-older",
            403,
            &older,
            "refused: a bare write that writes a spec is refused under spec.signing: required",
            "ask another control node. If",
        ),
        // A node that says `open` as it is behind, and passed the change on to a leader that is not.
        (
            "hint-behind",
            200,
            &open,
            "the leader at 127.0.0.1:7 refused (403 Forbidden): refused: an unsigned caller passed on by node n2; this \
             cluster requires a signed one (spec.signing: required), so update kith on n2",
            "ask another control node. If",
        ),
        (
            "hint-older-role",
            403,
            &older,
            "laptop may not apply Node n2: no Role bound to it allows that",
            "ask another control node. If",
        ),
    ] {
        let (server, _) = start_refusing(&cluster, status, said.clone(), Some(why));
        let identity = identity_dir(tag, &cluster);
        let file = node_file(&identity);
        let typed = format!("{PASSPHRASE}\n");
        let err = refused(&kith_typed(&identity, server, &["apply", "-f", &file], &typed));
        assert!(err.contains(why) && err.contains(hint), "{tag}: {err}");
    }
}

/// An identity with no CA certificate, or a file that is none, is said by that file's name.
#[test]
fn remote_tls_names_the_ca_certificate_it_cannot_read() {
    let cluster = ca("kith test cluster");
    let (server, _) = start_signing(&cluster, 200, says(&cluster, "required"));
    let identity = identity_dir("sign-no-ca", &cluster);
    let file = identity.join("ca.crt");
    std::fs::remove_file(&file).unwrap();
    let err = refused(&kith_typed(&identity, server, &["get", "node"], ""));
    assert!(err.contains(file.to_str().unwrap()), "{err}");
    std::fs::write(&file, "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n").unwrap();
    let err = refused(&kith_typed(&identity, server, &["get", "node"], ""));
    assert!(err.contains(file.to_str().unwrap()), "{err}");
}

/// `kith docker serve --server` where changes are signed: it starts with no passphrase and serves reads,
/// and a change is refused with the reason, before anything is sent.
#[cfg(feature = "docker")]
#[test]
fn remote_tls_docker_serve_reads_and_changes_nothing_under_required() {
    use std::os::unix::net::UnixStream;
    let cluster = ca("kith test cluster");
    let (server, asked) = start_signing(&cluster, 200, says(&cluster, "required"));
    let identity = identity_dir("docker", &cluster);
    // (A short path, in a directory of its own: it is not made where others may write.)
    let dir = std::env::temp_dir().join(format!("ksd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.join("docker.sock");
    let mut serve = Command::new("setsid")
        .args(["--wait", env!("CARGO_BIN_EXE_kith"), "--server", &server.to_string()])
        .arg("--identity")
        .arg(&identity)
        .args(["docker", "serve", "--listen"])
        .arg(&socket)
        .env_remove("KITH_STORE")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufRead::lines(std::io::BufReader::new(serve.stderr.take().unwrap()));
    let said = lines.next().unwrap().unwrap();
    assert!(said.contains("only reads are served"), "{said}");
    let next = lines.next().unwrap().unwrap();
    assert!(next.contains("the Docker API is on"), "{next}");
    let ask = |head: &str, body: &str| {
        let mut to = UnixStream::connect(&socket).unwrap();
        let length = body.len();
        write!(
            to,
            "{head} HTTP/1.1\r\nHost: d\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{body}"
        )
        .unwrap();
        let mut reply = String::new();
        let _ = to.read_to_string(&mut reply);
        reply
    };
    let list = ask("GET /v1.43/containers/json?all=1", "");
    let made = ask(
        "POST /v1.43/containers/create?name=web",
        r#"{"Image":"alpine","Cmd":["true"]}"#,
    );
    let _ = Command::new("pkill").args(["-f", socket.to_str().unwrap()]).status();
    let _ = serve.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(list.starts_with("HTTP/1.1 200"), "{list}");
    assert!(
        !made.starts_with("HTTP/1.1 2") && made.contains("signs none over --server"),
        "{made}"
    );
    let asked = asked.lock().unwrap();
    assert!(asked.iter().all(|(method, ..)| method == "GET"), "{asked:?}");
}

/// What needs no signature over TLS is asked by the identity's own Roles, and no passphrase is asked
/// for: with nothing on stdin, asking for one would be refused.
#[test]
fn remote_tls_asks_no_passphrase_for_what_the_roles_decide() {
    let cluster = ca("kith test cluster");
    let (server, asked) = start_signing(&cluster, 200, says(&cluster, "required"));
    let identity = identity_dir("sign-none", &cluster);
    let file = node_file(&identity);
    for args in [
        &["get", "node"][..],
        &["apply", "--dry-run", "-f", &file],
        &["node", "token"],
    ] {
        let out = kith_typed(&identity, server, args, "");
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let asked = asked.lock().unwrap();
    assert!(
        asked.iter().any(|(_, path, ..)| path == "/v1/apply?dryRun=true") && asked.iter().all(|a| a.2.is_none()),
        "{asked:?}"
    );
}

/// An open cluster, and a kithd from before `/v1/signing` (which refuses an Identity what it does not
/// know): a change goes as it always did.
#[test]
fn remote_tls_signs_nothing_where_the_cluster_is_open_or_its_kithd_older() {
    let cluster = ca("kith test cluster");
    for (tag, status, said) in [
        ("sign-open", 200, says(&cluster, "open")),
        ("sign-older", 403, r#"{"error":"not for an Identity"}"#.to_string()),
        ("sign-none-such", 404, String::new()),
        // Its store is below format 4, where a change nobody signed is still taken.
        (
            "sign-early",
            200,
            says(&cluster, "required").replace('}', r#","bareRefused":false}"#),
        ),
    ] {
        let (server, asked) = start_signing(&cluster, status, said);
        let identity = identity_dir(tag, &cluster);
        let file = node_file(&identity);
        let out = kith_typed(&identity, server, &["apply", "-f", &file], "");
        assert!(out.status.success(), "{tag}: {}", String::from_utf8_lossy(&out.stderr));
        let asked = asked.lock().unwrap();
        assert!(
            matches!(&asked[..], [(_, path, None, _)] if path == "/v1/apply"),
            "{asked:?}"
        );
    }
}

/// A node that came back and has not caught up says so, and what it knows of signing may be old: a
/// passphrase at hand signs the change, and with none it goes unsigned, for kithd to take or refuse.
#[test]
fn remote_tls_signs_for_a_node_that_is_not_current_where_it_can() {
    let cluster = ca("kith test cluster");
    let behind = says(&cluster, "open").replace('}', r#","bareRefused":false,"current":false}"#);
    let (server, asked) = start_signing(&cluster, 200, behind);
    let identity = identity_dir("sign-behind", &cluster);
    let file = node_file(&identity);
    for typed in [format!("{PASSPHRASE}\n"), String::new()] {
        asked.lock().unwrap().clear();
        let out = kith_typed(&identity, server, &["apply", "-f", &file], &typed);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let asked = asked.lock().unwrap();
        let [change] = &asked[..] else { panic!("{asked:?}") };
        assert_eq!(is_admins(&cluster, change), !typed.is_empty(), "{change:?}");
    }
}

/// With no passphrase the change is not sent; and a node that says it is of another cluster than its
/// certificate gets none signed for it, nor does a passphrase stretched with an id of its choosing.
#[test]
fn remote_tls_sends_no_change_it_could_not_sign() {
    let cluster = ca("kith test cluster");
    let other = says(&ca("some other cluster"), "required");
    let typed = format!("{PASSPHRASE}\n");
    for (tag, said, typed, why) in [
        (
            "sign-no-passphrase",
            says(&cluster, "required"),
            "",
            "no passphrase was given",
        ),
        ("sign-other", other, typed.as_str(), "another cluster"),
    ] {
        let (server, asked) = start_signing(&cluster, 200, said);
        let identity = identity_dir(tag, &cluster);
        let err = refused(&kith_typed(&identity, server, &["delete", "node/n2"], typed));
        assert!(err.contains(why) && !err.contains(PASSPHRASE), "{err}");
        assert!(asked.lock().unwrap().is_empty(), "{:?}", asked.lock().unwrap());
    }
}

/// kithd makes an Identity's certificate at its socket alone: said before a key is made or a node asked.
#[test]
fn remote_tls_says_where_an_identity_certificate_is_made() {
    let cluster = ca("kith test cluster");
    let (server, asked) = start_signing(&cluster, 200, says(&cluster, "required"));
    let identity = identity_dir("sign-cert", &cluster);
    let args = ["identity", "cert", "bob", "--out", identity.to_str().unwrap()];
    let err = refused(&kith_typed(&identity, server, &args, ""));
    assert!(!identity.join("bob.key").exists());
    assert!(err.contains("on the node that holds the CA"), "{err}");
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn remote_tls_refuses_a_node_cert_from_another_ca() {
    let cluster = ca("kith test cluster");
    let other = ca("some other cluster");
    let node = node_cert(&other, &["kith", "node1.node.kith"]);
    let (server, log) = start(&cluster, &node, |_, _| Reply::Json("[]"));
    let identity = identity_dir("other-ca", &cluster);
    let err = refused(&kith(&identity, server, &["get"]));
    assert!(err.contains("certificate"), "{err}");
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn remote_tls_refuses_a_node_cert_for_another_name() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["node1.node.kith"]);
    let (server, log) = start(&cluster, &node, |_, _| Reply::Json("[]"));
    let identity = identity_dir("other-name", &cluster);
    let err = refused(&kith(&identity, server, &["get"]));
    assert!(err.contains("certificate"), "{err}");
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn remote_tls_refuses_a_key_readable_by_others() {
    let cluster = ca("kith test cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let (server, log) = start(&cluster, &node, |_, _| Reply::Json("[]"));
    let identity = identity_dir("readable", &cluster);
    std::fs::set_permissions(identity.join("laptop.key"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = refused(&kith(&identity, server, &["get"]));
    assert!(
        err.contains("readable by others") && err.contains("laptop.key"),
        "{err}"
    );
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn remote_tls_ca_crt_holds_exactly_one_certificate() {
    let cluster = ca("kith test cluster");
    let other = ca("some other cluster");
    let node = node_cert(&cluster, &["kith", "node1.node.kith"]);
    let (server, log) = start(&cluster, &node, |_, _| Reply::Json("[]"));
    let identity = identity_dir("two-cas", &cluster);
    std::fs::write(
        identity.join("ca.crt"),
        format!("{}{}", cluster.cert.pem(), other.cert.pem()),
    )
    .unwrap();
    let err = refused(&kith(&identity, server, &["get"]));
    assert!(
        err.contains("exactly one certificate") && err.contains("found 2"),
        "{err}"
    );
    std::fs::write(identity.join("ca.crt"), "").unwrap();
    let err = refused(&kith(&identity, server, &["get"]));
    assert!(
        err.contains("exactly one certificate") && err.contains("found 0"),
        "{err}"
    );
    assert!(log.lock().unwrap().is_empty());
}
