//! Installing machines from the network (PLAN §4.9, "Network installs"). Off unless
//! someone turns it on (`PUT /v1/netboot`), for an hour at most, for machines named by
//! their network cards' addresses; off again after a restart. While on, this node
//!
//! - answers those machines when they ask the network what to start (PXE). It gives no
//!   addresses: the network's own DHCP server does, and this is the second answer the
//!   firmware waits for, "proxy DHCP": on port 67 to a broadcast, on 4011 when asked there;
//! - serves each of them one file over TFTP, or over HTTP to firmware that boots from a URL
//!   (UEFI HTTP boot: its question says "HTTPClient" and it is answered with the URL, on
//!   port 8069): the network boot file os/build.sh makes
//!   (kernel, installer and image), with that machine's answers written into the place
//!   the file keeps for them: install on the only disk, and join this cluster with a
//!   token made for that machine;
//! - serves each machine once: started again after the install, it finds no answer here
//!   and starts from its disk.
//!
//! Only machines that start by UEFI on x86-64 are answered: kith OS starts no other way.
//!
//! Each machine's file is named with a secret of its own (16 random bytes, made when netboot
//! is turned on), so the MAC alone does not name it: a host on that network cannot fetch it by
//! scanning TFTP or HTTP. It is not hidden from the network: the proxy answer carries the name,
//! and PXE has no way to prove who asks, so a host that sends a question with the machine's MAC
//! is answered with the name, as one that listens is. So the token in the file lets nobody in by
//! itself (`pki::Tokens::hold`): the machine shows a code on its own console, sends it to this node over TLS
//! alone, and joins once somebody who read it there says it (`kith node netboot --approve`). Turned on
//! with `--unattended`, for machines nobody stands at, whoever gets the file could join one node in the
//! machine's place. (The answer to a question with a MAC that is not named is none.)
//
// ponytail: the file (38 MB) is held in memory while this is on, and TFTP sends one block
// per answer: a minute on a slow network (HTTP is the fast way, but only for firmware that has it).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, oneshot};
use tokio::time::Instant;

pub type Mac = [u8; 6];

/// Where the boot file keeps room for a machine's answers, and how much (os/build.sh).
const MARKER: &[u8] = b"#kith-netboot-answers#";
const ROOM: usize = 4096;
/// The longest netboot is on: a join token lasts `pki::TOKEN_LIFE`, and a machine served in the last
/// minute still needs this long of it for its install (download, disk, restart, join).
const INSTALL_MINUTES: u64 = 30;
const MINUTES: u64 = crate::pki::TOKEN_LIFE.as_secs() / 60 - INSTALL_MINUTES;
/// Live TFTP transfers at once: a machine has one, and a few more may be asked for.
const TFTP_TRANSFERS: usize = 8;

/// The port this node serves other nodes on: where a machine installed from here joins.
pub static PORT: OnceLock<u16> = OnceLock::new();

/// Elapsed time bounds a window after a backward clock step. The wall clock
/// also counts suspend time, when the monotonic clock can stand still.
#[derive(Clone, Copy, PartialEq)]
struct Deadline {
    wall: SystemTime,
    mono: Instant,
}

impl Deadline {
    fn after(span: Duration) -> Self {
        Self {
            wall: SystemTime::now() + span,
            mono: Instant::now() + span,
        }
    }

    fn left(self) -> Option<Duration> {
        let wall = self.wall.duration_since(SystemTime::now()).ok()?;
        let mono = self.mono.checked_duration_since(Instant::now())?;
        let left = wall.min(mono);
        (!left.is_zero()).then_some(left)
    }
}

struct Active {
    image: Arc<Vec<u8>>,
    /// Where in `image` the answers go.
    at: usize,
    disk: String,
    /// The machines keep their state encrypted (crypt.rs).
    encrypt: bool,
    /// The serving node's release keys and LAN releases, as they were when netboot was turned on.
    releases: (Vec<String>, bool),
    /// The serving node was started with `--mesh` when netboot was turned on: the machines start
    /// with it too. (Not for a node on the Cluster's switch: the machines follow the Cluster.)
    mesh: bool,
    /// The one network card netboot answers on (`--card`), or none: all of the node's.
    card: Option<String>,
    machines: BTreeMap<Mac, Machine>,
    until: Deadline,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

struct Machine {
    token: String,
    /// The secret its file is named with (`file`): the MAC alone does not name it.
    secret: String,
    /// It has the whole file: it is not answered again.
    served: bool,
    /// The file on its way to it, and the peer it goes to: one at a time, and none once netboot
    /// is off.
    transfer: Option<(SocketAddr, tokio::task::JoinHandle<()>)>,
}

impl Active {
    /// Stop listening and sending. The tasks, for one who waits until their sockets are closed.
    fn stop(self) -> Vec<tokio::task::JoinHandle<()>> {
        let transfers = self
            .machines
            .into_values()
            .filter_map(|machine| machine.transfer.map(|(_, task)| task));
        let tasks: Vec<_> = self.tasks.into_iter().chain(transfers).collect();
        tasks.iter().for_each(|task| task.abort());
        tasks
    }
}

static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

fn active() -> std::sync::MutexGuard<'static, Option<Active>> {
    ACTIVE.lock().expect("nothing panics holding the netboot state")
}

/// `52:54:00:aa:bb:cc` (or with dashes).
pub fn mac(text: &str) -> Option<Mac> {
    let mut mac = [0; 6];
    let mut parts = text.trim().split([':', '-']);
    for byte in &mut mac {
        let hex = |part: &&str| part.len() == 2 && part.bytes().all(|digit| digit.is_ascii_hexdigit());
        let part = parts.next().filter(hex)?;
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

pub fn written(mac: &Mac) -> String {
    mac.map(|byte| format!("{byte:02x}")).join(":")
}

/// The file a machine is told to fetch: its name says whose it is, as TFTP does not, and its
/// secret (32 hex digits, `secret()`) says the one who asks has been told it.
fn file(mac: &Mac, secret: &str) -> String {
    format!(
        "kith-netboot-{}-{secret}.efi",
        mac.map(|byte| format!("{byte:02x}")).concat()
    )
}

/// The machine and the secret that a file's name says (`file`); none for any other name.
fn of(file: &str) -> Option<(Mac, &str)> {
    let name = file
        .trim_start_matches(['/', '\\'])
        .strip_prefix("kith-netboot-")?
        .strip_suffix(".efi")?;
    let (hex, secret) = name.split_once('-')?;
    let mac = (hex.len() == 12 && hex.is_ascii()).then(|| {
        let pairs: Vec<&str> = (0..6).map(|i| &hex[i * 2..i * 2 + 2]).collect();
        mac(&pairs.join(":"))
    })??;
    let secret_ok = secret.len() == 32 && secret.bytes().all(|byte| byte.is_ascii_hexdigit());
    secret_ok.then_some((mac, secret))
}

/// A new secret for a machine's file: 16 random bytes, as hex.
fn secret() -> String {
    crate::pki::hex(&crate::crypt::random::<16>())
}

/// Whether `a` and `b` are the same, without stopping at the first byte that differs.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |bad, (x, y)| bad | (x ^ y)) == 0
}

/// What a machine's firmware asked the network (a DHCP DISCOVER or REQUEST from a PXE client).
#[derive(Debug, PartialEq)]
pub struct Asks {
    pub mac: Mac,
    xid: [u8; 4],
    ciaddr: [u8; 4],
    /// DISCOVER (1) or REQUEST (3).
    kind: u8,
    /// The machine's own id (option 97), to be said back.
    id: Option<Vec<u8>>,
    /// UEFI HTTP boot ("HTTPClient"): it is told a URL, not a TFTP name.
    http: bool,
}

/// Read `packet` as a PXE or UEFI HTTP boot client's question, from a machine that starts by UEFI on x86-64.
pub fn asks(packet: &[u8]) -> Option<Asks> {
    if packet.len() < 240 || packet[0] != 1 || packet[1] != 1 || packet[2] != 6 || packet[236..240] != [99, 130, 83, 99]
    {
        return None;
    }
    let (mut kind, mut pxe, mut http, mut arch, mut id) = (0, false, false, None, None);
    let mut options = &packet[240..];
    while let [code, rest @ ..] = options {
        match (*code, rest) {
            (255, _) => break,
            (0, _) => options = rest,
            (code, [len, rest @ ..]) if rest.len() >= *len as usize => {
                let (value, rest) = rest.split_at(*len as usize);
                match (code, value) {
                    (53, [said]) => kind = *said,
                    (60, class) => (pxe, http) = (class.starts_with(b"PXEClient"), class.starts_with(b"HTTPClient")),
                    (93, [high, low, ..]) => arch = Some(u16::from_be_bytes([*high, *low])),
                    (97, own) => id = Some(own.to_vec()),
                    _ => {}
                }
                options = rest;
            }
            _ => return None,
        }
    }
    // (7 and 9: x86-64 UEFI, as the firmware's makers and the RFC number it; 16: the same by HTTP.)
    let arch_ok = match arch {
        Some(7 | 9) => pxe || http,
        Some(16) => http,
        _ => false,
    };
    (arch_ok && matches!(kind, 1 | 3)).then(|| Asks {
        mac: packet[28..34].try_into().expect("six bytes"),
        xid: packet[4..8].try_into().expect("four bytes"),
        ciaddr: packet[12..16].try_into().expect("four bytes"),
        kind,
        id,
        http,
    })
}

/// The answer: no address (the network's server gives that), but where the file is (`us`)
/// and what it is called.
pub fn answer(asked: &Asks, us: Ipv4Addr, secret: &str) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[..4].copy_from_slice(&[2, 1, 6, 0]);
    packet[4..8].copy_from_slice(&asked.xid);
    // (To be broadcast: the machine may not have its address yet.)
    packet[10] = 0x80;
    packet[12..16].copy_from_slice(&asked.ciaddr);
    packet[20..24].copy_from_slice(&us.octets());
    packet[28..34].copy_from_slice(&asked.mac);
    // (A URL is at most 90 bytes here: it fits the 128 of the file field.)
    let name = if asked.http {
        format!("http://{us}:{HTTP_PORT}/{}", file(&asked.mac, secret))
    } else {
        file(&asked.mac, secret)
    };
    packet[108..108 + name.len()].copy_from_slice(name.as_bytes());
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    // OFFER to a DISCOVER, ACK to a REQUEST.
    packet.extend([53, 1, if asked.kind == 1 { 2 } else { 5 }]);
    packet.extend([54, 4]);
    packet.extend(us.octets());
    // (The class said back is the one asked: HTTP boot firmware ignores an offer without it.)
    let class: &[u8] = if asked.http { b"HTTPClient" } else { b"PXEClient" };
    packet.extend([60, class.len() as u8]);
    packet.extend(class);
    if let Some(id) = asked.id.as_ref().filter(|id| id.len() < 256) {
        packet.extend([97, id.len() as u8]);
        packet.extend(id);
    }
    if asked.http {
        packet.extend([67, name.len() as u8]);
        packet.extend(name.as_bytes());
    } else {
        // (Option 43, PXE's own: 6 = 8, "take the file named, ask no boot server, show no menu".)
        packet.extend([43, 4, 6, 1, 8, 255]);
    }
    packet.push(255);
    packet
}

/// What this node was started with about kith OS releases: the keys it was given (`--release-key`),
/// its state, and `--lan-releases`. Set once, by main, beside `PORT`.
pub static RELEASES: OnceLock<(Vec<String>, std::path::PathBuf, bool)> = OnceLock::new();

/// The release keys this node takes releases from (the ones it was given, else the ones it
/// kept or its image holds) and whether it fetches from the LAN: what a machine installed from
/// here is told to take too. The install answers hold 1 to 8 keys of 64 hex digits: keys that
/// cannot be read, are not such keys or are more are an error, not fewer keys. A machine told
/// of fewer would take the first release's key, whoever's it is (update.rs, `unkeyed`).
fn releases_of(given: Vec<String>, state: &std::path::Path, lan: bool) -> Result<(Vec<String>, bool), String> {
    let (keys, _) = crate::update::keys(given, state).mine().map_err(|e| {
        format!("netboot is not turned on: this node's release keys cannot be given to the machines ({e})")
    })?;
    if let Some(key) = keys.iter().find(|key| crate::release_key(key).is_err()) {
        return Err(format!(
            "netboot is not turned on: `{key}` is one of this node's release keys and is not 64 hex digits"
        ));
    }
    if keys.len() > 8 {
        return Err(format!(
            "netboot is not turned on: this node takes releases from {} keys, and the machines' answers hold 8",
            keys.len()
        ));
    }
    Ok((keys, lan))
}

fn releases() -> Result<(Vec<String>, bool), String> {
    RELEASES.get().map_or_else(
        || Ok(Default::default()),
        |(given, state, lan)| releases_of(given.clone(), state, *lan),
    )
}

/// A machine's answers, as long as the room the file has for them. `keys` and `lan` are the
/// serving node's release keys and LAN releases (`releases`); keys the install parser would
/// refuse are no answers. `mesh` is whether that node was started with `--mesh` (`mesh: true`: a permanent flag on the
/// new node, so not asked for by a node that follows the Cluster's switch, T-1076).
fn answers(
    disk: &str,
    encrypt: bool,
    join: SocketAddr,
    token: &str,
    keys: &[String],
    lan: bool,
    mesh: bool,
) -> Option<Vec<u8>> {
    if keys.len() > 8 || keys.iter().any(|key| crate::release_key(key).is_err()) {
        return None;
    }
    let encrypt = if encrypt { "encrypt: true\n" } else { "" };
    let keys = if keys.is_empty() {
        String::new()
    } else {
        format!("releaseKey: '{}'\n", keys.join(","))
    };
    let lan = if lan { "lanReleases: true\n" } else { "" };
    let mesh = if mesh { "mesh: true\n" } else { "" };
    let mut text =
        format!("disk: {disk}\n{encrypt}{keys}{lan}{mesh}join:\n  address: {join}\n  token: {token}\n").into_bytes();
    (text.len() <= ROOM).then(|| {
        text.resize(ROOM, b'\n');
        text
    })
}

/// `len` bytes of the file from `from`, with `answers` where the file keeps room for them.
fn read(image: &[u8], at: usize, answers: &[u8], from: usize, len: usize) -> Vec<u8> {
    let end = image.len().min(from.saturating_add(len));
    let mut bytes = image.get(from..end).unwrap_or_default().to_vec();
    for (i, byte) in bytes.iter_mut().enumerate() {
        if let Some(theirs) = (from + i).checked_sub(at).and_then(|i| answers.get(i)) {
            *byte = *theirs;
        }
    }
    bytes
}

/// A TFTP read request: the file, and the options asked for (RFC 1350, 2347).
fn request(packet: &[u8]) -> Option<(String, Vec<(String, String)>)> {
    let [0, 1, rest @ ..] = packet else {
        return None;
    };
    let mut words = rest
        .split(|byte| *byte == 0)
        .map(|word| String::from_utf8_lossy(word).into_owned());
    let (file, mode) = (words.next()?, words.next()?);
    let mut options = Vec::new();
    while let (Some(name), Some(value)) = (words.next(), words.next()) {
        options.push((name.to_ascii_lowercase(), value));
    }
    mode.eq_ignore_ascii_case("octet").then_some((file, options))
}

fn refusal(code: u8, why: &str) -> Vec<u8> {
    [&[0, 5, 0, code], why.as_bytes(), &[0]].concat()
}

/// Send `size` bytes, read through `read`, to the machine `socket` is connected to.
async fn send(
    socket: &UdpSocket,
    size: usize,
    options: &[(String, String)],
    read: impl Fn(usize, usize) -> Vec<u8>,
) -> std::io::Result<()> {
    /// One packet, sent again until `wanted` (a block's number) is acknowledged.
    async fn told(socket: &UdpSocket, packet: &[u8], wanted: u16) -> std::io::Result<()> {
        let mut heard = [0; 64];
        for _ in 0..8 {
            socket.send(packet).await?;
            let waited = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    // (An acknowledgement of an earlier block is a late copy: answering
                    // those would send every block twice from then on.)
                    match socket.recv(&mut heard).await? {
                        4.. if heard[..4] == [0, 4, (wanted >> 8) as u8, wanted as u8] => return Ok(()),
                        2.. if heard[..2] == [0, 5] => return Err(std::io::Error::other("the machine gave up")),
                        _ => {}
                    }
                }
            });
            if let Ok(done) = waited.await {
                return done;
            }
        }
        Err(std::io::Error::other("the machine stopped answering"))
    }
    let mut block = 512;
    let mut agreed = Vec::new();
    for (name, value) in options {
        match name.as_str() {
            // (No more than fits a packet on any network: nothing here is put together again.)
            "blksize" => {
                block = value.parse::<usize>().unwrap_or(512).clamp(8, 1428);
                agreed.push(format!("blksize\0{block}\0"));
            }
            "tsize" => agreed.push(format!("tsize\0{size}\0")),
            _ => {}
        }
    }
    if !agreed.is_empty() {
        told(socket, &[&[0, 6], agreed.concat().as_bytes()].concat(), 0).await?;
    }
    // (To a block shorter than the rest, which ends it: an empty one if the size divides.)
    for number in 1..=size / block + 1 {
        let data = read((number - 1) * block, block);
        // (Block numbers are 16 bits and go round: both sides only compare the last one.)
        let number = number as u16;
        told(
            socket,
            &[&[0, 3, (number >> 8) as u8, number as u8], &data[..]].concat(),
            number,
        )
        .await?;
    }
    Ok(())
}

/// What one machine that is named, and has not had the file, is sent (by TFTP or HTTP alike).
struct Wanted {
    mac: Mac,
    image: Arc<Vec<u8>>,
    at: usize,
    disk: String,
    encrypt: bool,
    releases: (Vec<String>, bool),
    mesh: bool,
    token: String,
}

/// The machine's, if it is named, has not had the file, and `secret` is its secret: for any other,
/// no such file.
fn wanted(mac: Mac, secret: &str) -> Option<Wanted> {
    let active = active();
    let active = active.as_ref()?;
    let machine = active
        .machines
        .get(&mac)
        .filter(|machine| !machine.served && same(&machine.secret, secret))?;
    Some(Wanted {
        mac,
        image: active.image.clone(),
        at: active.at,
        disk: active.disk.clone(),
        encrypt: active.encrypt,
        releases: active.releases.clone(),
        mesh: active.mesh,
        token: machine.token.clone(),
    })
}

impl Wanted {
    /// Its answers, for a node joined at `us`, the address the machine reaches this node by.
    fn answers(&self, us: std::net::IpAddr) -> Option<Vec<u8>> {
        let join = SocketAddr::new(us, *PORT.get()?);
        let (keys, lan) = &self.releases;
        let made = answers(&self.disk, self.encrypt, join, &self.token, keys, *lan, self.mesh);
        if made.is_none() {
            eprintln!(
                "kithd: netboot: the answers for {} do not fit in {ROOM} bytes (or hold a key that is none): it is sent nothing",
                written(&self.mac)
            );
        }
        made
    }
}

/// The machine has the whole file: it is not answered again.
fn served(mac: &Mac) {
    if let Some(machine) = active().as_mut().and_then(|active| active.machines.get_mut(mac)) {
        machine.served = true;
    }
    eprintln!(
        "kithd: netboot: {} has the installer: it is not answered again",
        written(mac)
    );
}

/// The secret of a machine not yet served, for the answer to its question (`dhcp`).
fn secret_of(mac: &Mac) -> Option<String> {
    let guard = active();
    let machine = guard.as_ref()?.machines.get(mac).filter(|machine| !machine.served)?;
    Some(machine.secret.clone())
}

/// Whether `mac`'s file may be sent to `peer` now: no transfer of it is live, or the live one goes
/// to `peer`. Another peer's request is no one's to end.
fn may_send(mac: &Mac, peer: SocketAddr) -> bool {
    let guard = active();
    let transfer = guard
        .as_ref()
        .and_then(|active| active.machines.get(mac))
        .and_then(|machine| machine.transfer.as_ref());
    match transfer {
        Some((to, task)) => *to == peer || task.is_finished(),
        None => true,
    }
}

/// Keep `task`, a transfer of `mac`'s file to `peer`, as its live one. The one before it, to the
/// same machine, is aborted: one at a time to a machine, as firmware that asks again has given up on
/// what it asked before. With netboot off (or no such machine) the transfer ends at once.
fn start_transfer(mac: Mac, peer: SocketAddr, task: tokio::task::JoinHandle<()>) {
    let mut guard = active();
    let Some(machine) = guard.as_mut().and_then(|active| active.machines.get_mut(&mac)) else {
        task.abort();
        return;
    };
    if let Some((_, before)) = machine.transfer.replace((peer, task)) {
        before.abort();
    }
}

/// Answer read requests on `socket` (port 69) for as long as netboot is on, with at most
/// `TFTP_TRANSFERS` transfers live at once (`slots`): a request past them is let go, and asked again.
async fn tftp(socket: UdpSocket, slots: Arc<Semaphore>) {
    let mut packet = [0; 1024];
    loop {
        let Ok((len, peer)) = socket.recv_from(&mut packet).await else {
            continue;
        };
        let Some((name, options)) = request(&packet[..len]) else {
            continue;
        };
        let wanted = of(&name).and_then(|(mac, secret)| wanted(mac, secret));
        if wanted.as_ref().is_some_and(|wanted| !may_send(&wanted.mac, peer)) {
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let named = wanted.as_ref().map(|wanted| wanted.mac);
        let transfer = tokio::spawn(async move {
            // (The place is held until the transfer ends, however it ends.)
            let _slot = slot;
            // Each transfer from a port of its own, as TFTP has it.
            let Ok(transfer) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
                return;
            };
            if transfer.connect(peer).await.is_err() {
                return;
            }
            let Some(wanted) = wanted else {
                let _ = transfer.send(&refusal(1, "no such file here")).await;
                return;
            };
            // The node is joined at the address this machine reaches it by.
            let Some(answers) = transfer.local_addr().ok().and_then(|us| wanted.answers(us.ip())) else {
                return;
            };
            let sent = send(&transfer, wanted.image.len(), &options, |from, len| {
                read(&wanted.image, wanted.at, &answers, from, len)
            });
            // (Firmware asks once for the size and gives up, then asks again: only a
            // transfer that ended is a machine that has the file.)
            match sent.await {
                Ok(()) => served(&wanted.mac),
                Err(why) => eprintln!("kithd: netboot: sending to {} ended: {why}", written(&wanted.mac)),
            }
        });
        // (A request that names no machine is answered and done: no transfer is kept for it.)
        if let Some(mac) = named {
            start_transfer(mac, peer, transfer);
        }
    }
}

/// Answer PXE questions heard on `socket`: broadcasts on port 67 (answered by broadcast),
/// or on port 4011, where firmware asks the one it heard from (answered there).
async fn dhcp(socket: UdpSocket, us: Option<Ipv4Addr>) {
    let mut packet = [0; 1500];
    loop {
        let Ok((len, peer)) = socket.recv_from(&mut packet).await else {
            continue;
        };
        let Some(asked) = asks(&packet[..len]) else {
            continue;
        };
        let Some(secret) = secret_of(&asked.mac) else {
            continue;
        };
        let (us, to) = match (us, peer) {
            (Some(us), _) => (us, SocketAddr::from((Ipv4Addr::BROADCAST, 68))),
            // Asked at this node's own address: which one is what a socket to there would use. Only
            // a peer on one of this node's own networks is answered: the answer names the machine's
            // secret, and a routed host that knows a MAC is not to learn it.
            (None, peer) => {
                let SocketAddr::V4(v4) = peer else { continue };
                if !on_link(*v4.ip(), &networks()) {
                    continue;
                }
                let Ok(probe) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
                    continue;
                };
                match (probe.connect(peer).await, probe.local_addr()) {
                    (Ok(()), Ok(SocketAddr::V4(local))) => (*local.ip(), peer),
                    _ => continue,
                }
            }
        };
        let _ = socket.send_to(&answer(&asked, us, &secret), to).await;
    }
}

/// The port the boot file is served on over HTTP, for firmware that boots from a URL.
const HTTP_PORT: u16 = 8069;

/// Connections served at once: the file is a few dozen MB, and one machine needs one. A connection
/// that has not named its machine (pre-auth) gives its place up to a new one when all are taken: the
/// oldest of the source address holding the most pre-auth connections, so one address's flood cannot
/// shut out another's. One that has named its machine keeps its place.
const HTTP_CONNECTIONS: usize = 16;

/// Of the named ones, the most that one machine may hold: a machine needs one, and firmware may keep
/// a second.
const HTTP_PER_PEER: usize = 2;

/// Pre-auth connections from one source address at once: a third is closed at once.
const HTTP_PRE_PER_ADDRESS: usize = 2;

/// The connections open: those not yet naming a machine (`pre`), oldest first, each with its source
/// address and the sender that ends it when it is given up; and the named ones, by machine. Shared by
/// every card's listener.
#[derive(Default)]
struct Open {
    next: u64,
    pre: BTreeMap<u64, (IpAddr, oneshot::Sender<()>)>,
    machines: BTreeMap<Mac, usize>,
}

impl Open {
    fn total(&self) -> usize {
        self.pre.len() + self.machines.values().sum::<usize>()
    }
}

type Slots = Arc<Mutex<Open>>;

/// One from `key`'s count, and the key forgotten when none is left.
fn give_back<K: Ord>(counts: &mut BTreeMap<K, usize>, key: K) {
    if let Some(count) = counts.get_mut(&key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(&key);
        }
    }
}

/// A place for a connection, given back when it is dropped: also when its task panics. Until it
/// names its machine (`name`) it is pre-auth, and can be given up; after, it holds one of that
/// machine's places.
struct Slot {
    open: Slots,
    id: u64,
    machine: Option<Mac>,
}

impl Slot {
    /// Names `mac` for this connection: its place is that machine's, if it has one of its two left
    /// and this place was not given up. False otherwise.
    fn name(&mut self, mac: Mac) -> bool {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let full = open.machines.get(&mac).copied().unwrap_or(0) >= HTTP_PER_PEER;
        if full || !open.pre.contains_key(&self.id) {
            return false;
        }
        open.pre.remove(&self.id);
        *open.machines.entry(mac).or_default() += 1;
        self.machine = Some(mac);
        true
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        // (Only a named one holds a machine's place: a pre-auth one, or one given up, held none.)
        if let (None, Some(mac)) = (open.pre.remove(&self.id), self.machine) {
            give_back(&mut open.machines, mac);
        }
    }
}

/// A place for a new connection from `from`, and the receiver that says it was given up. A third
/// pre-auth connection from one address is refused. When all are taken, the oldest pre-auth
/// connection of the address holding the most pre-auth connections gives its place up (ties go to
/// the oldest); when every one is a named machine's, none, and the connection is refused.
fn admit(open: &Slots, from: IpAddr) -> Option<(Slot, oneshot::Receiver<()>)> {
    let mut counts = open.lock().unwrap_or_else(PoisonError::into_inner);
    if counts.pre.values().filter(|(ip, _)| *ip == from).count() >= HTTP_PRE_PER_ADDRESS {
        return None;
    }
    if counts.total() >= HTTP_CONNECTIONS {
        let mut per_address = BTreeMap::<IpAddr, usize>::new();
        for (ip, _) in counts.pre.values() {
            *per_address.entry(*ip).or_default() += 1;
        }
        let most = per_address.values().copied().max().unwrap_or(0);
        let victim = counts
            .pre
            .iter()
            .find(|(_, (ip, _))| per_address[ip] == most)
            .map(|(id, _)| *id)?;
        let (_, given_up) = counts.pre.remove(&victim)?;
        let _ = given_up.send(());
    }
    let (tx, rx) = oneshot::channel();
    let id = counts.next;
    counts.next += 1;
    counts.pre.insert(id, (from, tx));
    let slot = Slot {
        open: open.clone(),
        id,
        machine: None,
    };
    Some((slot, rx))
}

/// The whole of the request's head must arrive in this long, however it is cut up.
const HTTP_HEAD_SECS: u64 = 10;

/// Serve the boot file to the machines named, over HTTP, on `listener` for as long as netboot is
/// on. Each connection is a task of this one, so they all end with it, and holds a place of `open`
/// until it ends.
///
// ponytail: a hand-read GET and HEAD of one path, no Range (firmware that sends one gets the
// whole file, as HTTP/1.1 allows), no keep-alive; a second GET of one machine's file may run
// beside the first, as a second TFTP read could not.
async fn http(listener: tokio::net::TcpListener, open: Slots) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        while connections.try_join_next().is_some() {}
        // (Closed at once, when it is dropped, if its address has two pre-auth places or every place
        // is a named machine's.)
        let Some((slot, mut given_up)) = admit(&open, peer.ip()) else {
            continue;
        };
        connections.spawn(async move {
            tokio::select! {
                Ok(()) = &mut given_up => {}
                _ = http_connection(stream, slot) => {}
            }
        });
    }
}

/// Each piece of a download (HTTP) must be taken within this long of the one before, or it ends.
const HTTP_STALL: Duration = Duration::from_secs(10);
/// No download outlives the netboot it is part of (half an hour at most: `MINUTES`).
const HTTP_CAP: Duration = Duration::from_secs(MINUTES * 60);

/// `read(from, len)` of a file of `len` bytes to `out`, in pieces. Each piece must be taken within
/// `stall` of the one before and all of it within `cap`: a slow link that keeps going is not cut off.
async fn paced<W: tokio::io::AsyncWrite + Unpin>(
    out: &mut W,
    len: usize,
    read: impl Fn(usize, usize) -> Vec<u8>,
    stall: Duration,
    cap: Duration,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let slow = || std::io::Error::other("the machine is too slow");
    let send = async {
        for from in (0..len).step_by(64 << 10) {
            for piece in read(from, 64 << 10).chunks(8 << 10) {
                tokio::time::timeout(stall, out.write_all(piece))
                    .await
                    .map_err(|_| slow())??;
            }
        }
        Ok(())
    };
    tokio::time::timeout(cap, send).await.map_err(|_| slow())?
}

/// `what` for at most `secs`: a peer that stops reading or writing is let go.
async fn within<T>(secs: u64, what: impl std::future::Future<Output = std::io::Result<T>>) -> std::io::Result<T> {
    tokio::time::timeout(Duration::from_secs(secs), what)
        .await
        .map_err(|_| std::io::Error::other("the machine is too slow"))?
}

/// Bytes sent on `stream` that its peer has not acknowledged: the send queue of the stream's row in
/// /proc/net/tcp, which is what SIOCOUTQ reports (the kernel's written sequence less the one
/// acknowledged; a FIN sent by `shutdown` is one of them). Read by the socket's inode, so no ioctl
/// is needed: the crate forbids `unsafe`.
///
/// None when the connection has no row any more: Linux takes a connection out of the table when it
/// is closed (a close is after every byte is acknowledged, and a reset is also one, which
/// `acknowledged_left` tells apart).
fn unacked(stream: &tokio::net::TcpStream) -> std::io::Result<Option<u64>> {
    use std::os::fd::AsRawFd;
    let missing = |what: &str| std::io::Error::new(std::io::ErrorKind::NotFound, format!("no {what} for the stream"));
    let link = std::fs::read_link(format!("/proc/self/fd/{}", stream.as_raw_fd()))?;
    let inode = link
        .to_str()
        .and_then(|link| link.strip_prefix("socket:["))
        .and_then(|link| link.strip_suffix(']'))
        .ok_or_else(|| missing("socket inode"))?;
    let table = std::fs::read_to_string("/proc/net/tcp")?;
    // (Columns: sl, local, remote, state, tx_queue:rx_queue, timers, retrnsmt, uid, timeout, inode.)
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.get(9) != Some(&inode) {
            continue;
        }
        let queue = cols
            .get(4)
            .and_then(|queue| queue.split(':').next())
            .ok_or_else(|| missing("tx queue"))?;
        return u64::from_str_radix(queue, 16)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
    }
    Ok(None)
}

/// The bytes `stream`'s peer has not acknowledged: `unacked`. With no row, the connection is closed
/// (its last byte and FIN acknowledged, so 0) only if it has no error and no peer address (a closed
/// socket has none: ENOTCONN). A reset or a timeout is an error, and so is a socket still connected
/// with no row: the table is read in chunks, and that is a row missed, not a close.
fn acknowledged_left(stream: &tokio::net::TcpStream) -> std::io::Result<u64> {
    match unacked(stream)? {
        Some(left) => Ok(left),
        None => {
            if let Some(error) = stream.take_error()? {
                return Err(error);
            }
            match stream.peer_addr() {
                Err(e) if e.kind() == std::io::ErrorKind::NotConnected => Ok(0),
                Ok(_) => Err(std::io::Error::other(
                    "the connection has no row in /proc/net/tcp, and is open",
                )),
                Err(e) => Err(e),
            }
        }
    }
}

async fn http_connection(mut stream: tokio::net::TcpStream, mut slot: Slot) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let head = |status: &str, len: usize| {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
        )
    };
    // The request's head (its first line is all that is read of it), at most 8 KiB of it.
    let mut heard = Vec::new();
    let hear = async {
        let mut chunk = [0; 1024];
        while !heard.windows(4).any(|window| window == b"\r\n\r\n") && heard.len() < 8192 {
            match stream.read(&mut chunk).await? {
                0 => return Ok(false),
                len => heard.extend(&chunk[..len]),
            }
        }
        Ok(true)
    };
    // (One limit on all of it, not one per read: a byte every few seconds is no faster.)
    if !within(HTTP_HEAD_SECS, hear).await? {
        return Ok(());
    }
    let line = String::from_utf8_lossy(heard.split(|byte| *byte == b'\r').next().unwrap_or_default()).into_owned();
    let mut words = line.split(' ');
    let (method, path) = (words.next().unwrap_or_default(), words.next().unwrap_or_default());
    let us = stream.local_addr()?.ip();
    let found = matches!(method, "GET" | "HEAD")
        .then(|| of(path))
        .flatten()
        .and_then(|(mac, secret)| wanted(mac, secret))
        .and_then(|wanted| Some((wanted.answers(us)?, wanted)));
    let Some((answers, wanted)) = found else {
        return within(10, stream.write_all(head("404 Not Found", 0).as_bytes())).await;
    };
    // (Its place is its machine's from here: a machine holds two at most, and a third is closed.)
    if !slot.name(wanted.mac) {
        return Ok(());
    }
    let len = wanted.image.len();
    within(10, stream.write_all(head("200 OK", len).as_bytes())).await?;
    if method == "GET" {
        let piece = |from, len| read(&wanted.image, wanted.at, &answers, from, len);
        paced(&mut stream, len, piece, HTTP_STALL, HTTP_CAP).await?;
    }
    stream.shutdown().await?;
    if method == "GET" {
        // (The machine closes when it has it all; a reset says it did not. One that closes late
        // has the file all the same, and so has one that holds the connection open once every byte
        // is acknowledged: a stall with bytes still unacknowledged has not, and is not served.)
        // (Whichever way the wait ends, the bytes it sent must all be acknowledged: after `shutdown`
        // the FIN is the one left. While that count keeps falling a slow link is still taking the
        // file, and it is waited for; it has not fallen for HTTP_STALL, or the transfer has run past
        // HTTP_CAP, and the machine is not served.)
        let started = tokio::time::Instant::now();
        let mut left = acknowledged_left(&stream)?;
        let mut since = started;
        loop {
            let closed =
                match tokio::time::timeout(HTTP_STALL, tokio::io::copy(&mut stream, &mut tokio::io::sink())).await {
                    Ok(Err(e)) => return Err(e),
                    Ok(Ok(_)) => true,
                    Err(_) => false,
                };
            let now = acknowledged_left(&stream)?;
            if now <= 1 {
                break;
            }
            if now < left {
                left = now;
                since = tokio::time::Instant::now();
            }
            if since.elapsed() >= HTTP_STALL || started.elapsed() >= HTTP_CAP {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the machine stopped short of its file",
                ));
            }
            if closed {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        served(&wanted.mac);
    }
    Ok(())
}

/// A TCP listener on `port` of the card named `card` alone, on every address the card has: bound to
/// the device as `dhcp::socket` binds the proxy DHCP's, so another card's address does not answer.
fn card_listener(card: &str, port: u16) -> std::io::Result<tokio::net::TcpListener> {
    use nix::sys::socket::{
        AddressFamily, Backlog, SockFlag, SockType, SockaddrIn, bind, listen, setsockopt, socket, sockopt,
    };
    use std::os::fd::AsRawFd;
    let fd = socket(
        AddressFamily::Inet,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )?;
    setsockopt(&fd, sockopt::BindToDevice, &std::ffi::OsString::from(card))?;
    // (As std's TcpListener::bind sets it: a restart rebinds over the old connections. On TCP two
    // listeners still cannot share a port; the sharing SO_REUSEADDR allows on UDP is the risk.)
    setsockopt(&fd, sockopt::ReuseAddr, &true)?;
    bind(fd.as_raw_fd(), &SockaddrIn::new(0, 0, 0, 0, port))?;
    listen(&fd, Backlog::MAXCONN)?;
    tokio::net::TcpListener::from_std(std::net::TcpListener::from(fd))
}

/// This machine's cards that have an IPv4 address, and it.
fn cards() -> Vec<(String, Ipv4Addr)> {
    let all = nix::ifaddrs::getifaddrs().into_iter().flatten();
    all.filter_map(|card| {
        let address = card.address?.as_sockaddr_in()?.ip();
        (!address.is_loopback()).then_some((card.interface_name, address))
    })
    .collect()
}

/// This machine's IPv4 networks (address and mask). The loopback's is one: no packet from off the
/// machine arrives from it.
fn networks() -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let all = nix::ifaddrs::getifaddrs().into_iter().flatten();
    all.filter_map(|card| {
        Some((
            card.address?.as_sockaddr_in()?.ip(),
            card.netmask?.as_sockaddr_in()?.ip(),
        ))
    })
    .collect()
}

/// Whether `peer` is on one of `networks` (a machine asking at port 4011 is on the PXE segment). A
/// network with no mask (a /0 route-all card) counts as none.
fn on_link(peer: Ipv4Addr, networks: &[(Ipv4Addr, Ipv4Addr)]) -> bool {
    let peer = u32::from(peer);
    networks.iter().any(|&(address, mask)| {
        let mask = u32::from(mask);
        mask != 0 && u32::from(address) & mask == peer & mask
    })
}

/// The cards netboot answers on: all of `cards`, or the one `card` names.
fn pick(cards: Vec<(String, Ipv4Addr)>, card: Option<&str>) -> Result<Vec<(String, Ipv4Addr)>, String> {
    let Some(name) = card else {
        return Ok(cards);
    };
    let chosen: Vec<_> = cards.into_iter().filter(|(card, _)| card == name).collect();
    if chosen.is_empty() {
        return Err(format!("netboot found no card named `{name}` with an IPv4 address"));
    }
    Ok(chosen)
}

/// What the installer on each machine is told: the disk to take (its name, or `only`), whether
/// the state on it is encrypted, and whether the node starts with `--mesh`.
#[derive(Clone, Copy)]
pub struct Install<'a> {
    pub disk: &'a str,
    pub encrypt: bool,
    pub mesh: bool,
}

/// Turn it on: `image` is the network boot file, `machines` the cards' addresses with a
/// join token each. Says what is on, as `status` does.
///
/// `card` is the one network card to answer on (its name, as `ip link` shows it), or all of
/// them.
///
/// `token` is asked for one per machine, once nothing else can refuse.
pub async fn on(
    image: Vec<u8>,
    machines: Vec<Mac>,
    minutes: u64,
    install: Install<'_>,
    card: Option<&str>,
    token: impl Fn() -> Result<String, String>,
) -> Result<serde_json::Value, String> {
    let Install { disk, encrypt, mesh } = install;
    let places = image.windows(MARKER.len()).filter(|window| *window == MARKER);
    if places.count() != 1 {
        return Err("that is not kith's network boot file (os/build.sh makes kith-netboot.efi)".into());
    }
    let at = image.windows(MARKER.len()).position(|window| window == MARKER);
    let at = at.expect("counted above");
    // (The answers are written where the file keeps room for them: a file with less is refused.)
    if image.len() < at + ROOM {
        return Err("that is not kith's network boot file (os/build.sh makes kith-netboot.efi)".into());
    }
    if machines.is_empty() || !(1..=MINUTES).contains(&minutes) || PORT.get().is_none() {
        return Err(format!(
            "netboot needs a node that serves others (--listen), a machine's card address, and 1 to {MINUTES} minutes"
        ));
    }
    let plain = |c: char| c.is_ascii_alphanumeric();
    if disk.is_empty() || !disk.chars().all(plain) {
        return Err(format!("`{disk}` is not a disk's name, or `only`"));
    }
    let releases = releases()?;
    // (Refused before anything is stopped: a netboot that is on stays on for a refused request.)
    // (A card named that this node lacks is refused here too, before anything is stopped.)
    let cards = pick(cards(), card)?;
    if cards.is_empty() {
        return Err("netboot found no card with an IPv4 address to serve HTTP on".into());
    }
    // (Waited for: until a task is gone its socket holds the port.)
    for task in off() {
        let _ = task.await;
    }
    let failed = |what: &'static str| move |e: std::io::Error| format!("netboot cannot listen on {what}: {e}");
    let bound = |address: Ipv4Addr, port: u16| {
        let socket = std::net::UdpSocket::bind((address, port))?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket)
    };
    // (Past off() above: a socket that fails from here on leaves netboot off, the ports being the
    // one that was on; what is refused before off() leaves it on.)
    let (files, asked) = match card {
        // One card named: TFTP and proxy DHCP on that card alone, bound to the device as the PXE
        // sockets are. A socket bound to the device hears the broadcasts the firmware sends, and
        // hears on every address the card has; one bound to an address does neither.
        Some(name) => (
            crate::dhcp::socket(name, 69).map_err(failed("port 69 (TFTP)"))?,
            crate::dhcp::socket(name, 4011).map_err(failed("port 4011"))?,
        ),
        None => (
            bound(Ipv4Addr::UNSPECIFIED, 69).map_err(failed("port 69 (TFTP)"))?,
            bound(Ipv4Addr::UNSPECIFIED, 4011).map_err(failed("port 4011"))?,
        ),
    };
    // HTTP: one listener on the named card, or on each card's own address. The URL the answers give
    // names the address the machine reaches this node by, which is one of them.
    let webs = match card {
        Some(name) => vec![card_listener(name, HTTP_PORT).map_err(failed("port 8069 (HTTP)"))?],
        None => {
            let mut webs = Vec::new();
            for (_, address) in &cards {
                let web = std::net::TcpListener::bind((*address, HTTP_PORT))
                    .and_then(|listener| {
                        listener.set_nonblocking(true)?;
                        tokio::net::TcpListener::from_std(listener)
                    })
                    .map_err(failed("port 8069 (HTTP)"))?;
                webs.push(web);
            }
            webs
        }
    };
    // (The PXE sockets are opened before anything is spawned: one that fails refuses netboot, rather
    // than leaving it on for the cards that did answer. One card named has one socket: its first
    // address is the one the answers name.)
    let answering = if card.is_some() { &cards[..1] } else { &cards[..] };
    let mut pxe = Vec::new();
    for (name, address) in answering {
        let socket = crate::dhcp::socket(name, 67).map_err(|e| format!("netboot cannot answer PXE on {name}: {e}"))?;
        pxe.push((socket, *address));
    }
    let mut held = BTreeMap::new();
    for mac in machines {
        let (token, secret) = (token()?, secret());
        held.insert(
            mac,
            Machine {
                token,
                secret,
                served: false,
                transfer: None,
            },
        );
    }
    let slots = Arc::new(Semaphore::new(TFTP_TRANSFERS));
    let open: Slots = Default::default();
    let mut tasks = vec![tokio::spawn(tftp(files, slots)), tokio::spawn(dhcp(asked, None))];
    tasks.extend(webs.into_iter().map(|web| tokio::spawn(http(web, open.clone()))));
    // ponytail: the addresses are those the cards have now; one that changes while netboot is on
    // is not followed (a machine on it is told a URL that does not answer). Turn netboot on again.
    for (socket, address) in pxe {
        tasks.push(tokio::spawn(dhcp(socket, Some(address))));
    }
    let until = Deadline::after(Duration::from_secs(minutes * 60));
    *active() = Some(Active {
        image: Arc::new(image),
        at,
        disk: disk.to_string(),
        encrypt,
        releases,
        mesh,
        card: card.map(str::to_string),
        machines: held,
        until,
        tasks,
    });
    // Publish the window before its timer can check ownership on another thread.
    // The timer cannot be one of the tasks it waits for when turning netboot off.
    tokio::spawn(watch(until, minutes));
    eprintln!("kithd: netboot: on for {minutes} minutes");
    Ok(status())
}

/// Turn it off: nothing is listened for, and the file and the tokens are let go.
pub fn off() -> Vec<tokio::task::JoinHandle<()>> {
    let Some(active) = active().take() else {
        return Vec::new();
    };
    eprintln!("kithd: netboot: off");
    active.stop()
}

/// `off`, and the wait until its tasks have let their sockets go: what `DELETE /v1/netboot` answers
/// after.
pub async fn off_and_wait() {
    for task in off() {
        let _ = task.await;
    }
}

async fn watch(until: Deadline, minutes: u64) {
    while let Some(left) = until.left() {
        if !is_on(until) {
            return;
        }
        tokio::time::sleep(left.min(Duration::from_secs(5))).await;
    }
    // (Its own netboot only: one turned on since is not this timer's to end. Its tasks are waited
    // for, as off() waits: their sockets are closed when it returns.)
    if let Some(tasks) = expire(until) {
        for task in tasks {
            let _ = task.await;
        }
        eprintln!("kithd: netboot: off again, {minutes} minutes after it was turned on");
    }
}

/// The timer's end: turns netboot off if the one it was set for (`until`) is still the one on, and
/// only then. Gives the tasks to wait for, or none if that one is not on.
fn expire(until: Deadline) -> Option<Vec<tokio::task::JoinHandle<()>>> {
    let mut guard = active();
    if guard.as_ref()?.until != until {
        return None;
    }
    guard.take().map(Active::stop)
}

/// Whether netboot is on, and is the one that `until` was set for.
fn is_on(until: Deadline) -> bool {
    active().as_ref().is_some_and(|active| active.until == until)
}

/// Whether it is on, for how long, and which machines have had the file.
pub fn status() -> serde_json::Value {
    match active().as_ref() {
        None => serde_json::json!({ "on": false }),
        Some(active) => serde_json::json!({
            "on": true,
            "secondsLeft": active.until.left().unwrap_or_default().as_secs(),
            "disk": active.disk,
            "encrypt": active.encrypt,
            // (The one card it answers on, by its name; null when it answers on every card.)
            "card": active.card,
            "machines": active.machines.iter().map(|(mac, machine)| serde_json::json!({
                "mac": written(mac),
                "served": machine.served,
            })).collect::<Vec<_>>(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first disk, not encrypted, no mesh.
    const PLAIN: Install = Install {
        disk: "only",
        encrypt: false,
        mesh: false,
    };

    const CARD: Mac = [0x52, 0x54, 0, 0xaa, 0xbb, 0xcc];
    /// A machine asked for in small blocks.
    const SMALL: Mac = [0x52, 0x54, 0, 0xaa, 0xbb, 0xcd];
    /// A machine that closes its side of the connection after asking, and reads nothing.
    const HALF: Mac = [0x52, 0x54, 0, 0xaa, 0xbb, 0xce];
    /// CARD's secret, and one that is not it (made up).
    const SECRET: &str = "0123456789abcdef0123456789abcdef"; // (made up) pragma: allowlist secret
    const GUESS: &str = "fedcba9876543210fedcba9876543210"; // (made up) pragma: allowlist secret
    /// The tests that turn netboot on share its one state: one at a time.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn machine(served: bool) -> Machine {
        Machine {
            token: "kith1.ab.cd".into(), // (made up) pragma: allowlist secret
            secret: SECRET.into(),
            served,
            transfer: None,
        }
    }

    /// A PXE question from a machine of `mac`, as `discover` makes it.
    fn asking(mac: Mac, class: &[u8], arch: u16, kind: u8) -> Vec<u8> {
        let mut packet = discover(class, arch, kind);
        packet[28..34].copy_from_slice(&mac);
        packet
    }

    /// What firmware sends: a DISCOVER from a PXE client of architecture `arch`.
    fn discover(class: &[u8], arch: u16, kind: u8) -> Vec<u8> {
        let mut packet = vec![0; 240];
        packet[..4].copy_from_slice(&[1, 1, 6, 0]);
        packet[4..8].copy_from_slice(&[1, 2, 3, 4]);
        packet[28..34].copy_from_slice(&CARD);
        packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
        packet.extend([53, 1, kind, 0, 60, class.len() as u8]);
        packet.extend(class);
        packet.extend([93, 2]);
        packet.extend(arch.to_be_bytes());
        packet.extend([97, 3, 0, 7, 7, 255]);
        packet
    }

    #[test]
    fn netboot_port_4011_answers_only_a_peer_on_this_nodes_networks() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let nets = [
            (ip("10.0.5.1"), ip("255.255.255.0")),
            (ip("100.64.0.7"), ip("255.255.255.255")),
        ];
        assert!(on_link(ip("10.0.5.200"), &nets));
        assert!(on_link(ip("100.64.0.7"), &nets));
        assert!(!on_link(ip("10.0.6.200"), &nets), "a routed host is not answered");
        assert!(!on_link(ip("100.64.0.8"), &nets), "a /32 card is its own address only");
        assert!(
            !on_link(ip("8.8.8.8"), &[(ip("10.0.0.1"), ip("0.0.0.0"))]),
            "no mask is no network"
        );
    }

    #[test]
    fn netboot_answers_uefi_pxe_and_nothing_else() {
        let asked = asks(&discover(b"PXEClient:Arch:00007:UNDI:003016", 7, 1)).unwrap();
        assert_eq!(
            (asked.mac, asked.kind, asked.id.as_deref()),
            (CARD, 1, Some(&[0, 7, 7][..]))
        );
        assert!(asks(&discover(b"PXEClient", 9, 3)).is_some());
        // A machine that starts by BIOS, one that only wants an address, a reply, and noise.
        assert_eq!(asks(&discover(b"PXEClient", 0, 1)), None);
        assert_eq!(asks(&discover(b"MSFT 5.0", 7, 1)), None);
        let mut reply = discover(b"PXEClient", 7, 1);
        reply[0] = 2;
        assert_eq!(asks(&reply), None);
        assert_eq!(asks(&[1, 1, 6, 0, 9]), None);
        let mut cut = discover(b"PXEClient", 7, 1);
        cut.truncate(246);
        assert_eq!(asks(&cut), None);

        // The answer gives no address, says where the file is and whose it is.
        let us = Ipv4Addr::new(10, 0, 2, 15);
        let offer = answer(&asked, us, SECRET);
        assert_eq!(offer[..4], [2, 1, 6, 0]);
        assert_eq!(offer[4..8], [1, 2, 3, 4]);
        assert_eq!((&offer[16..20], &offer[20..24]), (&[0; 4][..], &us.octets()[..]));
        assert_eq!(offer[28..34], CARD);
        assert!(offer[108..].starts_with(format!("kith-netboot-525400aabbcc-{SECRET}.efi\0").as_bytes()));
        let options = &offer[240..];
        assert!(options.starts_with(&[53, 1, 2, 54, 4, 10, 0, 2, 15, 60, 9]));
        assert!(options.ends_with(&[97, 3, 0, 7, 7, 43, 4, 6, 1, 8, 255, 255]));
        // To a REQUEST (as on port 4011), an ACK.
        let ack = answer(&asks(&discover(b"PXEClient", 9, 3)).unwrap(), us, SECRET);
        assert_eq!(ack[240..243], [53, 1, 5]);
    }

    #[test]
    fn netboot_names_each_machine_its_file() {
        assert_eq!(mac("52:54:00:AA:bb:cc"), Some(CARD));
        assert_eq!(mac("52-54-00-aa-bb-cc"), Some(CARD));
        for bad in [
            "",
            "52:54:00:aa:bb",
            "52:54:00:aa:bb:cc:dd",
            "52:54:00:aa:bb:zz",
            "5254:00:aa:bb:cc:dd",
        ] {
            assert_eq!(mac(bad), None, "{bad}");
        }
        let named = format!("kith-netboot-525400aabbcc-{SECRET}.efi");
        assert_eq!(file(&CARD, SECRET), named);
        assert_eq!(of(&named), Some((CARD, SECRET)));
        assert_eq!(of(&format!("/{named}")), Some((CARD, SECRET)));
        // The MAC alone names no file, and neither does a secret of the wrong length.
        for other in [
            "kith-netboot.efi",
            "kith-netboot-525400aabbcc.efi",
            "kith-netboot-525400aabbcc-0123.efi",
            "kith-netboot-525400aabbcc-0123456789abcdef0123456789abcdef.efi.sig",
            "../etc/passwd",
            "kith-netboot-5254é0aabbc-0123456789abcdef0123456789abcdef.efi",
        ] {
            assert_eq!(of(other), None, "{other}");
        }
    }

    #[test]
    fn netboot_writes_the_answers_where_the_file_keeps_room() {
        let mut image = vec![b'k'; 100];
        image.extend(MARKER);
        image.extend(vec![b'#'; ROOM - MARKER.len()]);
        image.extend(vec![b'z'; 50]);
        let join = "10.0.2.15:7443".parse().unwrap();
        let answers = answers("only", false, join, "kith1.ab.cd", &[], false, false).unwrap(); // (made up) pragma: allowlist secret
        assert_eq!(answers.len(), ROOM);
        let text = String::from_utf8(answers.clone()).unwrap();
        let told = crate::install::answers(&text).unwrap();
        assert_eq!(told.disk, "only");
        assert_eq!(told.join.unwrap().address, "10.0.2.15:7443");
        // Read in pieces of any size, the file is itself with the answers in their place.
        for piece in [1, 7, 512, 1428, 5000] {
            let mut whole = Vec::new();
            while whole.len() < image.len() {
                whole.extend(read(&image, 100, &answers, whole.len(), piece));
            }
            assert_eq!(whole.len(), image.len());
            assert_eq!(whole[..100], image[..100]);
            assert_eq!(whole[100..100 + ROOM], answers[..]);
            assert_eq!(whole[100 + ROOM..], [b'z'; 50]);
        }
        assert!(read(&image, 100, &answers, image.len(), 512).is_empty());
        // Answers longer than the room are none.
        assert_eq!(
            super::answers(&"x".repeat(ROOM), true, join, "t", &[], false, false),
            None
        );
    }

    /// The serving node's release keys and `lanReleases` are in the answers, read back by the
    /// install parser and onto the new node's command line; keys the parser would refuse, or
    /// more than the room, are no answers at all.
    #[test]
    fn netboot_answers_name_the_release_keys_and_lan_releases_of_the_serving_node() {
        let join: SocketAddr = "10.0.2.15:7443".parse().unwrap();
        let keys = ["a".repeat(64), "0B".repeat(32)];
        let made = answers("only", true, join, "kith1.ab.cd", &keys, true, false).unwrap(); // (made up) pragma: allowlist secret
        assert_eq!(made.len(), ROOM);
        let told = crate::install::answers(&String::from_utf8(made).unwrap()).unwrap();
        assert_eq!(told.release_key.as_deref(), Some(keys.join(",").as_str()));
        assert!(told.lan_releases && told.encrypt && told.join.is_some());
        // Neither: the answers say neither.
        let bare = answers("only", false, join, "t", &[], false, false).unwrap();
        let told = crate::install::answers(&String::from_utf8(bare).unwrap()).unwrap();
        assert!(told.release_key.is_none() && !told.lan_releases && !told.mesh);
        // What the install parser refuses (more than 8, not a key, a way to add a line) is not sent.
        let nine = vec!["a".repeat(64); 9];
        for bad in [
            nine,
            vec!["abc".into()],
            vec![format!("{}'\nencrypt: true", "a".repeat(64))],
        ] {
            assert_eq!(answers("only", false, join, "t", &bad, false, false), None, "{bad:?}");
        }
        // Eight keys fit the room; a disk name that fills it with the keys does not.
        assert!(answers("only", false, join, "t", &vec!["a".repeat(64); 8], true, true).is_some());
        let long = "d".repeat(ROOM - 8 * 65);
        assert_eq!(
            answers(&long, false, join, "t", &vec!["a".repeat(64); 8], true, true),
            None
        );
    }

    /// A serving node started with `--mesh` has the machines start with theirs: `mesh: true` in
    /// the answers, read back by the install parser and on the new node's command line. Without
    /// it (a node on the Cluster's switch) the answers say nothing of the mesh.
    #[test]
    fn netboot_answers_carry_the_mesh_of_the_serving_node() {
        let join: SocketAddr = "10.0.2.15:7443".parse().unwrap();
        let on = answers("only", false, join, "t", &[], false, true).unwrap();
        let told = crate::install::answers(&String::from_utf8(on).unwrap()).unwrap();
        assert!(told.mesh && told.join.is_some());
        let disks = [crate::install::Disk {
            name: "sda".into(),
            bytes: 8 << 30,
            model: String::new(),
            serial: String::new(),
            removable: false,
            logical_block: 512,
        }];
        let (_, config) = crate::install::plan(&told, &disks, 300 << 20, 1 << 20).unwrap();
        assert!(crate::init::configured(&config).1.contains(&"--mesh".to_string()));
        let off = answers("only", false, join, "t", &[], false, false).unwrap();
        assert!(!String::from_utf8(off).unwrap().contains("mesh"));
    }

    /// What the node holds is what the answers carry: the given keys over the kept ones, 8 at
    /// most, a key that is none dropped.
    #[test]
    fn netboot_releases_are_the_nodes_keys_and_lan_releases() {
        let dir = crate::scratch::Scratch::new("kith-netboot-releases");
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let held = |given: &[String]| releases_of(given.to_vec(), &dir, true);
        std::fs::write(dir.join("os-release-keys"), format!("# kept\n{b}\n")).unwrap();
        assert_eq!(held(&[]), Ok((vec![b.clone()], true)));
        assert_eq!(held(std::slice::from_ref(&a)), Ok((vec![a.clone()], true)));
        assert_eq!(held(&vec![a.clone(); 8]).unwrap().0.len(), 8);
        // Past 8, a key that is none, or keys that cannot be read: refused, naming which, not fewer keys.
        let nine = held(&vec![a.clone(); 9]).unwrap_err();
        assert!(nine.contains("9 keys") && nine.contains("not turned on"), "{nine}");
        let bad = held(&["not a key".into(), b.clone()]).unwrap_err();
        assert!(bad.contains("not a key") && bad.contains("64 hex"), "{bad}");
        std::fs::remove_file(dir.join("os-release-keys")).unwrap();
        std::fs::create_dir(dir.join("os-release-keys")).unwrap();
        let unread = held(&[]).unwrap_err();
        assert!(
            unread.contains("cannot be given") && unread.contains("release keys"),
            "{unread}"
        );
    }

    /// A TFTP client as firmware is one: asks with options, acknowledges each block.
    async fn fetch(server: SocketAddr, name: &str, block: usize, lose: usize) -> Result<Vec<u8>, String> {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ask = format!("\0\u{1}{name}\0octet\0blksize\0{block}\0tsize\00\0");
        client.send_to(ask.as_bytes(), server).await.unwrap();
        let (mut packet, mut whole, mut expected, mut seen) = (vec![0; 2000], Vec::new(), 1u16, 0);
        loop {
            let heard = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut packet));
            let (len, from) = heard.await.map_err(|_| "nothing heard")?.unwrap();
            seen += 1;
            // (A network that loses a packet now and then: the server sends it again.)
            if lose > 0 && seen % lose == 0 {
                continue;
            }
            match packet[..len] {
                [0, 6, ..] => {
                    let said = String::from_utf8_lossy(&packet[2..len]).into_owned();
                    assert!(said.contains(&format!("blksize\0{block}\0")), "{said:?}");
                    client.send_to(&[0, 4, 0, 0], from).await.unwrap();
                }
                [0, 3, high, low, ..] => {
                    let number = u16::from_be_bytes([high, low]);
                    if number == expected {
                        whole.extend(&packet[4..len]);
                        expected = expected.wrapping_add(1);
                    }
                    client.send_to(&[0, 4, high, low], from).await.unwrap();
                    if number == expected.wrapping_sub(1) && len - 4 < block {
                        return Ok(whole);
                    }
                }
                [0, 5, _, _, ..] => return Err(String::from_utf8_lossy(&packet[4..len - 1]).into_owned()),
                _ => return Err("something else".into()),
            }
        }
    }

    #[tokio::test]
    async fn netboot_serves_the_file_over_tftp_to_the_machines_named_once() {
        let _serial = SERIAL.lock().await;
        // More blocks of 8 bytes than a block number counts to, so the numbers go round.
        let mut image: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
        image[1000..1000 + MARKER.len()].copy_from_slice(MARKER);
        let _ = PORT.set(7443);
        *active() = Some(Active {
            image: Arc::new(image.clone()),
            at: 1000,
            disk: "only".into(),
            encrypt: false,
            releases: (vec!["c".repeat(64)], true),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(CARD, machine(false)), (SMALL, machine(false))]),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![],
        });
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let serving = tokio::spawn(tftp(socket, Arc::new(Semaphore::new(TFTP_TRANSFERS))));

        // Another machine's file, and any other file, are not here; nor is a machine's file that
        // names no secret, or names a guessed one.
        let other = fetch(server, "kith-netboot-525400000001.efi", 512, 0).await;
        assert_eq!(other.unwrap_err(), "no such file here");
        assert!(fetch(server, "/etc/passwd", 512, 0).await.is_err());
        for refused in ["kith-netboot-525400aabbcc.efi".to_string(), file(&CARD, GUESS)] {
            let heard = fetch(server, &refused, 512, 0).await;
            assert_eq!(heard.unwrap_err(), "no such file here", "{refused}");
        }
        assert_eq!(status()["machines"][0]["served"], false);

        let whole = fetch(server, &file(&CARD, SECRET), 1428, 97).await.unwrap();
        assert_eq!(whole.len(), image.len());
        assert_eq!(whole[..1000], image[..1000]);
        let held = format!(
            "disk: only\nreleaseKey: '{}'\nlanReleases: true\njoin:\n  address: 127.0.0.1:7443\n  token: kith1.ab.cd\n\n",
            "c".repeat(64)
        );
        assert!(whole[1000..].starts_with(held.as_bytes()));
        assert_eq!(whole[1000 + ROOM..], image[1000 + ROOM..]);
        // (The mark is made after the last acknowledgement is heard.)
        for _ in 0..50 {
            if status()["machines"][0]["served"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(status()["machines"][0]["served"], true);

        // It has the file: nobody is given that file, and its token, a second time.
        assert_eq!(
            fetch(server, &file(&CARD, SECRET), 1428, 0).await.unwrap_err(),
            "no such file here"
        );

        let round = fetch(server, &file(&SMALL, SECRET), 8, 0).await.unwrap();
        assert_eq!(round.len(), image.len());
        assert_eq!(round[round.len() - 100..], image[image.len() - 100..]);
        serving.abort();

        // Turned on twice, the second has the ports of the first; a file that is not the
        // boot file, or a card that is not one, costs no token.
        let token = || Ok("kith1.ab.cd".to_string()); // (made up) pragma: allowlist secret
        let none = || -> Result<String, String> { panic!("a token for a refusal") };
        assert!(on(vec![0; 64], vec![CARD], 5, PLAIN, None, none).await.is_err());
        assert!(
            on(
                image.clone(),
                vec![CARD],
                5,
                Install { disk: "../x", ..PLAIN },
                None,
                none
            )
            .await
            .is_err()
        );
        // A boot file with its marker at its very end has no room for the answers.
        let no_room = [vec![0; 64], MARKER.to_vec()].concat();
        assert!(on(no_room, vec![CARD], 5, PLAIN, None, none).await.is_err());
        if on(
            image.clone(),
            vec![CARD],
            5,
            Install { encrypt: true, ..PLAIN },
            None,
            token,
        )
        .await
        .is_ok()
        {
            assert_eq!(
                on(image, vec![CARD], 5, Install { encrypt: true, ..PLAIN }, None, token)
                    .await
                    .unwrap()["on"],
                true
            );
        }
        for task in off() {
            assert!(task.await.unwrap_err().is_cancelled());
        }
        assert_eq!(status()["on"], false);
        assert_eq!(mac("52:54:+0:aa:bb:cc"), None);
    }

    /// Proxy DHCP answers the machines named, once each, and nothing else: the questions it
    /// must not answer come first, so a reply to any of them is heard before the one it must.
    #[tokio::test]
    async fn netboot_proxy_dhcp_answers_the_machines_named_until_they_have_the_file() {
        let _serial = SERIAL.lock().await;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let serving = tokio::spawn(dhcp(server, None));
        *active() = Some(Active {
            image: Arc::new(Vec::new()),
            at: 0,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(CARD, machine(false)), (SMALL, machine(true))]),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![serving],
        });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = [0x52, 0x54, 0, 0, 0, 1];
        for unwanted in [
            asking(other, b"PXEClient", 7, 1),
            asking(SMALL, b"PXEClient", 7, 1),
            asking(CARD, b"PXEClient", 0, 1),
            asking(CARD, b"MSFT 5.0", 7, 1),
        ] {
            client.send_to(&unwanted, server_addr).await.unwrap();
        }
        client
            .send_to(&asking(CARD, b"PXEClient", 7, 1), server_addr)
            .await
            .unwrap();
        let mut packet = [0; 1500];
        let heard = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut packet));
        let (len, from) = heard.await.expect("no answer").unwrap();
        let offer = &packet[..len];
        assert_eq!(from, server_addr);
        assert_eq!(offer[..8], [2, 1, 6, 0, 1, 2, 3, 4]);
        // No address (the network's server gives one); the file is at this node, and is CARD's.
        assert_eq!(offer[16..20], [0; 4]);
        assert_eq!(offer[20..24], [127, 0, 0, 1]);
        assert_eq!(offer[28..34], CARD);
        assert!(offer[108..].starts_with(format!("kith-netboot-525400aabbcc-{SECRET}.efi\0").as_bytes()));
        assert_eq!(offer[240..243], [53, 1, 2]);

        // Once it has the file, its firmware's questions are not answered again.
        active().as_mut().unwrap().machines.get_mut(&CARD).unwrap().served = true;
        client
            .send_to(&asking(CARD, b"PXEClient", 7, 1), server_addr)
            .await
            .unwrap();
        let again = tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut packet)).await;
        assert!(again.is_err(), "answered a machine that has the file");

        for task in off() {
            assert!(task.await.unwrap_err().is_cancelled());
        }
        assert_eq!(status()["on"], false);
    }

    /// The value of DHCP option `code` in `reply`.
    fn option(reply: &[u8], code: u8) -> Option<&[u8]> {
        let mut options = &reply[240..];
        while let [this, rest @ ..] = options {
            match (*this, rest) {
                (255, _) => return None,
                (0, _) => options = rest,
                (_, [len, rest @ ..]) => {
                    let (value, rest) = rest.split_at(*len as usize);
                    if *this == code {
                        return Some(value);
                    }
                    options = rest;
                }
                _ => return None,
            }
        }
        None
    }

    /// A machine that boots by UEFI HTTP says "HTTPClient" and architecture 16: it is answered
    /// with the URL of its file, in the file field and option 67, and not with a TFTP name.
    #[test]
    fn netboot_answers_http_boot_clients_with_a_url() {
        let us = Ipv4Addr::new(10, 0, 2, 15);
        let url = format!("http://10.0.2.15:{HTTP_PORT}/kith-netboot-525400aabbcc-{SECRET}.efi");
        for (class, kind) in [(&b"HTTPClient:Arch:00016:UNDI:003001"[..], 1), (b"HTTPClient", 3)] {
            let asked = asks(&discover(class, 16, kind)).expect("an HTTP boot question is answered");
            let reply = answer(&asked, us, SECRET);
            assert_eq!(reply[..4], [2, 1, 6, 0]);
            assert_eq!(reply[4..8], [1, 2, 3, 4]);
            assert_eq!(reply[16..20], [0; 4]);
            assert_eq!(reply[28..34], CARD);
            assert!(reply[108..].starts_with(format!("{url}\0").as_bytes()));
            assert_eq!(option(&reply, 53), Some(&[if kind == 1 { 2 } else { 5 }][..]));
            assert_eq!(option(&reply, 54), Some(&us.octets()[..]));
            // The class said back is the one asked: firmware ignores an offer that is not.
            assert_eq!(option(&reply, 60), Some(&b"HTTPClient"[..]));
            assert_eq!(option(&reply, 67), Some(url.as_bytes()));
            assert_eq!(option(&reply, 97), Some(&[0, 7, 7][..]));
            // (PXE's own option 43 means nothing to it.)
            assert_eq!(option(&reply, 43), None);
        }
        // Architecture 16 says HTTP: a PXE client of it, and an HTTP client of BIOS, are not answered.
        assert_eq!(asks(&discover(b"PXEClient", 16, 1)), None);
        assert_eq!(asks(&discover(b"HTTPClient", 0, 1)), None);
        // PXE is as it was: a TFTP name and no option 67.
        let pxe = answer(&asks(&discover(b"PXEClient", 7, 1)).unwrap(), us, SECRET);
        assert!(pxe[108..].starts_with(format!("kith-netboot-525400aabbcc-{SECRET}.efi\0").as_bytes()));
        assert_eq!((option(&pxe, 60), option(&pxe, 67)), (Some(&b"PXEClient"[..]), None));
    }

    /// One HTTP/1.1 request to `server`, read to the end: the head and the body.
    async fn get(server: SocketAddr, method: &str, path: &str) -> (String, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(server).await.unwrap();
        let ask = format!("{method} {path} HTTP/1.1\r\nHost: {server}\r\nUser-Agent: UefiHttpBoot\r\n\r\n");
        stream.write_all(ask.as_bytes()).await.unwrap();
        let mut heard = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut heard));
        read.await.expect("the server closes when it is done").unwrap();
        let end = heard.windows(4).position(|w| w == b"\r\n\r\n").expect("a head") + 4;
        (
            String::from_utf8_lossy(&heard[..end]).into_owned(),
            heard[end..].to_vec(),
        )
    }

    #[tokio::test]
    async fn netboot_serves_the_file_over_http_to_the_machines_named_once() {
        let _serial = SERIAL.lock().await;
        let mut image: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
        image[1000..1000 + MARKER.len()].copy_from_slice(MARKER);
        let _ = PORT.set(7443);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        *active() = Some(Active {
            image: Arc::new(image.clone()),
            at: 1000,
            disk: "only".into(),
            encrypt: false,
            releases: (vec!["c".repeat(64)], true),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(CARD, machine(false)), (SMALL, machine(false))]),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![tokio::spawn(http(listener, Default::default()))],
        });

        // Another machine's file, any other file and any other way to ask are not here; nor is a
        // machine's file with no secret in its name, or with a guessed one.
        let guessed = format!("/{}", file(&CARD, GUESS));
        for (method, path) in [
            ("GET", "/kith-netboot-525400000001.efi"),
            ("GET", "/kith-netboot-525400aabbcc.efi"),
            ("GET", guessed.as_str()),
            ("GET", "/etc/passwd"),
            ("GET", "/"),
            ("GET", "/../kith-netboot-525400aabbcc.efi.sig"),
            ("POST", "/kith-netboot-525400aabbcc.efi"),
        ] {
            let (head, body) = get(server, method, path).await;
            assert!(head.starts_with("HTTP/1.1 404 "), "{method} {path}: {head}");
            assert!(body.is_empty(), "{method} {path}");
        }
        assert_eq!(status()["machines"][0]["served"], false);

        // Firmware asks for the length first: HEAD says it and sends no body, and is no download.
        let name = format!("/{}", file(&CARD, SECRET));
        let (head, body) = get(server, "HEAD", &name).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert!(head.contains(&format!("Content-Length: {}\r\n", image.len())), "{head}");
        assert!(body.is_empty());
        assert_eq!(status()["machines"][0]["served"], false);

        let (head, whole) = get(server, "GET", &name).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert!(head.contains(&format!("Content-Length: {}\r\n", image.len())), "{head}");
        assert_eq!(whole.len(), image.len());
        assert_eq!(whole[..1000], image[..1000]);
        let held = format!(
            "disk: only\nreleaseKey: '{}'\nlanReleases: true\njoin:\n  address: 127.0.0.1:7443\n  token: kith1.ab.cd\n\n",
            "c".repeat(64)
        );
        assert!(whole[1000..].starts_with(held.as_bytes()));
        assert_eq!(whole[1000 + ROOM..], image[1000 + ROOM..]);
        // (The mark is made once the last byte is written.)
        for _ in 0..50 {
            if status()["machines"][0]["served"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(status()["machines"][0]["served"], true);
        assert_eq!(status()["machines"][1]["served"], false);

        // It has the file: nobody is given that file, and its token, a second time, nor its length.
        for method in ["GET", "HEAD"] {
            assert!(get(server, method, &name).await.0.starts_with("HTTP/1.1 404 "));
        }
        // The other machine is still served, and by TFTP's rules: its own answers.
        let (head, whole) = get(server, "GET", &format!("/{}", file(&SMALL, SECRET))).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert_eq!(whole[whole.len() - 100..], image[image.len() - 100..]);

        for task in off() {
            assert!(task.await.unwrap_err().is_cancelled());
        }
        assert_eq!(status()["on"], false);
    }

    /// A peer that dribbles its request, a byte now and then, is let go when the head's time is
    /// up, not a read's time after each byte.
    #[tokio::test]
    async fn netboot_http_closes_a_slow_head_after_one_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let serving = tokio::spawn(http(listener, Default::default()));
        let (mut reader, mut writer) = tokio::net::TcpStream::connect(server).await.unwrap().into_split();
        let dribble = tokio::spawn(async move {
            for _ in 0..20 {
                if writer.write_all(b"G").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let began = std::time::Instant::now();
        let mut heard = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(15), reader.read_to_end(&mut heard));
        let _ = read.await.expect("the server lets a slow head go");
        let took = began.elapsed();
        assert!(
            took >= Duration::from_secs(9) && took < Duration::from_secs(12),
            "{took:?}"
        );
        dribble.abort();
        serving.abort();
    }

    /// Netboot on for the HTTP tests, with `machines` and a small file (a whole download fits a
    /// socket's buffer). The address `http` serves on is returned; the test ends it with `off()`.
    fn on_for_http(listener: tokio::net::TcpListener, machines: Vec<(Mac, Machine)>) -> SocketAddr {
        let mut image = vec![7u8; 8000];
        image[1000..1000 + MARKER.len()].copy_from_slice(MARKER);
        let _ = PORT.set(7443);
        let server = listener.local_addr().unwrap();
        *active() = Some(Active {
            image: Arc::new(image),
            at: 1000,
            disk: "only".into(),
            encrypt: false,
            releases: (vec!["c".repeat(64)], true),
            mesh: false,
            card: None,
            machines: machines.into_iter().collect(),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![tokio::spawn(http(listener, Default::default()))],
        });
        server
    }

    /// A client to `server` from `from`, a loopback address of its own (all of 127/8 is this host).
    async fn connect_from(server: SocketAddr, from: &str) -> tokio::net::TcpStream {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        socket.connect(server).await.unwrap()
    }

    /// Pre-auth connections that name no machine take every place, two from each of eight addresses:
    /// a machine's GET from another address is still served, and the oldest of them, the first of
    /// the first address, is the one given up.
    #[tokio::test]
    async fn netboot_pre_auth_connections_do_not_stop_a_valid_get() {
        use tokio::io::AsyncReadExt;
        let _serial = SERIAL.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = on_for_http(listener, vec![(CARD, machine(false))]);
        let mut flood = Vec::new();
        for host in 2..2 + HTTP_CONNECTIONS / HTTP_PRE_PER_ADDRESS {
            for _ in 0..HTTP_PRE_PER_ADDRESS {
                flood.push(connect_from(server, &format!("127.0.0.{host}")).await);
            }
        }
        let (head, body) = get(server, "GET", &format!("/{}", file(&CARD, SECRET))).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert_eq!(body.len(), 8000);
        let given_up = tokio::time::timeout(Duration::from_secs(5), flood[0].read_to_end(&mut Vec::new())).await;
        assert!(
            matches!(given_up, Ok(Ok(0))),
            "the oldest was not given up: {given_up:?}"
        );
        for task in off() {
            let _ = task.await;
        }
    }

    /// A machine holds two places at most: a third connection that names it is closed, and the two
    /// it holds keep theirs.
    #[tokio::test]
    async fn netboot_http_refuses_a_machines_third_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _serial = SERIAL.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = on_for_http(listener, vec![(CARD, machine(false))]);
        let ask = format!("GET /{} HTTP/1.1\r\n\r\n", file(&CARD, SECRET));
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut stream = tokio::net::TcpStream::connect(server).await.unwrap();
            stream.write_all(ask.as_bytes()).await.unwrap();
            // (The first byte of its answer says it is named: the place is the machine's.)
            assert_eq!(stream.read_u8().await.unwrap(), b'H');
            held.push(stream);
        }
        let mut third = tokio::net::TcpStream::connect(server).await.unwrap();
        third.write_all(ask.as_bytes()).await.unwrap();
        let mut heard = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(5), third.read_to_end(&mut heard)).await;
        assert!(matches!(closed, Ok(Ok(0))) && heard.is_empty(), "{closed:?}");
        let mut first = held.remove(0);
        let mut whole = vec![b'H'];
        first.read_to_end(&mut whole).await.unwrap();
        assert!(whole.starts_with(b"HTTP/1.1 200 "), "{whole:?}");
        for task in off() {
            let _ = task.await;
        }
    }

    /// A connection that has named its machine is never given up: the places taken from the others
    /// are the oldest of the address holding the most pre-auth ones, and the named one is served in full.
    #[tokio::test]
    async fn netboot_a_named_connection_is_never_evicted() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _serial = SERIAL.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = on_for_http(listener, vec![(CARD, machine(false))]);
        let mut valid = tokio::net::TcpStream::connect(server).await.unwrap();
        valid
            .write_all(format!("GET /{} HTTP/1.1\r\n\r\n", file(&CARD, SECRET)).as_bytes())
            .await
            .unwrap();
        // (The first byte of its answer says it is named: it is the oldest connection here.)
        let mut heard = vec![valid.read_u8().await.unwrap()];
        // (Sixteen more, two from each of eight addresses: the named one is the seventeenth place.)
        let mut flood = Vec::new();
        for host in 2..2 + HTTP_CONNECTIONS / HTTP_PRE_PER_ADDRESS {
            for _ in 0..HTTP_PRE_PER_ADDRESS {
                flood.push(connect_from(server, &format!("127.0.0.{host}")).await);
            }
        }
        let read = tokio::time::timeout(Duration::from_secs(10), valid.read_to_end(&mut heard)).await;
        assert!(matches!(read, Ok(Ok(_))), "{read:?}");
        let end = heard.windows(4).position(|w| w == b"\r\n\r\n").expect("a head") + 4;
        assert!(heard.starts_with(b"HTTP/1.1 200 "), "{heard:?}");
        assert_eq!(heard.len() - end, 8000, "the named connection was cut short");
        let given_up = tokio::time::timeout(Duration::from_secs(5), flood[0].read_to_end(&mut Vec::new())).await;
        assert!(matches!(given_up, Ok(Ok(0))), "{given_up:?}");
        for task in off() {
            let _ = task.await;
        }
    }

    /// One address's flood never gives up another address's single pre-auth connection: the flood's
    /// own oldest is the one given up, since its address holds the most.
    #[test]
    fn netboot_a_flood_from_one_address_never_evicts_anothers_single_pre_auth() {
        let open = Slots::default();
        let lone_ip: IpAddr = Ipv4Addr::new(127, 0, 0, 9).into();
        let flood_ip: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
        let (_lone, mut lone_given) = admit(&open, lone_ip).expect("a place");
        let mut held = vec![admit(&open, flood_ip).expect("a place")];
        let (_second, _) = admit(&open, flood_ip).expect("a place");
        assert!(admit(&open, flood_ip).is_none(), "a third from one address");
        for host in 10..23u8 {
            held.push(admit(&open, Ipv4Addr::new(127, 0, 0, host).into()).expect("a place"));
        }
        // Sixteen are open: a stranger takes the place the flood's oldest gives up.
        let (_stranger, _) = admit(&open, Ipv4Addr::new(127, 0, 0, 100).into()).expect("a place");
        assert!(held[0].1.try_recv().is_ok(), "the flood's oldest was not given up");
        assert!(
            matches!(lone_given.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
            "another address's single pre-auth connection was given up"
        );
    }

    /// A third pre-auth connection from one address is refused at once, and the two it holds keep
    /// their places; another address still gets one.
    #[test]
    fn netboot_a_third_pre_auth_connection_from_one_address_is_refused() {
        let open = Slots::default();
        let ip: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
        let mut held = vec![admit(&open, ip).expect("a place"), admit(&open, ip).expect("a place")];
        assert!(admit(&open, ip).is_none(), "a third from one address was let in");
        held.push(admit(&open, Ipv4Addr::new(127, 0, 0, 3).into()).expect("a place"));
        let pre = open.lock().unwrap_or_else(PoisonError::into_inner).pre.len();
        assert_eq!(pre, 3, "the refused one took a place");
    }

    /// A 40 KiB file read a kilobyte a second takes 40 seconds, past the old whole-transfer budget
    /// (30 seconds): each 8 KiB piece is taken in 8 seconds, within the stall limit, so it is not cut off.
    #[tokio::test(start_paused = true)]
    async fn netboot_a_slow_steady_transfer_is_not_cut_off() {
        use tokio::io::AsyncReadExt;
        let image: Vec<u8> = (0..40 << 10).map(|i| i as u8).collect();
        let (mut out, mut reader) = tokio::io::duplex(1024);
        let machine = tokio::spawn(async move {
            let mut heard = Vec::new();
            let mut piece = [0; 1024];
            while heard.len() < 40 << 10 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let len = reader.read(&mut piece).await.unwrap();
                heard.extend_from_slice(&piece[..len]);
            }
            heard
        });
        let started = tokio::time::Instant::now();
        let read = |from: usize, len: usize| image[from..(from + len).min(image.len())].to_vec();
        paced(&mut out, image.len(), read, HTTP_STALL, HTTP_CAP).await.unwrap();
        assert!(started.elapsed() > Duration::from_secs(30));
        assert_eq!(machine.await.unwrap(), image);
    }

    /// A machine that takes nothing for longer than the stall limit ends the transfer.
    #[tokio::test(start_paused = true)]
    async fn netboot_a_stalled_transfer_is_cut_off() {
        let image = vec![7u8; 16 << 10];
        let (mut out, _reader) = tokio::io::duplex(1024);
        let read = |from: usize, len: usize| image[from..(from + len).min(image.len())].to_vec();
        let err = paced(&mut out, image.len(), read, HTTP_STALL, HTTP_CAP)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "the machine is too slow");
    }

    /// Turned off, the HTTP port is closed: nothing answers there, not even a refusal. (The listener itself is
    /// looked for, among what this process has open: its port, once free, may be another test's at once.)
    #[tokio::test]
    async fn netboot_http_serves_nothing_after_it_is_off() {
        use std::os::fd::AsRawFd;
        let _serial = SERIAL.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let its = std::fs::read_link(format!("/proc/self/fd/{}", listener.as_raw_fd())).unwrap();
        let is_open = || {
            let mut open = std::fs::read_dir("/proc/self/fd").unwrap().flatten();
            open.any(|fd| std::fs::read_link(fd.path()).is_ok_and(|is| is == its))
        };
        *active() = Some(Active {
            image: Arc::new(vec![0; 64]),
            at: 0,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(CARD, machine(false))]),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![tokio::spawn(http(listener, Default::default()))],
        });
        assert!(tokio::net::TcpStream::connect(server).await.is_ok() && is_open());
        for task in off() {
            assert!(task.await.unwrap_err().is_cancelled());
        }
        assert!(!is_open(), "it listens still");
    }

    /// Sets its flag when dropped: a task holding one is done only once it has let go of it.
    struct Gone(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for Gone {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Turning netboot off by DELETE answers only once its tasks are done: a task still holding its
    /// socket when the answer goes out would let the next PUT find it bound.
    #[tokio::test]
    async fn netboot_off_and_wait_returns_once_the_tasks_are_done() {
        let _serial = SERIAL.lock().await;
        let gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let holder = tokio::spawn({
            let gone = gone.clone();
            async move {
                let _gone = Gone(gone);
                std::future::pending::<()>().await;
            }
        });
        // (Yield so the task holds its guard before it is aborted.)
        tokio::task::yield_now().await;
        *active() = Some(Active {
            image: Arc::new(vec![0; 64]),
            at: 0,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::new(),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![holder],
        });
        off_and_wait().await;
        assert!(
            gone.load(std::sync::atomic::Ordering::SeqCst),
            "the answer went out before the task let go"
        );
        assert_eq!(status()["on"], false);
    }

    /// Netboot is on for half an hour at most (a join token lasts an hour, and a machine served
    /// at the last minute still needs the rest of it for its install), and says how much of that
    /// is left: what is out of bounds is refused before anything is bound or any token is made.
    #[tokio::test]
    async fn netboot_is_on_for_half_an_hour_at_most_and_says_what_is_left() {
        let _serial = SERIAL.lock().await;
        let _ = PORT.set(7443);
        let mut image = vec![0; 64];
        image.extend(MARKER);
        image.extend(vec![0; ROOM]);
        let none = || -> Result<String, String> { panic!("a token for a refusal") };
        for minutes in [0, MINUTES + 1, 60] {
            let refused = on(image.clone(), vec![CARD], minutes, PLAIN, None, none).await;
            let why = refused.expect_err(&format!("{minutes} minutes"));
            assert!(why.contains("1 to 30 minutes"), "{minutes} minutes: {why}");
        }
        assert_eq!(status()["on"], false);

        *active() = Some(Active {
            image: Arc::new(image.clone()),
            at: 64,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::new(),
            until: Deadline::after(Duration::from_secs(MINUTES * 60)),
            tasks: vec![],
        });
        assert!((1790..=1800).contains(&status()["secondsLeft"].as_u64().unwrap()));
        active().as_mut().unwrap().until.wall = SystemTime::now();
        assert_eq!(status()["secondsLeft"], 0);
        let until = active().as_ref().unwrap().until;
        tokio::time::timeout(Duration::from_secs(1), watch(until, MINUTES / 2))
            .await
            .expect("the wall clock deadline must end netboot too");
        assert_eq!(status()["on"], false);
    }

    /// A refusal found before anything is stopped leaves a netboot that is on, on: its machines,
    /// its timer, and no token is made for it.
    #[tokio::test]
    async fn netboot_a_refusal_leaves_a_running_netboot_on() {
        let _serial = SERIAL.lock().await;
        let _ = PORT.set(7443);
        let mut image = vec![0; 64];
        image.extend(MARKER);
        image.extend(vec![0; ROOM]);
        let none = || -> Result<String, String> { panic!("a token for a refusal") };
        *active() = Some(Active {
            image: Arc::new(image.clone()),
            at: 64,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(CARD, machine(false))]),
            until: Deadline::after(Duration::from_secs(MINUTES * 30)),
            tasks: vec![],
        });
        assert!(on(image.clone(), vec![CARD], 0, PLAIN, None, none).await.is_err());
        assert!(
            on(
                image.clone(),
                vec![CARD],
                5,
                Install { disk: "../x", ..PLAIN },
                None,
                none
            )
            .await
            .is_err()
        );
        assert!(on(vec![0; 64], vec![CARD], 5, PLAIN, None, none).await.is_err());
        assert_eq!(status()["on"], true);
        assert!(
            active()
                .as_ref()
                .is_some_and(|active| active.machines.contains_key(&CARD))
        );
        assert!(off().is_empty());
        assert_eq!(status()["on"], false);
    }

    /// A card this node does not have is refused before anything is stopped: a netboot that is on
    /// stays on, with its machines and its timer, and no token is made for it.
    #[tokio::test]
    async fn netboot_a_card_this_node_lacks_is_refused_and_leaves_netboot_on() {
        let _serial = SERIAL.lock().await;
        let _ = PORT.set(7443);
        let mut image = vec![0; 64];
        image.extend(MARKER);
        image.extend(vec![0; ROOM]);
        let none = || -> Result<String, String> { panic!("a token for a refusal") };
        *active() = Some(Active {
            image: Arc::new(image.clone()),
            at: 64,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(CARD, machine(false))]),
            until: Deadline::after(Duration::from_secs(MINUTES * 30)),
            tasks: vec![],
        });
        let why = on(image.clone(), vec![CARD], 5, PLAIN, Some("no-such-card"), none)
            .await
            .expect_err("a card this node lacks");
        assert!(why.contains("no-such-card"), "{why}");
        assert_eq!(status()["on"], true);
        assert!(
            active()
                .as_ref()
                .is_some_and(|active| active.machines.contains_key(&CARD))
        );
        assert!(off().is_empty());
        assert_eq!(status()["on"], false);
    }

    /// Bytes a machine has not acknowledged are counted: a peer that reads none of what the server
    /// sent leaves some unacknowledged, and one that has all of it leaves only the FIN after
    /// `shutdown` (1) to count, which is what a served file is told by.
    #[tokio::test]
    async fn netboot_counts_the_bytes_a_machine_has_not_acknowledged() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let (mut client, mut server) = (client.unwrap(), accepted.unwrap().0);
        let block = vec![7u8; 1 << 16];
        let mut total = 0;
        // (Written until the socket is full: the client reads none of it yet.)
        while total < 64 << 20 {
            match server.try_write(&block) {
                Ok(len) => total += len,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        assert!(
            acknowledged_left(&server).unwrap() > 1,
            "a peer that reads nothing has acknowledged {total} bytes"
        );
        client.read_exact(&mut vec![0; total]).await.unwrap();
        server.shutdown().await.unwrap();
        let mut left = u64::MAX;
        for _ in 0..100 {
            left = acknowledged_left(&server).unwrap();
            if left <= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(left <= 1, "a peer that has it all leaves {left} bytes unacknowledged");
    }

    /// Two ways a connection ends, read by `acknowledged_left`. A normal close, after the server's FIN
    /// is acknowledged, leaves no row in /proc/net/tcp and nothing unacknowledged. A reset leaves no
    /// row either, and is an error: its bytes were never acknowledged, and it says so.
    #[tokio::test]
    async fn netboot_a_closed_connection_is_nothing_unacknowledged_and_a_reset_is_an_error() {
        use nix::sys::socket::{setsockopt, sockopt};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client, accepted) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            (client.unwrap(), accepted.unwrap().0)
        }

        // The normal close: the server shuts its side, the machine reads all and closes.
        let (mut client, mut server) = pair().await;
        server.write_all(b"the file").await.unwrap();
        server.shutdown().await.unwrap();
        let mut heard = Vec::new();
        client.read_to_end(&mut heard).await.unwrap();
        drop(client);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert!(
            unacked(&server).unwrap().is_none(),
            "a closed connection still has a row"
        );
        assert_eq!(acknowledged_left(&server).unwrap(), 0);

        // The reset: the machine closes with SO_LINGER 0, which sends a reset.
        let (client, server) = pair().await;
        setsockopt(
            &client,
            sockopt::Linger,
            &nix::libc::linger {
                l_onoff: 1,
                l_linger: 0,
            },
        )
        .unwrap();
        drop(client);
        for _ in 0..100 {
            if unacked(&server).unwrap().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            unacked(&server).unwrap().is_none(),
            "the reset connection still has a row"
        );
        let error = acknowledged_left(&server).expect_err("a reset is not nothing unacknowledged");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset, "{error}");
    }

    /// `--card` names the one card netboot answers on, and with none named, all of them. A name this
    /// node has no card of is refused.
    #[test]
    fn netboot_answers_on_the_card_named_and_no_other() {
        let cards = vec![
            ("eth0".to_string(), Ipv4Addr::new(10, 0, 0, 2)),
            ("eth1".to_string(), Ipv4Addr::new(10, 1, 0, 2)),
        ];
        assert_eq!(pick(cards.clone(), None).unwrap(), cards);
        assert_eq!(
            pick(cards.clone(), Some("eth1")).unwrap(),
            vec![("eth1".to_string(), Ipv4Addr::new(10, 1, 0, 2))]
        );
        assert!(pick(cards.clone(), Some("eth9")).unwrap_err().contains("eth9"));
        // An empty name is no card: it is refused, not read as every card.
        assert!(pick(cards.clone(), Some("")).is_err());
    }

    /// A machine that stops reading with the end of its file still unacknowledged is not served
    /// (the server's send buffer took what its window did not, and the stall after the file is the
    /// 10 s it is given). One that reads all of its file and holds the connection open is served.
    #[tokio::test]
    async fn netboot_http_a_machine_that_stalls_short_of_its_file_is_not_served() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _serial = SERIAL.lock().await;
        let _ = PORT.set(7443);
        // (Small: all of it goes into the server's send buffer, and little into a small receive one.)
        let mut image = vec![7; 1000];
        image.extend(MARKER);
        image.extend(vec![0; ROOM]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        *active() = Some(Active {
            image: Arc::new(image.clone()),
            at: 1000,
            disk: "only".into(),
            encrypt: false,
            releases: (vec!["c".repeat(64)], true),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(CARD, machine(false)), (SMALL, machine(false)), (HALF, machine(false))]),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![tokio::spawn(http(listener, Default::default()))],
        });
        let connect = |server: SocketAddr| async move {
            use nix::sys::socket::{
                AddressFamily, SockFlag, SockType, SockaddrIn, connect, setsockopt, socket, sockopt,
            };
            use std::os::fd::AsRawFd;
            let SocketAddr::V4(v4) = server else {
                unreachable!("the server is on IPv4")
            };
            let fd = socket(AddressFamily::Inet, SockType::Stream, SockFlag::empty(), None).unwrap();
            setsockopt(&fd, sockopt::RcvBuf, &2048usize).unwrap();
            connect(fd.as_raw_fd(), &SockaddrIn::from(v4)).unwrap();
            let stream = std::net::TcpStream::from(fd);
            stream.set_nonblocking(true).unwrap();
            tokio::net::TcpStream::from_std(stream).unwrap()
        };
        let ask = |name: String| format!("GET /{name} HTTP/1.1\r\nHost: {server}\r\nUser-Agent: UefiHttpBoot\r\n\r\n");

        let mut stalled = connect(server).await;
        stalled.write_all(ask(file(&CARD, SECRET)).as_bytes()).await.unwrap();
        let mut whole = connect(server).await;
        whole.write_all(ask(file(&SMALL, SECRET)).as_bytes()).await.unwrap();
        // One that closes its side after asking, and reads none of it, has not got the file either.
        let mut half = connect(server).await;
        half.write_all(ask(file(&HALF, SECRET)).as_bytes()).await.unwrap();
        half.shutdown().await.unwrap();
        // (The one that reads reads all of it: the head, then the file's bytes.)
        let mut heard: Vec<u8> = Vec::new();
        while heard
            .windows(4)
            .position(|w: &[u8]| w == b"\r\n\r\n")
            .is_none_or(|end| heard.len() < end + 4 + image.len())
        {
            let mut chunk = [0; 4096];
            let len = whole.read(&mut chunk).await.unwrap();
            assert!(len > 0, "the server closed before the file ended");
            heard.extend(&chunk[..len]);
        }

        // (Ten seconds after the files went out, the server has given the stalled one up.)
        tokio::time::sleep(Duration::from_secs(12)).await;
        assert_eq!(
            status()["machines"][0]["served"],
            false,
            "a machine that stopped short of its file"
        );
        assert_eq!(
            status()["machines"][1]["served"],
            true,
            "a machine that has all of its file"
        );
        assert_eq!(
            status()["machines"][2]["served"],
            false,
            "a machine that closed its side and read none of its file"
        );
        drop((stalled, whole, half));
        for task in off() {
            assert!(task.await.unwrap_err().is_cancelled());
        }
    }

    /// A machine that reads all of its file and then closes is served as soon as the server reads the
    /// close. Here the server's FIN is acknowledged before the machine closes, so the connection is
    /// closed and its row in /proc/net/tcp is gone: that is nothing unacknowledged, not an error
    /// (`acknowledged_left`). A row still there, with the FIN as its one unacknowledged byte, is the
    /// other order of close, and is counted the same way.
    #[tokio::test]
    async fn netboot_http_a_machine_that_reads_all_and_closes_is_served() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _serial = SERIAL.lock().await;
        let _ = PORT.set(7443);
        let mut image = vec![7; 1000];
        image.extend(MARKER);
        image.extend(vec![0; ROOM]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        *active() = Some(Active {
            image: Arc::new(image),
            at: 1000,
            disk: "only".into(),
            encrypt: false,
            releases: (vec!["c".repeat(64)], true),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(SMALL, machine(false))]),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![tokio::spawn(http(listener, Default::default()))],
        });
        let mut stream = tokio::net::TcpStream::connect(server).await.unwrap();
        let ask = format!(
            "GET /{} HTTP/1.1\r\nHost: {server}\r\nUser-Agent: UefiHttpBoot\r\n\r\n",
            file(&SMALL, SECRET)
        );
        stream.write_all(ask.as_bytes()).await.unwrap();
        let mut heard = Vec::new();
        // (The server's FIN ends this read; then the machine closes, which the server reads.)
        stream.read_to_end(&mut heard).await.unwrap();
        drop(stream);
        for _ in 0..100 {
            if status()["machines"][0]["served"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(status()["machines"][0]["served"], true);
        for task in off() {
            assert!(task.await.unwrap_err().is_cancelled());
        }
    }

    /// Netboot's status says which card answers: the one `--card` named, or none (every card does).
    #[tokio::test]
    async fn netboot_status_says_which_card_answers() {
        let _serial = SERIAL.lock().await;
        *active() = Some(Active {
            image: Arc::new(vec![]),
            at: 0,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: Some("eth1".into()),
            machines: BTreeMap::new(),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![],
        });
        assert_eq!(status()["card"], "eth1");
        active().as_mut().unwrap().card = None;
        assert!(status()["card"].is_null());
        *active() = None;
    }

    /// A read request for `name` with no options, as firmware sends it.
    fn request_for(name: &str) -> Vec<u8> {
        [&[0, 1][..], name.as_bytes(), b"\0octet\0"].concat()
    }

    /// While one peer's transfer of a machine's file is live, another peer's read request for that
    /// file gets no answer, and the first transfer goes on to the next block as it was.
    #[tokio::test]
    async fn netboot_tftp_ignores_another_peers_request_for_a_live_transfer() {
        let _serial = SERIAL.lock().await;
        let _ = PORT.set(7443);
        *active() = Some(Active {
            image: Arc::new(vec![3; 200_000]),
            at: 0,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(CARD, machine(false))]),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![],
        });
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let serving = tokio::spawn(tftp(socket, Arc::new(Semaphore::new(TFTP_TRANSFERS))));
        let name = file(&CARD, SECRET);

        // The first peer's transfer reads block 1, then waits for its acknowledgement.
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        first.send_to(&request_for(&name), server).await.unwrap();
        let mut packet = [0; 1500];
        let heard = tokio::time::timeout(Duration::from_secs(5), first.recv_from(&mut packet)).await;
        let (_, from) = heard.expect("no first block").unwrap();
        assert_eq!(packet[..4], [0, 3, 0, 1]);

        // Another peer asks for the same file: it is not answered, and the first is not aborted.
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        other.send_to(&request_for(&name), server).await.unwrap();
        let heard = tokio::time::timeout(Duration::from_millis(500), other.recv_from(&mut packet)).await;
        assert!(
            heard.is_err(),
            "answered another peer while a transfer is live: {heard:?}"
        );

        first.send_to(&[0, 4, 0, 1], from).await.unwrap();
        // (Block 1 is sent again after a second without an answer: such a one is not the next block.)
        loop {
            let heard = tokio::time::timeout(Duration::from_secs(5), first.recv_from(&mut packet)).await;
            heard.expect("the first transfer ended").unwrap();
            if packet[..4] != [0, 3, 0, 1] {
                break;
            }
        }
        assert_eq!(packet[..4], [0, 3, 0, 2]);
        serving.abort();
        for task in off() {
            let _ = task.await;
        }
    }

    /// Live TFTP transfers are capped: with no slot free a read request is not answered (firmware
    /// asks again), and once a slot is free the same request is answered.
    #[tokio::test]
    async fn netboot_tftp_caps_its_live_transfers() {
        let _serial = SERIAL.lock().await;
        let _ = PORT.set(7443);
        *active() = Some(Active {
            image: Arc::new(vec![7; 4096]),
            at: 0,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::from([(CARD, machine(false))]),
            until: Deadline::after(Duration::from_secs(60)),
            tasks: vec![],
        });
        let slots = Arc::new(Semaphore::new(0));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let serving = tokio::spawn(tftp(socket, slots.clone()));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let name = file(&CARD, SECRET);
        let mut packet = [0; 600];

        client.send_to(&request_for(&name), server).await.unwrap();
        let heard = tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut packet)).await;
        assert!(heard.is_err(), "answered with no slot free: {heard:?}");
        assert!(active().as_ref().unwrap().machines[&CARD].transfer.is_none());

        slots.add_permits(1);
        client.send_to(&request_for(&name), server).await.unwrap();
        let heard = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut packet)).await;
        heard.expect("no answer with a slot free").unwrap();
        assert_eq!(packet[..4], [0, 3, 0, 1]);
        serving.abort();
        for task in off() {
            let _ = task.await;
        }
    }

    /// A connection that panics gives its place back, pre-auth or named: its machine may have two again.
    #[tokio::test]
    async fn netboot_http_gives_back_the_place_of_a_connection_that_panics() {
        let open = Slots::default();
        let holder = tokio::spawn({
            let open = open.clone();
            async move {
                let loopback = Ipv4Addr::LOCALHOST.into();
                let (mut slot, _) = admit(&open, loopback).expect("a place");
                assert!(slot.name(CARD), "a machine with no place");
                let _pre_auth = admit(&open, loopback).expect("a place");
                panic!("a connection that fails");
            }
        });
        assert!(holder.await.unwrap_err().is_panic());
        let counts = open.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(
            counts.pre.is_empty() && counts.machines.is_empty(),
            "the places of a panicked connection are not given back"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn netboot_expires_after_a_minute_even_with_the_wall_clock_an_hour_behind() {
        let _serial = SERIAL.lock().await;
        let until = Deadline {
            wall: SystemTime::now() + Duration::from_secs(3660),
            ..Deadline::after(Duration::from_secs(60))
        };
        *active() = Some(Active {
            image: Arc::new(Vec::new()),
            at: 0,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::new(),
            until,
            tasks: vec![],
        });
        assert_eq!(status()["secondsLeft"], 60);
        let timer = tokio::spawn(watch(until, 1));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(59)).await;
        assert_eq!(status()["on"], true);
        assert_eq!(status()["secondsLeft"], 1);
        let expired = tokio::time::timeout(Duration::from_secs(2), timer).await;
        assert!(expired.is_ok(), "netboot outlived its monotonic minute");
        expired.unwrap().unwrap();
        assert_eq!(status()["on"], false);
    }

    /// The timer ends the netboot it was set for and no other: one that was turned on after it
    /// is left on.
    #[tokio::test]
    async fn netboot_the_timer_ends_only_its_own_netboot() {
        let _serial = SERIAL.lock().await;
        let until = Deadline::after(Duration::from_secs(60));
        *active() = Some(Active {
            image: Arc::new(Vec::new()),
            at: 0,
            disk: "only".into(),
            encrypt: false,
            releases: Default::default(),
            mesh: false,
            card: None,
            machines: BTreeMap::new(),
            until,
            tasks: vec![],
        });
        let other = Deadline {
            mono: until.mono + Duration::from_secs(1),
            ..until
        };
        assert!(expire(other).is_none());
        assert_eq!(status()["on"], true);
        assert!(expire(until).is_some());
        assert_eq!(status()["on"], false);
    }

    /// Each machine's secret is 32 hex digits and is not the same twice: it names the file.
    #[test]
    fn netboot_secrets_are_random_hex() {
        let (first, second) = (secret(), secret());
        assert!(
            first.len() == 32 && first.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{first}"
        );
        assert_ne!(first, second);
        assert!(of(&file(&CARD, &first)).is_some());
    }
}
