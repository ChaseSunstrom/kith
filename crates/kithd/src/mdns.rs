//! LAN names over mDNS (T-1213): with `--mdns` on an ingress node, a query on the LAN for
//! `NAME.kith.local` (RFC 6762) is answered with this node's address on the interface the
//! query came in on, for each Service that opted in (`spec.lan`). The page is then served from
//! the ingress on 443 with the certificate the LAN CA made for it (ingress.rs).
//!
//! This is a LAN-facing UDP listener, so it is small and shut: off unless asked for; IPv4 `A`
//! records only; it answers only queries sent to the mDNS group from port 5353 by a host on the
//! link the packet came in on (a query from another port wants a unicast reply, which this never
//! sends: a spoofed source could aim it at a third party), and always replies to the group, so
//! no packet it receives sets where one goes. A packet is read whole or dropped: no bigger than
//! one frame, at most [`QUESTIONS`] questions, names without a forward pointer. What it answers
//! is bounded: [`PER_SECOND`] replies a second in all and [`PER_SOURCE`] to any one host, and a
//! name asked twice is answered once. With `--mdns-interface` it answers on the named interfaces
//! only (default: every up, multicast, non-tunnel interface with an IPv4 address).
//!
//! One check RFC 6762 allows is not made here: that a query's IP TTL is 255 (a packet that was
//! routed in has less). Reading it wants IP_RECVTTL (or IP_MINTTL set on the socket), which the
//! `nix` this crate uses (0.29) has no safe form of, and the workspace forbids `unsafe`; the
//! source-on-the-link check above does the same work for a source that is not spoofed, and the
//! rest is bounded by the rates. (A follow-up: a newer `nix`, or a dependency, with a safe form.)
//! The names it knows are those of the store, read again at most once a second and only when
//! the store has changed.
//!
//! Not here: DNS-SD, AAAA, probing for a name another host has (a clash is an admin's to
//! see), or announcing beyond the one unsolicited answer when the first names are known.

use crate::Shared;
use kith_api::kinds::LAN_SUFFIX;
use nix::ifaddrs::getifaddrs;
use nix::libc;
use nix::net::if_::{InterfaceFlags, if_nametoindex};
use nix::sys::socket::sockopt::{IpAddMembership, IpMulticastTtl, Ipv4PacketInfo, ReuseAddr, ReusePort};
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, IpMembershipRequest, MsgFlags, SockFlag, SockType, SockaddrIn,
    bind, recvmsg, sendmsg, setsockopt, socket,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::watch;

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const PORT: u16 = 5353;
/// How long a client may keep an answer, in seconds.
const TTL: u32 = 120;
/// The most a packet may be: one frame. A bigger one is dropped, not cut.
const MAX_PACKET: usize = 1500;
/// The most questions one packet may ask (a reply of that many names is under a frame).
const QUESTIONS: usize = 16;
/// The replies sent in any one second, whoever asks.
const PER_SECOND: u32 = 20;
/// The replies sent in any one second to the queries of one host.
const PER_SOURCE: u32 = 4;

/// An interface this node is on: where it was heard, and the address it answers with.
#[derive(Clone, Copy, Debug)]
pub struct Link {
    pub index: i32,
    pub addr: Ipv4Addr,
    pub mask: Ipv4Addr,
}

/// A name from `at` in `packet`, in lower case, and where it ends. A pointer may point only
/// backward (so it ends) and only a few times.
fn name_at(packet: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut name, mut end, mut hops) = (String::new(), None, 0);
    loop {
        let len = usize::from(*packet.get(at)?);
        match len {
            0 => return Some((name, end.unwrap_or(at + 1))),
            len if len & 0xc0 == 0xc0 => {
                let to = (len & 0x3f) << 8 | usize::from(*packet.get(at + 1)?);
                hops += 1;
                if hops > 4 || to >= at {
                    return None;
                }
                end.get_or_insert(at + 2);
                at = to;
            }
            len if len > 63 => return None,
            len => {
                let label = std::str::from_utf8(packet.get(at + 1..at + 1 + len)?).ok()?;
                // (A dot inside a label is no separator: `web.kith` then `local` is not `web.kith.local`.)
                if label.contains('.') || name.len() + len + 1 > 255 {
                    return None;
                }
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&label.to_ascii_lowercase());
                at += 1 + len;
            }
        }
    }
}

/// The answer to a query `packet` for some of `names`, a packet of `A` records with `ours`; or
/// nothing: for a packet that is no query, is malformed, or asks for no name of ours.
pub fn answer(packet: &[u8], names: &BTreeSet<String>, ours: Ipv4Addr) -> Option<Vec<u8>> {
    if packet.len() < 12 || packet.len() > MAX_PACKET {
        return None;
    }
    let word = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
    let asked = usize::from(word(4));
    // A query: not a response, opcode 0.
    if word(2) & 0xf800 != 0 || asked == 0 || asked > QUESTIONS {
        return None;
    }
    let (mut at, mut wanted) = (12, BTreeSet::new());
    for _ in 0..asked {
        let (name, next) = name_at(packet, at)?;
        let tail = packet.get(next..next + 4)?;
        at = next + 4;
        let (kind, class) = (
            u16::from_be_bytes([tail[0], tail[1]]),
            u16::from_be_bytes([tail[2], tail[3]]),
        );
        // (The top bit of the class asks for a unicast reply: a reply goes to the group all the same.)
        if class & 0x7fff == 1 && matches!(kind, 1 | 255) && names.contains(&name) {
            wanted.insert(name);
        }
    }
    (!wanted.is_empty()).then(|| response(wanted.iter(), ours))
}

/// An unsolicited response: `A` records of `names` for `ours`, with the cache-flush bit.
fn response<'a>(names: impl Iterator<Item = &'a String>, ours: Ipv4Addr) -> Vec<u8> {
    let mut out = vec![0, 0, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut count = 0u16;
    for name in names {
        if name.split('.').any(|label| label.is_empty() || label.len() > 63) {
            continue;
        }
        let mut record = Vec::new();
        for label in name.split('.') {
            record.push(label.len() as u8);
            record.extend_from_slice(label.as_bytes());
        }
        record.push(0);
        record.extend_from_slice(&[0, 1, 0x80, 1]);
        record.extend_from_slice(&TTL.to_be_bytes());
        record.extend_from_slice(&[0, 4]);
        record.extend_from_slice(&ours.octets());
        // (Whole records within one frame: the names past it are not announced, and their queries
        // still get them.)
        if out.len() + record.len() > MAX_PACKET {
            break;
        }
        out.extend_from_slice(&record);
        count += 1;
    }
    out[6..8].copy_from_slice(&count.to_be_bytes());
    out
}

/// A datagram as it came in.
struct Heard {
    packet: Vec<u8>,
    from: SocketAddrV4,
    /// The address it was sent to (the group, for an mDNS query).
    to: Ipv4Addr,
    /// The interface it came in on.
    index: i32,
}

/// At most [`PER_SECOND`] replies in each second in all, and [`PER_SOURCE`] to the queries of
/// any one host (so one noisy host cannot spend the rest's share).
struct Limit {
    since: Instant,
    sent: u32,
    /// What each source has had answered this second (no more entries than [`PER_SECOND`]).
    by_source: BTreeMap<Ipv4Addr, u32>,
}

impl Limit {
    fn new(now: Instant) -> Self {
        Limit {
            since: now,
            sent: 0,
            by_source: BTreeMap::new(),
        }
    }

    fn allow(&mut self, now: Instant, source: Ipv4Addr) -> bool {
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            *self = Limit::new(now);
        }
        // (Only what is answered is counted, in the whole and by source: what is refused costs
        // the others nothing, and the table is no bigger than the whole's cap.)
        let mine = self.by_source.get(&source).copied().unwrap_or(0);
        if mine >= PER_SOURCE || self.sent >= PER_SECOND {
            return false;
        }
        self.by_source.insert(source, mine + 1);
        self.sent += 1;
        true
    }
}

/// What to send for `heard`, and out of which link: only a query to the group, from the mDNS
/// port, by a host on the link it came in on, for a name of ours, within the rate.
fn reply<'a>(
    heard: &Heard,
    port: u16,
    links: &'a [Link],
    names: &BTreeSet<String>,
    limit: &mut Limit,
    now: Instant,
) -> Option<(Vec<u8>, &'a Link)> {
    if heard.to != GROUP || heard.from.port() != port {
        return None;
    }
    // (An interface with two IPv4 subnets is two links with one index: the one whose subnet the
    // source is on answers, with its own address.)
    let source = u32::from(*heard.from.ip());
    let link = links.iter().find(|link| {
        let (mask, ours) = (u32::from(link.mask), u32::from(link.addr));
        link.index == heard.index && source & mask == ours & mask
    })?;
    let out = answer(&heard.packet, names, link.addr)?;
    limit.allow(now, *heard.from.ip()).then_some((out, link))
}

/// The socket: UDP `port` on every address (shared, as other mDNS responders on the host
/// share it), told of the interface each datagram came in on, sending with TTL 255.
fn open(port: u16) -> nix::Result<OwnedFd> {
    let flags = SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC;
    let fd = socket(AddressFamily::Inet, SockType::Datagram, flags, None)?;
    setsockopt(&fd, ReuseAddr, &true)?;
    setsockopt(&fd, ReusePort, &true)?;
    setsockopt(&fd, Ipv4PacketInfo, &true)?;
    setsockopt(&fd, IpMulticastTtl, &255)?;
    bind(
        fd.as_raw_fd(),
        &SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)),
    )?;
    Ok(fd)
}

/// Join the group on `link`; whether it did.
fn join(fd: &impl AsFd, link: &Link) -> bool {
    setsockopt(fd, IpAddMembership, &IpMembershipRequest::new(GROUP, Some(link.addr))).is_ok()
}

/// The interface names `--mdns-interface` gives, without the empty ones: an empty value names none,
/// so it is every interface, as none given is (`KITH_MDNS_INTERFACE=` is an empty value).
fn named(only: Vec<String>) -> Vec<String> {
    only.into_iter().filter(|name| !name.is_empty()).collect()
}

/// The interfaces that are up, carry multicast, have an IPv4 address and are not the loopback or
/// a tunnel (the mesh's WireGuard is one: its peers are asked for names by other means); of
/// those, only the ones in `only` when it names any (`--mdns-interface`).
fn links(only: &[String]) -> Vec<Link> {
    let Ok(all) = getifaddrs() else { return Vec::new() };
    let skip = InterfaceFlags::IFF_LOOPBACK | InterfaceFlags::IFF_POINTOPOINT;
    let need = InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING | InterfaceFlags::IFF_MULTICAST;
    all.filter(|one| one.flags.contains(need) && !one.flags.intersects(skip))
        .filter(|one| only.is_empty() || only.contains(&one.interface_name))
        .filter_map(|one| {
            let addr = one.address?.as_sockaddr_in()?.ip();
            let mask = one.netmask?.as_sockaddr_in()?.ip();
            let index = i32::try_from(if_nametoindex(one.interface_name.as_str()).ok()?).ok()?;
            Some(Link { index, addr, mask })
        })
        .collect()
}

/// One datagram, if one is waiting: `Ok(None)` for one to drop (cut short, or with no word of
/// where it came in).
fn receive(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<Heard>> {
    let mut space = nix::cmsg_space!(libc::in_pktinfo);
    let mut iov = [IoSliceMut::new(buf)];
    let msg = recvmsg::<SockaddrIn>(fd, &mut iov, Some(&mut space), MsgFlags::empty())?;
    let (bytes, cut, from) = (msg.bytes, msg.flags.contains(MsgFlags::MSG_TRUNC), msg.address);
    let info = msg.cmsgs()?.find_map(|one| match one {
        ControlMessageOwned::Ipv4PacketInfo(info) => Some(info),
        _ => None,
    });
    let (Some(from), Some(info), false) = (from, info, cut) else {
        return Ok(None);
    };
    Ok(Some(Heard {
        packet: buf[..bytes].to_vec(),
        from: SocketAddrV4::from(from),
        to: Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr)),
        index: info.ipi_ifindex,
    }))
}

/// Send `bytes` to the group out of `link`, from its address.
fn send(fd: RawFd, bytes: &[u8], link: &Link, port: u16) {
    let info = libc::in_pktinfo {
        ipi_ifindex: link.index,
        ipi_spec_dst: libc::in_addr {
            s_addr: u32::from(link.addr).to_be(),
        },
        ipi_addr: libc::in_addr { s_addr: 0 },
    };
    let to = SockaddrIn::from(SocketAddrV4::new(GROUP, port));
    // (A reply that does not go is one a client asks for again.)
    let _ = sendmsg(
        fd,
        &[IoSlice::new(bytes)],
        &[ControlMessage::Ipv4PacketInfo(&info)],
        MsgFlags::empty(),
        Some(&to),
    );
}

/// Answer on `socket` until told to stop. `links` and `names` are asked for as needed.
async fn serve(
    socket: UdpSocket,
    port: u16,
    mut links: impl FnMut() -> Vec<Link>,
    mut names: impl FnMut() -> Arc<BTreeSet<String>>,
    mut stopping: watch::Receiver<bool>,
) {
    let fd = socket.as_raw_fd();
    let (mut limit, mut joined, mut known) = (Limit::new(Instant::now()), BTreeSet::new(), Vec::new());
    let (mut announced, mut buf) = (false, vec![0u8; MAX_PACKET]);
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = stopping.changed() => return,
            _ = tick.tick() => {
                // Interfaces come and go (a laptop's): join each new one, and the first time
                // there is a name, say so once.
                known = links();
                for link in &known {
                    if joined.insert((link.index, link.addr)) && !join(&socket, link) {
                        joined.remove(&(link.index, link.addr));
                    }
                }
                let now = names();
                if !announced && !now.is_empty() && !known.is_empty() {
                    announced = true;
                    for link in &known {
                        send(fd, &response(now.iter(), link.addr), link, port);
                    }
                }
            }
            ready = socket.readable() => {
                if ready.is_err() {
                    return;
                }
                // (Not more than a few at once, so the rest of the node is not held off.)
                for _ in 0..64 {
                    let got = socket.try_io(Interest::READABLE, || receive(fd, &mut buf));
                    let Ok(heard) = got else { break };
                    let Some(heard) = heard else { continue };
                    let set = names();
                    if let Some((out, link)) = reply(&heard, port, &known, &set, &mut limit, Instant::now()) {
                        send(fd, &out, link, port);
                    }
                }
            }
        }
    }
}

/// Answer for the LAN names of the store's Services, until `stopping`: on every interface that
/// qualifies, or only on those `only` names when it names any.
pub async fn run(shared: Arc<Shared>, only: Vec<String>, stopping: watch::Receiver<bool>) {
    let only = named(only);
    let Some(cluster) = &shared.cluster else { return };
    let prefix = crate::mesh::prefix(&cluster.me.ca);
    let opened = open(PORT)
        .and_then(|fd| UdpSocket::from_std(fd.into()).map_err(|e| nix::Error::from_raw(e.raw_os_error().unwrap_or(0))));
    let socket = match opened {
        Ok(socket) => socket,
        Err(e) => return eprintln!("kithd: mdns: opening UDP {PORT}, so mDNS is off on this node: {e}"),
    };
    match only.is_empty() {
        true => eprintln!("kithd: mdns: answering for NAME{LAN_SUFFIX} on UDP {PORT}, on every LAN interface"),
        false => eprintln!(
            "kithd: mdns: answering for NAME{LAN_SUFFIX} on UDP {PORT}, on {}",
            only.join(", ")
        ),
    }
    let mut kept = Names::default();
    let names = move || {
        kept.get(Instant::now(), *shared.generation.borrow(), || {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let hosts = crate::ingress::exposed(&state.store, prefix).0;
            hosts.into_keys().filter(|host| host.ends_with(LAN_SUFFIX)).collect()
        })
    };
    serve(socket, PORT, move || links(&only), names, stopping).await;
}

/// The LAN names answered for, read from the store when it has changed since the last read, and
/// at most once a second: a store that changes at every query is not read at every query.
#[derive(Default)]
struct Names {
    seen: Option<u64>,
    last: Option<Instant>,
    held: Arc<BTreeSet<String>>,
}

impl Names {
    fn get(&mut self, now: Instant, generation: u64, read: impl FnOnce() -> BTreeSet<String>) -> Arc<BTreeSet<String>> {
        let due = self
            .last
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1));
        if self.seen != Some(generation) && due {
            self.held = Arc::new(read());
            (self.seen, self.last) = (Some(generation), Some(now));
        }
        self.held.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEB: &str = "web.kith.local";

    fn names(of: &[&str]) -> BTreeSet<String> {
        of.iter().map(|name| name.to_string()).collect()
    }

    /// A query: header, then each (name, type, class) as a question.
    fn query(questions: &[(&str, u16, u16)]) -> Vec<u8> {
        let mut out = vec![0, 0, 0, 0];
        out.extend_from_slice(&(questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0; 6]);
        for (name, kind, class) in questions {
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&class.to_be_bytes());
        }
        out
    }

    fn links3() -> [Link; 2] {
        [
            Link {
                index: 2,
                addr: Ipv4Addr::new(10, 9, 0, 1),
                mask: Ipv4Addr::new(255, 255, 255, 0),
            },
            Link {
                index: 3,
                addr: Ipv4Addr::new(10, 9, 1, 1),
                mask: Ipv4Addr::new(255, 255, 255, 0),
            },
        ]
    }

    fn heard(packet: Vec<u8>, from: &str, to: Ipv4Addr, index: i32) -> Heard {
        Heard {
            packet,
            from: from.parse().unwrap(),
            to,
            index,
        }
    }

    fn fresh() -> Limit {
        Limit::new(Instant::now())
    }

    /// The (name, address, ttl, class) of each record of a response.
    fn records(out: &[u8]) -> Vec<(String, Ipv4Addr, u32, u16)> {
        assert_eq!(&out[..6], &[0, 0, 0x84, 0, 0, 0], "a response, with no questions");
        let mut at = 12;
        (0..u16::from_be_bytes([out[6], out[7]]))
            .map(|_| {
                let (name, next) = name_at(out, at).unwrap();
                let word = |at: usize| u16::from_be_bytes([out[at], out[at + 1]]);
                assert_eq!(word(next), 1, "an A record");
                assert_eq!(word(next + 8), 4);
                let ttl = u32::from_be_bytes(out[next + 4..next + 8].try_into().unwrap());
                let addr = Ipv4Addr::new(out[next + 10], out[next + 11], out[next + 12], out[next + 13]);
                at = next + 14;
                (name, addr, ttl, word(next + 2))
            })
            .collect()
    }

    /// An interface with a second IPv4 subnet is two links with one index: a query from either
    /// subnet is answered, with the address of the subnet it came from, and one from neither is not.
    #[test]
    fn mdns_answers_from_each_subnet_of_one_interface_with_that_subnets_address() {
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        let links = [
            Link {
                index: 2,
                addr: Ipv4Addr::new(10, 9, 0, 1),
                mask,
            },
            Link {
                index: 2,
                addr: Ipv4Addr::new(10, 9, 5, 1),
                mask,
            },
        ];
        let set = names(&[WEB]);
        for (from, ours) in [("10.9.0.7:5353", [10, 9, 0, 1]), ("10.9.5.7:5353", [10, 9, 5, 1])] {
            let ask = heard(query(&[("Web.Kith.Local", 1, 1)]), from, GROUP, 2);
            let (out, link) = reply(&ask, PORT, &links, &set, &mut fresh(), Instant::now()).unwrap();
            assert_eq!(link.addr, Ipv4Addr::from(ours));
            assert_eq!(records(&out), [(WEB.to_string(), Ipv4Addr::from(ours), 120, 0x8001)]);
        }
        let off = heard(query(&[("Web.Kith.Local", 1, 1)]), "10.9.7.7:5353", GROUP, 2);
        assert!(reply(&off, PORT, &links, &set, &mut fresh(), Instant::now()).is_none());
    }

    #[test]
    fn mdns_answers_an_a_query_for_an_opted_in_name_with_the_arrival_interfaces_address_and_ttl_120() {
        let (links, set) = (links3(), names(&[WEB]));
        for (index, from, ours) in [(2, "10.9.0.7:5353", [10, 9, 0, 1]), (3, "10.9.1.7:5353", [10, 9, 1, 1])] {
            let ask = heard(query(&[("Web.Kith.Local", 1, 1)]), from, GROUP, index);
            let (out, link) = reply(&ask, PORT, &links, &set, &mut fresh(), Instant::now()).unwrap();
            assert_eq!(link.index, index);
            assert_eq!(records(&out), [(WEB.to_string(), Ipv4Addr::from(ours), 120, 0x8001)]);
        }
        // ANY and the unicast-reply bit are answered too; two questions for a name, once; more
        // names, each.
        let two = names(&[WEB, "shop.kith.local"]);
        let ask = query(&[
            (WEB, 255, 0x8001),
            (WEB, 1, 1),
            ("shop.kith.local", 1, 1),
            ("nope.kith.local", 1, 1),
        ]);
        let out = answer(&ask, &two, Ipv4Addr::new(10, 9, 0, 1)).unwrap();
        assert_eq!(
            records(&out).iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
            ["shop.kith.local", WEB]
        );
    }

    #[test]
    fn mdns_answers_nothing_for_another_name_a_name_that_did_not_opt_in_or_what_is_not_an_a_query() {
        let set = names(&[WEB]);
        let us = Ipv4Addr::new(10, 9, 0, 1);
        for ask in [
            query(&[("other.kith.local", 1, 1)]),
            query(&[("kith.local", 1, 1)]),
            query(&[("web.kith.local.example.com", 1, 1)]),
            query(&[("webkith.local", 1, 1)]),
            query(&[("sub.web.kith.local", 1, 1)]),
            query(&[(WEB, 28, 1)]),
            query(&[(WEB, 12, 1)]),
            query(&[(WEB, 1, 3)]),
        ] {
            assert!(answer(&ask, &set, us).is_none());
        }
        // Off, or no Service opted in: no names, nothing to answer.
        assert!(answer(&query(&[(WEB, 1, 1)]), &BTreeSet::new(), us).is_none());
        // A response is not a query, nor is another opcode.
        for flags in [0x8400u16, 0x8000, 0x2800, 0x0800] {
            let mut ask = query(&[(WEB, 1, 1)]);
            ask[2..4].copy_from_slice(&flags.to_be_bytes());
            assert!(answer(&ask, &set, us).is_none(), "{flags:x}");
        }
    }

    #[test]
    fn mdns_answers_nothing_for_a_malformed_or_oversized_packet() {
        let (set, us) = (names(&[WEB]), Ipv4Addr::new(10, 9, 0, 1));
        let good = query(&[(WEB, 1, 1)]);
        assert!(answer(&good, &set, us).is_some());
        // Cut short anywhere, or empty.
        for cut in 0..good.len() {
            assert!(answer(&good[..cut], &set, us).is_none(), "{cut}");
        }
        // More questions said than there are, none said, too many said.
        for count in [0u16, 2, 17, 0xffff] {
            let mut ask = good.clone();
            ask[4..6].copy_from_slice(&count.to_be_bytes());
            assert!(answer(&ask, &set, us).is_none(), "{count}");
        }
        // A label longer than its packet, or than a label may be; a bad label type; no end.
        let mut long = good.clone();
        long[12] = 63;
        assert!(answer(&long, &set, us).is_none());
        let mut kind = good.clone();
        kind[12] = 0x80;
        assert!(answer(&kind, &set, us).is_none());
        let mut open = vec![0u8; 12];
        open[5] = 1;
        open.extend_from_slice(&[3, b'w', b'e', b'b']);
        assert!(answer(&open, &set, us).is_none());
        // Pointers: to itself, forward, in a loop, and a long chain.
        let one = |name: &[u8]| {
            let mut ask = vec![0u8; 12];
            ask[5] = 1;
            ask.extend_from_slice(name);
            ask.extend_from_slice(&[0, 1, 0, 1]);
            ask
        };
        assert!(answer(&one(&[0xc0, 12]), &set, us).is_none());
        assert!(answer(&one(&[0xc0, 20]), &set, us).is_none());
        assert!(answer(&one(&[1, b'a', 0xc0, 12]), &set, us).is_none());
        // Questions that each point at the name of the one before, the last asking (A) for what
        // is `hops` pointers away from "web": four hops are followed, five not.
        let chained = |hops: usize| {
            let mut ask = vec![0u8; 12];
            ask[5] = (hops + 1) as u8;
            ask.extend_from_slice(&[3, b'w', b'e', b'b', 0, 0, 28, 0, 1]);
            let mut before = 12u8;
            for hop in 0..hops {
                let at = ask.len() as u8;
                let kind = if hop + 1 == hops { 1 } else { 28 };
                ask.extend_from_slice(&[0xc0, before, 0, kind, 0, 1]);
                before = at;
            }
            ask
        };
        assert!(answer(&chained(4), &names(&["web"]), us).is_some());
        assert!(answer(&chained(5), &names(&["web"]), us).is_none());
        // A name past 255 bytes.
        let label = "a".repeat(63);
        let huge = format!("{label}.{label}.{label}.{label}.{label}");
        assert!(answer(&query(&[(&huge, 1, 1)]), &set, us).is_none());
        // Over a frame.
        let mut big = good.clone();
        big.resize(MAX_PACKET + 1, 0);
        assert!(answer(&big, &set, us).is_none());
        // Bytes that are no UTF-8.
        let mut bad = good;
        bad[13] = 0xff;
        assert!(answer(&bad, &set, us).is_none());
    }

    #[test]
    fn mdns_answers_only_a_query_to_the_group_from_its_port_on_the_link_it_came_in_on() {
        let (links, set) = (links3(), names(&[WEB]));
        let ask = || query(&[(WEB, 1, 1)]);
        let said = |h: Heard| reply(&h, PORT, &links, &set, &mut fresh(), Instant::now()).is_some();
        assert!(said(heard(ask(), "10.9.0.7:5353", GROUP, 2)));
        // To one address (not the group), a legacy unicast query (another port: its reply
        // would go to whoever the source says), a source off the link, an interface it is not on.
        assert!(!said(heard(ask(), "10.9.0.7:5353", Ipv4Addr::new(10, 9, 0, 1), 2)));
        assert!(!said(heard(ask(), "10.9.0.7:40000", GROUP, 2)));
        assert!(!said(heard(ask(), "10.9.1.7:5353", GROUP, 2)));
        assert!(!said(heard(ask(), "203.0.113.9:5353", GROUP, 2)));
        assert!(!said(heard(ask(), "10.9.0.7:5353", GROUP, 9)));
    }

    #[test]
    fn mdns_holds_its_rate_limit() {
        let (links, set) = (links3(), names(&[WEB]));
        let ask = heard(query(&[(WEB, 1, 1)]), "10.9.0.7:5353", GROUP, 2);
        let (mut limit, start) = (fresh(), Instant::now());
        // One host gets its share, and no more.
        let answered = (0..1000)
            .filter(|_| reply(&ask, PORT, &links, &set, &mut limit, start).is_some())
            .count();
        assert_eq!(answered, PER_SOURCE as usize);
        // A second on, it answers again, and again to the share.
        let later = start + Duration::from_millis(1100);
        let answered = (0..1000)
            .filter(|_| reply(&ask, PORT, &links, &set, &mut limit, later).is_some())
            .count();
        assert_eq!(answered, PER_SOURCE as usize);
        // The noisy one leaves the others theirs, up to the cap on all of them.
        let mut limit = fresh();
        for _ in 0..1000 {
            reply(&ask, PORT, &links, &set, &mut limit, start);
        }
        let others = (1..=250)
            .filter(|n| {
                let from = format!("10.9.0.{n}:5353");
                let other = heard(query(&[(WEB, 1, 1)]), &from, GROUP, 2);
                (0..PER_SOURCE).all(|_| reply(&other, PORT, &links, &set, &mut limit, start).is_some())
            })
            .count();
        assert_eq!(others, ((PER_SECOND - PER_SOURCE) / PER_SOURCE) as usize);
        assert_eq!(limit.sent, PER_SECOND);
        // (Only what is answered is counted, so the table is no bigger than the cap on all.)
        assert!(limit.by_source.len() <= PER_SECOND as usize);
        // What it would not answer costs none of it.
        let other = heard(query(&[("other.kith.local", 1, 1)]), "10.9.0.7:5353", GROUP, 2);
        let mut limit = fresh();
        assert!((0..1000).all(|_| reply(&other, PORT, &links, &set, &mut limit, start).is_none()));
        assert!(reply(&ask, PORT, &links, &set, &mut limit, start).is_some());
    }

    /// An empty `KITH_MDNS_INTERFACE` names no interface, so it is every interface, as none given is
    /// (T-1351); an empty name among others is dropped.
    #[test]
    fn mdns_an_empty_interface_name_is_no_name() {
        assert!(named(vec![String::new()]).is_empty());
        assert_eq!(named(vec!["enp3s0".into(), String::new()]), ["enp3s0"]);
        assert!(named(Vec::new()).is_empty());
    }

    /// Named interfaces narrow the links; a name no interface has leaves none (never all).
    #[test]
    fn mdns_answers_only_on_the_interfaces_it_is_told_to() {
        assert!(links(&["no-such-interface0".to_string()]).is_empty());
        let all = links(&[]);
        if all.is_empty() {
            return no_multicast("no LAN interface");
        }
        for link in &all {
            let name = nix::net::if_::if_indextoname(link.index as u32)
                .unwrap()
                .into_string()
                .unwrap();
            let only = links(&[name]);
            assert!(!only.is_empty() && only.iter().all(|one| one.index == link.index));
        }
    }

    /// A response is no longer than a frame at the most a packet may ask for.
    #[test]
    fn mdns_a_response_for_the_most_names_fits_a_frame() {
        let label = "a".repeat(63);
        let all: BTreeSet<String> = (0..QUESTIONS)
            .map(|n| format!("{n:02}{}{LAN_SUFFIX}", &label[2..]))
            .collect();
        let ask: Vec<(String, u16, u16)> = all.iter().map(|name| (name.clone(), 1, 1)).collect();
        let ask: Vec<(&str, u16, u16)> = ask.iter().map(|(name, a, b)| (name.as_str(), *a, *b)).collect();
        let out = answer(&query(&ask), &all, Ipv4Addr::new(10, 9, 0, 1)).unwrap();
        assert_eq!(records(&out).len(), QUESTIONS);
        assert!(out.len() < 1472, "{}", out.len());
    }

    /// An unsolicited announcement of more names than a frame holds is cut at whole records, not sent over it.
    #[test]
    fn mdns_an_announcement_of_many_names_is_cut_at_a_frame() {
        let label = "a".repeat(63);
        let all: BTreeSet<String> = (0..40).map(|n| format!("{n:02}{}{LAN_SUFFIX}", &label[2..])).collect();
        let out = response(all.iter(), Ipv4Addr::new(10, 9, 0, 1));
        assert!(out.len() <= MAX_PACKET, "{}", out.len());
        let sent = records(&out).len();
        assert!(sent > 0 && sent < all.len(), "{sent}");
    }

    /// The names are read when the store's generation moved, and at most once a second: a change
    /// is seen at the first query a second after the last read, and not at each query before it.
    #[test]
    fn the_names_are_read_when_the_store_moves_and_at_most_once_a_second() {
        let t0 = Instant::now();
        let mut kept = Names::default();
        let mut reads = 0;
        let first = kept.get(t0, 1, || {
            reads += 1;
            names(&[WEB])
        });
        assert_eq!((reads, first.len()), (1, 1));
        // The same generation: not read again, however late.
        kept.get(t0 + Duration::from_secs(5), 1, || {
            reads += 1;
            names(&[])
        });
        assert_eq!(reads, 1);
        // A new generation within a second of the last read: the old names still, not read.
        let early = kept.get(t0 + Duration::from_millis(500), 2, || {
            reads += 1;
            names(&[])
        });
        assert_eq!((reads, early.contains(WEB)), (1, true));
        // A second on, it is read, and the names are the store's now.
        let later = kept.get(t0 + Duration::from_millis(1500), 2, || {
            reads += 1;
            names(&["shop.kith.local"])
        });
        assert_eq!(reads, 2);
        assert!(later.contains("shop.kith.local") && !later.contains(WEB));
    }

    /// A question whose label holds a dot is no name: `web.kith` then `local` is not `web.kith.local`.
    #[test]
    fn mdns_refuses_a_label_with_a_dot_in_it() {
        let set = names(&[WEB]);
        let mut packet = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        packet.push(8);
        packet.extend_from_slice(b"web.kith");
        packet.push(5);
        packet.extend_from_slice(b"local");
        packet.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(answer(&packet, &set, Ipv4Addr::new(10, 9, 0, 1)).is_none());
    }

    /// The real thing on a loopback: a query to the group is answered, one for another name is
    /// not. A host with no multicast on its loopback fails it, unless `KITH_SKIP_MULTICAST=1` says
    /// that is known (then it says so and stops): a skip is not to read as a pass.
    fn no_multicast(why: &str) {
        let skip = std::env::var("KITH_SKIP_MULTICAST").is_ok_and(|v| v == "1");
        assert!(
            skip,
            "{why}: no multicast on the loopback here (set KITH_SKIP_MULTICAST=1 to skip)"
        );
        eprintln!("{why}: no multicast on the loopback here: SKIPPED (KITH_SKIP_MULTICAST=1)");
    }

    #[tokio::test]
    async fn mdns_answers_a_multicast_query_on_a_loopback_socket() {
        let Ok(lo) = if_nametoindex("lo") else {
            return no_multicast("no lo");
        };
        let link = Link {
            index: lo as i32,
            addr: Ipv4Addr::LOCALHOST,
            mask: Ipv4Addr::new(255, 0, 0, 0),
        };
        let Ok(first) = open(0) else {
            return no_multicast("opening");
        };
        let first = std::net::UdpSocket::from(first);
        let port = first.local_addr().unwrap().port();
        let (Ok(second), true) = (open(port), join(&first, &link)) else {
            return no_multicast("joining");
        };
        assert!(join(&second, &link));
        let (responder, client) = (
            UdpSocket::from_std(first).unwrap(),
            UdpSocket::from_std(second.into()).unwrap(),
        );
        let (stop, stopping) = watch::channel(false);
        let set = Arc::new(names(&[WEB]));
        let served = tokio::spawn(serve(
            responder,
            port,
            move || vec![link],
            move || set.clone(),
            stopping,
        ));
        let mut buf = vec![0u8; MAX_PACKET];
        // What it says on its own first: that it is there (a response is what is heard from here).
        let mut next = async |client: &UdpSocket, wait: u64| {
            loop {
                let heard = tokio::time::timeout(Duration::from_secs(wait), client.recv(&mut buf)).await;
                match heard {
                    Ok(Ok(n)) if buf[2] & 0x80 != 0 => return Some(buf[..n].to_vec()),
                    Ok(Ok(_)) => {}
                    _ => return None,
                }
            }
        };
        let Some(unsolicited) = next(&client, 5).await else {
            served.abort();
            return no_multicast("hearing");
        };
        assert_eq!(records(&unsolicited)[0].0, WEB);
        for (name, answered) in [("other.kith.local", false), (WEB, true)] {
            send(client.as_raw_fd(), &query(&[(name, 1, 1)]), &link, port);
            let said = next(&client, if answered { 5 } else { 1 }).await;
            assert_eq!(said.is_some(), answered, "{name}");
            if let Some(said) = said {
                assert_eq!(records(&said), [(WEB.to_string(), Ipv4Addr::LOCALHOST, 120, 0x8001)]);
            }
        }
        stop.send(true).unwrap();
        served.await.unwrap();
    }
}
