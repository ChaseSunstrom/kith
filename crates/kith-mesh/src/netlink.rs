//! The kernel's side: a WireGuard link made and addressed over route netlink, its key and
//! peers set and read over generic netlink.

use crate::{Key, MESH_BITS, Peer};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST, NetlinkDeserializable,
    NetlinkMessage, NetlinkPayload, NetlinkSerializable,
};
use netlink_packet_generic::GenlMessage;
use netlink_packet_generic::ctrl::{GenlCtrl, GenlCtrlCmd, nlas::GenlCtrlAttrs};
use netlink_packet_route::address::{AddressAttribute, AddressMessage, CacheInfo};
use netlink_packet_route::link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_packet_wireguard::{
    WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAttribute, WireguardCmd,
    WireguardMessage, WireguardPeer, WireguardPeerAttribute, WireguardPeerFlags, WireguardTimeSpec,
};
use netlink_sys::{Socket, SocketAddr, protocols};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A peer as the kernel has it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Seen {
    pub key: Key,
    /// Where its packets last came from, or where it was said to be.
    pub endpoint: Option<std::net::SocketAddr>,
    /// How long ago the two last agreed on keys; `None`: never.
    pub handshake: Option<Duration>,
    /// How long the interface has had its private key, where [`Device::set_private_key`] gave it another: read
    /// with `handshake`, on one clock. A handshake longer ago than this was with the key before.
    pub on_key: Option<Duration>,
}

/// A WireGuard interface of this machine.
pub struct Device {
    index: u32,
    created: bool,
    family: u16,
    /// The peers as last set, once they have been.
    had: Option<BTreeMap<Key, Peer>>,
    /// The further addresses (services') this has put on the interface.
    held: BTreeSet<Ipv6Addr>,
    /// When (since 1970, the clock the kernel dates handshakes by) this gave the interface another key.
    keyed: Option<Duration>,
}

/// How long a read of the kernel's answer waits: it answers at once, or not at all.
const WAIT: Duration = Duration::from_secs(10);

/// Make reads on `socket` give up (`WouldBlock`) after `wait`.
//
// ponytail: the read timeout is set through a std socket made of a copy of the descriptor
// (std has the setsockopt, and unsafe code is forbidden here); it is the same open socket.
fn limit(socket: &Socket, wait: Duration) -> Result<()> {
    let copy = std::os::fd::AsFd::as_fd(socket).try_clone_to_owned()?;
    std::net::UdpSocket::from(copy).set_read_timeout(Some(wait))
}

/// A read that gave up, said as what it is (the kernel's own word for it is "Resource
/// temporarily unavailable").
pub(crate) fn silent(e: Error) -> Error {
    match e.kind() {
        ErrorKind::WouldBlock => Error::new(ErrorKind::TimedOut, "the kernel did not answer (netlink)"),
        _ => e,
    }
}

pub(crate) fn socket(protocol: isize) -> Result<Socket> {
    let mut socket = Socket::new(protocol)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    limit(&socket, WAIT)?;
    Ok(socket)
}

/// Raises `socket`'s send buffer to hold one datagram of `bytes`, so a batch that size goes out
/// in one send (at the default size the kernel answers EMSGSIZE). As nft does: forced past the
/// system's limit when it may be (root), else up to it.
// ponytail: a user's send buffer stops at net.core.wmem_max; a bigger batch needs root or that sysctl raised.
pub(crate) fn raise_send_buffer(socket: &Socket, bytes: usize) -> Result<()> {
    use nix::sys::socket::{setsockopt, sockopt::SndBuf, sockopt::SndBufForce};
    // (The kernel doubles the size it is given, for its own bookkeeping.)
    let wanted = bytes.saturating_mul(2);
    setsockopt(socket, SndBufForce, &wanted)
        .or_else(|_| setsockopt(socket, SndBuf, &wanted))
        .map_err(Error::from)
}

/// One allowed address (`net`/`bits`), written in its own family (an IPv4 one is a /32, say).
fn allowed_ip(&(net, bits): &(IpAddr, u8)) -> WireguardAllowedIp {
    let family = match net {
        IpAddr::V4(_) => WireguardAddressFamily::Ipv4,
        IpAddr::V6(_) => WireguardAddressFamily::Ipv6,
    };
    WireguardAllowedIp(vec![
        WireguardAllowedIpAttr::Family(family),
        WireguardAllowedIpAttr::IpAddr(net),
        WireguardAllowedIpAttr::Cidr(bits),
    ])
}

/// Send `message` and take the answers, up to the kernel's "done" or its yes or no. Each
/// question has a socket of its own, so what is left of an earlier one (after an answer
/// that could not be read) is never taken for this one's.
fn ask<T>(protocol: isize, message: T, flags: u16) -> Result<Vec<T>>
where
    T: NetlinkSerializable + NetlinkDeserializable + std::fmt::Debug,
    NetlinkMessage<T>: From<T>,
{
    let mut message = NetlinkMessage::from(message);
    message.header.flags = NLM_F_REQUEST | flags;
    message.finalize();
    let mut bytes = vec![0; message.buffer_len()];
    message.serialize(&mut bytes);
    let socket = socket(protocol)?;
    socket.send(&bytes, 0)?;
    let mut answers = Vec::new();
    loop {
        let (bytes, _) = socket.recv_from_full().map_err(silent)?;
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let answer = NetlinkMessage::<T>::deserialize(rest);
            let answer = answer.map_err(|e| Error::new(ErrorKind::InvalidData, e.to_string()))?;
            // (Messages are padded to four bytes.)
            let length = (answer.header.length as usize).next_multiple_of(4);
            match answer.payload {
                NetlinkPayload::Error(e) if e.code.is_some() => return Err(e.to_io()),
                NetlinkPayload::Done(done) if done.code != 0 => {
                    return Err(Error::from_raw_os_error(done.code.abs()));
                }
                NetlinkPayload::Error(_) | NetlinkPayload::Done(_) => return Ok(answers),
                NetlinkPayload::InnerMessage(answer) => answers.push(answer),
                _ => {}
            }
            rest = rest.get(length.max(1)..).unwrap_or_default();
        }
    }
}

pub(crate) fn link(index: u32, name: Option<&str>) -> LinkMessage {
    let mut link = LinkMessage::default();
    link.header.index = index;
    link.attributes
        .extend(name.map(|name| LinkAttribute::IfName(name.into())));
    link
}

fn since_1970() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// How long before `now` (since 1970) a peer shook hands `at`; none if it never did. To the nanosecond, as the
/// kernel says it: by the second alone one that followed a new key at once would look older than that key.
fn ago(now: Duration, at: WireguardTimeSpec) -> Option<Duration> {
    let seconds = u64::try_from(at.seconds).ok().filter(|seconds| *seconds > 0)?;
    let nanos = at.nano_seconds.clamp(0, 999_999_999) as u32;
    Some(now.saturating_sub(Duration::new(seconds, nanos)))
}

impl Device {
    /// True only after the kernel acknowledged this handle's exclusive create.
    /// An open or an existing interface never gives ownership to a failed join.
    pub fn created(&self) -> bool {
        self.created
    }

    /// The WireGuard interface `name`, made if it is not there, with this private key,
    /// UDP port and address (of a cluster's /48), and up. An interface of that name that
    /// is something else is left alone, and an error.
    pub fn ensure(name: &str, key: &Key, port: u16, address: Ipv6Addr) -> Result<Device> {
        Self::resume(name, key, None, port, address)
    }

    /// Restore the committed key after a restart. A crash may have left
    /// the device unconfigured, or on the next key between Use and Commit
    /// (`next`: its public half, or the private key as earlier kithds kept it).
    /// No other configured link belongs to this state directory.
    pub fn resume(name: &str, key: &Key, next: Option<&Key>, port: u16, address: Ipv6Addr) -> Result<Device> {
        let mut device = Device::make(name)?;
        if !device.created()
            && let Some(active) = device.configured_key()?
            && active != public_of(key)?
            && next != Some(&active)
            && Some(active) != next.map(public_of).transpose()?
        {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("WireGuard interface {name} has a different key"),
            ));
        }
        let configure = (|| {
            device.set(vec![
                WireguardAttribute::PrivateKey(*key),
                WireguardAttribute::ListenPort(port),
            ])?;

            // (The /48 on the interface is the route to every other node too.)
            put_address(device.index, address, MESH_BITS, true)?;
            up(device.index)
        })();
        if let Err(e) = configure {
            if device.created() {
                device.remove()?;
            }
            return Err(e);
        }
        Ok(device)
    }

    /// The WireGuard interface `name` for the people (docs/adr-people.md): made or found, with no
    /// peers, this private key and UDP port, the two addresses, and up.
    pub fn ensure_people(
        name: &str,
        key: &Key,
        port: u16,
        four: (Ipv4Addr, u8),
        six: (Ipv6Addr, u8),
    ) -> Result<Device> {
        let mut device = Device::make(name)?;
        // (Peers left by an earlier run are not the people's: none is the right set.)
        device.set_peers(&[])?;
        device.set(vec![
            WireguardAttribute::PrivateKey(*key),
            WireguardAttribute::ListenPort(port),
        ])?;
        address4(device.index, four.0, four.1, None)?;
        put_address(device.index, six.0, six.1, true)?;
        up(device.index)?;
        Ok(device)
    }

    /// The WireGuard interface `name`, made if it is not there, as it is.
    pub(crate) fn make(name: &str) -> Result<Device> {
        let made = Device::lookup(name, true)?;
        made.ok_or_else(|| Error::other(format!("no word from the kernel about {name}")))
    }

    /// The WireGuard interface `name` as it is, if it is there; nothing is made.
    pub fn open(name: &str) -> Result<Option<Device>> {
        Device::lookup(name, false)
    }

    /// The WireGuard interface `name`: made first if `make` is set and it is not there. `None`
    /// when it is not there and was not made.
    fn lookup(name: &str, make: bool) -> Result<Option<Device>> {
        let mut created = false;
        if make {
            let mut new = link(0, Some(name));
            let kind = LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Wireguard)]);
            new.attributes.push(kind);
            let made = ask_route(RouteNetlinkMessage::NewLink(new), NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
            match made {
                Ok(_) => created = true,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Self::finish_lookup(name, created, Self::inspect(name, make, created))
    }

    fn finish_lookup(name: &str, created: bool, result: Result<Option<Device>>) -> Result<Option<Device>> {
        if created && let Err(why) = &result {
            // GetLink can fail before we learn the index. Only this call's
            // successful exclusive create permits removal by name.
            let gone = RouteNetlinkMessage::DelLink(link(0, Some(name)));
            if let Err(e) = ask_route(gone, NLM_F_ACK) {
                return Err(Error::other(format!("{why}, removing {name}: {e}")));
            }
        }
        result
    }

    fn inspect(name: &str, make: bool, created: bool) -> Result<Option<Device>> {
        let found = match ask_route(RouteNetlinkMessage::GetLink(link(0, Some(name))), NLM_F_ACK) {
            // (Not there, and not made: the kernel says there is no such device.)
            Err(e) if !make && e.raw_os_error() == Some(nix::errno::Errno::ENODEV as i32) => return Ok(None),
            found => found?,
        };
        let Some(RouteNetlinkMessage::NewLink(found)) = found.into_iter().next() else {
            return Err(Error::other(format!("no word from the kernel about {name}")));
        };
        let is_kind = |info: &LinkInfo| matches!(info, LinkInfo::Kind(InfoKind::Wireguard));
        let wireguard = found.attributes.iter().any(|attribute| match attribute {
            LinkAttribute::LinkInfo(infos) => infos.iter().any(is_kind),
            _ => false,
        });
        if !wireguard {
            let what = format!("there is an interface {name} already, and it is not a WireGuard one");
            return Err(Error::new(ErrorKind::AlreadyExists, what));
        }
        let index = found.header.index;

        let family = GenlCtrl {
            cmd: GenlCtrlCmd::GetFamily,
            nlas: vec![GenlCtrlAttrs::FamilyName("wireguard".into())],
        };
        let families = ask(protocols::NETLINK_GENERIC, GenlMessage::from_payload(family), NLM_F_ACK)?;
        let ids = families.iter().flat_map(|family| &family.payload.nlas);
        let mut id = ids.filter_map(|attribute| match attribute {
            GenlCtrlAttrs::FamilyId(id) => Some(*id),
            _ => None,
        });
        let family = id.next().ok_or_else(|| Error::other("the kernel has no WireGuard"))?;
        Ok(Some(Device {
            index,
            created,
            family,
            had: None,
            held: BTreeSet::new(),
            keyed: None,
        }))
    }

    pub(crate) fn index(&self) -> u32 {
        self.index
    }

    /// Make the further addresses of the interface (besides its own) `wanted`.
    pub fn set_addresses(&mut self, wanted: &BTreeSet<Ipv6Addr>) -> Result<()> {
        hold(self.index, &mut self.held, wanted)
    }

    fn message(&self, cmd: WireguardCmd, mut attributes: Vec<WireguardAttribute>) -> GenlMessage<WireguardMessage> {
        attributes.insert(0, WireguardAttribute::IfIndex(self.index));
        let mut message = GenlMessage::from_payload(WireguardMessage { cmd, attributes });
        message.set_resolved_family_id(self.family);
        message
    }

    pub(crate) fn set(&mut self, attributes: Vec<WireguardAttribute>) -> Result<()> {
        let message = self.message(WireguardCmd::SetDevice, attributes);
        ask(protocols::NETLINK_GENERIC, message, NLM_F_ACK).map(drop)
    }

    fn get(&mut self) -> Result<Vec<WireguardAttribute>> {
        let message = self.message(WireguardCmd::GetDevice, Vec::new());
        let answers = ask(protocols::NETLINK_GENERIC, message, NLM_F_DUMP)?;
        Ok(answers
            .into_iter()
            .flat_map(|answer| answer.payload.attributes)
            .collect())
    }

    /// The interface's private key replaced, in place: its peers stay, and its sessions are
    /// made again (the kernel expires them, so each peer is shaken hands with anew, by this key).
    pub fn set_private_key(&mut self, key: &Key) -> Result<()> {
        self.set(vec![WireguardAttribute::PrivateKey(*key)])?;
        // (At once: a mesh with traffic shakes hands within a millisecond of it, and then not for two minutes.
        // After it, not before: one that ended in between may be the old key's, and is not taken for this one's.)
        self.keyed = Some(since_1970());
        self.greet()
    }

    /// Have every peer that is kept alive shaken hands with now, where there is no session with it. A new key
    /// sends nothing by itself, and with no traffic it could be that nothing ever is sent: what a peer goes on
    /// sending by the old session puts this end's own keepalive off each time. (The kernel sends one at once
    /// when the interval goes from none to some.)
    fn greet(&mut self) -> Result<()> {
        let kept = self.had.iter().flatten().filter(|(_, peer)| peer.keepalive > 0);
        let kept: Vec<(Key, u16)> = kept.map(|(key, peer)| (*key, peer.keepalive)).collect();
        let every = |some: &[(Key, u16)], on: bool| {
            let peer = |(key, seconds): &(Key, u16)| {
                WireguardPeer(vec![
                    WireguardPeerAttribute::PublicKey(*key),
                    WireguardPeerAttribute::Flags(WireguardPeerFlags::UpdateOnly),
                    WireguardPeerAttribute::PersistentKeepalive(if on { *seconds } else { 0 }),
                ])
            };
            vec![WireguardAttribute::Peers(some.iter().map(peer).collect())]
        };
        for some in kept.chunks(16) {
            if let Err(e) = self.set(every(some, false)).and_then(|()| self.set(every(some, true))) {
                // (What the peers have now is not known: all of it is set again next time.)
                self.had = None;
                return Err(e);
            }
        }
        Ok(())
    }

    /// The public key that goes with the private one.
    pub fn public_key(&mut self) -> Result<Key> {
        self.configured_key()?
            .ok_or_else(|| Error::other("the interface has no key"))
    }

    fn configured_key(&mut self) -> Result<Option<Key>> {
        Ok(self.get()?.into_iter().find_map(|attribute| match attribute {
            WireguardAttribute::PublicKey(key) => Some(key),
            _ => None,
        }))
    }

    /// The UDP port the interface listens on.
    pub fn listen_port(&mut self) -> Result<u16> {
        let port = self.get()?.into_iter().find_map(|attribute| match attribute {
            WireguardAttribute::ListenPort(port) => Some(port),
            _ => None,
        });
        port.ok_or_else(|| Error::other("the interface has no port"))
    }

    /// The addresses the interface has, of every family, each with its prefix length.
    pub fn addresses(&self) -> Result<Vec<(IpAddr, u8)>> {
        let found = ask_route(RouteNetlinkMessage::GetAddress(AddressMessage::default()), NLM_F_DUMP)?;
        Ok(found
            .into_iter()
            .filter_map(|found| match found {
                RouteNetlinkMessage::NewAddress(found) if found.header.index == self.index => {
                    let bits = found.header.prefix_len;
                    found.attributes.into_iter().find_map(|attribute| match attribute {
                        AddressAttribute::Address(address) => Some((address, bits)),
                        _ => None,
                    })
                }
                _ => None,
            })
            .collect())
    }

    /// The peers the interface has now.
    pub fn peers(&mut self) -> Result<Vec<Seen>> {
        let now = since_1970();
        let on_key = self.keyed.map(|at| now.saturating_sub(at));
        // (A peer with many allowed addresses comes in parts; the first has what is read.)
        let mut peers: BTreeMap<Key, Seen> = BTreeMap::new();
        for attribute in self.get()? {
            let WireguardAttribute::Peers(some) = attribute else {
                continue;
            };
            for WireguardPeer(attributes) in some {
                let (mut key, mut endpoint, mut handshake) = (None, None, None);
                for attribute in attributes {
                    match attribute {
                        WireguardPeerAttribute::PublicKey(k) => key = Some(k),
                        WireguardPeerAttribute::Endpoint(e) => endpoint = Some(e),
                        WireguardPeerAttribute::LastHandshake(at) => handshake = ago(now, at),
                        _ => {}
                    }
                }
                let Some(key) = key else { continue };
                let seen = Seen {
                    key,
                    endpoint,
                    handshake,
                    on_key,
                };
                peers.entry(key).or_insert(seen);
            }
        }
        Ok(peers.into_values().collect())
    }

    /// Make the interface's peers `wanted`: the ones not wanted go, the others are added
    /// or changed. A peer that is as it was last time is not touched, so it keeps the
    /// endpoint the kernel has learnt from its packets.
    pub fn set_peers(&mut self, wanted: &[Peer]) -> Result<()> {
        let had = match self.had.take() {
            Some(had) => had,
            // First time: whatever is there is not ours to keep.
            None => {
                let there = self.peers()?.into_iter().map(|seen| Peer {
                    key: seen.key,
                    endpoint: None,
                    allowed: Vec::new(),
                    keepalive: 0,
                });
                there.map(|peer| (peer.key, peer)).collect()
            }
        };
        let wanted: BTreeMap<Key, Peer> = wanted.iter().map(|peer| (peer.key, peer.clone())).collect();
        let flags = |flags| WireguardPeerAttribute::Flags(flags);
        let mut changes = Vec::new();
        for key in had.keys().filter(|key| !wanted.contains_key(*key)) {
            let gone = vec![
                WireguardPeerAttribute::PublicKey(*key),
                flags(WireguardPeerFlags::RemoveMe),
            ];
            changes.push(WireguardPeer(gone));
        }
        for peer in wanted.values().filter(|peer| had.get(&peer.key) != Some(*peer)) {
            let mut new = vec![
                WireguardPeerAttribute::PublicKey(peer.key),
                flags(WireguardPeerFlags::ReplaceAllowedIps),
                WireguardPeerAttribute::PersistentKeepalive(peer.keepalive),
                WireguardPeerAttribute::AllowedIps(peer.allowed.iter().map(allowed_ip).collect()),
            ];
            new.extend(peer.endpoint.map(WireguardPeerAttribute::Endpoint));
            changes.push(WireguardPeer(new));
        }
        // (A netlink message holds only so much: a few peers in each.)
        // One the kernel will not have does not keep the others out: all are tried, the
        // first refusal is the answer, and next time everything is set again.
        let mut refused = None;
        for some in changes.chunks(16) {
            let set = self.set(vec![WireguardAttribute::Peers(some.to_vec())]);
            refused = refused.or(set.err());
        }
        match refused {
            Some(e) => Err(e),
            None => {
                self.had = Some(wanted);
                Ok(())
            }
        }
    }

    /// Take the interface away.
    pub fn remove(self) -> Result<()> {
        let gone = RouteNetlinkMessage::DelLink(link(self.index, None));
        ask(protocols::NETLINK_ROUTE, gone, NLM_F_ACK).map(drop)
    }
}

/// The public key of a private one, the kernel's own answer: no X25519 is in the tree, so a
/// WireGuard link is made for the asking (never up), given the key, read, and taken away again
/// whatever came of it. Takes the right to make links (root).
pub fn public_of(key: &Key) -> Result<Key> {
    static MADE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    // (At most 14 characters; no `kp` or `kx` start, which are the pods'.)
    let n = MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 1000;
    let mut device = Device::make(&format!("wgk{:x}n{n}", std::process::id()))?;
    if !device.created() {
        return Err(Error::new(
            ErrorKind::AlreadyExists,
            "temporary WireGuard name already in use",
        ));
    }
    let public = device
        .set(vec![WireguardAttribute::PrivateKey(*key)])
        .and_then(|()| device.public_key());
    let gone = device.remove();
    let public = public?;
    gone?;
    Ok(public)
}

pub(crate) fn ask_route(message: RouteNetlinkMessage, flags: u16) -> Result<Vec<RouteNetlinkMessage>> {
    ask(protocols::NETLINK_ROUTE, message, flags)
}

/// A network card of this machine (what the kernel calls Ethernet: wired, Wi-Fi, a veth).
#[derive(Debug, Clone, PartialEq)]
pub struct Card {
    pub index: u32,
    pub name: String,
    pub mac: [u8; 6],
}

/// Put `address` on the interface `index`, or take it off.
fn put_address(index: u32, address: Ipv6Addr, bits: u8, there: bool) -> Result<()> {
    let mut message = AddressMessage::default();
    message.header.family = AddressFamily::Inet6;
    message.header.prefix_len = bits;
    message.header.index = index;
    message.attributes.push(AddressAttribute::Address(address.into()));
    // A further address (every node has it) is never what this node's own traffic
    // comes from: the others would not take it for this node's. "Deprecated", to
    // the kernel: good to be reached at, not to be picked for calling out.
    if bits == 128 {
        let mut times = CacheInfo::default();
        (times.ifa_preferred, times.ifa_valid) = (0, u32::MAX);
        message.attributes.push(AddressAttribute::CacheInfo(times));
    }
    let (message, flags) = match there {
        true => (RouteNetlinkMessage::NewAddress(message), NLM_F_CREATE | NLM_F_REPLACE),
        false => (RouteNetlinkMessage::DelAddress(message), 0),
    };
    ask(protocols::NETLINK_ROUTE, message, NLM_F_ACK | flags).map(drop)
}

/// The IPv6 addresses (of 128 bits) the interface `index` has.
pub fn addresses6(index: u32) -> Result<Vec<Ipv6Addr>> {
    let mut message = AddressMessage::default();
    message.header.family = AddressFamily::Inet6;
    let found = ask_route(RouteNetlinkMessage::GetAddress(message), NLM_F_DUMP)?;
    Ok(found
        .into_iter()
        .filter_map(|found| match found {
            RouteNetlinkMessage::NewAddress(found) if found.header.index == index && found.header.prefix_len == 128 => {
                found.attributes.into_iter().find_map(|attribute| match attribute {
                    AddressAttribute::Address(std::net::IpAddr::V6(address)) => Some(address),
                    _ => None,
                })
            }
            _ => None,
        })
        .collect())
}

/// Make the further addresses of the interface `index` (besides its own) `wanted`; `held` is
/// what this caller put there before, and the only addresses it takes off again. (The
/// mesh's WireGuard interface, or the loopback where there is no mesh.)
pub fn hold(index: u32, held: &mut BTreeSet<Ipv6Addr>, wanted: &BTreeSet<Ipv6Addr>) -> Result<()> {
    // All are tried; the first that failed is told. (One that would not go, because it
    // was gone already, say, is not tried again.)
    // A kernel that does not answer is not asked the rest: each would wait as long.
    let silent = |tried: &Result<()>| matches!(tried, Err(e) if e.kind() == ErrorKind::TimedOut);
    let mut failed = Ok(());
    for gone in held.clone().difference(wanted) {
        let tried = put_address(index, *gone, 128, false);
        if silent(&tried) {
            return tried;
        }
        failed = failed.and(tried);
        held.remove(gone);
    }
    for new in wanted.difference(&held.clone()) {
        let tried = put_address(index, *new, 128, true);
        if silent(&tried) {
            return tried;
        }
        match tried {
            Ok(()) => drop(held.insert(*new)),
            Err(e) => failed = failed.and(Err(e)),
        }
    }
    failed
}

/// The IPv4 addresses of 32 bits the interface `index` has.
pub fn addresses4(index: u32) -> Result<Vec<Ipv4Addr>> {
    let all = lo_addresses4(index)?;
    Ok(all
        .into_iter()
        .filter(|(_, bits, _)| *bits == 32)
        .map(|(a, ..)| a)
        .collect())
}

/// [`hold`] for IPv4 addresses (each a /32): make the further ones of the interface `index`
/// `wanted`, taking off only what `held` says this caller put there.
pub fn hold4(index: u32, held: &mut BTreeSet<Ipv4Addr>, wanted: &BTreeSet<Ipv4Addr>) -> Result<()> {
    let silent = |tried: &Result<()>| matches!(tried, Err(e) if e.kind() == ErrorKind::TimedOut);
    let mut failed = Ok(());
    for gone in held.clone().difference(wanted) {
        let tried = drop_address4(index, *gone, 32);
        if silent(&tried) {
            return tried;
        }
        match tried {
            // (One that would not go is tried again at the next call.)
            Ok(()) => drop(held.remove(gone)),
            Err(e) => failed = failed.and(Err(e)),
        }
    }
    for new in wanted.difference(&held.clone()) {
        let tried = address4(index, *new, 32, None);
        if silent(&tried) {
            return tried;
        }
        match tried {
            Ok(()) => drop(held.insert(*new)),
            Err(e) => failed = failed.and(Err(e)),
        }
    }
    failed
}

/// The machine's network cards, in the kernel's order, and the loopback's index.
pub fn cards() -> Result<(Vec<Card>, Option<u32>)> {
    use netlink_packet_route::link::LinkLayerType;
    let links = ask_route(RouteNetlinkMessage::GetLink(LinkMessage::default()), NLM_F_DUMP)?;
    let (mut cards, mut loopback) = (Vec::new(), None);
    for link in links {
        let RouteNetlinkMessage::NewLink(link) = link else {
            continue;
        };
        let name = link.attributes.iter().find_map(|attribute| match attribute {
            LinkAttribute::IfName(name) => Some(name.clone()),
            _ => None,
        });
        let mac = link.attributes.iter().find_map(|attribute| match attribute {
            LinkAttribute::Address(mac) => <[u8; 6]>::try_from(&mac[..]).ok(),
            _ => None,
        });
        match (link.header.link_layer_type, name, mac) {
            (LinkLayerType::Loopback, ..) => loopback = Some(link.header.index),
            (LinkLayerType::Ether, Some(name), Some(mac)) => cards.push(Card {
                index: link.header.index,
                name,
                mac,
            }),
            _ => {}
        }
    }
    Ok((cards, loopback))
}

/// Bring a link up.
pub fn up(index: u32) -> Result<()> {
    let mut up = link(index, None);
    up.header.flags = LinkFlags::Up;
    up.header.change_mask = LinkFlags::Up;
    ask_route(RouteNetlinkMessage::SetLink(up), NLM_F_ACK).map(drop)
}

/// Give a link an IPv4 address (again does no harm), and send what is for elsewhere
/// through `gateway` if there is one.
pub fn address4(index: u32, address: std::net::Ipv4Addr, bits: u8, gateway: Option<std::net::Ipv4Addr>) -> Result<()> {
    use netlink_packet_route::route::{
        RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
    };
    let message = address_message(index, address, bits);
    let flags = NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    ask_route(RouteNetlinkMessage::NewAddress(message), flags)?;
    let Some(gateway) = gateway else { return Ok(()) };
    let mut route = RouteMessage::default();
    route.header.address_family = AddressFamily::Inet;
    route.header.table = 254; // main
    route.header.protocol = RouteProtocol::Boot;
    route.header.scope = RouteScope::Universe;
    route.header.kind = RouteType::Unicast;
    route.attributes.extend([
        RouteAttribute::Gateway(RouteAddress::Inet(gateway)),
        RouteAttribute::Oif(index),
    ]);
    ask_route(RouteNetlinkMessage::NewRoute(route), flags).map(drop)
}

/// The IPv4 routes of the main table that are not the default one: the link each goes out
/// by, its network and its prefix length.
pub fn routes4() -> Result<Vec<(u32, Ipv4Addr, u8)>> {
    use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteMessage};
    let mut asked = RouteMessage::default();
    asked.header.address_family = AddressFamily::Inet;
    let found = ask_route(RouteNetlinkMessage::GetRoute(asked), NLM_F_DUMP)?;
    Ok(found
        .into_iter()
        .filter_map(|found| {
            let RouteNetlinkMessage::NewRoute(route) = found else {
                return None;
            };
            let (mut to, mut by) = (None, 0);
            for attribute in route.attributes {
                match attribute {
                    RouteAttribute::Destination(RouteAddress::Inet(a)) => to = Some(a),
                    RouteAttribute::Oif(index) => by = index,
                    _ => {}
                }
            }
            let bits = route.header.destination_prefix_length;
            (route.header.table == 254 && bits > 0).then_some((by, to?, bits))
        })
        .collect())
}

/// The label kith puts on the gateway it holds on the loopback (a label of the loopback's
/// must begin with its name).
const GATEWAY_LABEL: &str = "lo:kith";

/// Held by the tests that put a gateway on the loopback (the machine's, or the namespace's, has one).
#[cfg(test)]
pub(crate) static LO: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The IPv4 addresses of the link `index`, each with its prefix length and its label if it has one.
fn lo_addresses4(index: u32) -> Result<Vec<(Ipv4Addr, u8, Option<String>)>> {
    let mut message = AddressMessage::default();
    message.header.family = AddressFamily::Inet;
    let found = ask_route(RouteNetlinkMessage::GetAddress(message), NLM_F_DUMP)?;
    Ok(found
        .into_iter()
        .filter_map(|found| match found {
            RouteNetlinkMessage::NewAddress(found) if found.header.index == index => {
                let (mut address, mut label) = (None, None);
                for attribute in found.attributes {
                    match attribute {
                        AddressAttribute::Local(IpAddr::V4(local)) => address = Some(local),
                        AddressAttribute::Address(IpAddr::V4(a)) => address = address.or(Some(a)),
                        AddressAttribute::Label(name) => label = Some(name),
                        _ => {}
                    }
                }
                address.map(|address| (address, found.header.prefix_len, label))
            }
            _ => None,
        })
        .collect())
}

/// Give the link `index` (the loopback) the `gateway` as a /32 marked as kith's, and take
/// off every other address it marked so before: a gateway of an earlier range is no longer
/// this node's to answer for. (An address without the mark is not touched, except the gateway
/// itself: put by an earlier kithd, without the mark, it is put again with it, the kernel
/// does not give a label to an address that is there.) All are tried; the first error is told.
pub fn gateway4(index: u32, gateway: Ipv4Addr) -> Result<()> {
    let mut failed = Ok(());
    for (address, bits, label) in lo_addresses4(index)? {
        let marked = label.as_deref() == Some(GATEWAY_LABEL);
        if (address == gateway && bits == 32 && !marked) || (address != gateway && marked) {
            failed = failed.and(drop_address4(index, address, bits));
        }
    }
    let mut message = address_message(index, gateway, 32);
    message.attributes.push(AddressAttribute::Label(GATEWAY_LABEL.into()));
    let put = ask_route(
        RouteNetlinkMessage::NewAddress(message),
        NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
    );
    failed.and(put.map(drop))
}

/// The kernel's message for `address`/`bits` on link `index`.
fn address_message(index: u32, address: std::net::Ipv4Addr, bits: u8) -> AddressMessage {
    let mut message = AddressMessage::default();
    message.header.family = AddressFamily::Inet;
    message.header.prefix_len = bits;
    message.header.index = index;
    let mask = u32::MAX.checked_shl(32 - u32::from(bits.min(32))).unwrap_or(0);
    let broadcast = std::net::Ipv4Addr::from(u32::from(address) | !mask);
    message.attributes.extend([
        AddressAttribute::Local(address.into()),
        AddressAttribute::Address(address.into()),
        AddressAttribute::Broadcast(broadcast),
    ]);
    message
}

/// Give a link an IPv4 address that the kernel takes off by itself `seconds` from now (again
/// does no harm, and starts the time again): an address held for as long as someone says so.
/// It is no route, and no gateway: a card in that network has them already.
pub fn address4_for(index: u32, address: std::net::Ipv4Addr, bits: u8, seconds: u32) -> Result<()> {
    let mut message = address_message(index, address, bits);
    let mut times = CacheInfo::default();
    (times.ifa_preferred, times.ifa_valid) = (seconds, seconds);
    message.attributes.push(AddressAttribute::CacheInfo(times));
    let flags = NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    ask_route(RouteNetlinkMessage::NewAddress(message), flags).map(drop)
}

/// Take an IPv4 address off a link; one that is not there (its time ran out) is no error.
pub fn drop_address4(index: u32, address: std::net::Ipv4Addr, bits: u8) -> Result<()> {
    let message = address_message(index, address, bits);
    match ask_route(RouteNetlinkMessage::DelAddress(message), NLM_F_ACK) {
        // (EADDRNOTAVAIL: the kernel's word for an address it does not have.)
        Err(e) if e.raw_os_error() == Some(99) || e.kind() == ErrorKind::NotFound => Ok(()),
        other => other.map(drop),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key switched half a second into a second: whether the handshake is of the new key is told from one a
    /// millisecond after the switch and one a millisecond before it.
    #[test]
    fn a_handshake_is_as_old_as_the_kernel_says_to_the_millisecond() {
        let ms = Duration::from_millis;
        let (switched, now) = (ms(1_700_000_000_500), ms(1_700_000_000_600));
        let shook = |at: Duration| {
            let at = WireguardTimeSpec {
                seconds: at.as_secs() as i64,
                nano_seconds: at.subsec_nanos().into(),
            };
            ago(now, at).unwrap()
        };
        assert_eq!(shook(switched + ms(1)), ms(99));
        assert_eq!(shook(switched - ms(1)), ms(101));
        // (One after the clock was read is as old as nothing; and a peer that never shook hands has none.)
        assert_eq!(shook(now + ms(5)), ms(0));
        assert_eq!(ago(now, WireguardTimeSpec::default()), None);
    }

    /// How to run the tests that need a network namespace of their own (CI runs them so, see ci.yml).
    const LO_ONLY_HOW: &str =
        "not root of a network namespace of its own: unshare -Urn cargo test -p kith-mesh --lib lo_only";

    #[test]
    fn lo_only_resume_mesh_created_before_setting_its_key() {
        if !crate::netns::own() {
            return crate::netns::skip("lo_only_resume_mesh_created_before_setting_its_key", LO_ONLY_HOW);
        }
        let name = "wg-no-key";
        let link = Device::make(name).unwrap();
        let result = Device::ensure(name, &[7; 32], 33231, Ipv6Addr::from(0xfd00u128 << 112 | 2));
        link.remove().unwrap();
        assert!(!result.unwrap().created());
    }

    /// With traffic the handshake on a new key comes at once: before whoever asked for the key has its answer.
    /// It is told from one with the key before all the same.
    #[test]
    fn lo_only_a_handshake_right_after_a_new_key_is_told_from_one_before_it() {
        if !crate::netns::own() {
            let name = "lo_only_a_handshake_right_after_a_new_key_is_told_from_one_before_it";
            return crate::netns::skip(name, LO_ONLY_HOW);
        }
        use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
        up(1).unwrap(); // (the two call each other over the loopback)
        let at = |net: u128, host: u128| Ipv6Addr::from((0xfd00 + net) << 112 | host);
        let (old, new, strange) = ([7; 32], [9; 32], [11; 32]);
        let mut a = Device::ensure("wg-shake-a", &old, 33331, at(0, 1)).unwrap();
        let mut b = Device::ensure("wg-shake-b", &[8; 32], 33332, at(1, 1)).unwrap();
        let peer = |key: Key, port: Option<u16>| Peer {
            key,
            endpoint: port.map(|port| (Ipv4Addr::LOCALHOST, port).into()),
            allowed: port.map(|_| (at(0, 0).into(), 48)).into_iter().collect(),
            keepalive: 0,
        };
        a.set_peers(&[peer(b.public_key().unwrap(), Some(33332))]).unwrap();
        b.set_peers(&[
            peer(public_of(&old).unwrap(), Some(33331)),
            peer(public_of(&new).unwrap(), None),
        ])
        .unwrap();
        let wait_for = |a: &mut Device, what: &str, is: &dyn Fn(&Seen) -> bool| {
            let until = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                let seen = a.peers().unwrap().remove(0);
                if is(&seen) {
                    return seen;
                }
                assert!(std::time::Instant::now() < until, "{what}: {seen:?}");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let on_this = |seen: &Seen| matches!((seen.handshake, seen.on_key), (Some(ago), Some(key)) if ago < key);
        let socket = std::net::UdpSocket::bind("[::]:0").unwrap();
        nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::BindToDevice, &"wg-shake-a".into()).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(Relaxed) {
                    let _ = socket.send_to(b"x", (at(0, 5), 9));
                    std::thread::sleep(Duration::from_micros(50));
                }
            });
            let first = wait_for(&mut a, "no handshake", &|seen| seen.handshake.is_some());
            assert_eq!(first.on_key, None);
            // (One in the very instant of the switch does not count, and no other follows: the key is set again then.)
            let shakes = |a: &mut Device| {
                (0..3).any(|_| {
                    a.set_private_key(&old).unwrap();
                    a.set_private_key(&new).unwrap();
                    let until = std::time::Instant::now() + Duration::from_secs(8);
                    while std::time::Instant::now() < until {
                        if on_this(&a.peers().unwrap()[0]) {
                            return true;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    false
                })
            };
            assert!(shakes(&mut a), "no handshake on the new key");
            // The same key given once more is no change to the kernel; with the old one in between it is.
            a.set_private_key(&new).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            assert!(
                !on_this(&a.peers().unwrap()[0]),
                "a key the interface has made it shake hands anew"
            );
            assert!(shakes(&mut a), "no handshake on the new key set again");
            // (The answer is on its way until here: by this time the handshake was before the new key.)
            let answered = std::time::Instant::now();
            let seen = wait_for(&mut a, "gone", &|_| true);
            assert!(
                seen.handshake.unwrap() > answered.elapsed() && on_this(&seen),
                "{seen:?}"
            );
            stop.store(true, Relaxed);
        });
        // A key the peer does not know: the handshake that is there is the one with the key before.
        a.set_private_key(&strange).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let seen = a.peers().unwrap().remove(0);
        assert!(seen.handshake.is_some() && !on_this(&seen), "{seen:?}");
        a.remove().unwrap();
        b.remove().unwrap();
    }

    /// With no traffic at all: the other end goes on sending its keepalives by the old session, more often than
    /// this end's are due, so these never are. The new key is shaken hands on all the same.
    #[test]
    fn lo_only_a_new_key_is_shaken_hands_on_in_a_quiet_mesh() {
        if !crate::netns::own() {
            return crate::netns::skip("lo_only_a_new_key_is_shaken_hands_on_in_a_quiet_mesh", LO_ONLY_HOW);
        }
        up(1).unwrap(); // (the two call each other over the loopback)
        let at = |net: u128| Ipv6Addr::from((0xfd00 + net) << 112 | 1);
        let (old, new) = ([7; 32], [9; 32]);
        let mut a = Device::ensure("wg-quiet-a", &old, 33341, at(0)).unwrap();
        let mut b = Device::ensure("wg-quiet-b", &[8; 32], 33342, at(1)).unwrap();
        let peer = |key: Key, port: Option<u16>, keepalive: u16| Peer {
            key,
            endpoint: port.map(|port| (Ipv4Addr::LOCALHOST, port).into()),
            allowed: Vec::new(),
            keepalive,
        };
        b.set_peers(&[
            peer(public_of(&old).unwrap(), Some(33341), 1),
            peer(public_of(&new).unwrap(), None, 0),
        ])
        .unwrap();
        a.set_peers(&[peer(b.public_key().unwrap(), Some(33342), 3)]).unwrap();
        let within = |a: &mut Device, seconds: u64, is: &dyn Fn(&Seen) -> bool| {
            let until = std::time::Instant::now() + Duration::from_secs(seconds);
            while std::time::Instant::now() < until {
                if is(&a.peers().unwrap()[0]) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            false
        };
        assert!(within(&mut a, 20, &|seen| seen.handshake.is_some()), "no handshake");
        // (Long enough for the other end's keepalives to be under way.)
        std::thread::sleep(Duration::from_millis(1500));
        a.set_private_key(&new).unwrap();
        let on_this = |seen: &Seen| matches!((seen.handshake, seen.on_key), (Some(ago), Some(key)) if ago < key);
        assert!(
            within(&mut a, 12, &on_this),
            "nobody began a handshake: {:?}",
            a.peers()
        );
        a.remove().unwrap();
        b.remove().unwrap();
    }

    #[test]
    fn lo_only_existing_mesh_keeps_its_own_key_and_port() {
        if !crate::netns::own() {
            return crate::netns::skip("lo_only_existing_mesh_keeps_its_own_key_and_port", LO_ONLY_HOW);
        }
        let name = "wg-lease-test";
        let ip = Ipv6Addr::from(0xfd00u128 << 112 | 1);
        let mut original = Device::ensure(name, &[7; 32], 33131, ip).unwrap();
        assert!(original.created());
        let public = original.public_key().unwrap();
        let attempt = Device::ensure(name, &[9; 32], 33132, ip);
        let after = (original.public_key().unwrap(), original.listen_port().unwrap());
        let same = Device::ensure(name, &[7; 32], 33131, ip);
        original.remove().unwrap();
        assert!(
            attempt.is_err(),
            "a different state must not take an existing interface"
        );
        assert!(after.0 == public && after.1 == 33131);
        assert!(!same.unwrap().created());
    }

    #[test]
    fn lo_only_lookup_failure_cleans_up_an_exclusive_create() {
        if !crate::netns::own() {
            return crate::netns::skip("lo_only_lookup_failure_cleans_up_an_exclusive_create", LO_ONLY_HOW);
        }
        let name = "wg-failed-open";
        let made = Device::make(name).unwrap();
        assert!(made.created());
        for created in [false, true] {
            let failed = Device::finish_lookup(name, created, Err(Error::other("GetLink unavailable")));
            assert!(failed.is_err());
            assert_eq!(Device::open(name).unwrap().is_none(), created);
        }
    }

    /// Takes off what a test put on the loopback, when it ends or panics.
    struct Clean;
    impl Drop for Clean {
        fn drop(&mut self) {
            for (address, bits, _) in lo_addresses4(1).unwrap_or_default() {
                if !address.is_loopback() {
                    let _ = drop_address4(1, address, bits);
                }
            }
        }
    }

    fn now() -> Vec<Ipv4Addr> {
        let mut now: Vec<_> = lo_addresses4(1)
            .unwrap()
            .into_iter()
            .map(|(address, ..)| address)
            .collect();
        now.sort();
        now
    }

    /// Run as root of a network namespace: `unshare -Urn cargo test -p kith-mesh --lib lo_only`.
    /// (Anywhere else it is skipped: it must not touch a real loopback.)
    #[test]
    fn lo_only_the_new_gateway() {
        if !crate::netns::own() {
            return crate::netns::skip("lo_only_the_new_gateway", LO_ONLY_HOW);
        }
        let _lo = LO.lock().unwrap_or_else(|e| e.into_inner());
        up(1).unwrap();
        drop(Clean); // what another test left on this namespace's loopback
        let _clean = Clean;
        let (a, b, other) = (
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 2),
            Ipv4Addr::new(198, 51, 100, 9),
        );
        // A gateway put by an earlier kithd (no label), and an address of another's.
        address4(1, a, 32, None).unwrap();
        address4(1, other, 32, None).unwrap();
        gateway4(1, a).unwrap();
        gateway4(1, a).unwrap(); // again does no harm
        // A marked one that is not a /32 goes with its own length.
        let odd = Ipv4Addr::new(198, 51, 100, 20);
        let mut message = address_message(1, odd, 31);
        message.attributes.push(AddressAttribute::Label(GATEWAY_LABEL.into()));
        ask_route(RouteNetlinkMessage::NewAddress(message), NLM_F_ACK | NLM_F_CREATE).unwrap();
        assert!(now().contains(&odd));
        gateway4(1, b).unwrap();
        // The one without a mark is not touched.
        assert_eq!(now(), [Ipv4Addr::LOCALHOST, b, other]);
        drop_address4(1, other, 32).unwrap();
        assert_eq!(now(), [Ipv4Addr::LOCALHOST, b]);
    }

    /// A held address (`address4_for`, so a secondary of the primary beside it) is there again once a new
    /// primary is up and the held address is put again, which is what kithd's pass does every 500 ms
    /// (`home.rs`). Whether the kernel takes the secondary off with its primary or promotes it depends on
    /// `promote_secondaries`, so the test does not assume either: the end state is the same.
    #[test]
    fn lo_only_a_held_address_comes_back_once_its_primary_is_dropped() {
        if !crate::netns::own() {
            return crate::netns::skip(
                "lo_only_a_held_address_comes_back_once_its_primary_is_dropped",
                LO_ONLY_HOW,
            );
        }
        let _lo = LO.lock().unwrap_or_else(|e| e.into_inner());
        up(1).unwrap();
        drop(Clean); // what another test left on this namespace's loopback
        let _clean = Clean;
        let (primary, held, next) = (
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 50),
            Ipv4Addr::new(198, 51, 100, 2),
        );
        address4(1, primary, 24, None).unwrap();
        address4_for(1, held, 24, 3600).unwrap();
        assert!(now().contains(&held));
        drop_address4(1, primary, 24).unwrap();
        address4(1, next, 24, None).unwrap();
        address4_for(1, held, 24, 3600).unwrap();
        assert_eq!(now(), [Ipv4Addr::LOCALHOST, next, held]);
    }

    #[test]
    fn a_silent_kernel_is_a_timeout() {
        // Nothing asked, so nothing to read: the read gives up.
        let Ok(socket) = socket(protocols::NETLINK_ROUTE) else {
            return eprintln!("skipped: no netlink here");
        };
        limit(&socket, Duration::from_millis(50)).unwrap();
        let started = std::time::Instant::now();
        let read = socket.recv_from_full();
        let e = silent(read.unwrap_err());
        assert_eq!(
            (e.kind(), e.to_string().as_str()),
            (ErrorKind::TimedOut, "the kernel did not answer (netlink)")
        );
        assert_eq!(silent(Error::from(ErrorKind::NotFound)).kind(), ErrorKind::NotFound);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn an_ipv4_allowed_address_is_written_as_ipv4_with_its_length() {
        let net: (IpAddr, u8) = ("100.89.1.2".parse().unwrap(), 32);
        assert_eq!(
            allowed_ip(&net),
            WireguardAllowedIp(vec![
                WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv4),
                WireguardAllowedIpAttr::IpAddr(net.0),
                WireguardAllowedIpAttr::Cidr(32),
            ])
        );
    }

    #[test]
    fn an_ipv6_allowed_address_is_written_as_ipv6_with_its_length() {
        let net: (IpAddr, u8) = ("fd8a:2b3c:4d5e:5::".parse().unwrap(), 64);
        assert_eq!(
            allowed_ip(&net),
            WireguardAllowedIp(vec![
                WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv6),
                WireguardAllowedIpAttr::IpAddr(net.0),
                WireguardAllowedIpAttr::Cidr(64),
            ])
        );
    }
}
