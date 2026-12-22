//! The mesh between a cluster's nodes: one kernel WireGuard interface per node, set up
//! over netlink (no `ip`, no `wg`). This crate works out who gets which address and which
//! peers a node should have ([`prefix`], [`node_address`], [`wanted`]), and makes an
//! interface so ([`Device`]). Who the nodes are, and telling them of each other, is the
//! caller's part.
//!
//! Addresses are IPv6 unique local ones: the cluster has a /48 (from something every node
//! of it knows, like its CA), every node an /80 of that (from its name) for itself (`::1`)
//! and for what runs on it.
//
// ponytail: direct paths, holes punched where an edge node saw each end, and one relay hop
// through an edge node. Two nodes behind NATs that map a port per destination (symmetric) do
// not get a hole: they talk through an edge node for good.

pub mod exit;
mod netlink;
pub mod people;
pub mod pod;

pub use netlink::{
    Card, Device, Seen, address4, address4_for, addresses4, addresses6, cards, drop_address4, gateway4, hold, hold4,
    public_of, routes4, up,
};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// A WireGuard key, private or public.
pub type Key = [u8; 32];

/// How many bits of an address say which cluster, and which node of it.
pub const MESH_BITS: u8 = 48;
pub const NODE_BITS: u8 = 80;

/// Seconds between the packets that keep a path through a NAT open.
const KEEPALIVE: u16 = 25;

/// The cluster's /48: `fd`, then 40 bits of `seed`'s hash (RFC 4193 asks for 40 bits
/// nobody else is likely to have).
pub fn prefix(seed: &[u8]) -> Ipv6Addr {
    let mut bytes = [0; 16];
    bytes[0] = 0xfd;
    bytes[1..6].copy_from_slice(&Sha256::digest(seed)[..5]);
    bytes.into()
}

/// The /80 of the node called `name`: 32 bits of the name's hash after the cluster's 48.
/// Two names can land on one (likely from some 65 000 nodes on): whoever admits nodes
/// has to refuse the second.
pub fn node_net(prefix: Ipv6Addr, name: &str) -> Ipv6Addr {
    let mut bytes = prefix.octets();
    bytes[6..10].copy_from_slice(&Sha256::digest(name.as_bytes())[..4]);
    // (The last /80 is the services'.)
    if bytes[6..10] == SERVICES {
        bytes[9] = 0xfe;
    }
    bytes.into()
}

/// The /80 no node has: the addresses in it belong to services, and every node has all
/// of them.
const SERVICES: [u8; 4] = [0xff; 4];

/// The address of the service `name` in `namespace`: in the services' /80, 48 bits of
/// the hash of the two. (Two services can land on one: likely from some 16 million on.)
pub fn service_address(prefix: Ipv6Addr, namespace: &str, name: &str) -> Ipv6Addr {
    let mut bytes = prefix.octets();
    bytes[6..10].copy_from_slice(&SERVICES);
    bytes[10..].copy_from_slice(&Sha256::digest(format!("{namespace}/{name}").as_bytes())[..6]);
    bytes.into()
}

/// Is `address` one of the cluster's (a node's, a service's)?
pub fn in_mesh(prefix: Ipv6Addr, address: Ipv6Addr) -> bool {
    prefix.octets()[..6] == address.octets()[..6]
}

/// Is `address` a Service's of the cluster `prefix`: in its services' /80?
pub fn is_service_address(prefix: Ipv6Addr, address: Ipv6Addr) -> bool {
    in_mesh(prefix, address) && address.octets()[6..10] == SERVICES
}

/// The node's own address: the first of its /80.
pub fn node_address(prefix: Ipv6Addr, name: &str) -> Ipv6Addr {
    let mut bytes = node_net(prefix, name).octets();
    bytes[15] = 1;
    bytes.into()
}

/// What a node knows of another one.
#[derive(Debug, Clone, PartialEq)]
pub struct Member {
    pub name: String,
    pub key: Key,
    /// Where it said it can be reached, if anywhere.
    pub endpoint: Option<SocketAddr>,
    /// It has a public address and passes traffic on between nodes that cannot reach
    /// each other.
    pub edge: bool,
    /// False once it should have answered directly and has not for some minutes.
    pub reached: bool,
    /// Its traffic is never to go through an edge node.
    pub direct_only: bool,
    /// The names of the nodes it says it shook hands with lately (a node that does not say
    /// has none).
    pub reaches: Vec<String>,
    /// Where an edge node last saw its packets come from: outside its NAT, if it is behind one.
    pub seen: Option<SocketAddr>,
}

/// A peer as the interface should have it (and as kithd asks its root part for it).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Peer {
    pub key: Key,
    pub endpoint: Option<SocketAddr>,
    /// The addresses (address and length: a node's /80, IPv4 or IPv6) whose traffic goes to
    /// and comes from this peer.
    pub allowed: Vec<(IpAddr, u8)>,
    pub keepalive: u16,
}

/// The peers the node `me` should have: every other member, each with its own /80. A
/// member that is not reached directly is reached through an edge node that is, if there
/// is one: its /80 goes to that peer. (It stays a peer, so it is tried directly all the
/// while, and gets its /80 back when it answers.)
//
// ponytail: the relay is the first edge node this node reaches that says it reaches both
// this node and the other end; none that says so (older nodes say nothing): the first
// edge node this node reaches. Reports are a few minutes old at worst, and the two ends
// read them at different times: they can pick different ones for a while.
pub fn wanted(prefix: Ipv6Addr, me: &str, members: &[Member]) -> Vec<Peer> {
    let others = || members.iter().filter(|member| member.name != me);
    // Behind another NAT than this node (an edge node saw the two at different addresses), a
    // member is called where the edge node saw it. Both ends call each other's NAT every
    // KEEPALIVE, which opens a path through NATs that keep one port for a socket whoever it
    // sends to. Behind the same NAT, or seen by none, it is called where it said it is.
    let outside = members
        .iter()
        .find(|member| member.name == me)
        .and_then(|member| member.seen);
    let endpoint = |member: &Member| {
        let apart = |seen: &SocketAddr| outside.is_none_or(|outside| outside.ip() != seen.ip());
        member.seen.filter(apart).or(member.endpoint)
    };
    // (Either end may say so: one that is not reached then has no path until it answers.)
    let mine = members.iter().any(|member| member.name == me && member.direct_only);
    let through = |member: &Member| {
        if member.reached || member.direct_only || mine {
            return None;
        }
        let edges: Vec<&Member> = others().filter(|edge| edge.edge && edge.reached).collect();
        let says = |edge: &Member| {
            [me, &member.name]
                .iter()
                .all(|name| edge.reaches.iter().any(|r| r == name))
        };
        edges.iter().copied().find(|edge| says(edge)).or(edges.first().copied())
    };
    let peer = |member: &Member| {
        let node = |name: &str| (IpAddr::V6(node_net(prefix, name)), NODE_BITS);
        let mut allowed = Vec::new();
        if through(member).is_none() {
            allowed.push(node(&member.name));
        }
        let relayed = others().filter(|other| through(other).is_some_and(|relay| relay.key == member.key));
        allowed.extend(relayed.map(|other| node(&other.name)));
        Peer {
            key: member.key,
            endpoint: endpoint(member),
            allowed,
            keepalive: KEEPALIVE,
        }
    };
    others().map(peer).collect()
}

/// What the tests that need a network namespace of their own (`unshare -Urn`) share.
#[cfg(test)]
pub(crate) mod netns {
    /// Root of a network namespace of its own: the one `unshare -Urn` gives, not the machine's first process's.
    pub(crate) fn own() -> bool {
        let own = std::fs::read_link("/proc/self/ns/net").ok();
        nix::unistd::getuid().is_root() && own.is_some() && std::fs::read_link("/proc/1/ns/net").ok() != own
    }

    /// A skip the CI log shows: `eprintln!` is captured by the harness, and a passing test's output
    /// is dropped, so the line is written past it, as a GitHub `::warning` annotation.
    pub(crate) fn skip(test: &str, how: &str) {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr(),
            "::warning title=SKIP::SKIP (not a pass): {test}: {how}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only an address in the services' /80 of this cluster is a Service's: not a node's, not another cluster's.
    #[test]
    fn a_service_address_is_in_the_services_80_of_the_cluster() {
        let mesh = prefix(b"a cluster");
        assert!(is_service_address(mesh, service_address(mesh, "default", "web")));
        assert!(!is_service_address(mesh, node_address(mesh, "alpha")));
        assert!(!is_service_address(
            prefix(b"another"),
            service_address(mesh, "default", "web")
        ));
        assert!(!is_service_address(mesh, Ipv6Addr::LOCALHOST));
    }

    /// A member an edge node saw behind another NAT is called there; behind this node's own NAT,
    /// or seen by none, where it said it is; reached or not, the same.
    #[test]
    fn a_member_seen_behind_another_nat_is_called_where_it_was_seen() {
        let mesh = prefix(b"a cluster");
        let member = |name: &str, endpoint: [u8; 4], seen: Option<([u8; 4], u16)>, reached| Member {
            name: name.into(),
            key: [name.as_bytes()[0]; 32],
            endpoint: Some((endpoint, 51820).into()),
            edge: name == "e",
            reached,
            direct_only: false,
            reaches: Vec::new(),
            seen: seen.map(Into::into),
        };
        let to = |me: &str, members: &[Member], other: u8| {
            let peers = wanted(mesh, me, members);
            peers
                .into_iter()
                .find(|peer| peer.key[0] == other)
                .unwrap()
                .endpoint
                .unwrap()
        };
        for reached in [false, true] {
            // a and b each behind its own NAT (both 192.168.1.2 at home), e public.
            let apart = [
                member("a", [192, 168, 1, 2], Some(([203, 0, 113, 2], 40001)), reached),
                member("b", [192, 168, 1, 2], Some(([203, 0, 113, 3], 40002)), reached),
                member("e", [203, 0, 113, 1], Some(([203, 0, 113, 1], 51820)), true),
            ];
            assert_eq!(to("a", &apart, b'b'), ([203, 0, 113, 3], 40002).into());
            assert_eq!(to("b", &apart, b'a'), ([203, 0, 113, 2], 40001).into());
            // The edge node calls each where it saw it, and is called where it is.
            assert_eq!(to("e", &apart, b'a'), ([203, 0, 113, 2], 40001).into());
            assert_eq!(to("a", &apart, b'e'), ([203, 0, 113, 1], 51820).into());
            // Behind the same NAT: the address on their own network.
            let together = [
                member("a", [192, 168, 1, 2], Some(([203, 0, 113, 2], 40001)), reached),
                member("b", [192, 168, 1, 3], Some(([203, 0, 113, 2], 40002)), reached),
            ];
            assert_eq!(to("a", &together, b'b'), ([192, 168, 1, 3], 51820).into());
            // Seen by no edge node: where it said it is.
            let unseen = [
                member("a", [10, 0, 0, 1], None, reached),
                member("b", [10, 0, 0, 2], None, reached),
            ];
            assert_eq!(to("a", &unseen, b'b'), ([10, 0, 0, 2], 51820).into());
        }
    }

    #[test]
    fn addresses_peers_and_relay() {
        // One cluster, one /48; one node, one /80 in it; both the same whoever works it out.
        let mesh = prefix(b"some cluster's CA");
        assert_eq!(mesh.segments()[0] >> 8, 0xfd);
        assert_eq!(mesh.segments()[3..], [0; 5]);
        assert_ne!(mesh, prefix(b"another cluster's CA"));
        let (a, b) = (node_net(mesh, "a"), node_net(mesh, "b"));
        assert_ne!(a, b);
        assert_eq!(a.segments()[..3], mesh.segments()[..3]);
        assert_eq!(a.segments()[5..], [0; 3]);
        assert_eq!(node_address(mesh, "a").segments()[7], 1);
        assert_eq!(node_address(mesh, "a").segments()[..7], a.segments()[..7]);
        // A service: in the cluster, in no node's part, the same for the same name.
        let web = service_address(mesh, "default", "web");
        assert!(in_mesh(mesh, web) && in_mesh(mesh, a) && !in_mesh(mesh, prefix(b"another")));
        assert_eq!(web.segments()[3..5], [0xffff, 0xffff]);
        assert_ne!(web, service_address(mesh, "other", "web"));
        assert_eq!(web, service_address(mesh, "default", "web"));

        let member = |name: &str, edge, reached| Member {
            name: name.into(),
            key: [name.as_bytes()[0]; 32],
            endpoint: Some(([10, 0, 0, name.as_bytes()[0]], 51820).into()),
            edge,
            reached,
            direct_only: false,
            reaches: Vec::new(),
            seen: None,
        };
        // (Each allowed address is a node's /80: the nets compared are the /80s' addresses.)
        let nets = |peers: &[Peer]| -> Vec<(u8, Vec<Ipv6Addr>)> {
            let of = |peer: &Peer| {
                let nets = peer
                    .allowed
                    .iter()
                    .map(|&(net, bits)| match net {
                        IpAddr::V6(net) if bits == NODE_BITS => net,
                        other => panic!("not a node's /80: {other}/{bits}"),
                    })
                    .collect();
                (peer.key[0], nets)
            };
            peers.iter().map(of).collect()
        };
        // Everyone reached: every other node is a peer with its own /80, and not oneself.
        let all = [
            member("a", false, true),
            member("b", true, true),
            member("c", false, true),
        ];
        let peers = wanted(mesh, "a", &all);
        assert_eq!(nets(&peers), [(b'b', vec![b]), (b'c', vec![node_net(mesh, "c")])]);
        assert_eq!((peers[0].endpoint, peers[0].keepalive), (all[1].endpoint, 25));
        // c does not answer: it goes through the edge node b, and stays a peer.
        let lost = [all[0].clone(), all[1].clone(), member("c", false, false)];
        let peers = wanted(mesh, "a", &lost);
        assert_eq!(nets(&peers), [(b'b', vec![b, node_net(mesh, "c")]), (b'c', vec![])]);
        // The edge node itself has nobody to go through: everyone keeps their own.
        let peers = wanted(mesh, "b", &lost);
        assert_eq!(nets(&peers), [(b'a', vec![a]), (b'c', vec![node_net(mesh, "c")])]);
        // c will not be relayed: it keeps its own /80 (tried directly, reached or not), and
        // the edge node gets none of it. The same when it is a who says so.
        let direct = |name: &str, reached| Member {
            direct_only: true,
            ..member(name, false, reached)
        };
        let never = [all[0].clone(), all[1].clone(), direct("c", false)];
        let unrelayed = [(b'b', vec![b]), (b'c', vec![node_net(mesh, "c")])];
        assert_eq!(nets(&wanted(mesh, "a", &never)), unrelayed);
        let mine = [direct("a", true), all[1].clone(), member("c", false, false)];
        assert_eq!(nets(&wanted(mesh, "a", &mine)), unrelayed);
        // No edge node that answers: nothing to go through, c keeps its own.
        let alone = [all[0].clone(), member("b", true, false), member("c", false, false)];
        let peers = wanted(mesh, "a", &alone);
        assert_eq!(nets(&peers), [(b'b', vec![b]), (b'c', vec![node_net(mesh, "c")])]);
        // Two edge nodes, the first (b) not reaching c: c goes through d, which reaches a and c.
        let sees = |member: Member, names: &[&str]| Member {
            reaches: names.iter().map(|name| name.to_string()).collect(),
            ..member
        };
        let blind = [
            all[0].clone(),
            sees(member("b", true, true), &["a"]),
            member("c", false, false),
            sees(member("d", true, true), &["a", "c"]),
        ];
        let d = node_net(mesh, "d");
        let peers = wanted(mesh, "a", &blind);
        assert_eq!(
            nets(&peers),
            [(b'b', vec![b]), (b'c', vec![]), (b'd', vec![d, node_net(mesh, "c")])]
        );
        // An edge node that reports nothing about c (one that has not yet): the first that answers.
        let silent = [all[0].clone(), member("b", true, true), member("c", false, false)];
        assert_eq!(
            nets(&wanted(mesh, "a", &silent))[0],
            (b'b', vec![b, node_net(mesh, "c")])
        );
    }
}
