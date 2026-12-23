use crate::wire::read_name;
use crate::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const A: u16 = 1;
const CNAME: u16 = 5;
const TXT: u16 = 16;
const SRV: u16 = 33;
const ANY: u16 = 255;

use std::net::IpAddr;

/// A query packet built by hand.
fn query(id: u16, name: &str, qtype: u16, edns: Option<u16>) -> Vec<u8> {
    let mut q = [id, 0x0100, 1, 0, 0, u16::from(edns.is_some())]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect::<Vec<_>>();
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.push(0);
    q.extend([qtype.to_be_bytes(), 1u16.to_be_bytes()].concat());
    if let Some(size) = edns {
        q.push(0);
        q.extend([41u16, size, 0, 0, 0].iter().flat_map(|v| v.to_be_bytes()));
    }
    q
}

struct Rr {
    name: String,
    ty: u16,
    at: usize,
    len: usize,
}

struct Reply {
    raw: Vec<u8>,
    flags: u16,
    an: Vec<Rr>,
    ns: Vec<Rr>,
}

impl Reply {
    fn rcode(&self) -> u16 {
        self.flags & 0xF
    }
    fn data(&self, r: &Rr) -> &[u8] {
        &self.raw[r.at..r.at + r.len]
    }
    fn name_at(&self, r: &Rr) -> String {
        read_name(&self.raw, r.at).unwrap().0
    }
}

fn u16_at(b: &[u8], p: usize) -> u16 {
    u16::from_be_bytes([b[p], b[p + 1]])
}

fn decode(raw: Vec<u8>) -> Reply {
    let (qd, an, ns) = (
        u16_at(&raw, 4),
        usize::from(u16_at(&raw, 6)),
        usize::from(u16_at(&raw, 8)),
    );
    let mut p = 12;
    for _ in 0..qd {
        p = read_name(&raw, p).unwrap().1 + 4;
    }
    let mut rrs = vec![];
    for _ in 0..an + ns {
        let (name, next) = read_name(&raw, p).unwrap();
        let len = usize::from(u16_at(&raw, next + 8));
        rrs.push(Rr {
            name,
            ty: u16_at(&raw, next),
            at: next + 10,
            len,
        });
        p = next + 10 + len;
    }
    // What is left is the OPT record, if the reply has one.
    assert_eq!(raw.len() - p, 11 * usize::from(u16_at(&raw, 10)), "trailing bytes");
    let ns = rrs.split_off(an);
    Reply {
        flags: u16_at(&raw, 2),
        an: rrs,
        ns,
        raw,
    }
}

fn rec(name: &str, data: Rdata) -> Record {
    Record {
        name: name.into(),
        ttl: 60,
        data,
    }
}

fn soa() -> Record {
    rec(
        "kith",
        Rdata::Soa {
            mname: "ns.kith".into(),
            rname: "root.kith".into(),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 30,
        },
    )
}

fn zones() -> Zones {
    let mut r = Records::default();
    let ip = |a, b, c, d| Rdata::A(Ipv4Addr::new(a, b, c, d));
    for x in [
        soa(),
        rec("web.default.kith", ip(10, 0, 0, 1)),
        rec("web.default.kith", Rdata::Aaaa("fd00::1".parse().unwrap())),
        rec("web.default.kith", Rdata::Txt("v=1".into())),
        rec(
            "web.default.kith",
            Rdata::Srv {
                priority: 1,
                weight: 2,
                port: 80,
                target: "web.default.kith".into(),
            },
        ),
        rec("alias.kith", Rdata::Cname("web.default.kith".into())),
        rec("out.kith", Rdata::Cname("example.com".into())),
        rec("loop1.kith", Rdata::Cname("loop2.kith".into())),
        rec("loop2.kith", Rdata::Cname("loop1.kith".into())),
        rec("*.wild.kith", ip(10, 9, 9, 9)),
        rec("4.3.2.1.rev.kith", Rdata::Ptr("web.default.kith".into())),
        rec("kith", Rdata::Ns("ns.kith".into())),
    ] {
        r.add(x).unwrap();
    }
    Zones {
        records: r,
        ..Zones::default()
    }
}

fn ask(z: &Zones, name: &str, qtype: u16) -> Reply {
    match answer(&query(7, name, qtype, None), LOCAL, z, true) {
        Answer::Reply(r) => decode(r),
        other => panic!("{other:?}"),
    }
}

#[test]
fn answers_records_of_every_type() {
    let z = zones();
    let r = ask(&z, "web.default.kith", A);
    assert_eq!((r.rcode(), r.flags & 0x0400 != 0, r.an.len()), (0, true, 1));
    assert_eq!(r.data(&r.an[0]), [10, 0, 0, 1]);
    assert_eq!(
        ask(&z, "web.default.kith", 28)
            .data(&ask(&z, "web.default.kith", 28).an[0])
            .len(),
        16
    );
    assert_eq!(ask(&z, "web.default.kith", TXT).an[0].ty, TXT);
    let srv = ask(&z, "web.default.kith", SRV);
    assert_eq!(&srv.data(&srv.an[0])[..6], [0, 1, 0, 2, 0, 80]);
    let ptr = ask(&z, "4.3.2.1.rev.kith", 12);
    assert_eq!(ptr.name_at(&ptr.an[0]), "web.default.kith");
    assert_eq!(ask(&z, "kith", 2).an[0].ty, 2);
    assert_eq!(ask(&z, "kith", 6).an[0].ty, 6);
}

#[test]
fn names_compare_case_insensitively_and_the_reply_echoes_the_case() {
    let r = ask(&zones(), "WeB.Default.KITH", A);
    assert_eq!(r.an.len(), 1);
    assert_eq!(r.an[0].name, "WeB.Default.KITH");
    assert_eq!(read_name(&r.raw, 12).unwrap().0, "WeB.Default.KITH");
}

#[test]
fn replies_compress_names() {
    let r = ask(&zones(), "web.default.kith", A);
    // The answer's owner is a 2-byte pointer to the question.
    assert_eq!(r.raw[r.raw.len() - 4 - 10 - 2..][..2], [0xC0, 12]);
}

/// A Service's name: NODATA where the name is there and the type is not (or the Service has no
/// address yet: a name added bare), NXDOMAIN where the name is missing; both with the SOA.
#[test]
fn a_service_name_answers_nodata_and_nxdomain() {
    let mut z = zones();
    z.records.add_name("empty.default.kith").unwrap();
    // A Service with an IPv6 address and no IPv4 one (no Service range on its node, or the range
    // is full): AAAA answers, A is NODATA.
    z.records
        .add(rec("v6only.default.kith", Rdata::Aaaa("fd00::2".parse().unwrap())))
        .unwrap();
    assert_eq!(ask(&z, "v6only.default.kith", 28).an.len(), 1);
    for (name, qtype, rcode) in [
        ("v6only.default.kith", A, 0),
        ("web.default.kith", 15, 0),
        ("empty.default.kith", 28, 0),
        ("empty.default.kith", A, 0),
        ("nope.default.kith", A, 3),
    ] {
        let r = ask(&z, name, qtype);
        assert_eq!(
            (r.rcode(), r.an.len(), r.ns.len()),
            (rcode, 0, 1),
            "{name} type {qtype}"
        );
        assert_eq!(r.ns[0].ty, 6, "{name}: the SOA");
    }
    assert_eq!(ask(&z, "web.default.kith", A).an.len(), 1);
}

#[test]
fn missing_names_get_nxdomain_or_nodata_with_the_soa() {
    let z = zones();
    let r = ask(&z, "nope.kith", A);
    assert_eq!((r.rcode(), r.an.len(), r.ns.len()), (3, 0, 1));
    assert_eq!((r.ns[0].ty, r.ns[0].name.as_str()), (6, "kith"));
    // The SOA's TTL is capped by its minimum (30).
    assert_eq!(
        u32::from_be_bytes(r.raw[r.ns[0].at - 6..r.ns[0].at - 2].try_into().unwrap()),
        30
    );
    let r = ask(&z, "web.default.kith", 15);
    assert_eq!((r.rcode(), r.an.len(), r.ns.len()), (0, 0, 1));
}

#[test]
fn cnames_are_chased_inside_zones_and_handed_on_for_the_upstream_outside() {
    let z = zones();
    let r = ask(&z, "alias.kith", A);
    assert_eq!(r.an.iter().map(|x| x.ty).collect::<Vec<_>>(), [CNAME, A]);
    assert_eq!(r.an[1].name, "web.default.kith");
    // Outside, the server has to ask: the zone's own answer is the CNAME alone.
    let Answer::Chase(c) = answer(&query(7, "out.kith", A, None), LOCAL, &z, true) else {
        panic!("not a chase")
    };
    let r = decode(c.plain());
    assert_eq!((r.rcode(), r.an.len()), (0, 1));
    assert_eq!(ask(&z, "alias.kith", CNAME).an.len(), 1);
    assert_eq!(ask(&z, "out.kith", CNAME).an.len(), 1);
    assert_eq!(ask(&z, "loop1.kith", A).rcode(), 2);
}

#[test]
fn wildcards_match_below_but_not_at_the_name() {
    let z = zones();
    let r = ask(&z, "a.b.wild.kith", A);
    assert_eq!((r.rcode(), r.an[0].name.as_str()), (0, "a.b.wild.kith"));
    assert_eq!(ask(&z, "wild.kith", A).rcode(), 3);
    // A name that exists with no wildcard of its own is not covered by one further up.
    let mut z = zones();
    z.records.add(rec("*.kith", Rdata::A(Ipv4Addr::LOCALHOST))).unwrap();
    assert_eq!(ask(&z, "x.kith", A).rcode(), 0);
    z.records.add(rec("default.kith", Rdata::Txt("d".into()))).unwrap();
    assert_eq!(ask(&z, "x.default.kith", A).rcode(), 3);
}

#[test]
fn any_gets_an_empty_noerror_and_responses_are_never_answered() {
    let z = zones();
    let r = ask(&z, "web.default.kith", ANY);
    assert_eq!((r.rcode(), r.an.len()), (0, 0));
    let mut q = query(1, "web.default.kith", A, None);
    q[2] |= 0x80;
    assert_eq!(answer(&q, LOCAL, &z, true), Answer::Drop);
    assert_eq!(answer(&q[..5], LOCAL, &z, true), Answer::Drop);
    q[2] = 0x28; // opcode 5, UPDATE
    let Answer::Reply(r) = answer(&q, LOCAL, &z, true) else {
        panic!()
    };
    assert_eq!(decode(r).rcode(), 4);
}

#[test]
fn outside_names_are_forwarded() {
    assert_eq!(
        answer(&query(1, "example.com", A, None), LOCAL, &zones(), true),
        Answer::Forward
    );
}

#[test]
fn views_replace_the_default_records_for_their_clients() {
    let mut z = zones();
    let mut lan = Records::default();
    lan.add(soa()).unwrap();
    lan.add(rec("web.default.kith", Rdata::A(Ipv4Addr::new(192, 168, 1, 5))))
        .unwrap();
    z.views.push(View {
        nets: vec!["192.168.0.0/16".parse().unwrap(), "fd12::/16".parse().unwrap()],
        records: lan,
    });
    let ip = |s: &str| -> Vec<u8> {
        let Answer::Reply(r) = answer(&query(1, "web.default.kith", A, None), s.parse().unwrap(), &z, true) else {
            panic!()
        };
        let r = decode(r);
        r.data(&r.an[0]).to_vec()
    };
    assert_eq!(ip("192.168.7.7"), [192, 168, 1, 5]);
    assert_eq!(ip("fd12::9"), [192, 168, 1, 5]);
    assert_eq!(ip("::ffff:192.168.7.7"), [192, 168, 1, 5]);
    assert_eq!(ip("10.1.1.1"), [10, 0, 0, 1]);
    assert_eq!(ip("fd13::9"), [10, 0, 0, 1]);
}

#[test]
fn the_longest_matching_prefix_picks_the_view_whatever_the_order() {
    let view = |nets: &[&str], last: u8| {
        let mut records = Records::default();
        records.add(soa()).unwrap();
        records
            .add(rec("web.default.kith", Rdata::A(Ipv4Addr::new(192, 168, 1, last))))
            .unwrap();
        View {
            nets: nets.iter().map(|n| n.parse().unwrap()).collect(),
            records,
        }
    };
    // 1: a /8, 2: a /24, 3: a view with a short and a long prefix, 4: the same /24 as 2.
    let views = [
        view(&["10.0.0.0/8"], 1),
        view(&["10.1.2.0/24"], 2),
        view(&["172.16.0.0/12", "10.1.2.128/25"], 3),
        view(&["10.1.2.0/24"], 4),
    ];
    for order in [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2]] {
        let mut z = zones();
        z.views = order.iter().map(|&i| views[i].clone()).collect();
        let last = |ip: &str| {
            let q = query(1, "web.default.kith", A, None);
            let Answer::Reply(r) = answer(&q, ip.parse().unwrap(), &z, true) else {
                panic!()
            };
            let r = decode(r);
            r.data(&r.an[0])[3]
        };
        let first_24 = order.iter().find(|&&i| i == 1 || i == 3).unwrap() + 1;
        assert_eq!(last("10.9.9.9"), 1);
        assert_eq!(
            last("10.1.2.7"),
            first_24 as u8,
            "equal prefixes: the first listed wins"
        );
        assert_eq!(last("10.1.2.200"), 3);
        assert_eq!(last("172.16.0.1"), 3);
        assert_eq!(last("::ffff:10.1.2.7"), first_24 as u8);
    }
}

/// `Cidr::without` takes a denied network out of an allowed one, exactly: the allowed rest is
/// every address of the net that is not in the denied one, and nothing else.
#[test]
fn cidr_without_takes_the_denied_out_and_keeps_the_rest() {
    let nets = |list: &[&str]| -> Vec<Cidr> { list.iter().map(|net| net.parse().unwrap()).collect() };
    let has = |list: &[Cidr], ip: &str| list.iter().any(|net| net.contains(ip.parse().unwrap()));
    let rest = Cidr::without(
        &nets(&["fc00::/7", "10.0.0.0/8", "192.168.0.0/16"]),
        &nets(&["fd12:3456:789a:1::/64", "10.1.0.0/16"]),
    );
    for no in [
        "fd12:3456:789a:1::",
        "fd12:3456:789a:1:ffff:ffff:ffff:ffff",
        "10.1.0.1",
        "10.1.255.255",
        "::ffff:10.1.2.3",
    ] {
        assert!(!has(&rest, no), "{no}");
    }
    for yes in [
        "fc00::1",
        "fd12:3456:789a:0:ffff:ffff:ffff:ffff",
        "fd12:3456:789a:2::",
        "fdff:ffff:ffff:ffff::1",
        "10.0.255.255",
        "10.2.0.0",
        "10.255.255.255",
        "192.168.1.1",
    ] {
        assert!(has(&rest, yes), "{yes}");
    }
    assert!(!has(&rest, "8.8.8.8") && !has(&rest, "fe80::1"));
    // A denied net that holds the allowed one takes it whole; one unrelated changes nothing.
    assert!(Cidr::without(&nets(&["10.1.0.0/16"]), &nets(&["10.0.0.0/8"])).is_empty());
    assert_eq!(
        Cidr::without(&nets(&["10.0.0.0/8"]), &nets(&["100.89.0.0/16"])),
        nets(&["10.0.0.0/8"])
    );
    // (57 networks leave a /7 once a /64 is out of it: a list, not a loop on every query.)
    assert_eq!(
        Cidr::without(&nets(&["fc00::/7"]), &nets(&["fd12:3456:789a:1::/64"])).len(),
        57
    );
}

#[test]
fn cidr_parses_and_matches() {
    let c: Cidr = "10.1.0.0/16".parse().unwrap();
    assert!(c.contains("10.1.255.255".parse().unwrap()) && !c.contains("10.2.0.0".parse().unwrap()));
    assert!(!c.contains("fd00::1".parse().unwrap()));
    assert!("0.0.0.0/0".parse::<Cidr>().unwrap().contains(LOCAL));
    assert!("::/0".parse::<Cidr>().unwrap().contains("fd00::1".parse().unwrap()));
    assert!("1.2.3.4".parse::<Cidr>().unwrap().contains("1.2.3.4".parse().unwrap()));
    // An IPv4 network written as IPv6 (`::ffff:a.b.c.d`) names those IPv4 clients.
    let mapped: Cidr = "::ffff:10.1.0.0/112".parse().unwrap();
    assert!(mapped.contains("10.1.2.3".parse().unwrap()) && mapped.contains("::ffff:10.1.2.3".parse().unwrap()));
    assert!(!mapped.contains("10.2.0.0".parse().unwrap()));
    assert!(
        "::ffff:1.2.3.4"
            .parse::<Cidr>()
            .unwrap()
            .contains("1.2.3.4".parse().unwrap())
    );
    for bad in [
        "1.2.3.4/33",
        "::/129",
        "x/8",
        "1.2.3.4/",
        "1.2.3.4/-1",
        "",
        "::ffff:0.0.0.0/95",
    ] {
        assert!(bad.parse::<Cidr>().is_err(), "{bad}");
    }
}

#[test]
fn records_with_bad_names_are_refused() {
    let mut r = Records::default();
    for name in [
        "",
        "a..b",
        &"a".repeat(64),
        &format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        ),
        "é.kith",
    ] {
        assert!(r.add(rec(name, Rdata::A(Ipv4Addr::LOCALHOST))).is_err(), "{name}");
    }
    assert!(r.add(rec("a.kith", Rdata::Cname("b..kith".into()))).is_err());
    assert!(r.add(rec("a.kith", Rdata::Txt("x".repeat(4001)))).is_err());
    assert!(r.add(rec("a.kith.", Rdata::A(Ipv4Addr::LOCALHOST))).is_ok());
}

#[test]
fn long_udp_replies_are_truncated_and_tcp_ones_are_not() {
    let mut z = zones();
    for i in 0..60u8 {
        z.records
            .add(rec("big.kith", Rdata::A(Ipv4Addr::new(10, 1, 1, i))))
            .unwrap();
    }
    let q = query(1, "big.kith", A, None);
    let Answer::Reply(r) = answer(&q, LOCAL, &z, true) else {
        panic!()
    };
    let r = decode(r);
    assert!(r.raw.len() <= 512 && r.flags & 0x0200 != 0 && r.an.is_empty());
    // With EDNS 1232 all 60 (16 bytes each) fit; a client size over 1232 is capped.
    let Answer::Reply(r) = answer(&query(1, "big.kith", A, Some(4096)), LOCAL, &z, true) else {
        panic!()
    };
    let r = decode(r);
    assert!(r.raw.len() <= 1232 && r.flags & 0x0200 == 0 && r.an.len() == 60);
    for i in 60..100u8 {
        z.records
            .add(rec("big.kith", Rdata::A(Ipv4Addr::new(10, 1, 2, i))))
            .unwrap();
    }
    let Answer::Reply(r) = answer(&query(1, "big.kith", A, Some(4096)), LOCAL, &z, true) else {
        panic!()
    };
    assert!(decode(r).flags & 0x0200 != 0);
    let Answer::Reply(r) = answer(&q, LOCAL, &z, false) else {
        panic!()
    };
    let r = decode(r);
    assert!(r.flags & 0x0200 == 0 && r.an.len() == 100);
}

#[test]
fn edns_queries_get_an_opt_back() {
    let Answer::Reply(r) = answer(&query(1, "web.default.kith", A, Some(1400)), LOCAL, &zones(), true) else {
        panic!()
    };
    assert_eq!(u16_at(&r, 10), 1);
    assert_eq!(r[r.len() - 11..][..3], [0, 0, 41]);
}

#[test]
fn hostile_packets_are_rejected_without_panicking() {
    let z = zones();
    let head = |qd: u16| [0u8, 1, 1, 0, (qd >> 8) as u8, qd as u8, 0, 0, 0, 0, 0, 0];
    let formerr = |p: Vec<u8>| {
        let Answer::Reply(r) = answer(&p, LOCAL, &z, true) else {
            panic!("{p:?}")
        };
        assert_eq!(r[3] & 0xF, 1);
    };
    // Two OPT records (RFC 6891: one at most): the second could carry what the first was read without.
    let mut two = query(7, "example.com", A, Some(1232));
    two[11] = 2;
    two.extend([0u8, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    formerr(two);
    // A pointer to itself, to a later byte, and two pointers in a loop.
    formerr([&head(1)[..], &[0xC0, 12, 0, 1, 0, 1]].concat());
    formerr([&head(1)[..], &[0xC0, 40, 0, 1, 0, 1]].concat());
    formerr([&head(1)[..], &[1, b'a', 0xC0, 12, 0, 1, 0, 1]].concat());
    // A reserved label type, a label running past the end, a missing type and class.
    formerr([&head(1)[..], &[0x80, 0, 0, 1, 0, 1]].concat());
    formerr([&head(1)[..], &[9, b'a', b'b']].concat());
    formerr([&head(1)[..], &[1, b'a', 0]].concat());
    // No question, two questions, a record count with no records, an rdlength past the end.
    formerr(head(0).to_vec());
    formerr(head(2).to_vec());
    let mut p = query(1, "a.kith", A, None);
    p[11] = 1;
    formerr(p);
    let mut p = query(1, "a.kith", A, Some(512));
    let n = p.len();
    p[n - 1] = 9;
    formerr(p);
    // A name over 255 bytes, a label with a dot or a high byte.
    formerr([&head(1)[..], &[1, b'a'].repeat(130), &[0, 0, 1, 0, 1]].concat());
    formerr([&head(1)[..], &[3, b'a', b'.', b'b', 0, 0, 1, 0, 1]].concat());
    formerr([&head(1)[..], &[1, 0xE9, 0, 0, 1, 0, 1]].concat());
}

/// Valid queries that reach the record loop: an OPT record, an answer record, and both with
/// names that end in a compression pointer.
fn seed_packets() -> Vec<Vec<u8>> {
    let rr = [1, b'z', 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4];
    let opt = [0, 0, 41, 4, 0xD0, 0, 0, 0, 0, 0, 0];
    let mut with_an = query(5, "web.default.kith", A, None);
    with_an[7] = 1;
    with_an.extend(rr);
    let mut with_ar = query(5, "web.default.kith", A, None);
    with_ar[11] = 2;
    with_ar.extend(rr);
    with_ar.extend(opt);
    vec![query(5, "web.default.kith", A, Some(1232)), with_an, with_ar]
}

#[test]
fn random_bytes_never_panic() {
    let z = zones();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let seeds = seed_packets();
    assert!(seeds.iter().all(|s| wire::Query::parse(s).is_some()));
    let mut parsed = 0;
    for i in 0..40_000 {
        let mut p: Vec<u8> = if i % 2 == 0 {
            (0..next() % 80).map(|_| next() as u8).collect()
        } else {
            // A valid query with a few bytes flipped anywhere; half the time it keeps one question.
            let mut p = seeds[next() as usize % seeds.len()].clone();
            for _ in 0..1 + next() % 4 {
                let at = next() as usize % p.len();
                p[at] = next() as u8;
            }
            if next() % 2 == 0 {
                p[4..6].copy_from_slice(&[0, 1]);
            }
            p
        };
        if next() % 4 == 0 {
            p.truncate(next() as usize % (p.len() + 1));
        }
        parsed += usize::from(wire::Query::parse(&p).is_some());
        match answer(&p, LOCAL, &z, i % 3 == 0) {
            Answer::Reply(r) => assert!(r.len() >= 12 && r[2] & 0x80 != 0),
            Answer::Forward | Answer::Drop | Answer::Chase(_) => {}
        }
        let _ = servfail(&p);
        // Upstream replies are hostile too.
        let _ = wire::question(&p);
        let _ = wire::for_upstream(&p, 1);
        let _ = wire::truncate(p.clone(), 12 + next() as usize % 100);
    }
    assert!(parsed > 2_000, "only {parsed} mutated packets got past the parser");
}

#[test]
fn pointers_into_the_header_are_refused() {
    let head = [0u8, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for target in [0u8, 4, 11] {
        let p = [&head[..], &[1, b'a', 0xC0, target, 0, 1, 0, 1]].concat();
        assert!(read_name(&p, 12).is_none(), "{target}");
    }
    let p = [&head[..], &[1, b'a', 0, 1, b'b', 0xC0, 12, 0, 1, 0, 1]].concat();
    assert_eq!(read_name(&p, 15).unwrap().0, "b.a");
}

#[test]
fn any_for_a_missing_name_is_nxdomain_and_other_classes_are_refused() {
    let z = zones();
    assert_eq!(ask(&z, "nope.kith", ANY).rcode(), 3);
    assert_eq!(ask(&z, "wild.kith", ANY).rcode(), 3);
    assert_eq!(ask(&z, "a.wild.kith", ANY).rcode(), 0);
    for name in ["web.default.kith", "example.com"] {
        let mut q = query(1, name, A, None);
        let n = q.len();
        q[n - 1] = 3; // class CH
        let Answer::Reply(r) = answer(&q, LOCAL, &z, true) else {
            panic!("{name} was not refused")
        };
        assert_eq!(decode(r).rcode(), 5);
    }
}

#[test]
fn a_name_and_type_hold_100_records_and_a_huge_reply_over_tcp_is_servfail() {
    let mut z = zones();
    let a = |i: u8| rec("many.kith", Rdata::A(Ipv4Addr::new(10, 2, 0, i)));
    for i in 0..100 {
        z.records.add(a(i)).unwrap();
    }
    assert!(z.records.add(a(100)).is_err());
    z.records.add(rec("many.kith", Rdata::Txt("x".into()))).unwrap();
    for _ in 0..100 {
        z.records.add(rec("fat.kith", Rdata::Txt("x".repeat(4000)))).unwrap();
    }
    let Answer::Reply(r) = answer(&query(1, "fat.kith", TXT, None), LOCAL, &z, false) else {
        panic!()
    };
    let r = decode(r);
    assert_eq!((r.rcode(), r.an.len()), (2, 0));
    // Over UDP it is only truncated.
    let Answer::Reply(r) = answer(&query(1, "fat.kith", TXT, None), LOCAL, &z, true) else {
        panic!()
    };
    assert!(decode(r).flags & 0x0200 != 0);
}

#[test]
fn only_private_clients_may_forward_unless_a_list_says_otherwise() {
    use crate::server::may_forward;
    let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
    for yes in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.1.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12::9",
        "::ffff:192.168.1.1",
    ] {
        assert!(may_forward(ip(yes), &[]), "{yes}");
    }
    for no in [
        "8.8.8.8",
        "172.32.0.1",
        "100.64.0.1",
        "192.169.0.1",
        "2001:db8::1",
        "fec0::1",
        "::ffff:8.8.8.8",
    ] {
        assert!(!may_forward(ip(no), &[]), "{no}");
    }
    let nets = ["8.8.8.0/24".parse().unwrap()];
    assert!(may_forward(ip("8.8.8.8"), &nets) && !may_forward(ip("10.0.0.1"), &nets));
    // The local networks as a list (kithd names them with its pods' network) are the same clients.
    let local: Vec<Cidr> = crate::server::LOCAL_NETWORKS
        .iter()
        .map(|net| net.parse().unwrap())
        .collect();
    for who in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.1.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12::9",
        "::ffff:192.168.1.1",
        "8.8.8.8",
        "172.32.0.1",
        "100.64.0.1",
        "192.169.0.1",
        "2001:db8::1",
        "fec0::1",
        "::ffff:8.8.8.8",
    ] {
        assert_eq!(may_forward(ip(who), &local), may_forward(ip(who), &[]), "{who}");
    }
}

#[test]
fn the_per_client_counter_refuses_past_its_limit_and_frees_on_drop() {
    let p = server::PerIp::default();
    let other: IpAddr = "10.0.0.9".parse().unwrap();
    let held: Vec<_> = (0..3).map(|_| p.take(LOCAL, 3).unwrap()).collect();
    assert!(p.take(LOCAL, 3).is_none());
    assert!(p.take(other, 3).is_some());
    drop(held);
    assert!(p.take(LOCAL, 3).is_some());
}

#[test]
fn forwarded_queries_get_a_new_id_and_a_capped_edns_size() {
    let q = query(0x1234, "example.com", A, Some(4096));
    let out = wire::for_upstream(&q, 0xBEEF).unwrap();
    assert_eq!(u16_at(&out, 0), 0xBEEF);
    assert_eq!(u16_at(&out, out.len() - 8), 1232);
    assert_eq!(out[2..out.len() - 8], q[2..q.len() - 8]);
    // A smaller size, and no OPT at all, are left as they are.
    let q = query(0x1234, "example.com", A, Some(600));
    assert_eq!(wire::for_upstream(&q, 1).unwrap()[2..], q[2..]);
    let q = query(0x1234, "example.com", A, None);
    assert_eq!(wire::for_upstream(&q, 1).unwrap()[2..], q[2..]);
}

#[test]
fn relayed_udp_replies_are_cut_to_the_client_limit_with_tc() {
    let mut z = zones();
    for i in 0..60u8 {
        z.records
            .add(rec("big.kith", Rdata::A(Ipv4Addr::new(10, 1, 1, i))))
            .unwrap();
    }
    let Answer::Reply(big) = answer(&query(1, "big.kith", A, None), LOCAL, &z, false) else {
        panic!()
    };
    assert!(big.len() > 512);
    let cut = decode(wire::truncate(big.clone(), 512));
    assert!(cut.raw.len() <= 512 && cut.flags & 0x0200 != 0 && cut.an.is_empty());
    assert_eq!(read_name(&cut.raw, 12).unwrap().0, "big.kith");
    // A reply that fits is untouched.
    assert_eq!(wire::truncate(big.clone(), big.len()), big);
    assert_eq!(
        wire::Query::parse(&query(1, "a.kith", A, None)).unwrap().udp_limit(),
        512
    );
    assert_eq!(
        wire::Query::parse(&query(1, "a.kith", A, Some(100)))
            .unwrap()
            .udp_limit(),
        512
    );
    assert_eq!(
        wire::Query::parse(&query(1, "a.kith", A, Some(9000)))
            .unwrap()
            .udp_limit(),
        1232
    );
}

// --- servers ---

async fn frame(s: &mut TcpStream, msg: &[u8]) -> Vec<u8> {
    s.write_all(&[&(msg.len() as u16).to_be_bytes()[..], msg].concat())
        .await
        .unwrap();
    let mut len = [0; 2];
    s.read_exact(&mut len).await.unwrap();
    let mut r = vec![0; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut r).await.unwrap();
    r
}

/// The upstream's reply to `q`: the question and one A record, 1.2.3.4.
fn upstream_reply(q: &[u8], id: u16) -> Vec<u8> {
    let mut r = [id, 0x8180, 1, 1, 0, 0]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect::<Vec<_>>();
    r.extend(&q[12..]);
    r.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    r
}

/// A fake upstream on one port for UDP and TCP. Over UDP it first sends a reply with the wrong id.
async fn fake_upstream() -> SocketAddr {
    // TCP first on a free port, then UDP on the same number; try again if another test took it.
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            break (tcp, udp);
        }
    };
    let addr = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let id = u16_at(&buf, 0);
            udp.send_to(&upstream_reply(&buf[..n], id ^ 1), from).await.unwrap();
            udp.send_to(&upstream_reply(&buf[..n], id), from).await.unwrap();
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut s, _) = tcp.accept().await.unwrap();
            let mut len = [0; 2];
            s.read_exact(&mut len).await.unwrap();
            let mut q = vec![0; usize::from(u16::from_be_bytes(len))];
            s.read_exact(&mut q).await.unwrap();
            let r = upstream_reply(&q, u16_at(&q, 0));
            s.write_all(&[&(r.len() as u16).to_be_bytes()[..], &r].concat())
                .await
                .unwrap();
        }
    });
    addr
}

/// An address nothing listens on: port 1 refuses UDP and TCP at once, and no test binds it.
fn dead_upstream() -> SocketAddr {
    "127.0.0.1:1".parse().unwrap()
}

async fn start(z: Zones, upstreams: Vec<SocketAddr>) -> (SocketAddr, SocketAddr, watch::Sender<Arc<Zones>>) {
    start_for(z, upstreams, vec![]).await
}

async fn start_for(
    z: Zones,
    upstreams: Vec<SocketAddr>,
    forwarders: Vec<Cidr>,
) -> (SocketAddr, SocketAddr, watch::Sender<Arc<Zones>>) {
    start_cached(z, upstreams, forwarders, Arc::default()).await
}

async fn start_cached(
    z: Zones,
    upstreams: Vec<SocketAddr>,
    forwarders: Vec<Cidr>,
    cache: Arc<Cache>,
) -> (SocketAddr, SocketAddr, watch::Sender<Arc<Zones>>) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (u, t) = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
    let (tx, rx) = watch::channel(Arc::new(z));
    let (_, told) = watch::channel(upstreams.into());
    tokio::spawn(serve(udp, tcp, rx, told, forwarders, cache));
    (u, t, tx)
}

/// A node's resolvers can come after its DNS started (a lease that arrives later): the one it
/// is told of then is asked, with no restart.
#[tokio::test]
async fn upstreams_told_later_are_asked() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (u, t) = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
    let (_zones, rx) = watch::channel(Arc::new(zones()));
    let (tell, told) = watch::channel(Arc::from(vec![]));
    tokio::spawn(serve(udp, tcp, rx, told, vec![], Arc::default()));
    let q = query(0x4321, "example.com", A, None);
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!(r.rcode(), 2, "with no resolver to ask, the answer is a failure");
    }
    tell.send(vec![fake_upstream().await].into()).unwrap();
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!(r.data(&r.an[0]), [1, 2, 3, 4]);
    }
}

/// Two servers of one cluster whose resolvers name each other: a name neither knows does not go round
/// between them, over UDP or TCP, and the client is told at once. With a resolver of its own on one of them
/// both answer.
#[tokio::test]
async fn a_name_from_another_server_of_ours_is_passed_on_to_none_of_them() {
    let sockets = async || {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // (The one port for both, as a server has it: the next try where it is taken.)
        UdpSocket::bind(tcp.local_addr().unwrap())
            .await
            .ok()
            .map(|udp| (udp, tcp))
    };
    let pair = async || loop {
        if let Some(pair) = sockets().await {
            return pair;
        }
    };
    let (a, b) = (pair().await, pair().await);
    let (at_a, at_b) = (a.0.local_addr().unwrap(), b.0.local_addr().unwrap());
    let peers = Zones {
        peers: [at_a, at_b].into(),
        ..zones()
    };
    let (_zones, rx) = watch::channel(Arc::new(peers));
    let (_a, a_asks) = watch::channel(Arc::from(vec![at_b]));
    let (b_tells, b_asks) = watch::channel(Arc::from(vec![at_a]));
    tokio::spawn(serve(a.0, a.1, rx.clone(), a_asks, vec![], Arc::default()));
    tokio::spawn(serve(b.0, b.1, rx, b_asks, vec![], Arc::default()));
    let q = query(0x4321, "example.com", A, None);
    // (The servers ask from 127.0.0.1, so a client is at another address of this machine.)
    let ask = async |to: SocketAddr| {
        let s = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        s.send_to(&q, to).await.unwrap();
        let mut buf = vec![0; 4096];
        let (n, _) = timeout(Duration::from_secs(5), s.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let udp = decode(buf[..n].to_vec());
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut s = s.connect(to).await.unwrap();
        [
            udp,
            decode(timeout(Duration::from_secs(5), frame(&mut s, &q)).await.unwrap()),
        ]
    };
    for to in [at_a, at_b] {
        let began = std::time::Instant::now();
        for r in ask(to).await {
            assert_eq!(r.rcode(), 2);
        }
        let took = began.elapsed();
        assert!(took < Duration::from_secs(1), "it went round: {took:?}");
    }
    b_tells.send(vec![at_a, fake_upstream().await].into()).unwrap();
    for to in [at_b, at_a] {
        for r in ask(to).await {
            assert_eq!(r.data(&r.an[0]), [1, 2, 3, 4]);
        }
    }
}

async fn udp_ask(to: SocketAddr, q: &[u8]) -> Reply {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(q, to).await.unwrap();
    let mut buf = vec![0; 4096];
    let (n, _) = timeout(Duration::from_secs(5), s.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    decode(buf[..n].to_vec())
}

async fn tcp_ask(to: SocketAddr, q: &[u8]) -> Reply {
    let mut s = TcpStream::connect(to).await.unwrap();
    decode(timeout(Duration::from_secs(5), frame(&mut s, q)).await.unwrap())
}

#[tokio::test]
async fn names_resolve_over_udp_and_tcp_and_unknown_names_go_upstream() {
    let up = fake_upstream().await;
    // The first upstream is dead: the second is tried.
    let (u, t, _tx) = start(zones(), vec![dead_upstream(), up]).await;
    let q = query(0x1234, "web.default.kith", A, None);
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!((u16_at(&r.raw, 0), r.rcode(), r.flags & 0x0400 != 0), (0x1234, 0, true));
        assert_eq!(r.data(&r.an[0]), [10, 0, 0, 1]);
    }
    let q = query(0x4321, "example.com", A, None);
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!(
            (u16_at(&r.raw, 0), r.rcode(), r.flags & 0x0400 != 0),
            (0x4321, 0, false)
        );
        assert_eq!(r.data(&r.an[0]), [1, 2, 3, 4]);
    }
}

/// One resource record, written out: a plain name, the type, IN, `ttl` and the data.
fn rr(name: &str, ty: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut r = vec![];
    for label in name.split('.') {
        r.push(label.len() as u8);
        r.extend(label.as_bytes());
    }
    r.push(0);
    r.extend(ty.to_be_bytes());
    r.extend(1u16.to_be_bytes());
    r.extend(ttl.to_be_bytes());
    r.extend((data.len() as u16).to_be_bytes());
    r.extend(data);
    r
}

/// An upstream on one port for UDP and TCP that answers every question with `rcode` and the
/// `an` records in `records`, after the question.
async fn canned_upstream(rcode: u16, an: u16, records: Vec<u8>) -> SocketAddr {
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            break (tcp, udp);
        }
    };
    let addr = udp.local_addr().unwrap();
    let reply = move |q: &[u8]| {
        let mut r = [u16_at(q, 0), 0x8180 | rcode, 1, an, 0, 0]
            .iter()
            .flat_map(|v| v.to_be_bytes())
            .collect::<Vec<_>>();
        r.extend(&q[12..]);
        r.extend(&records);
        r
    };
    let again = reply.clone();
    tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&reply(&buf[..n]), from).await.unwrap();
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut s, _) = tcp.accept().await.unwrap();
            let mut len = [0; 2];
            s.read_exact(&mut len).await.unwrap();
            let mut q = vec![0; usize::from(u16::from_be_bytes(len))];
            s.read_exact(&mut q).await.unwrap();
            let r = again(&q);
            s.write_all(&[&(r.len() as u16).to_be_bytes()[..], &r].concat())
                .await
                .unwrap();
        }
    });
    addr
}

/// The TTL of a record of a decoded reply.
fn ttl(r: &Reply, rr: &Rr) -> u32 {
    u32::from_be_bytes(r.raw[rr.at - 6..rr.at - 2].try_into().unwrap())
}

#[tokio::test]
async fn a_cname_that_leaves_the_zones_gets_its_targets_records_from_the_upstream() {
    // What a recursive resolver says for example.com: a CNAME on, then two addresses for the end
    // of it. An address for another name and a TXT for the right one do not belong.
    let mut records = rr("example.com", CNAME, 120, b"\x04edge\x07example\x03net\x00");
    records.extend(rr("edge.example.net", A, 300, &[9, 9, 9, 9]));
    records.extend(rr("other.example.net", A, 300, &[6, 6, 6, 6]));
    records.extend(rr("edge.example.net", TXT, 300, b"\x01x"));
    records.extend(rr("EDGE.example.net", A, 300, &[9, 9, 9, 8]));
    let up = canned_upstream(0, 5, records).await;
    let (u, t, _tx) = start(zones(), vec![dead_upstream(), up]).await;
    let q = query(0x55, "out.kith", A, None);
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!((u16_at(&r.raw, 0), r.rcode()), (0x55, 0));
        assert_eq!(r.an.iter().map(|x| x.ty).collect::<Vec<_>>(), [CNAME, CNAME, A, A]);
        assert_eq!(r.an[0].name, "out.kith");
        assert_eq!(r.name_at(&r.an[1]), "edge.example.net");
        assert_eq!(r.data(&r.an[2]), [9, 9, 9, 9]);
        assert_eq!(r.data(&r.an[3]), [9, 9, 9, 8]);
        assert_eq!((ttl(&r, &r.an[0]), ttl(&r, &r.an[2])), (60, 300));
    }
    // A question for the CNAME itself, or for a name inside the zones, is not sent upstream.
    assert_eq!(udp_ask(u, &query(1, "out.kith", CNAME, None)).await.an.len(), 1);
    assert_eq!(udp_ask(u, &query(1, "alias.kith", A, None)).await.an.len(), 2);
}

/// The upstream's message for the chase of `out.kith`: flags, the question, `an` records.
fn chase_reply(c: &Chase, flags: u16, an: u16, records: &[u8]) -> Vec<u8> {
    let ask = c.ask();
    let mut r = [0x77, flags, 1, an, 0, 0]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect::<Vec<_>>();
    r.extend(&ask[12..]);
    r.extend(records);
    r
}

fn out_chase() -> Chase {
    let Answer::Chase(c) = answer(&query(7, "out.kith", A, None), LOCAL, &zones(), true) else {
        panic!("not a chase")
    };
    c
}

#[test]
fn chase_finish_stops_at_a_chain_that_loops() {
    let c = out_chase();
    // example.com -> a.example.net -> example.com: the names repeat, the loop is not walked.
    let mut records = rr("example.com", CNAME, 120, b"\x01a\x07example\x03net\x00");
    records.extend(rr("a.example.net", CNAME, 120, b"\x07example\x03com\x00"));
    let just_the_loop = records.clone();
    records.extend(rr("a.example.net", A, 300, &[9, 9, 9, 9]));
    let r = decode(c.finish(&chase_reply(&c, 0x8180, 3, &records)));
    assert_eq!(r.an.iter().map(|x| x.ty).collect::<Vec<_>>(), [CNAME, CNAME, CNAME, A]);
    assert_eq!(r.data(&r.an[3]), [9, 9, 9, 9]);
    // A reply of nothing but a loop adds the loop's CNAMEs and ends.
    let r = decode(c.finish(&chase_reply(&c, 0x8180, 2, &just_the_loop)));
    assert_eq!(r.an.iter().map(|x| x.ty).collect::<Vec<_>>(), [CNAME, CNAME, CNAME]);
}

#[test]
fn chase_finish_leaves_a_truncated_empty_reply_as_plain_and_takes_what_a_cut_one_holds() {
    let c = out_chase();
    let records = rr("example.com", A, 300, &[9, 9, 9, 9]);
    // TC with no answers (what an upstream sends over UDP when the rest does not fit).
    assert_eq!(c.finish(&chase_reply(&c, 0x8380, 0, &[])), c.plain());
    // TC with the records that did fit: those belong.
    let r = decode(c.finish(&chase_reply(&c, 0x8380, 1, &records)));
    assert_eq!(r.an.iter().map(|x| x.ty).collect::<Vec<_>>(), [CNAME, A]);
    // An error reply, or a reply too short to read, is plain.
    assert_eq!(c.finish(&chase_reply(&c, 0x8182, 0, &[])), c.plain());
    assert_eq!(c.finish(&[0; 5]), c.plain());
}

#[tokio::test]
async fn a_truncated_udp_chase_is_asked_again_over_tcp() {
    let mut full = rr("example.com", A, 300, &[9, 9, 9, 9]);
    full.extend(rr("example.com", A, 300, &[9, 9, 9, 8]));
    let up = truncating_upstream(Some((2, full))).await;
    let (u, t, _tx) = start(zones(), vec![up]).await;
    let q = query(0x56, "out.kith", A, None);
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!(r.an.iter().map(|x| x.ty).collect::<Vec<_>>(), [CNAME, A, A]);
        assert_eq!(r.data(&r.an[2]), [9, 9, 9, 8]);
    }
    // No TCP listener there: the CNAME goes out alone.
    let up = truncating_upstream(None).await;
    let (u, _, _tx) = start(zones(), vec![up]).await;
    let r = udp_ask(u, &q).await;
    assert_eq!((r.rcode(), r.an.len(), r.an[0].ty), (0, 1, CNAME));
}

/// An upstream whose UDP answer is always truncated (TC, no records); over TCP, when `tcp`, it
/// gives `(count, records)` for every question.
async fn truncating_upstream(tcp: Option<(u16, Vec<u8>)>) -> SocketAddr {
    let (tl, udp) = loop {
        let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tl.local_addr().unwrap()).await {
            break (tl, udp);
        }
    };
    let addr = udp.local_addr().unwrap();
    let msg = |q: &[u8], flags: u16, an: u16, records: &[u8]| {
        let mut r = [u16_at(q, 0), flags, 1, an, 0, 0]
            .iter()
            .flat_map(|v| v.to_be_bytes())
            .collect::<Vec<_>>();
        r.extend(&q[12..]);
        r.extend(records);
        r
    };
    tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&msg(&buf[..n], 0x8380, 0, &[]), from).await.unwrap();
        }
    });
    if let Some((an, records)) = tcp {
        tokio::spawn(async move {
            loop {
                let (mut s, _) = tl.accept().await.unwrap();
                let mut len = [0; 2];
                s.read_exact(&mut len).await.unwrap();
                let mut q = vec![0; usize::from(u16::from_be_bytes(len))];
                s.read_exact(&mut q).await.unwrap();
                let r = msg(&q, 0x8180, an, &records);
                s.write_all(&[&(r.len() as u16).to_be_bytes()[..], &r].concat())
                    .await
                    .unwrap();
            }
        });
    }
    addr
}

#[test]
fn the_chase_slot_log_speaks_once_a_minute() {
    let t = crate::server::Throttle::default();
    let t0 = std::time::Instant::now();
    assert!(t.ready(t0));
    assert!(!t.ready(t0 + Duration::from_secs(59)));
    assert!(t.ready(t0 + Duration::from_secs(60)));
    assert!(!t.ready(t0 + Duration::from_secs(61)));
}

#[test]
fn a_silent_upstream_is_named_with_why() {
    let up = "192.0.2.1:53".parse().unwrap();
    let slow = crate::server::unanswered(up, Duration::from_secs(2), None);
    assert!(
        slow.contains("192.0.2.1:53") && slow.contains("no answer in 2 s"),
        "{slow}"
    );
    let refused = crate::server::unanswered(
        up,
        Duration::from_secs(2),
        Some(std::io::ErrorKind::ConnectionRefused.into()),
    );
    assert!(refused.contains("connection refused"), "{refused}");
}

#[test]
fn upstream_replies_cut_or_corrupted_anywhere_never_panic() {
    let mut records = rr("example.com", CNAME, 120, b"\x04edge\x07example\x03net\x00");
    records.extend(rr("edge.example.net", A, 300, &[9, 9, 9, 9]));
    records.extend(rr("edge.example.net", TXT, 300, b"\x01x"));
    let mut reply = [1u16, 0x8180, 1, 3, 0, 0]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect::<Vec<_>>();
    reply.extend(&wire::ask("example.com", A)[12..]);
    reply.extend(&records);
    assert_eq!(wire::answers(&reply).len(), 3);
    for cut in 0..reply.len() {
        wire::answers(&reply[..cut]);
        for bad in [0, 0x7F, 0xC0, 0xFF] {
            let mut r = reply.clone();
            r[cut] = bad;
            wire::answers(&r);
        }
    }
}

#[tokio::test]
async fn a_cname_that_leaves_the_zones_stays_alone_when_the_upstream_cannot_help() {
    let one = |r: &Reply| (r.rcode(), r.an.len(), r.an[0].ty);
    let q = query(3, "out.kith", A, None);
    let (u, t, _tx) = start(zones(), vec![dead_upstream()]).await;
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!(one(&r), (0, 1, CNAME));
    }
    // No such name upstream, or an address for something else, or a client that may not forward.
    let nx = canned_upstream(3, 0, vec![]).await;
    let (u, t, _tx) = start(zones(), vec![nx]).await;
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!(one(&r), (0, 1, CNAME));
    }
    let other = canned_upstream(0, 1, rr("other.example.net", A, 300, &[6, 6, 6, 6])).await;
    let (u, _, _tx) = start(zones(), vec![other]).await;
    assert_eq!(one(&udp_ask(u, &q).await), (0, 1, CNAME));
    let up = canned_upstream(0, 1, rr("example.com", A, 300, &[9, 9, 9, 9])).await;
    let (u, t, _tx) = start_for(zones(), vec![up], vec!["10.0.0.0/8".parse().unwrap()]).await;
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!(one(&r), (0, 1, CNAME));
    }
}

#[tokio::test]
async fn servfail_when_no_upstream_answers() {
    let (u, t, _tx) = start(zones(), vec![dead_upstream()]).await;
    let q = query(9, "example.com", A, None);
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!((u16_at(&r.raw, 0), r.rcode(), r.an.len()), (9, 2, 0));
        assert_eq!(read_name(&r.raw, 12).unwrap().0, "example.com");
    }
    let (u, _, _tx) = start(zones(), vec![]).await;
    assert_eq!(udp_ask(u, &q).await.rcode(), 2);
}

#[tokio::test]
async fn a_new_zones_value_is_served_at_once() {
    let (u, _, tx) = start(Zones::default(), vec![dead_upstream()]).await;
    let q = query(1, "web.default.kith", A, None);
    assert_eq!(udp_ask(u, &q).await.rcode(), 2);
    tx.send(Arc::new(zones())).unwrap();
    assert_eq!(udp_ask(u, &q).await.an.len(), 1);
}

#[tokio::test]
async fn the_forwarder_uses_its_own_ids_and_ignores_replies_to_other_questions() {
    let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = up.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(vec![]));
    let log = seen.clone();
    tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, from) = up.recv_from(&mut buf).await.unwrap();
            let id = u16_at(&buf, 0);
            log.lock().unwrap().push(id);
            // The right id with another question first, then the real reply.
            let other = query(id, "evil.example", A, None);
            up.send_to(&upstream_reply(&other, id), from).await.unwrap();
            up.send_to(&upstream_reply(&buf[..n], id), from).await.unwrap();
        }
    });
    let (u, _, _tx) = start(zones(), vec![addr]).await;
    for _ in 0..4 {
        let r = udp_ask(u, &query(0x1234, "ExAmple.com", A, None)).await;
        assert_eq!((u16_at(&r.raw, 0), r.rcode(), r.an.len()), (0x1234, 0, 1));
        assert_eq!(read_name(&r.raw, 12).unwrap().0, "ExAmple.com");
    }
    // Four random ids are not all the client's.
    assert!(seen.lock().unwrap().iter().any(|&id| id != 0x1234));
}

#[tokio::test]
async fn clients_outside_the_allowed_networks_are_refused_for_outside_names_only() {
    let up = fake_upstream().await;
    let nets = vec!["203.0.113.0/24".parse().unwrap()];
    let (u, t, _tx) = start_for(zones(), vec![up], nets).await;
    let q = query(5, "example.com", A, None);
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!((u16_at(&r.raw, 0), r.rcode(), r.an.len()), (5, 5, 0));
    }
    let q = query(6, "web.default.kith", A, None);
    for r in [udp_ask(u, &q).await, tcp_ask(t, &q).await] {
        assert_eq!((r.rcode(), r.an.len()), (0, 1));
    }
}

/// Whether the server closes `s` instead of answering.
async fn closed(s: &mut TcpStream) -> bool {
    let q = query(1, "web.default.kith", A, None);
    let _ = s.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat()).await;
    let mut buf = [0; 1];
    matches!(
        timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap(),
        Ok(0) | Err(_)
    )
}

#[tokio::test]
async fn one_client_ip_gets_a_few_tcp_connections() {
    let (_, t, _tx) = start(zones(), vec![]).await;
    let mut held = vec![];
    for _ in 0..server::TCP_PER_IP {
        let mut s = TcpStream::connect(t).await.unwrap();
        // Answered, so the server has counted it.
        frame(&mut s, &query(1, "web.default.kith", A, None)).await;
        held.push(s);
    }
    assert!(closed(&mut TcpStream::connect(t).await.unwrap()).await);
    // Closing one makes room.
    drop(held.pop());
    let mut room = false;
    for _ in 0..100 {
        let mut s = TcpStream::connect(t).await.unwrap();
        if !closed(&mut s).await {
            room = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(room);
}

#[tokio::test]
async fn a_tcp_connection_ends_after_its_query_limit() {
    let (_, t, _tx) = start(zones(), vec![]).await;
    let mut s = TcpStream::connect(t).await.unwrap();
    for id in 0..server::TCP_QUERIES {
        let r = decode(frame(&mut s, &query(id as u16, "web.default.kith", A, None)).await);
        assert_eq!(usize::from(u16_at(&r.raw, 0)), id);
    }
    assert!(closed(&mut s).await);
}

#[tokio::test]
async fn a_query_forwarded_over_tcp_reaches_the_upstream_over_tcp_and_returns_whole() {
    // An upstream that listens on TCP only (a UDP ask would time out into SERVFAIL) and
    // answers with 60 records, too many for a 512-byte datagram.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    let (seen, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut len = [0; 2];
            s.read_exact(&mut len).await.unwrap();
            let mut q = vec![0; usize::from(u16::from_be_bytes(len))];
            s.read_exact(&mut q).await.unwrap();
            let mut r = upstream_reply(&q, u16_at(&q, 0));
            r[6..8].copy_from_slice(&60u16.to_be_bytes());
            for i in 1..60 {
                r.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, i]);
            }
            s.write_all(&[&(r.len() as u16).to_be_bytes()[..], &r].concat())
                .await
                .unwrap();
            seen.send(q).unwrap();
        }
    });
    let (_, t, _tx) = start(zones(), vec![up]).await;
    let r = tcp_ask(t, &query(0x2468, "example.com", A, None)).await;
    assert_eq!((u16_at(&r.raw, 0), r.rcode(), r.flags & 0x0200), (0x2468, 0, 0));
    assert_eq!(r.an.len(), 60);
    assert!(r.raw.len() > 512);
    assert_eq!(r.data(&r.an[59]), [1, 2, 3, 59]);
    // The upstream was asked once, with its own id, not the client's.
    let q = seen_rx.try_recv().unwrap();
    assert_ne!(u16_at(&q, 0), 0x2468);
    assert!(seen_rx.try_recv().is_err());
}

/// The TCP limits, on tokio's paused clock: it moves ahead whenever every task waits.
#[tokio::test(start_paused = true)]
async fn an_idle_tcp_connection_is_closed_after_ten_seconds() {
    let (_, t, _tx) = start(zones(), vec![]).await;
    let mut s = TcpStream::connect(t).await.unwrap();
    tokio::time::sleep(Duration::from_secs(9)).await;
    let r = decode(frame(&mut s, &query(1, "web.default.kith", A, None)).await);
    assert_eq!(r.rcode(), 0);
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(closed(&mut s).await);
}

#[tokio::test(start_paused = true)]
async fn a_busy_tcp_connection_is_closed_after_sixty_seconds_in_all() {
    let (_, t, _tx) = start(zones(), vec![]).await;
    let mut s = TcpStream::connect(t).await.unwrap();
    let begun = tokio::time::Instant::now();
    // One query every 7 seconds never idles, but the 60 s are up before the 10th.
    for id in 0..9 {
        let r = decode(frame(&mut s, &query(id, "web.default.kith", A, None)).await);
        assert_eq!(u16_at(&r.raw, 0), id);
        tokio::time::sleep(Duration::from_secs(7)).await;
    }
    assert!(begun.elapsed() >= Duration::from_secs(60));
    assert!(closed(&mut s).await);
}

#[tokio::test]
async fn a_tcp_connection_serves_many_queries_and_junk_ends_it() {
    let (_, t, _tx) = start(zones(), vec![]).await;
    let mut s = TcpStream::connect(t).await.unwrap();
    for id in 1..4 {
        let r = decode(frame(&mut s, &query(id, "web.default.kith", A, None)).await);
        assert_eq!(u16_at(&r.raw, 0), id);
    }
    // A frame shorter than a header closes the connection.
    s.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
    let mut buf = [0; 1];
    // Closed with bytes unread, the server's socket may reset instead of ending cleanly.
    assert!(matches!(
        timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap(),
        Ok(0) | Err(_)
    ));
}

// --- block lists ---

/// `zones()` with one block list of `list` for clients in `nets` (everyone when empty).
fn blocking(list: &str, nets: &[&str], null: bool) -> Zones {
    let nets = nets.iter().map(|n| n.parse().unwrap()).collect();
    let names = Arc::new(parse_list(list, 1000).names);
    Zones {
        blocks: vec![Block { nets, names, null }],
        ..zones()
    }
}

fn forwarded(z: &Zones, client: &str, name: &str) -> bool {
    let q = query(7, name, A, None);
    matches!(answer(&q, client.parse().unwrap(), z, true), Answer::Forward)
}

#[test]
fn block_a_name_and_every_name_under_it_is_not_there() {
    let z = blocking("ads.example\n", &[], false);
    for name in ["ads.example", "ADS.Example", "x.ads.example", "a.b.c.ads.example"] {
        for ty in [A, 28, TXT] {
            let r = ask(&z, name, ty);
            assert_eq!((r.rcode(), r.an.len(), r.ns.len()), (3, 0, 0), "{name}");
        }
    }
    // Names that only look like it, its parent and the rest are asked upstream as before.
    for name in [
        "example",
        "adsx.example",
        "myads.example",
        "example.com",
        "ads.example.com",
    ] {
        assert!(forwarded(&z, "127.0.0.1", name), "{name}");
    }
    // Our own zones come first: a list cannot hide a name the cluster serves.
    let z = blocking("web.default.kith\nkith\n", &[], false);
    assert_eq!(ask(&z, "web.default.kith", A).rcode(), 0);
}

#[test]
fn block_can_answer_the_unspecified_address_instead() {
    let z = blocking("ads.example\n", &[], true);
    let a = ask(&z, "x.ads.example", A);
    assert_eq!((a.rcode(), a.an.len(), a.ns.len()), (0, 1, 0));
    assert_eq!(a.data(&a.an[0]), [0, 0, 0, 0]);
    let aaaa = ask(&z, "ads.example", 28);
    assert_eq!((aaaa.rcode(), aaaa.an.len()), (0, 1));
    assert_eq!(aaaa.data(&aaaa.an[0]), [0; 16]);
    // Nothing of other types: the name exists, with no such record.
    for ty in [TXT, 15, ANY] {
        let r = ask(&z, "ads.example", ty);
        assert_eq!((r.rcode(), r.an.len()), (0, 0), "type {ty}");
    }
    assert!(forwarded(&z, "127.0.0.1", "example.com"));
}

#[test]
fn block_applies_to_the_clients_it_names() {
    let z = blocking("ads.example\n", &["192.168.0.0/16"], false);
    let blocked = |client: &str| {
        let q = query(7, "ads.example", A, None);
        matches!(answer(&q, client.parse().unwrap(), &z, true), Answer::Reply(r) if decode(r.clone()).rcode() == 3)
    };
    assert!(blocked("192.168.4.5"));
    assert!(!blocked("10.1.1.1"));
    assert!(forwarded(&z, "10.1.1.1", "ads.example"));
    // Two lists: the first of those that name the client and the name decides.
    let mut z = blocking("ads.example\n", &["10.0.0.0/8"], true);
    z.blocks.push(Block {
        nets: vec![],
        names: Arc::new(parse_list("ads.example\nmore.example\n", 10).names),
        null: false,
    });
    let a = |name, client: &str| match answer(&query(7, name, A, None), client.parse().unwrap(), &z, true) {
        Answer::Reply(r) => decode(r),
        other => panic!("{other:?}"),
    };
    assert_eq!(a("ads.example", "10.2.2.2").rcode(), 0);
    assert_eq!(a("ads.example", "11.2.2.2").rcode(), 3);
    assert_eq!(a("more.example", "10.2.2.2").rcode(), 3);
}

#[test]
fn block_lists_are_read_as_hosts_files_or_one_name_a_line() {
    let text = "# a hosts file\n127.0.0.1 localhost\n0.0.0.0 ads.example tracker.example # two\n\
                ::1 ip6-localhost\nplain.example\n\nUPPER.Example\r\nnot a name at all\n0.0.0.0\n\
                1.2.3.4\nbad!.name\n0.0.0.0 0.0.0.0\n";
    let parsed = parse_list(text, 100);
    assert!(!parsed.over);
    // Skipped, and counted: a line of several words that is no hosts line, an address with no
    // name, an address alone, a name that is not one, and an address given as a name.
    assert_eq!(parsed.skipped, 5);
    assert_eq!(parsed.names.len(), 4);
    for name in ["ads.example", "tracker.example", "plain.example", "upper.example"] {
        assert!(parsed.names.blocks(name), "{name}");
    }
    // The machine's own names a hosts file begins with are left out, not counted as skipped.
    for name in ["example", "bad!.name", "localhost", "ip6-localhost"] {
        assert!(!parsed.names.blocks(name), "{name}");
    }
    // More names than the bound: the list is not taken.
    let over = parse_list("a.example\nb.example\nc.example\n", 2);
    assert!(over.over && over.names.len() <= 2);
}

#[test]
fn block_names_are_eight_bytes_each_and_none_allocates_nothing() {
    let text: String = (0..100_000).map(|i| format!("host{i}.ads.example\n")).collect();
    let parsed = parse_list(&text, 1_000_000);
    assert_eq!((parsed.names.len(), parsed.skipped), (100_000, 0));
    assert_eq!(parsed.names.bytes(), 800_000);
    assert!(parsed.names.blocks("HOST99999.ads.example") && !parsed.names.blocks("host100000.ads.example"));
    assert_eq!(parse_list("", 10).names.bytes(), 0);
    assert!(Zones::default().blocks.is_empty());
}

// --- the answer cache ---

fn key_of(q: &[u8]) -> cache::Key {
    cache::Key::new(&wire::Query::parse(q).unwrap())
}

/// An upstream reply to `q` with `rcode`, `an` and `ns` records (each written out by `rr`).
fn reply_of(q: &[u8], rcode: u16, an: &[Vec<u8>], ns: &[Vec<u8>]) -> Vec<u8> {
    let mut r = [u16_at(q, 0), 0x8180 | rcode, 1, an.len() as u16, ns.len() as u16, 0]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect::<Vec<_>>();
    r.extend(&q[12..]);
    r.extend(an.concat());
    r.extend(ns.concat());
    r
}

/// SOA data for `example.com` whose negative TTL is `minimum`.
fn soa_data(minimum: u32) -> Vec<u8> {
    let mut d = b"\x02ns\x07example\x03com\x00\x04root\x07example\x03com\x00".to_vec();
    for v in [1u32, 2, 3, 4, minimum] {
        d.extend(v.to_be_bytes());
    }
    d
}

const SEC: Duration = Duration::from_secs(1);

#[test]
fn cache_gives_the_remaining_ttl_to_the_clients_id_and_case_and_nothing_past_it() {
    let (cache, t0) = (Cache::default(), std::time::Instant::now());
    let q = query(1, "Example.COM", A, None);
    cache.put(key_of(&q), &upstream_reply(&q, 1), t0);
    let again = query(9, "eXample.com", A, None);
    let hit = |after: Duration| cache.get(&key_of(&again), &again, t0 + after).map(decode);
    let r = hit(20 * SEC).unwrap();
    assert_eq!((u16_at(&r.raw, 0), ttl(&r, &r.an[0])), (9, 40));
    assert_eq!(read_name(&r.raw, 12).unwrap().0, "eXample.com");
    assert_eq!(r.an[0].name, "eXample.com");
    assert_eq!(r.data(&r.an[0]), [1, 2, 3, 4]);
    assert_eq!(ttl(&hit(59 * SEC).unwrap(), &r.an[0]), 1);
    assert!(hit(60 * SEC).is_none());
    assert!(hit(500 * SEC).is_none());
    // Once past its TTL it is gone, not kept.
    assert_eq!(cache.stats().entries, 0);
}

#[test]
fn cache_keeps_no_more_than_its_bounds_and_says_so() {
    let t0 = std::time::Instant::now();
    let name = |i: usize| format!("n{i}.example");
    let put = |c: &Cache, i: usize| {
        let q = query(1, &name(i), A, None);
        c.put(key_of(&q), &upstream_reply(&q, 1), t0);
    };
    let has = |c: &Cache, i: usize| {
        let q = query(2, &name(i), A, None);
        c.get(&key_of(&q), &q, t0).is_some()
    };
    // Entries: the oldest go first.
    let c = Cache::new(3, 1 << 20);
    (0..5).for_each(|i| put(&c, i));
    assert_eq!((c.stats().entries, c.stats().max_entries), (3, 3));
    assert!(!has(&c, 0) && !has(&c, 1) && has(&c, 2) && has(&c, 4));
    // Bytes: what is held, the entries and their keys, stays inside the bound.
    let c = Cache::new(1000, 600);
    (0..20).for_each(|i| put(&c, i));
    let s = c.stats();
    assert!(
        s.entries >= 1 && s.entries < 20 && s.bytes <= 600 && s.max_bytes == 600,
        "{s:?}"
    );
    assert!(has(&c, 19) && !has(&c, 0));
    // One bigger than the whole bound is not taken.
    let c = Cache::new(10, 50);
    put(&c, 0);
    assert_eq!(c.stats().entries, 0);
    assert_eq!(Cache::default().stats().entries, 0);
}

#[test]
fn cache_keeps_no_answer_it_should_not() {
    let t0 = std::time::Instant::now();
    let q = query(1, "example.com", A, None);
    let a = |ttl| rr("example.com", A, ttl, &[1, 2, 3, 4]);
    let soa = |ttl, min| rr("example.com", 6, ttl, &soa_data(min));
    let held = |reply: Vec<u8>| {
        let c = Cache::default();
        c.put(key_of(&q), &reply, t0);
        c.stats().entries
    };
    assert_eq!(held(reply_of(&q, 0, &[a(60)], &[])), 1);
    // A SERVFAIL, a REFUSED, a truncated reply, a TTL of 0, and nothing to say how long.
    assert_eq!(held(reply_of(&q, 2, &[], &[])), 0);
    assert_eq!(held(reply_of(&q, 5, &[], &[])), 0);
    let mut truncated = reply_of(&q, 0, &[a(60)], &[]);
    truncated[2] |= 2;
    assert_eq!(held(truncated), 0);
    assert_eq!(held(reply_of(&q, 0, &[a(0)], &[])), 0);
    assert_eq!(held(reply_of(&q, 0, &[], &[])), 0);
    assert_eq!(held(reply_of(&q, 3, &[], &[])), 0);
    // A query (not a response) is no answer.
    let mut asked = reply_of(&q, 0, &[a(60)], &[]);
    asked[2] &= 0x7F;
    assert_eq!(held(asked), 0);
    // "No such name" with an SOA lasts as long as the SOA's TTL and its minimum, whichever is less.
    let c = Cache::default();
    c.put(key_of(&q), &reply_of(&q, 3, &[], &[soa(300, 30)]), t0);
    let again = query(5, "example.com", A, None);
    let hit = |after: Duration| c.get(&key_of(&again), &again, t0 + after).map(decode);
    let r = hit(10 * SEC).unwrap();
    assert_eq!((r.rcode(), r.ns.len(), ttl(&r, &r.ns[0])), (3, 1, 290));
    // The minimum a resolver downstream reads counts down too.
    let min = r.raw.len() - 4;
    assert_eq!(u32::from_be_bytes(r.raw[min..].try_into().unwrap()), 20);
    assert!(hit(30 * SEC).is_none());
    c.put(key_of(&q), &reply_of(&q, 3, &[], &[soa(20, 300)]), t0);
    assert!(hit(19 * SEC).is_some() && hit(20 * SEC).is_none());
}

#[test]
fn cache_tells_apart_types_flags_and_edns() {
    let (c, t0) = (Cache::default(), std::time::Instant::now());
    let q = query(1, "example.com", A, None);
    c.put(key_of(&q), &upstream_reply(&q, 1), t0);
    let held = |q: &[u8]| c.get(&key_of(q), q, t0).is_some();
    assert!(held(&q));
    // Another type, a client that speaks EDNS (its reply has an OPT record), one that asks for
    // DNSSEC records, one that turns checking off.
    assert!(!held(&query(1, "example.com", 28, None)));
    assert!(!held(&query(1, "example.com", A, Some(1232))));
    let mut dnssec = query(1, "example.com", A, Some(1232));
    let n = dnssec.len();
    dnssec[n - 4] = 0x80;
    assert_ne!(key_of(&dnssec), key_of(&query(1, "example.com", A, Some(1232))));
    let mut checking = q.clone();
    checking[3] |= 0x10;
    assert!(!held(&checking));
    // The size a client offers is not part of it: the reply is cut to it afterwards.
    assert_eq!(
        key_of(&query(1, "example.com", A, Some(1232))),
        key_of(&query(2, "EXAMPLE.com", A, Some(4096)))
    );
}

/// An upstream on a UDP port that counts what it is asked, and says 1.2.3.4 with TTL 60.
async fn counting_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (addr, asked) = (
        udp.local_addr().unwrap(),
        Arc::<std::sync::atomic::AtomicUsize>::default(),
    );
    let count = asked.clone();
    tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            udp.send_to(&upstream_reply(&buf[..n], u16_at(&buf, 0)), from)
                .await
                .unwrap();
        }
    });
    (addr, asked)
}

async fn udp_ask_from(from: &str, to: SocketAddr, q: &[u8]) -> Reply {
    let s = UdpSocket::bind(format!("{from}:0")).await.unwrap();
    s.send_to(q, to).await.unwrap();
    let mut buf = vec![0; 4096];
    let (n, _) = timeout(Duration::from_secs(5), s.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    decode(buf[..n].to_vec())
}

#[tokio::test]
async fn cache_serves_a_repeat_without_asking_upstream_again() {
    use std::sync::atomic::Ordering::SeqCst;
    let (up, asked) = counting_upstream().await;
    let cache = Arc::new(Cache::default());
    let (u, t, _tx) = start_cached(zones(), vec![up], vec![], cache.clone()).await;
    let ask_as = |who: &'static str, name: &'static str, id| async move {
        let r = udp_ask_from(who, u, &query(id, name, A, None)).await;
        assert_eq!((u16_at(&r.raw, 0), r.data(&r.an[0])), (id, &[1, 2, 3, 4][..]));
    };
    ask_as("127.0.0.1", "example.com", 11).await;
    ask_as("127.0.0.1", "example.com", 12).await;
    // Another client gets the same answer to the same question.
    ask_as("127.0.0.2", "Example.com", 13).await;
    assert_eq!(asked.load(SeqCst), 1);
    // TCP clients are served from it too, with the whole message.
    let r = tcp_ask(t, &query(15, "EXAMPLE.com", A, None)).await;
    assert_eq!((u16_at(&r.raw, 0), r.an.len(), asked.load(SeqCst)), (15, 1, 1));
    // Another name is asked.
    ask_as("127.0.0.1", "example.org", 16).await;
    assert_eq!(asked.load(SeqCst), 2);
    let s = cache.stats();
    assert_eq!((s.entries, s.hits, s.misses), (2, 3, 2));
}

/// A node that moves to another network is told other resolvers: the answers kept from the old ones
/// are not given out, and the new resolvers are asked.
#[tokio::test]
async fn cache_is_cleared_when_the_resolvers_change_and_the_new_ones_are_asked() {
    use std::sync::atomic::Ordering::SeqCst;
    let (old, old_asked) = counting_upstream().await;
    let (new, new_asked) = counting_upstream().await;
    let cache = Arc::new(Cache::default());
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (u, cache_in) = (udp.local_addr().unwrap(), cache.clone());
    let (_zones, zones_rx) = watch::channel(Arc::new(zones()));
    let (told, upstreams) = watch::channel::<Arc<[SocketAddr]>>(vec![old].into());
    tokio::spawn(serve(udp, tcp, zones_rx, upstreams, vec![], cache_in));
    let ask = |id| async move { udp_ask_from("127.0.0.1", u, &query(id, "example.com", A, None)).await };
    ask(31).await;
    ask(32).await;
    assert_eq!(old_asked.load(SeqCst), 1, "the second is kept and not asked");
    // The same list again is no change: nothing is forgotten.
    told.send(vec![old].into()).unwrap();
    told.send(vec![new].into()).unwrap();
    timeout(Duration::from_secs(5), async {
        while cache.stats().entries > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the answers kept from the old resolvers are cleared");
    ask(33).await;
    assert_eq!((old_asked.load(SeqCst), new_asked.load(SeqCst)), (1, 1));
}

/// A set refused by `add_all` takes back everything it added, the name it made too: the name still
/// answers as it did (not as a name with no records, which would be NODATA) (K-05 review).
#[test]
fn a_refused_add_all_leaves_no_entry_for_a_new_name() {
    let mut records = zones().records;
    let before = records.lookup("fresh.default.kith", A);
    assert!(
        before.as_ref().is_some_and(|f| f.rcode == 3),
        "{before:?}: a name the zone does not hold"
    );
    // 101 A records for one name: the 101st is over the cap, so the whole set is refused.
    let refused: Vec<Record> = (0..=100u8)
        .map(|n| rec("fresh.default.kith", Rdata::A(Ipv4Addr::new(192, 0, 2, n))))
        .collect();
    assert!(records.add_all(refused).is_err());
    assert_eq!(
        records.lookup("fresh.default.kith", A),
        before,
        "nothing of the refused set is left behind"
    );
}

/// A reply asked before a clear is not kept after it: the resolvers it was asked of may be gone.
#[test]
fn a_reply_asked_before_a_clear_is_not_kept_after_it() {
    let (c, t0) = (Cache::default(), std::time::Instant::now());
    let q = query(1, "example.com", A, None);
    let held = |c: &Cache| c.get(&key_of(&q), &q, t0).is_some();
    let asked = c.generation();
    c.clear();
    c.put_since(key_of(&q), &upstream_reply(&q, 1), t0, asked);
    assert!(!held(&c), "asked before the clear, so not kept");
    c.put(key_of(&q), &upstream_reply(&q, 1), t0);
    assert!(held(&c), "asked after it is kept");
}

#[tokio::test]
async fn cache_asks_again_for_a_question_with_options_of_the_clients_own() {
    use std::sync::atomic::Ordering::SeqCst;
    let (up, asked) = counting_upstream().await;
    let cache = Arc::new(Cache::default());
    let (u, _t, _tx) = start_cached(zones(), vec![up], vec![], cache.clone()).await;
    // An OPT record that carries an option (a cookie: code 10, 8 bytes): the answer may be
    // for this client only, so it is neither kept nor given from what is kept.
    let mut q = query(21, "example.com", A, Some(1232));
    let at = q.len() - 2;
    q[at..].copy_from_slice(&12u16.to_be_bytes());
    q.extend([0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    // (Not decoded: this test's upstream puts its answer after the question's OPT record.)
    let ask = |q: Vec<u8>| async move {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(&q, u).await.unwrap();
        let mut buf = [0; 512];
        let (n, _) = timeout(Duration::from_secs(5), s.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((u16_at(&buf, 0), &buf[n - 4..n]), (u16_at(&q, 0), &[1, 2, 3, 4][..]));
    };
    for _ in 0..2 {
        ask(q.clone()).await;
    }
    assert_eq!((asked.load(SeqCst), cache.stats().entries), (2, 0));
    // The same question with no option is kept as before.
    for _ in 0..2 {
        ask(query(22, "example.com", A, None)).await;
    }
    assert_eq!((asked.load(SeqCst), cache.stats().entries), (3, 1));
}

/// The compose names of one client: the IPv4 client 10.1.0.5 has `web` at 10.1.0.9 and no other has.
#[derive(Debug)]
struct ComposeNames;

impl LocalNames for ComposeNames {
    fn addresses(&self, client: IpAddr, name: &str) -> Vec<IpAddr> {
        match (client, name) {
            (IpAddr::V4(c), "web.docker.svc.cluster.local") if c == Ipv4Addr::new(10, 1, 0, 5) => {
                vec![IpAddr::V4(Ipv4Addr::new(10, 1, 0, 9))]
            }
            _ => Vec::new(),
        }
    }
}

#[test]
fn a_compose_name_answers_an_ipv4_client_the_dual_stack_socket_shows_mapped() {
    // (A server on [::] sees an IPv4 client as its IPv4-mapped IPv6 address, which is the same client.)
    let z = Zones {
        local: Some(Arc::new(ComposeNames)),
        ..zones()
    };
    let name = "web.docker.svc.cluster.local";
    let plain: IpAddr = "10.1.0.5".parse().unwrap();
    let mapped: IpAddr = "::ffff:10.1.0.5".parse().unwrap();
    let answer = z.lookup(plain, name, A);
    assert!(answer.as_ref().is_some_and(|f| !f.answers.is_empty()), "{answer:?}");
    assert_eq!(
        z.lookup(mapped, name, A),
        answer,
        "the mapped client gets the plain client's answer"
    );
}

#[test]
fn block_lists_read_a_filter_lists_plain_rules() {
    let text = "\u{feff}[Adblock Plus 2.0]\n! Title: a filter list\n||ads.example^\n||tracker.example^ \n\
                ||cdn.example^$third-party\n@@||good.example^\n||site.example/banner\nsite.example##.banner\n\
                plain.example\n0.0.0.0 hosts.example\n";
    let parsed = parse_list(text, 100);
    for name in [
        "ads.example",
        "sub.ads.example",
        "tracker.example",
        "plain.example",
        "hosts.example",
    ] {
        assert!(parsed.names.blocks(name), "{name}");
    }
    // A rule with an option, an exception, a path or a page's parts names no host to block:
    // skipped and counted, and never read as the name it begins with.
    for name in ["cdn.example", "good.example", "site.example"] {
        assert!(!parsed.names.blocks(name), "{name}");
    }
    assert_eq!((parsed.names.len(), parsed.skipped), (4, 4));
    // The machine's own names are left out however they are written.
    assert!(!parse_list("127.0.0.1 LOCALHOST\n", 10).names.blocks("localhost"));
    // A byte-order mark is not part of the first name.
    assert!(parse_list("\u{feff}first.example\n", 10).names.blocks("first.example"));
}

#[tokio::test]
async fn cache_is_not_asked_about_names_a_list_blocks_or_zones_hold() {
    let (up, asked) = counting_upstream().await;
    let z = blocking("ads.example\n", &[], false);
    let (u, _, _tx) = start(z, vec![up]).await;
    for id in 1..4 {
        assert_eq!(udp_ask(u, &query(id, "x.ads.example", A, None)).await.rcode(), 3);
        assert_eq!(udp_ask(u, &query(id, "web.default.kith", A, None)).await.rcode(), 0);
    }
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// The first upstream never answers (a host that is down, not one that refuses): the CNAME's
/// target must still come from the second one within the chase's time.
#[tokio::test]
async fn a_cname_chase_reaches_the_second_upstream_when_the_first_is_silent() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let up = canned_upstream(0, 1, rr("example.com", A, 300, &[9, 9, 9, 9])).await;
    let (u, _t, _tx) = start(zones(), vec![silent_addr, up]).await;
    let r = udp_ask(u, &query(0x56, "out.kith", A, None)).await;
    assert_eq!(r.rcode(), 0);
    let address = r.an.iter().find(|x| x.ty == A).map(|x| r.data(x).to_vec());
    assert_eq!(
        address.as_deref(),
        Some(&[9, 9, 9, 9][..]),
        "the CNAME alone: {} records",
        r.an.len()
    );
    drop(silent);
}

/// An upstream that takes its questions and never answers, over UDP and over TCP (a host that is
/// up but silent, which refuses nothing).
async fn silent_upstream() -> SocketAddr {
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            break (tcp, udp);
        }
    };
    let addr = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let _udp = udp;
        let mut held = Vec::new();
        loop {
            let (s, _) = tcp.accept().await.unwrap();
            held.push(s);
        }
    });
    addr
}

/// A reply to `q` with `flags`, `an` answers and `records`.
fn reply_with(q: &[u8], flags: u16, an: u16, records: &[u8]) -> Vec<u8> {
    let mut r = [u16_at(q, 0), flags, 1, an, 0, 0]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect::<Vec<_>>();
    r.extend(&q[12..]);
    r.extend(records);
    r
}

/// An upstream that cuts its UDP answers short (the TC bit, with `udp`'s answers in them), and
/// answers over TCP with `tcp` when it is given (and holds the connection, unanswered, when not).
async fn cut_short_upstream(udp: (u16, Vec<u8>), tcp: Option<(u16, Vec<u8>)>) -> SocketAddr {
    let (tcp_listener, udp_socket) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            break (tcp, udp);
        }
    };
    let addr = udp_socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, from) = udp_socket.recv_from(&mut buf).await.unwrap();
            let r = reply_with(&buf[..n], 0x8380, udp.0, &udp.1);
            udp_socket.send_to(&r, from).await.unwrap();
        }
    });
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut s, _) = tcp_listener.accept().await.unwrap();
            let Some((an, records)) = tcp.clone() else {
                held.push(s);
                continue;
            };
            let mut len = [0; 2];
            s.read_exact(&mut len).await.unwrap();
            let mut q = vec![0; usize::from(u16::from_be_bytes(len))];
            s.read_exact(&mut q).await.unwrap();
            let r = reply_with(&q, 0x8180, an, &records);
            s.write_all(&[&(r.len() as u16).to_be_bytes()[..], &r].concat())
                .await
                .unwrap();
        }
    });
    addr
}

/// The chase of a CNAME cut short by UDP is retried over TCP at the upstream that answered: a silent
/// upstream in front of it does not take the retry's time, and the address comes back.
#[tokio::test]
async fn a_chase_cut_short_is_retried_over_tcp_at_the_upstream_that_answered() {
    let silent = silent_upstream().await;
    let up = cut_short_upstream((0, vec![]), Some((1, rr("example.com", A, 300, &[9, 9, 9, 9])))).await;
    let (u, _t, _tx) = start(zones(), vec![silent, up]).await;
    let r = udp_ask(u, &query(0x57, "out.kith", A, None)).await;
    let address = r.an.iter().find(|x| x.ty == A).map(|x| r.data(x).to_vec());
    assert_eq!(address.as_deref(), Some(&[9, 9, 9, 9][..]), "{} records", r.an.len());
}

/// When the TCP retry does not answer in time, the UDP answer (cut short, but with records) stays.
#[tokio::test]
async fn a_chase_whose_tcp_retry_does_not_answer_keeps_the_udp_answer() {
    // A silent upstream in front: the retry must not go to it, and nothing may take the UDP answer.
    let silent = silent_upstream().await;
    let up = cut_short_upstream((1, rr("example.com", A, 300, &[9, 9, 9, 9])), None).await;
    let (u, _t, _tx) = start(zones(), vec![silent, up]).await;
    let r = udp_ask(u, &query(0x58, "out.kith", A, None)).await;
    let address = r.an.iter().find(|x| x.ty == A).map(|x| r.data(x).to_vec());
    assert_eq!(address.as_deref(), Some(&[9, 9, 9, 9][..]), "{} records", r.an.len());
}

/// An upstream that answers `records` for `delay` after each question (a slow link, not a dead one).
async fn delayed_upstream(delay: Duration, records: Vec<u8>) -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let udp = std::sync::Arc::new(udp);
    tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let r = reply_with(&buf[..n], 0x8180, 1, &records);
            let udp = udp.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                udp.send_to(&r, from).await.unwrap();
            });
        }
    });
    addr
}

/// A chase whose first upstream is silent and whose second answers in 550 ms: asked after the first's head
/// start of 250 ms, the second fits in the chase's one second, and its answer is the address (the silent one
/// does not take the time). (Over half a second: an even split between the two would cut it off.)
#[tokio::test]
async fn a_chase_asks_the_upstreams_together_so_a_slow_second_one_still_answers() {
    let silent = silent_upstream().await;
    let slow = delayed_upstream(Duration::from_millis(550), rr("example.com", A, 300, &[9, 9, 9, 9])).await;
    let (u, _t, _tx) = start(zones(), vec![silent, slow]).await;
    let r = udp_ask(u, &query(0x59, "out.kith", A, None)).await;
    let address = r.an.iter().find(|x| x.ty == A).map(|x| r.data(x).to_vec());
    assert_eq!(address.as_deref(), Some(&[9, 9, 9, 9][..]), "{} records", r.an.len());
}

/// A fast refusal from a later upstream is passed over while the earlier one is still inside its time:
/// the client gets the first upstream's answer, within the chase's second.
#[tokio::test]
async fn a_fast_refusal_from_a_later_upstream_does_not_beat_a_good_answer_from_an_earlier_one() {
    // (Later than the head start of 250 ms, so the refusal is asked and must be passed over.)
    let good = delayed_upstream(Duration::from_millis(400), rr("example.com", A, 300, &[9, 9, 9, 9])).await;
    let refused = canned_upstream(5, 0, vec![]).await;
    let (u, _t, _tx) = start(zones(), vec![good, refused]).await;
    let started = std::time::Instant::now();
    let r = udp_ask(u, &query(0x5b, "out.kith", A, None)).await;
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    let address = r.an.iter().find(|x| x.ty == A).map(|x| r.data(x).to_vec());
    assert_eq!((r.rcode(), address.as_deref()), (0, Some(&[9, 9, 9, 9][..])));
}

/// The same for a fast NXDOMAIN from a later upstream: an empty answer does not beat one still in time.
#[tokio::test]
async fn a_fast_nxdomain_from_a_later_upstream_does_not_beat_a_good_answer_from_an_earlier_one() {
    // (Later than the head start of 250 ms, so the NXDOMAIN is asked and must be passed over.)
    let good = delayed_upstream(Duration::from_millis(400), rr("example.com", A, 300, &[9, 9, 9, 9])).await;
    let nxdomain = canned_upstream(3, 0, vec![]).await;
    let (u, _t, _tx) = start(zones(), vec![good, nxdomain]).await;
    let started = std::time::Instant::now();
    let r = udp_ask(u, &query(0x5c, "out.kith", A, None)).await;
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    let address = r.an.iter().find(|x| x.ty == A).map(|x| r.data(x).to_vec());
    assert_eq!((r.rcode(), address.as_deref()), (0, Some(&[9, 9, 9, 9][..])));
}

/// With the first upstream silent and the second answering NXDOMAIN, the second's empty answer waits
/// for the first (still in its time), and the third is asked one head start after the second, at
/// 500 ms, and its answer is the client's.
#[tokio::test]
async fn an_empty_answer_waits_for_a_silent_first_upstream_and_the_third_is_asked_after_it() {
    let silent = silent_upstream().await;
    let nxdomain = canned_upstream(3, 0, vec![]).await;
    let good = delayed_upstream(Duration::from_millis(100), rr("example.com", A, 300, &[9, 9, 9, 9])).await;
    let (u, _t, _tx) = start(zones(), vec![silent, nxdomain, good]).await;
    let started = std::time::Instant::now();
    let r = udp_ask(u, &query(0x5e, "out.kith", A, None)).await;
    let elapsed = started.elapsed();
    let address = r.an.iter().find(|x| x.ty == A).map(|x| r.data(x).to_vec());
    assert_eq!(
        (r.rcode(), address.as_deref()),
        (0, Some(&[9, 9, 9, 9][..])),
        "{elapsed:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(500) && elapsed < Duration::from_secs(1),
        "{elapsed:?}"
    );
}

/// A SERVFAIL from the first upstream is passed over at once: the second is asked then, and its answer
/// is the client's.
#[tokio::test]
async fn a_servfail_from_the_first_upstream_is_passed_over_for_the_second_at_once() {
    let servfail = canned_upstream(2, 0, vec![]).await;
    let good = canned_upstream(0, 1, rr("example.com", A, 300, &[9, 9, 9, 9])).await;
    let (u, _t, _tx) = start(zones(), vec![servfail, good]).await;
    let started = std::time::Instant::now();
    let r = udp_ask(u, &query(0x5d, "out.kith", A, None)).await;
    // (Sooner than a head start: the second was asked when the first said SERVFAIL, not 250 ms in.)
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "{:?}",
        started.elapsed()
    );
    let address = r.an.iter().find(|x| x.ty == A).map(|x| r.data(x).to_vec());
    assert_eq!((r.rcode(), address.as_deref()), (0, Some(&[9, 9, 9, 9][..])));
}

/// A question put to `upstreams` as a chase puts it: the reply's code, and who is said to be silent.
async fn chased(upstreams: &[SocketAddr]) -> (u8, Vec<(SocketAddr, Duration)>) {
    let mut silent = Vec::new();
    let ask = query(0x60, "example.com", A, None);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut said = |up, had| silent.push((up, had));
    let (reply, _) = crate::server::ask_together(&ask, upstreams, false, deadline, &mut said).await;
    (reply[3] & 0xF, silent)
}

/// A silent first upstream is named although a later one answers, with the time it really had: that every
/// chase waits its head start is otherwise said by nothing. One that answered, or was not needed, is not named.
#[tokio::test]
async fn a_silent_upstream_is_named_though_a_later_one_answered() {
    let (silent, other) = (silent_upstream().await, silent_upstream().await);
    let good = canned_upstream(0, 1, rr("example.com", A, 300, &[9, 9, 9, 9])).await;
    let (code, named) = chased(&[silent, good]).await;
    assert_eq!((code, named.len()), (0, 1), "{named:?}");
    assert_eq!(named[0].0, silent);
    assert!((250..900).contains(&named[0].1.as_millis()), "{named:?}");
    // Two silent ones in front of it: both, and the second had less time.
    let (code, named) = chased(&[silent, other, good]).await;
    assert_eq!((code, named.len()), (0, 2), "{named:?}");
    assert_eq!((named[0].0, named[1].0), (silent, other));
    assert!(named[0].1 > named[1].1, "{named:?}");
    // A refusal is an answer, and the upstream after the good one was not needed.
    let refused = canned_upstream(5, 0, vec![]).await;
    assert_eq!(chased(&[refused, good, silent]).await, (0, vec![]));
    // Nobody answers: named at the deadline, once.
    let (code, named) = chased(&[silent]).await;
    assert_eq!((code, named.len()), (2, 1), "{named:?}");
}

/// When the only upstream refuses, the refusal is the last resort, and the client gets the chase's CNAME
/// alone (NOERROR), as it does when no upstream answers at all.
#[tokio::test]
async fn a_refusal_nothing_else_answers_leaves_the_cname_alone() {
    let refused = canned_upstream(5, 0, vec![]).await;
    let (u, _t, _tx) = start(zones(), vec![refused]).await;
    let r = udp_ask(u, &query(0x5e, "out.kith", A, None)).await;
    assert_eq!((r.rcode(), r.an.len(), r.an[0].ty), (0, 1, CNAME));
}

/// The line names the wait that was given to the silent upstream: from when it was asked to the deadline.
#[test]
fn a_silent_upstream_is_named_with_the_wait_that_was_used() {
    let up = "192.0.2.1:53".parse().unwrap();
    let shared = crate::server::unanswered(up, Duration::from_millis(500), None);
    assert!(shared.contains("no answer in 500 ms"), "{shared}");
}

/// With no upstream to ask, a chase answers at once: it does not wait out the one second for nobody.
#[tokio::test]
async fn a_chase_with_no_upstream_answers_at_once() {
    let (u, _t, _tx) = start(zones(), vec![]).await;
    let started = std::time::Instant::now();
    let r = udp_ask(u, &query(0x5f, "out.kith", A, None)).await;
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!((r.rcode(), r.an.len(), r.an[0].ty), (0, 1, CNAME));
}
