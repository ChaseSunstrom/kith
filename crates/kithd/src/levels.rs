//! The people's levels held on the node started with `--people` (docs/adr-people.md, "Built:
//! slices E1 and E2a"): the store's AccessLevels and RemotePeers become kith-mesh's table of level chains,
//! the routing rules 9010 to 9012, and the peers of kwg0, in that order, and a removed or narrowed
//! peer is cut within seconds. [`wanted`] says what the store asks for; [`Tend`] makes the kernel so.
//
// ponytail: a pass is one netlink round of each kind, every 10 s or on a change of what the store
// asks for; the kernel is read again each time rather than trusted from the last pass, so a rule or
// a table taken away by hand is put back.

use crate::Shared;
use crate::exits::Held;
use kith_api::Resource;
use kith_api::kinds::{AccessLevelSpec, Protocol, RemotePeerSpec, ServiceSpec, one_machine};
use kith_api::store::Store;
use kith_mesh::people::{Internet, Level, Person};
use kith_mesh::{Key, Peer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Is kwg0 made, behind its table and the rules that send nowhere? Set by `people::up`; the tend
/// loop puts nothing on the device before.
pub static DEVICE_UP: AtomicBool = AtomicBool::new(false);

/// How often the kernel is looked at again with nothing changed in the store.
const EVERY: Duration = Duration::from_secs(10);

/// What the flags give: the mesh's link, the networks a level may name, the API's port.
pub struct Config {
    pub interface: String,
    pub networks: Vec<(IpAddr, u8)>,
    pub api: u16,
    /// The pods' IPv4 range (`--pod-range`): no level's network lies over it, nor over the people's.
    pub pods: (Ipv4Addr, u8),
    /// The public key of the people's device here, once it is up: nobody else's.
    pub own: Option<Key>,
}

/// The public key of the people's device, set before [`DEVICE_UP`] is.
pub static OWN_KEY: std::sync::Mutex<Option<Key>> = std::sync::Mutex::new(None);

/// `--people-networks`: `ADDRESS/LENGTH`, IPv4 or IPv6, never `/0` (that is the internet's).
pub fn network(text: &str) -> Result<(IpAddr, u8), String> {
    let (address, length) = text.split_once('/').ok_or("as ADDRESS/LENGTH")?;
    let address: IpAddr = address.parse().map_err(|_| "an IPv4 or IPv6 address before the /")?;
    let length: u8 = length.parse().map_err(|_| "a length after the /")?;
    let most = if address.is_ipv4() { 32 } else { 128 };
    if length == 0 || length > most {
        return Err(format!(
            "a length from 1 to {most} (`/0` is the internet, which a level says itself)"
        ));
    }
    Ok((address, length))
}

/// Is `inner` in `outer`, the same family?
fn within(outer: (IpAddr, u8), inner: (IpAddr, u8)) -> bool {
    let bits = |address: IpAddr| match address {
        IpAddr::V4(a) => u128::from(u32::from(a)) << 96,
        IpAddr::V6(a) => u128::from(a),
    };
    let mask = |length: u8| u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0);
    outer.0.is_ipv4() == inner.0.is_ipv4()
        && outer.1 <= inner.1
        && bits(outer.0) & mask(outer.1) == bits(inner.0) & mask(outer.1)
}

/// What the store asks of the kernel for this node.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Wanted {
    /// An empty device while waiting for the leader is not a list of deleted peers.
    stale: bool,
    levels: Vec<(String, Level)>,
    people: Vec<(Person, Peer)>,
    /// The IPv4 addresses of the peers whose level has an internet, with the table rule 9011 sends
    /// them to: main (254) for the home's, an Exit's own for its levels'.
    internet: BTreeMap<Ipv4Addr, u32>,
    /// The node's own networks, which a level's `-out` never reaches.
    links: Vec<(IpAddr, u8)>,
    /// What was left out, and why.
    notes: Vec<String>,
}

/// What each peer reaches: its Services' addresses and TCP ports (none is all of them).
pub type Reach = BTreeMap<IpAddr, Arc<Vec<(Ipv6Addr, Vec<u16>)>>>;

/// The Services each of this node's peers reaches, by the peer's address (both of them): what the
/// Service listener lets a person's connection through to (docs/adr-people.md, slice E2b).
pub fn reach(store: &Store, prefixes: (Ipv6Addr, Ipv6Addr), node: &str) -> Reach {
    // (No networks: only the levels' Services are asked of it.)
    let config = Config {
        interface: String::new(),
        networks: Vec::new(),
        api: 0,
        pods: (Ipv4Addr::UNSPECIFIED, 32),
        own: None,
    };
    // (No Exits either: a level's internet is not what a Service listener asks.)
    let asked = wanted(store, prefixes, node, &config, Vec::new(), &Held::new());
    let mut reach = BTreeMap::new();
    for (person, _) in &asked.people {
        let Some((_, level)) = asked.levels.iter().find(|(name, _)| *name == person.level) else {
            continue;
        };
        let services = Arc::new(level.services.clone());
        reach.extend(person.v4.map(|v4| (IpAddr::V4(v4), services.clone())));
        reach.extend(person.v6.map(|v6| (IpAddr::V6(v6), services.clone())));
    }
    reach
}

fn status_text(resource: &Resource, field: &str) -> Option<String> {
    let said = resource.status.as_ref()?.get(field)?.as_str()?;
    (!said.is_empty()).then(|| said.to_string())
}

/// The TCP ports of a Service: none for one with UDP only, which the people's table cannot name
/// (a level's Service with no ports is every port).
fn tcp_ports(service: &Resource) -> Vec<u16> {
    let Ok(spec) = kith_yaml::from_value::<ServiceSpec>(&service.spec) else {
        return Vec::new();
    };
    let ports: BTreeSet<u16> = spec
        .ports
        .iter()
        .filter(|port| port.protocol != Some(Protocol::Udp) && port.port != 0)
        .map(|port| port.port)
        .collect();
    ports.into_iter().collect()
}

/// Why no level of this node reaches the network `parsed`, written `net`: it is over a range of the
/// cluster's own, or in none of the networks this node was started with.
fn not_reached(net: &str, parsed: (IpAddr, u8), prefixes: (Ipv6Addr, Ipv6Addr), config: &Config) -> Option<String> {
    // (The store refuses these IPv4 ranges at the Apply; a status or a stored level of an older
    // kithd is not trusted to have been through that.)
    let taken = [
        (Ipv4Addr::new(100, 89, 0, 0), 16),
        (Ipv4Addr::new(100, 88, 0, 0), 16),
        config.pods,
    ]
    .into_iter()
    .map(|(address, bits)| (IpAddr::V4(address), bits))
    .find(|taken| within(*taken, parsed) || within(parsed, *taken));
    if let Some(why) = crate::people::over(net, prefixes.0, prefixes.1) {
        return Some(why);
    }
    if let Some((range, bits)) = taken {
        return Some(format!(
            "network `{net}` overlaps the pods' or the people's range {range}/{bits}"
        ));
    }
    let outside = !config.networks.iter().any(|outer| within(*outer, parsed));
    outside.then(|| format!("network `{net}` is not in this node's --people-networks"))
}

/// One AccessLevel as the table has it, with what was left out of it: its `internet` too, which
/// is an Exit's table only while `exits` has that Exit held here and listing this level.
fn level_of(
    store: &Store,
    spec: &AccessLevelSpec,
    name: &str,
    (mesh, people64): (Ipv6Addr, Ipv6Addr),
    config: &Config,
    exits: &Held,
) -> (Level, Vec<String>) {
    let mut notes = Vec::new();
    let addresses = crate::services::addresses(store, mesh);
    let mut services: BTreeMap<Ipv6Addr, Vec<u16>> = BTreeMap::new();
    for named in &spec.services {
        let keys: Vec<String> = if named == "*" {
            addresses.keys().cloned().collect()
        } else {
            vec![format!("Service/{named}")]
        };
        for key in keys {
            let Some(address) = addresses.get(&key) else {
                notes.push(format!("level {name}: Service {named} is not there, or is headless"));
                continue;
            };
            let ports = store.get(&key).map(tcp_ports).unwrap_or_default();
            if ports.is_empty() {
                if named != "*" {
                    notes.push(format!("level {name}: Service {named} has no TCP port"));
                }
                continue;
            }
            services.entry(*address).or_default().extend(ports);
        }
    }
    let services = services
        .into_iter()
        .map(|(address, ports)| {
            (
                address,
                ports.into_iter().collect::<BTreeSet<_>>().into_iter().collect(),
            )
        })
        .collect();
    let mut networks = Vec::new();
    for net in &spec.networks {
        let Ok(parsed) = network(net) else {
            notes.push(format!("level {name}: network `{net}` is not ADDRESS/LENGTH"));
            continue;
        };
        match not_reached(net, parsed, (mesh, people64), config) {
            Some(why) => notes.push(format!("level {name}: {why}")),
            None => networks.push(parsed),
        }
    }
    let resolver = spec.dns.as_deref().and_then(|dns| {
        let parsed = dns.parse::<IpAddr>().ok().filter(|at| one_machine(*at));
        if parsed.is_none() {
            notes.push(format!("level {name}: dns `{dns}` is not the address of one machine"));
        }
        parsed
    });
    // (A level that names an exit leaves by it or not at all, whatever its `internet` says.)
    let internet = if let Some(exit) = &spec.exit {
        match exits.get(exit) {
            Some(Ok((number, carried))) if carried.iter().any(|carried| carried == name) => Internet::Exit(*number),
            Some(Ok(_)) => {
                notes.push(format!(
                    "level {name}: exit {exit} does not list level {name}: no internet"
                ));
                Internet::None
            }
            Some(Err(why)) => {
                notes.push(format!("level {name}: exit {exit}: {why}: no internet"));
                Internet::None
            }
            None => {
                notes.push(format!(
                    "level {name}: exit {exit} is not held on this node (no such Exit, or another node's, or no tunnel yet): no internet"
                ));
                Internet::None
            }
        }
    } else if spec.internet == Some(true) {
        Internet::Home
    } else {
        Internet::None
    };
    let level = Level {
        networks,
        services,
        api: (spec.api == Some(true)).then_some(config.api),
        resolver,
        internet,
    };
    (level, notes)
}

/// A RemotePeer of this node that has its addresses, as far as it can be put on the device.
struct Candidate {
    name: String,
    level: String,
    person: Person,
    peer: Peer,
}

/// Whether `key` can be a person's: it is one, and not that of the device they come to (`own`).
fn anothers(key: &Key, own: Option<Key>) -> bool {
    *key != [0; 32] && own != Some(*key)
}

fn candidate(
    resource: &Resource,
    node: &str,
    people64: Ipv6Addr,
    own: Option<Key>,
    notes: &mut Vec<String>,
) -> Option<Candidate> {
    use base64::Engine as _;
    let spec = kith_yaml::from_value::<RemotePeerSpec>(&resource.spec).ok()?;
    let name = resource.metadata.name.clone();
    if spec.node != node {
        return None;
    }
    if let Some(why) = status_text(resource, "refused") {
        notes.push(format!("peer {name}: refused: {why}"));
        return None;
    }
    // (No addresses yet: the leader gives them in a moment.)
    let (v4, v6) = crate::people::held(resource)?;
    let [100, 89, high, low] = v4.octets() else {
        notes.push(format!("peer {name}: {v4} is not in 100.89.0.0/16"));
        return None;
    };
    let offset = u16::from_be_bytes([high, low]);
    if !a_persons(people64, offset, v6) {
        notes.push(format!("peer {name}: {v4} and {v6} are not the people's to give"));
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&spec.public_key)
        .ok()?;
    let Ok(key) = Key::try_from(bytes) else {
        notes.push(format!("peer {name}: its public key is not 32 bytes"));
        return None;
    };
    if !anothers(&key, own) {
        notes.push(format!("peer {name}: its public key is all zeros, or this node's own"));
        return None;
    }
    Some(Candidate {
        name,
        level: spec.level.clone(),
        person: Person {
            level: spec.level,
            offset,
            v4: Some(v4),
            v6: Some(v6),
        },
        peer: Peer {
            key,
            endpoint: None,
            allowed: vec![(IpAddr::V4(v4), 32), (IpAddr::V6(v6), 128)],
            keepalive: 0,
        },
    })
}

/// What the store asks of this node (`node`): the levels its peers are in, and its peers with
/// theirs, and `notes` of what it left out. A peer is left out when its address or key is another's
/// (neither has it: docs/adr-people.md, Review 5), when it is refused, or when its level is not there.
/// `exits` are this node's Exits as it holds them now.
pub fn wanted(
    store: &Store,
    (mesh, people64): (Ipv6Addr, Ipv6Addr),
    node: &str,
    config: &Config,
    links: Vec<(IpAddr, u8)>,
    exits: &Held,
) -> Wanted {
    let mut notes = Vec::new();
    let all: Vec<Candidate> = store
        .list(Some("RemotePeer"))
        .filter_map(|resource| candidate(resource, node, people64, config.own, &mut notes))
        .collect();
    let clash = |one: &Candidate| {
        all.iter().any(|other| {
            other.name != one.name
                && (other.person.offset == one.person.offset
                    || other.person.v6 == one.person.v6
                    || other.peer.key == one.peer.key)
        })
    };
    let mut specs: BTreeMap<String, Option<AccessLevelSpec>> = BTreeMap::new();
    let mut out = Wanted {
        links,
        ..Wanted::default()
    };
    for one in &all {
        if clash(one) {
            notes.push(format!(
                "peer {}: its address or key is another peer's: left out",
                one.name
            ));
            continue;
        }
        let level = specs.entry(one.level.clone()).or_insert_with(|| {
            kith_api::check_name(&one.level).ok()?;
            let resource = store.get(&format!("AccessLevel/{}", one.level))?;
            kith_yaml::from_value(&resource.spec).ok()
        });
        let Some(spec) = level else {
            notes.push(format!("peer {}: level {} is not there: left out", one.name, one.level));
            continue;
        };
        if out.levels.len() >= MOST_LEVELS && !out.levels.iter().any(|(name, _)| *name == one.level) {
            notes.push(format!("peer {}: more than {MOST_LEVELS} levels: left out", one.name));
            continue;
        }
        if !out.levels.iter().any(|(name, _)| *name == one.level) {
            let (level, said) = level_of(store, spec, &one.level, (mesh, people64), config, exits);
            notes.extend(said);
            out.levels.push((one.level.clone(), level));
        }
        let table = out
            .levels
            .iter()
            .find(|(name, _)| *name == one.level)
            .and_then(|(_, l)| match l.internet {
                Internet::Home => Some(254),
                Internet::Exit(number) => Some(kith_mesh::exit::table(number)),
                Internet::None => None,
            });
        if let (Some(table), Some(v4)) = (table, one.person.v4) {
            out.internet.insert(v4, table);
        }
        out.people.push((one.person.clone(), one.peer.clone()));
    }
    kith_sort::by(&mut out.levels, |a, b| a.0.cmp(&b.0));
    kith_sort::by_key(&mut out.people, |(person, _)| person.offset);
    out.notes = notes;
    out
}

/// `wanted`, but with no device peers while the store is not `current` (T-1671: a node cut off
/// from the cluster may hold a peer the others removed). The levels and their table stay; the
/// peers and their internet rules go.
pub fn wanted_now(
    current: bool,
    store: &Store,
    prefixes: (Ipv6Addr, Ipv6Addr),
    node: &str,
    config: &Config,
    links: Vec<(IpAddr, u8)>,
    exits: &Held,
) -> Wanted {
    let mut asked = wanted(store, prefixes, node, config, links, exits);
    if !current {
        asked.stale = true;
        asked.people.clear();
        asked.internet.clear();
        asked
            .notes
            .push("the store is not current: no people's peers until it hears its leader again".into());
    }
    asked
}

/// Whether `v6` may be a person's: in the people's range, and neither the first two addresses nor the last of
/// it (docs/adr-people.md, Review 5); and so the place `offset` in 100.89.0.0/16.
fn a_persons(people64: Ipv6Addr, offset: u16, v6: Ipv6Addr) -> bool {
    let six = u128::from(v6);
    (2..0xffff).contains(&offset)
        && six >> 64 == u128::from(people64) >> 64
        && (six as u64) >= 2
        && six as u64 != u64::MAX
}

/// [`Wanted`] as a serving part asks it of its root part (`--split`, T-1092): what is the store's to say, by
/// names and numbers. The device, the marks, the chains, the addresses and the rules are made of it there
/// ([`Asked::held_to`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    stale: bool,
    levels: Vec<AskedLevel>,
    people: Vec<AskedPerson>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AskedLevel {
    name: String,
    networks: Vec<(IpAddr, u8)>,
    services: Vec<(Ipv6Addr, Vec<u16>)>,
    /// Whether it reaches kithd's API here: on which port is the node's own to say.
    api: bool,
    resolver: Option<IpAddr>,
    /// The home's. (An Exit's is on no node with a root part of its own.)
    internet: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AskedPerson {
    level: String,
    offset: u16,
    v6: Ipv6Addr,
    key: Key,
}

impl Asked {
    pub fn of(wanted: &Wanted) -> Asked {
        let level = |(name, level): &(String, Level)| AskedLevel {
            name: name.clone(),
            networks: level.networks.clone(),
            services: level.services.clone(),
            api: level.api.is_some(),
            resolver: level.resolver,
            internet: level.internet == Internet::Home,
        };
        let person = |(person, peer): &(Person, Peer)| {
            Some(AskedPerson {
                level: person.level.clone(),
                offset: person.offset,
                v6: person.v6?,
                key: peer.key,
            })
        };
        Asked {
            stale: wanted.stale,
            levels: wanted.levels.iter().map(level).collect(),
            people: wanted.people.iter().filter_map(person).collect(),
        }
    }

    /// What the kernel is made to be of it, or why none of it is: anything the node would not have made of a
    /// store itself ([`wanted`], which leaves out what is refused here: what it makes is always taken). `links`
    /// are the node's own networks.
    pub fn held_to(
        self,
        config: &Config,
        (mesh, people64): (Ipv6Addr, Ipv6Addr),
        links: Vec<(IpAddr, u8)>,
    ) -> Result<Wanted, String> {
        let mut out = Wanted {
            stale: self.stale,
            links,
            ..Wanted::default()
        };
        if self.levels.len() > MOST_LEVELS {
            return Err(format!("{} levels: at most {MOST_LEVELS}", self.levels.len()));
        }
        // (By name, whether each has the home's internet.)
        let mut names: BTreeMap<String, bool> = BTreeMap::new();
        for level in self.levels {
            let name = level.name;
            kith_api::check_name(&name).map_err(|e| format!("a level's name: {e}"))?;
            if names.insert(name.clone(), level.internet).is_some() {
                return Err(format!("level {name}: twice"));
            }
            for (address, length) in &level.networks {
                let net = format!("{address}/{length}");
                let parsed = network(&net).map_err(|e| format!("level {name}: network `{net}`: {e}"))?;
                if let Some(why) = not_reached(&net, parsed, (mesh, people64), config) {
                    return Err(format!("level {name}: {why}"));
                }
            }
            for (address, ports) in &level.services {
                // (No port is every port to the table.)
                if !kith_mesh::is_service_address(mesh, *address) || ports.is_empty() || ports.contains(&0) {
                    return Err(format!(
                        "level {name}: {address}: no Service of the cluster's with its ports"
                    ));
                }
            }
            if level.resolver.is_some_and(|at| !one_machine(at)) {
                return Err(format!("level {name}: its dns is no address to ask"));
            }
            let made = Level {
                networks: level.networks,
                services: level.services,
                api: level.api.then_some(config.api),
                resolver: level.resolver,
                internet: if level.internet { Internet::Home } else { Internet::None },
            };
            out.levels.push((name, made));
        }
        let (mut offsets, mut sixes, mut keys) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for person in self.people {
            let AskedPerson { level, offset, v6, key } = person;
            if !a_persons(people64, offset, v6) {
                return Err(format!("{v6} at {offset:#06x}: not the people's to give"));
            }
            if !anothers(&key, config.own) || !offsets.insert(offset) || !sixes.insert(v6) || !keys.insert(key) {
                return Err(format!("{v6}: its address or key is another's, or the node's own"));
            }
            let Some(internet) = names.get(&level) else {
                return Err(format!("{v6}: level {level} is not there"));
            };
            let [high, low] = offset.to_be_bytes();
            let v4 = Ipv4Addr::new(100, 89, high, low);
            if *internet {
                out.internet.insert(v4, 254);
            }
            let peer = Peer {
                key,
                endpoint: None,
                allowed: vec![(IpAddr::V4(v4), 32), (IpAddr::V6(v6), 128)],
                keepalive: 0,
            };
            let person = Person {
                level,
                offset,
                v4: Some(v4),
                v6: Some(v6),
            };
            out.people.push((person, peer));
        }
        Ok(out)
    }
}

/// The people's device of a node whose root part is a process of its own, as that has it.
pub struct Part {
    config: Config,
    port: u16,
    /// What makes the table (the tests' kernel has no masquerade).
    table: Table,
    /// The mesh's range and the people's, told once, with what is set of the device.
    up: Option<((Ipv6Addr, Ipv6Addr), Tend)>,
    /// When a pass was asked last, while anybody may be on the device.
    asked: Option<Instant>,
}

/// The most levels one node holds.
const MOST_LEVELS: usize = 8192;

/// How long the people stay on the device with no pass asked: a serving part that serves asks one each
/// [`EVERY`]. One that hangs would else keep in who was put out meanwhile.
const LAPSED: Duration = Duration::from_secs(4 * EVERY.as_secs());

impl Part {
    /// For a node whose own arguments are these.
    pub fn new(config: Config, port: u16) -> Part {
        let table = kith_mesh::people::send;
        Part {
            config,
            port,
            table,
            up: None,
            asked: None,
        }
    }

    /// The device up ([`crate::people::up`], `forward` first as there) for a cluster of these ranges: its
    /// public key.
    pub fn up(
        &mut self,
        state: &std::path::Path,
        prefixes: (Ipv6Addr, Ipv6Addr),
        forward: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<Key, String> {
        let (mesh, people64) = (u128::from(prefixes.0), u128::from(prefixes.1));
        // (As both are made of the cluster's CA: `people::prefix`.)
        let sane = people64 >> 120 == 0xfd && people64 as u64 == 0 && people64 >> 80 != mesh >> 80;
        if !sane || self.up.as_ref().is_some_and(|(had, _)| *had != prefixes) {
            return Err(format!(
                "{}/64: not the people's range of this node's cluster",
                prefixes.1
            ));
        }
        // (A range of the home's own would send what this node has for it to whom the asker chose.)
        if let Some(card) = card_in(prefixes.1)? {
            return Err(format!("{}/64: {card} of this node has an address in it", prefixes.1));
        }
        let table = || {
            forward()?;
            (self.table)(prefixes.1, &[], &[], &self.config.interface, &[]).map_err(crate::people::no_masquerade)
        };
        let key = crate::people::up_with(state, self.port, prefixes.1, table).map_err(|e| e.to_string())?;
        // (The device is made anew with nobody on it, whoever was: what is set of it begins anew too.)
        self.asked = None;
        let kernel = Kernel {
            table: self.table,
            ..Kernel::real()
        };
        let tend = Tend::new(kernel, prefixes.1, self.config.interface.clone());
        self.up = Some((prefixes, tend));
        self.config.own = Some(key);
        Ok(key)
    }

    /// One pass for `asked`: what could not be done. An asker that asks what it may not has nobody on the
    /// device: what was there is not left for it.
    pub fn pass(&mut self, asked: Asked) -> Result<Vec<String>, String> {
        let (prefixes, tend) = self.up.as_mut().ok_or("the people's device is not up")?;
        let (wanted, refused) = match asked.held_to(&self.config, *prefixes, own_links()) {
            Ok(wanted) => (wanted, None),
            Err(why) => (nobody(), Some(format!("refused: {why}: no people"))),
        };
        let notes = tend_once(tend, &wanted).ok_or("the people's device is not up")?;
        // (A refused one took everybody off, and is no sign of a part that serves.)
        self.asked = refused.is_none().then(Instant::now).or(self.asked);
        Ok(refused.into_iter().chain(notes).collect())
    }

    /// Takes everybody off the device where no good pass was asked for [`LAPSED`]. (Tried again at the next
    /// look where it fails; the next pass puts back who is still let in.)
    pub fn lapse(&mut self) {
        let Some(at) = self.asked else { return };
        if at.elapsed() < LAPSED {
            return;
        }
        let long = format!("has said nothing of them for {} s", at.elapsed().as_secs());
        self.let_nobody(&long);
    }

    /// Everybody off the device, because the serving part `does` what it does; back with its next pass.
    pub fn let_nobody(&mut self, does: &str) {
        let (Some((_, tend)), Some(_)) = (&mut self.up, self.asked) else {
            return;
        };
        let notes = tend_once(tend, &nobody());
        for note in notes.iter().flatten() {
            eprintln!("kithd: people: {note}");
        }
        if notes.is_none() || tend.device.is_empty() {
            self.asked = None;
            eprintln!("kithd: people: nobody is let in: the serving part {does}");
        }
    }
}

/// Nobody wanted, for now: the store's list is not known.
fn nobody() -> Wanted {
    Wanted {
        stale: true,
        ..Wanted::default()
    }
}

/// [`tend_once`] where the root part is a process of its own: it makes the pass.
fn ask_once(w: &Wanted) -> Option<Vec<String>> {
    let _tending = TENDING.lock().unwrap_or_else(|e| e.into_inner());
    DEVICE_UP.load(Ordering::Acquire).then(|| {
        let said = crate::root_part::more::people(&Asked::of(w));
        let said = said.unwrap_or_else(|why| vec![why]);
        w.notes.iter().cloned().chain(said).collect()
    })
}

/// The card of this node, but for the people's device, that has an address in the /64 of `range`.
fn card_in(range: Ipv6Addr) -> Result<Option<String>, String> {
    let all = nix::ifaddrs::getifaddrs().map_err(|e| format!("{range}/64: this node's addresses: {e}"))?;
    let of = |at: Ipv6Addr| u128::from(at) >> 64;
    let found = all
        .filter(|card| card.interface_name != kith_mesh::people::DEVICE)
        .find(|card| {
            let six = card
                .address
                .as_ref()
                .and_then(|at| at.as_sockaddr_in6().map(|at| at.ip()));
            six.is_some_and(|at| of(at) == of(range))
        })
        .map(|card| card.interface_name);
    Ok(found)
}

/// The node's own IPv4 networks, but not the people's device's: what a level's `-out` never reaches.
pub fn own_links() -> Vec<(IpAddr, u8)> {
    let Ok(all) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    let found = |card: nix::ifaddrs::InterfaceAddress| {
        if card.interface_name == "lo" || card.interface_name == kith_mesh::people::DEVICE {
            return None;
        }
        let address = u32::from(card.address?.as_sockaddr_in()?.ip());
        let mask = u32::from(card.netmask?.as_sockaddr_in()?.ip());
        Some((Ipv4Addr::from(address & mask), mask.count_ones() as u8))
    };
    let nets: BTreeSet<(Ipv4Addr, u8)> = all.filter_map(found).collect();
    nets.into_iter()
        .map(|(address, bits)| (IpAddr::V4(address), bits))
        .collect()
}

type Table = fn(Ipv6Addr, &[Person], &[(String, Level)], &str, &[(IpAddr, u8)]) -> io::Result<()>;

/// The people's rules the kernel has: priority, IPv6, source, table.
type Rules = io::Result<Vec<(u32, bool, Option<Ipv4Addr>, Option<u32>)>>;
type Sent = (Vec<Person>, Vec<(String, Level)>, Vec<(IpAddr, u8)>);

/// What a pass asks of the kernel, as plain functions, so a test can make one fail.
pub struct Kernel {
    pub table: Table,
    pub present: fn() -> io::Result<bool>,
    pub rules: fn() -> Rules,
    pub hold: fn() -> io::Result<()>,
    /// Rule 9011 from an address to a table: made, or with `false` taken away.
    pub internet: fn(Ipv4Addr, u32, bool) -> io::Result<()>,
    pub set_peers: fn(&[Peer]) -> io::Result<()>,
    pub forget: fn(u32, u16) -> io::Result<()>,
}

impl Kernel {
    pub fn real() -> Kernel {
        Kernel {
            table: kith_mesh::people::send,
            present: kith_mesh::people::table_present,
            rules: kith_mesh::exit::people_rules,
            hold: kith_mesh::exit::people_hold,
            internet: kith_mesh::exit::people_internet,
            set_peers: kith_mesh::people::set_peers,
            forget: kith_mesh::exit::forget_block,
        }
    }
}

/// What is set in the kernel, and the steps of each pass.
pub struct Tend {
    pub kernel: Kernel,
    people64: Ipv6Addr,
    interface: String,
    /// What the table was last written from: its persons, levels and the node's links.
    sent: Option<Sent>,
    /// What is on the device, by offset (as last set).
    device: BTreeMap<u16, Peer>,
    /// The peers taken off the device whose connections are not flushed yet.
    flush: BTreeSet<u16>,
    /// Conntrack outlives the daemon. Sweep it before the first peers come on.
    swept: bool,
    /// The kernel calls of the passes since the last clear, in order (the tests read them).
    pub steps: Vec<String>,
}

impl Tend {
    pub fn new(kernel: Kernel, people64: Ipv6Addr, interface: String) -> Tend {
        Tend {
            kernel,
            people64,
            interface,
            sent: None,
            device: BTreeMap::new(),
            flush: BTreeSet::new(),
            swept: false,
            steps: Vec::new(),
        }
    }

    /// Cover the gaps between sorted offsets with aligned blocks. Each delete
    /// matches only people's marks. An empty network takes a single request.
    fn sweep(&self, wanted: &BTreeMap<u16, &Peer>) -> io::Result<()> {
        let mut start = 0u32;
        for end in wanted.keys().copied().map(u32::from).chain([1 << 16]) {
            while start < end {
                // Largest power of two aligned at start that fits before end.
                let size = 1 << start.trailing_zeros().min((end - start).ilog2());
                (self.kernel.forget)(0x6b79_0000 | start, !(size - 1) as u16)?;
                start += size;
            }
            start = end + 1;
        }
        Ok(())
    }

    /// Make the kernel what `w` asks, in the order of docs/adr-people.md: a peer leaves the device
    /// first, then its rules and the table go, then its connections are flushed; a peer comes on
    /// the device last, after its table and its rules. A step that fails leaves the device with
    /// no peers at all. Says what it could not do.
    pub fn pass(&mut self, w: &Wanted) -> Vec<String> {
        let mut notes = w.notes.clone();
        let step = |steps: &mut Vec<String>, text: String| steps.push(text);

        // 1. Off the device: a peer no longer wanted as it is.
        let wanted: BTreeMap<u16, &Peer> =
            crate::resource_index(w.people.iter().map(|(person, peer)| (person.offset, peer)));
        let gone: Vec<u16> = self
            .device
            .iter()
            .filter(|(offset, peer)| wanted.get(offset) != Some(peer))
            .map(|(offset, _)| *offset)
            .collect();
        if !gone.is_empty() {
            step(&mut self.steps, "off the device".into());
            let stays: Vec<Peer> = self
                .device
                .iter()
                .filter(|(offset, _)| !gone.contains(offset))
                .map(|(_, peer)| peer.clone())
                .collect();
            match (self.kernel.set_peers)(&stays) {
                Ok(()) => {
                    for offset in &gone {
                        self.device.remove(offset);
                    }
                    self.flush.extend(&gone);
                }
                // (The table below cuts them as well, and the next pass asks again. Their
                // connections are flushed only once they are off: one still on would connect again.)
                Err(e) => notes.push(format!("taking peers off {}: {e}", kith_mesh::people::DEVICE)),
            }
        }

        // 2. The table and the rules.
        if let Err(why) = self.table_and_rules(w) {
            notes.push(why);
            self.sent = None;
            step(&mut self.steps, "peers emptied".into());
            match (self.kernel.set_peers)(&[]) {
                // (Every peer that was on it left: the next pass flushes their connections.)
                Ok(()) => {
                    self.flush.extend(self.device.keys());
                    self.device.clear();
                }
                Err(e) => notes.push(format!("emptying {}: {e}", kith_mesh::people::DEVICE)),
            }
            return notes;
        }

        if !self.swept && !w.stale {
            if let Err(e) = self.sweep(&wanted) {
                notes.push(format!("flushing old peer connections: {e}"));
                return notes;
            }
            self.swept = true;
        }

        // 3. Onto the device, behind all of it. What the kernel has is what was last set without
        // an error: after a failure the next pass asks again (and a peer still wrongly on it goes).
        let all: Vec<Peer> = w.people.iter().map(|(_, peer)| peer.clone()).collect();
        let there: Vec<&Peer> = self.device.values().collect();
        if all.iter().collect::<Vec<_>>() != there {
            step(&mut self.steps, "peers".into());
            match (self.kernel.set_peers)(&all) {
                Ok(()) => {
                    // (Those that could not be taken off in step 1 are off now.)
                    self.flush.extend(
                        self.device
                            .iter()
                            .filter(|(offset, peer)| wanted.get(offset) != Some(peer))
                            .map(|(offset, _)| *offset),
                    );
                    self.device = w
                        .people
                        .iter()
                        .map(|(person, peer)| (person.offset, peer.clone()))
                        .collect();
                }
                Err(e) => notes.push(format!("setting peers on {}: {e}", kith_mesh::people::DEVICE)),
            }
        }

        // 4. The connections of those off the device, once nothing lets them through.
        for offset in self.flush.clone() {
            let mark = 0x6b79_0000 | u32::from(offset);
            step(&mut self.steps, format!("flush {mark:#x}"));
            match (self.kernel.forget)(mark, u16::MAX) {
                Ok(()) => {
                    self.flush.remove(&offset);
                }
                Err(e) => notes.push(format!("flushing the connections of peer {offset:#06x}: {e}")),
            }
        }
        notes
    }

    /// The table written when what it is made of changed (or it is not there), the rules that send
    /// nowhere put back when they are missing, rule 9011 for each home-internet peer and for no one else.
    fn table_and_rules(&mut self, w: &Wanted) -> Result<(), String> {
        let persons: Vec<Person> = w.people.iter().map(|(person, _)| person.clone()).collect();
        let made = (persons, w.levels.clone(), w.links.clone());
        let present = (self.kernel.present)().unwrap_or(false);
        if self.sent.as_ref() != Some(&made) || !present {
            self.steps.push("table".into());
            (self.kernel.table)(self.people64, &made.0, &made.1, &self.interface, &made.2)
                .map_err(|e| format!("the people's table: {e}"))?;
            self.sent = Some(made);
        }
        let mut rules = (self.kernel.rules)().map_err(|e| format!("reading the routing rules: {e}"))?;
        let base = |v6: bool| {
            [9010, 9012].iter().all(|&priority| {
                rules
                    .iter()
                    .any(|&(p, six, from, _)| (p, six, from) == (priority, v6, None))
            })
        };
        if !base(false) || !base(true) {
            self.steps.push("rules".into());
            (self.kernel.hold)().map_err(|e| format!("routing rules 9010 and 9012: {e}"))?;
            rules.clear();
        }
        // (A rule that is not the wanted table's goes first, before the right one is made: a peer
        // is never sent by two, and between the two falls to 9012, nowhere.)
        let have: BTreeSet<(Ipv4Addr, u32)> = rules
            .iter()
            .filter_map(
                |&(priority, six, from, table)| match (priority == 9011 && !six, from, table) {
                    (true, Some(from), Some(table)) => Some((from, table)),
                    _ => None,
                },
            )
            .collect();
        let wanted: BTreeSet<(Ipv4Addr, u32)> = w.internet.iter().map(|(&from, &table)| (from, table)).collect();
        let said = |table: u32| {
            if table == 254 {
                String::new()
            } else {
                format!(" to table {table:#x}")
            }
        };
        for &(address, table) in have.difference(&wanted) {
            self.steps.push(format!("rule 9011 - {address}{}", said(table)));
            (self.kernel.internet)(address, table, false)
                .map_err(|e| format!("taking away rule 9011 for {address}: {e}"))?;
        }
        for &(address, table) in wanted.difference(&have) {
            self.steps.push(format!("rule 9011 + {address}{}", said(table)));
            (self.kernel.internet)(address, table, true)
                .map_err(|e| format!("routing rule 9011 for {address}: {e}"))?;
        }
        Ok(())
    }
}

/// Held by a pass while it works the kernel, and by the device's teardown while it takes the
/// device away: a pass in flight finishes first, and one after sees `DEVICE_UP` unset.
pub static TENDING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One pass, but none once the device is being (or has been) taken away: that would make the table
/// and the rules again. `None` then.
pub fn tend_once(tend: &mut Tend, w: &Wanted) -> Option<Vec<String>> {
    let _tending = TENDING.lock().unwrap_or_else(|e| e.into_inner());
    DEVICE_UP.load(Ordering::Acquire).then(|| tend.pass(w))
}

/// The notes as the Node's status has them: a few short lines, or null.
fn said_notes(notes: &[String]) -> Value {
    if notes.is_empty() {
        return Value::Null;
    }
    Value::Array(
        notes
            .iter()
            .take(16)
            .map(|note| Value::from(note.chars().take(200).collect::<String>()))
            .collect(),
    )
}

/// Hold the levels as the store says, on a node started with `--people` (`config`), until stopped;
/// a node without the flag takes back what an earlier start said.
pub async fn run(shared: Arc<Shared>, config: Option<Config>, mut stopping: watch::Receiver<bool>) {
    let Some(config) = config else {
        return crate::mesh::left(shared, "peopleNotes", stopping).await;
    };
    let Some(cluster) = &shared.cluster else { return };
    let prefixes = (
        crate::mesh::prefix(&cluster.me.ca),
        crate::people::prefix(&cluster.me.ca),
    );
    let node = format!("Node/{}", cluster.me.name);
    let mut config = config;
    let mut tend = Tend::new(Kernel::real(), prefixes.1, config.interface.clone());
    let mut generation = shared.generation.subscribe();
    let mut last: Option<(Wanted, Instant)> = None;
    loop {
        let up = DEVICE_UP.load(Ordering::Acquire);
        if up {
            config.own = *OWN_KEY.lock().unwrap_or_else(|e| e.into_inner());
            // (The root part looks for itself, where it is a process of its own.)
            let links = if crate::split::serving() {
                Vec::new()
            } else {
                own_links()
            };
            // (The exits before the store: neither lock is held with the other.)
            let held = shared.exits.lock().expect("nothing panics holding the exits").held();
            let current = crate::raft::current(&shared);
            let (asked, said) = {
                let state = shared.store.lock().expect("nothing panics holding the store");
                let asked = wanted_now(current, &state.store, prefixes, &cluster.me.name, &config, links, &held);
                let said = state.store.get(&node).map(|own| {
                    own.status
                        .as_ref()
                        .and_then(|s| s.get("peopleNotes"))
                        .cloned()
                        .unwrap_or(Value::Null)
                });
                (asked, said)
            };
            let due = last
                .as_ref()
                .is_none_or(|(before, at)| *before != asked || at.elapsed() >= EVERY);
            if due {
                // (Netlink, the nft batch and conntrack block: not on the runtime's threads.)
                let work = tokio::task::spawn_blocking(move || {
                    let notes = match crate::split::serving() {
                        true => ask_once(&asked),
                        false => tend_once(&mut tend, &asked),
                    };
                    (tend, asked, notes)
                })
                .await;
                let Ok((back, asked, Some(notes))) = work else {
                    // (Torn down, or a pass that panicked and took its state: nothing more to do until stopped.)
                    let _ = stopping.changed().await;
                    break;
                };
                tend = back;
                for note in &notes {
                    eprintln!("kithd: people: {note}");
                }
                let now = said_notes(&notes);
                if said.is_some_and(|said| said != now)
                    && let Err(e) = crate::mesh::say(&shared, &node, "peopleNotes", now).await
                {
                    eprintln!("kithd: people: telling the cluster what was left out: {e}");
                }
                last = Some((asked, Instant::now()));
            }
        }
        // (Looked at each second while up, so that a store going stale is seen within the window; a
        // pass is still made only on a change or every EVERY.)
        let wait = Duration::from_secs(1);
        tokio::select! {
            _ = generation.changed() => {}
            () = tokio::time::sleep(wait) => {}
            _ = stopping.changed() => break,
        }
    }
    // (The device and the table go with the people's own loop.)
    if let Err(e) = crate::mesh::say(&shared, &node, "peopleNotes", Value::Null).await {
        eprintln!("kithd: people: taking back what this node said was left out: {e}");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::Engine as _;
    use kith_store::Command;

    pub(crate) fn ids() -> (Ipv6Addr, Ipv6Addr) {
        (kith_mesh::prefix(b"a cluster"), crate::people::prefix("a cluster"))
    }

    fn apply(store: &mut Store, source: &str) {
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
    }

    fn key(n: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([n; 32])
    }

    fn peer_yaml(name: &str, node: &str, level: &str, n: u8) -> String {
        format!(
            "apiVersion: kith.dev/v1\nkind: RemotePeer\nmetadata: {{ name: {name} }}\nspec: {{ node: {node}, level: {level}, publicKey: '{}' }}\n",
            key(n)
        )
    }

    fn service_yaml(name: &str, ports: &str) -> String {
        format!(
            "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ namespace: default, name: {name} }}\nspec: {{ selector: {{ app: web }}, ports: {ports} }}\n"
        )
    }

    fn level_yaml(name: &str, spec: &str) -> String {
        format!("apiVersion: kith.dev/v1\nkind: AccessLevel\nmetadata: {{ name: {name} }}\nspec: {spec}\n")
    }

    /// The addresses the leader gives, as a leader that has applied its log gives them.
    fn settle(store: &mut Store) {
        let (mesh, people64) = ids();
        let statuses = crate::people::statuses(store, mesh, people64, true);
        kith_store::run(store, Command::Patch { statuses }).unwrap();
    }

    fn config(networks: &[&str]) -> Config {
        Config {
            interface: "kith0".into(),
            networks: networks.iter().map(|net| network(net).unwrap()).collect(),
            api: 7443,
            pods: (Ipv4Addr::new(172, 20, 0, 0), 16),
            own: None,
        }
    }

    /// Review 5: the range's last address is never given, nor the first two.
    #[test]
    fn people_levels_range_ends() {
        let (mesh, people64) = ids();
        let mut store = Store::default();
        apply(&mut store, &level_yaml("family", "{ services: ['*'] }"));
        for (name, n) in [
            ("first", 1),
            ("second", 2),
            ("last", 3),
            ("one-before", 4),
            ("top-six", 5),
        ] {
            apply(&mut store, &peer_yaml(name, "n1", "family", n));
        }
        let with = |name: &str, offset: u16, six_id: u64| {
            let four = Ipv4Addr::new(100, 89, (offset >> 8) as u8, offset as u8);
            let six = Ipv6Addr::from(u128::from(people64) | u128::from(six_id));
            let fields = serde_json::Map::from_iter([(
                "addresses".to_string(),
                serde_json::json!({"ipv4": four.to_string(), "ipv6": six.to_string()}),
            )]);
            (format!("RemotePeer/{name}"), fields)
        };
        let at = |name: &str, offset: u16| with(name, offset, u64::from(offset));
        let statuses = vec![
            at("first", 1),
            at("second", 2),
            at("last", 0xffff),
            at("one-before", 0xfffe),
            // A fine IPv4 offset, but the /64's last address (all ones in the low 64 bits).
            with("top-six", 5, u64::MAX),
        ];
        kith_store::run(&mut store, Command::Patch { statuses }).unwrap();
        let asked = wanted(&store, (mesh, people64), "n1", &config(&[]), Vec::new(), &Held::new());
        let mut offsets: Vec<u16> = asked.people.iter().map(|(person, _)| person.offset).collect();
        offsets.sort();
        assert_eq!(offsets, [2, 0xfffe], "{:?}", asked.notes);
        let said = asked.notes.join("\n");
        for name in ["first", "last", "top-six"] {
            assert!(
                said.contains(&format!("peer {name}: ")) && said.contains("not the people's to give"),
                "{said}"
            );
        }
    }

    /// A level naming the people's range, the pods' or 100.64.0.0/10 over them is left out at
    /// `level_of` (the store's Apply refuses it too, but a stored level is not trusted to have been through it).
    #[test]
    fn people_levels_overlap() {
        let (mesh, people64) = ids();
        let store = Store::default();
        let flag = config(&["172.16.0.0/12", "100.64.0.0/10", "192.168.0.0/16"]);
        let spec: AccessLevelSpec = serde_json::from_value(serde_json::json!({
            "networks": [
                "100.64.0.0/10", "100.89.4.0/24", "100.88.0.0/17", "100.89.0.0/16",
                "172.20.0.0/16", "172.20.9.0/24", "172.16.0.0/12", "192.168.4.0/24", "100.96.0.0/16"
            ]
        }))
        .unwrap();
        let (level, notes) = level_of(&store, &spec, "family", (mesh, people64), &flag, &Held::new());
        assert_eq!(
            level.networks,
            vec![network("192.168.4.0/24").unwrap(), network("100.96.0.0/16").unwrap()],
            "{notes:?}"
        );
        // (172.16.0.0/12 holds the pods' /16: left out as well.)
        let said = notes.join("\n");
        for net in [
            "100.64.0.0/10",
            "100.89.4.0/24",
            "100.88.0.0/17",
            "100.89.0.0/16",
            "172.20.0.0/16",
            "172.20.9.0/24",
            "172.16.0.0/12",
        ] {
            assert!(said.contains(&format!("`{net}` overlaps")), "{net}: {said}");
        }
    }

    #[test]
    fn people_levels() {
        let (mesh, people64) = ids();
        let mut store = Store::default();
        let over = format!("{mesh}/48");
        apply(
            &mut store,
            &level_yaml(
                "family",
                &format!(
                    "{{ services: ['*'], api: true, dns: '192.0.2.53', internet: true, networks: ['192.168.4.0/24', '10.0.0.0/8', '{over}'] }}"
                ),
            ),
        );
        apply(
            &mut store,
            &level_yaml("away", "{ dns: '192.0.2.53', exit: somewhere }"),
        );
        apply(
            &mut store,
            &level_yaml("named", "{ services: ['default/web', 'default/dns', 'default/gone'] }"),
        );
        apply(
            &mut store,
            &service_yaml("web", "[{ port: 80 }, { port: 8080 }, { port: 80 }]"),
        );
        apply(&mut store, &service_yaml("dns", "[{ port: 53, protocol: udp }]"));
        for (name, node, level, n) in [
            ("phone-1", "n1", "family", 1),
            ("phone-2", "n1", "away", 2),
            ("phone-3", "n1", "nowhere", 3),
            ("phone-4", "n2", "family", 4),
            ("phone-5", "n1", "named", 5),
            ("phone-6", "n1", "family", 6),
            ("phone-8", "n1", "family", 8),
            ("same-key", "n1", "family", 1),
        ] {
            apply(&mut store, &peer_yaml(name, node, level, n));
        }
        settle(&mut store);
        // (phone-6 refused, and phone-8 given phone-1's addresses, as a hand could write a status.)
        let patch = |name: &str, field: &str, value: Value| {
            let fields = serde_json::Map::from_iter([(field.to_string(), value)]);
            (format!("RemotePeer/{name}"), fields)
        };
        let theirs = store.get("RemotePeer/phone-1").unwrap().status.as_ref().unwrap()["addresses"].clone();
        let statuses = vec![
            patch("phone-6", "refused", Value::from("name it otherwise")),
            patch("phone-8", "addresses", theirs),
        ];
        kith_store::run(&mut store, Command::Patch { statuses }).unwrap();
        // (One that has no addresses yet.)
        apply(&mut store, &peer_yaml("phone-7", "n1", "family", 7));

        let asked = wanted(
            &store,
            (mesh, people64),
            "n1",
            &config(&["192.168.0.0/16"]),
            Vec::new(),
            &Held::new(),
        );
        let names: Vec<&str> = asked.levels.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["away", "named"], "{:?}", asked.notes);

        // phone-1 and phone-8 share an address: both are left out; same-key and phone-6 are
        // refused, phone-3 has no level, phone-4 is another node's, phone-7 has no address.
        let offsets = asked.people.len();
        assert_eq!(
            offsets,
            2,
            "{:?}",
            asked.people.iter().map(|(p, _)| &p.level).collect::<Vec<_>>()
        );
        let said = asked.notes.join("\n");
        for part in [
            "peer same-key: refused: publicKey: the same as phone-1's",
            "peer phone-6: refused: name it otherwise",
            "peer phone-3: level nowhere is not there",
            "peer phone-1: its address or key is another peer's",
            "peer phone-8: its address or key is another peer's",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert!(!said.contains("phone-4") && !said.contains("phone-7"), "{said}");

        // Without the clash: phone-1 is held, with the whole level.
        let mut store = store;
        store.delete("RemotePeer/phone-8").unwrap();
        let asked = wanted(
            &store,
            (mesh, people64),
            "n1",
            &config(&["192.168.0.0/16"]),
            vec![],
            &Held::new(),
        );
        let family = &asked
            .levels
            .iter()
            .find(|(name, _)| name == "family")
            .expect("family")
            .1;
        let web = kith_mesh::service_address(mesh, "default", "web");
        assert_eq!(
            family.services,
            vec![(web, vec![80, 8080])],
            "the UDP-only Service is not there"
        );
        assert_eq!(family.api, Some(7443));
        assert_eq!(family.resolver, Some("192.0.2.53".parse().unwrap()));
        assert_eq!(family.internet, Internet::Home);
        assert_eq!(
            family.networks,
            vec![network("192.168.4.0/24").unwrap()],
            "only what the flag has, and not the mesh's /48"
        );
        let said = asked.notes.join("\n");
        for part in ["10.0.0.0/8", "--people-networks", "overlaps the mesh's /48"] {
            assert!(said.contains(part), "{part}: {said}");
        }
        let (phone, peer) = asked.people.iter().find(|(p, _)| p.level == "family").expect("phone-1");
        assert_eq!(asked.internet, BTreeMap::from([(phone.v4.unwrap(), 254)]));
        assert_eq!(peer.key, [1; 32]);
        assert_eq!(
            peer.allowed,
            vec![
                (IpAddr::V4(phone.v4.unwrap()), 32),
                (IpAddr::V6(phone.v6.unwrap()), 128)
            ]
        );
        assert_eq!(u32::from(phone.v4.unwrap()) & 0xffff, u32::from(phone.offset));

        // An exit's level has no internet, and says why; Services named are looked up one by one.
        let away = &asked.levels.iter().find(|(name, _)| name == "away").expect("away").1;
        assert_eq!(away.internet, Internet::None);
        assert!(said.contains("exit somewhere is not held on this node"), "{said}");
        let named = &asked.levels.iter().find(|(name, _)| name == "named").expect("named").1;
        assert_eq!(named.services, vec![(web, vec![80, 8080])]);
        assert!(
            said.contains("default/dns has no TCP port") && said.contains("default/gone is not there"),
            "{said}"
        );

        // With no --people-networks, a level's networks are all left out: Services only.
        let none = wanted(&store, (mesh, people64), "n1", &config(&[]), vec![], &Held::new());
        assert!(none.levels.iter().all(|(_, level)| level.networks.is_empty()));
    }

    /// T-1671: a node whose store is not current asks for no device peers (the levels stay), and
    /// asks for them again once it is; a single node is always current (see `raft::current_by`).
    #[test]
    fn people_stale_store_has_no_peers() {
        let (mesh, people64) = ids();
        let mut store = Store::default();
        apply(&mut store, &level_yaml("family", "{ dns: '192.0.2.53' }"));
        apply(&mut store, &peer_yaml("phone-1", "n1", "family", 1));
        settle(&mut store);
        let ask = |current: bool| {
            wanted_now(
                current,
                &store,
                (mesh, people64),
                "n1",
                &config(&[]),
                Vec::new(),
                &Held::new(),
            )
        };
        let fresh = ask(true);
        assert_eq!(fresh.people.len(), 1);
        let stale = ask(false);
        assert!(stale.stale && !fresh.stale);
        assert!(stale.people.is_empty() && stale.internet.is_empty());
        assert_eq!(stale.levels.len(), fresh.levels.len(), "the table and the levels stay");
        assert!(stale.notes.iter().any(|note| note.contains("not current")));
        assert_eq!(ask(true).people.len(), 1, "current again: its peers again");
    }

    #[test]
    fn people_freshness() {
        use crate::raft::{CURRENT, accepts, current_by, majority_of};
        use kith_store::openraft::raft::AppendEntriesResponse;
        let now = Instant::now();
        let window = CURRENT.as_millis() as u64;
        // A single node is its own quorum: current with no signal at all.
        assert!(current_by(true, 1, Some(1), None, None, false, now));
        // A leader: a quorum acknowledged it within the window, and no more.
        assert!(current_by(false, 1, Some(1), Some(0), None, false, now));
        assert!(current_by(false, 1, Some(1), Some(window), None, false, now));
        assert!(!current_by(false, 1, Some(1), Some(window + 1), None, true, now));
        assert!(!current_by(false, 1, Some(1), None, None, true, now));
        // A follower: its leader's append within the window, and a majority heard within it.
        let heard = |secs: u64| Some(now - Duration::from_secs(secs));
        assert!(
            current_by(false, 1, Some(2), None, heard(9), true, now),
            "leader and majority"
        );
        assert!(
            !current_by(false, 1, Some(2), None, heard(9), false, now),
            "a minority with its leader"
        );
        assert!(
            !current_by(false, 1, Some(2), None, heard(11), true, now),
            "the leader's append is old"
        );
        assert!(
            !current_by(false, 1, Some(2), None, None, true, now),
            "no append from the leader"
        );
        assert!(
            !current_by(false, 1, None, Some(0), heard(0), true, now),
            "no leader known"
        );
        // A majority of 3 is 2 (this node counted); of 4, 3; of 5, 3.
        assert!(majority_of(3, 2) && !majority_of(3, 1));
        assert!(majority_of(4, 3) && !majority_of(4, 2));
        assert!(majority_of(5, 3) && !majority_of(5, 2));
        // Only an append this node takes from the leader it follows refreshes its contact: a
        // success or a log conflict from that leader. Not an error, a higher term, or another node.
        let ok = Ok(AppendEntriesResponse::Success);
        let conflict = Ok(AppendEntriesResponse::Conflict);
        assert!(accepts(&ok, Some(2), Some(2)));
        assert!(accepts(&conflict, Some(2), Some(2)));
        assert!(!accepts(&ok, Some(3), Some(2)), "from a node that is not the leader");
        assert!(!accepts(&ok, None, Some(2)), "from no one named");
        assert!(!accepts(&ok, Some(2), None), "no leader known");
        let higher = Ok(AppendEntriesResponse::HigherVote(kith_store::openraft::Vote::new(9, 3)));
        assert!(!accepts(&higher, Some(3), Some(3)));
        let failed = Err(kith_store::openraft::error::RaftError::Fatal(
            kith_store::openraft::error::Fatal::Stopped,
        ));
        assert!(!accepts(&failed, Some(2), Some(2)));
    }

    #[test]
    fn the_networks_flag() {
        assert!(network("192.168.0.0/16").is_ok() && network("fd00::/8").is_ok());
        for bad in [
            "192.168.0.0",
            "0.0.0.0/0",
            "::/0",
            "192.168.0.0/33",
            "fd00::/129",
            "x/8",
            "10.0.0.0/x",
        ] {
            assert!(network(bad).is_err(), "{bad}");
        }
        assert!(within(network("10.0.0.0/8").unwrap(), network("10.4.0.0/16").unwrap()));
        assert!(!within(network("10.4.0.0/16").unwrap(), network("10.0.0.0/8").unwrap()));
        assert!(!within(network("10.0.0.0/8").unwrap(), network("fd00::/16").unwrap()));
        assert!(within(network("fd00::/8").unwrap(), network("fd12::/32").unwrap()));
    }

    pub(crate) fn home() -> Config {
        Config {
            interface: "kith0".into(),
            networks: vec![network("192.168.4.0/22").unwrap()],
            api: 7443,
            pods: (Ipv4Addr::new(100, 88, 0, 0), 16),
            own: Some([9; 32]),
        }
    }

    /// A root part's side whose kernel takes no table, so that no test makes one.
    pub(crate) fn no_table() -> Part {
        Part {
            table: |_, _, _, _, _| Err(std::io::Error::other("no table")),
            ..Part::new(home(), 51821)
        }
    }

    /// What a serving part sends is what the store asks, and the root part makes the same of it: nothing is
    /// lost on the way, and nothing but its numbers and names is taken from it.
    #[test]
    fn people_asked_of_the_root_part_are_the_stores() {
        let mut store = Store::default();
        let spec =
            "{ services: ['default/web'], api: true, dns: '192.0.2.53', internet: true, networks: ['192.168.4.0/24'] }";
        apply(&mut store, &level_yaml("family", spec));
        apply(&mut store, &level_yaml("guests", "{ services: ['default/web'] }"));
        apply(&mut store, &service_yaml("web", "[{ port: 80 }]"));
        for (name, level, n) in [("phone", "family", 1), ("tablet", "family", 2), ("guest", "guests", 3)] {
            apply(&mut store, &peer_yaml(name, "n1", level, n));
        }
        settle(&mut store);
        let links = vec![network("10.1.0.0/16").unwrap()];
        let asked = wanted(&store, ids(), "n1", &home(), links.clone(), &Held::new());
        assert!(
            asked.people.len() == 3 && asked.internet.len() == 2 && asked.notes.is_empty(),
            "{asked:?}"
        );
        let sent = serde_json::to_vec(&Asked::of(&asked)).unwrap();
        let read: Asked = serde_json::from_slice(&sent).unwrap();
        assert_eq!(read.held_to(&home(), ids(), links).unwrap(), asked);
        // A field more is another version's, and is not read past.
        let mut more: Value = serde_json::from_slice(&sent).unwrap();
        more["people"][0]["endpoint"] = "192.0.2.1:1".into();
        assert!(serde_json::from_value::<Asked>(more).is_err());
    }

    /// Whatever the store holds, what is asked of it is taken: one entry that is wrong costs itself, and
    /// nobody else. (A store of an older kithd, or a status written by hand, may hold what no Apply takes.)
    #[test]
    fn people_one_wrong_entry_costs_nobody_else() {
        let mut store = Store::default();
        let good = "{ services: ['default/web', 'default/odd'], dns: '192.0.2.53', networks: ['192.168.4.0/24'] }";
        for name in ["family", "zero", "group", "mapped", "wide"] {
            apply(&mut store, &level_yaml(name, good));
        }
        apply(&mut store, &service_yaml("web", "[{ port: 80 }]"));
        apply(&mut store, &service_yaml("odd", "[{ port: 81 }]"));
        let levels = ["family", "zero", "group", "mapped", "wide", "family", "family"];
        for (n, level) in levels.into_iter().enumerate() {
            let n = n as u8 + 1;
            apply(&mut store, &peer_yaml(&format!("phone-{n}"), "n1", level, n));
        }
        settle(&mut store);
        // (Past the checks, which are of what is read, not of what is stored.)
        let mut write = |key: &str, field: &str, value: Value| {
            let mut whole = serde_json::to_value(&store).unwrap();
            let spec = &mut whole["resources"][key].as_array_mut().unwrap().last_mut().unwrap()["resource"]["spec"];
            assert!(spec.is_object(), "{key}");
            spec[field] = value;
            store = serde_json::from_value(whole).unwrap();
        };
        for (level, dns) in [("zero", "0.0.0.0"), ("group", "ff02::fb"), ("mapped", "::ffff:0.0.0.0")] {
            write(&format!("AccessLevel/{level}"), "dns", dns.into());
        }
        let wide = serde_json::json!(["0.0.0.0/0", "fd00::/8", "10.0.0.0/8", "x"]);
        write("AccessLevel/wide", "networks", wide);
        write("Service/default/odd", "ports", serde_json::json!([{ "port": 0 }]));
        write("RemotePeer/phone-6", "publicKey", key(0).into());
        write("RemotePeer/phone-7", "publicKey", key(9).into());
        let asked = wanted(&store, ids(), "n1", &home(), Vec::new(), &Held::new());
        assert_eq!((asked.people.len(), asked.levels.len()), (5, 5), "{:?}", asked.notes);
        for said in [
            "phone-6",
            "phone-7",
            "zero: dns",
            "group: dns",
            "mapped: dns",
            "wide: network",
        ] {
            assert!(
                asked.notes.iter().any(|note| note.contains(said)),
                "{said}: {:?}",
                asked.notes
            );
        }
        let resolvers = asked.levels.iter().filter(|(_, level)| level.resolver.is_some());
        assert_eq!(resolvers.count(), 2);
        let taken = Asked::of(&asked).held_to(&home(), ids(), Vec::new()).unwrap();
        assert_eq!((&taken.people, &taken.levels), (&asked.people, &asked.levels));
        // Of a store that is not current: nobody, and no error.
        let old = wanted_now(false, &store, ids(), "n1", &home(), Vec::new(), &Held::new());
        let taken = Asked::of(&old).held_to(&home(), ids(), Vec::new()).unwrap();
        assert!(taken.people.is_empty() && taken.stale);
    }

    #[test]
    fn people_are_given_no_range_this_node_is_in_already() {
        let six = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
        if six
            .lines()
            .any(|line| line.starts_with("00000000000000000000000000000001 "))
        {
            assert_eq!(card_in("::".parse().unwrap()).unwrap().as_deref(), Some("lo"));
        }
        assert_eq!(card_in(ids().1), Ok(None));
    }

    #[test]
    fn people_the_root_part_makes_nobody_of() {
        let (mesh, people64) = ids();
        let six = |id: u64| Ipv6Addr::from(u128::from(people64) | u128::from(id));
        let one = |offset: u16, v6: Ipv6Addr, key: u8| AskedPerson {
            level: "family".into(),
            offset,
            v6,
            key: [key; 32],
        };
        let family = || AskedLevel {
            name: "family".into(),
            networks: vec![network("192.168.4.0/24").unwrap()],
            services: vec![(kith_mesh::service_address(mesh, "default", "web"), vec![80])],
            api: false,
            resolver: None,
            internet: false,
        };
        let asked = |levels: Vec<AskedLevel>, people: Vec<AskedPerson>| {
            let stale = false;
            Asked { stale, levels, people }.held_to(&home(), (mesh, people64), Vec::new())
        };
        assert!(asked(vec![family()], vec![one(2, six(2), 1), one(3, six(3), 2)]).is_ok());
        for (why, people) in [
            ("the node's own address", vec![one(1, six(2), 1)]),
            ("the range's first", vec![one(0, six(2), 1)]),
            ("the range's last", vec![one(0xffff, six(2), 1)]),
            ("the node's own IPv6", vec![one(2, six(1), 1)]),
            (
                "the mesh's address",
                vec![one(2, kith_mesh::node_address(mesh, "n2"), 1)],
            ),
            ("no key", vec![one(2, six(2), 0)]),
            ("the node's own key", vec![one(2, six(2), 9)]),
            ("one key twice", vec![one(2, six(2), 1), one(3, six(3), 1)]),
            ("one address twice", vec![one(2, six(2), 1), one(2, six(3), 2)]),
            ("one IPv6 twice", vec![one(2, six(2), 1), one(3, six(2), 2)]),
            (
                "a level that is not there",
                vec![AskedPerson {
                    level: "other".into(),
                    ..one(2, six(2), 1)
                }],
            ),
        ] {
            assert!(asked(vec![family()], people).is_err(), "{why}");
        }
        let with = |change: &dyn Fn(&mut AskedLevel)| {
            let mut level = family();
            change(&mut level);
            asked(vec![level], Vec::new()).is_err()
        };
        assert!(!with(&|_| {}));
        for net in ["10.0.0.0/8", "192.168.0.0/16", "100.88.1.0/24", "100.89.0.0/24"] {
            assert!(with(&|level| level.networks = vec![network(net).unwrap()]), "{net}");
        }
        assert!(with(&|level| level.networks = vec![("192.168.4.0".parse().unwrap(), 0)]));
        assert!(with(&|level| level.networks = vec![(mesh.into(), 64)]));
        assert!(with(&|level| level.services[0].1.clear()), "no port is every port");
        assert!(with(&|level| level.services[0].0 = kith_mesh::node_address(mesh, "n2")));
        assert!(with(&|level| level.resolver = Some("224.0.0.1".parse().unwrap())));
        assert!(with(&|level| level.name = "a; drop".into()));
        assert!(asked(vec![family(), family()], Vec::new()).is_err(), "a level twice");
    }

    // The tests below set up kwg0 in a network namespace of their own (`KITH_E2E=1 unshare -Urn`),
    // one at a time.
    // (`people::tests::people_device` takes it too: it is in the same namespace.)
    pub(crate) static KERNEL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A namespace of its own, with nothing of the people's left in it; else the test is skipped.
    fn alone() -> Option<(std::sync::MutexGuard<'static, ()>, crate::scratch::Scratch)> {
        if std::env::var_os("KITH_E2E").is_none() {
            eprintln!("skipped: set KITH_E2E=1 under unshare -Urn");
            return None;
        }
        let alone = std::fs::read_to_string("/proc/net/dev")
            .is_ok_and(|dev| dev.lines().skip(2).all(|line| line.trim_start().starts_with("lo:")));
        if !alone {
            eprintln!("skipped: not in a network namespace of its own");
            return None;
        }
        let guard = KERNEL.lock().unwrap_or_else(|e| e.into_inner());
        kith_mesh::people::remove().unwrap();
        let state = crate::scratch::Scratch::new("kithd-levels");
        std::fs::create_dir_all(state.join("pki")).unwrap();
        Some((guard, state))
    }

    /// This namespace's kernel has no masquerade: the table is written without.
    fn tend() -> Tend {
        let mut kernel = Kernel::real();
        kernel.table = kith_mesh::people::send_without_masquerade;
        Tend::new(kernel, ids().1, "kith0".into())
    }

    /// `people::up`, as the tests have it: the table, the rules, the device, no peers.
    fn start(state: &std::path::Path) {
        let people64 = ids().1;
        crate::people::up_with(state, 51821, people64, || {
            kith_mesh::people::send_without_masquerade(people64, &[], &[], "kith0", &[])
        })
        .expect("the device comes up");
    }

    fn person(offset: u16, level: &str) -> (Person, Peer) {
        let (v4, v6) = (
            Ipv4Addr::new(100, 89, 0, offset as u8),
            Ipv6Addr::from(u128::from(ids().1) | u128::from(offset)),
        );
        let person = Person {
            level: level.into(),
            offset,
            v4: Some(v4),
            v6: Some(v6),
        };
        let peer = Peer {
            key: [offset as u8; 32],
            endpoint: None,
            allowed: vec![(IpAddr::V4(v4), 32), (IpAddr::V6(v6), 128)],
            keepalive: 0,
        };
        (person, peer)
    }

    fn level(networks: Vec<(IpAddr, u8)>, internet: Internet) -> Level {
        Level {
            networks,
            services: Vec::new(),
            api: None,
            resolver: None,
            internet,
        }
    }

    fn asks(offsets: &[u16], networks: Vec<(IpAddr, u8)>) -> Wanted {
        Wanted {
            levels: vec![("family".into(), level(networks, Internet::Home))],
            people: offsets.iter().map(|&offset| person(offset, "family")).collect(),
            internet: offsets
                .iter()
                .map(|&offset| (Ipv4Addr::new(100, 89, 0, offset as u8), 254))
                .collect(),
            ..Wanted::default()
        }
    }

    /// The root part's side whole, on a kernel: up for one cluster and no other, people on, and nobody left on
    /// the device for an asker that asks what it may not.
    #[test]
    fn people_part_holds_the_device() {
        let Some((_guard, state)) = alone() else { return };
        let mut part = Part {
            table: kith_mesh::people::send_without_masquerade,
            ..Part::new(home(), 51821)
        };
        let asked = |offsets: &[u16]| Asked::of(&asks(offsets, Vec::new()));
        assert!(part.pass(asked(&[2])).is_err(), "it is not up");
        assert!(
            part.up(&state, (ids().0, "2001:db8::".parse().unwrap()), || Ok(()))
                .is_err()
        );
        assert!(
            part.up(&state, (ids().0, ids().0), || Ok(())).is_err(),
            "the mesh's own range"
        );
        let key = part.up(&state, ids(), || Ok(())).unwrap();
        assert_eq!(part.up(&state, ids(), || Ok(())), Ok(key), "asked again it is the same");
        let other = crate::people::prefix("another cluster");
        assert!(part.up(&state, (ids().0, other), || Ok(())).is_err());
        assert_eq!(part.pass(asked(&[2, 3])), Ok(Vec::new()));
        assert_eq!((peers_on_device(), internet_rules().len()), (2, 2));
        let mut wrong = asked(&[2, 3]);
        wrong.people[1].key = key;
        let said = part.pass(wrong).unwrap();
        assert!(
            said[0].contains("refused") && peers_on_device() == 0 && internet_rules().is_empty(),
            "{said:?}"
        );
        assert_eq!(part.pass(asked(&[3])), Ok(Vec::new()));
        assert_eq!(peers_on_device(), 1);
        // Nothing asked for longer than a part that serves would leave it: nobody is on, and the next pass
        // puts back who is still let in.
        part.lapse();
        assert_eq!(peers_on_device(), 1, "it was asked a moment ago");
        part.asked = Instant::now().checked_sub(LAPSED);
        part.lapse();
        assert_eq!((peers_on_device(), internet_rules().len(), part.asked), (0, 0, None));
        assert_eq!(part.pass(asked(&[3])), Ok(Vec::new()));
        part.let_nobody("ended");
        assert_eq!((peers_on_device(), part.asked), (0, None));
        assert_eq!(
            part.up(&state, ids(), || Ok(())),
            Ok(key),
            "the next serving part asks for it again"
        );
        assert_eq!(part.pass(asked(&[3])), Ok(Vec::new()));
        assert_eq!(peers_on_device(), 1);
        crate::people::take_away();
        assert!(part.pass(asked(&[3])).is_err(), "nothing is made again once it is gone");
    }

    /// The device starts empty, but conntrack survives the previous daemon.
    #[test]
    fn people_restart_forgets_only_unwanted_connections() {
        use std::cell::RefCell;
        thread_local! {
            static DELETES: RefCell<Vec<(u32, u32)>> = const { RefCell::new(Vec::new()) };
        }
        let kernel = Kernel {
            table: |_, _, _, _, _| Ok(()),
            present: || Ok(true),
            rules: || Ok(Vec::new()),
            hold: || Ok(()),
            internet: |_, _, _| Ok(()),
            set_peers: |_| Ok(()),
            forget: |mark, mask| {
                DELETES.with_borrow_mut(|calls| calls.push((mark, 0xffff_0000 | u32::from(mask))));
                Ok(())
            },
        };
        let mut tend = Tend::new(kernel, ids().1, "kith0".into());
        let wanted = [2, 3, 42, 250];
        let ask = asks(&wanted, Vec::new());
        let stale = Wanted {
            stale: true,
            ..Wanted::default()
        };
        tend.pass(&stale);
        assert!(DELETES.take().is_empty(), "wait for the store");
        let forget = tend.kernel.forget;
        tend.kernel.forget = |_, _| failing();
        assert!(!tend.pass(&ask).is_empty());
        assert!(tend.device.is_empty(), "no peers until the retry succeeds");
        tend.kernel.forget = forget;
        assert!(tend.pass(&ask).is_empty());
        assert_eq!(tend.device.len(), wanted.len());
        let calls = DELETES.take();
        let flushed = |mark: u32| calls.iter().any(|&(value, mask)| mark & mask == value);
        assert!(flushed(0x6b79_0004), "peer removed while down");
        for offset in 0..=u16::MAX {
            assert_eq!(flushed(0x6b79_0000 | u32::from(offset)), !wanted.contains(&offset));
        }
        assert!(calls.iter().all(|&(_, mask)| mask >> 16 == 0xffff));
        assert!(!flushed(kith_mesh::exit::MARK));
        assert!(calls.len() <= 16 * wanted.len());
        assert!(tend.pass(&ask).is_empty());
        assert!(DELETES.take().is_empty(), "no sweep during ordinary passes");

        let mut empty = Tend::new(tend.kernel, ids().1, "kith0".into());
        assert!(empty.pass(&Wanted::default()).is_empty());
        assert_eq!(DELETES.take(), [(0x6b79_0000, 0xffff_0000)]);
    }

    fn peers_on_device() -> usize {
        kith_mesh::people::device_found().unwrap().expect("kwg0 is up").peers
    }

    fn sources() -> Vec<Ipv4Addr> {
        let rules = kith_mesh::exit::people_rules().unwrap();
        rules
            .into_iter()
            .filter_map(|(priority, _, from, _)| if priority == 9011 { from } else { None })
            .collect()
    }

    /// Rule 9011 as the kernel has it: (source, table).
    fn internet_rules() -> Vec<(Ipv4Addr, u32)> {
        kith_mesh::exit::people_rules()
            .unwrap()
            .into_iter()
            .filter_map(|(priority, _, from, table)| match (priority, from, table) {
                (9011, Some(from), Some(table)) => Some((from, table)),
                _ => None,
            })
            .collect()
    }

    fn failing<T>() -> io::Result<T> {
        Err(io::Error::other("refused here"))
    }

    /// The start order of docs/adr-people.md: the table with its drops, the rules that send
    /// nowhere, the device with no peers; then the level chains, the jumps and rule 9011; then the
    /// peers. A step that cannot be done leaves kwg0 without peers, and says why.
    #[test]
    fn people_order() {
        let Some((_guard, state)) = alone() else { return };
        start(&state);
        assert!(kith_mesh::people::table_present().unwrap());
        let rules = kith_mesh::exit::people_rules().unwrap();
        for six in [false, true] {
            for priority in [9010, 9012] {
                assert!(
                    rules.contains(&(priority, six, None, (priority == 9010).then_some(254))),
                    "rule {priority} (v6 {six}): {rules:?}"
                );
            }
        }
        assert_eq!(peers_on_device(), 0, "no peers behind the rules alone");

        let mut tend = tend();
        let notes = tend.pass(&asks(&[2], Vec::new()));
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(tend.steps, ["table", "rule 9011 + 100.89.0.2", "peers"]);
        assert_eq!(sources(), [Ipv4Addr::new(100, 89, 0, 2)]);
        assert_eq!(peers_on_device(), 1);
        tend.steps.clear();
        assert!(tend.pass(&asks(&[2], Vec::new())).is_empty());
        assert!(tend.steps.is_empty(), "nothing changed: {:?}", tend.steps);

        // A rule taken away by hand is put back, with no peer's connection let through without it.
        kith_mesh::exit::people_release().unwrap();
        tend.pass(&asks(&[2], Vec::new()));
        assert_eq!(tend.steps, ["rules", "rule 9011 + 100.89.0.2"]);
        assert_eq!(peers_on_device(), 1);
        tend.steps.clear();

        // A rule that cannot be written: no peers at all, the table made again, and the reason.
        let mut failed = tend;
        failed.kernel.internet = |_, _, _| failing();
        let notes = failed.pass(&asks(&[2, 3], Vec::new()));
        assert_eq!(failed.steps, ["table", "rule 9011 + 100.89.0.3", "peers emptied"]);
        assert_eq!(peers_on_device(), 0);
        assert!(
            notes
                .iter()
                .any(|note| note.contains("routing rule 9011") && note.contains("refused here")),
            "{notes:?}"
        );
        failed.steps.clear();
        failed.kernel.table = |_, _, _, _, _| failing();
        let notes = failed.pass(&asks(&[2, 3], Vec::new()));
        assert_eq!(failed.steps, ["table", "peers emptied"]);
        assert!(
            notes.iter().any(|note| note.contains("the people's table")),
            "{notes:?}"
        );
        assert_eq!(peers_on_device(), 0);

        // Mended, they come back.
        failed.kernel = Kernel::real();
        failed.kernel.table = kith_mesh::people::send_without_masquerade;
        failed.steps.clear();
        assert!(failed.pass(&asks(&[2, 3], Vec::new())).is_empty());
        // (Peer 2 left the device when it was emptied: its connections are flushed now, once.)
        assert_eq!(&failed.steps[failed.steps.len() - 2..], ["peers", "flush 0x6b790002"]);
        assert_eq!(peers_on_device(), 2);

        kith_mesh::people::remove().unwrap();
    }

    /// A peer deleted goes off the device, then its rule goes, then its connections are flushed by
    /// its mark; a level narrowed has the table written again; each on the pass after the change.
    #[test]
    fn people_removed() {
        let Some((_guard, state)) = alone() else { return };
        start(&state);
        let mut tend = tend();
        let wide = vec![network("192.168.0.0/16").unwrap()];
        assert!(tend.pass(&asks(&[2, 3], wide.clone())).is_empty());
        assert_eq!(peers_on_device(), 2);
        tend.steps.clear();

        // Nothing changed: nothing is written.
        tend.pass(&asks(&[2, 3], wide.clone()));
        assert!(tend.steps.is_empty(), "{:?}", tend.steps);

        // A level narrowed: the table written again, and the peers stay.
        let narrow = vec![network("192.168.4.0/24").unwrap()];
        tend.pass(&asks(&[2, 3], narrow.clone()));
        assert_eq!(tend.steps, ["table"]);
        assert_eq!(peers_on_device(), 2);
        tend.steps.clear();

        // A peer deleted.
        let notes = tend.pass(&asks(&[3], narrow));
        assert_eq!(
            tend.steps,
            ["off the device", "table", "rule 9011 - 100.89.0.2", "flush 0x6b790002"],
            "{notes:?}"
        );
        assert_eq!(peers_on_device(), 1);
        assert_eq!(sources(), [Ipv4Addr::new(100, 89, 0, 3)]);
        tend.steps.clear();
        tend.pass(&asks(&[3], vec![network("192.168.4.0/24").unwrap()]));
        assert!(tend.steps.is_empty(), "{:?}", tend.steps);

        // The last one, and the store with none.
        tend.pass(&asks(&[], Vec::new()));
        assert_eq!(peers_on_device(), 0);
        assert!(sources().is_empty());

        kith_mesh::people::remove().unwrap();
    }

    /// A device that will not take the peers off keeps them in the pass's memory too: nothing is
    /// flushed (they would connect again), and the next pass asks again, then flushes.
    #[test]
    fn people_removed_when_the_device_will_not_change() {
        let Some((_guard, state)) = alone() else { return };
        start(&state);
        let mut tend = tend();
        assert!(tend.pass(&asks(&[2, 3], Vec::new())).is_empty());
        tend.steps.clear();

        tend.kernel.set_peers = |_| failing();
        let notes = tend.pass(&asks(&[3], Vec::new()));
        assert_eq!(
            tend.steps,
            ["off the device", "table", "rule 9011 - 100.89.0.2", "peers"]
        );
        let said = notes.join("\n");
        assert!(
            said.contains("taking peers off") && said.contains("setting peers"),
            "{said}"
        );
        assert_eq!(peers_on_device(), 2, "still there");
        assert_eq!(tend.device.len(), 2, "and remembered as there");

        tend.kernel.set_peers = kith_mesh::people::set_peers;
        tend.steps.clear();
        assert!(tend.pass(&asks(&[3], Vec::new())).is_empty());
        assert_eq!(tend.steps, ["off the device", "flush 0x6b790002"]);
        assert_eq!(peers_on_device(), 1);
        tend.steps.clear();
        assert!(tend.pass(&asks(&[3], Vec::new())).is_empty() && tend.steps.is_empty());

        // The fail-closed emptying that fails flushes nothing either.
        tend.kernel.set_peers = |_| failing();
        tend.kernel.internet = |_, _, _| failing();
        tend.steps.clear();
        let notes = tend.pass(&asks(&[], Vec::new()));
        assert_eq!(
            tend.steps,
            ["off the device", "table", "rule 9011 - 100.89.0.3", "peers emptied"]
        );
        assert!(notes.iter().any(|note| note.contains("emptying")), "{notes:?}");
        assert_eq!(peers_on_device(), 1);
        tend.kernel = Kernel::real();
        tend.kernel.table = kith_mesh::people::send_without_masquerade;
        tend.steps.clear();
        assert!(tend.pass(&asks(&[], Vec::new())).is_empty());
        assert_eq!(
            tend.steps,
            ["off the device", "table", "rule 9011 - 100.89.0.3", "flush 0x6b790003"]
        );
        assert_eq!(peers_on_device(), 0);

        kith_mesh::people::remove().unwrap();
    }

    /// Review 2.2: a pass that could not take a peer off the device, then fails in the table or the
    /// rules and empties the device with success: every peer that was on it left, so each one's
    /// connections are owed a flush (the next pass makes it); none is forgotten.
    #[test]
    fn people_removed_when_a_failed_pass_then_empties_the_device() {
        let Some((_guard, state)) = alone() else { return };
        start(&state);
        let mut tend = tend();
        assert!(tend.pass(&asks(&[2, 3], Vec::new())).is_empty());
        tend.steps.clear();

        // The device takes no peers but the empty list; the rules cannot be made.
        tend.kernel.set_peers = |peers| {
            if peers.is_empty() {
                kith_mesh::people::set_peers(peers)
            } else {
                failing()
            }
        };
        tend.kernel.internet = |_, _, _| failing();
        let notes = tend.pass(&asks(&[3], Vec::new()));
        assert_eq!(tend.steps.first().map(String::as_str), Some("off the device"));
        assert_eq!(tend.steps.last().map(String::as_str), Some("peers emptied"));
        assert!(notes.iter().any(|note| note.contains("taking peers off")), "{notes:?}");
        assert_eq!(peers_on_device(), 0, "emptied");
        assert!(tend.device.is_empty());
        assert_eq!(tend.flush, BTreeSet::from([2, 3]), "both left the device");

        tend.kernel = Kernel::real();
        tend.kernel.table = kith_mesh::people::send_without_masquerade;
        tend.steps.clear();
        assert!(tend.pass(&asks(&[3], Vec::new())).is_empty());
        assert!(
            tend.steps
                .ends_with(&["flush 0x6b790002".into(), "flush 0x6b790003".into()]),
            "{:?}",
            tend.steps
        );
        assert!(tend.flush.is_empty());
        assert_eq!(peers_on_device(), 1);

        kith_mesh::people::remove().unwrap();
    }

    /// A start that fails takes away what an earlier start left (its peers and rules): the device is
    /// not left with last run's peers and nothing tending them.
    #[test]
    fn people_order_a_failed_start_takes_the_old_device_away() {
        let Some((_guard, state)) = alone() else { return };
        start(&state);
        let mut tend = tend();
        assert!(tend.pass(&asks(&[2], Vec::new())).is_empty());
        assert_eq!(peers_on_device(), 1);

        let people64 = ids().1;
        let failed = crate::people::up_with(&state, 51821, people64, failing);
        assert!(failed.is_err());
        assert!(kith_mesh::people::device_found().unwrap().is_none(), "no kwg0");
        assert!(!kith_mesh::people::table_present().unwrap());
        assert!(kith_mesh::exit::people_rules().unwrap().is_empty());
        assert!(!DEVICE_UP.load(Ordering::Acquire));
    }

    /// Once the device is taken away, no pass makes its table and rules again; a start allows them.
    #[test]
    fn people_order_no_pass_after_the_teardown() {
        let Some((_guard, state)) = alone() else { return };
        start(&state);
        let mut tend = tend();
        assert_eq!(tend_once(&mut tend, &asks(&[2], Vec::new())), Some(Vec::new()));
        assert_eq!(peers_on_device(), 1);

        crate::people::take_away();
        assert_eq!(tend_once(&mut tend, &asks(&[2], Vec::new())), None);
        assert!(!kith_mesh::people::table_present().unwrap(), "no table made again");
        assert!(
            kith_mesh::exit::people_rules().unwrap().is_empty(),
            "no rules made again"
        );
        assert!(kith_mesh::people::device_found().unwrap().is_none());
    }

    /// What `wanted` asks of a peer on a level that names the exit `somewhere`, by what this node
    /// holds of its Exits: the rule only while the Exit is held and lists the level; else none, and
    /// the note says why.
    #[test]
    fn people_exit_rule_wanted_only_while_the_exit_is_held() {
        let (mesh, people64) = ids();
        let mut store = Store::default();
        apply(
            &mut store,
            &level_yaml("away", "{ dns: '192.0.2.53', exit: somewhere }"),
        );
        apply(&mut store, &peer_yaml("phone-2", "n1", "away", 2));
        settle(&mut store);
        let ask = |held: &Held| wanted(&store, (mesh, people64), "n1", &config(&[]), Vec::new(), held);
        let v4 = |asked: &Wanted| asked.people.iter().find_map(|(person, _)| person.v4).expect("the peer");
        let up = |levels: &[&str]| {
            Held::from([(
                "somewhere".to_string(),
                Ok((7, levels.iter().map(|l| l.to_string()).collect())),
            )])
        };

        let asked = ask(&up(&["away"]));
        assert_eq!(
            asked.internet,
            BTreeMap::from([(v4(&asked), kith_mesh::exit::table(7))])
        );
        assert_eq!(asked.internet.values().copied().collect::<Vec<_>>(), [0x6b78_0007]);
        assert_eq!(asked.levels[0].1.internet, Internet::Exit(7), "{:?}", asked.notes);
        assert!(asked.notes.is_empty(), "{:?}", asked.notes);

        for (held, why) in [
            (up(&["family"]), "exit somewhere does not list level away"),
            (up(&[]), "exit somewhere does not list level away"),
            (Held::new(), "exit somewhere is not held on this node"),
            (
                Held::from([("elsewhere".to_string(), Ok((8, vec!["away".to_string()])))]),
                "exit somewhere is not held on this node",
            ),
            (
                Held::from([("somewhere".to_string(), Err("no DNS".to_string()))]),
                "exit somewhere: no DNS",
            ),
        ] {
            let asked = ask(&held);
            assert!(asked.internet.is_empty(), "{why}: {:?}", asked.internet);
            assert_eq!(asked.levels[0].1.internet, Internet::None);
            assert_eq!(asked.people.len(), 1, "the peer is still held, with no internet");
            let said = asked.notes.join("\n");
            assert!(said.contains(why) && said.contains("no internet"), "{why}: {said}");
        }
    }

    /// Rule 9011 to an Exit's table, made on the pass that asks for it, taken away on the next that
    /// does not, swapped with the home's by the one then the other, and put right when the table is
    /// not the wanted one (`KITH_E2E=1 unshare -Urn`; a rule may name a table that is not there).
    #[test]
    fn people_exit_rule_is_made_and_taken_away() {
        let Some((_guard, state)) = alone() else { return };
        start(&state);
        let (phone, table) = (Ipv4Addr::new(100, 89, 0, 2), kith_mesh::exit::table(7));
        let exit = |table: u32| {
            let mut asked = asks(&[2], Vec::new());
            asked.levels = vec![("family".into(), level(Vec::new(), Internet::Exit(7)))];
            asked.internet = BTreeMap::from([(phone, table)]);
            asked
        };
        let mut tend = tend();
        let notes = tend.pass(&exit(table));
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(
            tend.steps,
            ["table", "rule 9011 + 100.89.0.2 to table 0x6b780007", "peers"]
        );
        assert_eq!(internet_rules(), [(phone, table)]);
        assert_eq!(peers_on_device(), 1);
        tend.steps.clear();
        assert!(tend.pass(&exit(table)).is_empty());
        assert!(tend.steps.is_empty(), "nothing changed: {:?}", tend.steps);

        // The Exit gone: the next pass takes the rule away (the peer falls to 9012, nowhere).
        let mut gone = asks(&[2], Vec::new());
        gone.internet.clear();
        gone.levels = vec![("family".into(), level(Vec::new(), Internet::None))];
        tend.pass(&gone);
        assert_eq!(tend.steps, ["table", "rule 9011 - 100.89.0.2 to table 0x6b780007"]);
        assert!(internet_rules().is_empty(), "{:?}", internet_rules());
        tend.steps.clear();

        // The home's and an Exit's: swapped, the old rule first (never two for one peer).
        tend.pass(&asks(&[2], Vec::new()));
        assert_eq!(internet_rules(), [(phone, 254)]);
        tend.steps.clear();
        tend.pass(&exit(table));
        let steps = tend.steps.join(" | ");
        let (old, new) = (
            steps.find("rule 9011 - 100.89.0.2"),
            steps.find("rule 9011 + 100.89.0.2 to table"),
        );
        assert!(old.is_some() && new.is_some() && old < new, "{steps}");
        assert_eq!(internet_rules(), [(phone, table)]);
        tend.steps.clear();

        // A rule by hand to another table is not the wanted one: taken away, the right one made.
        kith_mesh::exit::people_internet(phone, table, false).unwrap();
        kith_mesh::exit::people_internet(phone, kith_mesh::exit::table(9), true).unwrap();
        tend.pass(&exit(table));
        assert_eq!(internet_rules(), [(phone, table)]);

        kith_mesh::people::remove().unwrap();
    }
}
