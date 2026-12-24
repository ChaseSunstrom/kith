//! What a control node may write as itself (`raft.rs` `write`, a write that names no caller):
//! its own Node's status, its units' status, the Devices, Blobs, NodeKey and Volume syncs it
//! holds. (A Cluster's `status.home` is the leader's, written locally, never through here.)
//! Default-deny: a kind that is not in [`CLASSES`] is refused, and a refusal is audited
//! by the node's name and said on the console (`refused a control node's own write`).

use crate::access_sign::Asked;
use crate::worker::{self, Worker};
use base64::Engine;
use kith_api::Resource;
use kith_api::store::Store;
use kith_store::Command;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

/// Whether a rule that a batch adds to what apply accepts runs on `store`: the store's own format
/// is at least `format` (`kith_store::format_of`). This is the one place that says what such a
/// rule is decided by. Only the log's marks raise the format, and each node reads it from its own
/// store, so every node decides an entry the same way, replays included, with no clock, file or
/// build version involved. A batch's rule is written as
/// `if decided_at(store, kith_store::GUARDED) { the new rule } else { the rule older builds keep }`.
pub fn decided_at(store: &Store, format: u32) -> bool {
    kith_store::format_of(store) >= format
}

/// Every kind kith knows, and whether a control node may write one of its own as itself. A kind
/// marked no is refused whatever it names; one marked yes is still checked field by field.
pub const CLASSES: &[(&str, bool)] = &[
    ("Cluster", false),
    ("Node", true),
    ("Namespace", false),
    ("Workload", true),
    ("NodeWorkload", true),
    ("Job", true),
    ("CronJob", false),
    ("Service", false),
    ("DNSZone", false),
    ("DNSBlockList", false),
    ("DNSRecord", false),
    ("NetworkPolicy", false),
    ("Exit", false),
    ("AccessLevel", false),
    ("RemotePeer", false),
    ("Volume", true),
    ("VolumeClaim", false),
    ("Blob", true),
    ("Backup", true),
    ("Image", true),
    ("Share", false),
    ("Secret", false),
    ("ConfigMap", false),
    ("Seat", true),
    ("Device", true),
    ("DeviceClaim", false),
    ("Package", false),
    ("Release", false),
    ("Repository", false),
    ("Source", false),
    ("OSRelease", false),
    ("UpdatePlan", false),
    ("NodeKey", true),
    ("KindDefinition", false),
    ("Role", false),
    ("RoleBinding", false),
    ("Identity", false),
    ("KubeObject", false),
];

type Fields = Map<String, Value>;

fn refused(what: impl std::fmt::Display, why: impl std::fmt::Display) -> String {
    format!("{what}: {why}: a control node writes as itself only what it holds")
}

/// Is `kind` one a control node may write as itself? Unknown kinds are not.
fn class(kind: &str) -> Result<(), String> {
    match CLASSES.iter().find(|(known, _)| *known == kind) {
        Some((_, true)) => Ok(()),
        _ => Err(refused(kind, "a control node does not write this kind as itself")),
    }
}

/// The kinds that decide who may do what (`raft::changes_access` holds a write of one alone).
pub(crate) use kith_store::ACCESS_KINDS;
/// The kinds that decide who joins the mesh and at what level, and what traffic flows.
const NETWORK_KINDS: [&str; 4] = ["AccessLevel", "RemotePeer", "NetworkPolicy", "Exit"];

/// The kinds a node never signs, for a message: the one list [`never_signed`] decides by.
pub(crate) fn never_signed_kinds() -> String {
    ACCESS_KINDS
        .iter()
        .chain(&NETWORK_KINDS)
        .copied()
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether `command` applies or deletes a kind of [`NETWORK_KINDS`].
fn reaches_network(command: &Command) -> bool {
    let network = |kind: &str| NETWORK_KINDS.iter().any(|of| of.eq_ignore_ascii_case(kind));
    match command {
        Command::Apply { resources, .. } | Command::Install { resources, .. } => {
            resources.iter().any(|resource| network(&resource.kind))
        }
        Command::Delete { key } => network(kind_of(key)),
        _ => false,
    }
}

/// What a node never signs, whatever the owner: a write that changes access or reaches the network.
pub(crate) fn never_signed(command: &Command) -> bool {
    crate::raft::changes_access(command) || reaches_network(command)
}

/// The kind of a store key (`Kind/namespace/name`, or `Kind/name`).
fn kind_of(key: &str) -> &str {
    key.split('/').next().unwrap_or(key)
}

/// A control node's own Node: any status field, its raft id only as its name gives it (the boot
/// writes that id again, and a follower forwards the write to the leader, which would otherwise
/// hold it as the node's own write), and no mesh key another node holds (as a worker's may not).
fn own_node(store: &Store, name: &str, key: &str, fields: &Fields) -> Result<(), String> {
    raft_id(name, key, fields)?;
    // Which node holds the CA ([`holds_ca`]) is what the CA node's first start wrote, as the one
    // node, leading: said again the same, never changed by a node of itself.
    if let Some(said) = fields.get("ca") {
        let held = store
            .get(key)
            .and_then(|node| node.status.as_ref())
            .map(|status| &status["ca"]);
        if held != Some(said) {
            return Err(refused(key, "which node holds the CA is not a node's own to say"));
        }
    }
    worker::mesh_key_elsewhere(store, name, key, fields)
}

/// A Node's raft id, if it says one, is the one its name gives (`kith_store::node_id`).
fn raft_id(name: &str, key: &str, fields: &Fields) -> Result<(), String> {
    let id = kith_store::node_id(name).to_string();
    match fields.get("raftId") {
        Some(said) if said.as_str() != Some(id.as_str()) => Err(refused(key, "the raft id is the one its name gives")),
        _ => Ok(()),
    }
}

/// Whether `who` holds the CA: its own Node's status says so (`ca`, which the node that makes
/// the CA writes at its start, `main.rs`). The store records which node that is.
fn holds_ca(store: &Store, who: &Worker) -> bool {
    let status = store
        .get(&format!("Node/{}", who.name))
        .and_then(|node| node.status.as_ref());
    status.is_some_and(|status| status["ca"] == true)
}

/// A Node the CA-holding control node `who` admits by its join (`cluster.rs` `join`): a new name,
/// with the spec the join gives it and no other field. Admitting a node by a signed write is
/// layer 3's (`docs/adr-taken-node.md`, "What stays open").
fn admits(store: &Store, who: &Worker, resource: &Resource) -> bool {
    let spec = resource.spec.as_object().is_some_and(|spec| {
        spec.iter().all(|(field, value)| match field.as_str() {
            "roaming" | "ingress" => value.as_bool() == Some(true),
            "trust" => value.as_str() == Some("worker"),
            _ => false,
        })
    });
    let new = store.get(&format!("Node/{}", resource.metadata.name)).is_none();
    holds_ca(store, who) && new && resource.metadata.name != who.name && spec
}

/// What `cluster.rs` `register` says of a Node the CA-holding control node `who` admits: its
/// address, its raft id, its certificate's print, its mesh key and whether it is a view. Once only:
/// a Node that has a certificate is not changed this way.
fn registers(store: &Store, who: &Worker, name: &str, key: &str, fields: &Fields) -> Result<(), String> {
    let node = store.get(key);
    let registered = node
        .and_then(|node| node.status.as_ref())
        .is_some_and(|status| status.get("certificate").is_some());
    if !holds_ca(store, who) || node.is_none() || registered {
        return Err(refused(
            key,
            "a Node is registered by its join, once, by the control node that holds the CA",
        ));
    }
    let fields_ok = fields
        .keys()
        .all(|field| ["address", "raftId", "certificate", "mesh", "view"].contains(&field.as_str()));
    if !fields_ok {
        return Err(refused(
            key,
            "a join gives a Node its address, raft id, certificate, mesh and view alone",
        ));
    }
    raft_id(name, key, fields)?;
    worker::mesh_key_elsewhere(store, name, key, fields)
}

/// What a control node says of a Service's certificate (`ingress`'s `say`, sent by a node that serves
/// ingress to the leader, which holds it to this): the `tls` status alone, of a Service that exposes
/// a host, by a node the admin gave `spec.ingress` and whose status says it serves ingress. Nothing
/// else of a Service is a control node's own to say.
fn says_tls(store: &Store, name: &str, key: &str, fields: &Fields) -> Result<(), String> {
    let node = store.get(&format!("Node/{name}"));
    let serves = node
        .and_then(|node| node.status.as_ref())
        .is_some_and(|status| status["serves"]["ingress"] == true);
    let said = node.is_some_and(|node| node.spec["ingress"] == true);
    let exposes = store
        .get(key)
        .is_some_and(|service| service.spec["expose"]["host"].is_string());
    let alone = fields.len() == 1 && fields.get("tls").is_some_and(Value::is_object);
    match serves && said && exposes && alone {
        true => Ok(()),
        false => Err(refused(
            key,
            "a Service's tls status is said by a node that serves ingress and has the admin's spec.ingress, of a Service that exposes a host",
        )),
    }
}

/// The key of the ConfigMap that holds the ACME account's thumbprint (`ingress::THUMBPRINT`).
fn thumbprint_key() -> String {
    format!("ConfigMap/{}", crate::ingress::THUMBPRINT)
}

/// A resource the control node `who` applies as its own: its own Node only where it has none
/// yet (and no spec), or a Node it admits by its join; else what a worker may apply of its own.
fn applied(store: &Store, who: &Worker, resource: &mut Resource) -> Result<(), String> {
    class(&resource.kind)?;
    if resource.kind == "Node" {
        let none = store.get(&format!("Node/{}", who.name)).is_none();
        let empty = resource.spec.as_object().is_some_and(|spec| spec.is_empty());
        let own = resource.metadata.name == who.name && none && empty;
        return match own || admits(store, who, resource) {
            true => Ok(()),
            false => Err(refused(
                "a Node",
                "a control node makes its own Node only where it has none, or admits a new one by its join",
            )),
        };
    }
    worker::apply(store, who, resource, false)
}

/// `command` as it is given to Raft for the control node `name`, which names no caller, or why not.
/// What a control node writes as itself is held to the same rules a worker's own writes are, with
/// its own Node's status open to any field (its raft id only as its name gives it), and the kinds
/// of [`CLASSES`] only.
///
/// A function of `store`, `prefix` (the mesh's), `held` (which blobs' bytes this node has: only a
/// node's own edge knows) and the entry alone, so any node decides it alike. A bare entry is also
/// held to [`bare`](crate::access_sign::bare): a bare Patch of a Node's certificate or raft id
/// is refused under `spec.signing: required`.
pub fn checked(
    store: &Store,
    prefix: Option<Ipv6Addr>,
    held: &dyn Fn(&str) -> bool,
    name: &str,
    command: Command,
) -> Result<Command, String> {
    crate::access_sign::bare(store, &command)?;
    rules(store, prefix, held, name, command)
}

/// [`checked`] for a write that reached this node's edge (`raft.rs` `write`): its store, its mesh
/// prefix and the blobs it has.
pub fn edge(shared: &crate::Shared, name: &str, command: Command) -> Result<Command, String> {
    let blobs = crate::blobs::dir(shared);
    let held = |blob: &str| blobs.join(blob).exists();
    let prefix = shared
        .cluster
        .as_ref()
        .map(|cluster| crate::mesh::prefix(&cluster.me.ca));
    let state = shared.store.lock().expect("a handler panicked holding the store");
    checked(&state.store, prefix, &held, name, command)
}

fn rules(
    store: &Store,
    prefix: Option<Ipv6Addr>,
    held: &dyn Fn(&str) -> bool,
    name: &str,
    command: Command,
) -> Result<Command, String> {
    let who = Worker { name, prefix, held };
    let mine = format!("Node/{name}");
    match command {
        Command::Register { ref node, .. } => {
            if !holds_ca(store, &who) || node.metadata.name == name {
                return Err(refused(node.key(), "only the CA node may register another Node"));
            }
            let prefix = prefix.ok_or_else(|| refused(node.key(), "the mesh prefix is unknown"))?;
            let address = kith_mesh::node_address(prefix, &node.metadata.name);
            if node
                .status
                .as_ref()
                .is_none_or(|s| s["mesh"]["address"] != address.to_string())
            {
                return Err(refused(node.key(), "the mesh address must match the Node name"));
            }
            kith_store::registration(store, node).map_err(|e| e.to_string())?;
            Ok(command)
        }
        Command::Patch { statuses } => {
            for (key, fields) in &statuses {
                if *key == mine {
                    own_node(store, name, key, fields)?;
                } else if let Some(joined) = key.strip_prefix("Node/") {
                    registers(store, &who, joined, key, fields)?;
                } else if kind_of(key) == "Service" {
                    says_tls(store, name, key, fields)?;
                } else {
                    class(kind_of(key))?;
                    worker::patch(store, &who, key, fields)?;
                }
            }
            Ok(Command::Patch { statuses })
        }
        Command::Status { statuses } => {
            for (key, said) in &statuses {
                class(kind_of(key))?;
                worker::status(store, &who, key, said.as_ref())?;
            }
            Ok(Command::Status { statuses })
        }
        Command::Report { node, statuses } if node == name => {
            let mut taken = Vec::with_capacity(statuses.len());
            for (key, said) in statuses {
                class(kind_of(&key))?;
                let said = worker::report(store, &who, &key, said)?;
                taken.push((key, said));
            }
            Ok(Command::Report { node, statuses: taken })
        }
        Command::Report { node, .. } => Err(refused(
            format!("a report in node {node}'s name"),
            "it is not this node",
        )),
        Command::Apply { mut resources, at } => {
            for resource in &mut resources {
                applied(store, &who, resource)?;
            }
            Ok(Command::Apply { resources, at })
        }
        Command::Delete { key } => {
            class(kind_of(&key))?;
            worker::delete(store, &who, &key)?;
            Ok(Command::Delete { key })
        }
        Command::Rollback { key, .. } => Err(refused(key, "a rollback is not a control node's own write")),
        Command::Import { .. } => Err(refused("a whole store", "only an admin brings one in")),
        // The store's format is the leader's to change: a mark it has made already is the barrier
        // an older follower's relayed write ends with, a no-op, and taken (this build's is an
        // empty Patch). A signed entry is the leader's to write from the request it checked:
        // never another node's own write.
        Command::Mark
        | Command::MarkSigned
        | Command::MarkChecked
        | Command::MarkTimed
        | Command::MarkGuarded
        | Command::MarkWitnessed
        | Command::MarkHooks
        | Command::MarkRegistration
        | Command::MarkDrain
        | Command::MarkFields => {
            let made = kith_store::came_in(&command);
            match kith_store::format_of(store) >= made {
                true => Ok(command),
                false => Err(refused("the store's format", "only the leader changes it")),
            }
        }
        Command::DeleteVolume { key } => Err(refused(key, "a control node does not delete a volume")),
        Command::CaCopy { .. } => Err(refused(
            "a copy of the CA's key",
            "it is made on the admin's signature alone",
        )),
        // (Only the leader installs, and its own write is signed or local: [`signed`]. That a Release goes
        // without its delete hooks is a person's word alone.)
        Command::Install { release: key, .. } => Err(refused(key, "only the leader installs a Release")),
        Command::DeleteNow { key } => Err(refused(key, "only a person passes over a Release's delete hooks")),
        Command::Signed { .. } => Err(refused("a signed change", "only the leader writes them")),
    }
}

// A control node's own write that makes something new, signed by its node key: a Volume for a
// claim that says `provision` (`sched.rs`), a Job for a CronJob (`cron.rs`) and a certificate or
// the account of ACME (`ingress.rs`). Its entry is the node's POST of its command's JSON to
// `OWN` for every node (`*`): the node's key is the one its Node's `status.certificate` is the
// print of, so no other node's key makes it.
const OWN: &str = "/v1/own";

/// Before proposal only. Never change how a signed entry already in the log is replayed.
pub(crate) fn check_issuance(store: &Store, path: &str, command: &Command, ca: &str) -> Result<(), String> {
    if path == OWN
        && let Command::Apply { resources, .. } = command
    {
        for resource in resources {
            if resource.kind == "Secret" && crate::releases::owner(resource).is_none() {
                crate::ingress::check_certificate_write(store, crate::mesh::prefix(ca), resource)?;
            }
        }
    }
    Ok(())
}

/// `command` as the control node `me` signs it for the cluster `cluster`: valid 300 s, with a
/// nonce of its own, and its key's point in the header for [`admit`] to find the Node's by.
pub fn sign(me: &crate::pki::Identity, cluster: &str, command: &Command) -> Option<Command> {
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use rustls::pki_types::{PrivatePkcs8KeyDer, pem::PemObject};
    let rng = ring::rand::SystemRandom::new();
    let der = PrivatePkcs8KeyDer::from_pem_slice(me.key.as_bytes()).ok()?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.secret_pkcs8_der(), &rng).ok()?;
    let body = serde_json::to_vec(command).ok()?;
    let mut nonce = [0; 16];
    ring::rand::SecureRandom::fill(&rng, &mut nonce).ok()?;
    {
        let (who, expires, nonce) = (
            format!("node:{}", me.name),
            kith_api::store::now() + 300,
            crate::pki::hex(&nonce),
        );
        let asked = Asked {
            method: "POST",
            path: OWN,
            body: &body,
        };
        let message = crate::access_sign::bytes(cluster, "*", &asked, &who, expires, &nonce);
        let sig = pair.sign(&rng, message.as_bytes()).ok()?;
        let base64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let (sig, key) = (base64(sig.as_ref()), base64(pair.public_key().as_ref()));
        Some(Command::Signed {
            proposed_at: None,
            header: format!("v1; who={who}; target=*; expires={expires}; nonce={nonce}; sig={sig}; key={key}"),
            method: "POST".into(),
            path: OWN.into(),
            body: base64(&body),
            command: Box::new(command.clone()),
        })
    }
}

/// May a node apply `command`, which the signed entry `header` (`who=node:NAME`, over `asked`)
/// carries, to `store`? Only where all hold: the key it names is the one Node `node`'s certificate
/// is of; its signature holds; its body is `command`; `command` is something `node` makes
/// ([`signed`]); and `node`'s nonce book takes its nonce. A function of the entry and `store`.
pub fn admit(
    store: &Store,
    cluster: &str,
    node: &str,
    leader: kith_store::NodeId,
    header: &str,
    asked: &Asked,
    command: &Command,
) -> Result<(), String> {
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    let (read, sig) = crate::access_sign::parse(header)?;
    let not = |why: &str| format!("node:{node}: {why}");
    // A header with no (or a bad) key reads as an empty point, whose print is no Node's.
    let point = read
        .key
        .and_then(|key| base64::engine::general_purpose::STANDARD.decode(key).ok());
    let point = point.unwrap_or_default();
    let print = crate::pki::key_print(&[&crate::pki::P256_SPKI[..], &point].concat());
    let status = store.get(&format!("Node/{node}")).and_then(|node| node.status.as_ref());
    if status.is_none_or(|status| status["certificate"] != print.as_str()) {
        return Err(not("its key is not its Node's"));
    }
    if crate::access::is_worker(store, node) {
        return Err(not("it is not a control node"));
    }
    let message = crate::access_sign::bytes(cluster, read.target, asked, read.who, read.expires, read.nonce);
    let holds = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point).verify(message.as_bytes(), &sig);
    // (The body parsed is this command: compared as values, not as the bytes this or another
    // build writes, where a key's order or a number's spelling may differ.)
    let value = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes).ok();
    let made = serde_json::to_vec(command).ok();
    if holds.is_err() || !value(asked.body).is_some_and(|sent| made.as_deref().and_then(value) == Some(sent)) {
        return Err(not("its signature or body is not this entry's"));
    }
    let leads = kith_store::node_id(node) == leader;
    signed(store, kith_mesh::prefix(cluster.as_bytes()), (node, leads), command)?;
    let taken = store.takes_nonce(read.who, read.expires, read.nonce);
    taken.map_err(|e| e.to_string())
}

/// What `node`, a control node, may write signed: an Apply of what [`mine`] says it makes (a
/// Volume, Job or Secret [`made`] allows; what a Release, Source or controller makes, held to its
/// owner's writer, [`owned`]; a Package a Repository sent; a Node's [`cordon`]), or a
/// Delete of what [`takes_away`] allows; else what it writes as itself bare, but for the blobs it
/// holds (a signed entry is decided by the store alone: no blob is held).
fn signed(store: &Store, prefix: Ipv6Addr, by: (&str, bool), command: &Command) -> Result<(), String> {
    // Whatever the owner it names, a node never signs a write that changes access (a Role, a
    // RoleBinding, an Identity, a KindDefinition or the Cluster): a Release's writer may be allowed
    // one, and `writer_may` asks only that, not that the Release renders it. People sign those.
    if crate::raft::changes_access(command) {
        return Err(not_made(
            "a node's own write",
            "it changes access, and only a person signs that",
        ));
    }
    // Nor one of who joins the mesh and at what level, or of what traffic flows: no Release's or
    // Source's chart needs one signed by a node that a person cannot apply (T-1084).
    if reaches_network(command) {
        return Err(not_made(
            "a node's own write",
            "it reaches the mesh or the network policy, and only a person signs that",
        ));
    }
    match command {
        Command::Apply { resources, .. } => {
            if decided_at(store, kith_store::GUARDED) {
                within_limit(store, resources)?;
            }
            let decided: Vec<_> = resources.iter().map(|r| mine(store, prefix, by, r)).collect();
            // (A thing refused here is refused whatever the rest: not left to what a node holds.)
            decided.iter().flatten().cloned().collect::<Result<(), _>>()?;
            if decided.iter().all(Option::is_some) {
                return Ok(());
            }
        }
        Command::Install {
            resources,
            release,
            record,
            ..
        } => return installs(store, by.1, (release, resources), record),
        Command::Delete { key } => {
            if let Some(decided) = takes_away(store, by.1, key) {
                return decided;
            }
            if released_lan_leaf(store, prefix, by.0, key).is_ok() {
                return Ok(());
            }
        }
        _ => {}
    }
    rules(store, Some(prefix), &|_| false, by.0, command.clone()).map(drop)
}

/// May the leader install `resources` for `release`, with the delete hooks `record` names? Each resource is
/// the Release's and held as in an Apply ([`owned`]); the record says the hooks and nothing else of the
/// status, each a Job its writer may make: what a deletion runs later was asked for here.
fn installs(
    store: &Store,
    leads: bool,
    (release, resources): (&str, &[Resource]),
    record: &Fields,
) -> Result<(), String> {
    if !leads {
        return Err(not_made(release, "only the leader installs a Release"));
    }
    within_limit(store, resources)?;
    if let Some(other) = resources.iter().find(|r| crate::releases::owner(r) != Some(release)) {
        return Err(not_made(other.key(), format!("it is not {release}'s")));
    }
    for resource in resources {
        owned(store, leads, release, resource)?;
    }
    let hooks = crate::releases::recorded_hooks(record.get("deleteJobs")).map_err(|why| not_made(release, why))?;
    if record.len() != 1 {
        return Err(not_made(
            release,
            "an install records its delete hooks and nothing else",
        ));
    }
    for hook in &hooks {
        within(store, release, hook).map_err(|why| not_made(hook.key(), why))?;
    }
    crate::releases::writer_may(store, writer_of(store, release)?, &hooks, &[])
}

/// The most resources one owner may take in one node's Apply at format 6: a render's limit as it stood
/// when format 6 was raised. Its own constant, not `sources::RESOURCES_LIMIT`: the decision of an
/// entry in the log must not move when that tuning limit does. It changes only behind a new format.
pub(crate) const GUARDED_LIMIT: usize = 2000;

/// What a node's Apply may give one owner at format 6 (called only where [`decided_at`] says so):
/// at most `GUARDED_LIMIT` resources sent, and at most twice that with the ones the store keeps for
/// the owner that this Apply does not replace. The prune of what a render no longer makes runs after
/// the Apply (`releases::carry_out`), so a render that renames everything must fit both at once.
fn within_limit(store: &Store, resources: &[Resource]) -> Result<(), String> {
    let mut sent: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for resource in resources {
        if let Some(of) = crate::releases::owner(resource) {
            sent.entry(of).or_default().insert(resource.key());
        }
    }
    // (Nothing sent has an owner: nothing to count, and the store is not read.)
    if sent.is_empty() {
        return Ok(());
    }
    let mut kept: BTreeMap<&str, usize> = BTreeMap::new();
    for held in store.list(None) {
        let Some(of) = crate::releases::owner(held) else {
            continue;
        };
        if sent.get(of).is_some_and(|names| !names.contains(&held.key())) {
            *kept.entry(of).or_default() += 1;
        }
    }
    for (of, names) in &sent {
        let (count, others) = (names.len(), kept.get(of).copied().unwrap_or(0));
        if count > GUARDED_LIMIT {
            return Err(not_made(
                of,
                format!("it sends {count} resources, and a render may make {GUARDED_LIMIT} at most"),
            ));
        }
        if count + others > 2 * GUARDED_LIMIT {
            return Err(not_made(
                of,
                format!(
                    "it sends {count} and the store keeps {others} more for it, {} in all (at most {} together): delete the old ones first",
                    count + others,
                    2 * GUARDED_LIMIT
                ),
            ));
        }
    }
    Ok(())
}

/// May `node` take away `key`, the leaf of a LAN name that no exposed Service names any more
/// (`ingress::keep_lan` takes it away)? Only the node that holds the LAN CA, and only a
/// `tls-NAME.kith.local` Secret, while no host an exposed Service names has it as its Secret.
fn released_lan_leaf(store: &Store, prefix: Ipv6Addr, node: &str, key: &str) -> Result<(), String> {
    let holder = store
        .get(&format!("Node/{node}"))
        .and_then(|node| node.status.as_ref())
        .is_some_and(|status| status["ca"] == true);
    let parts: Vec<&str> = key.split('/').collect();
    let lan_leaf = match parts[..] {
        ["Secret", _, name] => name
            .strip_prefix("tls-")
            .and_then(|host| host.strip_suffix(kith_api::kinds::LAN_SUFFIX))
            .is_some_and(kith_api::kinds::lan_label),
        _ => false,
    };
    if !holder || !lan_leaf {
        return Err(not_made(key, "only the LAN CA's holder takes away a LAN leaf"));
    }
    // (Only a certificate the LAN root issued: a Secret a user applied under a LAN name is not this node's
    // to take away, whatever its name says.)
    let issued = store
        .get(key)
        .and_then(|leaf| leaf.spec["data"]["tls.crt"].as_str())
        .is_some_and(crate::pki::lan::issued_under_lan_root);
    if !issued {
        return Err(not_made(key, "only a certificate the LAN root issued is taken away"));
    }
    let (hosts, _) = crate::ingress::exposed(store, prefix);
    match hosts.iter().any(|(host, e)| crate::ingress::tls_secret(host, e) == key) {
        true => Err(not_made(key, "a Service names that LAN name")),
        false => Ok(()),
    }
}

/// Is `resource` what the leader writes for what it is derived from, and may it? `None`: it is not
/// of these, and what a node writes as itself decides it.
fn mine(store: &Store, prefix: Ipv6Addr, by: (&str, bool), resource: &Resource) -> Option<Result<(), String>> {
    use crate::releases::{REPOSITORY, owner};
    // (What a CronJob makes is a Job of it: [`made`] holds it to the CronJob, not to a writer.)
    let of = owner(resource).filter(|of| !of.starts_with("CronJob/"));
    match (of, resource.kind.as_str()) {
        (Some(of), _) => Some(owned(store, by.1, of, resource)),
        (None, "Volume" | "Job" | "Secret") => Some(made(store, prefix, by, resource)),
        (None, "ConfigMap") if resource.key() == crate::ingress::LAN_CA => Some(made(store, prefix, by, resource)),
        (None, "ConfigMap") if resource.key() == thumbprint_key() => Some(made(store, prefix, by, resource)),
        (None, "Package") if resource.metadata.annotations.contains_key(REPOSITORY) => {
            Some(fetched(store, by.1, resource))
        }
        (None, "Node") => cordon(store, by.1, resource),
        _ => None,
    }
}

/// Is `kind` one of `names`? However it is cased: `kith_api::kind` reads a kind that way, so the
/// store may hold a `release` that is a Release.
fn is(kind: &str, names: &[&str]) -> bool {
    names.iter().any(|name| name.eq_ignore_ascii_case(kind))
}

fn not_made(key: impl std::fmt::Display, why: impl std::fmt::Display) -> String {
    format!("{key}: {why}")
}

/// The resource whose writer's rights hold what the owner `owner` makes: a Release's or a Source's
/// own, or the KindDefinition of a kind a controller makes things of ([`crate::controllers`]).
fn writer_of<'a>(store: &'a Store, owner: &str) -> Result<&'a Resource, String> {
    let owner = store.get(owner).ok_or_else(|| format!("{owner} is not there"))?;
    match owner.kind.as_str() {
        kind if is(kind, &["Release", "Source"]) => Ok(owner),
        kind => store
            .definition(kind)
            .ok_or_else(|| format!("no KindDefinition makes a {kind}")),
    }
}

/// Is `resource` what the render of its owner `of` may make? The limits the render puts on what
/// it makes (`releases::render`, `controllers::desired` and `sources`), which `writer_may`
/// does not ask (an admin's writer may do anything): what is in a namespace, in the owner's own,
/// no Release, Source or KindDefinition from a Release or a controller (a Source's own limit: no
/// Source), not the values releases are given, no status. A Source in `kith-system` makes what it
/// likes, in no namespace too. A controller's own resource may itself be owned (a chain): each
/// step is held to this, as the controller's answer is where it is proposed.
fn within(store: &Store, of: &str, resource: &Resource) -> Result<(), String> {
    if resource.status.is_some() {
        return Err("a render makes no status".into());
    }
    let owner = store.get(of).ok_or_else(|| format!("{of} is not there"))?;
    let home = owner.metadata.namespace.as_deref();
    let of_source = is(&owner.kind, &["Source"]);
    // (At format 6 the exception is for a Source a person wrote: a node's write to a Source it wrote
    // is held to the namespace rule below, as the older rule did not hold it.)
    let person_wrote = owner
        .metadata
        .annotations
        .get(crate::releases::WRITER)
        .is_some_and(|who| !who.starts_with("node "));
    if of_source && home == Some("kith-system") && (!decided_at(store, kith_store::GUARDED) || person_wrote) {
        return Ok(());
    }
    let kind = resource.kind.as_str();
    let namespaced = match kith_api::kind(kind) {
        Some(kind) => kind.namespaced,
        None => store
            .definition(kind)
            .is_some_and(|definition| definition.spec["namespaced"] != false),
    };
    if !namespaced {
        return Err(format!(
            "{of} does not get to make a {kind}: it is in no namespace, and only a Source in kith-system makes one"
        ));
    }
    let kept: &[&str] = if of_source {
        &["Source"]
    } else {
        &["Release", "Source", "KindDefinition"]
    };
    if is(kind, kept) {
        return Err(format!("{of} does not get to make a {kind}"));
    }
    if home.is_some() && resource.metadata.namespace.as_deref() != home {
        return Err(format!(
            "it is in namespace {:?}: what {of} makes stays in its own, {}",
            resource.metadata.namespace.as_deref().unwrap_or_default(),
            home.unwrap_or_default()
        ));
    }
    if !of_source && is(kind, &["ConfigMap"]) && resource.metadata.name == crate::releases::SHARED {
        return Err(format!("{of} does not get to set the values releases are given"));
    }
    Ok(())
}

/// May the leader write `resource`, which says it is made for `of` (a Release, a Source or a
/// controller's resource)? Every node checks the writer's grants at apply using this store
/// format's rules. The planner also checks for a stored kind named Unconfined. An entry may
/// never overwrite another owner's resource or one without an owner.
fn owned(store: &Store, leads: bool, of: &str, resource: &Resource) -> Result<(), String> {
    let key = resource.key();
    if !leads {
        return Err(not_made(
            key,
            "only the leader writes what a Release, a Source or a controller makes",
        ));
    }
    if store
        .get(&key)
        .is_some_and(|held| crate::releases::owner(held) != Some(of))
    {
        return Err(not_made(key, format!("it is there, and not what {of} made")));
    }
    let writer = writer_of(store, of).map_err(|why| not_made(&key, why))?;
    within(store, of, resource).map_err(|why| not_made(&key, why))?;
    // A Release, Source, Package or Repository says who wrote it and with what key, and what it renders says
    // what its owner says (`sources`): another would be written as a writer that is not its owner's.
    if is(&resource.kind, &["Release", "Source", "Package", "Repository"]) {
        use crate::releases::{KEY, WRITER};
        for note in [WRITER, KEY] {
            if resource.metadata.annotations.get(note) != writer.metadata.annotations.get(note) {
                return Err(not_made(key, format!("it is not written by who wrote {of} ({note})")));
            }
        }
    }
    crate::releases::writer_may_at_apply(store, writer, std::slice::from_ref(resource), &[])
}

/// May the leader take away `key`? What a Release, a Source or a controller made, where the writer
/// of its owner may delete it (the leftovers of an owner that is gone go too: nobody's rights are
/// left to ask); the Jobs of a CronJob, and a Volume made for a claim that is gone. `None`: none
/// of these, and what a node writes as itself decides it.
fn takes_away(store: &Store, leads: bool, key: &str) -> Option<Result<(), String>> {
    let held = store.get(key)?;
    let of = crate::releases::owner(held);
    let for_claim = held.kind == "Volume" && held.metadata.annotations.contains_key(crate::volumes::MADE_FOR_CLAIM);
    let decided: Result<(), String> = match of {
        // (The last step of a Release's deletion: its hooks are over and nothing it made is left. From
        // format 8 alone, as the next: below it a Release is removed by the Delete of whoever asked.)
        _ if held.kind == "Release"
            && decided_at(store, kith_store::HOOKS_FORMAT)
            && crate::releases::finishing(store, held) =>
        {
            Ok(())
        }
        // (What a Release being deleted made: whoever deleted the Release was asked, not its writer, who
        // may be gone. A hook's Job at any time, all else once the pre-delete hooks ended well.)
        Some(of)
            if decided_at(store, kith_store::HOOKS_FORMAT) && store.get(of).is_some_and(crate::releases::deleting) =>
        {
            let cleared = store.get(of).is_some_and(crate::releases::cleared);
            match cleared || crate::releases::is_hook_job(held) {
                true => Ok(()),
                false => Err(format!(
                    "{of} is being deleted, and its pre-delete hooks have not ended well"
                )),
            }
        }
        _ if for_claim => match store.get(&key.replacen("Volume", "VolumeClaim", 1)) {
            None => Ok(()),
            Some(_) => Err("its claim is there".into()),
        },
        Some(of) if of.starts_with("CronJob/") && held.kind == "Job" => Ok(()),
        // (An owner that is not there leaves no rights to ask; one that is and has no writer, does.
        // And only of a kind a controller makes things of: what merely carries the annotation of
        // another stays. Nobody applies one by hand, `releases::claims`: it is the reaper's to take.)
        Some(of) if store.get(of).is_none() => {
            let kind = kind_of(of);
            match is(kind, &["Release", "Source"]) || store.definition(kind).is_some() {
                true => Ok(()),
                false => Err(format!("{of} is gone, and no controller makes things of a {kind}")),
            }
        }
        Some(of) => writer_of(store, of)
            .and_then(|writer| crate::releases::writer_may_at_apply(store, writer, &[], &[key.to_string()])),
        None => return None,
    };
    Some(match (leads, decided) {
        (false, _) => Err(not_made(
            key,
            "only the leader takes away what Releases, Sources, CronJobs and claims made",
        )),
        (true, decided) => decided.map_err(|why| not_made(key, why)),
    })
}

/// May the leader write the Package `package`, which says a Repository sent it? One of a
/// Repository that is there and says what it said when it was fetched (`releases::origin`: its
/// url and key), for a Release that names that Repository and whose writer may apply Packages
/// (`releases::supplied`, as the registry asks it before it fetches): a taken leader names no
/// other, nor stores what no Release wants.
fn fetched(store: &Store, leads: bool, package: &Resource) -> Result<(), String> {
    let key = package.key();
    let said = package.metadata.annotations.get(crate::releases::REPOSITORY);
    let name = said.and_then(|said| said.split('@').next()).unwrap_or_default();
    // (The registry names a Package `NAME-VERSION`, its `spec.version` the version: the name and
    // version a Release asks of that Repository, and that its `version` fits.)
    let wanted = |release: &&Resource| {
        let asks = &release.spec["package"];
        let version = package.spec["version"].as_str().unwrap_or_default();
        asks["repo"] == name
            && asks["name"]
                .as_str()
                .is_some_and(|asked| package.metadata.name == format!("{asked}-{version}"))
            && crate::releases::fits(asks["version"].as_str(), version)
            && crate::releases::supplied(store, release).is_ok()
    };
    // (Over a Package that is there: only the same Repository's, as the registry does it. One no
    // one fetched, or another Repository's, is not for a fetch to overwrite.)
    let overwrites_another = store
        .get(&key)
        .is_some_and(|held| held.metadata.annotations.get(crate::releases::REPOSITORY) != said);
    // (The registry stamps the Repository and nothing else: a writer or a key on it is not its.)
    let stamped = [crate::releases::WRITER, crate::releases::KEY]
        .iter()
        .any(|note| package.metadata.annotations.contains_key(*note));
    match (leads, crate::releases::origin(store, name)) {
        (false, _) => Err(not_made(key, "only the leader writes what a Repository sent")),
        _ if stamped => Err(not_made(key, "a fetched Package names no writer")),
        _ if overwrites_another => Err(not_made(key, "it is there, and not what that Repository sent")),
        (_, origin) if origin.as_ref() == said && store.list(Some("Release")).any(|r| wanted(&r)) => Ok(()),
        _ => Err(not_made(
            key,
            "no Release of one who may apply Packages asks that Repository for it",
        )),
    }
}

/// May the leader write the Node `node` as an update's cordon of one that is there: its spec the
/// cordon's, put on or lifted, and nothing else of it? `None`: it is not that (a join's Node is
/// `admits`' to decide), and what a node writes as itself decides it.
fn cordon(store: &Store, leads: bool, node: &Resource) -> Option<Result<(), String>> {
    let key = node.key();
    let held = store.get(&key)?;
    let moved = |on| crate::update::cordoned_spec(&held.spec, on);
    if ![moved(true), moved(false)].contains(&Some(node.spec.clone())) {
        return None;
    }
    let mut was = held.clone();
    (was.spec, was.status, was.metadata.revision) = (node.spec.clone(), node.status.clone(), node.metadata.revision);
    Some(match (leads, was == *node) {
        (false, _) => Err(not_made(key, "only the leader writes a Node's cordon")),
        (_, false) => Err(not_made(key, "an update writes a Node's cordon and nothing else of it")),
        _ => Ok(()),
    })
}

/// May the control node `by` (its name, and whether it leads) make `resource`? Each is the work of
/// the node that does it: the leader's scheduler makes a Volume and its cron a Job; a Secret is the
/// leader's, or a node's that serves ingress (it orders its own certificates). A Volume: new, for a
/// claim that says `provision`, on a Node, and all of what `volumes::made_for` makes of them. A Job:
/// new, of a CronJob that is there, and all of what `cron::job_for` makes of it. A Secret: the
/// account of ACME, or the certificate of a host the Services expose; a node that is not the leader
/// orders only where the admin set its `spec.ingress` as well as its own status says it serves
/// ingress (the status is its own to say), and never overwrites the account.
fn made(store: &Store, prefix: Ipv6Addr, by: (&str, bool), resource: &Resource) -> Result<(), String> {
    let key = resource.key();
    let there = |key: &str| store.get(key).is_some();
    let allowed = match resource.kind.as_str() {
        "Volume" => {
            let claim = store.get(&key.replacen("Volume", "VolumeClaim", 1));
            let node = resource.spec["node"]
                .as_str()
                .filter(|node| there(&format!("Node/{node}")));
            let asked = claim.zip(node).is_some_and(|(claim, node)| {
                let system = claim.metadata.namespace.as_deref() == Some(crate::volumes::SYSTEM);
                claim.spec["provision"] == true && !system && *resource == crate::volumes::made_for(claim, node)
            });
            by.1 && !there(&key) && asked
        }
        "Job" => {
            let cron = crate::releases::owner(resource).filter(|owner| owner.starts_with("CronJob/"));
            let cron = cron.and_then(|owner| store.get(owner));
            // (A CronJob sent here stamps its Job with when it was made, `kube::MADE`: not compared.)
            let untimed = |job: &Resource| {
                let mut job = job.clone();
                job.metadata.annotations.remove(crate::kube::MADE);
                job
            };
            let same = |cron: &Resource| {
                let named = resource.metadata.name.strip_prefix(&format!("{}-", cron.metadata.name));
                let minute =
                    named.is_some_and(|minute| !minute.is_empty() && minute.bytes().all(|b| b.is_ascii_digit()));
                let job = crate::cron::job_for(cron, resource.metadata.name.clone());
                minute && untimed(&job) == untimed(resource)
            };
            by.1 && !there(&key) && cron.is_some_and(same)
        }
        // The account's thumbprint, for the workers that serve ingress: the leader's word, or a serving
        // node's where the admin gave it `spec.ingress` too, and no other data.
        "ConfigMap" if key == thumbprint_key() => {
            let node = store.get(&format!("Node/{}", by.0));
            let serves = node
                .and_then(|node| node.status.as_ref())
                .is_some_and(|status| status["serves"]["ingress"] == true);
            let said = node.is_some_and(|node| node.spec["ingress"] == true);
            let data = resource.spec.as_object().filter(|spec| spec.len() == 1);
            let data = data.and_then(|spec| spec["data"].as_object());
            let only_thumbprint = data.is_some_and(|data| data.len() == 1 && data["thumbprint"].is_string());
            only_thumbprint && resource.status.is_none() && (by.1 || (serves && said))
        }
        _ => {
            let node = store.get(&format!("Node/{}", by.0));
            let serves = node
                .and_then(|node| node.status.as_ref())
                .is_some_and(|status| status["serves"]["ingress"] == true);
            let said = node.is_some_and(|node| node.spec["ingress"] == true);
            let account = key == crate::ingress::ACCOUNT;
            let orders = by.1 || (serves && said && !(account && there(&key)));
            let (hosts, _) = crate::ingress::exposed(store, prefix);
            // The LAN CA's holder (it alone has the key) makes the certificate of each LAN name, and
            // keeps the root's own beside it, whether it leads or serves ingress or not (T-1213).
            let holder = node
                .and_then(|node| node.status.as_ref())
                .is_some_and(|status| status["ca"] == true);
            let lan = |host: &String| host.ends_with(kith_api::kinds::LAN_SUFFIX);
            let for_lan = holder
                && (key == crate::ingress::LAN_CA
                    || hosts
                        .iter()
                        .any(|(host, e)| lan(host) && crate::ingress::tls_secret(host, e) == key));
            // (The ACME orders are for hosts that are no LAN name: the leader's or an ingress node's
            // word is no more than that for a LAN host, whose certificate its holder alone makes.)
            for_lan
                || orders
                    && (account
                        || hosts
                            .iter()
                            .any(|(host, e)| !lan(host) && crate::ingress::tls_secret(host, e) == key))
        }
    };
    match allowed {
        true => Ok(()),
        false => Err(refused(key, "no claim, CronJob or exposed host asks for it")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Shared;
    use crate::cluster::Peer;
    use crate::cluster::pinned_peer::{at, node, shared_with};
    use crate::cluster::{Cluster, listen, node_router};
    use crate::pki;
    use kith_store::Command;
    use kith_store::openraft::BasicNode;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    /// [`edge`], as the tests before the store was a parameter called it.
    fn checked(shared: &Shared, name: &str, command: Command) -> Result<Command, String> {
        super::edge(shared, name, command)
    }

    /// A control node's own write raises a Blob's copies by the rule a worker's does: a Blob it
    /// made (or that an Image or Backup of its Volume lists), where an Image or a Backup of a
    /// Volume on this node asks for the copies, whichever kind made the Blob. All four pairs of
    /// maker and asker are admitted, and a count nobody asks for is not.
    #[test]
    fn a_control_node_raises_a_blobs_copies_where_an_image_or_backup_asks() {
        let source = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: a }\nspec: {}\n---\n\
            apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: there }\nspec: { node: a, path: there }\n---\n\
            apiVersion: kith.dev/v1\nkind: Backup\nmetadata: { name: theirs }\nspec: { volume: there, every: 1d }\n---\n\
            apiVersion: kith.dev/v1\nkind: Image\nmetadata: { name: packed }\nspec: { volume: there }\n";
        let fresh = || {
            let mut store = Store::default();
            for resource in Resource::from_source(source).unwrap() {
                store.apply(resource.unwrap()).unwrap();
            }
            store
        };
        let askers = [
            (
                "Image",
                "kind: Image\nmetadata: { name: packed }\nspec: { volume: there, copies: 3 }\n",
            ),
            (
                "Backup",
                "kind: Backup\nmetadata: { name: theirs }\nspec: { volume: there, every: 1d, copies: 3 }\n",
            ),
        ];
        let made_here = |name: &str, maker: &str, copies: u64| -> Resource {
            serde_json::from_value(serde_json::json!({
                "apiVersion": "kith.dev/v1", "kind": "Blob",
                "metadata": { "name": name, "namespace": "default",
                    "annotations": { crate::blobs::MADE_BY: maker, crate::worker::MADE_ON: "a" } },
                "spec": { "size": 9, "copies": copies },
            }))
            .unwrap()
        };
        let apply = |resource: Resource| Command::Apply {
            resources: vec![resource],
            at: 0,
        };
        let nothing_held = |_: &str| false;
        for (n, maker) in [crate::blobs::IMAGE, crate::blobs::BACKUP].into_iter().enumerate() {
            for (asker, source) in askers {
                let mut store = fresh();
                let name = format!("{:062x}", 0x60 + n);
                store.apply(made_here(&name, maker, 1)).unwrap();
                let asking = Resource::from_source(&format!("apiVersion: kith.dev/v1\n{source}"))
                    .unwrap()
                    .remove(0)
                    .unwrap();
                store.apply(asking).unwrap();
                let admitted = super::checked(&store, None, &nothing_held, "a", apply(made_here(&name, maker, 3)));
                assert!(
                    admitted.is_ok(),
                    "made by {maker}, asked for by {asker}: {:?}",
                    admitted.as_ref().err()
                );
                // Four is asked for by no one.
                let nobody = super::checked(&store, None, &nothing_held, "a", apply(made_here(&name, maker, 4)));
                assert!(nobody.is_err(), "four copies, asked for by no one, were admitted");
            }
        }
    }

    /// Each kind kith knows is classified once: a new kind fails here until it is.
    #[test]
    fn every_kind_is_classified() {
        for info in kith_api::KINDS {
            let said = CLASSES.iter().filter(|(kind, _)| *kind == info.kind).count();
            assert_eq!(
                said, 1,
                "{} is classified {said} times: say whether a control node writes it as itself",
                info.kind
            );
        }
        assert_eq!(
            CLASSES.len(),
            kith_api::KINDS.len(),
            "a classified kind kith does not know"
        );
    }

    /// Through the write route: a control node's own write, naming no caller, is let through for
    /// what it holds, and refused and audited by its name for what only an admin may write; a
    /// worker is still held to what it may write, and no control node's kind.
    #[tokio::test]
    async fn own_writes_let_a_control_node_write_what_it_holds_and_refuse_the_rest() {
        let ca = pki::Ca::create().unwrap();
        let (c, w, k) = (node(&ca, "own-c"), node(&ca, "own-w"), node(&ca, "own-k"));
        let shared: Arc<Shared> = shared_with("own", c.clone(), &[]).await;
        for (name, spec) in [("own-w", "{trust: worker}"), ("own-k", "{}")] {
            let text = format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{name: {name}}}\nspec: {spec}\n");
            let node = kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap();
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(node).unwrap();
            // Joined: a Node made by hand is not let in.
            let joined = serde_json::json!({ "raftId": kith_store::node_id(name).to_string() });
            store.set_status(&format!("Node/{name}"), Some(joined)).unwrap();
        }
        let volume = "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: {name: data, namespace: default}\nspec: {node: own-c, path: d}\n";
        let volume = kith_api::Resource::from_source(volume).unwrap().remove(0).unwrap();
        {
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(volume).unwrap();
            let replicas = serde_json::json!({ "replicas": ["own-k"] });
            store.set_status("Volume/default/data", Some(replicas)).unwrap();
        }
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .initialize(BTreeMap::from([(id, BasicNode::new(""))]))
            .await
            .unwrap();
        let leads = shared.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&c).unwrap()).unwrap();
        let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let client = |who: &pki::Identity| {
            let cluster = Cluster::new(who.clone(), None).unwrap();
            cluster.to(&at("own-c", &address, None)).unwrap()
        };
        let (to_w, to_k) = (client(&w), client(&k));
        let url = format!("https://{address}/v1/raft/write");
        let patch = |key: &str, fields: serde_json::Value| Command::Patch {
            statuses: vec![(key.to_string(), fields.as_object().unwrap().clone())],
        };

        // Its own Node's status, a Volume it is a replica of, and its units (none here).
        let own_id = kith_store::node_id("own-k").to_string();
        let allowed = [
            patch("Node/own-k", serde_json::json!({ "os": "x" })),
            // Its boot writes its raft id again: the id its name gives, forwarded to the leader.
            patch("Node/own-k", serde_json::json!({ "raftId": own_id })),
            // Which Services it met a connection to, and which it holds one for (T-1210).
            patch(
                "Node/own-k",
                serde_json::json!({ "seen": { "default/web": 5 }, "wake": { "default/web": 6 } }),
            ),
            patch("Volume/default/data", serde_json::json!({ "synced": { "own-k": 5 } })),
            Command::Report {
                node: "own-k".into(),
                statuses: Vec::new(),
            },
        ];
        for command in &allowed {
            let said = to_k
                .post(&url)
                .json(command)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(said.contains("Ok"), "{said}");
        }

        // What only an admin may write, and another node's Node: refused, each one audited by name.
        let refused = [
            Command::Delete {
                key: "Cluster/cluster".into(),
            },
            Command::Delete {
                key: "Secret/default/s".into(),
            },
            Command::Delete {
                key: "Deployment/default/d".into(),
            },
            patch("Node/own-w", serde_json::json!({ "os": "x" })),
            patch("Node/own-k", serde_json::json!({ "raftId": "1" })),
            // Another node's `wake`: a node cannot wake a Service for another (nor hold it awake).
            patch("Node/own-w", serde_json::json!({ "wake": { "default/web": 6 } })),
        ];
        for command in &refused {
            let said = to_k
                .post(&url)
                .json(command)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(said.contains("Err"), "{said}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let of_k = shared
            .audit
            .tail(200)
            .unwrap()
            .iter()
            .filter(|e| e["who"] == "node own-k" && e["ok"] == false)
            .count();
        assert_eq!(of_k, refused.len(), "each refusal is in the audit log by its name");

        // A worker: no Cluster, whatever it names.
        let theirs = Command::Delete {
            key: "Cluster/cluster".into(),
        };
        let said = to_w
            .post(&url)
            .json(&theirs)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(said.contains("Err"), "{said}");
    }

    /// The store's format is the leader's to change, and a signed entry the leader's to write: a
    /// Signed is never a control node's own write, and a mark only once the store has made it
    /// (the barrier an older follower's relayed write ends with; this build's is an empty Patch).
    #[tokio::test]
    async fn raft_write_refuses_a_format_or_signed_entry_as_a_control_nodes_own_write() {
        let ca = pki::Ca::create().unwrap();
        let shared: Arc<Shared> = shared_with("own-signed", node(&ca, "sign-c"), &[]).await;
        let signed = || Command::Signed {
            proposed_at: None,
            header: String::new(),
            method: "POST".into(),
            path: "/v1/apply".into(),
            body: String::new(),
            command: Box::new(Command::Patch { statuses: vec![] }),
        };
        for format in 1..=5 {
            match format {
                2 => shared.store.lock().unwrap().store.mark(),
                3 => shared.store.lock().unwrap().store.sign(),
                4 => shared.store.lock().unwrap().store.check(),
                5 => shared.store.lock().unwrap().store.record_entry_time(0),
                _ => {}
            }
            // A mark the store has made already is an older follower's barrier: taken, a no-op.
            for (made, command) in [
                (2, Command::Mark),
                (3, Command::MarkSigned),
                (4, Command::MarkChecked),
                (5, Command::MarkTimed),
            ] {
                match checked(&shared, "sign-c", command) {
                    Ok(_) => assert!(format >= made, "format {format}: format {made}'s mark taken"),
                    Err(said) => assert!(format < made && said.contains("only the leader changes it"), "{said}"),
                }
            }
            let said = checked(&shared, "sign-c", signed()).unwrap_err();
            assert!(said.contains("only the leader writes"), "{said}");
            assert!(checked(&shared, "sign-c", Command::Patch { statuses: vec![] }).is_ok());
        }
    }

    /// Another node's mesh key, said in a control node's own Node, is refused as a worker's is:
    /// two nodes that say one key are both left out of the mesh.
    #[tokio::test]
    async fn own_writes_refuse_a_mesh_key_another_node_holds() {
        let ca = pki::Ca::create().unwrap();
        let shared: Arc<Shared> = shared_with("own-mesh", node(&ca, "mesh-c"), &[]).await;
        {
            let text = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: mesh-o}\nspec: {}\n";
            let other = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(other).unwrap();
            let mesh = serde_json::json!({ "mesh": { "key": "ab".repeat(32), "port": 51820 } });
            store.set_status("Node/mesh-o", Some(mesh)).unwrap();
        }
        let own = |key: &str| Command::Patch {
            statuses: vec![(
                "Node/mesh-c".to_string(),
                serde_json::json!({ "mesh": { "key": key, "port": 51820 } })
                    .as_object()
                    .unwrap()
                    .clone(),
            )],
        };
        // (The same key in capitals, or any text that is no key, is refused too.)
        for refused in ["ab".repeat(32), "AB".repeat(32), "ab".repeat(31), "zz".repeat(32)] {
            assert!(checked(&shared, "mesh-c", own(&refused)).is_err(), "{refused}");
        }
        assert!(checked(&shared, "mesh-c", own(&"5a".repeat(32))).is_ok());
        // What it says of a rotation is small: a name of up to 64 characters, and a few keys.
        let says = |mesh: serde_json::Value| Command::Patch {
            statuses: vec![(
                "Node/mesh-c".to_string(),
                serde_json::json!({ "mesh": mesh }).as_object().unwrap().clone(),
            )],
        };
        let key = "5a".repeat(32);
        for (field, value) in [
            ("rotated", serde_json::json!("r".repeat(65))),
            ("failed", serde_json::json!("line\nbreak")),
            ("rotated", serde_json::json!(7)),
            ("takes", serde_json::json!(vec![key.clone(); 65])),
            ("takes", serde_json::json!([key.to_uppercase()])),
            ("takes", serde_json::json!("not a list")),
        ] {
            let mesh = serde_json::json!({ "key": key, "port": 51820, (field): value });
            assert!(checked(&shared, "mesh-c", says(mesh)).is_err(), "{field}");
        }
        let mesh = serde_json::json!({ "key": key, "port": 51820, "rotated": "r".repeat(64), "takes": [key] });
        assert!(checked(&shared, "mesh-c", says(mesh)).is_ok());
    }

    /// The key a node is to take next (T-1017) may be neither another node's key nor its next one:
    /// a node that says another's cannot make the others call that node by a key it does not hold.
    #[tokio::test]
    async fn own_writes_refuse_a_next_mesh_key_another_node_holds() {
        let ca = pki::Ca::create().unwrap();
        let shared: Arc<Shared> = shared_with("own-next", node(&ca, "next-c"), &[]).await;
        {
            let text = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: next-o}\nspec: {}\n";
            let other = kith_api::Resource::from_source(text).unwrap().remove(0).unwrap();
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(other).unwrap();
            let mesh =
                serde_json::json!({ "mesh": { "key": "ab".repeat(32), "next": "cd".repeat(32), "port": 51820 } });
            store.set_status("Node/next-o", Some(mesh)).unwrap();
        }
        let own = |next: &str| Command::Patch {
            statuses: vec![(
                "Node/next-c".to_string(),
                serde_json::json!({ "mesh": { "key": "43".repeat(32), "next": next, "port": 51820 } })
                    .as_object()
                    .unwrap()
                    .clone(),
            )],
        };
        // (Another node's key in capitals is that key still, to what reads it: refused too.)
        for refused in ["ab".repeat(32), "cd".repeat(32), "AB".repeat(32), "Cd".repeat(32)] {
            assert!(checked(&shared, "next-c", own(&refused)).is_err(), "{refused}");
        }
        assert!(checked(&shared, "next-c", own(&"5a".repeat(32))).is_ok());
    }

    /// The join a control node that holds the CA makes (`cluster.rs` `join` and `register`), not
    /// the leader: a new name's Node and its status pass; a Node already there is not made again
    /// or patched once registered; a node that holds no CA, and any other field, are refused.
    #[tokio::test]
    async fn own_writes_let_the_ca_node_join_a_new_node_and_not_change_a_registered_one() {
        let ca = pki::Ca::create().unwrap();
        let shared: Arc<Shared> = shared_with("own-join", node(&ca, "join-c"), &[]).await;
        let resource = |name: &str, spec: serde_json::Value| {
            let node = serde_json::json!({
                "apiVersion": kith_api::API_VERSION, "kind": "Node", "metadata": { "name": name }, "spec": spec,
            });
            serde_json::from_value::<kith_api::Resource>(node).unwrap()
        };
        let apply = |name: &str, spec: serde_json::Value| Command::Apply {
            resources: vec![resource(name, spec)],
            at: kith_api::store::now(),
        };
        let patch = |name: &str, fields: serde_json::Value| Command::Patch {
            statuses: vec![(format!("Node/{name}"), fields.as_object().unwrap().clone())],
        };
        let register = |print: &str| {
            serde_json::json!({
                "address": "10.0.0.7:7", "raftId": kith_store::node_id("join-n").to_string(), "certificate": print,
            })
        };
        {
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(resource("join-c", serde_json::json!({}))).unwrap();
            store
                .set_status("Node/join-c", Some(serde_json::json!({ "ca": true })))
                .unwrap();
            store.apply(resource("join-o", serde_json::json!({}))).unwrap();
        }

        // `join`: the Node with the spec it gives, then `register`'s Node when it is not there yet.
        assert!(
            checked(
                &shared,
                "join-c",
                apply("join-n", serde_json::json!({ "roaming": true }))
            )
            .is_ok()
        );
        assert!(checked(&shared, "join-c", apply("join-n", serde_json::json!({}))).is_ok());
        assert!(
            checked(
                &shared,
                "join-c",
                apply("join-x", serde_json::json!({ "trust": "admin" }))
            )
            .is_err()
        );
        assert!(
            checked(&shared, "join-c", apply("join-o", serde_json::json!({}))).is_err(),
            "a Node there is not made again"
        );
        // Its status, once: the address, the raft id its name gives, and the certificate's print.
        shared
            .store
            .lock()
            .unwrap()
            .store
            .apply(resource("join-n", serde_json::json!({ "roaming": true })))
            .unwrap();
        assert!(checked(&shared, "join-c", patch("join-n", register("PRINT"))).is_ok());
        assert!(checked(&shared, "join-c", patch("join-o", serde_json::json!({ "os": "x" }))).is_err());
        let other_id = serde_json::json!({ "address": "10.0.0.7:7", "raftId": "1", "certificate": "PRINT" });
        assert!(
            checked(&shared, "join-c", patch("join-n", other_id)).is_err(),
            "a raft id its name does not give"
        );
        shared
            .store
            .lock()
            .unwrap()
            .store
            .set_status("Node/join-n", Some(register("PRINT")))
            .unwrap();
        assert!(
            checked(&shared, "join-c", patch("join-n", register("OTHER"))).is_err(),
            "a registered Node is not changed this way"
        );

        // Held to the CA: a control node that holds none admits no node.
        shared
            .store
            .lock()
            .unwrap()
            .store
            .apply(resource("join-f", serde_json::json!({})))
            .unwrap();
        assert!(checked(&shared, "join-f", apply("join-m", serde_json::json!({}))).is_err());
    }

    /// A join cut off after its Node was written leaves a Node with no status. Its CA node finishes it
    /// with `register` alone: the Apply that would write the Node again stays refused (admits a new
    /// name only), and the register is the CA node's to write.
    #[tokio::test]
    async fn own_writes_let_the_ca_node_finish_a_cut_off_join_without_writing_its_node_again() {
        let ca = pki::Ca::create().unwrap();
        let shared: Arc<Shared> = shared_with("own-cut-off", node(&ca, "cut-c"), &[]).await;
        let resource = |name: &str| {
            let node = serde_json::json!({
                "apiVersion": kith_api::API_VERSION, "kind": "Node", "metadata": { "name": name }, "spec": {},
            });
            serde_json::from_value::<kith_api::Resource>(node).unwrap()
        };
        {
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(resource("cut-c")).unwrap();
            store
                .set_status("Node/cut-c", Some(serde_json::json!({ "ca": true })))
                .unwrap();
            store.apply(resource("cut-j")).unwrap();
        }
        let apply = Command::Apply {
            resources: vec![resource("cut-j")],
            at: kith_api::store::now(),
        };
        assert!(
            checked(&shared, "cut-c", apply).is_err(),
            "a Node there is not made again"
        );
        let joined = serde_json::json!({
            "address": "10.0.0.8:7", "raftId": kith_store::node_id("cut-j").to_string(), "certificate": "PRINT",
        });
        let register = Command::Patch {
            statuses: vec![("Node/cut-j".into(), joined.as_object().unwrap().clone())],
        };
        assert!(
            checked(&shared, "cut-c", register).is_ok(),
            "the register is the CA node's to write"
        );
    }

    /// Under `spec.signing: required` a cut-off join's register is the CA node's signed write, and
    /// is admitted from a node that does not lead (the leader is `b`, and `a` holds the CA). The
    /// Apply that would write the Node again is refused the same way.
    #[test]
    fn own_writes_signed_register_finishes_a_cut_off_join_from_a_follower() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        store.apply(named("Node", "j", serde_json::json!({}))).unwrap();
        let joined = serde_json::json!({
            "address": "[::1]:1", "raftId": kith_store::node_id("j").to_string(), "certificate": "00",
        });
        let register = Command::Patch {
            statuses: vec![("Node/j".into(), joined.as_object().unwrap().clone())],
        };
        let again = apply(vec![named("Node", "j", serde_json::json!({}))]);
        let leader = kith_store::node_id("b");
        let admitted = |command: &Command| {
            let entry = sign(&nodes[0], &id, command).unwrap();
            crate::access_sign::admit(&store, &id, &entry, leader)
        };
        assert_eq!(admitted(&register), Ok(()), "the CA node's register, from a follower");
        assert!(admitted(&again).is_err(), "a Node there is not made again");
    }

    /// Through the write route: a write a node passes on for an admin (`x-kith-for: local
    /// socket`, the local socket's) is checked as the admin's and not as the node's own, so an
    /// Identity, or another node's NodeKey, that a control node could not write as itself goes
    /// through when the admin asked for it (`certificate`, `claim`, the lock and duress routes).
    #[tokio::test]
    async fn own_writes_let_an_admin_write_a_node_passes_on_go_through_as_the_admin() {
        let ca = pki::Ca::create().unwrap();
        let (c, k) = (node(&ca, "fwd-c"), node(&ca, "fwd-k"));
        let shared: Arc<Shared> = shared_with("own-fwd", c.clone(), &[]).await;
        {
            let store = &mut shared.store.lock().unwrap().store;
            for (name, spec) in [("fwd-k", "{}"), ("fwd-w", "{trust: worker}")] {
                let text = format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{name: {name}}}\nspec: {spec}\n");
                store
                    .apply(kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap())
                    .unwrap();
                let joined = serde_json::json!({ "raftId": kith_store::node_id(name).to_string() });
                store.set_status(&format!("Node/{name}"), Some(joined)).unwrap();
            }
            let key = "apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata: {name: fwd-w}\nspec: {id: QUFB}\n";
            store
                .apply(kith_api::Resource::from_source(key).unwrap().remove(0).unwrap())
                .unwrap();
        }
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .initialize(BTreeMap::from([(id, BasicNode::new(""))]))
            .await
            .unwrap();
        let leads = shared.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        let listener = listen(tcp, pki::server_config(&c).unwrap()).unwrap();
        let app = node_router(shared.clone()).into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        let to_k = Cluster::new(k.clone(), None)
            .unwrap()
            .to(&at("fwd-c", &address, None))
            .unwrap();
        let url = format!("https://{address}/v1/raft/write");
        let own = |command: &Command| to_k.post(&url).json(command);
        let forwarded = |command: &Command| own(command).header(crate::access::FOR, "local socket");
        let said = |call: reqwest::RequestBuilder| async move { call.send().await.unwrap().text().await.unwrap() };

        let identity = "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: fwd-user}\nspec: {}\n";
        let identity = Command::Apply {
            resources: vec![kith_api::Resource::from_source(identity).unwrap().remove(0).unwrap()],
            at: kith_api::store::now(),
        };
        assert!(
            said(own(&identity)).await.contains("Err"),
            "a node's own Identity is refused"
        );
        assert!(
            said(forwarded(&identity)).await.contains("Ok"),
            "an admin's, passed on, is let through"
        );

        let key = "apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata: {name: fwd-w}\nspec: {id: QUFB, locked: true}\n";
        let key = Command::Apply {
            resources: vec![kith_api::Resource::from_source(key).unwrap().remove(0).unwrap()],
            at: kith_api::store::now(),
        };
        assert!(
            said(own(&key)).await.contains("Err"),
            "a node's own write of another node's NodeKey is refused"
        );
        assert!(
            said(forwarded(&key)).await.contains("Ok"),
            "an admin's lock of it, passed on, is let through"
        );

        // A node writes its own key once, with its id and its wrapped key and nothing else (worker.rs):
        // that is the node's own write, and it is accepted (T-1339).
        let mine = "apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata: {name: fwd-k}\nspec: {id: QUFB, wrapped: '00'}\n";
        let mine = Command::Apply {
            resources: vec![kith_api::Resource::from_source(mine).unwrap().remove(0).unwrap()],
            at: kith_api::store::now(),
        };
        assert!(
            said(own(&mine)).await.contains("Ok"),
            "a node's own key, written once with its id and wrapped key, is accepted"
        );
    }

    /// The holder of the house address is the leader, and its own writes never come through here
    /// (they are not forwarded): a write of a Cluster that is forwarded, status.home as the
    /// holder's own included, is a taken control node's and is refused.
    #[tokio::test]
    async fn own_writes_refuse_a_forwarded_home_status_and_every_other_write_of_a_cluster() {
        let ca = pki::Ca::create().unwrap();
        let shared: Arc<Shared> = shared_with("own-home", node(&ca, "home-c"), &[]).await;
        for (name, spec) in [("house", "{home: {address: 10.9.0.100/24}}"), ("bare", "{}")] {
            let text = format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{name: {name}}}\nspec: {spec}\n");
            let cluster = kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap();
            shared.store.lock().unwrap().store.apply(cluster).unwrap();
        }
        let patch = |key: &str, fields: serde_json::Value| Command::Patch {
            statuses: vec![(key.to_string(), fields.as_object().unwrap().clone())],
        };
        let since = "2026-11-18T10:00:00Z";
        let holder = |who: &str| serde_json::json!({ "home": { "holder": who, "since": since } });
        let refused = [
            patch("Cluster/house", holder("home-c")),
            patch("Cluster/house", holder("home-o")),
            patch("Cluster/bare", holder("home-c")),
            patch("Cluster/house", serde_json::json!({ "home": { "holder": "home-c" } })),
            patch(
                "Cluster/house",
                serde_json::json!({ "home": { "holder": "home-c", "since": 5 } }),
            ),
            patch(
                "Cluster/house",
                serde_json::json!({ "home": { "holder": "home-c", "since": since, "x": 1 } }),
            ),
            patch(
                "Cluster/house",
                serde_json::json!({ "home": holder("home-c")["home"], "signing": "open" }),
            ),
            patch("Cluster/house", serde_json::json!({ "adminKey": "x" })),
            Command::Status {
                statuses: vec![("Cluster/house".into(), Some(holder("home-c")))],
            },
            Command::Delete {
                key: "Cluster/house".into(),
            },
        ];
        for command in refused {
            assert!(checked(&shared, "home-c", command.clone()).is_err(), "{command:?}");
        }
    }

    /// Which node holds the CA is what its first start wrote (it led alone then): a control node
    /// does not say so of itself after, or it would admit nodes by a join it cannot sign.
    #[tokio::test]
    async fn own_writes_refuse_a_control_node_saying_it_holds_the_ca() {
        let ca = pki::Ca::create().unwrap();
        let shared: Arc<Shared> = shared_with("own-ca", node(&ca, "ca-c"), &[]).await;
        let node = |name: &str| {
            let node = serde_json::json!({
                "apiVersion": kith_api::API_VERSION, "kind": "Node", "metadata": { "name": name }, "spec": {},
            });
            serde_json::from_value::<kith_api::Resource>(node).unwrap()
        };
        {
            let store = &mut shared.store.lock().unwrap().store;
            store.apply(node("ca-c")).unwrap();
            store
                .set_status("Node/ca-c", Some(serde_json::json!({ "ca": true })))
                .unwrap();
            store.apply(node("ca-o")).unwrap();
        }
        let patch = |name: &str, fields: serde_json::Value| Command::Patch {
            statuses: vec![(format!("Node/{name}"), fields.as_object().unwrap().clone())],
        };
        assert!(checked(&shared, "ca-o", patch("ca-o", serde_json::json!({ "ca": true }))).is_err());
        assert!(checked(&shared, "ca-c", patch("ca-c", serde_json::json!({ "ca": false }))).is_err());
        // (The CA node's start says it again: the same, and let through.)
        assert!(checked(&shared, "ca-c", patch("ca-c", serde_json::json!({ "ca": true }))).is_ok());
    }

    fn resource(value: serde_json::Value) -> kith_api::Resource {
        serde_json::from_value(value).unwrap()
    }

    /// The LAN root and the certificate of a LAN name are the CA holder's to write, and no other
    /// node's, nor any other Secret's (T-1213).
    #[test]
    fn own_writes_let_the_ca_holder_keep_the_lan_ca_and_a_lan_names_certificate() {
        let mut store = Store::default();
        let prefix = kith_mesh::prefix(b"ca");
        let mut node = |name: &str, status: serde_json::Value| {
            store.apply(named("Node", name, serde_json::json!({}))).unwrap();
            store.set_status(&format!("Node/{name}"), Some(status)).unwrap();
        };
        node("holder", serde_json::json!({ "ca": true }));
        node("other", serde_json::json!({}));
        let service = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {name: web}\nspec:\n  \
                       selector: {app: web}\n  ports: [{port: 8080}]\n  lan: {}\n";
        store
            .apply(kith_api::Resource::from_source(service).unwrap().remove(0).unwrap())
            .unwrap();
        let secret = |name: &str| named("Secret", name, serde_json::json!({}));
        for (who, name, ok) in [
            ("holder", "tls-web.kith.local", true),
            ("other", "tls-web.kith.local", false),
            ("holder", "tls-other.kith.local", false),
            ("holder", "tls-web.example.com", false),
            ("holder", "unrelated", false),
        ] {
            let said = made(&store, prefix, (who, false), &secret(name));
            assert_eq!(said.is_ok(), ok, "{who} writing {name}: {said:?}");
        }
        // A leader, and a node that serves ingress, that is not the CA holder: `by.1` is the leader,
        // and an ingress node's own word (status and spec) is the other way in to `orders`.
        store
            .apply(named("Node", "edge", serde_json::json!({ "ingress": true })))
            .unwrap();
        store
            .set_status("Node/edge", Some(serde_json::json!({ "serves": { "ingress": true } })))
            .unwrap();
        for (who, leader) in [("other", true), ("edge", false), ("edge", true)] {
            let said = made(&store, prefix, (who, leader), &secret("tls-web.kith.local"));
            assert!(
                said.is_err(),
                "{who} (leader {leader}) writing a LAN certificate: {said:?}"
            );
        }
        let mut root = named(
            "ConfigMap",
            "mdns-ca",
            serde_json::json!({"data": {"ca.crt": "public"}}),
        );
        root.metadata.namespace = Some("kith-system".into());
        assert!(mine(&store, prefix, ("holder", false), &root).unwrap().is_ok());
        assert!(mine(&store, prefix, ("other", true), &root).unwrap().is_err());
        root.metadata.name = "unrelated".into();
        assert!(mine(&store, prefix, ("holder", false), &root).is_none());
    }

    fn named(kind: &str, name: &str, spec: serde_json::Value) -> kith_api::Resource {
        let metadata = if kind == "Node" || kind == "Cluster" {
            serde_json::json!({ "name": name })
        } else {
            serde_json::json!({ "name": name, "namespace": "default" })
        };
        resource(
            serde_json::json!({ "apiVersion": kith_api::API_VERSION, "kind": kind, "metadata": metadata, "spec": spec }),
        )
    }

    const REGISTRATIONS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kith-store/fixtures/format-9-registrations.json"
    );

    /// Generate the public requests once. The disposable private key never leaves this test.
    #[test]
    #[ignore = "writes the two signed format 9 registration requests once"]
    fn write_signed_format_nine_requests() {
        let ca = pki::Ca::create().unwrap();
        let issuer = node(&ca, "issuer");
        let id = pki::fingerprint(&ca.cert).unwrap();
        let print = pki::print_of(&issuer.cert).unwrap();
        let address = kith_mesh::node_address(crate::mesh::prefix(&ca.cert), "moving");
        let mut moving = named("Node", "moving", serde_json::json!({"roaming":true}));
        moving.status = Some(serde_json::json!({
            "address":format!("[{address}]:7000"),"raftId":kith_store::node_id("moving").to_string(),
            "certificate":"ab".repeat(32),"mesh":{"address":address,"key":"cd".repeat(32),"port":7001}
        }));
        let registration = Command::Register {
            node: Box::new(moving),
            at: 2100,
        };
        let signed = || proposed(sign(&issuer, &id, &registration));
        let attempts = [signed(), signed()];
        let out = std::fs::File::create_new(REGISTRATIONS).unwrap();
        serde_json::to_writer_pretty(out, &(id, print, attempts)).unwrap();
    }

    #[test]
    fn the_format_nine_replay_fixture_carries_the_issuers_signature_both_times() {
        let (id, print, attempts): (String, String, [Command; 2]) =
            serde_json::from_slice(&std::fs::read(REGISTRATIONS).unwrap()).unwrap();
        let mut store = Store::default();
        store.apply(named("Node", "issuer", serde_json::json!({}))).unwrap();
        store
            .set_status("Node/issuer", Some(serde_json::json!({"ca":true,"certificate":print})))
            .unwrap();
        store
            .apply(named(
                "Cluster",
                "home",
                serde_json::json!({"signing":"required","adminKey":"ab".repeat(32)}),
            ))
            .unwrap();
        kith_store::run(&mut store, Command::MarkRegistration).unwrap();
        let leader = kith_store::node_id("follower-led");
        for (index, command) in [80, 82].into_iter().zip(attempts) {
            store.entry(index);
            crate::access_sign::admit(&store, &id, &command, leader).unwrap();
            let reply = kith_store::run(&mut store, command).unwrap();
            assert!(matches!(reply, kith_store::Done::Registered { born: 80, .. }));
        }
    }

    #[test]
    fn a_follower_holding_the_ca_registers_a_roaming_node_once_after_the_mark() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let leader = kith_store::node_id("b");
        let address = kith_mesh::node_address(crate::mesh::prefix(&ca.cert), "mobile");
        let mut node = named("Node", "mobile", serde_json::json!({"roaming":true}));
        node.status = Some(
            serde_json::json!({"mesh":{"key":"ab".repeat(32),"address":address,"port":7000},
           "address":format!("[{address}]:7001"),"certificate":"cd".repeat(32),"raftId":kith_store::node_id("mobile").to_string()}),
        );
        let command = Command::Register {
            node: Box::new(node),
            at: 10,
        };
        let entry = |i: usize| proposed(sign(&nodes[i], &id, &command));
        kith_store::run(&mut store, Command::MarkHooks).unwrap();
        assert!(crate::access_sign::admit(&store, &id, &entry(0), leader).is_err());
        kith_store::run(&mut store, Command::MarkRegistration).unwrap();
        assert!(crate::access_sign::admit(&store, &id, &entry(1), leader).is_err());
        assert!(crate::access_sign::admit(&store, &id, &command, leader).is_err());
        for index in [93, 99] {
            store.entry(index);
            let signed = entry(0);
            crate::access_sign::admit(&store, &id, &signed, leader).unwrap();
            let reply = kith_store::run(&mut store, signed).unwrap();
            assert_eq!(
                reply,
                kith_store::Done::Registered {
                    key: "Node/mobile".into(),
                    born: 93
                }
            );
        }
    }

    /// A store in format 4 that says `spec.signing: required`, with the control nodes `names` of
    /// `ca`, each with the print of its key as its certificate, and `a` holding the CA.
    fn required(ca: &pki::Ca, names: &[&str]) -> (Store, Vec<pki::Identity>) {
        let mut store = Store::default();
        let spec = serde_json::json!({ "adminKey": "a".repeat(64), "signing": "required" });
        store.apply(named("Cluster", "home", spec)).unwrap();
        kith_store::run(&mut store, Command::MarkChecked).unwrap();
        let nodes: Vec<pki::Identity> = names.iter().map(|name| node(ca, name)).collect();
        for me in &nodes {
            store.apply(named("Node", &me.name, serde_json::json!({}))).unwrap();
            let status = serde_json::json!({ "certificate": pki::print_of(&me.cert).unwrap(), "ca": me.name == "a" });
            store.set_status(&format!("Node/{}", me.name), Some(status)).unwrap();
        }
        (store, nodes)
    }

    /// `entry` as the leader proposes it: with its time, which every node asks for from format 5.
    fn proposed(entry: Option<Command>) -> Command {
        let mut entry = entry.unwrap();
        if let Command::Signed { proposed_at, .. } = &mut entry {
            *proposed_at = Some(kith_api::store::now());
        }
        entry
    }

    fn apply(resources: Vec<kith_api::Resource>) -> Command {
        Command::Apply { resources, at: 0 }
    }

    /// A function of the store and the entry: the same where the store is the same, and a bare
    /// Patch of a Node's certificate or raft id is refused under `required`, in format 4 (other
    /// fields, and a store that does not require signing, are as they were).
    #[test]
    fn own_writes_checked_is_pure_and_refuses_a_bare_node_certificate_or_raft_id() {
        let ca = pki::Ca::create().unwrap();
        let (store, _) = required(&ca, &["a"]);
        let patch = |field: &str, value: &str| Command::Patch {
            statuses: vec![(
                "Node/a".into(),
                serde_json::Map::from_iter([(field.into(), value.into())]),
            )],
        };
        let id = kith_store::node_id("a").to_string();
        let decide = |store: &Store, command: Command| super::checked(store, None, &|_| false, "a", command);
        for command in [patch("certificate", "00"), patch("raftId", &id)] {
            let said = decide(&store, command.clone()).unwrap_err();
            assert!(said.contains("certificate or raft id"), "{command:?}");
            assert_eq!(
                said,
                decide(&store, command).unwrap_err(),
                "the same entry and store decide alike"
            );
        }
        assert!(decide(&store, patch("os", "x")).is_ok());
        let mut open = Store::default();
        open.apply(named("Node", "a", serde_json::json!({}))).unwrap();
        assert!(decide(&open, patch("raftId", &id)).is_ok());
    }

    #[test]
    fn the_made_annotation_key_is_the_kube_const() {
        let mut store = Store::default();
        let mut cron = named(
            "CronJob",
            "tick",
            serde_json::json!({
                "schedule": "* * * * *", "job": { "template": { "exec": [{ "name": "tick", "command": ["true"] }] } },
            }),
        );
        store.apply(cron.clone()).unwrap();
        let direct = crate::cron::job_for(&cron, "tick-1".into());
        made(&store, Ipv6Addr::LOCALHOST, ("a", true), &direct).unwrap();
        cron.metadata.annotations.insert(
            crate::kube::SENT.into(),
            serde_json::json!({
                "kind": "CronJob", "apiVersion": "batch/v1",
                "metadata": {"name": "tick", "namespace": "default"},
                "spec": {"jobTemplate": {"spec": {"template": {"spec": {"restartPolicy": "Never"}}}}}
            })
            .to_string(),
        );
        store.apply(cron.clone()).unwrap();
        let mut job = crate::cron::job_for(&cron, "tick-1".into());
        let allowed = |job: &Resource| made(&store, Ipv6Addr::LOCALHOST, ("a", true), job);
        assert!(job.metadata.annotations.contains_key(crate::kube::SENT));
        assert!(job.metadata.annotations.contains_key(crate::kube::MADE));
        allowed(&job).unwrap();
        job.metadata.annotations.insert(crate::kube::MADE.into(), "123".into());
        allowed(&job).unwrap();
        job.metadata.annotations.insert("other".into(), "123".into());
        assert_eq!(
            allowed(&job),
            Err(refused(job.key(), "no claim, CronJob or exposed host asks for it"))
        );
    }

    /// A node's Volume, Job and Secret writes, signed by its key, are applied where a claim, a
    /// CronJob or an exposed host asks for them; another node's key makes none of them its own.
    #[test]
    fn own_writes_signed_by_a_node_apply_only_as_that_node_for_what_is_asked() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let (a, b) = (&nodes[0], &nodes[1]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let claim = serde_json::json!({ "size": "1Gi", "provision": true });
        store.apply(named("VolumeClaim", "db", claim)).unwrap();
        let cron = named(
            "CronJob",
            "tick",
            serde_json::json!({
                "schedule": "* * * * *", "job": { "template": { "exec": [{ "name": "tick", "command": ["true"] }] } },
            }),
        );
        store.apply(cron.clone()).unwrap();
        let volume = |name: &str, node: &str, path: &str| {
            let claim = named(
                "VolumeClaim",
                name,
                serde_json::json!({ "size": "1Gi", "provision": true }),
            );
            let mut volume = crate::volumes::made_for(&claim, node);
            volume.spec["path"] = path.into();
            volume
        };
        let job = crate::cron::job_for(&cron, "tick-1".into());
        let mut orphan = job.clone();
        orphan.metadata.name = "other-1".into();
        orphan
            .metadata
            .annotations
            .insert(crate::releases::OWNER.into(), "CronJob/default/none".into());
        let account = resource(serde_json::json!({
            "apiVersion": kith_api::API_VERSION, "kind": "Secret",
            "metadata": { "name": "acme-account", "namespace": "kith-system" }, "spec": { "data": {} },
        }));
        let admitted =
            |store: &Store, entry: &Command| crate::access_sign::admit(store, &id, entry, kith_store::node_id("a"));
        let by = |me: &pki::Identity, command: Command| sign(me, &id, &command).unwrap();

        // What is asked: applied, signed by the leader that does the work, and once (its nonce is taken).
        for (me, command) in [
            (a, apply(vec![volume("db", "b", "data")])),
            (a, apply(vec![job.clone()])),
            (a, apply(vec![account.clone()])),
        ] {
            let entry = by(me, command);
            assert_eq!(admitted(&store, &entry), Ok(()), "{entry:?}");
            kith_store::run(&mut store, entry.clone()).unwrap();
            // (Refused as made already, whatever its nonce says.)
            assert!(admitted(&store, &entry).is_err(), "{entry:?}");
        }

        // What is not: a Volume of no claim, on no Node or somewhere on the host; a Job of no
        // CronJob or one that is there; a Secret of no host.
        let secret = |name: &str| {
            let mut secret = account.clone();
            secret.metadata.name = name.into();
            secret
        };
        for command in [
            apply(vec![volume("none", "a", "data")]),
            apply(vec![volume("db2", "nowhere", "data")]),
            apply(vec![volume("db3", "a", "/etc")]),
            apply(vec![orphan]),
            apply(vec![job]),
            apply(vec![secret("kube-system")]),
            apply(vec![secret("x"), named("Service", "web", serde_json::json!({}))]),
        ] {
            let said = admitted(&store, &by(a, command.clone()));
            assert!(said.is_err(), "{command:?}");
        }

        // Another node's key, said as node a's; a command that is not the body's; no key.
        let as_a = pki::Identity {
            name: "a".into(),
            ..b.clone()
        };
        let command = apply(vec![volume("db", "a", "data")]);
        let forged = admitted(&store, &sign(&as_a, &id, &command).unwrap());
        assert!(forged.unwrap_err().contains("its key is not its Node's"));
        let Command::Signed {
            header,
            method,
            path,
            body,
            ..
        } = by(a, command.clone())
        else {
            unreachable!()
        };
        let swapped = apply(vec![volume("db", "b", "data")]);
        let entry = Command::Signed {
            proposed_at: None,
            header: header.clone(),
            method: method.clone(),
            path: path.clone(),
            body: body.clone(),
            command: Box::new(swapped),
        };
        assert!(admitted(&store, &entry).unwrap_err().contains("signature or body"));
        let bare_key = header.split("; key=").next().unwrap().to_string();
        let entry = Command::Signed {
            proposed_at: None,
            header: bare_key,
            method,
            path,
            body,
            command: Box::new(command),
        };
        assert!(admitted(&store, &entry).unwrap_err().contains("not its Node's"));
    }

    /// A write is the work of the node that does it: the leader's scheduler makes a Volume and its
    /// cron a Job, and a Secret is the leader's or a serving node's. Another control node's key (a
    /// Node's own, so it passes the key check) makes none of them, nor does a worker's; and what the
    /// CronJob's template or the claim's size does not say is refused from the leader too.
    #[test]
    fn own_writes_signed_are_the_work_of_the_node_that_does_it() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b", "w"]);
        let (a, b, w) = (&nodes[0], &nodes[1], &nodes[2]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        store
            .apply(named("Node", "w", serde_json::json!({ "trust": "worker" })))
            .unwrap();
        let template = serde_json::json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let claim = named(
            "VolumeClaim",
            "db",
            serde_json::json!({ "size": "1Gi", "provision": true }),
        );
        let cron = named(
            "CronJob",
            "tick",
            serde_json::json!({ "schedule": "* * * * *", "job": template }),
        );
        store.apply(claim.clone()).unwrap();
        store.apply(cron.clone()).unwrap();
        let volume = |size: &str| {
            let mut volume = crate::volumes::made_for(&claim, "b");
            volume.spec["size"] = size.into();
            volume
        };
        let job = |spec: serde_json::Value| {
            let mut job = crate::cron::job_for(&cron, "tick-1".into());
            job.spec = spec;
            job
        };
        let secret = || {
            resource(serde_json::json!({
                "apiVersion": kith_api::API_VERSION, "kind": "Secret",
                "metadata": { "name": "acme-account", "namespace": "kith-system" }, "spec": { "data": {} },
            }))
        };
        let admitted = |store: &Store, me: &pki::Identity, command: Command| {
            let entry = sign(me, &id, &command).unwrap();
            crate::access_sign::admit(store, &id, &entry, kith_store::node_id("a"))
        };
        let writes = [
            apply(vec![volume("1Gi")]),
            apply(vec![job(template.clone())]),
            apply(vec![secret()]),
        ];
        for command in &writes {
            assert_eq!(admitted(&store, a, command.clone()), Ok(()), "{command:?}");
            let said = admitted(&store, b, command.clone()).unwrap_err();
            assert!(
                said.contains("asks for it"),
                "another control node: {command:?}: {said}"
            );
            let said = admitted(&store, w, command.clone()).unwrap_err();
            assert!(said.contains("not a control node"), "a worker: {command:?}: {said}");
        }
        // The leader's Job is its CronJob's template, and its Volume the claim's size.
        let other = serde_json::json!({ "template": { "exec": [{ "name": "x", "command": ["rm"] }] } });
        assert!(admitted(&store, a, apply(vec![job(other)])).is_err());
        assert!(admitted(&store, a, apply(vec![volume("9Gi")])).is_err());
        // A Secret that is there is overwritten by the leader (it renews), never by another node ...
        store.apply(secret()).unwrap();
        assert_eq!(admitted(&store, a, apply(vec![secret()])), Ok(()));
        assert!(admitted(&store, b, apply(vec![secret()])).is_err());
        // ... unless that one serves ingress, and orders its own certificates.
        let status =
            serde_json::json!({ "certificate": pki::print_of(&b.cert).unwrap(), "serves": { "ingress": true } });
        store.set_status("Node/b", Some(status)).unwrap();
        assert!(
            admitted(&store, b, apply(vec![secret()])).is_err(),
            "its own status says it: the admin did not"
        );
        store
            .apply(named("Node", "b", serde_json::json!({ "ingress": true })))
            .unwrap();
        assert!(
            admitted(&store, b, apply(vec![secret()])).is_err(),
            "the account that is there is the leader's"
        );
        assert!(admitted(&store, b, apply(vec![volume("1Gi")])).is_err());
    }

    /// Asked as each entry of the log is (`access_sign::hook`, with the id of the node that wrote
    /// the entry), the work is the leader's whoever leads: after a change of leader the new one's
    /// Volume is let in and the old one's is not. And what is there is never made again, a fresh
    /// signature or not; a Volume or Job that is more than what the leader would make is refused.
    #[test]
    fn own_writes_signed_are_asked_of_the_node_that_wrote_the_entry() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let (a, b) = (&nodes[0], &nodes[1]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let dir = crate::scratch::Scratch::new("kith-own-writes");
        let audit = std::sync::Arc::new(crate::audit::Audit::new(dir.join("audit.log")));
        let hook = crate::access_sign::hook(Some(id.clone()), audit);
        let claim = named(
            "VolumeClaim",
            "db",
            serde_json::json!({ "size": "1Gi", "provision": true, "shared": true }),
        );
        store.apply(claim.clone()).unwrap();
        let template = serde_json::json!({ "template": { "exec": [{ "name": "tick", "command": ["true"] }] } });
        let cron = named(
            "CronJob",
            "tick",
            serde_json::json!({ "schedule": "* * * * *", "job": template }),
        );
        store.apply(cron.clone()).unwrap();
        let (a_id, b_id) = (kith_store::node_id("a"), kith_store::node_id("b"));
        let volume = crate::volumes::made_for(&claim, "b");
        let job = crate::cron::job_for(&cron, "tick-1".into());
        let entry = |me: &pki::Identity, resource: &Resource| sign(me, &id, &apply(vec![resource.clone()])).unwrap();

        // Led by a: a's is let in, b's is not (b is a control node, and its key is its own).
        assert!(hook(&store, &entry(b, &volume), a_id).is_err());
        assert!(hook(&store, &entry(b, &job), a_id).is_err());
        assert!(hook(&store, &entry(a, &volume), a_id).is_ok());
        // Led by b since: the other way about.
        assert!(hook(&store, &entry(a, &volume), b_id).is_err());
        assert!(hook(&store, &entry(a, &job), b_id).is_err());
        assert!(hook(&store, &entry(b, &volume), b_id).is_ok());

        // More than the leader makes: a label, an annotation, a size or a name the claim does not say.
        let mut more = vec![volume.clone(), volume.clone(), volume.clone(), job.clone(), job.clone()];
        more[0].metadata.labels.insert("x".into(), "y".into());
        more[1].metadata.annotations.insert("x".into(), "y".into());
        more[2].spec["shared"] = false.into();
        more[3].metadata.labels.insert("x".into(), "y".into());
        more[4].metadata.name = "tick-soon".into();
        for resource in &more {
            assert!(hook(&store, &entry(a, resource), a_id).is_err(), "{resource:?}");
        }

        // What is there is not made again: its claim's or CronJob's Volume or Job, signed afresh.
        for resource in [&volume, &job] {
            kith_store::run(&mut store, apply(vec![resource.clone()])).unwrap();
            let said = hook(&store, &entry(a, resource), a_id).unwrap_err().to_string();
            assert!(said.contains("asks for it"), "{said}");
        }
    }

    /// A node that is not the leader orders its own certificates only where its own Node says it
    /// serves ingress and the admin's `spec.ingress` says so too, and the ACME account that is there
    /// is the leader's to overwrite alone.
    #[test]
    fn own_writes_signed_secrets_of_a_node_that_serves_ingress_need_the_admins_word() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let (a, b) = (&nodes[0], &nodes[1]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let account = resource(serde_json::json!({
            "apiVersion": kith_api::API_VERSION, "kind": "Secret",
            "metadata": { "name": "acme-account", "namespace": "kith-system" }, "spec": { "data": {} },
        }));
        let admitted = |store: &Store, me: &pki::Identity| {
            let entry = sign(me, &id, &apply(vec![account.clone()])).unwrap();
            crate::access_sign::admit(store, &id, &entry, kith_store::node_id("a"))
        };
        let status =
            serde_json::json!({ "certificate": pki::print_of(&b.cert).unwrap(), "serves": { "ingress": true } });
        store.set_status("Node/b", Some(status)).unwrap();
        // Its own status says it serves ingress: not enough.
        assert!(admitted(&store, b).unwrap_err().contains("asks for it"));
        // The admin says so too: the account it has none of is made.
        store
            .apply(named("Node", "b", serde_json::json!({ "ingress": true })))
            .unwrap();
        assert_eq!(admitted(&store, b), Ok(()));
        // Made: from then on the leader's to overwrite alone.
        kith_store::run(&mut store, apply(vec![account.clone()])).unwrap();
        assert!(admitted(&store, b).unwrap_err().contains("asks for it"));
        assert_eq!(admitted(&store, a), Ok(()));
    }

    /// A node-signed write never changes access, whatever owner it names (T-1084): a Release, a
    /// Source or a controller's resource is held to what its writer may, and a writer who may write
    /// a Role may not have a taken leader write one for it. Nor does a node-signed Delete take one away.
    #[test]
    fn own_writes_signed_owned_writes_never_change_access_whatever_the_owner() {
        use crate::releases::{OWNER, bob_is, bobs_note};
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let note = bobs_note(0);
        for resource in kith_api::Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: bob }\nspec: { rules: [\
             { kinds: [ConfigMap], verbs: [apply, delete], namespaces: [shop] }, \
             { kinds: [Role, RoleBinding, Identity, KindDefinition, Cluster], verbs: [apply, delete] }] }\n---\n\
             apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: { name: bob }\nspec: { role: bob, subjects: [bob] }\n",
        )
        .unwrap()
        {
            store.apply(resource.unwrap()).unwrap();
        }
        bob_is(&mut store, 0);
        for resource in kith_api::Resource::from_source(&format!(
            "apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: mine, namespace: shop, {note} }}\n\
             spec: {{ package: {{ name: maps }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Source\nmetadata: {{ name: repo, namespace: shop, {note} }}\n\
             spec: {{ git: {{ url: 'https://example.org/a.git' }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: {{ name: gameserver, {note} }}\n\
             spec: {{ group: games.example.com, version: v1, kind: GameServer, schema: {{ type: object }} }}\n"
        ))
        .unwrap()
        {
            store.apply(resource.unwrap()).unwrap();
        }
        let leader = kith_store::node_id("a");
        let admitted = |store: &Store, command: &Command| {
            let entry = sign(&nodes[0], &id, command).unwrap();
            crate::access_sign::admit(store, &id, &entry, leader)
        };
        let made = |owner: &str, kind: &str, name: &str| {
            let mut made = named(kind, name, serde_json::json!({ "data": {} }));
            made.metadata.namespace = (!["Cluster", "Role", "RoleBinding", "Identity", "KindDefinition"]
                .contains(&kind))
            .then(|| "shop".to_string());
            made.metadata.annotations.insert(OWNER.into(), owner.into());
            made
        };
        // (The same write of a ConfigMap is what the owner's writer may: the control.)
        for owner in ["Release/shop/mine", "Source/shop/repo", "GameServer/play/one"] {
            let ok = apply(vec![made(owner, "ConfigMap", "c")]);
            if owner != "GameServer/play/one" {
                assert_eq!(admitted(&store, &ok), Ok(()), "{owner}");
            }
            for kind in ["Role", "RoleBinding", "Identity", "KindDefinition", "Cluster"] {
                let access = made(owner, kind, "x");
                let said = admitted(&store, &apply(vec![access.clone()])).unwrap_err();
                assert!(said.contains("changes access"), "{owner} {kind}: {said}");
                // Mixed with what it may write, still refused: one thing refused is the entry refused.
                let mixed = apply(vec![made(owner, "ConfigMap", "c"), access.clone()]);
                assert!(admitted(&store, &mixed).is_err(), "{owner} {kind}");
                // Nor taken away, there or not (whoever owns it, or its owner is gone).
                let said = admitted(&store, &Command::Delete { key: access.key() }).unwrap_err();
                assert!(said.contains("changes access"), "{owner} {kind}: {said}");
            }
        }
    }

    /// A Package the registry fetched is of the name and version a qualifying Release asks for, and
    /// does not overwrite one that is another Repository's, or that nobody fetched (T-1084).
    #[test]
    fn own_writes_signed_fetched_package_is_the_one_a_release_asks_for_and_no_ones_else() {
        use crate::releases::{REPOSITORY, bob_is, bobs_note};
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        for resource in kith_api::Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: bob }\nspec: { rules: [\
             { kinds: [Package], verbs: [apply] }] }\n---\n\
             apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: { name: bob }\nspec: { role: bob, subjects: [bob] }\n",
        )
        .unwrap()
        {
            store.apply(resource.unwrap()).unwrap();
        }
        bob_is(&mut store, 0);
        let note = bobs_note(0);
        for resource in kith_api::Resource::from_source(&format!(
            "apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: mine, namespace: shop, {note} }}\n\
             spec: {{ package: {{ name: maps, repo: hub, version: '1.0.0' }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Repository\nmetadata: {{ name: hub }}\n\
             spec: {{ url: 'https://example.org/r' }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Repository\nmetadata: {{ name: other }}\n\
             spec: {{ url: 'https://example.org/o' }}\n"
        ))
        .unwrap()
        {
            store.apply(resource.unwrap()).unwrap();
        }
        let leader = kith_store::node_id("a");
        let admitted = |store: &Store, package: &kith_api::Resource| {
            let entry = sign(&nodes[0], &id, &apply(vec![package.clone()])).unwrap();
            crate::access_sign::admit(store, &id, &entry, leader)
        };
        let origin = crate::releases::origin(&store, "hub").unwrap();
        let package = |name: &str, version: &str, origin: &str| {
            let mut package = named("Package", name, serde_json::json!({ "version": version, "files": {} }));
            package.metadata.namespace = None;
            package.metadata.annotations.insert(REPOSITORY.into(), origin.into());
            package
        };
        // The control: what the Release asks of the Repository it names.
        assert_eq!(admitted(&store, &package("maps-1.0.0", "1.0.0", &origin)), Ok(()));
        // The registry names no writer on what it fetches: one that does is not its.
        let mut written = package("maps-1.0.0", "1.0.0", &origin);
        written
            .metadata
            .annotations
            .insert(crate::releases::WRITER.into(), "local socket".into());
        let said = admitted(&store, &written).unwrap_err();
        assert!(said.contains("names no writer"), "{said}");
        // Another name, or a version the Release does not ask for, is nothing it wants.
        for (name, version) in [
            ("other-1.0.0", "1.0.0"),
            ("maps-2.0.0", "2.0.0"),
            ("maps-1.0.0", "9.9.9"),
        ] {
            let said = admitted(&store, &package(name, version, &origin)).unwrap_err();
            assert!(said.contains("asks that Repository"), "{name} {version}: {said}");
        }
        // Over a Package that is there: its own Repository's, again, is the registry's re-fetch;
        // nobody's, or another Repository's, is not its to overwrite.
        let mut held = package("maps-1.0.0", "1.0.0", &origin);
        store.apply(held.clone()).unwrap();
        assert_eq!(admitted(&store, &package("maps-1.0.0", "1.0.0", &origin)), Ok(()));
        // The same name before the `@`, another print after it (the Repository's url or key was
        // not what it is now): not the same fetch, so not its to overwrite either.
        held.metadata.annotations.insert(REPOSITORY.into(), "hub@old".into());
        store.apply(held.clone()).unwrap();
        let said = admitted(&store, &package("maps-1.0.0", "1.0.0", &origin)).unwrap_err();
        assert!(said.contains("not what"), "{said}");
        held.metadata.annotations.insert(REPOSITORY.into(), "other@old".into());
        store.apply(held.clone()).unwrap();
        let said = admitted(&store, &package("maps-1.0.0", "1.0.0", &origin)).unwrap_err();
        assert!(said.contains("not what"), "{said}");
        held.metadata.annotations.remove(REPOSITORY);
        store.apply(held).unwrap();
        let said = admitted(&store, &package("maps-1.0.0", "1.0.0", &origin)).unwrap_err();
        assert!(said.contains("not what"), "{said}");
    }

    /// A node-signed Delete of what names an owner that is not there takes it away only where a
    /// controller could have left it: an owner of a kind a Release, a Source or a KindDefinition
    /// makes things of. A resource that merely carries the annotation of anything else stays (T-1084).
    #[test]
    fn own_writes_signed_deletes_of_a_missing_owners_leftovers_are_a_controllers_kinds_only() {
        use crate::releases::OWNER;
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        for resource in kith_api::Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: { name: gameserver }\n\
             spec: { group: games.example.com, version: v1, kind: GameServer, schema: { type: object } }\n",
        )
        .unwrap()
        {
            store.apply(resource.unwrap()).unwrap();
        }
        let leader = kith_store::node_id("a");
        let mut deleted = |owner: &str| {
            let mut held = named("ConfigMap", "c", serde_json::json!({ "data": {} }));
            held.metadata.annotations.insert(OWNER.into(), owner.into());
            store.apply(held.clone()).unwrap();
            let entry = sign(&nodes[0], &id, &Command::Delete { key: held.key() }).unwrap();
            let said = crate::access_sign::admit(&store, &id, &entry, leader);
            store.delete(&held.key()).unwrap();
            said
        };
        for owner in ["Release/shop/gone", "Source/shop/gone", "GameServer/play/gone"] {
            assert_eq!(deleted(owner), Ok(()), "{owner}");
        }
        for owner in [
            "ConfigMap/default/gone",
            "Workload/default/web",
            "Node/gone",
            "Secret/kith-system/acme-account",
        ] {
            assert!(deleted(owner).is_err(), "{owner}");
        }
    }

    /// The leader's Delete of a Release that is marked `deleting` is signed and taken once its hooks
    /// finished (`hooksFinished`) and nothing it made is left. Before that, and while anything of it
    /// is there, the same Delete is refused.
    #[test]
    fn own_writes_signed_deletes_of_a_finished_release_are_the_leaders() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let leader = kith_store::node_id("a");
        let key = "Release/shop/mine";
        let text = "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: mine, namespace: shop }\nspec: { package: { name: maps } }\n";
        store
            .apply(kith_api::Resource::from_source(text).unwrap().remove(0).unwrap())
            .unwrap();
        let delete = |store: &kith_api::store::Store| {
            let entry = proposed(sign(&nodes[0], &id, &Command::Delete { key: key.into() }));
            crate::access_sign::admit(store, &id, &entry, leader)
        };
        let status = |store: &mut kith_api::store::Store, fields: serde_json::Value| {
            store.set_status(key, Some(fields)).unwrap();
        };
        assert!(delete(&store).is_err(), "not marked: refused, as a Release always was");
        status(&mut store, serde_json::json!({ "deleting": true }));
        assert!(delete(&store).is_err(), "marked, its hooks not finished: refused");
        status(
            &mut store,
            serde_json::json!({ "deleting": true, "hooksFinished": true }),
        );
        let owned = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: c, namespace: shop, annotations: { 'kith.dev/owned-by': 'Release/shop/mine' } }\nspec: { data: {} }\n";
        store
            .apply(kith_api::Resource::from_source(owned).unwrap().remove(0).unwrap())
            .unwrap();
        assert!(
            delete(&store).is_err(),
            "finished, but what it made is still there: refused"
        );
        store.delete("ConfigMap/shop/c").unwrap();
        // Below the format that decides it, the leader's Delete is refused as it always was.
        assert!(delete(&store).is_err(), "below the format that accepts it");
        kith_store::run(&mut store, Command::MarkHooks).unwrap();
        assert_eq!(delete(&store), Ok(()));
    }

    /// What a Release being deleted made is the leader's to take away at format 8, though nobody is left
    /// whose right it is: a hook's Job at any time, all else only once its pre-delete hooks ended well.
    #[test]
    fn own_writes_signed_deletes_of_what_a_deleted_release_made_wait_for_its_hooks() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let release = "Release/shop/mine";
        let text = "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: mine, namespace: shop }\nspec: { package: { name: maps } }\n";
        store
            .apply(kith_api::Resource::from_source(text).unwrap().remove(0).unwrap())
            .unwrap();
        let made = |kind: &str, note: serde_json::Value, spec: serde_json::Value| {
            let mut notes = serde_json::json!({ "kith.dev/owned-by": release });
            notes.as_object_mut().unwrap().extend(note.as_object().unwrap().clone());
            resource(serde_json::json!({
                "apiVersion": kith_api::API_VERSION, "kind": kind,
                "metadata": { "name": "x", "namespace": "shop", "annotations": notes }, "spec": spec,
            }))
        };
        let exec = serde_json::json!({ "template": { "exec": [{ "name": "a", "command": ["true"] }] } });
        let hook = made("Job", serde_json::json!({ "kith.dev/hook": "pre-delete" }), exec);
        let data = made("ConfigMap", serde_json::json!({}), serde_json::json!({ "data": {} }));
        store.apply_all(vec![hook.clone(), data.clone()]).unwrap();
        let takes = |store: &Store, by: usize, key: String| {
            let entry = proposed(sign(&nodes[by], &id, &Command::Delete { key }));
            crate::access_sign::admit(store, &id, &entry, kith_store::node_id("a"))
        };
        let status =
            |done: serde_json::Value| serde_json::json!({ "deleting": true, "deleteJobs": [hook], "hooksDone": done });
        store
            .set_status(release, Some(status(serde_json::json!([hook.key()]))))
            .unwrap();
        assert!(
            takes(&store, 0, data.key()).is_err(),
            "below format 8 its writer is asked, and there is none"
        );
        kith_store::run(&mut store, Command::MarkHooks).unwrap();
        assert_eq!(takes(&store, 0, data.key()), Ok(()));
        assert!(takes(&store, 1, data.key()).is_err(), "only the leader");
        for (row, status) in [
            ("not ended", status(serde_json::json!([]))),
            (
                "no record",
                serde_json::json!({ "deleting": true, "hooksDone": [hook.key()] }),
            ),
        ] {
            store.set_status(release, Some(status)).unwrap();
            let why = takes(&store, 0, data.key()).unwrap_err();
            assert!(why.contains("pre-delete hooks have not ended well"), "{row}: {why}");
            assert_eq!(takes(&store, 0, hook.key()), Ok(()), "{row}");
        }
    }

    /// A node's signed report is decided at apply by the same list of fields as a bare one at the edge: the
    /// run of a delete hook is a field of format 8, and below it refused, as the build before refuses it.
    /// (Members that took it apart would keep two stores.)
    #[test]
    fn own_writes_signed_a_report_names_a_hooks_run_from_format_8_alone() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let exec = serde_json::json!({ "template": { "exec": [{ "name": "a", "command": ["true"] }] } });
        store.apply(named("Job", "once", exec)).unwrap();
        let takes = |store: &Store, said: serde_json::Value| {
            let command = Command::Report {
                node: "a".into(),
                statuses: vec![("Job/default/once".into(), Some(said))],
            };
            let entry = proposed(sign(&nodes[0], &id, &command));
            crate::access_sign::admit(store, &id, &entry, kith_store::node_id("a"))
        };
        let plain = || serde_json::json!({ "state": "running", "containers": [] });
        let of_run = || serde_json::json!({ "state": "running", "containers": [], "hookRun": "9-1" });
        for mark in [
            Command::MarkChecked,
            Command::MarkTimed,
            Command::MarkGuarded,
            Command::MarkWitnessed,
        ] {
            kith_store::run(&mut store, mark).unwrap();
            let format = kith_store::format_of(&store);
            assert_eq!(takes(&store, plain()), Ok(()), "format {format}");
            assert!(takes(&store, of_run()).is_err(), "format {format}");
        }
        kith_store::run(&mut store, Command::MarkHooks).unwrap();
        assert_eq!(takes(&store, of_run()), Ok(()));
    }

    /// An Install is the leader's, of what the Release's writer may make, with the delete hooks of it and
    /// nothing else of its status; a node never says that a Release goes without its hooks.
    #[test]
    fn own_writes_signed_an_install_is_held_to_its_release_and_its_writer() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        kith_store::run(&mut store, Command::MarkHooks).unwrap();
        let id = pki::fingerprint(&ca.cert).unwrap();
        let access = "apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: shop }\n\
                      spec: { rules: [{ kinds: [ConfigMap], verbs: [apply, delete], namespaces: [shop] }] }\n---\n\
                      apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: { name: bob-shop }\nspec: { role: shop, subjects: [bob] }\n";
        for made in kith_api::Resource::from_source(access).unwrap() {
            store.apply(made.unwrap()).unwrap();
        }
        crate::releases::bob_is(&mut store, 0);
        let release = |name: &str, notes: &str| {
            let text = format!(
                "apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: {name}, namespace: shop, {notes} }}\nspec: {{ package: {{ name: maps }} }}\n"
            );
            kith_api::Resource::from_source(&text).unwrap().remove(0).unwrap()
        };
        let admins = "annotations: { 'kith.dev/written-by': 'local socket' }";
        store.apply(release("mine", admins)).unwrap();
        store.apply(release("bobs", &crate::releases::bobs_note(0))).unwrap();
        let made = |kind: &str, of: &str, spec: serde_json::Value| {
            resource(serde_json::json!({
                "apiVersion": kith_api::API_VERSION, "kind": kind, "spec": spec, "metadata": { "name": "x", "namespace": "shop",
                    "annotations": { "kith.dev/owned-by": of, "kith.dev/hook": "pre-delete" } },
            }))
        };
        let map = |of: &str| {
            let mut map = made("ConfigMap", of, serde_json::json!({ "data": {} }));
            map.metadata.annotations.remove("kith.dev/hook");
            map
        };
        let exec = serde_json::json!({ "template": { "exec": [{ "name": "a", "command": ["true"] }] } });
        let install = |by: usize, of: &str, resources: Vec<kith_api::Resource>, record: serde_json::Value| {
            let command = Command::Install {
                resources,
                at: 1,
                release: of.into(),
                record: record.as_object().unwrap().clone(),
            };
            let entry = proposed(sign(&nodes[by], &id, &command));
            crate::access_sign::admit(&store, &id, &entry, kith_store::node_id("a"))
        };
        let (mine, bobs) = ("Release/shop/mine", "Release/shop/bobs");
        let hooks = |of: &str| serde_json::json!({ "deleteJobs": [made("Job", of, exec.clone())] });
        let none = || serde_json::json!({ "deleteJobs": [] });
        assert_eq!(install(0, mine, vec![map(mine)], hooks(mine)), Ok(()));
        assert_eq!(install(0, bobs, vec![map(bobs)], none()), Ok(()));
        let refused = |said: Result<(), String>, why: &str| {
            let said = said.expect_err(why);
            assert!(said.contains(why), "{said}");
        };
        refused(install(1, mine, vec![map(mine)], none()), "only the leader");
        refused(
            install(0, mine, vec![map(bobs)], none()),
            "it is not Release/shop/mine's",
        );
        refused(install(0, bobs, vec![], hooks(bobs)), "bob may not apply Job");
        refused(
            install(0, mine, vec![], serde_json::json!({ "deleteJobs": [map(mine)] })),
            "which is none",
        );
        refused(
            install(
                0,
                mine,
                vec![],
                serde_json::json!({ "deleteJobs": [], "hooksDone": [] }),
            ),
            "nothing else",
        );
        refused(install(0, mine, vec![], serde_json::json!({})), "no record");
        let forced = proposed(sign(&nodes[0], &id, &Command::DeleteNow { key: mine.into() }));
        let forced = crate::access_sign::admit(&store, &id, &forced, kith_store::node_id("a"));
        refused(forced, "only a person");
    }

    /// A try again of a write whose answer was lost (`raft.rs` `write_as` signs at each try) is
    /// signed with a nonce of its own: the first try's is taken, and the second is not refused for it.
    #[test]
    fn own_writes_signed_again_take_a_nonce_of_their_own() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let secret = resource(serde_json::json!({
            "apiVersion": kith_api::API_VERSION, "kind": "Secret",
            "metadata": { "name": "acme-account", "namespace": "kith-system" }, "spec": { "data": {} },
        }));
        let command = apply(vec![secret]);
        let (first, again) = (
            sign(&nodes[0], &id, &command).unwrap(),
            sign(&nodes[0], &id, &command).unwrap(),
        );
        let leader = kith_store::node_id("a");
        for entry in [&first, &again] {
            assert_eq!(crate::access_sign::admit(&store, &id, entry, leader), Ok(()));
            kith_store::run(&mut store, entry.clone()).unwrap();
        }
        assert!(
            crate::access_sign::admit(&store, &id, &first, leader).is_err(),
            "the same nonce twice"
        );
    }

    /// The CA node registers a joiner, signed: its address, raft id and certificate, once. Another
    /// control node's key is no more than its own: it holds no CA.
    #[test]
    fn own_writes_signed_register_of_a_joiner_is_the_ca_nodes_alone() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        store
            .apply(named("Node", "j", serde_json::json!({ "trust": "worker" })))
            .unwrap();
        let joined = serde_json::json!({
            "address": "[::1]:1", "raftId": kith_store::node_id("j").to_string(), "certificate": "00",
        });
        let register = Command::Patch {
            statuses: vec![("Node/j".into(), joined.as_object().unwrap().clone())],
        };
        let leader = kith_store::node_id("a");
        let admitted = |me: &pki::Identity| {
            let entry = sign(me, &id, &register).unwrap();
            crate::access_sign::admit(&store, &id, &entry, leader)
        };
        assert_eq!(admitted(&nodes[0]), Ok(()));
        assert!(admitted(&nodes[1]).is_err());
        assert!(crate::access_sign::admit(&store, &id, &register, leader).is_err());
    }

    // Reuse the signed entry on both sides of a stored KindDefinition. All members
    // of this store format must agree, including the versions before the name was reserved.
    #[test]
    fn own_writes_stored_kind_replay_preserves_the_same_writer_decision() {
        use crate::releases::{OWNER, bob_is, bobs_note};
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let leader = kith_store::node_id("a");
        bob_is(&mut store, 0);
        let note = bobs_note(0);
        let owners = format!(
            "apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: mine, namespace: shop, {note} }}\n\
             spec: {{ package: {{ name: maps }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Role\nmetadata: {{ name: writer }}\n\
             spec: {{ rules: [{{ kinds: [Workload, Unconfined], verbs: [apply] }}] }}\n---\n\
             apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {{ name: binding }}\n\
             spec: {{ role: writer, subjects: [bob] }}\n"
        );
        for item in kith_api::Resource::from_source(&owners).unwrap() {
            store.apply(item.unwrap()).unwrap();
        }
        let owner = "Release/shop/mine";
        let mut work = named(
            "Workload",
            "demo",
            serde_json::json!({
                "replicas": 0,
                "template": {"containers": [{"name": "app", "image": "example", "seccomp": {"unconfined": true}}]}
            }),
        );
        work.metadata.namespace = Some("shop".into());
        work.metadata.annotations.insert(OWNER.into(), owner.into());
        let entry = sign(&nodes[0], &id, &apply(vec![work.validated().unwrap()])).unwrap();
        let replay = |store: &Store| crate::access_sign::admit(store, &id, &entry, leader);
        assert_eq!(replay(&store), Ok(()));
        let definition = resource(serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "KindDefinition", "metadata": {"name": "unconfined"},
            "spec": {"group": "games.example.com", "version": "v1", "kind": "Unconfined", "schema": {"type": "object"}}
        }));
        store.apply(definition).unwrap();
        assert_eq!(replay(&store), Ok(()), "the stored kind changed replay");

        // A missing grant is still a refusal at apply, independently of planning.
        let mut role = store.get("Role/writer").unwrap().clone();
        role.spec["rules"][0]["kinds"] = serde_json::json!(["Workload"]);
        store.apply(role).unwrap();
        let why = replay(&store).unwrap_err();
        assert!(why.contains("Unconfined"), "{why}");
    }

    /// What a Release, a Source, a wasm controller, the registry and an update write, signed by the
    /// leader, is held at apply to what its owner's writer may (`releases::writer_may_at_apply`): on every
    /// node alike, a write of one who has no right is refused, and a node that does not lead
    /// writes none of it. One table: each kind of owner, what is made, and what is taken away.
    #[test]
    fn own_writes_signed_owned_writes_are_held_to_writer_may_at_apply() {
        use crate::releases::{OWNER, REPOSITORY, bob_is, bobs_note};
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let note = bobs_note(0);
        fn source(store: &mut Store, yaml: String) {
            for resource in kith_api::Resource::from_source(&yaml).unwrap() {
                store.apply(resource.unwrap()).unwrap();
            }
        }
        // bob may apply and delete a ConfigMap in shop and play, a Package anywhere, and nothing else.
        source(
            &mut store,
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: bob }\nspec: { rules: [\
             { kinds: [ConfigMap], verbs: [apply, delete], namespaces: [shop, play] },\
             { kinds: [Package], verbs: [apply] }] }\n---\n\
             apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: { name: bob }\nspec: { role: bob, subjects: [bob] }\n"
                .into(),
        );
        bob_is(&mut store, 0);
        source(
            &mut store,
            format!(
                "apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: mine, namespace: shop, {note} }}\n\
             spec: {{ package: {{ name: maps, repo: hub }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: nobody, namespace: shop }}\n\
             spec: {{ package: {{ name: maps, repo: cold }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Source\nmetadata: {{ name: repo, namespace: shop, {note} }}\n\
             spec: {{ git: {{ url: 'https://example.org/a.git' }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: {{ name: gameserver, {note} }}\n\
             spec: {{ group: games.example.com, version: v1, kind: GameServer, schema: {{ type: object }} }}\n---\n\
             apiVersion: games.example.com/v1\nkind: GameServer\nmetadata: {{ name: one, namespace: play }}\n\
             spec: {{ map: dust }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Repository\nmetadata: {{ name: hub }}\n\
             spec: {{ url: 'https://example.org/r' }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Repository\nmetadata: {{ name: cold }}\n\
             spec: {{ url: 'https://example.org/c' }}\n"
            ),
        );
        let made = |owner: &str, kind: &str, namespace: &str, name: &str| {
            let mut made = named(kind, name, serde_json::json!({ "data": {} }));
            made.metadata.namespace = Some(namespace.into());
            made.metadata.annotations.insert(OWNER.into(), owner.into());
            made
        };
        let leader = kith_store::node_id("a");
        let admitted = |store: &Store, me: &pki::Identity, command: &Command| {
            let entry = sign(me, &id, command).unwrap();
            crate::access_sign::admit(store, &id, &entry, leader)
        };
        let (a, b) = (&nodes[0], &nodes[1]);
        let owners = [
            ("Release/shop/mine", "shop"),
            ("Source/shop/repo", "shop"),
            ("GameServer/play/one", "play"),
        ];
        for (owner, namespace) in owners {
            // What its writer may make, the leader writes; another control node does not.
            let config = made(owner, "ConfigMap", namespace, "c");
            let ok = apply(vec![config.clone()]);
            assert_eq!(admitted(&store, a, &ok), Ok(()), "{owner}");
            assert!(admitted(&store, b, &ok).unwrap_err().contains("leader"), "{owner}");
            // What it may not (no Secret, no Workload; a Role is no node's to sign at all, below).
            for kind in ["Secret", "Workload"] {
                let said = admitted(&store, a, &apply(vec![made(owner, kind, namespace, "x")])).unwrap_err();
                assert!(said.contains("bob may not apply"), "{owner} {kind}: {said}");
            }
            // All or nothing: one thing it may not spoils the rest.
            let mixed = apply(vec![config.clone(), made(owner, "Secret", namespace, "x")]);
            assert!(admitted(&store, a, &mixed).is_err(), "{owner}");
            // Taking away: of what it made, where its writer may delete; the stray of an owner that
            // is gone goes too (the leftovers of a Release deleted), and no other is taken.
            store.apply(config.clone()).unwrap();
            let delete = |key: &str| Command::Delete { key: key.into() };
            let key = format!("ConfigMap/{namespace}/c");
            assert_eq!(admitted(&store, a, &delete(&key)), Ok(()), "{owner}");
            assert!(admitted(&store, b, &delete(&key)).is_err(), "{owner}");
            let mut secret = made(owner, "Secret", namespace, "s");
            secret.metadata.annotations.insert(OWNER.into(), owner.into());
            store.apply(secret).unwrap();
            let said = admitted(&store, a, &delete(&format!("Secret/{namespace}/s"))).unwrap_err();
            assert!(said.contains("bob may not delete Secret"), "{owner}: {said}");
            // Over another's: a resource that is there and not this owner's is not its to overwrite.
            let mut other = config.clone();
            other
                .metadata
                .annotations
                .insert(OWNER.into(), "Release/shop/nobody".into());
            store.apply(other).unwrap();
            let said = admitted(&store, a, &ok).unwrap_err();
            assert!(said.contains("not what"), "{owner}: {said}");
            store.delete(&key).unwrap();
            store.delete(&format!("Secret/{namespace}/s")).unwrap();
        }
        // An owner with nobody written down as its writer makes nothing; one that is not there either.
        for owner in ["Release/shop/nobody", "Release/shop/gone"] {
            let said = admitted(&store, a, &apply(vec![made(owner, "ConfigMap", "shop", "c")])).unwrap_err();
            assert!(
                said.contains("nobody is written down") || said.contains("not there"),
                "{owner}: {said}"
            );
        }
        let stray = made("Release/shop/gone", "ConfigMap", "shop", "old");
        store.apply(stray.clone()).unwrap();
        assert_eq!(admitted(&store, a, &Command::Delete { key: stray.key() }), Ok(()));
        // What the registry fetched: a Package of a Repository that a Release whose writer may apply
        // Packages names. (One only a Release with nobody written down names, is not fetched.)
        let origin = crate::releases::origin(&store, "hub").unwrap();
        let mut package = named(
            "Package",
            "maps-1.0.0",
            serde_json::json!({ "version": "1.0.0", "files": {} }),
        );
        package.metadata.namespace = None;
        package.metadata.annotations.insert(REPOSITORY.into(), origin);
        let ok = apply(vec![package.clone()]);
        assert_eq!(admitted(&store, a, &ok), Ok(()));
        assert!(admitted(&store, b, &ok).is_err());
        let cold = crate::releases::origin(&store, "cold").unwrap();
        package.metadata.annotations.insert(REPOSITORY.into(), cold);
        assert!(
            admitted(&store, a, &apply(vec![package.clone()])).is_err(),
            "no Release that may asks for it"
        );
        package.metadata.annotations.insert(REPOSITORY.into(), "hub@00".into());
        assert!(
            admitted(&store, a, &apply(vec![package.clone()])).is_err(),
            "not the Repository's own"
        );
        package
            .metadata
            .annotations
            .insert(REPOSITORY.into(), "nowhere@00".into());
        assert!(
            admitted(&store, a, &apply(vec![package])).is_err(),
            "no such Repository"
        );
        // What an update writes: a Node's cordon and nothing else of it.
        source(
            &mut store,
            "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: w }\nspec: { trust: worker }\n".into(),
        );
        let mut node = store.get("Node/w").unwrap().clone();
        let cordoned = crate::update::cordoned_spec(&node.spec, true).unwrap();
        node.spec = cordoned;
        let ok = apply(vec![node.clone()]);
        assert_eq!(admitted(&store, a, &ok), Ok(()));
        assert!(admitted(&store, b, &ok).is_err());
        node.spec["trust"] = "control".into();
        assert!(admitted(&store, a, &apply(vec![node])).is_err(), "more than a cordon");
    }

    /// A Release or Source a Source renders says who wrote it, and the key, exactly as its owner
    /// does: a taken leader that says another (the admin's `local socket`) would have what it
    /// renders written as that writer, whose rights are all (T-1084).
    #[test]
    fn own_writes_signed_a_rendered_release_is_written_by_its_owners_writer() {
        use crate::releases::{KEY, OWNER, WRITER, bob_is, bobs_note};
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let note = bobs_note(0);
        for resource in kith_api::Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: bob }\nspec: { rules: [\
             { kinds: [Release, Source, ConfigMap], verbs: [apply, delete], namespaces: [shop] }, { kinds: [Repository], verbs: [apply] }] }\n---\n\
             apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: { name: bob }\nspec: { role: bob, subjects: [bob] }\n",
        )
        .unwrap()
        {
            store.apply(resource.unwrap()).unwrap();
        }
        bob_is(&mut store, 0);
        for resource in kith_api::Resource::from_source(&format!(
            "apiVersion: kith.dev/v1\nkind: Source\nmetadata: {{ name: repo, namespace: kith-system, {note} }}\n\
             spec: {{ git: {{ url: 'https://example.org/a.git' }} }}\n"
        ))
        .unwrap()
        {
            store.apply(resource.unwrap()).unwrap();
        }
        let leader = kith_store::node_id("a");
        let admitted = |store: &Store, command: &Command| {
            let entry = sign(&nodes[0], &id, command).unwrap();
            crate::access_sign::admit(store, &id, &entry, leader)
        };
        // (A Source in kith-system: only one makes a Source.)
        let held = store
            .get("Source/kith-system/repo")
            .unwrap()
            .metadata
            .annotations
            .clone();
        let render = |kind: &str, name: &str, forged: Option<(&str, Option<&str>)>| {
            let spec = match kind {
                "Source" => serde_json::json!({ "git": { "url": "https://example.org/b.git" } }),
                _ => serde_json::json!({ "package": { "name": "maps" } }),
            };
            let mut made = named(kind, name, spec);
            made.metadata.namespace = Some("shop".into());
            made.metadata.annotations = held.clone();
            made.metadata
                .annotations
                .insert(OWNER.into(), "Source/kith-system/repo".into());
            match forged {
                Some((note, Some(to))) => made.metadata.annotations.insert(note.into(), to.into()),
                Some((note, None)) => made.metadata.annotations.remove(note),
                None => None,
            };
            made
        };
        // A system Source may also render a cluster-scoped Repository. Leaving the
        // namespace check early must still leave both parts of the owner stamp intact.
        let mut repo = named(
            "Repository",
            "catalog",
            serde_json::json!({ "url": "https://example.org/r" }),
        );
        repo.metadata.namespace = None;
        repo.metadata.annotations = held.clone();
        let owner = "Source/kith-system/repo";
        repo.metadata.annotations.insert(OWNER.into(), owner.into());
        assert_eq!(admitted(&store, &apply(vec![repo.clone()])), Ok(()));
        for field in [WRITER, KEY] {
            let mut incomplete = repo.clone();
            assert!(incomplete.metadata.annotations.remove(field).is_some());
            let why = super::owned(&store, true, owner, &incomplete).unwrap_err();
            assert!(why.contains(field), "{why}");
        }
        let zeros = "0".repeat(64);
        for kind in ["Release", "Source"] {
            // The control: as the Source says, the writer and key both.
            let ok = render(kind, "r2", None);
            assert_eq!(admitted(&store, &apply(vec![ok])), Ok(()), "{kind}");
            // Another writer (one with every right), another key, or none: not its owner's.
            let forged = [
                ("writer", WRITER, Some("local socket")),
                ("no writer", WRITER, None),
                ("key", KEY, Some(zeros.as_str())),
                ("no key", KEY, None),
            ];
            for (what, note, to) in forged {
                let said = admitted(&store, &apply(vec![render(kind, "r2", Some((note, to)))])).unwrap_err();
                assert!(said.contains("written by"), "{kind} {what}: {said}");
            }
        }
    }

    /// A node-signed write of a kind that reaches who may join the mesh or how traffic flows is
    /// refused, whatever the owner: none of a Release's or Source's charts need one under
    /// `required` that a person cannot apply (T-1084).
    #[test]
    fn own_writes_signed_owned_writes_never_reach_the_mesh_or_the_network_policy() {
        use crate::releases::{OWNER, bob_is, bobs_note};
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let note = bobs_note(0);
        for resource in kith_api::Resource::from_source(&format!(
            "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {{ name: bob }}\nspec: {{ rules: [\
             {{ kinds: [ConfigMap, NetworkPolicy], verbs: [apply, delete], namespaces: [shop] }}, \
             {{ kinds: [AccessLevel, RemotePeer], verbs: [apply, delete] }}] }}\n---\n\
             apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {{ name: bob }}\nspec: {{ role: bob, subjects: [bob] }}\n\
             ---\napiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: mine, namespace: shop, {note} }}\n\
             spec: {{ package: {{ name: maps }} }}\n"
        ))
        .unwrap()
        {
            store.apply(resource.unwrap()).unwrap();
        }
        bob_is(&mut store, 0);
        let leader = kith_store::node_id("a");
        let admitted = |store: &Store, command: &Command| {
            let entry = sign(&nodes[0], &id, command).unwrap();
            crate::access_sign::admit(store, &id, &entry, leader)
        };
        let made = |kind: &str, name: &str| {
            let mut made = named(kind, name, serde_json::json!({ "data": {} }));
            made.metadata.namespace =
                (!["AccessLevel", "RemotePeer", "Exit"].contains(&kind)).then(|| "shop".to_string());
            made.metadata
                .annotations
                .insert(OWNER.into(), "Release/shop/mine".into());
            made
        };
        // The control: what the Release may render.
        assert_eq!(admitted(&store, &apply(vec![made("ConfigMap", "c")])), Ok(()));
        for kind in ["AccessLevel", "RemotePeer", "NetworkPolicy", "Exit"] {
            let held = made(kind, "x");
            let said = admitted(&store, &apply(vec![held.clone()])).unwrap_err();
            assert!(said.contains("only a person signs"), "{kind}: {said}");
            let mixed = apply(vec![made("ConfigMap", "c"), held.clone()]);
            assert!(admitted(&store, &mixed).is_err(), "{kind}");
            let said = admitted(&store, &Command::Delete { key: held.key() }).unwrap_err();
            assert!(said.contains("only a person signs"), "{kind}: {said}");
        }
        // Nor does one with no owner at all.
        let bare = named("Exit", "x", serde_json::json!({}));
        let said = admitted(&store, &apply(vec![bare])).unwrap_err();
        assert!(said.contains("only a person signs"), "a bare Exit: {said}");
    }

    /// What a node signs for an owner stays in what the render of that owner may make, whoever
    /// wrote the owner (an admin's rights are all, so only the limits are in the way): in the
    /// owner's own namespace, nothing in no namespace (an Exit, an OSRelease), no Release,
    /// Source or KindDefinition from a Release or a controller, no status, and not the values
    /// releases are given; only a Source in kith-system may make what is in no namespace (T-0850).
    #[test]
    fn own_writes_signed_owned_writes_keep_to_what_a_render_may_make() {
        use crate::releases::{OWNER, WRITER};
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a"]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let admin = "annotations: { 'kith.dev/written-by': 'local socket' }";
        for resource in kith_api::Resource::from_source(&format!(
            "apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: rel, namespace: shop, {admin} }}\n\
             spec: {{ package: {{ name: maps }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Source\nmetadata: {{ name: src, namespace: shop, {admin} }}\n\
             spec: {{ git: {{ url: 'https://example.org/a.git' }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Source\nmetadata: {{ name: sys, namespace: kith-system, {admin} }}\n\
             spec: {{ git: {{ url: 'https://example.org/b.git' }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: {{ name: gameserver, {admin} }}\n\
             spec: {{ group: games.example.com, version: v1, kind: GameServer, schema: {{ type: object }} }}\n---\n\
             apiVersion: games.example.com/v1\nkind: GameServer\nmetadata: {{ name: one, namespace: shop, \
             annotations: {{ 'kith.dev/written-by': 'local socket', 'kith.dev/owned-by': 'Release/shop/rel' }} }}\n\
             spec: {{ map: dust }}\n"
        ))
        .unwrap()
        {
            store.apply(resource.unwrap()).unwrap();
        }
        let leader = kith_store::node_id("a");
        let admitted = |command: &Command| {
            let entry = sign(&nodes[0], &id, command).unwrap();
            crate::access_sign::admit(&store, &id, &entry, leader)
        };
        // `kind` made for `owner`, in `namespace`, named `name`; written as the owner is.
        let made = |owner: &str, kind: &str, name: &str, namespace: Option<&str>| {
            let mut made = named(kind, name, serde_json::json!({}));
            made.metadata.namespace = namespace.map(str::to_string);
            made.metadata.annotations.insert(OWNER.into(), owner.to_string());
            if super::is(kind, &["Release", "Source"]) {
                made.metadata.annotations.insert(WRITER.into(), "local socket".into());
            }
            made
        };
        let refused = |owner: &str, kind: &str, name: &str, namespace: Option<&str>, why: &str| {
            let said = admitted(&apply(vec![made(owner, kind, name, namespace)])).unwrap_err();
            assert!(said.contains(why), "{owner} {kind} in {namespace:?}: {said}");
        };
        let passes = |owner: &str, kind: &str, name: &str, namespace: Option<&str>| {
            let said = admitted(&apply(vec![made(owner, kind, name, namespace)]));
            assert_eq!(said, Ok(()), "{owner} {kind} in {namespace:?}");
        };
        // A Release's render: what is in its namespace, and a ConfigMap but not the values.
        let rel = "Release/shop/rel";
        passes(rel, "ConfigMap", "c", Some("shop"));
        for kind in ["OSRelease", "UpdatePlan", "Repository", "Node"] {
            refused(rel, kind, "x", None, "in no namespace");
        }
        // (An Exit is one of the mesh's: no node signs it, whoever the owner.)
        refused(rel, "Exit", "x", None, "only a person signs");
        refused(rel, "ConfigMap", "c", Some("play"), "stays in");
        refused(rel, "ConfigMap", "kith-values", Some("shop"), "values releases");
        refused(rel, "Release", "r2", Some("shop"), "does not get to make a Release");
        refused(rel, "Source", "s2", Some("shop"), "does not get to make a Source");
        refused(rel, "KindDefinition", "k", None, "only a person signs");
        let mut with_status = made(rel, "ConfigMap", "c", Some("shop"));
        with_status.status = Some(serde_json::json!({ "phase": "Running" }));
        let said = admitted(&apply(vec![with_status])).unwrap_err();
        assert!(said.contains("status"), "{said}");
        // A Source's: what is in its namespace, a Release too; not a Source nor what is in none.
        let src = "Source/shop/src";
        passes(src, "ConfigMap", "c", Some("shop"));
        passes(src, "Release", "r2", Some("shop"));
        refused(src, "Source", "s2", Some("shop"), "does not get to make a Source");
        refused(src, "OSRelease", "x", None, "in no namespace");
        refused(src, "ConfigMap", "c", Some("kith-system"), "stays in");
        // A Source in kith-system may make anything the render lets it: also what is in none.
        let sys = "Source/kith-system/sys";
        passes(sys, "OSRelease", "x", None);
        passes(sys, "ConfigMap", "c", Some("play"));
        passes(sys, "Release", "r2", Some("play"));
        // A controller's: the Release makes the GameServer, whose controller (the KindDefinition's
        // writer's) makes things in the GameServer's namespace, as the controller does where it
        // answers (a chain is allowed, and held to the same limits at each step).
        let one = "GameServer/shop/one";
        passes(one, "Workload", "w", Some("shop"));
        refused(one, "Workload", "w", Some("play"), "stays in");
        refused(one, "OSRelease", "x", None, "in no namespace");
        refused(one, "Release", "r2", Some("shop"), "does not get to make a Release");
        refused(one, "KindDefinition", "k", None, "only a person signs");
        // A mix of one that passes and one that does not is refused whole.
        let mixed = apply(vec![
            made(rel, "ConfigMap", "c", Some("shop")),
            made(rel, "Exit", "x", None),
        ]);
        assert!(admitted(&mixed).is_err());
        // A kind is read however it is cased (`kith_api::kind` does): the limits hold for each.
        refused(rel, "release", "r2", Some("shop"), "does not get to make a release");
        refused(rel, "SOURCE", "s2", Some("shop"), "does not get to make a SOURCE");
        refused(src, "source", "s2", Some("shop"), "does not get to make a source");
        refused(rel, "configmap", "kith-values", Some("shop"), "values releases");
        refused(rel, "osrelease", "x", None, "in no namespace");
        passes(rel, "configmap", "c", Some("shop"));
    }

    /// A chain (a Release makes a GameServer, whose controller makes a Workload) is held to the
    /// KindDefinition's writer: bob, who may apply a Workload in `shop` or may not, and in the
    /// GameServer's namespace only. And what says it is a CronJob's is not a Workload's to say:
    /// no signed write of it passes (T-0850).
    #[test]
    fn own_writes_signed_a_chain_is_held_to_the_kind_definitions_writer_and_its_namespace() {
        use crate::releases::{OWNER, bob_is, bobs_note};
        let ca = pki::Ca::create().unwrap();
        let id = pki::fingerprint(&ca.cert).unwrap();
        let note = bobs_note(0);
        for may in [false, true] {
            let (mut store, nodes) = required(&ca, &["a"]);
            let workloads = if may { ", Workload" } else { "" };
            for resource in kith_api::Resource::from_source(&format!(
                "apiVersion: kith.dev/v1\nkind: Role\nmetadata: {{ name: bob }}\nspec: {{ rules: [\
                 {{ kinds: [ConfigMap{workloads}], verbs: [apply, delete], namespaces: [shop] }}] }}\n---\n\
                 apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {{ name: bob }}\nspec: {{ role: bob, subjects: [bob] }}\n\
                 ---\napiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: rel, namespace: shop, \
                 annotations: {{ 'kith.dev/written-by': 'local socket' }} }}\nspec: {{ package: {{ name: maps }} }}\n---\n\
                 apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: {{ name: gameserver, {note} }}\n\
                 spec: {{ group: games.example.com, version: v1, kind: GameServer, schema: {{ type: object }} }}\n---\n\
                 apiVersion: games.example.com/v1\nkind: GameServer\nmetadata: {{ name: one, namespace: shop, \
                 annotations: {{ 'kith.dev/owned-by': 'Release/shop/rel' }} }}\nspec: {{ map: dust }}\n"
            ))
            .unwrap()
            {
                store.apply(resource.unwrap()).unwrap();
            }
            bob_is(&mut store, 0);
            let leader = kith_store::node_id("a");
            let admitted = |command: &Command| {
                let entry = sign(&nodes[0], &id, command).unwrap();
                crate::access_sign::admit(&store, &id, &entry, leader)
            };
            let workload = |owner: &str, namespace: &str| {
                let mut made = named("Workload", "w", serde_json::json!({}));
                made.metadata.namespace = Some(namespace.into());
                made.metadata.annotations.insert(OWNER.into(), owner.into());
                made
            };
            let at = admitted(&apply(vec![workload("GameServer/shop/one", "shop")]));
            match may {
                true => assert_eq!(at, Ok(()), "bob may apply a Workload in shop"),
                false => assert!(at.unwrap_err().contains("bob may not apply Workload"), "he may not"),
            }
            // Another namespace is the controller's to leave alone, whatever bob may do there.
            let said = admitted(&apply(vec![workload("GameServer/shop/one", "play")])).unwrap_err();
            assert!(said.contains("stays in"), "{may}: {said}");
            // What says it is a CronJob's is not held by a writer: nothing signed passes.
            assert!(
                admitted(&apply(vec![workload("CronJob/shop/nightly", "shop")])).is_err(),
                "{may}: a Workload of a CronJob"
            );
        }
    }

    /// The ACME thumbprint a control node writes (`ingress::thumbprint_map`) is signed by the leader,
    /// and by a node that serves ingress only where the admin gave it `spec.ingress` too. No other
    /// data, no other ConfigMap and no other node's write of it passes (T-1541, T-1515).
    #[test]
    fn own_writes_signed_the_thumbprint_is_the_leaders_or_an_ingress_nodes_with_the_admins_word() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b", "c"]);
        let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        let admitted = |store: &Store, me: &pki::Identity, command: Command| {
            let entry = sign(me, &id, &command).unwrap();
            crate::access_sign::admit(store, &id, &entry, kith_store::node_id("a"))
        };
        let told = apply(vec![crate::ingress::thumbprint_map("abc").unwrap()]);
        assert_eq!(admitted(&store, a, told.clone()), Ok(()));
        // Serving, but without the admin's word: refused.
        let serving = |me: &pki::Identity| serde_json::json!({ "certificate": pki::print_of(&me.cert).unwrap(), "serves": { "ingress": true } });
        store.set_status("Node/b", Some(serving(b))).unwrap();
        assert!(admitted(&store, b, told.clone()).is_err());
        store
            .apply(named("Node", "b", serde_json::json!({ "ingress": true })))
            .unwrap();
        assert_eq!(admitted(&store, b, told.clone()), Ok(()));
        // The admin's word alone is not enough either (c does not serve).
        store
            .apply(named("Node", "c", serde_json::json!({ "ingress": true })))
            .unwrap();
        assert!(admitted(&store, c, told.clone()).is_err());
        // Other data in the map is refused, from the leader too.
        let extra = resource(serde_json::json!({
            "apiVersion": kith_api::API_VERSION, "kind": "ConfigMap",
            "metadata": { "name": "acme", "namespace": "kith-system" },
            "spec": { "data": { "thumbprint": "abc", "other": "x" } },
        }));
        assert!(admitted(&store, b, apply(vec![extra.clone()])).is_err());
        assert!(admitted(&store, a, apply(vec![extra])).is_err());
        // Another ConfigMap in the same namespace is refused for the serving node.
        let elsewhere = resource(serde_json::json!({
            "apiVersion": kith_api::API_VERSION, "kind": "ConfigMap",
            "metadata": { "name": "other", "namespace": "kith-system" },
            "spec": { "data": { "thumbprint": "abc" } },
        }));
        assert!(admitted(&store, b, apply(vec![elsewhere.clone()])).is_err());
        assert!(admitted(&store, a, apply(vec![elsewhere])).is_err());
    }

    /// A serving node with the admin's `spec.ingress` says the tls status of a Service that exposes a
    /// host, and nothing else of it, through the write's admission (T-1515). Another node, another field,
    /// a Service that exposes nothing, or another kind is refused.
    #[test]
    fn own_writes_checked_a_serving_node_says_the_tls_status_of_an_exposed_service_alone() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b", "c"]);
        let b = &nodes[1];
        store
            .apply(named("Node", "b", serde_json::json!({ "ingress": true })))
            .unwrap();
        let status =
            serde_json::json!({ "certificate": pki::print_of(&b.cert).unwrap(), "serves": { "ingress": true } });
        store.set_status("Node/b", Some(status)).unwrap();
        let exposed = serde_json::json!({
            "selector": { "app": "web" }, "ports": [{ "port": 80 }],
            "expose": { "host": "web.example.org", "via": "edge" },
        });
        store.apply(named("Service", "web", exposed)).unwrap();
        store
            .apply(named(
                "Service",
                "plain",
                serde_json::json!({ "selector": { "app": "p" }, "ports": [{ "port": 80 }] }),
            ))
            .unwrap();
        let said = |key: &str, field: &str, value: serde_json::Value| Command::Patch {
            statuses: vec![(key.into(), serde_json::Map::from_iter([(field.into(), value)]))],
        };
        let tls =
            serde_json::json!({ "state": "ready", "secret": "Secret/default/tls-web.example.org", "source": "acme" });
        let decide =
            |store: &Store, name: &str, command: Command| super::checked(store, None, &|_| false, name, command);
        assert!(decide(&store, "b", said("Service/default/web", "tls", tls.clone())).is_ok());
        // Not by a node that does not serve, nor the leader's status that no one serves from.
        assert!(decide(&store, "c", said("Service/default/web", "tls", tls.clone())).is_err());
        assert!(decide(&store, "a", said("Service/default/web", "tls", tls.clone())).is_err());
        // Another field of the Service, a Service that exposes no host, or another kind.
        assert!(decide(&store, "b", said("Service/default/web", "ports", serde_json::json!([]))).is_err());
        assert!(decide(&store, "b", said("Service/default/plain", "tls", tls.clone())).is_err());
        assert!(decide(&store, "b", said("ConfigMap/default/web", "tls", tls.clone())).is_err());
        let mixed = Command::Patch {
            statuses: vec![(
                "Service/default/web".into(),
                serde_json::Map::from_iter([("tls".into(), tls.clone()), ("ports".into(), serde_json::json!([]))]),
            )],
        };
        assert!(decide(&store, "b", mixed).is_err());
    }

    /// The kinds a control node writes as itself and the kinds a signed write of its makes (T-1706):
    /// the CA holder alone takes away a LAN leaf that no exposed Service names, and only a
    /// `tls-NAME.kith.local` Secret. Another node's delete, a name in use and any other Secret are refused.
    #[test]
    fn own_writes_signed_a_lan_leaf_no_service_names_is_taken_away_by_the_ca_holder_alone() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let (a, b) = (&nodes[0], &nodes[1]);
        let id = pki::fingerprint(&ca.cert).unwrap();
        // A leaf the LAN root signed (what `keep_lan` made), under each name.
        let (leaf, _) = pki::lan::Lan::create().unwrap().issue("old").unwrap();
        let lan = |name: &str| {
            resource(serde_json::json!({
                "apiVersion": kith_api::API_VERSION, "kind": "Secret",
                "metadata": { "name": name, "namespace": "default" }, "spec": { "data": { "tls.crt": leaf } },
            }))
        };
        store.apply(lan("tls-old.kith.local")).unwrap();
        store.apply(lan("tls-web.kith.local")).unwrap();
        store.apply(lan("tls-old.example.org")).unwrap();
        store.apply(lan("acme-account")).unwrap();
        store
            .apply(named(
                "Service",
                "web",
                serde_json::json!({ "selector": { "app": "web" }, "ports": [{ "port": 80 }], "lan": {} }),
            ))
            .unwrap();
        let admitted = |me: &pki::Identity, key: &str| {
            let command = Command::Delete { key: key.into() };
            let entry = sign(me, &id, &command).unwrap();
            crate::access_sign::admit(&store, &id, &entry, kith_store::node_id("a"))
        };
        assert_eq!(admitted(a, "Secret/default/tls-old.kith.local"), Ok(()));
        assert!(admitted(b, "Secret/default/tls-old.kith.local").is_err());
        assert!(admitted(a, "Secret/default/tls-web.kith.local").is_err());
        assert!(admitted(a, "Secret/default/tls-old.example.org").is_err());
        assert!(admitted(a, "Secret/default/acme-account").is_err());
    }

    /// The kinds `CLASSES` marks as a control node's own write (T-1410) are the kinds the worker's
    /// write handlers take (`worker::WRITES`): a new yes row alone makes this red.
    #[test]
    fn the_kinds_a_control_node_writes_as_itself_are_the_workers_write_kinds() {
        let mine: std::collections::BTreeSet<&str> = CLASSES.iter().filter(|(_, yes)| *yes).map(|(k, _)| *k).collect();
        let workers: std::collections::BTreeSet<&str> = crate::worker::WRITES.iter().copied().collect();
        assert_eq!(mine, workers, "CLASSES and worker::WRITES disagree");
    }

    /// The CA holder takes away a LAN-name Secret only where the LAN root made its leaf: a leaf another
    /// authority made under a LAN-looking name is kept (audit: the name alone decided it).
    #[test]
    fn own_writes_signed_a_released_secret_must_be_a_lan_root_leaf() {
        let ca = pki::Ca::create().unwrap();
        let (mut store, nodes) = required(&ca, &["a", "b"]);
        let a = &nodes[0];
        let id = pki::fingerprint(&ca.cert).unwrap();
        let other = ca.lan(&["home.lan".to_string()]).unwrap();
        let (chain, _) = other
            .issue_host("old.home.lan", kith_api::store::now(), Duration::from_secs(600))
            .unwrap();
        let secret = resource(serde_json::json!({
            "apiVersion": kith_api::API_VERSION, "kind": "Secret",
            "metadata": { "name": "tls-old.kith.local", "namespace": "default" },
            "spec": { "data": { "tls.crt": chain, "tls.key": "unused" } },
        }));
        store.apply(secret).unwrap();
        let command = Command::Delete {
            key: "Secret/default/tls-old.kith.local".into(),
        };
        let entry = sign(a, &id, &command).unwrap();
        let said = crate::access_sign::admit(&store, &id, &entry, kith_store::node_id("a"));
        assert!(
            said.is_err(),
            "a leaf the LAN root did not make is not taken away: {said:?}"
        );
    }
}

/// The rules a node's own signed writes meet at format 6 (T-1699): a kith-system Source's
/// exception only where a person wrote the Source, and a count of what one owner takes. Each is
/// held to what it decided before, at format 5, as an older build decides it.
#[cfg(test)]
mod guarded_rules {
    use super::*;

    /// A store at format 5, or at format 6 (`guarded`), with a kith-system Source `sys` that
    /// `written_by` wrote (its WRITER annotation).
    fn store_with_source(guarded: bool, written_by: &str) -> Store {
        let mut store = Store::default();
        kith_store::run(&mut store, Command::MarkTimed).unwrap();
        if guarded {
            kith_store::run(&mut store, Command::MarkGuarded).unwrap();
        }
        let source = serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "Source",
            "metadata": { "name": "sys", "namespace": "kith-system",
                "annotations": { crate::releases::WRITER: written_by } },
            "spec": { "git": { "url": "https://example.org/a.git" }, "path": "x" },
        });
        store.apply(serde_json::from_value(source).unwrap()).unwrap();
        store
    }

    /// A Node, which is in no namespace: only a kith-system Source may make one, and only where
    /// the exception holds.
    fn node_of(of: &str) -> Resource {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "Node",
            "metadata": { "name": "made", "annotations": { crate::releases::OWNER: of } },
            "spec": {},
        }))
        .unwrap()
    }

    const SOURCE: &str = "Source/kith-system/sys";

    /// At format 5 the exception stands whoever wrote the Source: a node's write is kept.
    #[test]
    fn at_format_5_a_node_written_kith_system_source_still_makes_anything() {
        for written_by in ["node a", "local socket"] {
            let store = store_with_source(false, written_by);
            assert_eq!(within(&store, SOURCE, &node_of(SOURCE)), Ok(()), "{written_by}");
        }
    }

    /// At format 6 the exception holds only for a Source a person wrote: one a node wrote makes
    /// nothing in no namespace, and the person's still makes what it likes.
    #[test]
    fn at_format_6_a_node_written_kith_system_source_makes_only_what_its_namespace_holds() {
        let node_wrote = store_with_source(true, "node a");
        let refused = within(&node_wrote, SOURCE, &node_of(SOURCE)).unwrap_err();
        assert!(refused.contains("in no namespace"), "{refused}");
        let person_wrote = store_with_source(true, "local socket");
        assert_eq!(within(&person_wrote, SOURCE, &node_of(SOURCE)), Ok(()));
    }

    /// `n` ConfigMaps of the Source `sys` in kith-system, as a node's Apply would send them.
    fn made_by_sys(n: usize) -> Vec<Resource> {
        (0..n)
            .map(|i| {
                serde_json::from_value(serde_json::json!({
                    "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
                    "metadata": { "name": format!("c{i}"), "namespace": "kith-system",
                        "annotations": { crate::releases::OWNER: SOURCE } },
                    "spec": { "data": {} },
                }))
                .unwrap()
            })
            .collect()
    }

    // Keep the format's decision independent of either renderer. A limit change needs
    // a rollout plan before nodes can agree on a larger Apply.
    #[test]
    fn package_limit_agrees_with_the_guarded_apply_limit() {
        assert_eq!(GUARDED_LIMIT, kith_packages::RESOURCES_LIMIT);
        assert_eq!(GUARDED_LIMIT, crate::sources::RESOURCES_LIMIT);
    }

    /// A node's Apply of more than a render may make, for one owner, is refused at format 6 and
    /// is not counted at format 5, where it is decided as before.
    #[test]
    fn a_node_apply_past_the_render_limit_is_refused_at_format_6_only() {
        let limit = GUARDED_LIMIT;
        let apply = Command::Apply {
            resources: made_by_sys(limit + 1),
            at: 1,
        };
        let prefix = Ipv6Addr::LOCALHOST;
        let guarded = store_with_source(true, "local socket");
        let why = signed(&guarded, prefix, ("a", true), &apply).unwrap_err();
        assert!(why.contains("a render may make"), "{why}");
        let plain = store_with_source(false, "local socket");
        let why = signed(&plain, prefix, ("a", true), &apply).err().unwrap_or_default();
        assert!(!why.contains("a render may make"), "format 5 counted the owner: {why}");
        let at_limit = Command::Apply {
            resources: made_by_sys(limit),
            at: 1,
        };
        let why = signed(&guarded, prefix, ("a", true), &at_limit)
            .err()
            .unwrap_or_default();
        assert!(!why.contains("a render may make"), "at the limit: {why}");
    }

    /// A render that renames everything (its old names are pruned after the Apply) fits while the
    /// new and the kept together stay within twice the limit; past it, the Apply says what to do (the
    /// finding that the count of kept resources stuck such an upgrade for ever).
    #[test]
    fn a_render_that_renames_everything_fits_within_twice_the_limit() {
        let prefix = Ipv6Addr::LOCALHOST;
        let holding = |n: usize| {
            let mut store = store_with_source(true, "local socket");
            for old in made_by_sys(n) {
                let renamed = serde_json::to_value(&old).unwrap();
                let mut renamed = renamed;
                renamed["metadata"]["name"] = serde_json::json!(format!("old{}", old.metadata.name));
                store.apply(serde_json::from_value(renamed).unwrap()).unwrap();
            }
            store
        };
        let apply = |n: usize| Command::Apply {
            resources: made_by_sys(n),
            at: 1,
        };
        let full = holding(GUARDED_LIMIT);
        let why = signed(&full, prefix, ("a", true), &apply(GUARDED_LIMIT))
            .err()
            .unwrap_or_default();
        assert!(
            !why.contains("a render may make") && !why.contains("delete the old ones"),
            "{why}"
        );
        let why = signed(&full, prefix, ("a", true), &apply(GUARDED_LIMIT + 1)).unwrap_err();
        assert!(why.contains("a render may make"), "{why}");
        let crowded = holding(2 * GUARDED_LIMIT - 500);
        let why = signed(&crowded, prefix, ("a", true), &apply(1500)).unwrap_err();
        assert!(why.contains("delete the old ones first"), "{why}");
    }
}
