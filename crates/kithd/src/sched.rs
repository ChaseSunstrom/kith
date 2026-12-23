//! The scheduler, on the node that leads the store: says which node runs each replica of
//! a Workload and which one runs a Job, and writes that into their status as `nodes`
//! (replica to node name) and `unschedulable` (replica to why not); a NodeWorkload gets a
//! replica number for each node that matches. Every node's controller runs what is bound to
//! it. The rules are the `kith-sched` crate's: a replica stays where it is until its node has
//! been out of contact for `--lost-after`.
//
// ponytail: every pass looks at every Workload and Job; fine for hundreds. Past that, plan
// only what changed.

use crate::Shared;
use kith_api::Resource;
use kith_api::kinds::{JobSpec, NodePort, NodeSpec, NodeWorkloadSpec, WorkloadSpec};
use kith_api::store::Store;
use kith_sched::{Amount, Node, Plan, Replica};
use kith_store::Command;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// What to write: per Workload or Job key the status fields that changed, and the
/// (node, key) pairs where a node that is gone left containers in a status.
type Writes = (Vec<(String, Map<String, Value>)>, Vec<(String, String)>);

/// The label every node has for the scheduler, made from its `spec.trust` (`control` or
/// `worker`) whatever its own labels say: `placement.require` of it keeps a template off
/// workers.
pub const TRUST: &str = "kith.dev/trust";

/// What starts the labels every node has for the scheduler from its own policy, one for each
/// key it allows (`kith.dev/policy-allows-execUnits`), whatever its own labels say.
const ALLOWS: &str = "kith.dev/policy-allows-";

/// The label of a node that keeps a guest's memory encrypted, or that does not say (one of before it
/// was asked: it refuses such a template itself): where a confidential template goes.
const CONFIDENTIAL: &str = "kith.dev/confidential";

/// The label with the maker of a node's GPU (`amd`, `intel`, `nvidia`).
const GPU: &str = "kith.dev/gpu";

/// The labels of `node`, with what its Devices say of its GPUs: `kith.dev/gpu`, and one for each maker
/// (`kith.dev/gpu-amd: "true"`) for a node with cards of several, where `kith.dev/gpu` is the first of
/// nvidia, amd and intel (a processor's own graphics come last). A label its owner gave it stays.
pub(crate) fn labels_of(store: &Store, node: &Resource) -> BTreeMap<String, String> {
    let mut labels = node.metadata.labels.clone();
    let of_node = |device: &&Resource| device.spec["node"] == *node.metadata.name && device.spec["class"] == "gpu";
    let cards: BTreeSet<&str> = store
        .list(Some("Device"))
        .filter(of_node)
        .filter_map(|device| device.metadata.labels.get("vendor").map(String::as_str))
        .collect();
    for (id, maker) in [("10de", "nvidia"), ("1002", "amd"), ("8086", "intel")] {
        if cards.contains(id) {
            labels.entry(GPU.into()).or_insert_with(|| maker.into());
            labels.entry(format!("{GPU}-{maker}")).or_insert_with(|| "true".into());
        }
    }
    labels
}

/// Whether `resource`'s template names one of `guarded`, the keys of the Secrets that are
/// for control nodes only: it is then placed on those.
fn control_only(guarded: &BTreeSet<String>, resource: &Resource) -> bool {
    // (No such Secret, as in most clusters: no template is read a second time.)
    if guarded.is_empty() {
        return false;
    }
    let namespace = resource.metadata.namespace.as_deref().unwrap_or("default");
    let template = serde_json::from_value::<kith_api::kinds::Template>(resource.spec["template"].clone());
    template.is_ok_and(|template| {
        let mut named = template.secrets();
        named.any(|name| guarded.contains(&format!("Secret/{namespace}/{name}")))
    })
}

/// The replicas `resource` wants placed: how many, what each asks for, where each may go.
pub(crate) fn wants(resource: &Resource) -> Option<(u32, Amount, Option<kith_api::kinds::Placement>)> {
    let spec = resource.spec.clone();
    match resource.kind.as_str() {
        "Workload" => {
            let spec: WorkloadSpec = serde_json::from_value(spec).ok()?;
            let amount = Amount::of_template(&spec.template);
            Some((spec.replicas.unwrap_or(1), amount, spec.placement))
        }
        // A NodeWorkload is bound by `every_node`, not placed.
        "NodeWorkload" => None,
        // A Job is run by one node, all of its runs; one that is over (as it is now, not
        // as it was before it was changed) needs no node.
        _ => {
            let over = resource.status.as_ref().is_some_and(|s| {
                let this = s["observedRevision"].as_u64() == resource.metadata.revision;
                this && s["state"] != "running" && !s["state"].is_null()
            });
            let spec: JobSpec = serde_json::from_value(spec).ok()?;
            (!over).then(|| (1, Amount::of_template(&spec.template), spec.placement))
        }
    }
}

/// Where a NodeWorkload's copies are: replica number to node name, one for each node that
/// matches. A node keeps its number while it matches; a new one takes the lowest free.
fn every_node(resource: &Resource, nodes: &[Node], grace: Duration, control: bool) -> Option<Map<String, Value>> {
    let mut spec: NodeWorkloadSpec = serde_json::from_value(resource.spec.clone()).ok()?;
    if control {
        spec.selector.insert(TRUST.into(), "control".into());
    }
    // NodeWorkloads skip ordinary placement. Check policy here, for drain previews too.
    for key in crate::policy::needs(&spec.template, false, true) {
        spec.selector.insert(format!("{ALLOWS}{key}"), "true".into());
    }
    let mut left = kith_sched::node_workload(nodes, &spec.selector, grace);
    let old = resource.status.as_ref().and_then(|s| s["nodes"].as_object());
    let mut bound: Map<String, Value> = old.into_iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect();
    bound.retain(|_, node| node.as_str().is_some_and(|node| left.contains(&node.to_string())));
    left.retain(|name| !bound.values().any(|node| node == name.as_str()));
    let mut number = 0;
    for name in left {
        while bound.contains_key(&number.to_string()) {
            number += 1;
        }
        bound.insert(number.to_string(), name.into());
    }
    Some(bound)
}

/// For a node name: what it has (CPUs, bytes), and for how long it has been lost.
type Seen<'a> = &'a dyn Fn(&str) -> (Option<(f64, f64)>, Option<Duration>);

/// The keys of the Secrets that are for control nodes only.
fn guarded(store: &Store) -> BTreeSet<String> {
    let secrets = store
        .list(Some("Secret"))
        .filter(|secret| secret.spec["trust"] == "control");
    secrets.map(Resource::key).collect()
}

/// The Workloads, Jobs and NodeWorkloads of the store, the ones that have copies on nodes.
fn owners(store: &Store) -> impl Iterator<Item = &Resource> {
    ["Workload", "Job", "NodeWorkload"]
        .into_iter()
        .flat_map(|kind| store.list(Some(kind)))
}

/// The OS update's cordon record: its taint, `noSchedule` (update.rs).
pub(crate) const UPDATE_CORDON: &str = "kith.dev/update";

/// The taints that record a cordon: the drain's and the OS update's.
/// Signed drain apply rule since format 10. A different result needs a new store format.
const CORDON_RECORDS: [&str; 2] = [kith_sched::DRAIN, UPDATE_CORDON];

/// Does a Node's spec carry the cordon record under `key`?
pub(crate) fn has_record(spec: &Value, key: &str) -> bool {
    spec["taints"]
        .as_array()
        .is_some_and(|taints| taints.iter().any(|taint| taint["key"] == key))
}

/// Puts a cordon record under `key`, with `effect`, on a Node's spec: the cordon itself
/// (`unschedulable`), unless one is there already, which the record then says an owner set
/// (`owner`). A node with a record under `key` already keeps it.
/// Signed drain apply rule since format 10. A different result needs a new store format.
pub(crate) fn cordon_on(spec: &mut Value, key: &str, effect: &str) {
    if has_record(spec, key) {
        return;
    }
    let mut taints = spec["taints"].as_array().cloned().unwrap_or_default();
    let owned = spec["unschedulable"] == true;
    let mut taint = json!({ "key": key, "effect": effect });
    if owned {
        taint["value"] = "owner".into();
    } else {
        spec["unschedulable"] = Value::Bool(true);
    }
    taints.push(taint);
    spec["taints"] = Value::Array(taints);
}

/// Does this cordon record say an owner set the cordon first? Its value is `owner`, or
/// `owner;plan:NAME` when an update plan put the record on (`update.rs`).
/// Signed drain apply rule since format 10. A different result needs a new store format.
fn owner_set(taint: &Value) -> bool {
    taint["value"]
        .as_str()
        .is_some_and(|value| value == "owner" || value.starts_with("owner;"))
}

/// Takes the cordon record under `key` off a Node's spec, and the cordon with it unless an
/// owner set it. When the record set the cordon and another record still holds it, that other
/// record now says it set it, so its own end takes the cordon off.
/// Signed drain apply rule since format 10. A different result needs a new store format.
pub(crate) fn cordon_off(spec: &mut Value, key: &str) {
    let Some(mut taints) = spec["taints"].as_array().cloned() else {
        return;
    };
    let Some(at) = taints.iter().position(|taint| taint["key"] == key) else {
        return;
    };
    let taint = taints.remove(at);
    let mut lift = !owner_set(&taint);
    let held = taints
        .iter_mut()
        .find(|taint| CORDON_RECORDS.contains(&taint["key"].as_str().unwrap_or_default()));
    if let Some(other) = held {
        if lift && let Some(rest) = other["value"].as_str().and_then(|v| v.strip_prefix("owner")) {
            // It no longer says an owner set the cordon; a plan stamp after it stays (`update.rs`).
            match rest.strip_prefix(';') {
                Some(stamp) => other["value"] = stamp.into(),
                None => {
                    other.as_object_mut().map(|other| other.remove("value"));
                }
            }
        }
        lift = false;
    }
    spec["taints"] = Value::Array(taints);
    if lift && let Some(spec) = spec.as_object_mut() {
        spec.remove("unschedulable");
    }
}

/// Puts the drain on a Node's spec: cordoned, and the `kith.dev/drain` NoExecute taint.
pub(crate) fn drain_on(spec: &mut Value) {
    cordon_on(spec, kith_sched::DRAIN, "noExecute");
}

/// Takes the drain off a Node's spec: its taint, and the cordon too unless an owner set it.
pub(crate) fn drain_off(spec: &mut Value) {
    cordon_off(spec, kith_sched::DRAIN);
}

/// What the scheduler is told of each node at `now`: its capacity, and for how long it has
/// been lost.
pub(crate) fn seen_at(shared: &Shared, now: Instant) -> impl Fn(&str) -> (Option<(f64, f64)>, Option<Duration>) + '_ {
    move |name: &str| {
        // Not heard from for a moment is not lost; too early to say is not lost either.
        let lost = shared.members.lost_for(name, now);
        let lost = lost.filter(|lost| *lost >= crate::members::GRACE);
        // A node that has never said what it has gets nothing new; what it has stays.
        let capacity = shared.members.capacity(name);
        (capacity, lost.or(capacity.is_none().then_some(Duration::ZERO)))
    }
}

/// Placement and what it was based on, from one store read: the nodes as they are, the replicas,
/// who holds which devices, and where each open migration goes, by replica id. A migration's
/// destination is not free for anything else while its record lives: `made` is worked out with
/// that slot taken, and a refusal reads the nodes as they are.
pub(crate) struct Decision {
    pub(crate) nodes: Vec<Node>,
    pub(crate) replicas: Vec<Replica>,
    /// Where the replicas that move go; `drained` adds what it asks, for the next one it looks at.
    pub(crate) incoming: std::cell::RefCell<BTreeMap<String, String>>,
    pub(crate) made: Plan,
    claims: crate::claims::Claims,
    seats: crate::seats::Holders,
}

/// The nodes, the replicas asked to be placed and where the scheduler puts them. `drain` is a
/// node to plan with its drain on, as `kith node drain` would leave it.
pub(crate) fn decide(store: &Store, seen: Seen, grace: Duration, drain: Option<&str>) -> Decision {
    let node = |node: &Resource| {
        let (capacity, lost_for) = seen(&node.metadata.name);
        let (cpu, memory) = capacity.unwrap_or_default();
        let mut value = node.spec.clone();
        if drain == Some(node.metadata.name.as_str()) {
            drain_on(&mut value);
        }
        let spec = serde_json::from_value::<NodeSpec>(value).ok()?;
        // A node that roams is away, not lost, however long: it keeps what it runs and
        // gets nothing new until it is back.
        let lost_for = lost_for.map(|lost| {
            if spec.roaming == Some(true) {
                Duration::ZERO
            } else {
                lost
            }
        });
        let mut labels = labels_of(store, node);
        let vms = node.status.as_ref().map_or(&Value::Null, |status| &status["vms"]);
        match vms.is_null() || vms["confidential"].is_string() {
            true => labels.insert(CONFIDENTIAL.into(), "true".into()),
            false => labels.remove(CONFIDENTIAL),
        };
        let trust = match spec.trust {
            Some(kith_api::kinds::Trust::Worker) => "worker",
            _ => "control",
        };
        labels.insert(TRUST.into(), trust.into());
        // And one for each thing its own policy allows (all of them, where it says none):
        // what a node says it refuses is not placed on it.
        let said = node
            .status
            .as_ref()
            .map(|status| crate::policy::Policy::said(&status["policy"]));
        for (_, key, _) in crate::policy::KEYS {
            let allowed = said.as_ref().is_none_or(|said| said.allows(key));
            let label = format!("{ALLOWS}{key}");
            if allowed {
                labels.insert(label, "true".into());
            } else {
                labels.remove(&label);
            }
        }
        Some(Node {
            name: node.metadata.name.clone(),
            labels,
            spec,
            capacity: Amount { cpu, memory },
            lost_for,
        })
    };
    let mut nodes: Vec<Node> = store.list(Some("Node")).filter_map(node).collect();
    // A seat's reserve is its holder's: the node has that much less for everything else, and
    // the holder is asked to fit only what it wants beyond it.
    let claims = crate::claims::resolve(store);
    let seats = crate::seats::holders(store, &claims);
    let (reserved, seated) = crate::seats::reserves(store, &seats);
    let less = |have: Amount, by: Option<&Amount>| Amount {
        cpu: (have.cpu - by.map_or(0.0, |by| by.cpu)).max(0.0),
        memory: (have.memory - by.map_or(0.0, |by| by.memory)).max(0.0),
    };
    for node in &mut nodes {
        node.capacity = less(node.capacity, reserved.get(&node.name));
    }
    let mounts = crate::volumes::resolve(store).owners;
    let guarded = guarded(store);
    let (mut replicas, mut waiting) = (Vec::new(), BTreeMap::new());
    let mut refused: BTreeMap<String, String> = BTreeMap::new();
    let mut sealed: BTreeSet<String> = BTreeSet::new();
    for resource in owners(store) {
        let Some((count, requests, mut placement)) = wants(resource) else {
            continue;
        };
        if control_only(&guarded, resource) {
            let (require, prefer) = Default::default();
            let placement = placement.get_or_insert(kith_api::kinds::Placement { require, prefer });
            placement.require.insert(TRUST.into(), "control".into());
        }
        // What of it a node's policy may refuse: it goes where all of that is allowed. (Not
        // its claimed Devices or its Volumes: those are on one node, which says so itself.)
        let template = crate::controller::template_of(resource).ok();
        // A confidential one goes where the processor can: a node that cannot would run none of it.
        if template
            .as_ref()
            .is_some_and(|(template, _)| template.confidential == Some(true))
        {
            let (require, prefer) = Default::default();
            let placement = placement.get_or_insert(kith_api::kinds::Placement { require, prefer });
            placement.require.insert(CONFIDENTIAL.into(), "true".into());
            if nodes.iter().any(|node| !node.labels.contains_key(CONFIDENTIAL)) {
                sealed.insert(resource.key());
            }
        }
        let ports = template
            .as_ref()
            .map_or(Vec::new(), |(template, _)| template.node_ports());
        let needs = template.map(|(template, _)| crate::policy::needs(&template, false, false));
        let needs = needs.unwrap_or_default();
        if !needs.is_empty() {
            let (require, prefer) = Default::default();
            let placement = placement.get_or_insert(kith_api::kinds::Placement { require, prefer });
            let allowed = needs.iter().map(|key| (format!("{ALLOWS}{key}"), "true".to_string()));
            placement.require.extend(allowed);
            let refusing = |node: &&Node| {
                needs
                    .iter()
                    .any(|key| !node.labels.contains_key(&format!("{ALLOWS}{key}")))
            };
            if nodes.iter().any(|node| refusing(&node)) {
                refused.insert(resource.key(), needs.join(", "));
            }
        }
        let key = resource.key();
        // Where its claimed hardware and its volumes are; one whose claims or volumes do not come
        // to one node waits, with the reason.
        // (And where its exit is.) A replica that has Volumes of its own (a StatefulSet's claims)
        // goes where they are, and one whose are not anywhere waits alone.
        let pin = |replica: u32| {
            let held = mounts.get(&key).map(|held| {
                held.as_ref()
                    .map_err(Clone::clone)
                    .and_then(|held| held.of_replica(replica))
            });
            let node = crate::volumes::together(claims.owners.get(&key), held.as_ref());
            node.and_then(|node| crate::exits::pinned(store, resource, node))
        };
        let own = matches!(mounts.get(&key), Some(Ok(held)) if !held.each.is_empty());
        let same = if own { None } else { Some(pin(0)) };
        // A Job that is running now: a drain leaves it where it runs.
        let running = resource.kind == "Job" && resource.status.as_ref().is_some_and(|s| s["state"] == "running");
        for replica in 0..count {
            let node = match same.clone().unwrap_or_else(|| pin(replica)) {
                Ok(node) => node,
                Err(why) => {
                    waiting.insert(format!("{key}#{replica}"), why);
                    continue;
                }
            };
            let bound = resource
                .status
                .as_ref()
                .and_then(|s| s["nodes"][replica.to_string()].as_str());
            replicas.push(Replica {
                id: format!("{key}#{replica}"),
                workload: key.clone(),
                // (A seat's reserve is its holder's first replica's.)
                requests: less(requests, seated.get(&key).filter(|_| replica == 0)),
                placement: placement.clone(),
                bound: bound.map(str::to_string),
                ports: ports.clone(),
                node,
                running,
            });
        }
    }
    // An open migration's slot on its destination: the plan is made with it taken (the replica
    // itself is still where it is bound until the switch).
    let mut incoming: BTreeMap<String, String> = BTreeMap::new();
    for resource in owners(store) {
        let Some(records) = resource
            .status
            .as_ref()
            .and_then(|s| s[crate::vm_migrate::RECORDS].as_object())
        else {
            continue;
        };
        for (replica, record) in records {
            // (Once it is its target's, the room it may have to go back to is what is kept.)
            let node = ["to", "from"][usize::from(record["phase"] == "starting")];
            if let (true, Some(to)) = (crate::vm_migrate::is_open(record), record[node].as_str()) {
                incoming.insert(format!("{}#{replica}", resource.key()), to.to_string());
            }
        }
    }
    let mut taken = nodes.clone();
    for replica in &replicas {
        let Some(to) = incoming.get(&replica.id) else { continue };
        if let Some(node) = taken.iter_mut().find(|node| node.name == *to) {
            node.capacity = less(node.capacity, Some(&replica.requests));
        }
    }
    let mut made = kith_sched::schedule(&taken, &replicas, grace);
    // (One that fits nowhere, and asks for what some node's policy refuses: said, so that
    // "missing required labels" is not all there is to go on.)
    for (id, why) in &mut made.unschedulable {
        // (A port that is had: which, and whose. A namespace learns nothing of another's by it.)
        let asks = replicas
            .iter()
            .find(|r| r.id == *id && why.contains(kith_sched::PORT_TAKEN));
        let had = asks.and_then(|asks| {
            replicas.iter().filter(|r| r.id != *id).find_map(|other| {
                let port = NodePort::clash(&asks.ports, &other.ports)?;
                let namespace = |id: &str| id.split('/').nth(1).map(str::to_string);
                let whose = match namespace(id) == namespace(&other.id) {
                    true => other.id.as_str(),
                    false => "another namespace",
                };
                Some(format!(
                    "; {port} of node {} is had by {whose}",
                    made.bind.get(&other.id)?
                ))
            })
        });
        why.push_str(&had.unwrap_or_default());
        let workload = id.rsplit_once('#').map_or(id.as_str(), |(workload, _)| workload);
        if sealed.contains(workload) {
            why.push_str(
                "; it is confidential, and goes only where the processor keeps a guest's memory encrypted (`status.vms.confidential` of a Node)",
            );
        }
        if let Some(needs) = refused.get(workload) {
            why.push_str(&format!(
                "; it asks for what a node's own policy may refuse ({needs}), and goes only where the Node's status.policy allows it"
            ));
        }
    }
    made.unschedulable.extend(waiting);
    Decision {
        nodes,
        replicas,
        incoming: incoming.into(),
        made,
        claims,
        seats,
    }
}

type Statuses = Vec<(String, Option<Value>)>;

pub(crate) fn plan(store: &Store, seen: Seen, grace: Duration) -> (Writes, Statuses) {
    let mut decision = decide(store, seen, grace, None);
    let mut claimed = crate::claims::writes(store, std::mem::take(&mut decision.claims));
    claimed.extend(crate::seats::writes(store, std::mem::take(&mut decision.seats)));
    let (nodes, made) = (&decision.nodes, &decision.made);
    // Ready: heard from, has said what it has, and not lost past the grace. A replica that is moving
    // keeps its node while that node is Ready, a drained one too: the drain is what moves it.
    let ready = |name: &str| nodes.iter().any(|node| node.name == name && node.lost_for.is_none());
    // Lost for longer than the grace, or deleted: what it ran is another's.
    let away = |name: &str| {
        let mut there = nodes.iter().filter(|node| node.name == name);
        !there.any(|node| node.lost_for.is_none_or(|lost| lost <= grace))
    };
    let now = crate::vm_migrate::now_secs();
    let guarded = guarded(store);
    let of = |key: &str, by_id: &BTreeMap<String, String>| {
        let mine = by_id.iter().filter_map(|(id, value)| {
            let (owner, replica) = id.rsplit_once('#')?;
            (owner == key).then(|| (replica.to_string(), Value::from(value.as_str())))
        });
        Value::Object(mine.collect())
    };
    let gone: BTreeSet<&str> = nodes
        .iter()
        .filter(|node| node.lost_for.is_some_and(|lost| lost > grace))
        .map(|node| node.name.as_str())
        .collect();
    let (mut fields, mut left) = (Vec::new(), Vec::new());
    for resource in owners(store) {
        let key = resource.key();
        let empty = json!({});
        let status = resource.status.as_ref().unwrap_or(&Value::Null);
        let mut changed = Map::new();
        // A Job that is over keeps the node that ran it.
        let mut want = Vec::new();
        if resource.kind == "NodeWorkload" {
            if let Some(bound) = every_node(resource, nodes, grace, control_only(&guarded, resource)) {
                want.push(("replicas", Value::from(bound.len())));
                want.push(("nodes", Value::Object(bound)));
            }
        } else if wants(resource).is_some() {
            // A replica with a migration record stays on its node until the switch, which moves it.
            let replicas = resource.spec["replicas"].as_u64().unwrap_or(1);
            // (A record whose spec changed, whose VM can no longer move, whose `to` is not Ready, or that
            // ran past its cap fails first: its replica is then placed as any other.)
            let records = status[crate::vm_migrate::RECORDS].clone();
            let records = crate::vm_migrate::recheck(store, &key, &resource.spec, records, &ready, &decision, now);
            let (mut bound, mut open) =
                crate::vm_migrate::switch(status, &records, of(&key, &made.bind), replicas, &ready, &away, now);
            crate::vm_migrate::drained(store, resource, &mut bound, &mut open, &ready, &decision, now);
            want.push(("nodes", bound));
            want.push(("unschedulable", of(&key, &made.unschedulable)));
            // Something to show when no node says anything (none yet, or none any more).
            if resource.kind == "Workload" {
                want.push(("replicas", Value::from(resource.spec["replicas"].as_u64().unwrap_or(1))));
                want.push((crate::vm_migrate::RECORDS, open));
                if store.fields() {
                    want.push(("off", crate::controller::off(resource, replicas)));
                }
            }
        }
        for (field, value) in want {
            let old = if status[field].is_null() {
                &empty
            } else {
                &status[field]
            };
            if *old != value {
                changed.insert(field.into(), value);
            }
        }
        if !changed.is_empty() {
            fields.push((key.clone(), changed));
        }
        // A node that is gone cannot take back what it said it runs. Neither can one that
        // was deleted.
        let units = status["containers"].as_array().into_iter().flatten();
        let said: BTreeSet<&str> = units.filter_map(|unit| unit["node"].as_str()).collect();
        let known = |name: &str| nodes.iter().any(|node| node.name == name);
        let stale = said.into_iter().filter(|name| gone.contains(name) || !known(name));
        left.extend(stale.map(|name| (name.to_string(), key.clone())));
    }
    ((fields, left), claimed)
}

/// Where each replicated Volume on a drained node (one with the drain record, and `extra`: a node
/// to plan with the drain on) goes with its Workloads: the node whose copy takes it over, or why
/// none can. Only a Volume whose every Workload then runs on another node goes: the scheduler is
/// asked with the primaries moved, and one that would not be placed there (a Job, which a drain
/// leaves, a Workload with a pin that stays, no room) keeps its Volume where it is.
/// `respect_errors`: a Volume whose last handover failed is not planned to go (the plan is shown
/// so; the leader, which asks again after a while, leaves this off).
pub(crate) fn handovers(
    store: &Store,
    seen: Seen,
    grace: Duration,
    extra: Option<&str>,
    respect_errors: bool,
) -> BTreeMap<String, Result<String, String>> {
    let away: BTreeSet<String> = store
        .list(Some("Node"))
        .filter(|node| has_record(&node.spec, kith_sched::DRAIN) || extra == Some(node.metadata.name.as_str()))
        .map(|node| node.metadata.name.clone())
        .collect();
    let mut plan = BTreeMap::new();
    let lost = |node: &str| seen(node).1;
    for (key, dir, _) in crate::volumes::replicated(store) {
        let status = store.get(&key).and_then(|volume| volume.status.as_ref());
        let requested = status.and_then(|s| s["move"].as_str());
        if !away.contains(&dir.node) && requested.is_none() {
            continue;
        }
        let error = status.and_then(|status| status["handover-error"]["why"].as_str());
        let idle = status.is_none_or(|status| status["handover"].is_null());
        let target = crate::replicas::handover_target(store, &key, &dir, &|node| away.contains(node), &lost);
        let target = match (target, error) {
            (Ok(to), Some(error)) if respect_errors && idle => {
                Err(format!("the copy on {to} could not be brought up to date: {error}"))
            }
            (target, _) => target,
        };
        plan.insert(key, target);
    }
    // Each pass moves the Volumes planned to go and looks at what the scheduler then does with
    // the Workloads that mount them; one that is not placed on another node holds its Volumes
    // back (more of them each time round, so it ends).
    while plan.values().any(Result::is_ok) {
        let made = decide(&flipped(store, &plan), seen, grace, extra).made;
        let mut held: BTreeMap<String, String> = BTreeMap::new();
        for (owner, mounted) in crate::volumes::resolve(store).owners {
            let Ok(mounted) = mounted else { continue };
            let dirs = mounted
                .volumes
                .values()
                .chain(mounted.each.values().flatten().flat_map(|own| own.dirs.values()));
            let keys: Vec<String> = dirs
                .map(|dir| format!("Volume/{}/{}", dir.namespace, dir.name))
                .filter(|key| plan.get(key).is_some_and(Result::is_ok))
                .collect();
            let count = store.get(&owner).and_then(wants).map_or(0, |(count, ..)| count);
            for replica in (0..count).map(|replica| format!("{owner}#{replica}")) {
                let placed = made.bind.get(&replica).filter(|node| !away.contains(*node));
                if placed.is_none() && !keys.is_empty() {
                    let why = made
                        .unschedulable
                        .get(&replica)
                        .map_or("it stays where it is", String::as_str);
                    held.extend(
                        keys.iter()
                            .map(|key| (key.clone(), format!("{owner} would not go with it: {why}"))),
                    );
                }
            }
        }
        if held.is_empty() {
            break;
        }
        plan.extend(held.into_iter().map(|(key, why)| (key, Err(why))));
    }
    plan
}

/// The store as it would be with each Volume of `plan` that goes at its new primary.
fn flipped(store: &Store, plan: &BTreeMap<String, Result<String, String>>) -> Store {
    let mut after = store.clone();
    for (key, to) in plan.iter().filter_map(|(key, to)| Some((key, to.as_ref().ok()?))) {
        let mut status = after
            .get(key)
            .and_then(|volume| volume.status.clone())
            .unwrap_or_default();
        status["primary"] = to.clone().into();
        let _ = after.set_status(key, Some(status));
    }
    after
}

/// What `kith node drain` would do to what runs on `node`, as the scheduler works it out with
/// the drain on: one line per Workload, Job and NodeWorkload that has a copy there now. A
/// Workload pinned by a replicated Volume moves with it, where [`handovers`] says it can.
pub(crate) fn drain_lines(store: &Store, seen: Seen, grace: Duration, node: &str) -> Vec<Value> {
    let handed = handovers(store, seen, grace, Some(node), true);
    let Decision {
        nodes, replicas, made, ..
    } = decide(&flipped(store, &handed), seen, grace, Some(node));
    let (mounts, served) = (
        crate::volumes::resolve(store).owners,
        crate::volumes::served(store, node),
    );
    let mut lines = Vec::new();
    for r in &replicas {
        let after = made.bind.get(&r.id).map(String::as_str);
        if r.bound.as_deref() != Some(node) && after != Some(node) {
            continue;
        }
        let (key, replica) = r.id.rsplit_once('#').unwrap_or((r.id.as_str(), "0"));
        // Why a Volume of it on this node keeps it there: the Volumes it mounts that are here.
        let held = mounts.get(key).and_then(|held| held.as_ref().ok());
        let held = held.and_then(|held| held.of_replica(replica.parse().unwrap_or(0)).ok());
        let here = held
            .iter()
            .flat_map(|held| held.volumes.values())
            .filter(|dir| dir.node == node);
        let here = here.filter(|dir| !served.contains(dir));
        let volumes: Vec<String> = here
            .map(|dir| {
                let volume = format!("Volume {}/{}", dir.namespace, dir.name);
                match handed.get(&format!("Volume/{}/{}", dir.namespace, dir.name)) {
                    Some(Err(why)) => format!("{volume}: {why}"),
                    Some(Ok(_)) => String::new(),
                    None if dir.namespace == crate::volumes::SYSTEM => {
                        format!("{volume} is a path on this node's host, with no copy anywhere else")
                    }
                    None => format!("{volume} has one copy only (replicas: 2 or more keeps another on a second node)"),
                }
            })
            .filter(|why| !why.is_empty())
            .collect();
        let (outcome, to, why) = match after {
            Some(to) if to == node && !volumes.is_empty() => ("stays", None, volumes.join("; ")),
            Some(to) if to == node => ("stays", None, made.stays.get(&r.id).cloned().unwrap_or_default()),
            Some(to) => ("moves", Some(to.to_string()), String::new()),
            None => (
                "unplaced",
                None,
                made.unschedulable.get(&r.id).cloned().unwrap_or_default(),
            ),
        };
        let if_lost = if r.node.is_some() {
            "waits for the node: pinned by its Volume or Device"
        } else if r.running {
            "starts over on another node once the node is lost, if one can take it"
        } else {
            "moves to another node once the node is lost, if one can take it"
        };
        lines.push(line(key.into(), Some(replica), outcome, to, why, if_lost));
    }
    let guarded = guarded(store);
    for resource in owners(store).filter(|resource| resource.kind == "NodeWorkload") {
        let Some(bound) = every_node(resource, &nodes, grace, control_only(&guarded, resource)) else {
            continue;
        };
        let had = resource.status.as_ref().and_then(|s| s["nodes"].as_object());
        let had = had.is_some_and(|m| m.values().any(|v| v.as_str() == Some(node)));
        let kept = bound.values().any(|v| v.as_str() == Some(node));
        if !had && !kept {
            continue;
        }
        let (outcome, why, if_lost) = if kept {
            (
                "stays",
                "one copy runs on each node its selector matches",
                "its copy waits for the node",
            )
        } else {
            (
                "removed",
                "another NoExecute taint is on the node",
                "its copy comes back when the node does",
            )
        };
        lines.push(line(resource.key(), None, outcome, None, why.into(), if_lost));
    }
    lines
}

/// What an OS update's drain of `node` waits for: each Workload replica the drain plan says
/// moves (or that is bound elsewhere already, with its old copy still on `node`), as
/// `Workload/NAMESPACE/NAME#N`, until every unit of it is ready on another node. A replica that
/// stays, and a Job, hold nothing.
pub(crate) fn drain_waits(store: &Store, seen: Seen, grace: Duration, node: &str) -> Vec<String> {
    let moves = drain_lines(store, seen, grace, node).into_iter();
    let moves = moves.filter(|line| line["kind"] == "Workload" && line["outcome"] == "moves");
    let mut held: BTreeSet<(String, u64)> = moves
        .filter_map(|line| {
            Some((
                line["key"].as_str()?.to_string(),
                line["replica"].as_str()?.parse().ok()?,
            ))
        })
        .collect();
    for workload in store.list(Some("Workload")) {
        let units = workload
            .status
            .as_ref()
            .and_then(|status| status["containers"].as_array());
        let units = units.into_iter().flatten();
        for unit in units.filter(|unit| unit["node"] == node) {
            let replica = unit["replica"].as_u64();
            let bound = replica.and_then(|replica| workload.status.as_ref()?["nodes"][replica.to_string()].as_str());
            if let (Some(replica), Some(bound)) = (replica, bound)
                && bound != node
            {
                held.insert((workload.key(), replica));
            }
        }
    }
    held.retain(|(key, replica)| {
        let status = store.get(key).and_then(|workload| workload.status.as_ref());
        let units = status.and_then(|status| status["containers"].as_array());
        let elsewhere: Vec<&Value> = units
            .into_iter()
            .flatten()
            .filter(|unit| unit["replica"].as_u64() == Some(*replica) && unit["node"] != node)
            .collect();
        // (A machine its guest switched off is as it is to be.)
        elsewhere.is_empty()
            || elsewhere
                .iter()
                .any(|unit| unit["ready"] != true && !crate::controller::is_off(unit))
    });
    held.into_iter()
        .map(|(key, replica)| format!("{key}#{replica}"))
        .collect()
}

/// One line of [`drain_lines`]: what a resource's copy on the drained node does.
fn line(key: String, replica: Option<&str>, outcome: &str, to: Option<String>, why: String, if_lost: &str) -> Value {
    let parts: Vec<&str> = key.split('/').collect();
    let namespace = (parts.len() == 3).then(|| parts[1]);
    json!({
        "kind": parts[0],
        "namespace": namespace,
        "key": key,
        "replica": replica,
        "outcome": outcome,
        "to": to,
        "why": why,
        "if_lost": if_lost,
    })
}

/// Schedule whenever the store changes and every few seconds (nodes come and go without
/// a change to the store), while this node leads.
pub async fn run(shared: Arc<Shared>, grace: Duration, mut stopping: watch::Receiver<bool>) {
    let mut generation = shared.generation.subscribe();
    // For each Volume whose handover failed: when that was last seen, how many in a row, and
    // whether its error is there now (a drain asks again after longer each time).
    // (The claims below, written from a snapshot, can undo what a node just said, a handover's
    // answer too: the ask then times out and is made again.)
    let mut failed: BTreeMap<String, (Instant, u32, bool)> = BTreeMap::new();
    loop {
        tokio::select! {
            _ = generation.changed() => {}
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
            _ = stopping.changed() => return,
        }
        let metrics = shared.raft.metrics().borrow().clone();
        if metrics.current_leader != Some(metrics.id) {
            continue;
        }
        let seen = seen_at(&shared, Instant::now());
        let (fields, left, claimed, (made, gone)) = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let ((fields, left), mut claimed) = plan(&state.store, &seen, grace);
            // The Volumes to make for claims that ask for one made, and those to remove at once
            // (data that stays, or a node that cannot remove it); the others' nodes remove the
            // data and then the Volume (`controller::tend_wipes`).
            let volumes = crate::volumes::provision(&state.store, &|node| seen(node).1.is_none());
            claimed.extend(crate::volumes::writes(&state.store));
            claimed.extend(crate::share::writes(&state.store));
            // Where each replicated volume is now, and on which nodes its copies are.
            let lost = |name: &str| seen(name).1;
            let mut fields = fields;
            fields.extend(crate::replicas::writes(&state.store, &lost, grace));
            // A drained node's replicated Volumes are handed to the copy that is current (the
            // handover asks it, then switches); one that failed is asked again after a while.
            // (Nothing is worked out while no node is drained and no Volume has a handover's field.)
            let store = &state.store;
            let draining = store
                .list(Some("Node"))
                .any(|node| has_record(&node.spec, kith_sched::DRAIN));
            let handing = store.list(Some("Volume")).any(|volume| {
                let status = volume.status.as_ref();
                status.is_some_and(|status| crate::replicas::HANDOVER.iter().any(|field| !status[*field].is_null()))
            });
            let plan = if draining || handing {
                handovers(store, &seen, grace, None, false)
            } else {
                BTreeMap::new()
            };
            let now = Instant::now();
            let errors = crate::replicas::failed(store);
            // A Volume that works again, or is no longer handed over, starts over.
            failed.retain(|key, _| plan.contains_key(key) || errors.contains_key(key));
            for (key, entry) in &mut failed {
                match (errors.contains_key(key), entry.2) {
                    (true, false) => *entry = (now, entry.1 + 1, true),
                    (false, _) => entry.2 = false,
                    _ => {}
                }
            }
            for key in errors.into_keys() {
                failed.entry(key).or_insert((now, 1, true));
            }
            let busy: BTreeSet<&str> = fields.iter().map(|(key, _)| key.as_str()).collect();
            let blocked = |key: &str| {
                let failing = failed.get(key);
                failing.is_some_and(|(at, count, _)| now.duration_since(*at) < crate::replicas::retry_after(*count))
            };
            let moves = crate::replicas::handover_writes(store, &plan, kith_api::store::now(), &blocked);
            let moves: Vec<_> = moves
                .into_iter()
                .filter(|(key, _)| !busy.contains(key.as_str()))
                .collect();
            fields.extend(moves);
            (fields, left, claimed, volumes)
        };
        // What a lost node ran stops counting as ready before its replicas get a new home.
        // (One that cannot be made is said, and holds nothing else back.)
        let gone = gone.into_iter().map(|key| Command::Delete { key });
        let made = made.into_iter().map(|volume| Command::Apply {
            resources: vec![volume],
            at: kith_api::store::now(),
        });
        let writes: Vec<Command> = gone.chain(made).collect();
        if !put_here(&shared, writes, "a Volume for a claim", false).await {
            continue;
        }
        let mut commands = Vec::new();
        for (node, key) in left {
            let statuses = vec![(key, None)];
            commands.push(Command::Report { node, statuses });
        }
        // Each DeviceClaim says where it is and who holds it, each VolumeClaim and Volume what it is
        // bound to (only when that changed). Before the fields: a Volume's whole status, worked
        // out from what was there, must not undo where its copies were just said to be.
        if !claimed.is_empty() {
            commands.push(Command::Status { statuses: claimed });
        }
        if !fields.is_empty() {
            commands.push(Command::Patch { statuses: fields });
        }
        if !put_here(&shared, commands, "scheduling", true).await {
            continue;
        }
    }
}

/// Puts a round's writes in the log, in order, as the leader that planned them: never passed on
/// to a new leader, which would overwrite what it did from its own view. `false` once this node
/// leads no more: nothing after that is written, and the next round plans again from its view. A
/// write that fails is said (`what`), and ends the writes when `stop`.
pub(crate) async fn put_here(shared: &Shared, writes: Vec<Command>, what: &str, stop: bool) -> bool {
    for command in writes {
        let leads = match command {
            Command::Apply { .. } | Command::Delete { .. } => {
                shared.submit_node_here(command).await.map_err(|e| e.to_string())
            }
            _ => shared.write_here(command).await,
        };
        match leads {
            Ok(true) => {}
            Ok(false) => return false,
            Err(e) => {
                eprintln!("kithd: {what}: {e}");
                if stop {
                    break;
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_round_planned_by_a_node_that_leads_no_more_writes_nothing() {
        let ca = crate::pki::Ca::create().unwrap();
        let shared = crate::cluster::pinned_peer::shared_with(
            "sched-lost",
            crate::cluster::pinned_peer::node(&ca, "sched-lost"),
            &[],
        )
        .await;
        let text = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {name: planned}\nspec: {data: {a: b}}\n";
        let planned = Resource::from_source(text).unwrap().remove(0).unwrap();
        let apply = Command::Apply {
            resources: vec![planned],
            at: kith_api::store::now(),
        };
        let started = Instant::now();
        assert!(!put_here(&shared, vec![apply], "test", true).await, "the round went on");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "waited {:?}",
            started.elapsed()
        );
        assert!(
            shared
                .store
                .lock()
                .unwrap()
                .store
                .get("ConfigMap/default/planned")
                .is_none()
        );
    }

    // Most scheduling tests only inspect placement.
    fn plan(store: &Store, seen: Seen, grace: Duration) -> Writes {
        super::plan(store, seen, grace).0
    }

    fn seat_round_store() -> Store {
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Device
metadata: { name: a-input }
spec: { node: a, class: input, path: /dev/input/event0 }
---
apiVersion: kith.dev/v1
kind: Seat
metadata: { name: a-seat0, labels: { kith.dev/namespaces: default } }
spec: { node: a, devices: [a-input], reserve: { cpu: 1 } }
---
apiVersion: kith.dev/v1
kind: DeviceClaim
metadata: { name: desk }
spec: { seat: a-seat0 }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: session }
spec: { template: { exec: [{ name: run, command: [sleep, inf] }], deviceClaims: [desk] } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: batch }
spec: { template: { exec: [{ name: run, command: [sleep, inf] }], yieldTo: { seat: a-seat0, when: [fullscreen] } } }
";
        let mut store = Store::default();
        for item in Resource::from_source(source).unwrap() {
            store.apply(item.unwrap()).unwrap();
        }
        store
            .set_status("Seat/a-seat0", Some(json!({"activity":"fullscreen"})))
            .unwrap();
        store
    }

    #[test]
    fn seats_take_the_resolved_claims() {
        let store = seat_round_store();
        let there = |_: &str| (Some((4.0, 8e9)), None);
        crate::claims::RESOLUTIONS.set(0);
        let ((fields, _), statuses) = super::plan(&store, &there, Duration::from_secs(300));
        assert_eq!(crate::claims::RESOLUTIONS.get(), 1);
        assert!(
            fields
                .iter()
                .any(|(key, fields)| key == "Workload/default/session" && fields["nodes"]["0"] == "a")
        );
        assert!(statuses.iter().any(|(key, _)| key == "DeviceClaim/default/desk"));
        assert!(!statuses.iter().any(|(key, _)| key == "Seat/a-seat0"));
    }

    const CLUSTER: &str = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: web }
spec:
  replicas: 2
  template:
    exec: [{ name: run, command: [sleep, inf], resources: { cpu: 1, memory: 1Gi } }]
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: big }
spec:
  template:
    exec: [{ name: run, command: [sleep, inf], resources: { cpu: 64, memory: 1Gi } }]
---
apiVersion: kith.dev/v1
kind: Job
metadata: { name: once }
spec:
  template:
    exec: [{ name: run, command: ['true'] }]
";

    #[test]
    fn trust_keeps_what_asks_for_control_nodes_off_a_worker() {
        // b is a worker, whatever label it was given.
        let cluster = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b, labels: { kith.dev/trust: control } }
spec: { trust: worker }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: key }
spec: { trust: control, data: { k: v } }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: any }
spec: { data: { k: v } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: plain }
spec:
  replicas: 2
  template:
    exec: [{ name: run, command: [sleep, inf], env: [{ name: K, secret: { name: any, key: k } }] }]
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: asks }
spec:
  replicas: 2
  placement: { require: { kith.dev/trust: control } }
  template:
    exec: [{ name: run, command: [sleep, inf] }]
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: named }
spec:
  replicas: 2
  template:
    exec: [{ name: run, command: [sleep, inf], env: [{ name: K, secret: { name: key, key: k } }] }]
---
apiVersion: kith.dev/v1
kind: NodeWorkload
metadata: { name: each }
spec:
  template:
    exec: [{ name: run, command: [sleep, inf] }]
---
apiVersion: kith.dev/v1
kind: NodeWorkload
metadata: { name: each-named }
spec:
  template:
    exec: [{ name: run, command: [sleep, inf], env: [{ name: K, secret: { name: key, key: k } }] }]
";
        let mut store = Store::default();
        for resource in Resource::from_source(cluster).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        let nodes = |key: &str| {
            let of = fields
                .iter()
                .find(|(of, _)| of == key)
                .unwrap_or_else(|| panic!("{key}: {fields:?}"));
            of.1["nodes"].clone()
        };
        assert_eq!(nodes("Workload/default/plain"), json!({ "0": "a", "1": "b" }));
        // Asked for in `placement`, or by a Secret it names that is for control nodes.
        assert_eq!(nodes("Workload/default/asks"), json!({ "0": "a", "1": "a" }));
        assert_eq!(nodes("Workload/default/named"), json!({ "0": "a", "1": "a" }));
        assert_eq!(nodes("NodeWorkload/default/each"), json!({ "0": "a", "1": "b" }));
        assert_eq!(nodes("NodeWorkload/default/each-named"), json!({ "0": "a" }));
    }

    #[test]
    fn per_replica_volumes_place_each_replica_on_its_own_and_one_without_waits_alone() {
        // Replica 0's Volume is on a, 1's on b, 2's is nowhere (its node was removed, say).
        let cluster = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: data-db-0 }
spec: { node: a, path: d0 }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: data-db-1 }
spec: { node: b, path: d1 }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: db }
spec:
  replicas: 3
  template:
    containers: [{ name: run, image: img, volumeMounts: [{ volume: data-db, perReplica: true, path: /d }] }]
";
        let mut store = Store::default();
        for resource in Resource::from_source(cluster).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        let (_, db) = fields.iter().find(|(key, _)| key == "Workload/default/db").unwrap();
        assert_eq!(db["nodes"], json!({ "0": "a", "1": "b" }));
        let wait = db["unschedulable"]["2"].as_str().unwrap();
        assert!(wait.contains("data-db-2"), "{wait}");
    }

    #[test]
    fn a_workload_that_mounts_volumes_is_placed_by_them_and_a_bad_mount_waits_saying_why() {
        let node = |name: &str| {
            format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{}}\n---\n")
        };
        let workload = |name: &str, volume: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: {name} }}\nspec:\n  template:\n    containers: [{{ name: run, image: img, volumeMounts: [{{ volume: {volume}, path: /d }}] }}]\n---\n"
            )
        };
        let volume =
            "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: data }\nspec: { node: b, path: d }\n---\n";
        let claim = "apiVersion: kith.dev/v1\nkind: VolumeClaim\nmetadata: { name: want }\nspec: { size: 1Gi, selector: { zone: nowhere } }\n---\n";
        let cluster = [
            node("a"),
            node("b"),
            volume.into(),
            claim.into(),
            workload("db", "data"),
        ]
        .concat()
            + &workload("lost", "nowhere")
            + &workload("claimed", "want");
        let mut store = Store::default();
        for resource in Resource::from_source(cluster.trim_end_matches("---\n")).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        let of = |name: &str| -> Value {
            let found = fields
                .iter()
                .find(|(key, _)| key == &format!("Workload/default/{name}"));
            found.unwrap().1.clone().into()
        };
        // Both nodes are free, and the Volume is on b: that is where it goes.
        assert_eq!(of("db")["nodes"], json!({ "0": "b" }));
        // A mount of no Volume or claim, and of a claim bound to none, wait and say which.
        assert_eq!(of("lost")["nodes"], Value::Null);
        assert!(
            of("lost")["unschedulable"]["0"].as_str().unwrap().contains("nowhere"),
            "{:?}",
            of("lost")
        );
        let said = of("claimed")["unschedulable"]["0"].as_str().unwrap().to_string();
        assert!(said.contains("VolumeClaim want"), "{said}");
    }

    #[test]
    fn a_replica_whose_volume_is_on_a_node_that_is_not_ready_or_not_there_waits() {
        // Replica 0's Volume is on a (ready), 1's on b (not ready), 2's on `gone` (no Node).
        // None of them is started on an empty Volume on a.
        let cluster = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: data-db-0 }
spec: { node: a, path: d0 }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: data-db-1 }
spec: { node: b, path: d1 }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: data-db-2 }
spec: { node: gone, path: d2 }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: db }
spec:
  replicas: 3
  template:
    containers: [{ name: run, image: img, volumeMounts: [{ volume: data-db, perReplica: true, path: /d }] }]
";
        let mut store = Store::default();
        for resource in Resource::from_source(cluster).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        // (`b` has been lost for longer than the grace.)
        let there = |node: &str| match node {
            "b" => (None, Some(Duration::from_secs(600))),
            _ => (Some((4.0, 8e9)), None),
        };
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        let (_, db) = fields.iter().find(|(key, _)| key == "Workload/default/db").unwrap();
        assert_eq!(db["nodes"], json!({ "0": "a" }), "{db:?}");
        for replica in ["1", "2"] {
            assert!(db["unschedulable"][replica].is_string(), "{replica}: {db:?}");
        }
    }

    #[test]
    fn replicas_follow_the_nodes_and_stay_on_a_roaming_one() {
        let mut store = Store::default();
        for resource in Resource::from_source(CLUSTER).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let minutes = |m: u64| Duration::from_secs(60 * m);
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let write = |store: &mut Store, (fields, left): Writes| {
            let done = kith_store::run(store, Command::Patch { statuses: fields });
            done.unwrap();
            for (node, key) in left {
                let statuses = vec![(key, None)];
                kith_store::run(store, Command::Report { node, statuses }).unwrap();
            }
        };
        let status = |store: &Store, key: &str| store.get(key).unwrap().status.clone().unwrap();

        // One replica on each node; what fits nowhere says why; a Job gets its one node.
        let first = plan(&store, &there, minutes(5));
        write(&mut store, first);
        let web = status(&store, "Workload/default/web");
        assert_eq!(web["nodes"], json!({ "0": "a", "1": "b" }));
        assert_eq!((&web["unschedulable"], &web["replicas"]), (&Value::Null, &json!(2)));
        let big = status(&store, "Workload/default/big");
        assert_eq!(big["nodes"], Value::Null);
        assert!(big["unschedulable"]["0"].is_string(), "{big}");
        assert!(status(&store, "Job/default/once")["nodes"]["0"].is_string());
        // Nothing more to write.
        assert_eq!(plan(&store, &there, minutes(5)), (vec![], vec![]));

        // b says what it runs, then is lost: for a minute nothing moves; past the grace
        // its replica goes to a, and what b said it runs is taken out.
        let says = Some(json!({ "replicas": 2, "containers": [{ "name": "run", "replica": 1, "ready": true }] }));
        let statuses = vec![("Workload/default/web".to_string(), says)];
        kith_store::run(
            &mut store,
            Command::Report {
                node: "b".into(),
                statuses,
            },
        )
        .unwrap();
        let lost = |m: u64| move |name: &str| (Some((4.0, 8e9)), (name == "b").then(|| minutes(m)));
        let (fields, left) = plan(&store, &lost(1), minutes(5));
        assert!(
            fields.iter().all(|(_, changed)| !changed.contains_key("nodes")),
            "{fields:?}"
        );
        assert_eq!(left, vec![]);
        // Were b a node that roams (a laptop), it would be away, not lost: nothing moves.
        let mut roams = store.clone();
        let mut b = roams.get("Node/b").unwrap().clone();
        b.spec["roaming"] = true.into();
        roams.apply(b).unwrap();
        let (fields, _) = plan(&roams, &lost(600), minutes(5));
        assert!(
            fields.iter().all(|(_, changed)| !changed.contains_key("nodes")),
            "roaming: {fields:?}"
        );
        let moved = plan(&store, &lost(6), minutes(5));
        write(&mut store, moved);
        let web = status(&store, "Workload/default/web");
        assert_eq!(web["nodes"], json!({ "0": "a", "1": "a" }));
        assert_eq!((&web["containers"], &web["ready"]), (&json!([]), &json!(0)));

        // A Job that is over keeps its node and is not placed again.
        let over = Command::Patch {
            statuses: vec![(
                "Job/default/once".into(),
                Map::from_iter([
                    ("state".to_string(), "succeeded".into()),
                    ("observedRevision".to_string(), 1.into()),
                ]),
            )],
        };
        kith_store::run(&mut store, over).unwrap();
        let nobody = |_: &str| (None, Some(minutes(60)));
        let (fields, _) = plan(&store, &nobody, minutes(5));
        assert!(fields.iter().all(|(key, _)| key != "Job/default/once"), "{fields:?}");

        // A node that has never said what it has gets nothing new, and keeps what it has;
        // a Workload scaled to nothing says so though no node reports on it any more.
        let quiet = |name: &str| {
            (
                (name == "a").then_some((4.0, 8e9)),
                (name == "b").then_some(Duration::ZERO),
            )
        };
        let mut scaled = store.get("Workload/default/web").unwrap().clone();
        scaled.spec["replicas"] = 3.into();
        scaled.metadata.revision = None;
        store.apply(scaled.clone()).unwrap();
        let grown = plan(&store, &quiet, minutes(5));
        write(&mut store, grown);
        let web = status(&store, "Workload/default/web");
        assert_eq!((&web["nodes"]["2"], &web["replicas"]), (&json!("a"), &json!(3)));
        scaled.spec["replicas"] = 0.into();
        scaled.metadata.revision = None;
        store.apply(scaled).unwrap();
        let none = plan(&store, &quiet, minutes(5));
        write(&mut store, none);
        let web = status(&store, "Workload/default/web");
        assert_eq!((&web["nodes"], &web["replicas"]), (&json!({}), &json!(0)));
    }

    #[test]
    fn a_node_workload_has_a_copy_on_every_matching_node() {
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a, labels: { disk: ssd } }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b, labels: { disk: ssd } }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: c }
spec: {}
---
apiVersion: kith.dev/v1
kind: NodeWorkload
metadata: { name: agent }
spec:
  selector: { disk: ssd }
  template:
    exec: [{ name: run, command: [sleep, inf] }]
";
        let mut store = Store::default();
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let pass = |store: &mut Store, seen: Seen| {
            let (fields, left) = plan(store, seen, Duration::from_secs(300));
            assert_eq!(left, vec![]);
            let wrote = !fields.is_empty();
            kith_store::run(store, Command::Patch { statuses: fields }).unwrap();
            wrote
        };
        let status = |store: &Store| store.get("NodeWorkload/default/agent").unwrap().status.clone().unwrap();
        let label = |store: &mut Store, name: &str, labels: Value| {
            let mut node = store.get(&format!("Node/{name}")).unwrap().clone();
            node.metadata.labels = serde_json::from_value(labels).unwrap();
            node.metadata.revision = None;
            store.apply(node).unwrap();
        };

        // a and b match; c does not. A second pass has nothing to write.
        assert!(pass(&mut store, &there));
        let first = status(&store);
        assert_eq!(
            (&first["nodes"], &first["replicas"]),
            (&json!({ "0": "a", "1": "b" }), &json!(2))
        );
        assert!(!pass(&mut store, &there));

        // c matches too: it takes the next number; a and b keep theirs.
        label(&mut store, "c", json!({ "disk": "ssd" }));
        assert!(pass(&mut store, &there));
        assert_eq!(status(&store)["nodes"], json!({ "0": "a", "1": "b", "2": "c" }));

        // a stops matching: its number is free, the others keep theirs, then a new node takes it.
        label(&mut store, "a", json!({}));
        assert!(pass(&mut store, &there));
        let after = status(&store);
        assert_eq!(
            (&after["nodes"], &after["replicas"]),
            (&json!({ "1": "b", "2": "c" }), &json!(2))
        );
        label(&mut store, "a", json!({ "disk": "ssd" }));
        assert!(pass(&mut store, &there));
        assert_eq!(status(&store)["nodes"], json!({ "0": "a", "1": "b", "2": "c" }));

        // A node lost past the grace loses its copy, and what it said it runs is taken out.
        let lost = |name: &str| (Some((4.0, 8e9)), (name == "b").then(|| Duration::from_secs(600)));
        let says = json!({ "replicas": 3, "containers": [{ "name": "run", "replica": 1, "ready": true }] });
        let report = Command::Report {
            node: "b".into(),
            statuses: vec![("NodeWorkload/default/agent".to_string(), Some(says))],
        };
        kith_store::run(&mut store, report).unwrap();
        let (fields, left) = plan(&store, &lost, Duration::from_secs(300));
        assert_eq!(left, vec![("b".to_string(), "NodeWorkload/default/agent".to_string())]);
        kith_store::run(&mut store, Command::Patch { statuses: fields }).unwrap();
        assert_eq!(status(&store)["nodes"], json!({ "0": "a", "2": "c" }));
    }

    #[test]
    fn a_workload_with_a_claim_goes_to_its_devices_node_and_a_second_holder_waits() {
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Device
metadata: { name: b-gpu-card0 }
spec: { node: b, class: gpu, path: /dev/dri/card0 }
---
apiVersion: kith.dev/v1
kind: DeviceClaim
metadata: { name: gpu }
spec: { device: b-gpu-card0 }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: one }
spec: { template: { exec: [{ name: run, command: [sleep, inf] }], deviceClaims: [gpu] } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: two }
spec: { template: { exec: [{ name: run, command: [sleep, inf] }], deviceClaims: [gpu] } }
";
        let mut store = Store::default();
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        kith_store::run(&mut store, Command::Patch { statuses: fields }).unwrap();
        let statuses = crate::claims::writes(&store, crate::claims::resolve(&store));
        kith_store::run(&mut store, Command::Status { statuses }).unwrap();
        let status = |key: &str| store.get(key).unwrap().status.clone().unwrap();
        assert_eq!(status("Workload/default/one")["nodes"], json!({ "0": "b" }));
        let two = status("Workload/default/two");
        assert!(two["nodes"].is_null(), "no node yet: {two}");
        assert_eq!(
            two["unschedulable"]["0"],
            "waiting for DeviceClaim gpu, held by Workload/default/one"
        );
        let held = status("DeviceClaim/default/gpu");
        assert_eq!(
            held,
            json!({ "node": "b", "devices": ["b-gpu-card0"], "holders": ["Workload/default/one"] })
        );
        // Nothing more to write.
        assert_eq!(plan(&store, &there, Duration::from_secs(300)), (vec![], vec![]));
        assert!(crate::claims::writes(&store, crate::claims::resolve(&store)).is_empty());
    }

    #[test]
    fn a_seat_reserve_is_its_holders_and_the_others_fit_in_what_is_left() {
        let unit = |cpu: u32| format!("exec: [{{ name: run, command: [sleep, inf], resources: {{ cpu: {cpu} }} }}]");
        let source = format!(
            "
apiVersion: kith.dev/v1
kind: Node
metadata: {{ name: a }}
spec: {{}}
---
apiVersion: kith.dev/v1
kind: Device
metadata: {{ name: a-gpu-card0 }}
spec: {{ node: a, class: gpu, path: /dev/dri/card0 }}
---
apiVersion: kith.dev/v1
kind: Seat
metadata: {{ name: a-seat0, labels: {{ kith.dev/namespaces: default }} }}
spec: {{ node: a, devices: [a-gpu-card0], reserve: {{ cpu: 2 }} }}
---
apiVersion: kith.dev/v1
kind: DeviceClaim
metadata: {{ name: desk }}
spec: {{ seat: a-seat0 }}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: {{ name: desktop }}
spec: {{ template: {{ {}, deviceClaims: [desk] }} }}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: {{ name: fits }}
spec: {{ template: {{ {} }} }}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: {{ name: toobig }}
spec: {{ template: {{ {} }} }}
",
            unit(3),
            unit(1),
            unit(3)
        );
        let mut store = Store::default();
        for resource in Resource::from_source(&source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        // Four CPUs, two of them the seat's: its holder (3) has the two and fits its third; of the
        // other two, one goes to `fits` and three are not there for `toobig`.
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        kith_store::run(&mut store, Command::Patch { statuses: fields }).unwrap();
        let status = |key: &str| store.get(key).unwrap().status.clone().unwrap();
        assert_eq!(status("Workload/default/desktop")["nodes"], json!({ "0": "a" }));
        assert_eq!(status("Workload/default/fits")["nodes"], json!({ "0": "a" }));
        let toobig = status("Workload/default/toobig");
        assert!(
            toobig["nodes"].is_null() && toobig["unschedulable"]["0"].is_string(),
            "{toobig}"
        );
    }

    #[test]
    fn node_workload_bindings_follow_the_nodes_policy() {
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a, labels: { kith.dev/policy-allows-hostUsers: 'true' } }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: NodeWorkload
metadata: { name: agent }
spec:
  template:
    pod: true
    containers: [{ name: web, image: x, userNamespaces: true }]
";
        let owner = "NodeWorkload/default/agent";
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let mut store = drained_store(source, &[]);
        let mut bound = |policy: Value| {
            store.set_status("Node/a", Some(json!({ "policy": policy }))).unwrap();
            let (fields, _) = plan(&store, &there, Duration::from_secs(300));
            kith_store::run(&mut store, Command::Patch { statuses: fields }).unwrap();
            store.get(owner).unwrap().status.clone().unwrap()
        };
        let first = bound(Value::Null);
        assert_eq!(first["nodes"], json!({ "0": "a", "1": "b" }));
        for policy in [
            crate::policy::Policy::hardened().status(),
            json!({ "hostUsers": false }),
            json!({ "unconfined": false }),
        ] {
            let kept = bound(policy);
            assert_eq!(kept["nodes"], json!({ "1": "b" }));
            assert_eq!(kept["replicas"], 1);
        }
        assert_eq!(bound(Value::Null)["nodes"], first["nodes"]);
    }

    /// The store as `kith node drain a` leaves it: `a` cordoned and under the `kith.dev/drain`
    /// NoExecute taint, with what runs on it given as statuses.
    fn drained_store(source: &str, statuses: &[(&str, Value)]) -> Store {
        let mut store = Store::default();
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        for (key, status) in statuses {
            store.set_status(key, Some(status.clone())).unwrap();
        }
        store
    }

    const DRAINED: &str = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: { unschedulable: true, taints: [{ key: kith.dev/drain, effect: noExecute }] }
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Device
metadata: { name: a-gpu-card0 }
spec: { node: a, class: gpu, path: /dev/dri/card0 }
---
apiVersion: kith.dev/v1
kind: DeviceClaim
metadata: { name: gpu }
spec: { device: a-gpu-card0 }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: pinned }
spec: { template: { exec: [{ name: run, command: [sleep, inf] }], deviceClaims: [gpu] } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: web }
spec:
  replicas: 2
  template:
    exec: [{ name: run, command: [sleep, inf], resources: { cpu: 1, memory: 1Gi } }]
---
apiVersion: kith.dev/v1
kind: Job
metadata: { name: batch }
spec: { template: { exec: [{ name: run, command: [sleep, inf] }] } }
";

    #[test]
    fn drain_moves_what_can_move_and_keeps_a_pinned_replica_and_a_running_job() {
        let store = drained_store(
            DRAINED,
            &[
                ("Workload/default/web", json!({ "nodes": { "0": "a", "1": "a" } })),
                ("Workload/default/pinned", json!({ "nodes": { "0": "a" } })),
                (
                    "Job/default/batch",
                    json!({ "state": "running", "nodes": { "0": "a" } }),
                ),
            ],
        );
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        // (Only the `nodes` field is looked at: a drain changes where a thing runs, not its count.)
        let nodes = |key: &str| {
            fields
                .iter()
                .find(|(of, _)| of == key)
                .and_then(|(_, f)| f.get("nodes").cloned())
        };
        assert_eq!(nodes("Workload/default/web"), Some(json!({ "0": "b", "1": "b" })));
        assert_eq!(
            nodes("Workload/default/pinned"),
            None,
            "pinned by its Device: stays on a"
        );
        assert_eq!(
            nodes("Job/default/batch"),
            None,
            "a running Job is not moved by a drain"
        );
    }

    /// What an OS update's drain waits for: the replicas the drain plan says move, until each is
    /// ready on another node. One that stays (pinned, a Job) never holds it.
    #[test]
    fn update_drain_moves_what_the_plan_says_moves() {
        let source = DRAINED.replace(
            "spec: { unschedulable: true, taints: [{ key: kith.dev/drain, effect: noExecute }] }",
            "spec: {}",
        );
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let waits = |store: &Store| drain_waits(store, &there, Duration::from_secs(300), "a");
        let unit = |replica: u32, node: &str, ready: bool| json!({ "replica": replica, "node": node, "ready": ready });
        let web =
            |nodes: Value, units: Vec<Value>| ("Workload/default/web", json!({ "nodes": nodes, "containers": units }));
        let pinned = (
            "Workload/default/pinned",
            json!({ "nodes": { "0": "a" }, "containers": [unit(0, "a", true)] }),
        );
        let job = (
            "Job/default/batch",
            json!({ "state": "running", "nodes": { "0": "a" } }),
        );
        // Both replicas run on a: both move (the pinned one and the Job stay, and hold nothing).
        let both = [unit(0, "a", true), unit(1, "a", true)];
        let store = drained_store(
            &source,
            &[
                web(json!({ "0": "a", "1": "a" }), both.to_vec()),
                pinned.clone(),
                job.clone(),
            ],
        );
        assert_eq!(waits(&store), ["Workload/default/web#0", "Workload/default/web#1"]);
        // One is ready on b already (a unit that is not ready does not count).
        let one = [
            unit(0, "a", true),
            unit(0, "b", true),
            unit(1, "a", true),
            unit(1, "b", false),
        ];
        let store = drained_store(
            &source,
            &[
                web(json!({ "0": "a", "1": "a" }), one.to_vec()),
                pinned.clone(),
                job.clone(),
            ],
        );
        assert_eq!(waits(&store), ["Workload/default/web#1"]);
        // The drain is on and the replicas are bound to b: the old copy on a still counts until
        // the new one is ready.
        let rebound = [unit(0, "a", true), unit(0, "b", true), unit(1, "a", true)];
        let store = drained_store(
            &source,
            &[
                web(json!({ "0": "b", "1": "b" }), rebound.to_vec()),
                pinned.clone(),
                job.clone(),
            ],
        );
        assert_eq!(waits(&store), ["Workload/default/web#1"]);
        // All of them run on b: nothing is waited for, though the pinned replica and the Job
        // are still on a.
        let all = [unit(0, "b", true), unit(1, "b", true)];
        let store = drained_store(
            &source,
            &[web(json!({ "0": "b", "1": "b" }), all.to_vec()), pinned, job],
        );
        assert!(waits(&store).is_empty(), "{:?}", waits(&store));
    }

    #[test]
    fn drain_keeps_a_replica_that_no_other_node_can_take() {
        // `big` asks for 64 CPUs and b has 4: a is its last node, so it stays and is said so.
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: { unschedulable: true, taints: [{ key: kith.dev/drain, effect: noExecute }] }
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: big }
spec: { template: { exec: [{ name: run, command: [sleep, inf], resources: { cpu: 64, memory: 1Gi } }] } }
";
        let store = drained_store(source, &[("Workload/default/big", json!({ "nodes": { "0": "a" } }))]);
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        let moved = fields
            .iter()
            .find(|(key, _)| key == "Workload/default/big")
            .and_then(|(_, f)| f.get("nodes"));
        assert!(moved.is_none(), "{fields:?}");
    }

    #[test]
    fn drain_leaves_a_node_workload_copy_on_the_drained_node() {
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: { unschedulable: true, taints: [{ key: kith.dev/drain, effect: noExecute }] }
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: NodeWorkload
metadata: { name: each }
spec: { template: { exec: [{ name: run, command: [sleep, inf] }] } }
";
        let copies = json!({ "0": "a", "1": "b" });
        let store = drained_store(source, &[("NodeWorkload/default/each", json!({ "nodes": copies }))]);
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        let moved = fields
            .iter()
            .find(|(key, _)| key == "NodeWorkload/default/each")
            .and_then(|(_, f)| f.get("nodes"));
        assert!(moved.is_none(), "{fields:?}");
    }

    #[test]
    fn a_taint_other_than_the_drain_still_moves_a_running_job() {
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a }
spec: { taints: [{ key: example.dev/other, effect: noExecute }] }
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Job
metadata: { name: batch }
spec: { template: { exec: [{ name: run, command: [sleep, inf] }] } }
";
        let store = drained_store(
            source,
            &[(
                "Job/default/batch",
                json!({ "state": "running", "nodes": { "0": "a" } }),
            )],
        );
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        let nodes = fields
            .iter()
            .find(|(of, _)| of == "Job/default/batch")
            .map(|(_, f)| f["nodes"].clone());
        assert_eq!(nodes, Some(json!({ "0": "b" })));
    }

    /// A cordon record takes off only the cordon it set: an owner's cordon stays, and so does
    /// one a drain or an OS update holds on a node with the other's record on it.
    #[test]
    fn cordon_lifts_only_the_cordon_its_record_set() {
        let drain = kith_sched::DRAIN;
        let cordoned = |spec: &Value| spec["unschedulable"] == true;
        let mut owned = json!({ "unschedulable": true });
        cordon_on(&mut owned, UPDATE_CORDON, "noSchedule");
        cordon_off(&mut owned, UPDATE_CORDON);
        assert!(cordoned(&owned), "an owner's cordon: {owned}");
        // The update holds the cordon, a drain joins it, the update ends: still cordoned.
        let mut drained = json!({});
        cordon_on(&mut drained, UPDATE_CORDON, "noSchedule");
        cordon_on(&mut drained, drain, "noExecute");
        cordon_off(&mut drained, UPDATE_CORDON);
        assert!(cordoned(&drained), "a drained node after the update: {drained}");
        cordon_off(&mut drained, drain);
        assert!(!cordoned(&drained), "{drained}");
        // A drain holds it, the update joins, the drain ends: still cordoned.
        let mut updated = json!({});
        cordon_on(&mut updated, drain, "noExecute");
        cordon_on(&mut updated, UPDATE_CORDON, "noSchedule");
        cordon_off(&mut updated, drain);
        assert!(cordoned(&updated), "an update's cordon after the drain: {updated}");
        cordon_off(&mut updated, UPDATE_CORDON);
        assert!(!cordoned(&updated), "{updated}");
        // An owner, then the drain and the update on top: the owner's cordon outlasts both.
        let mut kept = json!({ "unschedulable": true });
        cordon_on(&mut kept, drain, "noExecute");
        cordon_on(&mut kept, UPDATE_CORDON, "noSchedule");
        cordon_off(&mut kept, UPDATE_CORDON);
        cordon_off(&mut kept, drain);
        assert!(cordoned(&kept), "an owner's cordon with a drain and an update: {kept}");
    }

    /// Undrain leaves a cordon an owner set before the drain, and one an OS update holds.
    #[test]
    fn drain_off_leaves_an_owners_cordon_and_an_updates() {
        let mut owned = json!({ "unschedulable": true });
        drain_on(&mut owned);
        drain_off(&mut owned);
        assert_eq!(owned["unschedulable"], true, "{owned}");
        let mut updated = json!({});
        cordon_on(&mut updated, UPDATE_CORDON, "noSchedule");
        drain_on(&mut updated);
        drain_off(&mut updated);
        assert_eq!(updated["unschedulable"], true, "{updated}");
    }

    /// A confidential template goes only to a node that can keep its memory encrypted, and says so where
    /// there is none; one on a node that has not said yet (of an older kithd) stays where it is.
    #[test]
    fn a_confidential_vm_goes_where_the_processor_can_and_stays_where_none_has_said() {
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a, labels: { kith.dev/confidential: 'true' } }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: sealed }
spec: { template: { confidential: true, vms: [{ name: vm, firmware: /fw, disks: [{ path: /d.raw }], memory: 1Gi }] } }
";
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let grace = Duration::from_secs(300);
        let has = |guard: Value| json!({ "vms": { "cpu": "1", "confidential": guard } });
        let plain = json!({ "vms": { "cpu": "1" } });
        let made = |nodes: &[(&str, Value)]| decide(&drained_store(source, nodes), &there, grace, None).made;
        let id = "Workload/default/sealed#0";
        let only_b = made(&[("Node/a", plain.clone()), ("Node/b", has(json!("sev-snp")))]);
        assert_eq!(only_b.bind[id], "b");
        let none = made(&[("Node/a", plain.clone()), ("Node/b", plain.clone())]);
        let why = &none.unschedulable[id];
        assert!(why.contains("confidential") && why.contains("status.vms"), "{why}");
        // Neither has said: it runs on, where a node of before let it.
        let on_a = ("Workload/default/sealed", json!({ "nodes": { "0": "a" } }));
        assert_eq!(made(std::slice::from_ref(&on_a)).bind[id], "a");
        // Another template goes anywhere.
        let web = source.replace("confidential: true, ", "");
        let made = decide(
            &drained_store(&web, &[("Node/a", plain.clone()), ("Node/b", plain)]),
            &there,
            grace,
            None,
        );
        assert!(made.made.bind.contains_key(id));
    }

    /// `kith.dev/gpu` is what the node found, for a placement, a selector and an UpdatePlan, with no label
    /// put on the Node by hand; one that was put there stays.
    #[test]
    fn a_node_has_the_label_of_the_gpus_it_found() {
        let device = |node: &str, name: &str, vendor: &str, class: &str| {
            format!(
                "---\napiVersion: kith.dev/v1\nkind: Device\nmetadata: {{ name: {node}-{name}, labels: {{ vendor: '{vendor}' }} }}\n\
                 spec: {{ node: {node}, class: {class}, path: /dev/dri/{name} }}\n"
            )
        };
        let source = [
            "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: a }\nspec: {}\n",
            "---\napiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: b, labels: { kith.dev/gpu: mine } }\nspec: {}\n",
            "---\napiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: c }\nspec: {}\n",
            &device("a", "card0", "8086", "gpu"),
            &device("a", "card1", "10de", "gpu"),
            &device("b", "card0", "1002", "gpu"),
            &device("c", "card0", "1002", "audio"),
            "---\napiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: tv }\n\
             spec: { placement: { require: { kith.dev/gpu: nvidia } }, template: { exec: [{ name: run, command: [sleep, inf] }] } }\n",
        ]
        .concat();
        let store = drained_store(&source, &[]);
        let labels = |name: &str| {
            let labels = labels_of(&store, store.get(&format!("Node/{name}")).unwrap());
            let gpu = labels.into_iter().filter(|(label, _)| label.starts_with(GPU));
            gpu.map(|(label, value)| format!("{label}={value}")).collect::<Vec<_>>()
        };
        assert_eq!(
            labels("a"),
            [
                "kith.dev/gpu=nvidia",
                "kith.dev/gpu-intel=true",
                "kith.dev/gpu-nvidia=true"
            ]
        );
        assert_eq!(labels("b"), ["kith.dev/gpu=mine", "kith.dev/gpu-amd=true"]);
        assert!(labels("c").is_empty(), "a card's sound is no GPU");
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let made = decide(&store, &there, Duration::from_secs(300), None).made;
        assert_eq!(made.bind["Workload/default/tv#0"], "a");
    }

    /// What a node says its own policy refuses is not placed on it, whatever label of the
    /// scheduler's someone gave it; with no node left that allows it, the reason says so.
    #[test]
    fn a_replica_goes_only_where_the_nodes_policy_allows_what_it_asks_for() {
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a, labels: { kith.dev/policy-allows-execUnits: 'true' } }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: tool }
spec: { replicas: 2, template: { exec: [{ name: run, command: [sleep, inf] }] } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: web }
spec: { replicas: 2, template: { pod: true, containers: [{ name: web, image: x }] } }
";
        let hardened = json!({ "policy": crate::policy::Policy::hardened().status() });
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let grace = Duration::from_secs(300);
        let store = drained_store(source, &[("Node/a", hardened.clone())]);
        let made = decide(&store, &there, grace, None).made;
        let on = |made: &Plan, id: &str| made.bind.get(id).cloned();
        let tools = ["Workload/default/tool#0", "Workload/default/tool#1"];
        assert!(tools.iter().all(|id| on(&made, id).as_deref() == Some("b")), "{made:?}");
        // (A pod of containers that are not root asks for nothing a hardened node refuses.)
        let webs = ["Workload/default/web#0", "Workload/default/web#1"].map(|id| on(&made, id));
        assert!(webs.contains(&Some("a".into())), "{made:?}");
        let store = drained_store(source, &[("Node/a", hardened.clone()), ("Node/b", hardened)]);
        let made = decide(&store, &there, grace, None).made;
        let why = &made.unschedulable["Workload/default/tool#0"];
        assert!(why.contains("execUnits") && why.contains("status.policy"), "{why}");
        assert!(on(&made, "Workload/default/web#0").is_some(), "{made:?}");
    }

    #[test]
    fn drain_undone_places_a_replica_on_the_node_again() {
        // After `kith node undrain a` (no taint, no cordon) a new replica that needs `role: gpu`
        // is placed on a, the only node that has it.
        let source = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a, labels: { role: gpu } }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b }
spec: {}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: gpu-work }
spec:
  placement: { require: { role: gpu } }
  template:
    exec: [{ name: run, command: [sleep, inf] }]
";
        let store = drained_store(source, &[]);
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        let nodes = fields
            .iter()
            .find(|(of, _)| of == "Workload/default/gpu-work")
            .map(|(_, f)| f["nodes"].clone());
        assert_eq!(nodes, Some(json!({ "0": "a" })));
    }

    /// `a` is drained and holds each of these Volumes, with a Workload that mounts it (all
    /// running on a): `data` has a copy on b, `solo` none, `host` is in kith-system, `far`'s copy
    /// is on c (a node that is down in the tests), `data2` has one on b but its Workload also
    /// mounts `solo`.
    const MOUNTED: &str = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: c }
spec: {}
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: data }
spec: { node: a, path: data, replicas: 2 }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: data2 }
spec: { node: a, path: data2, replicas: 2 }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: far }
spec: { node: a, path: far, replicas: 2 }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: solo }
spec: { node: a, path: solo }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: host, namespace: kith-system }
spec: { node: a, path: /var/lib/host }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: db }
spec: { template: { containers: [{ name: run, image: img, volumeMounts: [{ volume: data, path: /d }] }] } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: both }
spec: { template: { containers: [{ name: run, image: img, volumeMounts: [{ volume: data2, path: /d }, { volume: solo, path: /s }] }] } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: faraway }
spec: { template: { containers: [{ name: run, image: img, volumeMounts: [{ volume: far, path: /d }] }] } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: alone }
spec: { template: { containers: [{ name: run, image: img, volumeMounts: [{ volume: solo, path: /d }] }] } }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: sys, namespace: kith-system }
spec: { template: { containers: [{ name: run, image: img, volumeMounts: [{ volume: host, path: /d }] }] } }
";

    fn mounted(statuses: &[(&str, Value)]) -> Store {
        let ran = |key: &'static str| (key, json!({ "nodes": { "0": "a" } }));
        let mut all = vec![
            ran("Workload/default/db"),
            ran("Workload/default/both"),
            ran("Workload/default/faraway"),
            ran("Workload/default/alone"),
            ran("Workload/kith-system/sys"),
            ("Volume/default/data", json!({ "primary": "a", "replicas": ["b"] })),
            ("Volume/default/data2", json!({ "primary": "a", "replicas": ["b"] })),
            ("Volume/default/far", json!({ "primary": "a", "replicas": ["c"] })),
        ];
        all.retain(|(key, _)| !statuses.iter().any(|(set, _)| set == key));
        all.extend(statuses.iter().cloned());
        drained_store(&format!("{DRAINED}---\n{MOUNTED}"), &all)
    }

    /// c is down; the others are there.
    fn c_is_down(node: &str) -> (Option<(f64, f64)>, Option<Duration>) {
        (Some((4.0, 8e9)), (node == "c").then_some(Duration::from_secs(90)))
    }

    fn line_of(lines: &[Value], key: &str) -> Value {
        let found = lines.iter().find(|line| line["key"] == key);
        found.cloned().unwrap_or_else(|| panic!("no line for {key}: {lines:?}"))
    }

    /// A Workload whose only pin to the drained node is a Volume that has a copy on another node
    /// moves with it. A Volume with no other copy, one in kith-system, one whose copy cannot take
    /// it and one whose Workload has another pin that stays keep it, and the plan says why.
    #[test]
    fn drain_plan_moves_with_a_replicated_volume() {
        let store = mounted(&[]);
        let lines = drain_lines(&store, &c_is_down, Duration::from_secs(300), "a");
        let db = line_of(&lines, "Workload/default/db");
        assert_eq!(
            (db["outcome"].as_str(), db["to"].as_str()),
            (Some("moves"), Some("b")),
            "{db}"
        );
        let alone = line_of(&lines, "Workload/default/alone");
        assert_eq!(alone["outcome"], "stays");
        let why = alone["why"].as_str().unwrap();
        assert!(why.contains("Volume default/solo") && why.contains("one copy"), "{why}");
        let sys = line_of(&lines, "Workload/kith-system/sys");
        assert_eq!(sys["outcome"], "stays");
        let why = sys["why"].as_str().unwrap();
        assert!(
            why.contains("Volume kith-system/host") && why.contains("kith-system"),
            "{why}"
        );
        let far = line_of(&lines, "Workload/default/faraway");
        assert_eq!(far["outcome"], "stays");
        assert!(far["why"].as_str().unwrap().contains("c is down"), "{far}");
        // (`both` has a replicated Volume and one that has not: the pair cannot be on two nodes.)
        let both = line_of(&lines, "Workload/default/both");
        assert_eq!(both["outcome"], "stays");
        let why = both["why"].as_str().unwrap();
        assert!(why.contains("Volume default/solo") && why.contains("one copy"), "{why}");
        // The drain is planned, not done: nothing in the store changed.
        assert_eq!(crate::volumes::dir(&store, "default", "data").unwrap().node, "a");
        // The plan the leader acts on names the Volume that goes, and says why for each that stays.
        let plan = handovers(&store, &c_is_down, Duration::from_secs(300), None, false);
        assert_eq!(plan["Volume/default/data"], Ok("b".to_string()));
        assert!(plan["Volume/default/far"].as_ref().unwrap_err().contains("c is down"));
        assert!(plan["Volume/default/data2"].is_err(), "{plan:?}");
        assert!(!plan.contains_key("Volume/default/solo"), "{plan:?}");
    }

    /// A copy that cannot be brought up to date (it said so, or its node is down) leaves the
    /// Volume and its Workload where they are, the plan says why, and the leader writes no change
    /// of primary: it is made only once the copy says it is current (`replicas`' own tests).
    #[test]
    fn drain_handover_that_fails_changes_nothing() {
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let said = json!({ "primary": "a", "replicas": ["b"], "handover-error": { "to": "b", "at": 1, "why": "nothing came for 30 s" } });
        let store = mounted(&[("Volume/default/data", said)]);
        let lines = drain_lines(&store, &there, Duration::from_secs(300), "a");
        let db = line_of(&lines, "Workload/default/db");
        assert_eq!(db["outcome"], "stays", "{db}");
        let why = db["why"].as_str().unwrap();
        assert!(
            why.contains("could not be brought up to date") && why.contains("nothing came for 30 s"),
            "{why}"
        );
        // The leader asks again later (the Volume says so and `blocked` says when): the plan it
        // acts on does not hold the error against the Volume, but never changes the primary itself.
        let plan = handovers(&store, &there, Duration::from_secs(300), None, false);
        assert_eq!(plan["Volume/default/data"], Ok("b".to_string()));
        let writes = crate::replicas::handover_writes(&store, &plan, 1000, &|key| key == "Volume/default/data");
        assert!(
            writes.iter().all(|(_, fields)| !fields.contains_key("primary")),
            "{writes:?}"
        );
        // The node it would go to is down: it is not asked, and the Volume stays with its Workload.
        let down = mounted(&[]);
        let plan = handovers(&down, &c_is_down, Duration::from_secs(300), None, false);
        let writes = crate::replicas::handover_writes(&down, &plan, 1000, &|_| false);
        assert!(writes.iter().all(|(key, _)| key != "Volume/default/far"), "{writes:?}");
        assert!(
            writes.iter().all(|(_, fields)| !fields.contains_key("primary")),
            "{writes:?}"
        );
    }

    /// A Workload (`web`, two replicas of one CPU each) whose status says `status`.
    /// Nodes a and b say the same processor and QEMU: a VM moves between them.
    fn alike(store: &mut Store) {
        for node in ["Node/a", "Node/b"] {
            let vms = json!({ "vms": { "cpu": "1f", "qemu": "9.1.0" } });
            store.set_status(node, Some(vms)).unwrap();
        }
    }

    fn web_with(status: Value) -> Store {
        let mut store = Store::default();
        for resource in Resource::from_source(CLUSTER).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        store.set_status("Workload/default/web", Some(status)).unwrap();
        store
    }

    #[test]
    fn migrate_switch_keeps_a_replica_on_its_source_while_its_record_lives() {
        // a has one CPU for the two replicas: the scheduler would move one to b, the record keeps it on a.
        // The record can only move a VM, so web is a VM Workload here (two replicas, on a and b).
        let mut store = Store::default();
        let vm = "
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: web }
spec:
  replicas: 2
  template:
    vms: [{ name: machine, memory: 1Gi, disks: [{ path: /srv/os.img, readOnly: true }] }]
";
        for resource in Resource::from_source(&format!("{CLUSTER}---{vm}")).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        alike(&mut store);
        // (A record as the API writes it: the Workload's spec and the time of the ask.)
        let spec = store.get("Workload/default/web").unwrap().spec.clone();
        let record = json!({ "to": "b", "phase": "streaming", "at": crate::vm_migrate::now_secs(), "spec": spec });
        let nodes = json!({ "0": "a", "1": "a" });
        store
            .set_status(
                "Workload/default/web",
                Some(json!({ "nodes": nodes, "migrations": { "0": record } })),
            )
            .unwrap();
        let there = |node: &str| match node {
            "a" => (Some((1.0, 8e9)), None),
            _ => (Some((4.0, 8e9)), None),
        };
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        kith_store::run(&mut store, Command::Patch { statuses: fields }).unwrap();
        let status = store.get("Workload/default/web").unwrap().status.clone().unwrap();
        assert_eq!(status["nodes"]["0"], json!("a"), "{status}");
        assert_eq!(status["migrations"]["0"]["phase"], json!("streaming"), "{status}");
    }

    #[test]
    fn migrate_switch_moves_a_completed_replica_and_keeps_its_source_till_it_runs() {
        let mut store = web_with(json!({
            "nodes": { "0": "a", "1": "a" },
            "migrations": { "0": { "to": "b", "phase": "completed" } }
        }));
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        kith_store::run(&mut store, Command::Patch { statuses: fields }).unwrap();
        let status = store.get("Workload/default/web").unwrap().status.clone().unwrap();
        assert_eq!(status["nodes"], json!({ "0": "b", "1": "a" }), "{status}");
        let record = &status["migrations"]["0"];
        assert_eq!(
            (&record["phase"], &record["from"]),
            (&json!("starting"), &json!("a")),
            "{status}"
        );
    }

    /// CLUSTER with the VM Workload `web` (two replicas) in place of the exec one, and node a's spec `a`.
    fn vm_web(a: &str) -> Store {
        let cluster = CLUSTER.replace(
            "metadata: { name: a }\nspec: {}",
            &format!("metadata: {{ name: a }}\nspec: {a}"),
        );
        let vm = "
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: web }
spec:
  replicas: 2
  template:
    vms: [{ name: machine, memory: 1Gi, disks: [{ path: /srv/os.img, readOnly: true }] }]
";
        let mut store = Store::default();
        for resource in Resource::from_source(&format!("{cluster}---{vm}")).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        alike(&mut store);
        store
    }

    /// `web`'s replicas 0 and 1 on a, with `record` as replica `replica`'s migration record (its spec as the store has it).
    fn migrating(store: &mut Store, replica: &str, mut record: Value) {
        record["spec"] = store.get("Workload/default/web").unwrap().spec.clone();
        let migrations = json!({ replica: record });
        store
            .set_status(
                "Workload/default/web",
                Some(json!({ "nodes": { "0": "a", "1": "a" }, "migrations": migrations })),
            )
            .unwrap();
    }

    #[test]
    fn migrate_switch_does_not_pin_a_replica_whose_source_is_not_ready() {
        let mut store = vm_web("{}");
        migrating(
            &mut store,
            "0",
            json!({ "to": "b", "phase": "streaming", "at": crate::vm_migrate::now_secs() }),
        );
        // a has been lost past the grace: it is not Ready, so its replica is not kept on it.
        let there = |node: &str| match node {
            "a" => (Some((1.0, 8e9)), Some(Duration::from_secs(301))),
            _ => (Some((4.0, 8e9)), None),
        };
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        kith_store::run(&mut store, Command::Patch { statuses: fields }).unwrap();
        let status = store.get("Workload/default/web").unwrap().status.clone().unwrap();
        assert_ne!(status["nodes"]["0"], json!("a"), "{status}");
    }

    /// `web`'s status after a round of the scheduler, its two nodes there with room.
    fn round(store: &mut Store) -> Value {
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(store, &there, Duration::from_secs(300));
        kith_store::run(store, Command::Patch { statuses: fields }).unwrap();
        store.get("Workload/default/web").unwrap().status.clone().unwrap()
    }

    /// A drain moves the VMs of its node as they run: each replica is asked to move to where the scheduler
    /// takes it, and stays till its switch. One whose move failed, or that cannot move, is stopped and
    /// started again there, as every replica was before; and the drain waits for no move that is over.
    #[test]
    fn a_drain_moves_a_vm_as_it_runs_and_restarts_one_that_cannot() {
        let drained = format!("{{ taints: [{{ key: {}, effect: noExecute }}] }}", kith_sched::DRAIN);
        let on_a = json!({ "nodes": { "0": "a", "1": "a" } });
        let web = "Workload/default/web";
        let mut store = vm_web(&drained);
        store.set_status(web, Some(on_a.clone())).unwrap();
        // Until every member takes the word of a node on it, nothing is asked: it is as it was.
        let status = round(&mut store.clone());
        assert_eq!(status["nodes"], json!({ "0": "b", "1": "b" }), "{status}");
        assert!(status["migrations"].is_null(), "{status}");
        store.mark_fields();
        let status = round(&mut store);
        assert_eq!(status["nodes"], on_a["nodes"], "each stays till its switch: {status}");
        for replica in ["0", "1"] {
            let record = &status["migrations"][replica];
            assert_eq!(
                (&record["to"], &record["phase"]),
                (&json!("b"), &json!("asked")),
                "{status}"
            );
            assert_eq!(record["spec"], store.get(web).unwrap().spec);
        }
        // A round later nothing is asked again; then one arrived, and the other's move failed.
        assert_eq!(round(&mut store), status);
        let mut said = status.clone();
        said["migrations"]["0"]["phase"] = "completed".into();
        said["migrations"]["1"]["phase"] = "failed".into();
        said["migrations"]["1"]["reason"] = "boom".into();
        store.set_status(web, Some(said)).unwrap();
        let status = round(&mut store);
        assert_eq!(status["nodes"], json!({ "0": "b", "1": "b" }), "{status}");
        assert_eq!(
            status["migrations"]["1"]["reason"], "boom",
            "why it was restarted: {status}"
        );
        assert_eq!(status["migrations"]["0"]["phase"], "starting", "{status}");
        // A VM with a writable disk of its node does not move so: stopped and started again, at once.
        let mut store = vm_web(&drained);
        store.mark_fields();
        let mut written = store.get(web).unwrap().clone();
        written.spec["template"]["vms"][0]["disks"][0]["readOnly"] = false.into();
        store.apply(written).unwrap();
        store.set_status(web, Some(on_a.clone())).unwrap();
        let status = round(&mut store);
        assert_eq!(status["nodes"], json!({ "0": "b", "1": "b" }), "{status}");
        assert!(status["migrations"].is_null(), "{status}");
        // And a node that is only cordoned keeps what it runs, as ever.
        let mut store = vm_web("{ unschedulable: true }");
        store.mark_fields();
        store.set_status(web, Some(on_a.clone())).unwrap();
        let status = round(&mut store);
        assert_eq!(status["nodes"], on_a["nodes"], "{status}");
    }

    /// A move that is going goes on when its source starts to drain (that is what the drain is for); a
    /// record that failed long ago is no reason to stop a VM that could move now.
    #[test]
    fn a_drain_waits_for_a_move_that_is_going_and_asks_anew_after_an_old_failure() {
        let mut store = vm_web(&format!(
            "{{ taints: [{{ key: {}, effect: noExecute }}] }}",
            kith_sched::DRAIN
        ));
        store.mark_fields();
        let now = crate::vm_migrate::now_secs();
        migrating(&mut store, "0", json!({ "to": "b", "phase": "streaming", "at": now }));
        let status = round(&mut store);
        assert_eq!(status["nodes"]["0"], "a", "{status}");
        assert_eq!(status["migrations"]["0"]["phase"], "streaming", "{status}");
        let old = json!({ "to": "b", "phase": "failed", "at": now - 86_400, "reason": "boom" });
        migrating(&mut store, "0", old);
        let status = round(&mut store);
        assert_eq!(status["nodes"]["0"], "a", "{status}");
        assert_eq!(status["migrations"]["0"]["phase"], "asked", "{status}");
    }

    /// The reason a move failed is kept, and holds its replica nowhere.
    #[test]
    fn a_failed_move_does_not_pin_its_replica() {
        let mut store = vm_web("{ taints: [{ key: gone, effect: noExecute }] }");
        let record = json!({ "to": "b", "phase": "failed", "at": 1, "reason": "boom" });
        migrating(&mut store, "0", record);
        let status = round(&mut store);
        assert_eq!(status["nodes"]["0"], "b", "{status}");
        assert_eq!(status["migrations"]["0"]["reason"], "boom", "{status}");
    }

    /// A node of two processes says that it runs no VM: none is placed there, nor brought there by a drain.
    #[test]
    fn a_machine_goes_to_no_node_of_two_processes() {
        let mut store = vm_web("{}");
        let apart = json!({ "policy": crate::policy::Policy::default().apart().status() });
        store.set_status("Node/b", Some(apart.clone())).unwrap();
        assert_eq!(round(&mut store)["nodes"], json!({ "0": "a", "1": "a" }));
        let mut a = store.get("Node/a").unwrap().clone();
        drain_on(&mut a.spec);
        store.apply(a).unwrap();
        assert_eq!(
            round(&mut store)["nodes"],
            json!({ "0": "a", "1": "a" }),
            "there is no other"
        );
        let mut nowhere = vm_web("{}");
        for node in ["Node/a", "Node/b"] {
            nowhere.set_status(node, Some(apart.clone())).unwrap();
        }
        let why = round(&mut nowhere)["unschedulable"]["0"].to_string();
        assert!(why.contains("a node's own policy may refuse (vms"), "{why}");
        let both = json!({ "policy": crate::policy::Policy::default().status() });
        store.set_status("Node/b", Some(both)).unwrap();
        assert_eq!(round(&mut store)["nodes"], json!({ "0": "b", "1": "b" }));
    }

    /// `web`'s status after a round with the nodes `nodes` alone in it, each with room.
    fn round_of(store: &mut Store, nodes: &[&str]) -> Value {
        let there = |node: &str| {
            let gone = Duration::from_secs(600);
            (Some((4.0, 8e9)), (!nodes.contains(&node)).then_some(gone))
        };
        let (fields, _) = plan(store, &there, Duration::from_secs(300));
        kith_store::run(store, Command::Patch { statuses: fields }).unwrap();
        store.get("Workload/default/web").unwrap().status.clone().unwrap()
    }

    /// Of the machines that have one port of their node, a node takes one: each goes to another, and one for
    /// which there is none says which port it is and whose. A pod's published port is no other's either.
    #[test]
    fn a_port_of_a_node_is_one_machines_and_the_next_says_whose() {
        let ports = "ports: [{ port: 8022, guest: 22 }], disks";
        let mut store = vm_web("{}");
        let mut web = store.get("Workload/default/web").unwrap().clone();
        web.spec["template"]["vms"][0]["ports"] = json!([{ "port": 8022, "guest": 22 }]);
        web.spec["replicas"] = 3.into();
        store.apply(web).unwrap();
        let status = round_of(&mut store, &["a", "b"]);
        assert_eq!(status["nodes"], json!({ "0": "a", "1": "b" }), "{status}");
        let why = status["unschedulable"]["2"].as_str().unwrap();
        assert!(why.contains("2 with a port it needs taken"), "{why}");
        assert!(
            why.contains("TCP port 8022 of node a is had by Workload/default/web#0"),
            "{why}"
        );
        // A drain does not bring both to one node: the first stays till there is a node for it.
        let mut a = store.get("Node/a").unwrap().clone();
        drain_on(&mut a.spec);
        store.apply(a).unwrap();
        let status = round_of(&mut store, &["a", "b"]);
        assert_eq!(status["nodes"]["0"], "a", "no other node can take it: {status}");
        assert_eq!(status["nodes"]["1"], "b", "{status}");
        // Another's: a pod of the same namespace that publishes it.
        let mut store = vm_web("{}");
        let vm = format!(
            "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: other }}\nspec: {{ template: {{ vms: \
             [{{ name: m, memory: 1Gi, {ports}: [{{ path: /srv/os.img, readOnly: true }}] }}] }} }}\n"
        );
        let pod = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: web }\nspec: { replicas: 2, template: \
                   { pod: true, containers: [{ name: c, image: i, ports: [{ port: 8022, publish: true }] }] } }\n";
        for resource in Resource::from_source(&format!("{pod}---\n{vm}")).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        round_of(&mut store, &["a", "b"]);
        let other = store.get("Workload/default/other").unwrap().status.clone().unwrap();
        let web = store.get("Workload/default/web").unwrap().status.clone().unwrap();
        // (The machine is placed first, by its name; of the pods, both go where it is not.)
        let machine = &other["nodes"]["0"];
        assert!(machine.is_string(), "{other}");
        assert!(
            web["nodes"].as_object().unwrap().values().all(|node| node != machine),
            "{web}"
        );
    }

    /// What its guest switched off stays off: over the loss of its node and a drain, and with no move asked
    /// for it. Applied anew, or started again, it is no more.
    #[test]
    fn a_machine_that_is_off_is_kept_as_off_wherever_its_replica_goes() {
        let web = "Workload/default/web";
        let mut store = vm_web("{}");
        store.mark_fields();
        let revision = store.get(web).unwrap().metadata.revision;
        let unit = |state: &str, message: Value| {
            json!({ "name": "machine", "replica": 0, "node": "a", "state": state, "revision": revision,
                    "message": message, "ready": false, "restarts": 0 })
        };
        let off = unit("exited", crate::controller::OFF.into());
        let status = json!({ "nodes": { "0": "a", "1": "a" }, "containers": [off] });
        store.set_status(web, Some(status.clone())).unwrap();
        let said = round(&mut store);
        assert_eq!(said["off"], json!({ "0/machine": revision }), "{said}");
        // Its node is lost: nobody says anything of it, and it is off all the same where it goes.
        let report = Command::Report {
            node: "a".into(),
            statuses: vec![(web.into(), None)],
        };
        kith_store::run(&mut store, report).unwrap();
        let said = round_of(&mut store, &["b"]);
        assert_eq!(
            (&said["nodes"]["0"], &said["containers"]),
            (&json!("b"), &json!([])),
            "{said}"
        );
        assert_eq!(said["off"], json!({ "0/machine": revision }), "{said}");
        assert_eq!(crate::controller::off_as(&said, 0, "machine").as_u64(), revision);
        // Drained, no move is asked for it: there is no machine to move.
        let mut drained = vm_web(&format!(
            "{{ taints: [{{ key: {}, effect: noExecute }}] }}",
            kith_sched::DRAIN
        ));
        drained.mark_fields();
        drained.set_status(web, Some(status)).unwrap();
        let said = round(&mut drained);
        assert_eq!(said["nodes"], json!({ "0": "b", "1": "a" }), "{said}");
        assert_eq!(said["migrations"]["1"]["phase"], "asked");
        assert!(said["migrations"]["0"].is_null(), "{said}");
        // An update of the node waits for none that is off where it went; for the other, it does.
        let mut there = said.clone();
        there["containers"] = json!([unit("exited", crate::controller::OFF.into())]);
        there["containers"][0]["node"] = "b".into();
        drained.set_status(web, Some(there)).unwrap();
        let all = |_: &str| (Some((4.0, 8e9)), None);
        let waits = drain_waits(&drained, &all, Duration::from_secs(300), "a");
        assert_eq!(waits, ["Workload/default/web#1"]);
        // It runs again (`restarted by hand`): off no more. Nor is one applied since, whatever is left.
        let mut store = drained;
        let runs = json!({ "nodes": { "0": "b" }, "containers": [unit("running", Value::Null)], "off": { "0/machine": revision } });
        store.set_status(web, Some(runs)).unwrap();
        assert_eq!(round(&mut store)["off"], json!({}));
        store
            .set_status(
                web,
                Some(json!({ "nodes": { "0": "b" }, "off": { "0/machine": revision } })),
            )
            .unwrap();
        let mut anew = store.get(web).unwrap().clone();
        anew.spec["template"]["vms"][0]["memory"] = "2Gi".into();
        store.apply(anew).unwrap();
        assert_eq!(round(&mut store)["off"], json!({}));
    }

    /// Of two machines of a drained node, one alone finds room where a machine of its kind goes on: what the
    /// scheduler sends there in this pass, and what was asked for in it, is counted, so that neither fails for
    /// the other in the next. The other is stopped and started where it was planned to go.
    #[test]
    fn a_drain_counts_what_it_asked_for_in_the_same_pass() {
        for (others, moves, starts) in [(&["c"][..], "1", "0"), (&["c", "d"], "0", "1")] {
            let mut store = vm_web(&format!(
                "{{ taints: [{{ key: {}, effect: noExecute }}] }}",
                kith_sched::DRAIN
            ));
            store.mark_fields();
            for name in others {
                let node = format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{}}\n");
                store
                    .apply(Resource::from_source(&node).unwrap().remove(0).unwrap())
                    .unwrap();
                let another = json!({ "vms": { "cpu": "2e", "qemu": "9.1.0" } });
                store.set_status(&format!("Node/{name}"), Some(another)).unwrap();
            }
            let on_a = json!({ "nodes": { "0": "a", "1": "a" } });
            store.set_status("Workload/default/web", Some(on_a)).unwrap();
            // b has the room of one machine alone.
            let there = |node: &str| (Some((4.0, if node == "b" { 1.5e9 } else { 8e9 })), None);
            for _ in 0..2 {
                let (fields, _) = plan(&store, &there, Duration::from_secs(300));
                kith_store::run(&mut store, Command::Patch { statuses: fields }).unwrap();
                let status = store.get("Workload/default/web").unwrap().status.clone().unwrap();
                let record = &status["migrations"][moves];
                assert_eq!(
                    (&record["phase"], &record["to"]),
                    (&json!("asked"), &json!("b")),
                    "{status}"
                );
                assert_eq!(status["nodes"][moves], "a", "{status}");
                assert!(status["migrations"][starts].is_null(), "{status}");
                let at = status["nodes"][starts].as_str().unwrap();
                assert!(others.contains(&at), "{status}");
            }
        }
    }

    #[test]
    fn migrate_switch_drops_a_record_for_a_replica_the_spec_no_longer_has() {
        let mut store = vm_web("{}");
        migrating(
            &mut store,
            "2",
            json!({ "to": "b", "phase": "streaming", "at": crate::vm_migrate::now_secs() }),
        );
        let there = |_: &str| (Some((4.0, 8e9)), None);
        let (fields, _) = plan(&store, &there, Duration::from_secs(300));
        kith_store::run(&mut store, Command::Patch { statuses: fields }).unwrap();
        let status = store.get("Workload/default/web").unwrap().status.clone().unwrap();
        assert_eq!(status["migrations"], json!({}), "{status}");
    }
}
