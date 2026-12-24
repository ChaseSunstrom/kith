//! What a container's `volumeMounts` come to: which `Volume` each names, the one node they are
//! on, where on that node the data lives, and which `Volume` each `VolumeClaim` is bound to. Pure
//! (but for `host_dir_under`, which makes the directory): it reads a store and answers, so the
//! scheduler (to place a replica and to write each status) and the node's controller (to mount
//! what the replica names) get the same answer from the same store.
//
// ponytail: no dynamic provisioning: a VolumeClaim binds a Volume somebody made, and says so when
// there is none. A `shared: true` Volume in `kith-system` is refused (see `volumes`). `subvolume: true` is a plain directory (a btrfs subvolume would
// need the `btrfs` tool or its ioctls). A claim stays bound until its Volume goes; a Volume whose
// claim goes is free again with its data kept.

use kith_api::kinds::{VolumeClaimSpec, VolumeSpec};
use kith_api::{Resource, store::Store};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// The one namespace whose volumes may be anywhere on the host: the system's own.
///
/// What keeps another namespace's workload from mounting them is access control, not this
/// module: reading and writing `Volume`s of `kith-system` is a rule an `Identity` has to be given.
pub const SYSTEM: &str = "kith-system";

/// Where a volume's data is, as the Volume says: its namespace and name, its `spec.path`, and
/// the node that is on. A node other than that one mounts it only if it is `shared`
/// (`crate::share`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dir {
    pub namespace: String,
    pub name: String,
    pub path: String,
    pub node: String,
    /// Kept under dm-crypt on that node ([`crate::encrypted`]): no directory until it is open.
    pub encrypted: bool,
}

/// What a workload's mounts come to: the one node those that are not `shared` are on (none: it
/// may run anywhere), and for each name a container mounts (a Volume's, or a VolumeClaim's) the
/// directory it is.
#[derive(Debug, Clone, PartialEq)]
pub struct Held {
    pub node: Option<String>,
    pub volumes: BTreeMap<String, Dir>,
    /// What a mount that is `perReplica` adds, for each replica that has one: its own claims'
    /// Volumes (each by the claim's name, `data-0`), or why it has none. Kept apart: a replica
    /// whose claim has no Volume waits, and the others go on.
    pub each: BTreeMap<u32, Result<Own, String>>,
}

/// The Volumes a replica's own claims come to: the node they are on (none: all shared), and the
/// directory of each by name.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Own {
    pub node: Option<String>,
    pub dirs: BTreeMap<String, Dir>,
}

impl Held {
    /// What replica `n` mounts and where: its own Volumes with the rest, and the node that goes
    /// with them, or why it has none.
    pub fn of_replica(&self, n: u32) -> Result<Held, String> {
        // (Only replica `n`'s entry is copied, not every replica's.)
        let mut held = Held {
            node: self.node.clone(),
            volumes: self.volumes.clone(),
            each: BTreeMap::new(),
        };
        match self.each.get(&n) {
            None => Ok(held),
            Some(Err(why)) => Err(why.clone()),
            Some(Ok(own)) => {
                if let (Some(one), Some(other)) = (&held.node, &own.node)
                    && one != other
                {
                    return Err(format!("its volumes are on different nodes: {one}, {other}"));
                }
                held.node = held.node.or_else(|| own.node.clone());
                held.volumes.extend(own.dirs.clone());
                Ok(held)
            }
        }
    }
}

/// The answer for every workload that mounts something (its key), and the status each
/// `Volume` and `VolumeClaim` should have (its key; none when there is nothing to say).
#[derive(Debug, Default)]
pub struct Volumes {
    pub owners: BTreeMap<String, Result<Held, String>>,
    pub status: BTreeMap<String, Option<Value>>,
}

/// A Volume as read: what binding needs to know and whether its path is allowed.
struct Vol {
    dir: Dir,
    /// More than one: kept on other nodes too ([`crate::replicas`]).
    replicas: u32,
    size: Option<f64>,
    shared: bool,
    /// Made for the claim of its name ([`provision`]): it fits no other.
    made: bool,
    /// Its claim said `retain`: its data stays when the claim goes ([`RECLAIM`]).
    retain: bool,
    refused: Option<String>,
}

/// Whether `path` is one the namespace may use: an absolute path in `kith-system`, else a relative
/// one; either with no `.`, `..` or empty part (so none climbs out of where it starts).
pub(crate) fn check_path(namespace: &str, path: &str) -> Result<(), String> {
    if path.contains('\0') {
        return Err(format!("path `{path:?}` must be relative, with no NUL"));
    }
    let mut parts = path.split('/');
    if namespace == SYSTEM {
        // (The first part of an absolute path is the empty one before its slash.)
        if parts.next() != Some("") || path.len() < 2 {
            return Err(format!("path `{path}` must be absolute in {SYSTEM}"));
        }
    }
    let plain = parts.all(|part| !matches!(part, "" | "." | ".."));
    plain.then_some(()).ok_or(format!(
        "path `{path}` must be relative to the namespace's own directory, with no `..`, `.` or empty part"
    ))
}

/// A key's namespace and name (`Volume/shop/data` is `shop` and `data`).
fn parts(key: &str) -> (&str, &str) {
    let mut parts = key.split('/').skip(1);
    (parts.next().unwrap_or_default(), parts.next().unwrap_or_default())
}

/// All readers must agree on the effective primary and the path checks.
fn read_volume(volume: &Resource) -> (String, Vol) {
    let key = volume.key();
    let (namespace, name) = parts(&key);
    let mut dir = Dir {
        namespace: namespace.into(),
        name: name.into(),
        path: String::new(),
        node: String::new(),
        encrypted: false,
    };
    let made = volume.metadata.annotations.contains_key(MADE_FOR_CLAIM);
    let retain = volume.metadata.annotations.get(RECLAIM).is_some_and(|v| v == RETAIN);
    let vol = match kith_yaml::from_value::<VolumeSpec>(&volume.spec) {
        Ok(spec) => {
            dir.path = spec.path;
            dir.encrypted = spec.encrypted == Some(true);
            let replicas = spec.replicas.unwrap_or(1);
            // A volume that had replicas is where its status says: on the node that took
            // over when the one it was made on was lost (and stays there with `replicas`
            // lowered again, until `node` names that node: never back to the old copy).
            let primary = volume.status.as_ref().and_then(|status| status["primary"].as_str());
            dir.node = primary.map_or(spec.node, String::from);
            let shared = spec.shared == Some(true);
            // ponytail: what a node serves to the others is under its state directory only
            // (`crate::share`); a path anywhere on the host is not. Lift it by serving each
            // such path from a root of its own.
            let anywhere = (shared && namespace == SYSTEM)
                .then(|| format!("a shared volume cannot be in {SYSTEM}: its path is anywhere on the host"));
            // ponytail: one served to the others, or anywhere on a host, has no copies yet:
            // the nodes that mount it would have to follow it, and a host path is one node's.
            let alone = (replicas > 1 && (shared || namespace == SYSTEM))
                .then(|| format!("a volume with replicas cannot be shared or in {SYSTEM} yet"));
            // (A path anywhere on the host is not a file of this node's state.)
            let sealed = (dir.encrypted && namespace == SYSTEM)
                .then(|| format!("an encrypted volume cannot be in {SYSTEM}: its path is anywhere on the host"));
            Vol {
                refused: check_path(namespace, &dir.path).err().or(anywhere).or(alone).or(sealed),
                replicas,
                dir,
                size: spec.size.map(|size| size.value()),
                shared,
                made,
                retain,
            }
        }
        Err(e) => Vol {
            dir,
            replicas: 1,
            size: None,
            shared: false,
            made,
            retain,
            refused: Some(e.to_string()),
        },
    };
    (key, vol)
}

/// The store already lists live resources in key order.
fn each_volume(store: &Store) -> impl Iterator<Item = (String, Vol)> + '_ {
    store.list(Some("Volume")).map(read_volume)
}

/// Binding needs random access to every volume. A single lookup goes directly
/// to the store and enumeration can stream the entries.
fn volumes(store: &Store) -> BTreeMap<String, Vol> {
    crate::resource_index(each_volume(store))
}

fn volume(store: &Store, namespace: &str, name: &str) -> Option<Vol> {
    let resource = store.get(&format!("Volume/{namespace}/{name}"))?;
    Some(read_volume(resource).1)
}

/// A Node's labels.
type Labels = BTreeMap<String, String>;

/// What each claim is bound to (a Volume's name, or why it is bound to none), and for each
/// bound Volume the claim that has it.
type Bound = (BTreeMap<String, Result<String, String>>, BTreeMap<String, String>);

/// A claim that is bound stays bound while its Volume exists. One that is not takes the first
/// Volume (by key) of its namespace that no claim has, that is not refused, is at least as big,
/// is on a node with the labels it selects, and is `shared` when it asks for that.
fn bind(store: &Store, vols: &BTreeMap<String, Vol>) -> Bound {
    let labels = |node: &str| {
        store
            .get(&format!("Node/{node}"))
            .map(|node| node.metadata.labels.clone())
    };
    bind_with(store, vols, &labels)
}

/// [`bind`], with the labels of a Node asked of `labels`: once per Node in the call, however
/// many claims and Volumes are paired.
fn bind_with(store: &Store, vols: &BTreeMap<String, Vol>, labels: &dyn Fn(&str) -> Option<Labels>) -> Bound {
    let asked: RefCell<BTreeMap<String, Option<Labels>>> = RefCell::default();
    let mut claims: Vec<&Resource> = store.list(Some("VolumeClaim")).collect();
    kith_sort::by_key(&mut claims, |claim| claim.key());
    let (mut bound, mut taken) = (BTreeMap::new(), BTreeMap::new());
    for claim in &claims {
        let key = claim.key();
        let name = parts(&key).1.to_string();
        let (namespace, _) = parts(&key);
        let recorded = claim.status.as_ref().and_then(|status| status["volume"].as_str());
        let Some(volume) = recorded else { continue };
        let volume_key = format!("Volume/{namespace}/{volume}");
        if vols.contains_key(&volume_key) && !taken.contains_key(&volume_key) {
            taken.insert(volume_key, name);
            bound.insert(key, Ok(volume.to_string()));
        } else {
            // It does not quietly take another: the workload would start on empty data.
            let why = format!("its Volume {volume} is gone: make it again, or delete this claim to bind another");
            bound.insert(key, Err(why));
        }
    }
    for claim in claims {
        let key = claim.key();
        if bound.contains_key(&key) {
            continue;
        }
        let (namespace, name) = parts(&key);
        let spec: VolumeClaimSpec = match kith_yaml::from_value(&claim.spec) {
            Ok(spec) => spec,
            Err(e) => {
                bound.insert(key, Err(e.to_string()));
                continue;
            }
        };
        let (want, shared) = (spec.size.value(), spec.shared == Some(true));
        // (A Volume on a node that is not there fits nothing: its claim could never run.)
        let on_node = |node: &str| {
            let mut asked = asked.borrow_mut();
            if !asked.contains_key(node) {
                asked.insert(node.to_string(), labels(node));
            }
            asked[node]
                .as_ref()
                .is_some_and(|have| spec.selector.iter().all(|(k, v)| have.get(k) == Some(v)))
        };
        let prefix = format!("Volume/{namespace}/");
        let fits = |(volume_key, vol): &(&String, &Vol)| {
            vol.refused.is_none()
                && !taken.contains_key(*volume_key)
                && vol.size.is_none_or(|size| size >= want)
                && (!shared || vol.shared)
                && (!vol.made || vol.dir.name == name)
                && on_node(&vol.dir.node)
        };
        let found = vols.iter().filter(|(k, _)| k.starts_with(&prefix)).find(fits);
        if let Some((volume_key, vol)) = found {
            taken.insert(volume_key.clone(), name.to_string());
            bound.insert(key, Ok(vol.dir.name.clone()));
            continue;
        }
        let mut needs = vec![format!("at least {}", String::from(spec.size.clone()))];
        if !spec.selector.is_empty() {
            let labels: Vec<String> = spec.selector.iter().map(|(k, v)| format!("{k}={v}")).collect();
            needs.push(format!("on a node labelled {}", labels.join(", ")));
        }
        if shared {
            needs.push("shared".into());
        }
        let message = format!("no free Volume of this namespace is {}", needs.join(" and "));
        bound.insert(key, Err(message));
    }
    (bound, taken)
}

/// On a Volume: it was made for the claim of its name (one that says `provision`).
pub const MADE_FOR_CLAIM: &str = "kith.dev/made-for-claim";

/// The Volume [`provision`] makes for `claim` on `node`: all of it, so `own_writes::made` holds
/// the leader's signed write to exactly this (a claim's namespace and name are its own).
pub fn made_for(claim: &Resource, node: &str) -> Resource {
    let mut spec = serde_json::json!({ "node": node, "path": "data", "size": claim.spec["size"] });
    if claim.spec["shared"] == true {
        spec["shared"] = true.into();
    }
    let mut annotations = BTreeMap::from([(MADE_FOR_CLAIM.into(), "true".into())]);
    if claim.metadata.annotations.get(RECLAIM).is_some_and(|v| v == RETAIN) {
        annotations.insert(RECLAIM.into(), RETAIN.into());
    }
    let key = claim.key();
    let (namespace, name) = parts(&key);
    Resource {
        api_version: kith_api::API_VERSION.into(),
        kind: "Volume".into(),
        metadata: kith_api::Metadata {
            name: name.into(),
            namespace: Some(namespace.into()),
            labels: BTreeMap::new(),
            annotations,
            revision: Some(0),
        },
        spec,
        status: None,
    }
}

/// What the claims that say `provision` ask for: a Volume to make for each that is bound to
/// none and has none of its name, on the node with the fewest Volumes (of those `ready`
/// whose labels the claim selects); and the Volumes made so whose claim is gone, to remove.
pub fn provision(store: &Store, ready: &dyn Fn(&str) -> bool) -> (Vec<Resource>, Vec<String>) {
    let nodes = store.list(Some("Node")).filter(|node| ready(&node.metadata.name));
    let mut nodes: BTreeMap<&str, (usize, &Resource)> =
        crate::resource_index(nodes.map(|node| (node.metadata.name.as_str(), (0, node))));
    for volume in store.list(Some("Volume")) {
        if let Some((count, _)) = volume.spec["node"].as_str().and_then(|node| nodes.get_mut(node)) {
            *count += 1;
        }
    }
    let there = |kind: &str, namespace: &str, name: &str| store.get(&format!("{kind}/{namespace}/{name}")).is_some();
    // ponytail: binding is worked out here a second time each pass (`writes` did it once);
    // hand it in if a store has so many claims that it shows.
    let (bound, _) = bind(store, &volumes(store));
    let mut make = Vec::new();
    for claim in store.list(Some("VolumeClaim")) {
        let key = claim.key();
        let (namespace, name) = parts(&key);
        // (In kith-system a path is anywhere on the host: none is made up there.)
        let asks = claim.spec["provision"] == true && matches!(bound.get(&key), Some(Err(_)));
        if !asks || namespace == SYSTEM || there("Volume", namespace, name) {
            continue;
        }
        let selected = |node: &Resource| {
            let wants = claim.spec["selector"].as_object().into_iter().flatten();
            wants
                .into_iter()
                .all(|(label, value)| node.metadata.labels.get(label).map(String::as_str) == value.as_str())
        };
        let fewest = nodes
            .iter_mut()
            .filter(|(_, (_, node))| selected(node))
            .min_by_key(|(name, (count, _))| (*count, **name));
        let Some((node, (count, _))) = fewest else { continue };
        *count += 1;
        make.push(made_for(claim, node));
    }
    // What a claim says of keeping its data is said on its Volume, for the day the claim is gone
    // (and again when it says it later, or no longer).
    for volume in store.list(Some("Volume")) {
        let key = volume.key();
        let Some(claim) = store.get(&format!("VolumeClaim/{}", &key["Volume/".len()..])) else {
            continue;
        };
        let keeps = |resource: &Resource| resource.metadata.annotations.get(RECLAIM).is_some_and(|v| v == RETAIN);
        if !volume.metadata.annotations.contains_key(MADE_FOR_CLAIM) || keeps(claim) == keeps(volume) {
            continue;
        }
        let mut marked = volume.clone();
        match keeps(claim) {
            true => marked.metadata.annotations.insert(RECLAIM.into(), RETAIN.into()),
            false => marked.metadata.annotations.remove(RECLAIM),
        };
        make.push(marked);
    }
    // A made Volume whose claim is gone: if its data is to stay, or its node cannot remove it
    // (it is not in the cluster, or the Volume is encrypted, replicated or refused), the Volume
    // goes at once; if not, its node removes the data first ([`wipes`]) and then deletes it.
    // ponytail: a node that never comes back keeps its made Volumes: delete them by hand.
    let gone = each_volume(store)
        .filter(|(key, vol)| vol.made && !there("VolumeClaim", parts(key).0, parts(key).1) && !wipeable(store, vol));
    (make, gone.map(|(key, _)| key).collect())
}

/// On a VolumeClaim, and copied to the Volume made for it: `retain` keeps the Volume's data
/// on its node when the claim is deleted. Without it a deleted claim loses its data.
// (docs/guide/storage.md says so.)
pub const RECLAIM: &str = "kith.dev/reclaim";
const RETAIN: &str = "retain";

/// Whether the node of `vol` is to remove its data when its claim goes: a node that is there,
/// and a Volume that does not say retain and is a plain directory of that node's own.
fn wipeable(store: &Store, vol: &Vol) -> bool {
    let plain = vol.refused.is_none() && !vol.dir.encrypted && vol.replicas <= 1 && vol.dir.namespace != SYSTEM;
    !vol.retain && plain && store.get(&format!("Node/{}", vol.dir.node)).is_some()
}

/// The Volumes made for a claim that is gone, with their data on `me`, that `me` is to remove:
/// the data first, then the Volume ([`wipe`]). One applied by hand is never in it.
pub fn wipes(store: &Store, me: &str) -> Vec<Dir> {
    let mine = each_volume(store).filter(|(key, vol)| {
        let claimed = store.get(&format!("VolumeClaim/{}", &key["Volume/".len()..])).is_some();
        vol.made && !claimed && wipeable(store, vol) && vol.dir.node == me
    });
    mine.map(|(_, vol)| vol.dir).collect()
}

/// Whether the namespace and the name of `dir` are each one plain path part (a directory's name).
fn named(dir: &Dir) -> bool {
    let plain = |part: &str| !matches!(part, "" | "." | "..") && !part.contains(['/', '\0']);
    plain(&dir.namespace) && plain(&dir.name)
}

/// Remove the data of the Volume `dir`: `<state>/volumes/<namespace>/<name>` and what is in it,
/// and nothing beside it. A part of that path that is a symbolic link is refused, and so is
/// one that would leave the state directory; links inside it are removed, never followed. Not
/// there is done.
pub fn wipe(state: &Path, dir: &Dir) -> Result<(), String> {
    if dir.namespace == SYSTEM || !named(dir) {
        return Err(format!(
            "Volume {}/{} has no directory of its own to remove",
            dir.namespace, dir.name
        ));
    }
    let state = state
        .canonicalize()
        .map_err(|e| format!("cannot read {}: {e}", state.display()))?;
    if crate::encrypted::made(&state, &dir.namespace, &dir.name) {
        return Err("it was made encrypted and its file is on this node: not removed".into());
    }
    // (The links to a VM's images, kithd's own: each would keep its file's blocks after the Volume went.)
    if let Err(e) = std::fs::remove_dir_all(images(&state, dir)?)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(format!(
            "cannot remove the VM images of {}/{}: {e}",
            dir.namespace, dir.name
        ));
    }
    let mut path = state.clone();
    for part in ["volumes", &dir.namespace, &dir.name] {
        path.push(part);
        match std::fs::symlink_metadata(&path) {
            Ok(found) if found.is_symlink() => return Err(format!("{} is a symbolic link", path.display())),
            Ok(found) if !found.is_dir() => return Err(format!("{} is not a directory", path.display())),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        }
    }
    let real = path
        .canonicalize()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if real != path || !real.starts_with(&state) {
        return Err(format!("{} is outside {}", real.display(), state.display()));
    }
    // The removal a pod's old files get: each directory held by its descriptor and opened from the
    // one above it, a link unlinked and never followed, and no file system but this one's.
    // Where it fails, what it did not remove is in the Volume's directory and in `scratch.*`
    // directories beside it; the Volume stays and the next pass removes the directory again.
    // ponytail: a `scratch.*` beside a failed removal is not looked for again; delete it by hand.
    match crate::controller::storage::remove_tree(&path, &|| false) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot remove {}: {e}", path.display())),
    }
}

fn vm_disks(owner: &Resource) -> impl Iterator<Item = &Value> {
    let vms = owner.spec["template"]["vms"].as_array().into_iter().flatten();
    vms.filter_map(|vm| vm["disks"].as_array()).flatten()
}

/// The names of the volumes a workload mounts or uses for VM disks.
/// (Those a mount that is `perReplica` names are the second: the claims' common name.)
fn mount_names(owner: &Resource) -> (BTreeSet<String>, BTreeSet<String>) {
    let containers = owner.spec["template"]["containers"].as_array().into_iter().flatten();
    let mounts = containers
        .filter_map(|container| container["volumeMounts"].as_array())
        .flatten();
    let mut named: Vec<_> = mounts
        .filter_map(|mount| Some((mount["volume"].as_str()?.to_string(), mount["perReplica"] == true)))
        .collect();
    // A VM's disk that is a Volume's file is held like a mount: the machine runs where the Volume is.
    named.extend(vm_disks(owner).filter_map(|disk| Some((disk["volume"].as_str()?.to_string(), false))));
    let (each, plain): (Vec<_>, Vec<_>) = named.into_iter().partition(|(_, each)| *each);
    let names = |list: Vec<(String, bool)>| list.into_iter().map(|(name, _)| name).collect();
    (names(plain), names(each))
}

/// The Volume the name `name` comes to in `namespace` (a Volume of the name before a
/// VolumeClaim of it), or why it comes to none.
fn volume_of<'a>(
    namespace: &str,
    name: &str,
    vols: &'a BTreeMap<String, Vol>,
    bound: &BTreeMap<String, Result<String, String>>,
) -> Result<&'a Vol, String> {
    let volume = if vols.contains_key(&format!("Volume/{namespace}/{name}")) {
        name.to_string()
    } else {
        match bound.get(&format!("VolumeClaim/{namespace}/{name}")) {
            Some(Ok(volume)) => volume.clone(),
            Some(Err(why)) => return Err(format!("VolumeClaim {name}: {why}")),
            None => return Err(format!("there is no Volume or VolumeClaim {name}")),
        }
    };
    let vol = &vols[&format!("Volume/{namespace}/{volume}")];
    match &vol.refused {
        Some(why) => Err(format!("Volume {volume}: {why}")),
        None => Ok(vol),
    }
}

/// The Volumes `names` come to in `namespace`, and the one node they are on, or why they are not.
/// `each`: the common names of the claims of each of `count` replicas (`name-0`, `name-1`...).
fn held(
    owner: &Resource,
    namespace: &str,
    (names, each): (BTreeSet<String>, BTreeSet<String>),
    count: u32,
    vols: &BTreeMap<String, Vol>,
    bound: &BTreeMap<String, Result<String, String>>,
) -> Result<Held, String> {
    let (mut volumes, mut nodes) = (BTreeMap::new(), BTreeSet::new());
    for name in names {
        let vol = volume_of(namespace, &name, vols, bound)?;
        // (A shared one is served to whichever node the workload is on.)
        if !vol.shared {
            nodes.insert(vol.dir.node.clone());
        }
        volumes.insert(name, vol.dir.clone());
    }
    if nodes.len() > 1 {
        let nodes: Vec<String> = nodes.into_iter().collect();
        return Err(format!("its volumes are on different nodes: {}", nodes.join(", ")));
    }
    // A sync copies the whole image, even a sparse one. Check every requested disk,
    // including disks on the same Volume and disks bound through a claim.
    for disk in vm_disks(owner) {
        let (Some(name), Some(size)) = (disk["volume"].as_str(), disk["size"].as_str()) else {
            continue;
        };
        let vol = volume_of(namespace, name, vols, bound)?;
        if let Some(limit) = vol.size
            && kith_api::kinds::Quantity::try_from(size.to_owned())?.value() > limit
        {
            return Err(format!(
                "VM disk of size {size} exceeds Volume {} ({} bytes)",
                vol.dir.name, limit as u64
            ));
        }
    }
    // A replica with a claim of its own with no Volume waits alone: the others go on.
    let mut own: BTreeMap<u32, Result<Own, String>> = BTreeMap::new();
    if !each.is_empty() {
        for replica in 0..count {
            let found = each.iter().try_fold(Own::default(), |mut own, base| {
                let name = format!("{base}-{replica}");
                let vol = volume_of(namespace, &name, vols, bound)?;
                if !vol.shared {
                    match &own.node {
                        Some(other) if *other != vol.dir.node => {
                            return Err(format!("its volumes are on different nodes: {other}, {}", vol.dir.node));
                        }
                        _ => own.node = Some(vol.dir.node.clone()),
                    }
                }
                own.dirs.insert(name, vol.dir.clone());
                Ok(own)
            });
            own.insert(replica, found);
        }
    }
    Ok(Held {
        node: nodes.into_iter().next(),
        volumes,
        each: own,
    })
}

/// Work out every claim, every volume and every workload that mounts some.
pub fn resolve(store: &Store) -> Volumes {
    let vols = volumes(store);
    let (bound, taken) = bind(store, &vols);
    let mut found = Volumes::default();
    for (key, vol) in &vols {
        let status = match (&vol.refused, taken.get(key)) {
            (Some(why), _) => Some(json!({ "message": why })),
            (None, Some(claim)) => Some(json!({ "claim": claim })),
            (None, None) => None,
        };
        // (What is said of its copies is the replicas' and the leader's to say: it stays.)
        let was = store.get(key).and_then(|volume| volume.status.as_ref()?.as_object());
        let copies = was
            .into_iter()
            .flatten()
            .filter(|(field, value)| crate::replicas::is_copy_field(field) && !value.is_null());
        let copies: serde_json::Map<String, Value> =
            copies.map(|(field, value)| (field.clone(), value.clone())).collect();
        // (Without replicas any more, only where it is, while that is not where `node` says.)
        let home = store.get(key).and_then(|volume| volume.spec["node"].as_str());
        let mut copies = copies;
        if vol.replicas < 2 {
            copies.retain(|field, node| field == "primary" && node.as_str() != home);
        }
        // (An encrypted Volume's node says why it is not open: kept while it is encrypted.)
        let why = was
            .and_then(|status| status.get("reason"))
            .filter(|why| why.is_string());
        if let Some(why) = why.filter(|_| vol.dir.encrypted) {
            copies.insert("reason".into(), why.clone());
        }
        let status = match (status, copies.is_empty()) {
            (status, true) => status,
            (status, false) => {
                let mut all = copies;
                all.extend(status.as_ref().and_then(Value::as_object).cloned().unwrap_or_default());
                Some(all.into())
            }
        };
        found.status.insert(key.clone(), status);
    }
    for (key, outcome) in &bound {
        // A Volume of the claim's own name is what a mount of the name comes to ([`volume_of`]),
        // not this claim's: said in the claim, unless the claim is bound to that very Volume.
        let (namespace, name) = parts(key);
        let takes = vols.contains_key(&format!("Volume/{namespace}/{name}")) && *outcome != Ok(name.to_string());
        let note = takes.then(|| {
            format!(
                "Volume {name} has this claim's name: a workload's mount of {name} is that Volume, not this claim's (rename the claim or the Volume)"
            )
        });
        let status = match outcome {
            Ok(volume) => match note {
                Some(message) => json!({ "volume": volume, "message": message }),
                None => json!({ "volume": volume }),
            },
            Err(message) => {
                let message = &note.map_or(message.clone(), |note| format!("{message}; {note}"));
                // (What it was bound to stays written: that is what keeps it from another.)
                let recorded = store
                    .get(key)
                    .and_then(|claim| claim.status.as_ref()?["volume"].as_str());
                match recorded {
                    Some(volume) => json!({ "volume": volume, "message": message }),
                    None => json!({ "message": message }),
                }
            }
        };
        found.status.insert(key.clone(), Some(status));
    }
    let owners = ["Workload", "Job"].into_iter().flat_map(|kind| store.list(Some(kind)));
    // (A Job that is over holds nothing.)
    for owner in owners.filter(|owner| crate::sched::wants(owner).is_some()) {
        let names = mount_names(owner);
        if !(names.0.is_empty() && names.1.is_empty()) {
            let key = owner.key();
            let count = crate::sched::wants(owner).map_or(0, |(count, ..)| count);
            let outcome = held(owner, parts(&key).0, names, count, &vols, &bound);
            found.owners.insert(key, outcome);
        }
    }
    found
}

/// The Volumes and VolumeClaims whose status is not what it should be: key and new status.
pub fn writes(store: &Store) -> Vec<(String, Option<Value>)> {
    let differs = |(key, new): &(String, Option<Value>)| store.get(key).is_some_and(|found| found.status != *new);
    resolve(store).status.into_iter().filter(differs).collect()
}

/// The one node a workload goes on when it has claimed devices (`devices`) and mounts volumes
/// (`volumes`): none if it has neither or its volumes are all shared, why not if the two are
/// not on one node.
pub fn together(
    devices: Option<&Result<crate::claims::Held, String>>,
    volumes: Option<&Result<Held, String>>,
) -> Result<Option<String>, String> {
    let devices = devices.map(|d| d.as_ref().map(|held| held.node.as_str()).map_err(Clone::clone));
    let volumes = volumes.map(|v| v.as_ref().map(|held| held.node.as_deref()).map_err(Clone::clone));
    match (devices.transpose()?, volumes.transpose()?.flatten()) {
        (Some(d), Some(v)) if d != v => Err(format!("its DeviceClaims are on node {d} but its volumes on node {v}")),
        (d, v) => Ok(d.or(v).map(str::to_string)),
    }
}

/// What each workload that may be placed on `me` mounts: its key, and each name a container
/// mounts with the directory that is. A Volume of another node is in it only if it is shared.
pub fn mounts(store: &Store, me: &str) -> BTreeMap<String, BTreeMap<String, Dir>> {
    let owners = resolve(store).owners;
    // A claim counts once the scheduler has written what it is bound to: this node's own first
    // fit, worked out from a store that is a write behind, could be another Volume.
    let recorded = |namespace: &str, name: &str, dir: &Dir| {
        let claim = store.get(&format!("VolumeClaim/{namespace}/{name}"));
        name == dir.name || claim.and_then(|c| c.status.as_ref()?["volume"].as_str()) == Some(&dir.name)
    };
    let mine = owners.into_iter().filter_map(|(key, outcome)| {
        let held = outcome
            .ok()
            .filter(|held| held.node.as_deref().is_none_or(|node| node == me))?;
        let namespace = parts(&key).0;
        let settled = |dirs: &BTreeMap<String, Dir>| dirs.iter().all(|(name, dir)| recorded(namespace, name, dir));
        if !settled(&held.volumes) {
            return None;
        }
        // A replica's own Volumes: those of a replica that is to be on this node, and settled.
        // (One that is not goes without: it is not started here, never on an empty directory.)
        let mut all = held.volumes;
        for own in held.each.into_values().filter_map(Result::ok) {
            if own.node.as_deref().is_none_or(|node| node == me) && settled(&own.dirs) {
                all.extend(own.dirs);
            }
        }
        Some((key, all))
    });
    crate::resource_index(mine)
}

/// The Volumes kept on more than one node: key, where each is now, and how many copies in all.
pub fn replicated(store: &Store) -> Vec<(String, Dir, u32)> {
    let kept =
        |(key, vol): (String, Vol)| (vol.replicas > 1 && vol.refused.is_none()).then_some((key, vol.dir, vol.replicas));
    each_volume(store).filter_map(kept).collect()
}

/// Where the Volume `name` of `namespace` is, if there is one that is not refused.
pub fn dir(store: &Store, namespace: &str, name: &str) -> Option<Dir> {
    let vol = volume(store, namespace, name)?;
    vol.refused.is_none().then_some(vol.dir)
}

/// How many bytes the Volume `name` of `namespace` says it holds, if it says.
pub fn size(store: &Store, namespace: &str, name: &str) -> Option<u64> {
    size_of(store, namespace, name).ok().flatten()
}

/// As `size`, but a Volume that is not in the store, or whose spec does not parse, is an error
/// (`None` is then only a Volume that says no size).
pub fn size_of(store: &Store, namespace: &str, name: &str) -> Result<Option<u64>, String> {
    let vol = store
        .get(&format!("Volume/{namespace}/{name}"))
        .ok_or(format!("Volume {namespace}/{name} is gone"))?;
    let spec: VolumeSpec = kith_yaml::from_value(&vol.spec).map_err(|e| format!("Volume {namespace}/{name}: {e}"))?;
    Ok(spec.size.map(|size| size.value() as u64))
}

/// The encrypted Volumes whose data is on `me`, and how big each is to be (bytes).
pub fn encrypted(store: &Store, me: &str) -> Vec<(Dir, u64)> {
    let mine = |vol: Vol| {
        let kept = vol.dir.encrypted && vol.refused.is_none() && vol.dir.node == me;
        kept.then(|| (vol.dir, vol.size.unwrap_or(0.0) as u64))
    };
    each_volume(store).filter_map(|(_, vol)| mine(vol)).collect()
}

/// The shared Volumes whose data is on `me`: what it serves to the other nodes.
pub fn served(store: &Store, me: &str) -> Vec<Dir> {
    let mine = |vol: Vol| (vol.shared && vol.refused.is_none() && vol.dir.node == me).then_some(vol.dir);
    each_volume(store).filter_map(|(_, vol)| mine(vol)).collect()
}

/// A directory on this node that a Volume names, held open. Its descriptor is the directory: a
/// container with the Volume mounted can swap any part of the path it was taken by for a link
/// after it was taken, and what it names does not move. [`VolumeDir::held`] is `/proc/self/fd/N`,
/// which names the held directory in this process: a file opened or a directory read through it
/// goes where it was taken, not where the path now leads. It is not a name for the directory
/// itself, so a rename or a sibling made beside it takes [`VolumeDir::real`], the path it was
/// taken at, which is also what another process reads (an NFS export, a mount's source).
#[derive(Debug)]
pub struct VolumeDir {
    fd: OwnedFd,
    via: PathBuf,
    real: PathBuf,
}

impl VolumeDir {
    /// A held directory and the path it was taken at (the root part's reply, once its descriptor
    /// came over the socket).
    pub fn from_parts(fd: OwnedFd, real: PathBuf) -> VolumeDir {
        let via = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        VolumeDir { fd, via, real }
    }

    /// The path it was taken at.
    pub fn real(&self) -> &Path {
        &self.real
    }

    /// The directory's contents, through the held descriptor, in this process only.
    pub fn held(&self) -> &Path {
        &self.via
    }

    /// The descriptor and the path it was taken at, to send to another process.
    pub fn into_parts(self) -> (OwnedFd, PathBuf) {
        (self.fd, self.real)
    }
}

/// Where kithd keeps the links to the VM disk images of the Volume `dir`, as `state` (canonical)
/// has it: `<state>/vm-images/<namespace>/<name>`, which no container mounts (T-1283).
pub fn images(state: &Path, dir: &Dir) -> Result<PathBuf, String> {
    if !named(dir) {
        return Err(format!(
            "Volume {}/{} has no name to keep images under",
            dir.namespace, dir.name
        ));
    }
    Ok(state.join("vm-images").join(&dir.namespace).join(&dir.name))
}

/// The descriptor of the Volume directory `host` names, opened beneath the state directory by its
/// parts as [`host_dir_under`] does; `None` where it is no Volume's of this node.
pub(crate) fn held_under(state: &Path, host: &Path) -> Result<Option<OwnedFd>, String> {
    let state = state
        .canonicalize()
        .map_err(|e| format!("cannot open {}: {e}", state.display()))?;
    let Ok(rest) = host.strip_prefix(state.join("volumes")) else {
        return Ok(None);
    };
    let rest = rest.to_str().ok_or("a Volume's directory that is no text")?;
    let mut parts = rest.splitn(3, '/');
    let (Some(namespace), Some(name)) = (parts.next(), parts.next()) else {
        return Err(format!("{} is no Volume's directory", host.display()));
    };
    kith_api::check_name(namespace).and_then(|()| kith_api::check_name(name))?;
    if crate::encrypted::made(&state, namespace, name) {
        return Err(crate::split::lacks("an encrypted Volume"));
    }
    let failed = |e: std::io::Error| format!("cannot open {}: {e}", host.display());
    let held = kith_dm_sys::beneath_across(&state, &format!("volumes/{namespace}/{name}"), CLOSED).map_err(failed)?;
    let Some(path) = parts.next().filter(|path| !path.is_empty()) else {
        return Ok(Some(held));
    };
    let anchor = format!("/proc/self/fd/{}", held.as_raw_fd());
    kith_dm_sys::beneath_as(Path::new(&anchor), path, CLOSED)
        .map(Some)
        .map_err(failed)
}

/// What a directory kithd makes on the way to a Volume, and the Volume's own, has: root's alone, whoever
/// makes it and whatever was opened above it. [`passable`] opens the way to one that is shared.
pub(crate) const CLOSED: u32 = 0o700;

/// Opens the way to the shared Volume `dir`, which is there, for one who may only pass: every directory
/// from `<state>/volumes` down to the one above the Volume's own is given the right to be searched
/// (`x`), and none to be listed. A client of this node's NFS server goes that way as nobody.
///
/// Said at every round of the share, so it does not matter what made a directory, or when: a unit
/// that mounts the Volume here, the share, or a kithd before this one. The state directory, the
/// Volume's own directory and every other Volume's stay as they are. Under `--split` no Volume is
/// served, and the start there closes `volumes` again (`split.rs`).
pub(crate) fn passable(state: &Path, dir: &Dir) -> Result<(), String> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    const SEARCH: u32 = 0o011;
    if dir.namespace == SYSTEM {
        return Ok(());
    }
    check_path(&dir.namespace, &dir.path)?;
    let inside = format!("volumes/{}/{}/{}", dir.namespace, dir.name, dir.path);
    let failed = |e: std::io::Error| format!("opening the way to {}: {e}", state.join(&inside).display());
    let (way, _) = inside.rsplit_once('/').unwrap_or_default();
    let mut at = crate::by_fd::open(state).map_err(failed)?;
    for step in way.split('/') {
        // (No link on the way, and nothing made: what is opened is what is changed.)
        at = kith_dm_sys::there(at.as_fd(), step).map_err(failed)?.into();
        let found = at.metadata().map_err(failed)?;
        if !found.is_dir() {
            return Err(failed(std::io::ErrorKind::NotADirectory.into()));
        }
        if found.mode() & SEARCH != SEARCH {
            crate::by_fd::mode(&at, found.mode() & 0o7777 | SEARCH).map_err(failed)?;
        }
    }
    Ok(())
}

#[cfg(test)]
pub fn host_dir(state: &Path, dir: &Dir) -> Result<VolumeDir, String> {
    host_dir_under(state, dir, &crate::policy::get())
}

/// Make the directory a volume is on this node, and hold it. In `kith-system` it is the path as
/// written; anywhere else it is `<state>/volumes/<namespace>/<name>/<path>`.
///
/// Nothing is made or followed outside that root: the parts are opened beneath it one at a time
/// by the kernel (`openat2` with `RESOLVE_BENEATH`, no links, no magic links, no other file
/// system), a part that is a link or a file is refused, and the descriptor is what is returned.
// ponytail: a `kith-system` Volume's path is the path as written and is walked by name, so a
// container with it mounted can still swap a part of it for a link; `beneath` from `/` would
// refuse the operator's own links too. Add when a node's hostPaths Volumes need the same.
pub(crate) fn host_dir_under(state: &Path, dir: &Dir, policy: &crate::policy::Policy) -> Result<VolumeDir, String> {
    check_path(&dir.namespace, &dir.path)?;
    let made = |path: &Path, e: std::io::Error| format!("cannot make {}: {e}", path.display());
    if dir.namespace == SYSTEM {
        if let Some(why) = policy.refusal("hostPaths") {
            return Err(why);
        }
        let path = PathBuf::from(&dir.path);
        // (Never kithd's own state, by whatever name: judged before anything is made there, and again by
        // what was opened.)
        let own = crate::own_state::Own::of(state);
        let (found, rest) = crate::own_state::nearest(&path).map_err(|e| made(&path, e))?;
        if let Some(why) = own.refusal_to_make(policy, &path, found.as_fd()) {
            return Err(why);
        }
        let fd = if rest.as_os_str().is_empty() {
            // (A directory, and not a link: a FIFO or a link put there since is refused, not opened.)
            use std::os::unix::fs::OpenOptionsExt;
            let flags = nix::fcntl::OFlag::O_DIRECTORY | nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK;
            let there = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags.bits())
                .open(&path);
            OwnedFd::from(there.map_err(|e| made(&path, e))?)
        } else {
            // (What is missing is made beneath what was judged, and no link is followed there. It is root's,
            // as an operator's `mkdir` makes it, also under a directory that anybody may write to.)
            let anchor = PathBuf::from(format!("/proc/self/fd/{}", found.as_raw_fd()));
            let rest = rest.to_str().ok_or("a path that is no text")?;
            kith_dm_sys::own_beneath(&anchor, rest).map_err(|e| made(&path, e))?
        };
        if let Some(why) = own.refusal(policy, &path, fd.as_fd()) {
            return Err(why);
        }
        return Ok(VolumeDir::from_parts(fd, path));
    }
    let state = state.canonicalize().map_err(|e| made(state, e))?;
    let root = state.join("volumes").join(&dir.namespace).join(&dir.name);
    // (Nothing is made under a closed one: what a workload wrote there would be in the clear.)
    if dir.encrypted && !crate::encrypted::open(&root) {
        return Err(
            "it is encrypted and not open: its key comes from the cluster's other nodes, \
                    and this node's log says what it waits for"
                .into(),
        );
    }
    // (Nor beside one that was made encrypted: what is in its file would seem to be gone.)
    if !dir.encrypted && crate::encrypted::made(&state, &dir.namespace, &dir.name) {
        return Err("it was made encrypted and its file is still on this node: say `encrypted: true` again".into());
    }
    let at = root.join(&dir.path);
    // The root is made, and entered across its mount if it is one (an encrypted Volume's is). What
    // is below it is then taken from the root's own descriptor, where no mount is entered.
    let held = kith_dm_sys::beneath_across(&state, &format!("volumes/{}/{}", dir.namespace, dir.name), CLOSED)
        .map_err(|e| made(&root, e))?;
    let anchor = format!("/proc/self/fd/{}", held.as_raw_fd());
    let fd = kith_dm_sys::beneath_as(Path::new(&anchor), &dir.path, CLOSED).map_err(|e| made(&at, e))?;
    let via = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    let kind = std::fs::metadata(&via).map_err(|e| made(&at, e))?;
    if !kind.is_dir() {
        return Err(format!("{} is not a directory", at.display()));
    }
    let real = std::fs::read_link(&via).map_err(|e| made(&at, e))?;
    if !real.starts_with(&root) {
        return Err(format!("{} is outside {}", real.display(), root.display()));
    }
    Ok(VolumeDir::from_parts(fd, real))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kith_store::Command;

    /// Two nodes with different disks and three volumes of the `default` namespace.
    const CLUSTER: &str = "
apiVersion: kith.dev/v1
kind: Node
metadata: { name: a, labels: { disk: ssd } }
spec: {}
---
apiVersion: kith.dev/v1
kind: Node
metadata: { name: b, labels: { disk: hdd } }
spec: {}
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: fast }
spec: { node: a, path: fast, size: 100Gi }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: slow }
spec: { node: b, path: slow, size: 1Ti, shared: true }
---
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: tiny }
spec: { node: a, path: tiny, size: 1Gi }
";

    fn store(extra: &str) -> Store {
        let mut store = Store::default();
        for resource in Resource::from_source(&format!("{CLUSTER}---\n{extra}")).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        store
    }

    #[test]
    fn volume_lookup_uses_live_primary_size_and_path_rules_in_its_namespace() {
        let mut store = store(
            "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: {name: fast, namespace: team}\nspec: {node: a, path: data, replicas: 2, size: 2Mi}\n",
        );
        let location = |s: &Store, ns| super::dir(s, ns, "fast").unwrap().node;
        assert_eq!(location(&store, "team"), "a");
        store
            .set_status("Volume/team/fast", Some(json!({"primary":"b"})))
            .unwrap();
        assert_eq!(location(&store, "team"), "b");
        assert_eq!(location(&store, "default"), "a");
        assert_eq!(size(&store, "team", "fast"), Some(2 * 1024 * 1024));
        assert_eq!(size(&store, "default", "fast"), Some(100 * 1024 * 1024 * 1024));
        assert_eq!(size(&store, "other", "fast"), None);
        let mut bad = store.get("Volume/team/fast").unwrap().clone();
        bad.spec["path"] = json!("/elsewhere");
        store.apply(bad).unwrap();
        assert!(super::dir(&store, "team", "fast").is_none());
        assert_eq!(size(&store, "team", "fast"), Some(2 * 1024 * 1024));
        store.delete("Volume/team/fast").unwrap();
        assert_eq!(size(&store, "team", "fast"), None);
        assert!(super::dir(&store, "team", "fast").is_none());
    }

    #[test]
    fn size_answers_what_size_of_does_without_its_error_for_every_kind_of_volume() {
        // (A spec the store will not hold, such as a size that is not a quantity, is refused at apply:
        // there is no stored Volume that is unparseable to test here.)
        let store = store(
            "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: {name: plain}\nspec: {node: a, path: p}\n\
             ---\napiVersion: kith.dev/v1\nkind: Volume\nmetadata: {name: refused}\nspec: {node: a, path: r, size: 1Gi, shared: true, replicas: 2}\n",
        );
        let answers = |name: &str| (size(&store, "default", name), size_of(&store, "default", name));
        assert_eq!(answers("tiny"), (Some(1 << 30), Ok(Some(1 << 30))));
        assert_eq!(answers("plain"), (None, Ok(None)));
        assert_eq!(answers("refused"), (Some(1 << 30), Ok(Some(1 << 30))));
        assert_eq!(answers("gone").0, None);
        assert!(answers("gone").1.is_err());
    }

    fn res(kind: &str, namespace: &str, name: &str, spec: &str) -> String {
        format!(
            "---\napiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{ name: {name}, namespace: {namespace} }}\nspec: {spec}\n"
        )
    }

    /// A Workload of `namespace` whose one container mounts each of `volumes` at `/mnt/<volume>`.
    fn workload(namespace: &str, name: &str, volumes: &[&str]) -> String {
        let mounts: Vec<String> = volumes
            .iter()
            .map(|v| format!("{{ volume: {v}, path: /mnt/{v} }}"))
            .collect();
        let spec = format!(
            "{{ template: {{ containers: [{{ name: run, image: img, volumeMounts: [{}] }}] }} }}",
            mounts.join(", ")
        );
        res("Workload", namespace, name, &spec)
    }

    /// What the scheduler does: write what `writes` says, and a second look writes nothing.
    fn settle(store: &mut Store) -> Volumes {
        let found = resolve(store);
        kith_store::run(
            store,
            Command::Status {
                statuses: writes(store),
            },
        )
        .unwrap();
        assert!(writes(store).is_empty(), "a second look writes nothing");
        found
    }

    fn status(store: &Store, key: &str) -> Value {
        store.get(key).unwrap().status.clone().unwrap_or(json!({}))
    }

    /// A Workload of three replicas whose mount of `data` is `perReplica`, and `fast` is plain.
    fn replicated_set(volumes: &[(&str, &str)]) -> String {
        let spec = "{ replicas: 3, template: { containers: [{ name: run, image: img, volumeMounts: [\
             { volume: data, perReplica: true, path: /d }, { volume: fast, path: /f }] }] } }";
        let made = volumes
            .iter()
            .map(|(name, node)| res("Volume", "default", name, &format!("{{ node: {node}, path: {name} }}")));
        [made.collect::<String>(), res("Workload", "default", "db", spec)].concat()
    }

    /// A Workload of a VM whose disks are the Volumes `volumes`, each a file the image is made in.
    fn vm_workload(name: &str, volumes: &[&str]) -> String {
        let disks: Vec<String> = volumes
            .iter()
            .map(|v| format!("{{ volume: {v}, size: 10Gi }}"))
            .collect();
        let spec = format!(
            "{{ template: {{ vms: [{{ name: m, firmware: /fw/OVMF.fd, memory: 1Gi, disks: [{}] }}] }} }}",
            disks.join(", ")
        );
        res("Workload", "default", name, &spec)
    }

    #[test]
    fn qmp_vm_disk_may_not_exceed_its_resolved_volume() {
        let source = [
            vm_workload("large", &["tiny"]),
            vm_workload("equal", &["tiny"]).replace("10Gi", "1Gi"),
            res("Volume", "default", "open", "{ node: a, path: open }"),
            vm_workload("unsized", &["open"]),
            res("VolumeClaim", "default", "data", "{ size: 2Gi }"),
            vm_workload("claimed", &["data"]).replace("10Gi", "200Gi"),
        ]
        .concat();
        let store = store(&source);
        let found = resolve(&store);
        let why = found.owners["Workload/default/large"].as_ref().unwrap_err();
        assert!(
            why.contains("tiny") && why.contains("10Gi") && why.contains("1073741824"),
            "{why}"
        );
        assert!(found.owners["Workload/default/equal"].is_ok());
        assert!(found.owners["Workload/default/unsized"].is_ok());
        let why = found.owners["Workload/default/claimed"].as_ref().unwrap_err();
        assert!(
            why.contains("fast") && why.contains("200Gi") && why.contains("107374182400"),
            "{why}"
        );
        let mounted = mounts(&store, "a");
        assert!(!mounted.contains_key("Workload/default/large"));
        assert!(mounted.contains_key("Workload/default/equal"));
    }

    /// A VM whose disk is a Volume is placed where the Volume is, like a container that mounts it: a
    /// node that does not have the Volume is not given the VM, and the reason is said. A disk
    /// is a path or a Volume, not both.
    #[test]
    fn vm_disk_placement_is_the_volumes_node_and_no_other() {
        let source = [
            res("Volume", "default", "onb", "{ node: b, path: onb, size: 1Gi }"),
            vm_workload("one", &["fast"]),
            vm_workload("split", &["fast", "onb"]),
            vm_workload("lost", &["nowhere"]),
        ]
        .concat();
        let store = store(&source);
        let found = resolve(&store);
        let one = found.owners["Workload/default/one"].clone().unwrap();
        assert_eq!(one.node.as_deref(), Some("a"));
        assert_eq!(one.volumes["fast"].node, "a");
        assert_eq!(
            found.owners["Workload/default/split"],
            Err("its volumes are on different nodes: a, b".into())
        );
        assert_eq!(
            found.owners["Workload/default/lost"],
            Err("there is no Volume or VolumeClaim nowhere".into())
        );
        // Only the Volume's node is given the VM: node b has no mount of it, and so no VM.
        assert!(mounts(&store, "a").contains_key("Workload/default/one"));
        assert!(!mounts(&store, "b").contains_key("Workload/default/one"));
        // A VM and a DeviceClaim on another node do not meet.
        let on_a = found.owners.get("Workload/default/one");
        let device = Ok(crate::claims::Held {
            node: "b".into(),
            devices: vec!["b-gpu".into()],
            seat: None,
            shares: Default::default(),
        });
        assert_eq!(
            together(Some(&device), on_a),
            Err("its DeviceClaims are on node b but its volumes on node a".into())
        );

        // A disk with a path and a volume both is refused when it is applied.
        let both = vm_workload("both", &["fast"]).replace("{ volume: fast,", "{ path: /d.raw, volume: fast,");
        let docs = Resource::from_source(&both).unwrap();
        let refused = docs.into_iter().next().unwrap().map(drop).unwrap_err().msg;
        assert!(refused.contains("set exactly one of `path`, `volume`"), "{refused}");
    }

    #[test]
    fn per_replica_mounts_pin_each_replica_to_the_node_of_its_own_volume() {
        let all_on_a = store(&replicated_set(&[("data-0", "a"), ("data-1", "a"), ("data-2", "a")]));
        let held = resolve(&all_on_a).owners["Workload/default/db"].clone().unwrap();
        // (The plain mount's node is the workload's: all replicas are on it.)
        assert_eq!(held.node.as_deref(), Some("a"));
        assert_eq!(held.each.len(), 3);
        assert_eq!(
            held.clone().of_replica(2).unwrap().volumes.keys().collect::<Vec<_>>(),
            ["data-2", "fast"]
        );
        // With no plain mount, each goes where its own is.
        let spec = "{ replicas: 3, template: { containers: [{ name: run, image: img, volumeMounts: [\
             { volume: data, perReplica: true, path: /d }] }] } }";
        let store = store(
            &[
                res("Volume", "default", "data-0", "{ node: a, path: d0 }"),
                res("Volume", "default", "data-1", "{ node: b, path: d1 }"),
                res("Volume", "default", "data-2", "{ node: a, path: d2 }"),
                res("Workload", "default", "db", spec),
            ]
            .concat(),
        );
        let held = resolve(&store).owners["Workload/default/db"].clone().unwrap();
        assert_eq!(held.node, None);
        let node = |n: u32| held.clone().of_replica(n).unwrap().node;
        assert_eq!(
            [node(0), node(1), node(2)],
            [Some("a".into()), Some("b".into()), Some("a".into())]
        );
        // Each node is given the Volumes of the replicas that are to be on it, no others.
        let on = |me: &str| -> Vec<String> { mounts(&store, me)["Workload/default/db"].keys().cloned().collect() };
        assert_eq!(on("a"), ["data-0", "data-2"]);
        assert_eq!(on("b"), ["data-1"]);
    }

    #[test]
    fn per_replica_mount_of_a_volume_missing_or_elsewhere_waits_that_replica_alone() {
        // data-2 is not there at all; the plain `fast` is on a, data-1 on b.
        let store = store(&replicated_set(&[("data-0", "a"), ("data-1", "b")]));
        let held = resolve(&store).owners["Workload/default/db"].clone().unwrap();
        assert!(held.clone().of_replica(0).is_ok());
        assert_eq!(
            held.clone().of_replica(1),
            Err("its volumes are on different nodes: a, b".into())
        );
        assert_eq!(
            held.clone().of_replica(2),
            Err("there is no Volume or VolumeClaim data-2".into())
        );
        // None of the one that waits is given to a node: never started on an empty directory.
        let given = mounts(&store, "a")["Workload/default/db"].clone();
        assert_eq!(given.keys().collect::<Vec<_>>(), ["data-0", "fast"]);
        assert!(mounts(&store, "b").is_empty());
    }

    #[test]
    fn a_mounted_volume_places_the_workload_on_its_node_and_a_bad_mount_says_why() {
        let source = [
            res("Volume", "default", "far", "{ node: b, path: far }"),
            workload("default", "db", &["fast"]),
            workload("default", "both", &["fast", "far"]),
            workload("default", "lost", &["nowhere"]),
            workload("ops", "other", &["fast"]),
            res(
                "Workload",
                "default",
                "plain",
                "{ template: { containers: [{ name: run, image: img }] } }",
            ),
        ]
        .concat();
        let store = store(&source);
        let found = resolve(&store);
        let db = found.owners["Workload/default/db"].clone().unwrap();
        assert_eq!(db.node.as_deref(), Some("a"));
        let fast = Dir {
            namespace: "default".into(),
            name: "fast".into(),
            path: "fast".into(),
            node: "a".into(),
            encrypted: false,
        };
        assert_eq!(db.volumes, BTreeMap::from([("fast".to_string(), fast)]));
        assert_eq!(
            found.owners["Workload/default/both"],
            Err("its volumes are on different nodes: a, b".into())
        );
        assert_eq!(
            found.owners["Workload/default/lost"],
            Err("there is no Volume or VolumeClaim nowhere".into())
        );
        // A volume is read in the workload's own namespace; a workload with no mounts is not in it.
        assert!(found.owners["Workload/ops/other"].is_err());
        assert!(!found.owners.contains_key("Workload/default/plain"));
        // Only the volume's node is given the mounts.
        assert!(mounts(&store, "a").contains_key("Workload/default/db"));
        assert!(mounts(&store, "b").is_empty());
        // A claimed device on another node than the volume: not placed, and the reason says so.
        let device = Ok(crate::claims::Held {
            node: "b".into(),
            devices: vec!["b-gpu".into()],
            seat: None,
            shares: Default::default(),
        });
        let on_a = found.owners.get("Workload/default/db");
        assert_eq!(
            together(Some(&device), on_a),
            Err("its DeviceClaims are on node b but its volumes on node a".into())
        );
        assert_eq!(together(None, on_a), Ok(Some("a".into())));
        assert_eq!(together(Some(&device), None), Ok(Some("b".into())));
        assert_eq!(together(None, None), Ok(None));
        assert_eq!(
            together(None, found.owners.get("Workload/default/both")).unwrap_err(),
            "its volumes are on different nodes: a, b"
        );
    }

    #[test]
    fn a_volume_claim_binds_a_free_fitting_volume_and_stays_bound() {
        let source = [
            res(
                "VolumeClaim",
                "default",
                "db",
                "{ size: 10Gi, selector: { disk: ssd } }",
            ),
            res(
                "VolumeClaim",
                "default",
                "second",
                "{ size: 10Gi, selector: { disk: ssd } }",
            ),
            res("VolumeClaim", "default", "huge", "{ size: 10Ti }"),
            res("VolumeClaim", "default", "mesh", "{ size: 1Gi, shared: true }"),
            workload("default", "app", &["db"]),
            workload("default", "waits", &["second"]),
        ]
        .concat();
        let mut store = store(&source);
        let found = settle(&mut store);
        // `fast` is the first that is big enough, on an ssd node, and free; `tiny` is too small.
        assert_eq!(status(&store, "VolumeClaim/default/db"), json!({ "volume": "fast" }));
        assert_eq!(status(&store, "Volume/default/fast"), json!({ "claim": "db" }));
        assert_eq!(status(&store, "Volume/default/tiny"), json!({}));
        assert_eq!(
            found.owners["Workload/default/app"].clone().unwrap().node.as_deref(),
            Some("a")
        );
        // Nothing else fits `second`: it says what it needs, and its workload waits with that said.
        let said = status(&store, "VolumeClaim/default/second");
        assert_eq!(
            said["message"],
            "no free Volume of this namespace is at least 10Gi and on a node labelled disk=ssd"
        );
        assert_eq!(
            found.owners["Workload/default/waits"],
            Err(format!("VolumeClaim second: {}", said["message"].as_str().unwrap()))
        );
        assert!(status(&store, "VolumeClaim/default/huge")["message"].is_string());
        // A claim that asks for shared gets a shared volume only.
        assert_eq!(status(&store, "VolumeClaim/default/mesh"), json!({ "volume": "slow" }));
        // A new volume that sorts before `fast` and fits does not take the claim from it.
        store
            .apply(
                Resource::from_source(&res("Volume", "default", "aaa", "{ node: a, path: aaa, size: 50Gi }"))
                    .unwrap()
                    .remove(0)
                    .unwrap(),
            )
            .unwrap();
        settle(&mut store);
        assert_eq!(status(&store, "VolumeClaim/default/db"), json!({ "volume": "fast" }));
        // ... and it is `second`'s now, which was waiting.
        assert_eq!(status(&store, "VolumeClaim/default/second"), json!({ "volume": "aaa" }));
        assert_eq!(status(&store, "Volume/default/aaa"), json!({ "claim": "second" }));
        // The volume goes: its claim says so and takes no other (`aaa` would fit once `second` goes):
        // the workload would start on empty data.
        store.delete("Volume/default/fast").unwrap();
        store.delete("VolumeClaim/default/second").unwrap();
        let again = settle(&mut store);
        let gone = status(&store, "VolumeClaim/default/db");
        assert_eq!(gone["volume"], "fast");
        assert!(gone["message"].as_str().unwrap().contains("is gone"), "{gone}");
        assert!(again.owners["Workload/default/app"].is_err());
        assert!(mounts(&store, "a").is_empty());
    }

    #[test]
    fn a_claim_that_says_provision_gets_a_volume_made_where_none_fits() {
        let source = [
            res("VolumeClaim", "default", "db", "{ size: 10Gi, provision: true }"),
            res(
                "VolumeClaim",
                "default",
                "huge",
                "{ size: 10Ti, provision: true, selector: { disk: hdd } }",
            ),
            res("VolumeClaim", "default", "plain", "{ size: 10Ti }"),
            res(
                "VolumeClaim",
                "kith-system",
                "anywhere",
                "{ size: 10Ti, provision: true }",
            ),
            res(
                "VolumeClaim",
                "shop",
                "cart",
                "{ size: 1Gi, provision: true, shared: true }",
            ),
        ]
        .concat();
        let mut store = store(&source);
        // A node that is not there now gets none; nor does a claim that picks only such nodes.
        let (make, _) = provision(&store, &|node| node != "b");
        let made: Vec<String> = make.iter().map(Resource::key).collect();
        assert_eq!(made, ["Volume/shop/cart"]);
        // `db` has a Volume that fits (`fast`), `plain` did not ask, and kith-system is the host's.
        let (make, gone) = provision(&store, &|_| true);
        let made: Vec<(String, &Value)> = make.iter().map(|volume| (volume.key(), &volume.spec)).collect();
        let huge = json!({ "node": "b", "path": "data", "size": "10Ti" });
        // (Then each node has two Volumes: the first by name.)
        let cart = json!({ "node": "a", "path": "data", "size": "1Gi", "shared": true });
        assert_eq!(
            made,
            [
                ("Volume/default/huge".into(), &huge),
                ("Volume/shop/cart".into(), &cart)
            ]
        );
        assert!(gone.is_empty());
        for volume in make {
            assert_eq!(volume.metadata.revision, Some(0), "made, never written over");
            store.apply(volume).unwrap();
        }
        settle(&mut store);
        assert_eq!(status(&store, "VolumeClaim/default/huge"), json!({ "volume": "huge" }));
        assert_eq!(status(&store, "VolumeClaim/default/db"), json!({ "volume": "fast" }));
        // What was made for one claim is no other's, however well it fits.
        assert!(status(&store, "VolumeClaim/default/plain")["message"].is_string());
        let (make, gone) = provision(&store, &|_| true);
        assert!(make.is_empty() && gone.is_empty());
        // It goes when its claim does, its data first, by its node; a Volume somebody made stays.
        store.delete("VolumeClaim/default/huge").unwrap();
        store.delete("VolumeClaim/default/db").unwrap();
        assert!(provision(&store, &|_| true).1.is_empty());
        assert_eq!(wipes(&store, "b").len(), 1);
    }

    /// A Volume of `default` the way `provision` makes one, on `node`; `retain` marks it kept.
    fn made(name: &str, node: &str, retain: bool) -> String {
        let keep = if retain { ", kith.dev/reclaim: retain" } else { "" };
        format!(
            "---\napiVersion: kith.dev/v1\nkind: Volume\nmetadata: {{ name: {name}, annotations: {{ kith.dev/made-for-claim: \"true\"{keep} }} }}\nspec: {{ node: {node}, path: data, size: 1Gi }}\n"
        )
    }

    /// A Volume's directory is made by the root part (`root_part::volume`), so no code of kithd
    /// outside this file and the root part calls `host_dir` itself (T-1493): the share, the VM and
    /// the encrypted volumes all ask through it. Only the code above each file's test module counts.
    #[test]
    fn no_code_outside_the_root_part_makes_a_volume_directory_itself() {
        fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    rust_files(&path, found);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    found.push(path);
                }
            }
        }
        let mut files = Vec::new();
        rust_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        assert!(files.len() > 20, "the source of kithd was not found: {files:?}");
        let mut calls = Vec::new();
        for file in files {
            if file.ends_with("volumes.rs") || file.ends_with("root_part.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            let code = text.split("\nmod tests").next().unwrap_or_default();
            for (at, line) in code.lines().enumerate() {
                let code_line = !line.trim_start().starts_with("//");
                if code_line && line.contains("host_dir(") && !line.contains("host_dir_under(") {
                    calls.push(format!("{}:{}", file.display(), at + 1));
                }
            }
        }
        assert!(calls.is_empty(), "host_dir is called outside the root part: {calls:?}");
    }

    #[test]
    fn wipes_lists_a_made_volume_whose_claim_is_gone_for_its_node() {
        let source = [
            made("m1", "a", false),
            made("m2", "b", false),
            made("kept", "a", true),
            made("claimed", "a", false),
            res("VolumeClaim", "default", "claimed", "{ size: 1Gi, provision: true }"),
            // Gone, but on a node no longer in the cluster: nothing there to wait for.
            made("orphan", "lost", false),
        ]
        .concat();
        let store = store(&source);
        let names = |dirs: Vec<Dir>| dirs.into_iter().map(|dir| dir.name).collect::<Vec<_>>();
        assert_eq!(names(wipes(&store, "a")), ["m1"]);
        assert_eq!(names(wipes(&store, "b")), ["m2"]);
        // `fast`, `slow` and `tiny` were applied by hand: in neither list, however their claim stands.
        // The retained one and the orphan go at once (their data, if any, stays); the others wait for their node.
        let (_, gone) = provision(&store, &|_| true);
        assert_eq!(gone, ["Volume/default/kept", "Volume/default/orphan"]);
    }

    #[test]
    fn wiping_removes_the_volume_directory_and_no_other() {
        let state = state("wipe");
        let at = |ns: &str, name: &str| state.join("volumes").join(ns).join(name);
        let kept = [at("shop", "data2"), at("shop", "other"), at("web", "data")];
        for dir in kept.iter().chain([&at("shop", "data")]) {
            std::fs::create_dir_all(dir.join("db")).unwrap();
            std::fs::write(dir.join("db/file"), "x").unwrap();
        }
        let outside = state.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("precious"), "x").unwrap();
        // A link inside the volume (a container made it) is removed, not followed.
        std::os::unix::fs::symlink(&outside, at("shop", "data").join("link")).unwrap();
        wipe(&state, &dir("shop", "data")).unwrap();
        assert!(!at("shop", "data").exists());
        assert!(kept.iter().all(|path| path.join("db/file").exists()));
        assert!(outside.join("precious").exists());
        // Again, nothing is left to remove.
        wipe(&state, &dir("shop", "data")).unwrap();
        // The volume's own directory a link, or the namespace's: refused, nothing outside touched.
        std::os::unix::fs::symlink(&outside, at("shop", "link")).unwrap();
        let mut linked = dir("shop", "data");
        linked.name = "link".into();
        assert!(wipe(&state, &linked).unwrap_err().contains("symbolic link"));
        std::fs::create_dir_all(outside.join("db")).unwrap();
        std::os::unix::fs::symlink(&outside, state.join("volumes/ns")).unwrap();
        let mut through = dir("ns", "data");
        through.name = "db".into();
        assert!(wipe(&state, &through).unwrap_err().contains("symbolic link"));
        assert!(outside.join("db").exists());
        // A name or namespace that leaves its place, and a path anywhere on the host, are refused.
        for (ns, name) in [
            ("shop", ".."),
            ("..", "data"),
            ("shop", ""),
            ("", "data"),
            ("shop", "a/b"),
            ("shop", "."),
        ] {
            let mut bad = dir(ns, "data");
            bad.name = name.into();
            assert!(wipe(&state, &bad).is_err(), "{ns:?} {name:?}");
        }
        assert!(wipe(&state, &dir(SYSTEM, "/tmp")).is_err());
        assert!(outside.join("precious").exists() && at("web", "data").join("db/file").exists());
        assert!(state.join("volumes/shop/other/db/file").exists());
    }

    #[test]
    fn a_retained_volume_goes_but_its_data_stays() {
        let state = state("retain");
        let source = [
            res("VolumeClaim", "default", "db", "{ size: 10Ti, provision: true }"),
            res("VolumeClaim", "default", "later", "{ size: 10Ti, provision: true }"),
        ]
        .concat();
        let mut store = store(&source);
        // A claim that says retain has it said on its Volume as it is made.
        let mut claim = store.get("VolumeClaim/default/db").unwrap().clone();
        claim.metadata.annotations.insert(RECLAIM.into(), "retain".into());
        claim.metadata.revision = None;
        store.apply(claim).unwrap();
        let (make, _) = provision(&store, &|_| true);
        let [db, later] = <[Resource; 2]>::try_from(make).unwrap();
        assert_eq!(db.metadata.annotations.get(RECLAIM).map(String::as_str), Some("retain"));
        assert!(!later.metadata.annotations.contains_key(RECLAIM));
        store.apply(db).unwrap();
        store.apply(later).unwrap();
        // A claim that says it after its Volume was made gives the Volume the mark, and takes it away again.
        let mut claim = store.get("VolumeClaim/default/later").unwrap().clone();
        claim.metadata.annotations.insert(RECLAIM.into(), "retain".into());
        claim.metadata.revision = None;
        store.apply(claim).unwrap();
        let (make, _) = provision(&store, &|_| true);
        assert_eq!(make.len(), 1);
        assert_eq!(make[0].key(), "Volume/default/later");
        assert_ne!(
            make[0].metadata.revision,
            Some(0),
            "an edit of the live one, not a new one"
        );
        store.apply(make.into_iter().next().unwrap()).unwrap();
        assert!(
            provision(&store, &|_| true).0.is_empty(),
            "a second look writes nothing"
        );
        // Its claim goes: the Volume is deleted at once and nothing is left to wipe.
        store.delete("VolumeClaim/default/db").unwrap();
        assert!(wipes(&store, "a").is_empty() && wipes(&store, "b").is_empty());
        assert!(
            provision(&store, &|_| true)
                .1
                .contains(&"Volume/default/db".to_string())
        );
        // Its data is where it was, and the next claim of the name finds it.
        let held = Dir {
            name: "db".into(),
            ..dir("default", "data")
        };
        let there = host_dir(&state, &held).unwrap();
        std::fs::write(there.held().join("kept"), "x").unwrap();
        store.delete("Volume/default/db").unwrap();
        let again = host_dir(&state, &held).unwrap();
        assert_eq!(std::fs::read_to_string(again.held().join("kept")).unwrap(), "x");
    }

    #[test]
    fn a_volume_of_the_name_is_mounted_before_a_claim_of_it() {
        let source = [
            res(
                "VolumeClaim",
                "default",
                "slow",
                "{ size: 1Gi, selector: { disk: ssd } }",
            ),
            workload("default", "app", &["slow"]),
        ]
        .concat();
        let found = resolve(&store(&source));
        // `slow` is both a Volume (on b) and a claim (that binds `fast`, on a): the Volume is mounted.
        let held = found.owners["Workload/default/app"].clone().unwrap();
        // (It is shared, so it pins the workload to no node; its data is on b.)
        let slow = &held.volumes["slow"];
        assert_eq!((held.node, slow.name.as_str(), slow.node.as_str()), (None, "slow", "b"));
    }

    #[test]
    fn a_volume_that_takes_over_a_claims_name_says_so_in_the_claim() {
        let source = [
            res(
                "VolumeClaim",
                "default",
                "slow",
                "{ size: 1Gi, selector: { disk: ssd } }",
            ),
            res("VolumeClaim", "default", "huge", "{ size: 10Ti }"),
            res(
                "VolumeClaim",
                "default",
                "fast",
                "{ size: 1Gi, selector: { disk: ssd } }",
            ),
            res(
                "VolumeClaim",
                "default",
                "mid",
                "{ size: 1Gi, selector: { disk: ssd } }",
            ),
            res("Volume", "default", "huge", "{ node: a, path: huge, size: 1Ki }"),
            res("Volume", "default", "extra", "{ node: a, path: extra, size: 1Gi }"),
            workload("default", "app", &["slow"]),
        ]
        .concat();
        let mut store = store(&source);
        settle(&mut store);
        // The claim `slow` binds `tiny` (`extra` is `fast`'s, `fast` is `mid`'s); the workload that
        // mounts `slow` gets the Volume `slow`, and the claim names it.
        let said = status(&store, "VolumeClaim/default/slow");
        assert_eq!(said["volume"], "tiny");
        let note = said["message"].as_str().unwrap();
        assert!(note.contains("Volume slow"), "{note}");
        // One that binds nothing says what it needs, and the Volume of its name too.
        let said = status(&store, "VolumeClaim/default/huge");
        let note = said["message"].as_str().unwrap();
        assert!(
            note.contains("no free Volume") && note.contains("Volume huge"),
            "{note}"
        );
        // `fast` the claim takes `extra` (the first that fits), and says `fast` the Volume is another's.
        let said = status(&store, "VolumeClaim/default/fast");
        assert_eq!(said["volume"], "extra");
        assert!(said["message"].as_str().unwrap().contains("Volume fast"), "{said}");
        // A claim with no Volume of its name has no note.
        assert_eq!(status(&store, "VolumeClaim/default/mid"), json!({ "volume": "fast" }));
    }

    #[test]
    fn bind_reads_each_nodes_labels_once_however_many_claims_and_volumes() {
        let claims: String = (0..200)
            .map(|n| {
                res(
                    "VolumeClaim",
                    "default",
                    &format!("c{n}"),
                    "{ size: 1Gi, selector: { disk: nvme } }",
                )
            })
            .collect();
        let vols: String = (0..20)
            .map(|n| {
                res(
                    "Volume",
                    "default",
                    &format!("v{n}"),
                    &format!("{{ node: a, path: v{n}, size: 1Mi }}"),
                )
            })
            .chain((0..20).map(|n| {
                res(
                    "Volume",
                    "default",
                    &format!("w{n}"),
                    &format!("{{ node: b, path: w{n} }}"),
                )
            }))
            .collect();
        let store = store(&format!("{claims}{vols}"));
        let asked = std::cell::Cell::new(0);
        let labels = |node: &str| {
            asked.set(asked.get() + 1);
            store
                .get(&format!("Node/{node}"))
                .map(|node| node.metadata.labels.clone())
        };
        let (bound, _) = bind_with(&store, &volumes(&store), &labels);
        // (No node is `nvme`, so every claim is paired with every Volume that is big enough.)
        assert!(bound.values().all(Result::is_err), "{bound:?}");
        // The nodes a, b and the one the CLUSTER's Volumes name (a, b): two Nodes, asked once each.
        assert_eq!(asked.get(), 2);
    }

    #[test]
    fn a_volume_path_outside_the_namespaces_root_is_refused_in_the_status_and_places_nothing() {
        let source = [
            res("Volume", "default", "abs", "{ node: a, path: /etc }"),
            res("Volume", "default", "up", "{ node: a, path: ../x }"),
            res("Volume", "default", "gap", "{ node: a, path: a//b }"),
            res("Volume", "kith-system", "host", "{ node: a, path: /srv/shared }"),
            res("Volume", "kith-system", "rel", "{ node: a, path: srv }"),
            res("VolumeClaim", "default", "c", "{ size: 1 }"),
            workload("default", "w1", &["abs"]),
            workload("kith-system", "w2", &["host"]),
        ]
        .concat();
        let mut store = store(&source);
        let found = settle(&mut store);
        let refused = found.owners["Workload/default/w1"].clone().unwrap_err();
        assert!(
            refused.starts_with("Volume abs: path `/etc` must be relative"),
            "{refused}"
        );
        assert!(status(&store, "Volume/default/abs")["message"].is_string());
        assert!(status(&store, "Volume/default/up")["message"].is_string());
        assert!(status(&store, "Volume/default/gap")["message"].is_string());
        // Only kith-system may name a host path, and an absolute one.
        assert!(found.owners["Workload/kith-system/w2"].is_ok());
        assert_eq!(status(&store, "Volume/kith-system/host"), json!({}));
        assert!(
            status(&store, "Volume/kith-system/rel")["message"]
                .as_str()
                .unwrap()
                .contains("absolute")
        );
        // A claim never binds a volume that is refused (it has no size, so anything it asks fits).
        assert_ne!(status(&store, "VolumeClaim/default/c")["volume"], "abs");
    }

    /// A made-up state directory.
    fn state(name: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::canonical(&format!("kith-volumes-{name}"))
    }

    fn dir(namespace: &str, path: &str) -> Dir {
        Dir {
            namespace: namespace.into(),
            name: "data".into(),
            path: path.into(),
            node: "a".into(),
            encrypted: false,
        }
    }

    /// A claim's deletion takes the Volume it made and nothing else: one applied by hand stays
    /// (and its data, which `wipe` is never asked for), and `retain` keeps the data.
    #[test]
    fn provisioned_only_a_made_volume_without_retain_is_wiped_when_its_claim_goes() {
        let source = [
            res("Volume", "default", "by-hand", "{ node: a, path: data, size: 1Gi }"),
            res("VolumeClaim", "default", "by-hand", "{ size: 1Gi, provision: true }"),
            made("auto", "a", false),
            res("VolumeClaim", "default", "auto", "{ size: 1Gi, provision: true }"),
            made("kept", "a", true),
            res("VolumeClaim", "default", "kept", "{ size: 1Gi, provision: true }"),
        ]
        .concat();
        let mut store = store(&source);
        let names = |dirs: Vec<Dir>| dirs.into_iter().map(|dir| dir.name).collect::<Vec<_>>();
        // With their claims, none is touched.
        assert!(wipes(&store, "a").is_empty());
        assert!(provision(&store, &|_| true).1.is_empty());
        for claim in ["by-hand", "auto", "kept"] {
            store.delete(&format!("VolumeClaim/default/{claim}")).unwrap();
        }
        // The made one has its data removed first by its node; the retained one is deleted at
        // once, its data left; the one applied by hand is in neither list.
        assert_eq!(names(wipes(&store, "a")), ["auto"]);
        assert!(wipes(&store, "b").is_empty());
        assert_eq!(provision(&store, &|_| true).1, ["Volume/default/kept"]);
        // The mark is the Volume's, not the claim's: a hand-applied Volume does not take it on
        // when a claim of its name says `provision`, or `retain`.
        let hand = store.get("Volume/default/by-hand").unwrap();
        assert!(!hand.metadata.annotations.contains_key(MADE_FOR_CLAIM));
    }

    #[test]
    fn provisioned_wipe_never_leaves_the_volumes_own_directory() {
        let state = state("contained");
        let at = |ns: &str, name: &str| state.join("volumes").join(ns).join(name);
        let outside = state.join("outside");
        std::fs::create_dir_all(outside.join("sub")).unwrap();
        std::fs::write(outside.join("sub/precious"), "x").unwrap();
        std::fs::write(state.join("file"), "x").unwrap();
        let near = at("shop", "other");
        std::fs::create_dir_all(near.join("data")).unwrap();
        std::fs::write(near.join("data/file"), "x").unwrap();
        // Links a container made in the Volume, at every depth, to a directory, to a file, to the
        // namespace's directory, and one that is dangling: unlinked, never followed.
        let deep = at("shop", "data").join("data/a/b");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("file"), "x").unwrap();
        for (name, to) in [
            ("data/out", outside.clone()),
            ("data/a/b/out", outside.join("sub")),
            ("data/f", state.join("file")),
            ("data/up", at("shop", "")),
            ("data/gone", state.join("nothing")),
        ] {
            std::os::unix::fs::symlink(to, at("shop", "data").join(name)).unwrap();
        }
        // A directory the container shut itself out of, and one inside it.
        let shut = at("shop", "data").join("data/shut");
        std::fs::create_dir_all(shut.join("in")).unwrap();
        std::fs::write(shut.join("in/file"), "x").unwrap();
        std::fs::set_permissions(shut.join("in"), std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
        std::fs::set_permissions(&shut, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
        wipe(&state, &dir("shop", "data")).unwrap();
        assert!(
            at("shop", "data").symlink_metadata().is_err(),
            "the Volume's directory is gone"
        );
        assert!(outside.join("sub/precious").exists() && state.join("file").exists());
        assert!(near.join("data/file").exists());
        // Nothing of it is left beside it either (no level of the removal).
        let beside: Vec<_> = std::fs::read_dir(at("shop", "")).unwrap().flatten().collect();
        assert_eq!(beside.len(), 1, "{beside:?}");
    }

    #[test]
    fn a_namespaces_volume_directory_is_made_under_its_own_root_and_nowhere_else() {
        let state = state("root");
        let made = host_dir(&state, &dir("shop", "db/files")).unwrap();
        assert_eq!(made.real(), state.join("volumes/shop/data/db/files"));
        assert!(made.held().is_dir());
        // A second time finds it as it is.
        assert_eq!(host_dir(&state, &dir("shop", "db/files")).unwrap().real(), made.real());
        std::fs::write(made.held().join("kept"), "x").unwrap();
        assert!(
            host_dir(&state, &dir("shop", "db/files"))
                .unwrap()
                .held()
                .join("kept")
                .exists()
        );
        for bad in ["/etc", "../x", "a/../../x", "a//b", "", ".", "a/", "a/./b", "x\0y"] {
            let why = host_dir(&state, &dir("shop", bad)).unwrap_err();
            assert!(why.contains("must be relative"), "{bad:?}: {why}");
        }
        // Nothing outside the root was made by any of that.
        assert!(!state.join("volumes/shop/x").exists() && !state.join("x").exists());
    }

    /// The way to a shared Volume can be passed by one who is nobody there (what an NFS client is), and
    /// not listed, whoever made its directories first; the state directory, the Volume's own directory
    /// and a Volume that is not shared stay closed.
    #[test]
    fn the_way_to_a_shared_volume_is_passed_whoever_made_it_first_and_no_other_is_opened() {
        use std::os::unix::fs::PermissionsExt;
        let named = |name: &str| Dir {
            name: name.into(),
            ..dir("shop", "db/files")
        };
        let way = ["volumes", "volumes/shop", "volumes/shop/data", "volumes/shop/data/db"];
        let closed = [
            "",
            "volumes/shop/data/db/files",
            "volumes/shop/before",
            "volumes/shop/before/db",
            "volumes/shop/before/db/files",
            "volumes/shop/after",
            "volumes/shop/after/db",
            "volumes/shop/after/db/files",
        ];
        // What is there when the share comes: nothing; what a unit's mount made; what an older kithd made.
        for first in ["share", "unit", "older"] {
            let state = state(&format!("passable-{first}"));
            let set = |path: &str, mode| {
                std::fs::set_permissions(state.join(path), std::fs::Permissions::from_mode(mode)).unwrap();
            };
            let mode = |path: &str| std::fs::metadata(state.join(path)).unwrap().permissions().mode() & 0o7777;
            set("", 0o700);
            host_dir(&state, &named("before")).unwrap();
            if first == "share" {
                std::fs::remove_dir_all(state.join("volumes")).unwrap();
            }
            host_dir(&state, &named("data")).unwrap();
            if first == "older" {
                way.iter().for_each(|step| set(step, 0o700));
            }
            passable(&state, &named("data")).unwrap();
            host_dir(&state, &named("before")).unwrap();
            host_dir(&state, &named("after")).unwrap();
            for step in way {
                assert_eq!(mode(step), 0o711, "{first} first: {step}");
            }
            for shut in closed {
                assert_eq!(mode(shut), 0o700, "{first} first: {shut:?}");
            }
        }
    }

    /// A directory on the way that lets more pass keeps that, and a link there is not followed.
    #[test]
    fn opening_the_way_to_a_volume_takes_nothing_away_and_follows_no_link() {
        use std::os::unix::fs::PermissionsExt;
        let state = state("passable-link");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        host_dir(&state, &dir("shop", "db/files")).unwrap();
        let wide = state.join("volumes/shop");
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o755)).unwrap();
        passable(&state, &dir("shop", "db/files")).unwrap();
        assert_eq!(mode(&wide), 0o755);
        let outside = state.join("outside");
        std::fs::create_dir_all(outside.join("files")).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::rename(wide.join("data/db"), wide.join("data/was")).unwrap();
        std::os::unix::fs::symlink(&outside, wide.join("data/db")).unwrap();
        assert!(passable(&state, &dir("shop", "db/files")).is_err());
        assert_eq!(mode(&outside), 0o700, "what a link on the way names was opened");
    }

    #[test]
    fn a_volume_path_through_a_symlink_planted_in_the_root_is_refused() {
        let state = state("link");
        let outside = state.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        // A container with the volume mounted made a link in it that points out of it.
        let root = host_dir(&state, &dir("shop", "base")).unwrap();
        std::os::unix::fs::symlink(&outside, root.held().join("link")).unwrap();
        let why = host_dir(&state, &dir("shop", "base/link/sub")).unwrap_err();
        assert!(why.contains("symbolic link"), "{why}");
        assert!(!outside.join("sub").exists(), "nothing was made through the link");
        // The link itself as the whole path is refused too, and so is a link to a file.
        assert!(host_dir(&state, &dir("shop", "base/link")).is_err());
        let file = state.join("file");
        std::fs::write(&file, "x").unwrap();
        std::os::unix::fs::symlink(&file, root.held().join("f")).unwrap();
        assert!(host_dir(&state, &dir("shop", "base/f")).is_err());
        // A plain file where a directory is wanted is refused as well.
        std::fs::write(root.held().join("plain"), "x").unwrap();
        assert!(
            host_dir(&state, &dir("shop", "base/plain/x"))
                .unwrap_err()
                .contains("Not a directory")
        );
    }

    /// A container with the Volume mounted swaps the part `sub` of its path for a link to outside
    /// the root, and back, while `host_dir` takes it. Each directory taken is inside the root, and
    /// the descriptor it is held by refers to a directory inside the root too: never outside.
    #[test]
    fn host_dir_beneath() {
        let state = state("beneath");
        let root = state.canonicalize().unwrap().join("volumes/shop/data");
        let outside = state.join("outside");
        std::fs::create_dir_all(outside.join("in")).unwrap();
        let part = root.join("sub");
        std::fs::create_dir_all(&part).unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut taken = 0;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                use std::sync::atomic::Ordering::Relaxed;
                while !stop.load(Relaxed) {
                    let _ = std::fs::remove_dir(&part);
                    let _ = std::os::unix::fs::symlink(&outside, &part);
                    let _ = std::fs::remove_file(&part);
                    let _ = std::fs::create_dir(&part);
                }
            });
            for _ in 0..2000 {
                let Ok(held) = host_dir(&state, &dir("shop", "sub")) else {
                    continue;
                };
                taken += 1;
                assert!(held.real().starts_with(&root), "{}", held.real().display());
                // The descriptor's own path: a directory inside the root, whatever was swapped since.
                let at = std::fs::read_link(held.held()).unwrap();
                assert!(at.starts_with(&root), "{}", at.display());
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        assert!(taken > 0, "no directory was taken at all");
    }

    /// A Volume whose root is a mount (an encrypted one is) is entered, and a mount below its root
    /// is refused, as a link would be. Mounting needs a mount namespace (`unshare -Urm` gives one
    /// to an unprivileged run): where there is none the test says so and passes.
    #[test]
    fn a_volume_root_that_is_a_mount_is_entered_and_nothing_below_it() {
        use nix::mount::{MntFlags, MsFlags, mount, umount2};
        let guard = crate::scratch::Scratch::new("kith-volumes-mount-root");
        let state = guard.canonicalize().unwrap();
        let root = state.join("volumes/shop/data");
        std::fs::create_dir_all(&root).unwrap();
        if let Err(e) = mount(Some("tmpfs"), &root, Some("tmpfs"), MsFlags::empty(), None::<&str>) {
            eprintln!("no mount namespace here ({e}): not run");
            return;
        }
        let inner = root.join("inner");
        std::fs::create_dir(&inner).unwrap();
        mount(Some("tmpfs"), &inner, Some("tmpfs"), MsFlags::empty(), None::<&str>).unwrap();
        let entered = host_dir(&state, &dir("shop", "sub"));
        let below = host_dir(&state, &dir("shop", "inner"));
        let _ = umount2(&inner, MntFlags::MNT_DETACH);
        let _ = umount2(&root, MntFlags::MNT_DETACH);
        let entered = entered.expect("a Volume whose root is a mount is entered");
        assert!(entered.real().starts_with(&root), "{}", entered.real().display());
        assert!(below.is_err(), "a mount below the root was entered");
    }

    /// A kith-system path that is a link is refused, not followed to whatever it points at.
    #[test]
    fn a_kith_system_path_that_is_a_link_is_refused() {
        let state = state("system-link");
        let target = state.join("target");
        std::fs::create_dir(&target).unwrap();
        let link = state.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(host_dir(&state, &dir(SYSTEM, link.to_str().unwrap())).is_err());
    }

    /// A directory is renamed by the path it was taken at. Its `held` path names a link in
    /// `/proc`, not the directory: a rename by it fails, so a restore or a replica placed by it
    /// would replace nothing.
    #[test]
    fn a_held_directory_is_renamed_by_its_real_path() {
        let state = state("held-rename");
        let made = host_dir(&state, &dir("shop", "db")).unwrap();
        let moved = made.real().with_file_name("moved");
        assert!(std::fs::rename(made.held(), &moved).is_err());
        std::fs::rename(made.real(), &moved).unwrap();
        assert!(moved.is_dir());
    }

    #[test]
    fn a_kith_system_volume_is_the_path_as_written() {
        let state = state("system");
        let outside = crate::scratch::Scratch::canonical("kithd-volumes-outside");
        let at = outside.join("somewhere/else");
        let made = host_dir(&state, &dir(SYSTEM, at.to_str().unwrap())).unwrap();
        assert_eq!(made.real(), at);
        assert!(at.is_dir());
        assert!(
            host_dir(&state, &dir(SYSTEM, "relative"))
                .unwrap_err()
                .contains("absolute")
        );
        // A node whose owner turned that off makes none, and says which word did; a Volume
        // under the state directory is made as before.
        let hardened = crate::policy::Policy::hardened();
        let never = outside.join("never");
        let why = host_dir_under(&state, &dir(SYSTEM, never.to_str().unwrap()), &hardened).unwrap_err();
        assert!(why.contains("hostPaths is off") && !never.exists(), "{why}");
        assert!(host_dir_under(&state, &dir("shop", "kept"), &hardened).is_ok());
    }

    /// It is never kithd's own state, a part of it or what holds it, by whatever name (T-1847): nothing is
    /// made there either. The node's policy alone lifts it.
    #[test]
    fn a_kith_system_volume_is_never_kithds_own_state() {
        let outside = crate::scratch::Scratch::canonical("kithd-volumes-own");
        let state = outside.join("lib/kith");
        std::fs::create_dir_all(state.join("pki")).unwrap();
        host_dir(&state, &dir("shop", "db")).unwrap();
        std::os::unix::fs::symlink(outside.join("lib"), outside.join("link")).unwrap();
        let asked = |at: &str, policy: &str| {
            let at = outside.join(at);
            host_dir_under(&state, &dir(SYSTEM, at.to_str().unwrap()), &policy.parse().unwrap())
        };
        for at in [
            "lib/kith",
            "lib/kith/pki",
            "lib/kith/volumes/shop/db",
            "lib",
            "link/kith",
            "link/kith/pki",
            "lib/kith/made",
        ] {
            let why = asked(at, "").map(|made| made.real().to_path_buf()).unwrap_err();
            assert!(why.contains("own-state"), "{at}: {why}");
        }
        assert!(!state.join("made").exists(), "nothing is made in it");
        assert!(asked("srv/data", "").is_ok() && asked("lib/other", "").is_ok());
        assert!(asked("lib/kith/pki", "own-state").is_ok() && asked("lib", "own-state").is_ok());
    }

    /// A workload whose volumes are all shared goes on any node, and every node may mount them;
    /// one that also mounts a volume that is not goes where that one is. Only the volume's own
    /// node serves it, and a shared volume with a path anywhere on the host is refused.
    #[test]
    fn a_shared_volume_pins_nothing_and_is_served_by_its_node_only() {
        let source = [
            CLUSTER.to_string(),
            workload("default", "anywhere", &["slow"]),
            workload("default", "pinned", &["slow", "fast"]),
            res(
                "Volume",
                "kith-system",
                "host",
                "{ node: a, path: /srv/all, shared: true }",
            ),
            workload("kith-system", "system", &["host"]),
        ]
        .concat();
        let store = store(&source);
        let found = resolve(&store);
        assert_eq!(found.owners["Workload/default/anywhere"].clone().unwrap().node, None);
        assert_eq!(together(None, found.owners.get("Workload/default/anywhere")), Ok(None));
        assert_eq!(
            found.owners["Workload/default/pinned"].clone().unwrap().node.as_deref(),
            Some("a")
        );
        for node in ["a", "b"] {
            let mounted = mounts(&store, node);
            assert_eq!(mounted["Workload/default/anywhere"]["slow"].node, "b", "{node}");
            assert_eq!(mounted.contains_key("Workload/default/pinned"), node == "a");
        }
        let names = |node: &str| served(&store, node).into_iter().map(|dir| dir.name).collect::<Vec<_>>();
        assert_eq!((names("a"), names("b")), (vec![], vec!["slow".to_string()]));
        let refused = found.owners["Workload/kith-system/system"].clone().unwrap_err();
        assert!(
            refused.contains("a shared volume cannot be in kith-system"),
            "{refused}"
        );
    }

    /// The first example of the Storage guide is a real one: it applies, binds and places.
    #[test]
    fn the_readme_volume_example_applies_binds_and_places() {
        let section = include_str!("../../../docs/guide/storage.md");
        let example = section.split("```yaml\n").nth(1).and_then(|s| s.split("```").next());
        let mut store = Store::default();
        let nodes = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: n1 }\nspec: {}\n---\n";
        let source = format!("{nodes}{}", example.expect("a yaml example"));
        for resource in Resource::from_source(&source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let found = settle(&mut store);
        let held = found.owners.values().next().expect("a workload that mounts").clone();
        assert_eq!(held.unwrap().node.as_deref(), Some("n1"));
        assert_eq!(status(&store, "VolumeClaim/default/db-data")["volume"], "db-disk");
    }
}
