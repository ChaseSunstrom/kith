//! kith resources: the envelope every resource shares, the built-in kinds and
//! their JSON Schemas, and the store that keeps them (PLAN.md §4.2, §4.3).

pub mod cron;
pub mod kinds;
pub mod schema;
pub mod store;

use kinds::*;
use kith_yaml::{Doc, Field, Node};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const API_VERSION: &str = "kith.dev/v1";
pub const DEFAULT_NAMESPACE: &str = "default";
/// How many levels a submitted resource may nest, counted from the resource itself. The Raft log
/// wraps a resource in about seven more levels and reads an entry back with serde_json, which
/// reads at most 127: a deeper resource is written but could not be read back.
pub const MAX_DEPTH: usize = 64;

/// How many levels `value` nests below itself, walked without recursion and no further than
/// `cap`, so that the walk of a value is bounded as the value is.
pub fn nesting(value: &Value, cap: usize) -> usize {
    let (mut deepest, mut stack) = (0, vec![(value, 0)]);
    while let Some((value, level)) = stack.pop() {
        if level > deepest {
            deepest = level;
            if deepest > cap {
                break;
            }
        }
        match value {
            Value::Object(map) => stack.extend(map.values().map(|child| (child, level + 1))),
            Value::Array(items) => stack.extend(items.iter().map(|child| (child, level + 1))),
            _ => {}
        }
    }
    deepest
}

/// Allow two keys to be plugged in, then four touches. Each outer request gets
/// another 30 seconds so the inner request can report its own timeout first.
pub const KEY_ENROL_WAIT: std::time::Duration = std::time::Duration::from_secs(120);
pub const KEY_ENROL_TOTAL: std::time::Duration = std::time::Duration::from_secs(2 * KEY_ENROL_WAIT.as_secs() + 120);
pub const KEY_ENROL_FORWARD: std::time::Duration = std::time::Duration::from_secs(KEY_ENROL_TOTAL.as_secs() + 30);
pub const KEY_ENROL_CLIENT: std::time::Duration = std::time::Duration::from_secs(KEY_ENROL_FORWARD.as_secs() + 30);

/// A spec revision starts over at one on replacement. Bind the creation
/// entry too (zero for Nodes that predate the creation record).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainVersion {
    pub revision: u64,
    pub born: u64,
}

/// The plan and its precondition come from one read. The older GET and
/// dry runs still return the lines alone.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum DrainPlan {
    At { plan: Vec<Value>, version: DrainVersion },
    Lines(Vec<Value>),
}

/// Only the two operations the drain command emits, with one literal Node
/// name and canonical decimal numbers. Every replica checks this spelling.
pub fn drain_request(path: &str) -> Option<(&str, &str, DrainVersion)> {
    fn number(s: &str) -> Option<u64> {
        if (s.starts_with('0') && s.len() > 1) || !s.as_bytes().first()?.is_ascii_digit() {
            return None;
        }
        s.parse().ok()
    }
    let (name, query) = path.strip_prefix("/v1/drain/")?.split_once("?do=")?;
    let (step, version) = query.split_once("&revision=")?;
    let (revision, born) = version.split_once("&born=")?;
    let revision = number(revision)?;
    if revision == 0 || !matches!(step, "drain" | "undrain") || check_name(name).is_err() {
        return None;
    }
    Some((
        name,
        step,
        DrainVersion {
            revision,
            born: number(born)?,
        },
    ))
}

/// Is `method` `path` a request one node passes on to another for whoever asked it: a unit's logs,
/// a Volume's files, an image's scan on a node, a node's passphrase, new recovery key, encryption or
/// security keys, a backup's restore, a replica's
/// restart (a `kubectl delete pod`), and a change to
/// the store a control node that is not the leader passes on as it came (an apply, a delete, a
/// rollback or signed drain). kithd reads the signer of such a request from the node that passed it on (`FOR`);
/// the CLI signs a read of one, and any other request it signs anyway. The one list for both.
pub fn passed_on(method: &str, path: &str) -> bool {
    let path = path.split('?').next().unwrap_or("");
    let Some(rest) = path.strip_prefix("/v1/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    match parts[..] {
        ["logs", _, ..]
        | ["scan", _]
        | ["volumes", _, _, "files"]
        | ["lock", _, "passphrase" | "recovery" | "encrypt" | "fido2"]
        | ["backups", _, _, "restore"]
        | ["backups", _, _, "restore-to", _] => true,
        ["apply"] => method == "POST",
        // The peer check sees only the URI path. The signature and
        // handler check the exact query before making any change.
        ["drain", name] => method == "POST" && check_name(name).is_ok(),
        ["resources", ..] => method == "DELETE",
        ["rollback", ..] => method == "POST",
        ["restart", _, ..] => method == "POST",
        _ => false,
    }
}

/// The header with the signature `kith logs` makes for the node a unit runs on, where that is not the node
/// it asks: `x-kith-signed` there, over [`logs_there`].
pub const SIGNED_THERE: &str = "x-kith-signed-there";

/// The path a node asks another for the output that `path` asks it for.
pub fn logs_there(path: &str) -> String {
    let and = if path.contains('?') { '&' } else { '?' };
    format!("{path}{and}here=true")
}

/// Largest encrypted store copy, including the sealed box overhead.
pub const STORE_COPY_LIMIT: usize = 64 * 1024 * 1024;

/// A direct read bound to one voter and a recipient in its signed body.
pub fn store_copy(path: &str) -> bool {
    path.strip_prefix("/v1/store/backup/")
        .is_some_and(|node| check_name(node).is_ok())
}

/// The node asked for a sealed copy of the cluster's CA (`/v1/ca/backup/NODE`, no query): the one that holds it.
/// The admin signs the request wherever it is sent, so the node and, in its body, the recipient are signed.
pub fn ca_copy(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/ca/backup/")
        .filter(|node| check_name(node).is_ok())
}

/// Does the admin's signature go with `method` `path` over an Identity's connection (`kith --server`)?
/// Only with a change that a log entry carries as it was signed, whose nonce every node then keeps, and
/// with a restore or an encrypted backup bound to a voter, or to the node with the CA. A signature is for every node,
/// so on any other route a taken node that was sent one
/// could send it again to another: a `kith run`, say, and hold what it runs. The one list for kithd,
/// which refuses the signature elsewhere, and the CLI, which signs these: a route the log comes to
/// carry signed is one line here, and one row in this list's test.
pub fn signed_over_tls(method: &str, path: &str) -> bool {
    if method == "POST" && (drain_request(path).is_some() || store_copy(path) || ca_copy(path).is_some()) {
        return true;
    }
    let route = path.split('?').next().unwrap_or("");
    let parts: Vec<&str> = route.strip_prefix("/v1/").unwrap_or("").split('/').collect();
    matches!(
        (method, &parts[..]),
        ("POST", ["apply"])
            | ("DELETE", ["resources", _, ..])
            | ("POST", ["rollback", _, ..])
            | (
                "POST",
                ["backups", _, _, "restore"] | ["backups", _, _, "restore-to", _]
            )
    )
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "generate", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Metadata {
    /// Lowercase letters, digits, `-` and `.`; at most 63 characters.
    pub name: String,
    /// Defaults to `default` for namespaced kinds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    /// Set by the store: 1 on creation, +1 on every change. When present in an
    /// applied resource it must match the live revision, so a stale edit is refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
}

/// A resource of any kind, with its spec already validated and normalised.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resource {
    pub api_version: String,
    pub kind: String,
    pub metadata: Metadata,
    pub spec: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Value>,
}

/// The envelope with a typed spec: what the schemas are generated from. ([`Envelope`] reads it.)
#[cfg(feature = "generate")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(dead_code, reason = "its fields are for the schema")]
struct Typed<S> {
    api_version: String,
    kind: String,
    metadata: Metadata,
    spec: Option<S>,
    /// Written by controllers, never by `apply`.
    status: Option<Value>,
}

/// The envelope of a resource of any kind, as it is read: its spec's type is the one thing that
/// differs, so the spec is read apart (`kith_yaml::Doc::apart`) and all kinds share this reader.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    api_version: String,
    kind: String,
    metadata: Metadata,
    #[serde(rename = "spec")]
    _spec: Option<()>,
    status: Option<Value>,
}

/// A spec of some kind, read and not yet checked.
trait AnySpec {
    fn check(&self) -> Result<(), String>;
    fn json(&self) -> Value;
}

impl<S: Spec + Serialize> AnySpec for S {
    fn check(&self) -> Result<(), String> {
        Spec::check(self)
    }

    fn json(&self) -> Value {
        serde_json::to_value(self).expect("specs serialize to JSON")
    }
}

type ReadSpec = fn(Field) -> Result<Option<Box<dyn AnySpec>>, kith_yaml::Error>;

/// All that is compiled anew for each kind: its spec read (none for a null), and `AnySpec` above.
fn read_spec<S: Spec + Serialize + DeserializeOwned + 'static>(
    field: Field,
) -> Result<Option<Box<dyn AnySpec>>, kith_yaml::Error> {
    Ok(field
        .read::<Option<S>>()?
        .map(|spec| Box::new(spec) as Box<dyn AnySpec>))
}

/// Every kind's JSON Schema, as `v1.schema.json` has them (build.rs took its indentation off and
/// deflated it: 83 kB of text that is read now and then).
/// A binary reads schemas from here; what makes them from the code is in the tests only, which
/// fail when the two differ.
const SCHEMAS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/schemas.deflate"));

/// Puts the definitions `schema` points at into `defs`, each before the ones it uses in turn:
/// the order the generator writes them in.
fn reach(schema: &Value, all: &Value, defs: &mut serde_json::Map<String, Value>) {
    match schema {
        Value::Object(map) => {
            for (key, value) in map {
                match value.as_str().and_then(|to| to.strip_prefix("#/$defs/")) {
                    Some(name) if key == "$ref" => {
                        if !defs.contains_key(name) {
                            let def = &all["$defs"][name];
                            defs.insert(name.into(), def.clone());
                            reach(def, all, defs);
                        }
                    }
                    _ => reach(value, all, defs),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|one| reach(one, all, defs)),
        _ => {}
    }
}

pub struct KindInfo {
    pub kind: &'static str,
    pub namespaced: bool,
    pub about: &'static str,
    spec: ReadSpec,
    #[cfg(feature = "generate")]
    generated: fn() -> Value,
}

/// A request can read many kinds from one parse of the built-in schemas.
/// The first lookup parses the catalogue. Dropping it releases the whole tree.
#[derive(Default)]
pub struct Schemas(std::cell::OnceCell<Value>);

impl Schemas {
    /// Return an independent schema, including the definitions it references.
    pub fn get(&self, kind: &KindInfo) -> Value {
        let all = self.0.get_or_init(|| {
            let text = miniz_oxide::inflate::decompress_to_vec(SCHEMAS).expect("build.rs deflated it");
            serde_json::from_slice(&text).expect("the tests read v1.schema.json")
        });
        let mut schema = all["kinds"][kind.kind].clone();
        // With the definitions it uses, and the ones those use.
        let mut defs = serde_json::Map::new();
        reach(&schema, all, &mut defs);
        if !defs.is_empty() {
            schema["$defs"] = defs.into();
        }
        schema
    }
}

impl KindInfo {
    fn read_node(&self, node: &Node) -> Result<Resource, kith_yaml::Error> {
        self.read(Doc::Yaml(node))
    }

    /// (By kith-yaml's reader too: one Deserialize for each kind in the binary, not two.)
    fn read_json(&self, json: &Value) -> Result<Resource, String> {
        self.read(Doc::Json(json)).map_err(|e| e.msg)
    }

    /// JSON Schema of a whole resource of this kind, out of `v1.schema.json`.
    pub fn schema(&self) -> Value {
        Schemas::default().get(self)
    }

    /// The same, made from the code: what `v1.schema.json` is written from and held to.
    #[cfg(feature = "generate")]
    pub fn generated(&self) -> Value {
        let mut schema = (self.generated)();
        schema["title"] = self.kind.into();
        schema["description"] = self.about.into();
        schema["properties"]["kind"] = serde_json::json!({ "const": self.kind });
        schema["properties"]["apiVersion"] = serde_json::json!({ "const": API_VERSION });
        schema
    }
}

macro_rules! kinds {
    ($($kind:ident: $spec:ty, $scope:ident, $about:literal;)*) => {
        pub const KINDS: &[KindInfo] = &[$(KindInfo {
            kind: stringify!($kind),
            namespaced: kinds!(@ $scope),
            about: $about,
            spec: read_spec::<$spec>,
            #[cfg(feature = "generate")]
            generated: || schemars::schema_for!(Typed<$spec>).to_value(),
        },)*];
    };
    (@ namespaced) => { true };
    (@ cluster) => { false };
}

kinds! {
    Cluster: ClusterSpec, cluster, "Cluster-wide settings: the keys that sign images, the admin's key and whether callers must sign, the house address and the time server (the other fields are kept and not acted on)";
    Node: NodeSpec, cluster, "One machine: roles, taints, OS version, system extensions, resource reservations";
    Namespace: NamespaceSpec, cluster, "Grouping, quotas, default policies";
    Workload: WorkloadSpec, namespaced, "Long-running replicas";
    NodeWorkload: NodeWorkloadSpec, namespaced, "Runs on every node matching a selector";
    Job: JobSpec, namespaced, "A run-to-completion task";
    CronJob: CronJobSpec, namespaced, "A scheduled task";
    Service: ServiceSpec, namespaced, "Stable name, load balancing and optional public exposure";
    DNSZone: DnsZoneSpec, cluster, "A domain kithd's DNS server answers for";
    DNSBlockList: DnsBlockListSpec, cluster, "Names kithd's DNS server answers as not there: a ConfigMap key or a list fetched over https";
    DNSRecord: DnsRecordSpec, cluster, "Names in a DNSZone: A, AAAA, CNAME, TXT, SRV, NS, PTR";
    NetworkPolicy: NetworkPolicySpec, namespaced, "Allow or deny traffic between workloads, namespaces and nodes";
    Exit: ExitSpec, cluster, "A WireGuard tunnel a node holds, the only way out for the pods that name it";
    AccessLevel: AccessLevelSpec, cluster, "What the people in a level reach: networks, Services, a resolver, the internet";
    RemotePeer: RemotePeerSpec, cluster, "A person's device a node ends the tunnel of, at one AccessLevel, by its public key";
    Volume: VolumeSpec, namespaced, "Storage on a node, optionally shared over the mesh";
    VolumeClaim: VolumeClaimSpec, namespaced, "A request for storage";
    Blob: BlobSpec, namespaced, "Bytes named by their BLAKE3 hash, kept on several nodes";
    Backup: BackupSpec, namespaced, "A Volume archived on a schedule, to blobs or S3";
    Image: ImageSpec, namespaced, "A container image made from a Volume and served by the cluster's registry";
    Share: ShareSpec, namespaced, "A Volume given to machines that are not nodes, over NFS and SMB";
    Secret: SecretSpec, namespaced, "Secrets, delivered as files or env vars";
    ConfigMap: ConfigMapSpec, namespaced, "Configuration, delivered as files or env vars";
    Seat: SeatSpec, cluster, "A group of local display, input and audio devices on a node";
    Device: DeviceSpec, cluster, "A piece of hardware discovered on a node";
    DeviceClaim: DeviceClaimSpec, namespaced, "A workload's claim on a seat or device";
    Package: PackageSpec, cluster, "A versioned bundle of resource templates";
    Release: ReleaseSpec, namespaced, "An installed package with its values";
    Repository: RepositorySpec, cluster, "An OCI registry holding packages";
    Source: SourceSpec, namespaced, "GitOps: sync resources from a git repo or OCI artifact";
    OSRelease: OsReleaseSpec, cluster, "A signed kith OS image version";
    UpdatePlan: UpdatePlanSpec, cluster, "A rollout of an OSRelease across nodes";
    NodeKey: NodeKeySpec, cluster, "The wrapped key of a node's encrypted state";
    KindDefinition: KindDefinitionSpec, cluster, "Defines a new resource kind";
    Role: RoleSpec, cluster, "A set of permissions";
    RoleBinding: RoleBindingSpec, cluster, "Grants a role to identities";
    Identity: IdentitySpec, cluster, "A user, node or workload that can call the API";
    KubeObject: KubeObjectSpec, namespaced, "A Kubernetes object kept as it was sent, which nothing in kith reads";
}

/// Sync the directory a file at `path` is in, so a rename of that file into it is on disk once this
/// returns. A bare name, or one with an empty parent, is in the current directory.
pub fn sync_parent(path: &std::path::Path) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => std::path::Path::new("."),
    };
    std::fs::File::open(dir)?.sync_all()
}

/// Where kithd listens and `kith` connects: `$KITH_SOCKET`, else `/run/kith/kithd.sock` for root, else
/// `$XDG_RUNTIME_DIR/kith/kithd.sock`. `root` is whether the process runs as uid 0: the caller says so
/// (this crate has no uid of its own), and it is the same test kithd's `memory` makes.
pub fn default_socket(root: bool) -> Option<std::path::PathBuf> {
    let var = |name: &str| std::env::var_os(name);
    socket_choice(
        root,
        var("KITH_SOCKET"),
        var("XDG_RUNTIME_DIR"),
        std::fs::metadata("/run").is_ok(),
    )
}

/// [`default_socket`]'s choice, from its inputs. Root's comes before `$XDG_RUNTIME_DIR`: a root login
/// session (pam_systemd) has that variable, a kithd run as a system service has not, and the two must
/// agree on the socket (T-1466 audit: `kith` as root looked in root's runtime directory). An empty
/// variable is no value.
fn socket_choice(
    root: bool,
    kith_socket: Option<std::ffi::OsString>,
    runtime: Option<std::ffi::OsString>,
    run_exists: bool,
) -> Option<std::path::PathBuf> {
    let set = |v: Option<std::ffi::OsString>| v.filter(|v| !v.is_empty()).map(std::path::PathBuf::from);
    if let Some(path) = set(kith_socket) {
        return Some(path);
    }
    if root {
        return Some("/run/kith/kithd.sock".into());
    }
    match set(runtime) {
        Some(dir) => Some(dir.join("kith/kithd.sock")),
        None => run_exists.then(|| "/run/kith/kithd.sock".into()),
    }
}

/// The socket root had before the root rule: `$XDG_RUNTIME_DIR/kith/kithd.sock`, for root with no
/// `KITH_SOCKET`. A kithd started before the move may still serve it (review 5): kithd does not start beside
/// it, and `kith` names it when the new path does not answer.
pub fn previous_root_socket(root: bool) -> Option<std::path::PathBuf> {
    previous_choice(
        root,
        std::env::var_os("KITH_SOCKET"),
        std::env::var_os("XDG_RUNTIME_DIR"),
    )
}

fn previous_choice(
    root: bool,
    kith_socket: Option<std::ffi::OsString>,
    runtime: Option<std::ffi::OsString>,
) -> Option<std::path::PathBuf> {
    let set = |v: Option<std::ffi::OsString>| v.filter(|v| !v.is_empty()).map(std::path::PathBuf::from);
    if !root || set(kith_socket).is_some() {
        return None;
    }
    set(runtime).map(|dir| dir.join("kith/kithd.sock"))
}

/// Look a kind up by name, ignoring case (`workload` finds `Workload`).
pub fn kind(name: &str) -> Option<&'static KindInfo> {
    KINDS.iter().find(|k| k.kind.eq_ignore_ascii_case(name))
}

fn at_field(node: Option<&Node>, path: &[&str], msg: String) -> kith_yaml::Error {
    let pos = node.map(|root| path.iter().try_fold(root, |n, key| n.get(key)).unwrap_or(root).pos);
    kith_yaml::Error { msg, pos }
}

/// Keep the envelope checks out of the code generated for each spec type.
fn check_metadata(
    node: Option<&Node>,
    info: &KindInfo,
    api_version: &str,
    metadata: &mut Metadata,
) -> Result<(), kith_yaml::Error> {
    if api_version != API_VERSION {
        let msg = format!("unsupported apiVersion `{api_version}`, expected `{API_VERSION}`");
        return Err(at_field(node, &["apiVersion"], msg));
    }
    check_name(&metadata.name).map_err(|msg| at_field(node, &["metadata", "name"], msg))?;
    match (&metadata.namespace, info.namespaced) {
        (Some(_), false) => {
            let msg = format!("{} is cluster-scoped and takes no namespace", info.kind);
            return Err(at_field(node, &["metadata", "namespace"], msg));
        }
        (Some(ns), true) => check_name(ns).map_err(|msg| at_field(node, &["metadata", "namespace"], msg))?,
        (None, true) => metadata.namespace = Some(DEFAULT_NAMESPACE.into()),
        (None, false) => {}
    }
    Ok(())
}

impl KindInfo {
    /// Reads a resource of this kind, makes the checks that need more than its shape, then turns
    /// the typed spec back to JSON.
    fn read(&self, doc: Doc) -> Result<Resource, kith_yaml::Error> {
        let node = match doc {
            Doc::Yaml(node) => Some(node),
            Doc::Json(_) => None,
        };
        let mut spec = None;
        let envelope: Envelope = doc.apart("spec", &mut |field| {
            spec = (self.spec)(field)?;
            Ok(())
        })?;
        let mut metadata = envelope.metadata;
        check_metadata(node, self, &envelope.api_version, &mut metadata)?;
        // A missing `spec` is fine for kinds with no required fields: it is read as an empty one,
        // by the reader of an explicit spec.
        let spec = match spec {
            Some(spec) => spec,
            None => (self.spec)(Doc::Json(&Value::Object(Default::default())).into())
                .map_err(|e| at_field(node, &[], format!("spec: {}", e.msg)))?
                .expect("an empty map is a spec, not a null"),
        };
        spec.check().map_err(|msg| at_field(node, &["spec"], msg))?;
        Ok(Resource {
            api_version: envelope.api_version,
            kind: self.kind.into(),
            metadata,
            spec: spec.json(),
            status: envelope.status,
        })
    }
}

/// DNS-label-like, so names work in `<service>.<namespace>.kith`. (`pub`: the root part asks a
/// Volume's names in the very form the store gives, one part of a path.)
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.ends_with(|c: char| c.is_ascii_alphanumeric());
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid name `{name}`: use lowercase letters, digits, `-` and `.`, starting and ending with a letter or digit, at most 63 characters"
        ))
    }
}

impl Resource {
    /// Every address a Node says it has, the LAN one first: `status.lan` (kept by the leader once
    /// it has moved `status.address` onto the mesh) and then `status.address`. Whoever must know
    /// a node's LAN address (a fetch it may not make, a mesh peer's endpoint, an NFS client) reads
    /// this, not `status.address` alone, which is an IPv6 address on the mesh for a moved node.
    pub fn node_addresses(&self) -> impl Iterator<Item = &str> {
        let status = self.status.as_ref();
        ["lan", "address"]
            .into_iter()
            .filter_map(move |key| status?[key].as_str())
    }

    /// The address on the LAN that a Node's peers reach it at: the host of `status.lan` once the
    /// leader has moved `status.address` to the node's mesh address, else of `status.address`.
    /// Initially observed at admission, it can change with the advertised address or a lease.
    /// None for a roaming
    /// Node (its address is on the mesh) and for one not admitted yet, and for an address that is no
    /// place on a LAN (this machine's own, or none). An IPv4 address that was seen in IPv6's clothes
    /// is given as the IPv4 one it is.
    pub fn lan_address(&self) -> Option<std::net::IpAddr> {
        if self.spec["roaming"] == true {
            return None;
        }
        let address = self.node_addresses().next()?;
        let at = address.parse::<std::net::SocketAddr>().ok()?.ip().to_canonical();
        (!at.is_loopback() && !at.is_unspecified()).then_some(at)
    }

    /// Validate one parsed YAML document. Errors point into the source.
    pub fn from_node(node: &Node) -> Result<Resource, kith_yaml::Error> {
        let fail = |at: &Node, msg: String| Err(kith_yaml::Error { msg, pos: Some(at.pos) });
        let Some(kind_node) = node.get("kind") else {
            return fail(node, "missing field `kind`".into());
        };
        let name = kind_node.as_str().unwrap_or_default();
        let version = node.get("apiVersion").and_then(Node::as_str);
        match KINDS.iter().find(|k| k.kind == name) {
            Some(info) => info.read_node(node),
            // Not one of kith's own: a kind some KindDefinition makes, for the store to say.
            None if version.is_some_and(|version| version != API_VERSION) => {
                let mut spec = None;
                let envelope: Envelope = Doc::Yaml(node).apart("spec", &mut |field| {
                    spec = field.read()?;
                    Ok(())
                })?;
                let resource = Resource {
                    api_version: envelope.api_version,
                    kind: envelope.kind,
                    metadata: envelope.metadata,
                    spec: spec.unwrap_or_else(|| Value::Object(Default::default())),
                    status: envelope.status,
                };
                resource.custom().or_else(|msg| fail(node, msg))
            }
            None => match kind(name) {
                Some(close) => fail(
                    kind_node,
                    format!("unknown kind `{name}`, did you mean `{}`?", close.kind),
                ),
                None => fail(
                    kind_node,
                    format!("unknown kind `{name}` (`kith schema` lists the kinds)"),
                ),
            },
        }
    }

    /// Validate every document in a YAML or JSON source.
    pub fn from_source(src: &str) -> Result<Vec<Result<Resource, kith_yaml::Error>>, kith_yaml::Error> {
        Ok(kith_yaml::parse(src)?.iter().map(Resource::from_node).collect())
    }

    /// Validate and normalise a resource that did not come from a file.
    pub fn validated(self) -> Result<Resource, String> {
        match KINDS.iter().find(|k| k.kind == self.kind) {
            Some(info) => info.read_json(&serde_json::to_value(self).expect("resources serialize to JSON")),
            None if self.api_version != API_VERSION => self.custom(),
            None => Err(format!("unknown kind `{}`", self.kind)),
        }
    }

    /// Whether the spec reads in one way only (`kith_yaml::one_way`). What is asked of a resource before
    /// it is in the log is asked of the spec as it was sent, by readers that differ: one compares a name,
    /// another reads the whole type. The store's own reader takes more than they do and must go on so,
    /// for the log may hold it. So a spec that they could take for different things is not put there:
    /// kithd asks this of every write before it is in the log, and never of an entry it applies. It is no
    /// part of `submitted` nor of `submitted_by_node`: the first is the CLI's too, which may be older than
    /// the cluster and hand back a field it does not know, and the second is asked again of each signed
    /// entry where it is applied, where a member that refused more than the others would part from them.
    pub fn read_one_way(&self) -> Result<(), String> {
        let Some(info) = KINDS.iter().find(|info| info.kind == self.kind) else {
            return Ok(());
        };
        // (Null is a spec left out: an empty one.)
        let empty = Value::Object(Default::default());
        let spec = if self.spec.is_null() { &empty } else { &self.spec };
        let Err(e) = (info.spec)(Field::one_way(spec)) else {
            return Ok(());
        };
        // (What cannot be read at all is said as `validated` says it.)
        self.clone().validated()?;
        Err(format!("{}/{}: spec: {}", self.kind, self.metadata.name, e.msg))
    }

    /// A Service name, a Namespace name and a resource's namespace must each be one DNS
    /// label. Apply these rules to new submissions through the API, CLI, Releases, Sources
    /// and custom controllers. Keep replay compatible with older logs containing dotted
    /// names by leaving this check outside `validated`.
    pub fn submitted(&self) -> Result<(), String> {
        // (Every route that submits a resource comes here: the API, the Kubernetes API, Releases.)
        if nesting(
            &serde_json::to_value(self).expect("resources serialize to JSON"),
            MAX_DEPTH,
        ) > MAX_DEPTH
        {
            return Err(format!(
                "{}/{}: nests past {MAX_DEPTH} levels",
                self.kind, self.metadata.name
            ));
        }
        if self.kind == "DNSZone"
            && let Ok(zone) = kith_yaml::from_value::<kinds::DnsZoneSpec>(&self.spec)
        {
            zone.submitted()?;
        }
        let one_label = |what: &str, name: &str| match name.contains('.') {
            true => Err(format!("{what} names are one DNS label: no `.` in `{name}`")),
            false => Ok(()),
        };
        if matches!(self.kind.as_str(), "Service" | "Namespace") {
            one_label(&self.kind, &self.metadata.name)?;
        }
        // A Workload's replicas are named `NAME-N`: one DNS label too, as a Service names them.
        if self.kind == "Workload" {
            let replicas = self.spec.get("replicas").and_then(Value::as_u64).unwrap_or(1);
            let last = format!("{}-{}", self.metadata.name, replicas.saturating_sub(1));
            if replicas > 0 && last.len() > 63 {
                return Err(format!(
                    "Workload `{}`: its replica name `{last}` is over 63 characters (a DNS label): use a shorter name",
                    self.metadata.name
                ));
            }
        }
        // The refusals a new resource alone meets, kept out of `check`, which replay runs again:
        // a stored one an older binary logged is applied as it was, and the readers are safe for it.
        match self.kind.as_str() {
            "Device" => {
                if let Ok(spec) = kith_yaml::from_value::<kinds::DeviceSpec>(&self.spec) {
                    spec.submitted()?;
                }
            }
            "Cluster" => {
                if let Ok(spec) = kith_yaml::from_value::<kinds::ClusterSpec>(&self.spec) {
                    spec.submitted()?;
                }
            }
            "RemotePeer" => {
                if let Ok(spec) = kith_yaml::from_value::<kinds::RemotePeerSpec>(&self.spec) {
                    spec.submitted()?;
                }
            }
            "AccessLevel" => {
                if let Ok(spec) = kith_yaml::from_value::<kinds::AccessLevelSpec>(&self.spec) {
                    spec.submitted()?;
                }
            }
            "KindDefinition" => {
                if let Ok(spec) = kith_yaml::from_value::<kinds::KindDefinitionSpec>(&self.spec) {
                    spec.submitted()?;
                }
                if let Some(shape) = self.spec.get("schema") {
                    let mut found = Vec::new();
                    schema::malformed(shape, "spec.schema", &mut found);
                    if let Some(first) = found.into_iter().next() {
                        return Err(first);
                    }
                }
            }
            _ => {}
        }
        self.metadata
            .namespace
            .as_deref()
            .map_or(Ok(()), |ns| one_label("namespace", ns))
    }

    /// `submitted`, and what a kind's spec adds for a new submission: a NetworkPolicy's peer cidrs
    /// can be read (`NetworkPolicySpec::submitted`), a DNSZone is not one of the cluster's own,
    /// and a Backup runs no more often than an hour (`submitted`, both). Asked by kithd where it
    /// takes a resource (apply, plan, access sign), not by the CLI: kith speaks to a node's kithd,
    /// which asks it, and a local store enforces no policy; the CLI binaries (kith-remote's size is
    /// held to a budget) do not link the cidr parser for it.
    pub fn submitted_by_node(&self) -> Result<(), String> {
        self.submitted()?;
        // (A spec that cannot be read is `read_one_way`'s to refuse, before the log, not this.)
        match self.kind.as_str() {
            "NetworkPolicy" => {
                if let Ok(spec) = kith_yaml::from_value::<kinds::NetworkPolicySpec>(&self.spec) {
                    spec.submitted().map_err(|msg| format!("spec.{msg}"))?;
                }
            }
            "Backup" => {
                if let Ok(spec) = kith_yaml::from_value::<kinds::BackupSpec>(&self.spec) {
                    spec.submitted().map_err(|msg| format!("spec.{msg}"))?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// What can be checked of a resource whose kind is not kith's own without the
    /// `KindDefinition` (the store has that, and checks the rest: see `Store::plan`).
    fn custom(self) -> Result<Resource, String> {
        kinds::kind_name(&self.kind)?;
        // (Nor one of kith's own in other capitals: commands would take it for kith's.)
        if let Some(own) = kind(&self.kind) {
            return Err(format!("unknown kind `{}`, did you mean `{}`?", self.kind, own.kind));
        }
        check_name(&self.metadata.name)?;
        self.metadata.namespace.as_deref().map_or(Ok(()), check_name)?;
        match self.spec.is_object() {
            true => Ok(self),
            false => Err("spec: must be a mapping".into()),
        }
    }

    /// The fields of its spec that are set and that nothing acts on: kept, and no rule in
    /// force for them. Whoever reads a file says them, so that nobody takes one for a rule.
    /// (Today a Cluster's, of which kithd reads `images`, `home`, `ntp`, `mesh.enabled` and
    /// `mesh.port`; `mesh.cidr` and `mesh.ipv4` are kept and nothing reads them.)
    pub fn not_acted_on(&self) -> Vec<&'static str> {
        let cluster = ["domain", "voters", "updatePolicy", "mesh.cidr", "mesh.ipv4", "values"];
        match self.kind.as_str() {
            "Cluster" => cluster
                .into_iter()
                .filter(|field| self.spec.pointer(&format!("/{}", field.replace('.', "/"))).is_some())
                .collect(),
            _ => Vec::new(),
        }
    }

    /// `Kind/namespace/name`, or `Kind/name` for cluster-scoped kinds.
    pub fn key(&self) -> String {
        match &self.metadata.namespace {
            Some(ns) => format!("{}/{ns}/{}", self.kind, self.metadata.name),
            None => format!("{}/{}", self.kind, self.metadata.name),
        }
    }

    pub fn to_yaml(&self) -> String {
        kith_yaml::to_string(&serde_json::to_value(self).expect("resources serialize to JSON"))
    }
}

#[cfg(test)]
mod stable;
#[cfg(test)]
mod tests;
