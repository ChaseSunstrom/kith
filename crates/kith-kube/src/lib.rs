//! Kubernetes manifests as kith resources.
//!
//! Every field is taken out of the input as it is carried over, so what is left
//! at the end is exactly what was not. Each of those is one of two ([`FIELDS`]): a hint,
//! which is said and changes nothing, or refused. A field nobody wrote down is refused.

pub mod compose;

use kith_api::kinds::Quantity;
use kith_api::{Metadata, Resource};
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Map = serde_json::Map<String, Value>;
type Strings = BTreeMap<String, String>;

/// What a Workload may have of replicas (`kith-api` refuses more): and of a StatefulSet's
/// claims, which would otherwise be as many as a number in a manifest says.
const MAX_REPLICAS: u32 = 1000; // (the note in `workload` says the number)

/// Every document of a source as JSON; a document that cannot be read is an error.
pub fn documents(name: &str, src: &str) -> Result<Vec<Value>, String> {
    let nodes = kith_yaml::parse(src).map_err(|e| e.render(name, src))?;
    nodes
        .iter()
        .map(|node| kith_yaml::from_node(node).map_err(|e| e.render(name, src)))
        .collect()
}

// ---- Reading, and remembering what was read ----

const NOISE: &[&str] = &[
    "creationTimestamp",
    "resourceVersion",
    "uid",
    "managedFields",
    "generation",
    "selfLink",
];

/// Labels and annotations that tools put on every object and mean nothing here.
fn noisy(key: &str) -> bool {
    key.contains("helm.sh/")
        || key == "app.kubernetes.io/managed-by"
        || key == "kubectl.kubernetes.io/last-applied-configuration"
        || key == "deployment.kubernetes.io/revision"
}

fn join(at: &str, key: &str) -> String {
    if at.is_empty() {
        key.into()
    } else {
        format!("{at}.{key}")
    }
}

fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// A JSON object of the fields that are there.
fn obj<const N: usize>(fields: [(&str, Option<Value>); N]) -> Value {
    Value::Object(fields.into_iter().filter_map(|(k, v)| Some((k.into(), v?))).collect())
}

fn some<T: Into<Value>>(v: Option<T>) -> Option<Value> {
    v.map(Into::into)
}

fn nonempty(v: Value) -> Option<Value> {
    (!is_empty(&v)).then_some(v)
}

/// Removes `key` when it holds the value Kubernetes would assume anyway.
fn drop_default(m: &mut Map, key: &str, default: Value) {
    if m.get(key) == Some(&default) {
        m.remove(key);
    }
}

/// What becomes of a field of a Kubernetes object.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Field {
    /// kith does what it says.
    Carried,
    /// Taken and said: kith has no use for it, and without it the same thing runs and
    /// may reach the same.
    Hint,
    /// Not taken: without it kith would run something else than was asked, or let it
    /// reach something else.
    Refused,
}
use Field::{Carried, Hint, Refused};

/// The fields of the kinds that are taken, what becomes of each, and a value to try it
/// with (JSON). `meta.` is an object's metadata, `pod.` a pod's spec wherever a kind has
/// one, `podmeta.` its metadata, `container.` one of its containers and `probe.` either
/// of a container's two checks; `init.` one of its init containers, which has the `container.` rows
/// wherever it has none of its own; `[]` is every item of a list. A row stands for all that is under it, and a field that has no row is
/// refused: the refused rows here are the ones worth saying.
pub const FIELDS: &[(&str, Field, &str)] = &[
    ("meta.name", Carried, r#""web""#),
    ("meta.namespace", Carried, r#""default""#),
    ("meta.labels", Carried, r#"{"app":"web"}"#),
    ("meta.annotations", Carried, r#"{"a":"b"}"#),
    ("meta.ownerReferences", Hint, r#"[{"kind":"X","name":"x"}]"#),
    ("meta.finalizers", Hint, r#"["x"]"#),
    ("meta.generateName", Refused, r#""web-""#),
    // A pod.
    ("podmeta.labels", Carried, r#"{"app":"web"}"#),
    ("podmeta.annotations", Carried, r#"{"a":"b"}"#),
    ("pod.containers", Carried, r#"[{"name":"web","image":"nginx"}]"#),
    ("pod.restartPolicy", Carried, r#""Always""#),
    ("pod.nodeSelector", Carried, r#"{"disk":"ssd"}"#),
    ("pod.volumes[].name", Carried, r#""data""#),
    ("pod.volumes[].persistentVolumeClaim.claimName", Carried, r#""data""#),
    ("pod.volumes[].persistentVolumeClaim.readOnly", Refused, "true"),
    ("pod.volumes[].hostPath", Refused, r#"{"path":"/"}"#),
    ("pod.volumes[].configMap.name", Carried, r#""c""#),
    (
        "pod.volumes[].configMap.items",
        Carried,
        r#"[{"key":"a","path":"conf.d/a"}]"#,
    ),
    ("pod.volumes[].configMap.items[].mode", Refused, "256"),
    ("pod.volumes[].configMap.defaultMode", Carried, "256"),
    ("pod.volumes[].configMap.optional", Hint, "true"),
    ("pod.volumes[].secret.secretName", Carried, r#""s""#),
    ("pod.volumes[].secret.items", Carried, r#"[{"key":"a","path":"a.pem"}]"#),
    ("pod.volumes[].secret.items[].mode", Refused, "256"),
    ("pod.volumes[].secret.defaultMode", Carried, "256"),
    ("pod.volumes[].secret.optional", Hint, "true"),
    ("pod.volumes[].emptyDir", Carried, "{}"),
    ("pod.volumes[].emptyDir.medium", Carried, r#""Memory""#),
    ("pod.volumes[].emptyDir.sizeLimit", Hint, r#""1Gi""#),
    ("pod.volumes[].projected", Refused, r#"{"sources":[]}"#),
    ("pod.volumes[].downwardAPI", Refused, r#"{"items":[]}"#),
    ("pod.securityContext.runAsUser", Carried, "1000"),
    ("pod.securityContext.runAsGroup", Hint, "1000"),
    ("pod.securityContext.fsGroup", Hint, "1000"),
    ("pod.securityContext.fsGroupChangePolicy", Hint, r#""OnRootMismatch""#),
    ("pod.securityContext.supplementalGroups", Hint, "[1000]"),
    ("pod.securityContext.seLinuxOptions", Hint, r#"{"level":"s0"}"#),
    (
        "pod.securityContext.appArmorProfile",
        Hint,
        r#"{"type":"RuntimeDefault"}"#,
    ),
    (
        "pod.securityContext.seccompProfile.type",
        Carried,
        r#""RuntimeDefault""#,
    ),
    (
        "pod.securityContext.sysctls",
        Refused,
        r#"[{"name":"net.core.somaxconn","value":"1"}]"#,
    ),
    ("pod.hostNetwork", Refused, "true"),
    ("pod.hostPID", Refused, "true"),
    ("pod.hostIPC", Refused, "true"),
    ("pod.shareProcessNamespace", Refused, "true"),
    ("pod.initContainers", Carried, r#"[{"name":"first","image":"busybox"}]"#),
    // An init container is a container, row for row, except where a sidecar's own fields (a
    // restart policy, a probe or a hook that only a sidecar runs) would need one of its own.
    ("init.restartPolicy", Refused, r#""Always""#),
    ("init.startupProbe", Refused, r#"{"tcpSocket":{"port":80}}"#),
    ("init.lifecycle", Refused, r#"{"exec":{"command":["sleep","5"]}}"#),
    ("pod.securityContext.runAsNonRoot", Carried, "true"),
    (
        "pod.ephemeralContainers",
        Refused,
        r#"[{"name":"debug","image":"busybox"}]"#,
    ),
    ("pod.runtimeClassName", Refused, r#""gvisor""#),
    ("pod.serviceAccountName", Hint, r#""web""#),
    ("pod.serviceAccount", Hint, r#""web""#),
    ("pod.automountServiceAccountToken", Hint, "false"),
    ("pod.affinity", Hint, r#"{"podAntiAffinity":{}}"#),
    ("pod.tolerations", Hint, r#"[{"operator":"Exists"}]"#),
    ("pod.topologySpreadConstraints", Hint, r#"[{"maxSkew":1}]"#),
    ("pod.priorityClassName", Carried, r#""high""#),
    ("pod.priority", Hint, "1"),
    ("pod.preemptionPolicy", Hint, r#""Never""#),
    ("pod.schedulerName", Hint, r#""another""#),
    ("pod.nodeName", Hint, r#""a""#),
    ("pod.terminationGracePeriodSeconds", Hint, "10"),
    ("pod.dnsPolicy", Hint, r#""Default""#),
    ("pod.dnsConfig", Hint, r#"{"options":[{"name":"ndots","value":"2"}]}"#),
    ("pod.hostAliases", Hint, r#"[{"ip":"127.0.0.1","hostnames":["a"]}]"#),
    ("pod.hostname", Hint, r#""web""#),
    ("pod.subdomain", Hint, r#""web""#),
    ("pod.enableServiceLinks", Hint, "false"),
    ("pod.imagePullSecrets", Hint, r#"[{"name":"registry"}]"#),
    ("pod.readinessGates", Hint, r#"[{"conditionType":"x"}]"#),
    ("pod.os", Hint, r#"{"name":"linux"}"#),
    // A container.
    ("container.name", Carried, r#""web""#),
    ("container.image", Carried, r#""nginx""#),
    ("container.imagePullPolicy", Carried, r#""Always""#),
    ("container.command", Carried, r#"["sleep"]"#),
    ("container.args", Carried, r#"["1"]"#),
    ("container.workingDir", Carried, r#""/srv""#),
    ("container.env[].name", Carried, r#""A""#),
    ("container.env[].value", Carried, r#""b""#),
    (
        "container.env[].valueFrom.secretKeyRef",
        Carried,
        r#"{"name":"s","key":"k"}"#,
    ),
    (
        "container.env[].valueFrom.configMapKeyRef",
        Carried,
        r#"{"name":"c","key":"k"}"#,
    ),
    ("container.env[].valueFrom.secretKeyRef.optional", Hint, "true"),
    ("container.env[].valueFrom.configMapKeyRef.optional", Hint, "true"),
    (
        "container.env[].valueFrom.fieldRef",
        Carried,
        r#"{"apiVersion":"v1","fieldPath":"status.podIP"}"#,
    ),
    (
        "container.env[].valueFrom.resourceFieldRef",
        Refused,
        r#"{"resource":"limits.cpu"}"#,
    ),
    (
        "container.envFrom",
        Carried,
        r#"[{"configMapRef":{"name":"c"},"prefix":"C_"},{"secretRef":{"name":"s"}}]"#,
    ),
    ("container.envFrom[].configMapRef.optional", Hint, "true"),
    ("container.envFrom[].secretRef.optional", Hint, "true"),
    ("container.ports[].containerPort", Carried, "80"),
    ("container.ports[].name", Carried, r#""http""#),
    ("container.ports[].protocol", Carried, r#""TCP""#),
    ("container.ports[].hostPort", Refused, "80"),
    ("container.ports[].hostIP", Refused, r#""0.0.0.0""#),
    ("container.resources.requests.cpu", Carried, r#""100m""#),
    ("container.resources.requests.memory", Carried, r#""64Mi""#),
    ("container.resources.limits.cpu", Carried, r#""100m""#),
    ("container.resources.limits.memory", Carried, r#""64Mi""#),
    ("container.resources.requests.ephemeral-storage", Hint, r#""1Gi""#),
    ("container.resources.limits.ephemeral-storage", Carried, r#""1Gi""#),
    ("container.volumeMounts[].name", Carried, r#""data""#),
    ("container.volumeMounts[].mountPath", Carried, r#""/data""#),
    ("container.volumeMounts[].readOnly", Carried, "true"),
    ("container.volumeMounts[].subPath", Carried, r#""a""#),
    ("container.volumeMounts[].subPathExpr", Refused, r#""$(A)""#),
    (
        "container.volumeMounts[].mountPropagation",
        Refused,
        r#""Bidirectional""#,
    ),
    (
        "container.volumeDevices",
        Refused,
        r#"[{"name":"data","devicePath":"/dev/x"}]"#,
    ),
    // Its `livenessProbe` and its `readinessProbe`.
    ("probe.httpGet", Carried, r#"{"path":"/","port":80}"#),
    ("probe.tcpSocket", Carried, r#"{"port":80}"#),
    ("probe.exec", Carried, r#"{"command":["true"]}"#),
    ("probe.httpGet.scheme", Refused, r#""HTTPS""#),
    ("probe.httpGet.host", Refused, r#""example.org""#),
    ("probe.httpGet.httpHeaders", Refused, r#"[{"name":"Host","value":"a"}]"#),
    ("probe.tcpSocket.host", Refused, r#""example.org""#),
    ("probe.grpc", Refused, r#"{"port":80}"#),
    ("probe.periodSeconds", Carried, "5"),
    ("probe.timeoutSeconds", Carried, "2"),
    ("probe.failureThreshold", Carried, "3"),
    // (To kith a container is not live before its liveness check first passes, or `startSeconds` pass.)
    ("probe.initialDelaySeconds", Carried, "10"),
    ("probe.successThreshold", Hint, "1"),
    ("probe.terminationGracePeriodSeconds", Hint, "10"),
    ("container.startupProbe", Hint, r#"{"tcpSocket":{"port":80}}"#),
    (
        "container.lifecycle.preStop",
        Hint,
        r#"{"exec":{"command":["sleep","5"]}}"#,
    ),
    (
        "container.lifecycle.postStart",
        Refused,
        r#"{"exec":{"command":["true"]}}"#,
    ),
    ("container.securityContext.runAsUser", Carried, "1000"),
    ("container.securityContext.readOnlyRootFilesystem", Carried, "true"),
    ("container.securityContext.allowPrivilegeEscalation", Carried, "false"),
    (
        "container.securityContext.seccompProfile.type",
        Carried,
        r#""Unconfined""#,
    ),
    (
        "container.securityContext.seccompProfile.localhostProfile",
        Refused,
        r#""x.json""#,
    ),
    ("container.securityContext.runAsGroup", Hint, "1000"),
    ("container.securityContext.seLinuxOptions", Hint, r#"{"level":"s0"}"#),
    (
        "container.securityContext.appArmorProfile",
        Hint,
        r#"{"type":"RuntimeDefault"}"#,
    ),
    ("container.securityContext.privileged", Refused, "true"),
    ("container.securityContext.capabilities.drop", Carried, r#"["ALL"]"#),
    (
        "container.securityContext.capabilities.add",
        Refused,
        r#"["SYS_ADMIN"]"#,
    ),
    ("container.securityContext.runAsNonRoot", Carried, "true"),
    ("container.securityContext.procMount", Refused, r#""Unmasked""#),
    ("container.terminationMessagePath", Hint, r#""/tmp/said""#),
    ("container.terminationMessagePolicy", Hint, r#""FallbackToLogsOnError""#),
    ("container.stdin", Hint, "true"),
    ("container.stdinOnce", Hint, "true"),
    ("container.tty", Hint, "true"),
    (
        "container.resizePolicy",
        Hint,
        r#"[{"resourceName":"cpu","restartPolicy":"NotRequired"}]"#,
    ),
    ("container.restartPolicy", Refused, r#""Always""#),
    // The kinds that run pods.
    ("Deployment.spec.replicas", Carried, "2"),
    ("Deployment.spec.strategy.type", Carried, r#""Recreate""#),
    ("Deployment.spec.strategy.rollingUpdate", Hint, r#"{"maxSurge":1}"#),
    ("Deployment.spec.selector.matchLabels", Carried, r#"{"app":"web"}"#),
    (
        "Deployment.spec.selector.matchExpressions",
        Hint,
        r#"[{"key":"a","operator":"Exists"}]"#,
    ),
    ("Deployment.spec.minReadySeconds", Hint, "5"),
    ("Deployment.spec.revisionHistoryLimit", Hint, "3"),
    ("Deployment.spec.progressDeadlineSeconds", Hint, "600"),
    ("Deployment.spec.paused", Refused, "true"),
    ("StatefulSet.spec.replicas", Carried, "1"),
    ("StatefulSet.spec.updateStrategy.type", Carried, r#""RollingUpdate""#),
    (
        "StatefulSet.spec.updateStrategy.rollingUpdate",
        Hint,
        r#"{"partition":0}"#,
    ),
    (
        "StatefulSet.spec.selector.matchExpressions",
        Hint,
        r#"[{"key":"a","operator":"Exists"}]"#,
    ),
    ("StatefulSet.spec.serviceName", Hint, r#""web""#),
    ("StatefulSet.spec.podManagementPolicy", Hint, r#""Parallel""#),
    (
        "StatefulSet.spec.persistentVolumeClaimRetentionPolicy",
        Hint,
        r#"{"whenDeleted":"Retain"}"#,
    ),
    ("StatefulSet.spec.minReadySeconds", Hint, "5"),
    ("StatefulSet.spec.revisionHistoryLimit", Hint, "3"),
    ("StatefulSet.spec.ordinals", Hint, r#"{"start":0}"#),
    (
        "StatefulSet.spec.volumeClaimTemplates[].spec.resources.requests.storage",
        Carried,
        r#""1Gi""#,
    ),
    (
        "StatefulSet.spec.volumeClaimTemplates[].spec.accessModes",
        Carried,
        r#"["ReadWriteOnce"]"#,
    ),
    (
        "StatefulSet.spec.volumeClaimTemplates[].spec.storageClassName",
        Hint,
        r#""fast""#,
    ),
    (
        "DaemonSet.spec.selector.matchExpressions",
        Hint,
        r#"[{"key":"a","operator":"Exists"}]"#,
    ),
    ("DaemonSet.spec.updateStrategy", Hint, r#"{"type":"RollingUpdate"}"#),
    ("DaemonSet.spec.minReadySeconds", Hint, "5"),
    ("DaemonSet.spec.revisionHistoryLimit", Hint, "3"),
    ("Job.spec.completions", Carried, "1"),
    ("Job.spec.parallelism", Carried, "1"),
    ("Job.spec.backoffLimit", Carried, "2"),
    ("Job.spec.activeDeadlineSeconds", Carried, "60"),
    ("Job.spec.ttlSecondsAfterFinished", Hint, "60"),
    ("Job.spec.selector", Hint, r#"{"matchLabels":{"a":"b"}}"#),
    ("Job.spec.manualSelector", Hint, "true"),
    ("Job.spec.podReplacementPolicy", Hint, r#""Failed""#),
    ("Job.spec.completionMode", Refused, r#""Indexed""#),
    ("Job.spec.suspend", Refused, "true"),
    ("CronJob.spec.schedule", Carried, r#""0 * * * *""#),
    ("CronJob.spec.timeZone", Carried, r#""Etc/UTC""#),
    ("CronJob.spec.concurrencyPolicy", Carried, r#""Forbid""#),
    ("CronJob.spec.jobTemplate.metadata", Hint, r#"{"labels":{"a":"b"}}"#),
    ("CronJob.spec.jobTemplate.spec.backoffLimit", Carried, "2"),
    ("CronJob.spec.jobTemplate.spec.ttlSecondsAfterFinished", Hint, "60"),
    ("CronJob.spec.startingDeadlineSeconds", Carried, "60"),
    ("CronJob.spec.successfulJobsHistoryLimit", Carried, "3"),
    ("CronJob.spec.failedJobsHistoryLimit", Carried, "1"),
    ("CronJob.spec.suspend", Refused, "true"),
    // What they use.
    ("Service.spec.selector", Carried, r#"{"app":"web"}"#),
    ("Service.spec.ports[].port", Carried, "80"),
    ("Service.spec.ports[].name", Carried, r#""http""#),
    ("Service.spec.ports[].targetPort", Carried, "8080"),
    ("Service.spec.ports[].protocol", Carried, r#""TCP""#),
    ("Service.spec.ports[].nodePort", Hint, "30080"),
    ("Service.spec.ports[].appProtocol", Hint, r#""http""#),
    ("Service.spec.type", Hint, r#""LoadBalancer""#),
    ("Service.spec.clusterIP", Carried, r#""None""#),
    ("Service.spec.clusterIPs", Carried, r#"["None"]"#),
    ("Service.spec.ipFamilies", Hint, r#"["IPv4"]"#),
    ("Service.spec.ipFamilyPolicy", Hint, r#""SingleStack""#),
    ("Service.spec.sessionAffinity", Hint, r#""ClientIP""#),
    (
        "Service.spec.sessionAffinityConfig",
        Hint,
        r#"{"clientIP":{"timeoutSeconds":10}}"#,
    ),
    ("Service.spec.internalTrafficPolicy", Hint, r#""Cluster""#),
    ("Service.spec.externalTrafficPolicy", Hint, r#""Cluster""#),
    ("Service.spec.publishNotReadyAddresses", Hint, "true"),
    ("Service.spec.loadBalancerIP", Hint, r#""192.0.2.1""#),
    ("Service.spec.loadBalancerClass", Hint, r#""x""#),
    ("Service.spec.loadBalancerSourceRanges", Hint, r#"["192.0.2.0/24"]"#),
    ("Service.spec.allocateLoadBalancerNodePorts", Hint, "true"),
    ("Service.spec.healthCheckNodePort", Hint, "30000"),
    ("Service.spec.trafficDistribution", Hint, r#""PreferClose""#),
    ("Service.spec.externalIPs", Hint, r#"["192.0.2.1"]"#),
    ("Service.spec.externalName", Refused, r#""example.org""#),
    ("ConfigMap.data", Carried, r#"{"a":"b"}"#),
    ("ConfigMap.immutable", Hint, "true"),
    ("ConfigMap.binaryData", Refused, r#"{"a":"AA=="}"#),
    ("Secret.data", Carried, r#"{"a":"Yg=="}"#),
    ("Secret.stringData", Carried, r#"{"a":"b"}"#),
    ("Secret.type", Carried, r#""kubernetes.io/tls""#),
    ("Secret.immutable", Hint, "true"),
    (
        "PersistentVolumeClaim.spec.resources.requests.storage",
        Carried,
        r#""1Gi""#,
    ),
    (
        "PersistentVolumeClaim.spec.accessModes",
        Carried,
        r#"["ReadWriteMany"]"#,
    ),
    ("PersistentVolumeClaim.spec.storageClassName", Hint, r#""fast""#),
    ("PersistentVolumeClaim.spec.volumeMode", Refused, r#""Block""#),
    ("PersistentVolumeClaim.spec.volumeName", Refused, r#""pv1""#),
    (
        "PersistentVolumeClaim.spec.selector",
        Refused,
        r#"{"matchLabels":{"a":"b"}}"#,
    ),
    (
        "PersistentVolumeClaim.spec.dataSource",
        Refused,
        r#"{"kind":"VolumeSnapshot","name":"x"}"#,
    ),
    ("Ingress.spec.rules[].host", Carried, r#""web.example.org""#),
    ("Ingress.spec.rules[].http.paths[].path", Carried, r#""/""#),
    ("Ingress.spec.rules[].http.paths[].pathType", Carried, r#""Prefix""#),
    (
        "Ingress.spec.rules[].http.paths[].backend.service",
        Carried,
        r#"{"name":"web","port":{"number":80}}"#,
    ),
    (
        "Ingress.spec.rules[].http.paths[].backend.resource",
        Refused,
        r#"{"kind":"X","name":"x"}"#,
    ),
    (
        "Ingress.spec.tls",
        Hint,
        r#"[{"hosts":["web.example.org"],"secretName":"web-tls"}]"#,
    ),
    ("Ingress.spec.ingressClassName", Hint, r#""nginx""#),
    (
        "Ingress.spec.defaultBackend",
        Refused,
        r#"{"service":{"name":"web","port":{"number":80}}}"#,
    ),
];

/// `at` as [`FIELDS`] says a place: every index is `[]`, and the parts all kinds share
/// have their short names.
fn place(kind: &str, at: &str) -> String {
    let (mut plain, mut inside) = (String::new(), false);
    for c in at.chars() {
        match c {
            '[' => inside = true,
            ']' => {
                inside = false;
                plain.push_str("[]");
            }
            c if !inside => plain.push(c),
            _ => {}
        }
    }
    let shared = [
        ("template.spec.containers[].livenessProbe.", "probe."),
        ("template.spec.containers[].readinessProbe.", "probe."),
        ("template.spec.containers[].", "container."),
        ("template.spec.initContainers[].", "init."),
        ("template.spec.", "pod."),
        ("template.metadata.", "podmeta."),
    ];
    for (long, short) in shared {
        if let Some((_, rest)) = plain.split_once(long) {
            return format!("{short}{rest}");
        }
    }
    match plain.strip_prefix("metadata.") {
        Some(rest) => format!("meta.{rest}"),
        None => format!("{kind}.{plain}"),
    }
}

/// Is the place `inner` the place `outer`, or under it?
fn within(inner: &str, outer: &str) -> bool {
    let rest = inner.strip_prefix(outer);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[']))
}

/// What [`FIELDS`] says of a place: its own row, or the nearest one it is under.
fn field(place: &str) -> Field {
    // (The longest: `secretKeyRef.optional` is said apart from `secretKeyRef`.)
    let nearest = |place: &str| {
        let rows = FIELDS.iter().filter(|(row, ..)| within(place, row));
        rows.max_by_key(|(row, ..)| row.len()).map(|(_, field, _)| *field)
    };
    // An init container's place has the container's rows where it has none of its own.
    let own = nearest(place);
    match place.strip_prefix("init.") {
        Some(rest) => own.or_else(|| nearest(&format!("container.{rest}"))),
        None => own,
    }
    .unwrap_or(Refused)
}

/// One object being translated: what it collects names it.
struct Cx {
    who: String,
    /// `kith import` writes kith files: there what a kith resource cannot hold is lost,
    /// and Helm's hooks are nobody's to run.
    import: bool,
    hints: Vec<String>,
    refused: Vec<String>,
}

impl Cx {
    fn kind(&self) -> &str {
        self.who.split('/').next().unwrap_or_default()
    }

    fn whole(&mut self, why: &str) {
        self.refused.push(format!("{}: {why}", self.who));
    }

    /// What was asked at `at` is not done.
    fn note(&mut self, at: &str, why: &str) {
        self.refused.push(format!("{}: {at} {why}", self.who));
    }

    /// What was asked at `at` is taken, and changes nothing.
    fn hint(&mut self, at: &str, why: &str) {
        self.hints.push(format!("{}: {at} {why}", self.who));
    }

    /// Takes a mapping out of `m`.
    fn map(&mut self, m: &mut Map, key: &str, at: &str) -> Map {
        match m.remove(key) {
            Some(Value::Object(o)) => o,
            None | Some(Value::Null) => Map::new(),
            Some(_) => {
                self.note(&join(at, key), "should be a mapping: not translated");
                Map::new()
            }
        }
    }

    fn list(&mut self, m: &mut Map, key: &str, at: &str) -> Vec<Value> {
        match m.remove(key) {
            Some(Value::Array(a)) => a,
            None | Some(Value::Null) => Vec::new(),
            Some(_) => {
                self.note(&join(at, key), "should be a list: not translated");
                Vec::new()
            }
        }
    }

    /// A list of mappings.
    fn maps(&mut self, m: &mut Map, key: &str, at: &str) -> Vec<Map> {
        let mut found = Vec::new();
        for (i, item) in self.list(m, key, at).into_iter().enumerate() {
            match item {
                Value::Object(o) => found.push(o),
                _ => self.note(
                    &format!("{}[{i}]", join(at, key)),
                    "should be a mapping: not translated",
                ),
            }
        }
        found
    }

    fn text(&mut self, m: &mut Map, key: &str, at: &str) -> Option<String> {
        match m.remove(key)? {
            Value::String(s) => Some(s),
            v @ (Value::Number(_) | Value::Bool(_)) => Some(v.to_string()),
            Value::Null => None,
            _ => {
                self.note(&join(at, key), "should be text: not translated");
                None
            }
        }
    }

    fn num(&mut self, m: &mut Map, key: &str, at: &str) -> Option<u32> {
        let v = m.remove(key)?;
        let n = v.as_u64().and_then(|n| u32::try_from(n).ok());
        if n.is_none() && !v.is_null() {
            self.note(&join(at, key), "should be a whole number: not translated");
        }
        n
    }

    fn flag(&mut self, m: &mut Map, key: &str, at: &str) -> Option<bool> {
        let v = m.remove(key)?;
        if !v.is_null() && v.as_bool().is_none() {
            self.note(&join(at, key), "should be true or false: not translated");
        }
        v.as_bool()
    }

    /// A port by number or by name.
    fn port(&mut self, m: &mut Map, key: &str, at: &str) -> Option<Value> {
        match m.remove(key)? {
            v @ (Value::Number(_) | Value::String(_)) => Some(v),
            Value::Null => None,
            _ => {
                self.note(&join(at, key), "should be a port number or name: not translated");
                None
            }
        }
    }

    fn strs(&mut self, m: &mut Map, key: &str, at: &str) -> Vec<String> {
        let mut found = Vec::new();
        for (i, item) in self.list(m, key, at).into_iter().enumerate() {
            let mut one = Map::from_iter([("item".to_string(), item)]);
            found.extend(self.text(&mut one, "item", &format!("{}[{i}]", join(at, key))));
        }
        found
    }

    /// A mapping of text to text, as it is.
    fn string_map(&mut self, m: &mut Map, key: &str, at: &str) -> Strings {
        let mut found = Strings::new();
        for (k, v) in self.map(m, key, at) {
            let mut one = Map::from_iter([(k.clone(), v)]);
            if let Some(s) = self.text(&mut one, &k, &join(at, key)) {
                found.insert(k, s);
            }
        }
        found
    }

    /// Labels or annotations, less what is noise.
    fn strings(&mut self, m: &mut Map, key: &str, at: &str) -> Strings {
        let mut found = self.string_map(m, key, at);
        // (Noise, but for these: they change when and whether Helm applies the object.)
        let hooks = found
            .keys()
            .filter(|k| k.starts_with("helm.sh/hook") || *k == "helm.sh/resource-policy");
        let hooks: Vec<String> = hooks.filter(|_| self.import).cloned().collect();
        for k in hooks {
            let why = "not translated: kith has no Helm hooks, this is applied with the rest";
            self.note(&format!("{}[{k}]", join(at, key)), why);
        }
        found.retain(|k, _| !noisy(k));
        found
    }

    /// `v` as one of the kith words in `table`, or a note.
    fn pick(&mut self, at: &str, v: Option<String>, table: &[(&str, &str)]) -> Option<Value> {
        let v = v?;
        match table.iter().find(|(k8s, _)| *k8s == v) {
            Some((_, kith)) => Some(json!(kith)),
            None => {
                self.note(at, &format!("`{v}` not translated"));
                None
            }
        }
    }

    /// Whatever is still in `m` was not carried over: a hint where [`FIELDS`] says so.
    fn rest(&mut self, m: Map, at: &str) {
        for (k, v) in m {
            let at = join(at, &k);
            if is_empty(&v) {
                continue;
            }
            let place = place(self.kind(), &at);
            match (field(&place), v) {
                (Hint, _) => self.hint(&at, "is taken and changes nothing: kith has no use for it"),
                // (A mapping with rows of its own: each part is said for itself.)
                (_, Value::Object(parts)) if FIELDS.iter().any(|(row, ..)| *row != place && within(row, &place)) => {
                    self.rest(parts, &at)
                }
                _ => self.note(&at, "not translated"),
            }
        }
    }

    /// The `metadata` of the object in `root`; none without a name.
    fn meta(&mut self, root: &mut Map, at: &str) -> Option<Metadata> {
        let mut m = self.map(root, "metadata", at);
        let p = join(at, "metadata");
        for key in NOISE {
            m.remove(*key);
        }
        let name = self.text(&mut m, "name", &p);
        let namespace = self.text(&mut m, "namespace", &p);
        let labels = self.strings(&mut m, "labels", &p);
        let annotations = self.strings(&mut m, "annotations", &p);
        self.rest(m, &p);
        Some(Metadata {
            name: name?,
            namespace,
            labels,
            annotations,
            revision: None,
        })
    }
}

/// `cpu` and `memory`: the request, else the limit (kith has one amount).
fn quantities(cx: &mut Cx, mut res: Map, at: &str) -> Option<Value> {
    let (mut requests, mut limits) = (cx.map(&mut res, "requests", at), cx.map(&mut res, "limits", at));
    let (rp, lp) = (join(at, "requests"), join(at, "limits"));
    let mut amounts = [None, None];
    for (slot, key) in amounts.iter_mut().zip(["cpu", "memory"]) {
        let (request, limit) = (cx.text(&mut requests, key, &rp), cx.text(&mut limits, key, &lp));
        if request.is_some() && limit.is_some() && request != limit {
            cx.hint(&join(&lp, key), "is not used: kith has one amount, the request");
        }
        *slot = request.or(limit).filter(|q| match Quantity::try_from(q.clone()) {
            Ok(_) => true,
            Err(e) => {
                cx.note(&join(at, key), &format!("not translated: {e}"));
                false
            }
        });
    }
    // What it may write outside its volumes is a limit, not an amount it is placed by: the
    // request is only said.
    let storage = cx.text(&mut limits, "ephemeral-storage", &lp);
    let storage = storage.and_then(|q| match whole_bytes(&q) {
        Some(bytes) if bytes < STORAGE_FLOOR => Some(STORAGE_FLOOR.to_string()),
        Some(_) => Some(q),
        None => {
            let at = join(&lp, "ephemeral-storage");
            cx.note(&at, &format!("not translated: `{q}` is not a whole number of bytes"));
            None
        }
    });
    cx.rest(requests, &rp);
    cx.rest(limits, &lp);
    cx.rest(res, at);
    let [cpu, memory] = amounts;
    nonempty(obj([
        ("cpu", some(cpu)),
        ("memory", some(memory)),
        ("storage", some(storage)),
    ]))
}

/// kith's least `resources.storage`: what a pod's own directories hold. A limit under it,
/// as an `ephemeral-storage` or an emptyDir's `sizeLimit`, is raised to it.
const STORAGE_FLOOR: u64 = 64 << 10;

fn whole_bytes(q: &str) -> Option<u64> {
    Quantity::try_from(q.to_string()).ok()?.bytes()
}

/// A disk emptyDir's `sizeLimit` added to what the first of `units` that mounts it may
/// write (kith counts a pod's root and its scratch as one amount). `None` when none mounts it;
/// else the container's name and whether it had no limit before (it has one now).
// ponytail: a container that had no limit of its own gets one, its root counted in it too:
// stricter than Kubernetes, which limits such an emptyDir alone (the import says so).
fn add_storage(units: &mut [Value], scratch: &str, size: &str) -> Option<(String, bool)> {
    let mounts = |c: &&mut Value| {
        let mounts = c["volumeMounts"].as_array();
        mounts.is_some_and(|mounts| mounts.iter().any(|m| m["scratch"] == scratch))
    };
    let c = units.iter_mut().find(mounts)?;
    let own = c["resources"]["storage"].as_str().and_then(whole_bytes);
    c["resources"]["storage"] = match (own, whole_bytes(size)) {
        (Some(own), Some(bytes)) => json!(own.saturating_add(bytes).to_string()),
        (None, Some(bytes)) if bytes < STORAGE_FLOOR => json!(STORAGE_FLOOR.to_string()),
        _ => json!(size),
    };
    Some((c["name"].as_str().unwrap_or_default().to_string(), own.is_none()))
}

/// A `{name, key}` reference from `secretKeyRef` or `configMapKeyRef`.
fn key_ref(cx: &mut Cx, from: &mut Map, key: &str, at: &str) -> Option<Value> {
    let mut r = cx.map(from, key, at);
    let p = join(at, key);
    let (name, k) = (cx.text(&mut r, "name", &p), cx.text(&mut r, "key", &p));
    drop_default(&mut r, "optional", json!(false));
    cx.rest(r, &p);
    Some(json!({ "name": name?, "key": k? }))
}

fn probe(cx: &mut Cx, container: &mut Map, key: &str, at: &str) -> Option<Value> {
    let mut pr = cx.map(container, key, at);
    if pr.is_empty() {
        return None;
    }
    let p = join(at, key);
    let (mut http, mut tcp, mut exec) = (
        cx.map(&mut pr, "httpGet", &p),
        cx.map(&mut pr, "tcpSocket", &p),
        cx.map(&mut pr, "exec", &p),
    );
    let (hp, tp, ep) = (join(&p, "httpGet"), join(&p, "tcpSocket"), join(&p, "exec"));
    let mut checks = Vec::new();
    if !http.is_empty() {
        // k8s: the path is "/" when there is none.
        let path = cx.text(&mut http, "path", &hp).unwrap_or_else(|| "/".into());
        let port = cx.port(&mut http, "port", &hp);
        drop_default(&mut http, "scheme", json!("HTTP"));
        checks.extend(port.map(|port| ("http", json!({ "path": path, "port": port }))));
    }
    if !tcp.is_empty() {
        let port = cx.port(&mut tcp, "port", &tp);
        checks.extend(port.map(|port| ("tcp", json!({ "port": port }))));
    }
    let command = cx.strs(&mut exec, "command", &ep);
    checks.extend((!command.is_empty()).then(|| ("exec", json!(command))));
    cx.rest(http, &hp);
    cx.rest(tcp, &tp);
    cx.rest(exec, &ep);
    if checks.len() > 1 {
        cx.note(&p, "has more than one check: not translated");
    }
    let check = checks.into_iter().next();
    let interval = cx.num(&mut pr, "periodSeconds", &p);
    let timeout = cx.num(&mut pr, "timeoutSeconds", &p);
    let failures = cx.num(&mut pr, "failureThreshold", &p);
    // ponytail: only a liveness probe has a start deadline; a readiness probe's delay stays said
    // as a hint (kith asks it at once and often, so the container is ready when it first answers).
    let start = match key {
        "livenessProbe" => cx.num(&mut pr, "initialDelaySeconds", &p).filter(|s| *s > 0),
        _ => None,
    };
    cx.rest(pr, &p);
    let Some((how, value)) = check else {
        cx.note(&p, "has no http, tcp or exec check kith can run: not translated");
        return None;
    };
    Some(obj([
        (how, Some(value)),
        ("intervalSeconds", some(interval)),
        ("timeoutSeconds", some(timeout)),
        ("failureThreshold", some(failures)),
        ("startSeconds", some(start)),
    ]))
}

/// What a volume of a pod is.
enum Vol {
    /// A claim; `true`: a StatefulSet's claim template, each replica's claim this name and
    /// `-ORDINAL`.
    Claim(String, bool),
    /// A ConfigMap's or (`secret`) a Secret's keys as files.
    Files {
        secret: bool,
        name: String,
        items: Strings,
        mode: Option<String>,
    },
    /// An `emptyDir`, whether it is in memory, and its `sizeLimit` on a disk.
    Scratch(bool, Option<String>),
    /// Nothing kith has.
    Other,
}

/// A pod's volumes, by name.
type Volumes = BTreeMap<String, Vol>;

/// A pod's volume that is a ConfigMap's or a Secret's files (`key`: which; `named`: the
/// field its name is in).
fn files(cx: &mut Cx, volume: &mut Map, key: &str, named: &str, at: &str) -> Option<Vol> {
    if !volume.contains_key(key) {
        return None;
    }
    let (mut from, p) = (cx.map(volume, key, at), join(at, key));
    let name = cx.text(&mut from, named, &p);
    // Kubernetes has a mode as a number, kith as the octal it is written in. And `0400` in
    // a manifest is octal to Kubernetes, whose YAML is the older one: kith's reads it as
    // the text it is, which is taken here for what was meant.
    let written = from.get("defaultMode").and_then(Value::as_str);
    let written = written.filter(|mode| mode.starts_with('0') && mode.len() > 1);
    if let Some(mode) = written.and_then(|mode| u32::from_str_radix(mode, 8).ok()) {
        from.insert("defaultMode".into(), mode.into());
    }
    let mode = cx.num(&mut from, "defaultMode", &p).map(|mode| format!("{mode:04o}"));
    let mut items = Strings::new();
    for mut item in cx.maps(&mut from, "items", &p) {
        let ip = join(&p, "items[]");
        match (cx.text(&mut item, "key", &ip), cx.text(&mut item, "path", &ip)) {
            (Some(key), Some(path)) => drop(items.insert(key, path)),
            _ => cx.note(&ip, "has no key or no path: not translated"),
        }
        cx.rest(item, &ip);
    }
    drop_default(&mut from, "optional", json!(false));
    cx.rest(from, &p);
    if name.is_none() {
        cx.note(&p, "names nothing: not translated");
    }
    Some(Vol::Files {
        secret: key == "secret",
        name: name?,
        items,
        mode,
    })
}

/// `seccompProfile`: is the filter off? None where nothing is said.
fn unconfined(cx: &mut Cx, security: &mut Map, at: &str) -> Option<bool> {
    let (mut profile, p) = (cx.map(security, "seccompProfile", at), join(at, "seccompProfile"));
    let kind = cx.text(&mut profile, "type", &p);
    cx.rest(profile, &p);
    match kind?.as_str() {
        // (What kith filters is what a runtime's default does.)
        "RuntimeDefault" => Some(false),
        "Unconfined" => Some(true),
        other => {
            cx.note(&join(&p, "type"), &format!("`{other}` not translated"));
            None
        }
    }
}

/// What a pod says for all its containers: the user, the filter, and not root.
type OfPod = (Option<u32>, Option<bool>, Option<bool>);

/// `list`: `containers` or `initContainers`.
fn container(cx: &mut Cx, mut c: Map, at: &str, list: &str, vols: &Volumes, of_pod: OfPod) -> Option<Value> {
    let (Some(name), p) = (cx.text(&mut c, "name", at), join(at, list)) else {
        cx.note(&join(at, list), "has a container without a name: not translated");
        return None;
    };
    let p = format!("{p}[{name}]");
    let Some(image) = cx.text(&mut c, "image", &p) else {
        cx.note(&p, "has no image: not translated");
        return None;
    };
    let pull = cx.text(&mut c, "imagePullPolicy", &p);
    let pull = cx.pick(
        &join(&p, "imagePullPolicy"),
        pull,
        &[
            ("IfNotPresent", "ifNotPresent"),
            ("Always", "always"),
            ("Never", "never"),
        ],
    );
    let command = cx.strs(&mut c, "command", &p);
    let args = cx.strs(&mut c, "args", &p);
    let mut env = Vec::new();
    for mut e in cx.maps(&mut c, "env", &p) {
        let Some(var) = cx.text(&mut e, "name", &p) else {
            cx.note(&join(&p, "env"), "has a variable without a name: not translated");
            continue;
        };
        let ep = format!("{p}.env[{var}]");
        let mut value = cx.text(&mut e, "value", &ep);
        let from_there = e.contains_key("valueFrom");
        let mut from = cx.map(&mut e, "valueFrom", &ep);
        let fp = join(&ep, "valueFrom");
        let secret = key_ref(cx, &mut from, "secretKeyRef", &fp);
        let config_map = key_ref(cx, &mut from, "configMapKeyRef", &fp);
        // Something of the pod itself: what kith can say of a replica.
        let (mut of_pod, rp) = (cx.map(&mut from, "fieldRef", &fp), join(&fp, "fieldRef"));
        drop_default(&mut of_pod, "apiVersion", json!("v1"));
        let path = cx.text(&mut of_pod, "fieldPath", &rp);
        cx.rest(of_pod, &rp);
        let fields = [
            ("metadata.name", "name"),
            ("metadata.namespace", "namespace"),
            ("spec.nodeName", "node"),
            ("status.podIP", "address"),
        ];
        let field = cx.pick(&join(&rp, "fieldPath"), path, &fields);
        cx.rest(from, &fp);
        cx.rest(e, &ep);
        if !from_there && value.is_none() {
            value = Some(String::new());
        }
        if value.is_none() && secret.is_none() && config_map.is_none() && field.is_none() {
            cx.note(&ep, "has no value kith can read: not translated");
            continue;
        }
        env.push(obj([
            ("name", Some(json!(var))),
            ("value", some(value)),
            ("secret", secret),
            ("configMap", config_map),
            ("field", field),
        ]));
    }
    let mut env_from = Vec::new();
    for (i, mut from) in cx.maps(&mut c, "envFrom", &p).into_iter().enumerate() {
        let fp = format!("{p}.envFrom[{i}]");
        let mut named = |cx: &mut Cx, key: &str| {
            let (mut reference, rp) = (cx.map(&mut from, key, &fp), join(&fp, key));
            let name = cx.text(&mut reference, "name", &rp);
            drop_default(&mut reference, "optional", json!(false));
            cx.rest(reference, &rp);
            name
        };
        let (config_map, secret) = (named(cx, "configMapRef"), named(cx, "secretRef"));
        let prefix = cx.text(&mut from, "prefix", &fp);
        cx.rest(from, &fp);
        match config_map.is_some() != secret.is_some() {
            true => env_from.push(obj([
                ("configMap", some(config_map)),
                ("secret", some(secret)),
                ("prefix", some(prefix.filter(|prefix| !prefix.is_empty()))),
            ])),
            false => cx.note(&fp, "names no ConfigMap or Secret, or both: not translated"),
        }
    }
    let working_dir = cx.text(&mut c, "workingDir", &p);
    let res = cx.map(&mut c, "resources", &p);
    let resources = quantities(cx, res, &join(&p, "resources"));
    let mut ports = Vec::new();
    for (i, mut port) in cx.maps(&mut c, "ports", &p).into_iter().enumerate() {
        let pp = format!("{p}.ports[{i}]");
        let (pname, number) = (cx.text(&mut port, "name", &pp), cx.num(&mut port, "containerPort", &pp));
        let protocol = cx.text(&mut port, "protocol", &pp);
        let protocol = cx.pick(&join(&pp, "protocol"), protocol, &[("TCP", "tcp"), ("UDP", "udp")]);
        cx.rest(port, &pp);
        match number {
            Some(number) => ports.push(obj([
                ("name", some(pname)),
                ("port", Some(json!(number))),
                ("protocol", protocol),
            ])),
            None => cx.note(&pp, "has no containerPort: not translated"),
        }
    }
    let mut mounts = Vec::new();
    for mut mount in cx.maps(&mut c, "volumeMounts", &p) {
        let volume = cx.text(&mut mount, "name", &p).unwrap_or_default();
        let mp = format!("{p}.volumeMounts[{volume}]");
        let path = cx.text(&mut mount, "mountPath", &mp);
        let read_only = cx.flag(&mut mount, "readOnly", &mp);
        let part = cx.text(&mut mount, "subPath", &mp).filter(|part| !part.is_empty());
        cx.rest(mount, &mp);
        match (vols.get(&volume), path) {
            (_, None) => cx.note(&mp, "has no mountPath: not translated"),
            (None, _) => cx.note(&mp, "not translated: the pod has no volume of that name"),
            (Some(Vol::Other), _) => {
                let why =
                    "not translated: its volume is not a PersistentVolumeClaim, a ConfigMap, a Secret or an emptyDir";
                cx.note(&mp, why)
            }
            (Some(Vol::Claim(claim, each)), Some(path)) => mounts.push(obj([
                ("volume", Some(json!(claim))),
                ("perReplica", each.then(|| json!(true))),
                ("path", Some(json!(path))),
                ("readOnly", some(read_only)),
                ("subPath", some(part)),
            ])),
            (Some(Vol::Scratch(memory, _)), Some(path)) => mounts.push(obj([
                ("scratch", Some(json!(volume))),
                ("path", Some(json!(path))),
                ("readOnly", some(read_only)),
                ("memory", memory.then(|| json!(true))),
                ("subPath", some(part)),
            ])),
            (
                Some(Vol::Files {
                    secret,
                    name,
                    items,
                    mode,
                }),
                Some(path),
            ) => mounts.push(obj([
                (if *secret { "secret" } else { "configMap" }, Some(json!(name))),
                ("path", Some(json!(path))),
                ("readOnly", some(read_only)),
                ("items", nonempty(json!(items))),
                ("mode", some(mode.clone())),
                ("subPath", some(part)),
            ])),
        }
    }
    let liveness = probe(cx, &mut c, "livenessProbe", &p);
    let readiness = probe(cx, &mut c, "readinessProbe", &p);
    let (mut security, scp) = (cx.map(&mut c, "securityContext", &p), join(&p, "securityContext"));
    let read_only_root = cx.flag(&mut security, "readOnlyRootFilesystem", &scp);
    let user = cx.num(&mut security, "runAsUser", &scp).or(of_pod.0);
    let unconfined = unconfined(cx, &mut security, &scp).or(of_pod.1);
    let non_root = cx.flag(&mut security, "runAsNonRoot", &scp).or(of_pod.2);
    // What it starts without. (What it would start with more of stays, and is refused.)
    let (mut capabilities, cp) = (cx.map(&mut security, "capabilities", &scp), join(&scp, "capabilities"));
    let dropped = cx.strs(&mut capabilities, "drop", &cp);
    let dropped: Vec<String> = dropped
        .into_iter()
        .map(|name| if name == "ALL" { "all".into() } else { name })
        .collect();
    cx.rest(capabilities, &cp);
    drop_default(&mut security, "privileged", json!(false));
    if cx.flag(&mut security, "allowPrivilegeEscalation", &scp) == Some(true) {
        let at = join(&scp, "allowPrivilegeEscalation");
        cx.hint(&at, "is not done: nothing kith runs can gain privileges");
    }
    cx.rest(security, &scp);
    drop_default(&mut c, "terminationMessagePath", json!("/dev/termination-log"));
    drop_default(&mut c, "terminationMessagePolicy", json!("File"));
    cx.rest(c, &p);
    Some(obj([
        ("name", Some(json!(name))),
        ("image", Some(json!(image))),
        ("pullPolicy", pull),
        ("command", nonempty(json!(command))),
        ("args", nonempty(json!(args))),
        ("env", nonempty(json!(env))),
        ("envFrom", nonempty(json!(env_from))),
        ("workingDir", some(working_dir)),
        ("resources", resources),
        ("ports", nonempty(json!(ports))),
        ("volumeMounts", nonempty(json!(mounts))),
        ("liveness", liveness),
        ("readiness", readiness),
        ("readOnlyRoot", some(read_only_root)),
        ("runAsUser", some(user)),
        ("runAsNonRoot", some(non_root.filter(|non_root| *non_root))),
        ("dropCapabilities", nonempty(json!(dropped))),
        (
            "seccomp",
            unconfined.filter(|off| *off).map(|_| json!({ "unconfined": true })),
        ),
    ]))
}

/// A pod template, as kith has it, and the parts of it that live elsewhere in kith.
struct Pod {
    template: Value,
    labels: Strings,
    node_selector: Strings,
    priority_class: Option<String>,
}

/// `claims`: volumes the pod gets from a StatefulSet's `volumeClaimTemplates`, by name.
fn pod(cx: &mut Cx, mut tpl: Map, at: &str, claims: &Strings, has_priority: bool) -> Pod {
    let mut md = cx.map(&mut tpl, "metadata", at);
    let mp = join(at, "metadata");
    let labels = cx.strings(&mut md, "labels", &mp);
    let annotations = cx.strings(&mut md, "annotations", &mp);
    cx.rest(md, &mp);
    let sp = join(at, "spec");
    let mut s = cx.map(&mut tpl, "spec", at);
    cx.rest(tpl, at);

    let mut vols: Volumes = claims
        .iter()
        .map(|(k, v)| (k.clone(), Vol::Claim(v.clone(), true)))
        .collect();
    for mut v in cx.maps(&mut s, "volumes", &sp) {
        let Some(name) = cx.text(&mut v, "name", &sp) else {
            cx.note(&join(&sp, "volumes"), "has a volume without a name: not translated");
            continue;
        };
        let vp = format!("{sp}.volumes[{name}]");
        let sources = ["persistentVolumeClaim", "configMap", "secret", "emptyDir"];
        if sources.iter().filter(|source| v.contains_key(**source)).count() > 1 {
            cx.note(&vp, "names more than one source: not translated");
        }
        let mut claim = cx.map(&mut v, "persistentVolumeClaim", &vp);
        let cp = join(&vp, "persistentVolumeClaim");
        let claim_name = cx.text(&mut claim, "claimName", &cp);
        cx.rest(claim, &cp);
        let mut vol = claim_name.map_or(Vol::Other, |c| Vol::Claim(c, false));
        for (key, named) in [("configMap", "name"), ("secret", "secretName")] {
            vol = files(cx, &mut v, key, named, &vp).unwrap_or(vol);
        }
        if v.contains_key("emptyDir") {
            let (mut empty, ep) = (cx.map(&mut v, "emptyDir", &vp), join(&vp, "emptyDir"));
            let medium = cx.text(&mut empty, "medium", &ep).filter(|medium| !medium.is_empty());
            let medium = cx.pick(&join(&ep, "medium"), medium, &[("Memory", "memory")]);
            let (size, sp) = (cx.text(&mut empty, "sizeLimit", &ep), join(&ep, "sizeLimit"));
            let size = match size {
                Some(_) if medium.is_some() => {
                    cx.hint(
                        &sp,
                        "is not used: a memory emptyDir is counted in its container's memory",
                    );
                    None
                }
                Some(size) if whole_bytes(&size).is_none() => {
                    cx.note(&sp, &format!("not translated: `{size}` is not a whole number of bytes"));
                    None
                }
                size => size,
            };
            cx.rest(empty, &ep);
            vol = Vol::Scratch(medium.is_some(), size);
        }
        cx.rest(v, &vp);
        vols.insert(name, vol);
    }
    let (mut security, scp) = (cx.map(&mut s, "securityContext", &sp), join(&sp, "securityContext"));
    let of_pod = (
        cx.num(&mut security, "runAsUser", &scp),
        unconfined(cx, &mut security, &scp),
        cx.flag(&mut security, "runAsNonRoot", &scp),
    );
    cx.rest(security, &scp);
    let mut contained = |cx: &mut Cx, list: &str| -> Vec<Value> {
        let containers = cx.maps(&mut s, list, &sp);
        let made = containers
            .into_iter()
            .filter_map(|c| container(cx, c, &sp, list, &vols, of_pod));
        made.collect()
    };
    let (mut first, mut units) = (contained(cx, "initContainers"), contained(cx, "containers"));
    for (name, vol) in &vols {
        let Vol::Scratch(false, Some(size)) = vol else { continue };
        let at = format!("{sp}.volumes[{name}].emptyDir.sizeLimit");
        match add_storage(&mut units, name, size).or_else(|| add_storage(&mut first, name, size)) {
            None => cx.hint(&at, "is not used: no container mounts the emptyDir"),
            Some((container, true)) => cx.hint(
                &at,
                &format!(
                    "limits all that `{container}` writes outside its volumes, its root too (resources.storage): stricter than Kubernetes, which limits the emptyDir alone"
                ),
            ),
            Some(_) => {}
        }
    }
    // What Kubernetes assumes anyway, and tools write out.
    for (key, default) in [
        ("hostNetwork", json!(false)),
        ("hostPID", json!(false)),
        ("hostIPC", json!(false)),
        ("shareProcessNamespace", json!(false)),
        ("dnsPolicy", json!("ClusterFirst")),
        ("schedulerName", json!("default-scheduler")),
        ("terminationGracePeriodSeconds", json!(30)),
        ("enableServiceLinks", json!(true)),
    ] {
        drop_default(&mut s, key, default);
    }
    let restart = cx.text(&mut s, "restartPolicy", &sp);
    let restart = cx.pick(
        &join(&sp, "restartPolicy"),
        restart,
        &[("Always", "always"), ("OnFailure", "onFailure"), ("Never", "never")],
    );
    let node_selector = cx.strings(&mut s, "nodeSelector", &sp);
    if cx.import {
        for key in node_selector.keys() {
            if key.starts_with("kubernetes.io/") || key.contains(".kubernetes.io/") {
                cx.hint(
                    &join(&sp, "nodeSelector"),
                    &format!(
                        "needs {key}, which kith nodes do not carry by default. Add the label or change the selector."
                    ),
                );
            }
        }
    }
    let priority_class = cx.text(&mut s, "priorityClassName", &sp);
    if !has_priority && priority_class.is_some() {
        cx.hint(
            &join(&sp, "priorityClassName"),
            "is not used: only a Workload has a priority",
        );
    }
    cx.rest(s, &sp);
    Pod {
        // What was written for Kubernetes runs as Kubernetes runs it: a network of the
        // pod's own, a root it can write to, the user its image names.
        template: obj([
            ("initContainers", nonempty(json!(first))),
            ("containers", nonempty(json!(units))),
            ("restartPolicy", restart),
            ("pod", Some(json!(true))),
            ("annotations", nonempty(json!(annotations))),
        ]),
        labels,
        node_selector,
        priority_class: priority_class.filter(|_| has_priority),
    }
}

/// Services select by the pod template's labels. Keep those when the two disagree.
fn merge_labels(cx: &mut Cx, at: &str, object: &mut Strings, pod: Strings) {
    for (key, value) in pod {
        if cx.import && object.get(&key).is_some_and(|old| *old != value) {
            cx.hint(at, &format!("label {key} on the pod replaces the object's value"));
        }
        object.insert(key, value);
    }
}

/// `nodeSelector` as placement: every label must match.
fn placement(node_selector: &Strings) -> Option<Value> {
    let require: Strings = node_selector
        .iter()
        .map(|(k, v)| (format!("node.labels.{k}"), v.clone()))
        .collect();
    nonempty(json!(require)).map(|require| json!({ "require": require }))
}

/// `strategy` or `updateStrategy`: only its type has a place.
fn strategy(cx: &mut Cx, spec: &mut Map, key: &str, at: &str) -> Option<Value> {
    let mut s = cx.map(spec, key, at);
    let p = join(at, key);
    let kind = cx.text(&mut s, "type", &p);
    let kind = cx.pick(
        &join(&p, "type"),
        kind,
        &[("RollingUpdate", "rolling"), ("Recreate", "recreate")],
    );
    cx.rest(s, &p);
    kind
}

fn selector_is_implied(cx: &mut Cx, spec: &mut Map, at: &str) {
    // ponytail: matchLabels is what the template's labels already say; only matchExpressions is lost.
    let mut selector = cx.map(spec, "selector", at);
    selector.remove("matchLabels");
    cx.rest(selector, &join(at, "selector"));
}

type Out<'a> = &'a mut Vec<Resource>;

fn make(kind: &str, meta: Metadata, spec: Value) -> Resource {
    Resource {
        api_version: "kith.dev/v1".into(),
        kind: kind.into(),
        metadata: meta,
        spec,
        status: None,
    }
}

/// A `PersistentVolumeClaim`'s spec; `at` is its path.
fn claim_spec(cx: &mut Cx, mut s: Map, at: &str) -> Option<Value> {
    let res = cx.map(&mut s, "resources", at);
    let (mut res, rp) = (res, join(at, "resources"));
    let mut requests = cx.map(&mut res, "requests", &rp);
    let size = cx.text(&mut requests, "storage", &join(&rp, "requests"));
    cx.rest(requests, &join(&rp, "requests"));
    cx.rest(res, &rp);
    let modes = cx.strs(&mut s, "accessModes", at);
    for mode in modes
        .iter()
        .filter(|m| !["ReadWriteOnce", "ReadWriteMany"].contains(&m.as_str()))
    {
        cx.hint(&join(at, "accessModes"), &format!("`{mode}` is taken as ReadWriteOnce"));
    }
    drop_default(&mut s, "volumeMode", json!("Filesystem"));
    // A claim is given a volume by its storage class, whichever that is: kith makes one.
    // (The class that is no class asks for a volume somebody made: a kith Volume.)
    let provision = (s.get("storageClassName") != Some(&json!(""))).then_some(true);
    cx.rest(s, at);
    let shared = modes.iter().any(|m| m == "ReadWriteMany").then_some(true);
    let Some(size) = size else {
        cx.note(&join(&rp, "requests.storage"), "is missing: not translated");
        return None;
    };
    Some(obj([
        ("size", Some(json!(size))),
        ("shared", some(shared)),
        ("provision", some(provision)),
    ]))
}

/// Deployment, StatefulSet and DaemonSet.
fn workload(cx: &mut Cx, root: &mut Map, mut meta: Metadata, kind: &str, out: Out) {
    let mut spec = cx.map(root, "spec", "");
    let tpl = cx.map(&mut spec, "template", "spec");
    selector_is_implied(cx, &mut spec, "spec");
    let replicas = if kind == "DaemonSet" {
        None
    } else {
        cx.num(&mut spec, "replicas", "spec")
    };
    let mut claims = Strings::new();
    if kind == "StatefulSet" {
        for (i, mut t) in cx
            .maps(&mut spec, "volumeClaimTemplates", "spec")
            .into_iter()
            .enumerate()
        {
            let tp = format!("spec.volumeClaimTemplates[{i}]");
            let Some(mut claim) = cx.meta(&mut t, &tp) else {
                cx.note(&tp, "has no name: not translated");
                continue;
            };
            let template = std::mem::take(&mut claim.name);
            claim.namespace.clone_from(&meta.namespace);
            let s = cx.map(&mut t, "spec", &tp);
            let spec_of_claim = claim_spec(cx, s, &join(&tp, "spec"));
            t.remove("status");
            cx.rest(t, &tp);
            if let Some(s) = spec_of_claim {
                // One claim for each replica, as Kubernetes names them: TEMPLATE-NAME-ORDINAL.
                // (A scale down leaves them: the claims are what the replicas keep.)
                let base = format!("{template}-{}", meta.name);
                let wanted = replicas.unwrap_or(1);
                if wanted > MAX_REPLICAS {
                    cx.note("spec.replicas", "claims are made for the first 1000 replicas only");
                }
                for ordinal in 0..wanted.min(MAX_REPLICAS) {
                    let mut each = claim.clone();
                    each.name = format!("{base}-{ordinal}");
                    out.push(make("VolumeClaim", each, s.clone()));
                }
                claims.insert(template, base);
            }
        }
    }
    let node = kind == "DaemonSet";
    let pod = pod(cx, tpl, "spec.template", &claims, !node);
    merge_labels(cx, "spec.template.metadata.labels", &mut meta.labels, pod.labels);
    let spec_value = if node {
        let selector = nonempty(json!(pod.node_selector));
        obj([("selector", selector), ("template", Some(pod.template))])
    } else {
        let key = if kind == "StatefulSet" {
            "updateStrategy"
        } else {
            "strategy"
        };
        obj([
            ("replicas", some(replicas)),
            ("strategy", strategy(cx, &mut spec, key, "spec")),
            ("template", Some(pod.template)),
            ("placement", placement(&pod.node_selector)),
            ("priorityClass", some(pod.priority_class)),
        ])
    };
    cx.rest(spec, "spec");
    out.push(make(if node { "NodeWorkload" } else { "Workload" }, meta, spec_value));
}

/// A Job's spec, at `at`; the labels of its pods come back with it.
fn job_spec(cx: &mut Cx, mut spec: Map, at: &str) -> (Value, Strings) {
    let tpl = cx.map(&mut spec, "template", at);
    let completions = cx.num(&mut spec, "completions", at);
    let parallelism = cx.num(&mut spec, "parallelism", at);
    let retries = cx.num(&mut spec, "backoffLimit", at);
    let timeout = cx.num(&mut spec, "activeDeadlineSeconds", at);
    drop_default(&mut spec, "suspend", json!(false));
    drop_default(&mut spec, "completionMode", json!("NonIndexed"));
    cx.rest(spec, at);
    let pod = pod(cx, tpl, &join(at, "template"), &Strings::new(), false);
    let value = obj([
        ("template", Some(pod.template)),
        ("completions", some(completions)),
        ("parallelism", some(parallelism)),
        // (Kubernetes forgives six failed runs where nothing is said; kith, three.)
        ("retries", Some(json!(retries.unwrap_or(6)))),
        ("timeoutSeconds", some(timeout)),
        ("placement", placement(&pod.node_selector)),
    ]);
    (value, pod.labels)
}

/// The kith kind a bare Pod is held as, by its `spec.restartPolicy` (Kubernetes's default, and
/// so a missing one, is Always): a Pod that is not to start again is a Job, else a Workload.
pub fn pod_holder(restart: Option<&str>) -> &'static str {
    match restart {
        Some("Never" | "OnFailure") => "Job",
        _ => "Workload",
    }
}

/// A Pod sent alone: a Job or a one-replica Workload, with its spec taken as a template's is
/// (one table), marked `kith.dev/pod`. What it refuses is said by the Pod's own paths.
fn bare_pod(cx: &mut Cx, root: &mut Map, mut meta: Metadata, out: Out) {
    let mut spec = cx.map(root, "spec", "");
    // (kith places a pod: one pinned to a node is not placed as written.)
    if spec.remove("nodeName").is_some_and(|node| !is_empty(&node)) {
        cx.note("spec.nodeName", "pins the pod to a node: not translated");
    }
    let restart = spec.get("restartPolicy").and_then(Value::as_str).map(String::from);
    let holder = pod_holder(restart.as_deref());
    let template = json!({ "metadata": { "annotations": meta.annotations }, "spec": spec });
    meta.annotations.insert("kith.dev/pod".into(), "true".into());
    if holder == "Workload" {
        let mut sent = json!({ "spec": { "replicas": 1, "template": template } });
        let Value::Object(sent) = &mut sent else { return };
        workload(cx, sent, meta, "Deployment", out);
    } else {
        // (A Pod that is never run again has no retries; one that is has a Job's.)
        let retries = (restart.as_deref() == Some("Never")).then_some(json!(0));
        let Value::Object(job) = obj([("template", Some(template)), ("backoffLimit", retries)]) else {
            return;
        };
        let (spec, labels) = job_spec(cx, job, "spec");
        merge_labels(cx, "metadata.labels", &mut meta.labels, labels);
        out.push(make("Job", meta, spec));
    }
    // (Said as the Pod's, not as the template's of what it is held as.)
    for line in cx.hints.iter_mut().chain(&mut cx.refused) {
        *line = line.replace(": spec.template.spec.", ": spec.");
    }
}

fn cron_job(cx: &mut Cx, root: &mut Map, mut meta: Metadata, out: Out) {
    // (Kubernetes's own limit: a Job's name is the CronJob's and the minute.)
    if meta.name.len() > 52 {
        cx.note("metadata.name", "is longer than the 52 characters a CronJob's may have");
    }
    let mut spec = cx.map(root, "spec", "");
    let schedule = cx.text(&mut spec, "schedule", "spec");
    let timezone = cx.text(&mut spec, "timeZone", "spec");
    if timezone
        .as_deref()
        .is_some_and(|zone| !["UTC", "Etc/UTC"].contains(&zone))
    {
        cx.note(
            "spec.timeZone",
            "is not UTC: kith reads a schedule in UTC, and has no table of time zones",
        );
    }
    let concurrency = cx.text(&mut spec, "concurrencyPolicy", "spec");
    let concurrency = cx.pick(
        "spec.concurrencyPolicy",
        concurrency,
        &[("Allow", "allow"), ("Forbid", "forbid"), ("Replace", "replace")],
    );
    let deadline = cx.num(&mut spec, "startingDeadlineSeconds", "spec");
    let succeeded = cx.num(&mut spec, "successfulJobsHistoryLimit", "spec");
    let failed = cx.num(&mut spec, "failedJobsHistoryLimit", "spec");
    drop_default(&mut spec, "suspend", json!(false));
    let mut template = cx.map(&mut spec, "jobTemplate", "spec");
    let jp = "spec.jobTemplate";
    let job = cx.map(&mut template, "spec", jp);
    let (job, labels) = job_spec(cx, job, "spec.jobTemplate.spec");
    cx.rest(template, jp);
    cx.rest(spec, "spec");
    let Some(schedule) = schedule else {
        cx.note("spec.schedule", "is missing: not translated");
        return;
    };
    if let Err(e) = kith_api::cron::Schedule::parse(&schedule) {
        cx.note("spec.schedule", &format!("is no schedule: {e}"));
    }
    merge_labels(
        cx,
        "spec.jobTemplate.spec.template.metadata.labels",
        &mut meta.labels,
        labels,
    );
    let spec = obj([
        ("schedule", Some(json!(schedule))),
        ("timezone", some(timezone)),
        ("concurrency", concurrency),
        ("startingDeadlineSeconds", some(deadline)),
        ("successfulJobsHistoryLimit", some(succeeded)),
        ("failedJobsHistoryLimit", some(failed)),
        ("job", Some(job)),
    ]);
    out.push(make("CronJob", meta, spec));
}

fn service(cx: &mut Cx, root: &mut Map, meta: Metadata, out: Out) {
    let mut spec = cx.map(root, "spec", "");
    let selector = cx.strings(&mut spec, "selector", "spec");
    let mut ports = Vec::new();
    for (i, mut p) in cx.maps(&mut spec, "ports", "spec").into_iter().enumerate() {
        let pp = format!("spec.ports[{i}]");
        let (name, port) = (cx.text(&mut p, "name", &pp), cx.num(&mut p, "port", &pp));
        let target = cx.port(&mut p, "targetPort", &pp);
        let protocol = cx.text(&mut p, "protocol", &pp);
        let protocol = cx.pick(&join(&pp, "protocol"), protocol, &[("TCP", "tcp"), ("UDP", "udp")]);
        cx.rest(p, &pp);
        match port {
            Some(port) => ports.push(obj([
                ("name", some(name)),
                ("port", Some(json!(port))),
                ("targetPort", target),
                ("protocol", protocol),
            ])),
            None => cx.note(&pp, "has no port: not translated"),
        }
    }
    drop_default(&mut spec, "type", json!("ClusterIP"));
    drop_default(&mut spec, "sessionAffinity", json!("None"));
    // A headless Service says so with `clusterIP: None`: kith's is the name that answers its
    // ready replicas. Any other address of its own is kith's to give, so it is said.
    let mut headless = false;
    if let Some(ip) = cx.text(&mut spec, "clusterIP", "spec") {
        match ip.as_str() {
            "None" => headless = true,
            // Helm's "allocate one": what kith does for every Service.
            "" => {}
            _ => cx.note("spec.clusterIP", "is an address kith gives: not translated"),
        }
    }
    let ips = cx.strs(&mut spec, "clusterIPs", "spec");
    match ips.as_slice() {
        [] => {}
        [one] if one.is_empty() => {}
        [one] if one == "None" => headless = true,
        _ => cx.note("spec.clusterIPs", "is an address kith gives: not translated"),
    }
    cx.rest(spec, "spec");
    if selector.is_empty() {
        cx.note(
            "spec.selector",
            "is missing: kith finds a Service's workloads by label, so it is not translated",
        );
        return;
    }
    out.push(make(
        "Service",
        meta,
        obj([
            ("selector", Some(json!(selector))),
            ("ports", Some(json!(ports))),
            ("headless", headless.then_some(json!(true))),
        ]),
    ));
}

fn unbase64(s: &str) -> Option<Vec<u8>> {
    // Strictly: a value that is not base64 to its end is an error, never a shorter value.
    let s: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let data = s.strip_suffix("==").or(s.strip_suffix('=')).unwrap_or(&s);
    if data.len() % 4 == 1 || (data.len() != s.len() && !s.len().is_multiple_of(4)) {
        return None;
    }
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for b in data.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(out)
}

fn config_map(cx: &mut Cx, root: &mut Map, meta: Metadata, out: Out) {
    let data = cx.string_map(root, "data", "");
    drop_default(root, "immutable", json!(false));
    out.push(make("ConfigMap", meta, obj([("data", nonempty(json!(data)))])));
}

fn secret(cx: &mut Cx, root: &mut Map, meta: Metadata, out: Out) {
    let mut data = Strings::new();
    for (k, v) in cx.string_map(root, "data", "") {
        match unbase64(&v).map(String::from_utf8) {
            Some(Ok(text)) => {
                data.insert(k, text);
            }
            Some(Err(_)) => cx.note(&format!("data.{k}"), "is not text: not translated"),
            None => cx.note(&format!("data.{k}"), "is not base64: not translated"),
        }
    }
    // stringData is what data would be, and wins.
    data.extend(cx.string_map(root, "stringData", ""));
    if let Some(kind) = cx.text(root, "type", "").filter(|t| t != "Opaque" && cx.import) {
        cx.hint("type", &format!("`{kind}` is not kept: a kith Secret is its data"));
    }
    drop_default(root, "immutable", json!(false));
    out.push(make("Secret", meta, obj([("data", nonempty(json!(data)))])));
}

fn volume_claim(cx: &mut Cx, root: &mut Map, meta: Metadata, out: Out) {
    let spec = cx.map(root, "spec", "");
    if let Some(spec) = claim_spec(cx, spec, "spec") {
        out.push(make("VolumeClaim", meta, spec));
    }
}

/// A word (between `-` and `.`) in the name of an annotation that limits who reaches a host:
/// an Ingress with one is not translated into a host open to all.
const KEEPS_OUT: [&str; 8] = [
    "auth",
    "whitelist",
    "allowlist",
    "denylist",
    "snippet",
    "middlewares",
    "cidrs",
    "satisfy",
];

/// An Ingress is not a resource of its own: its hosts become `expose` on the Services behind them.
fn ingress(cx: &mut Cx, meta: Metadata, root: &mut Map, out: Out) {
    // (An Ingress is kept by who took it, as it was sent; a kith file has no place for these.)
    if !meta.labels.is_empty() && cx.import {
        cx.hint("metadata.labels", "are not kept: kith has no resource for an Ingress");
    }
    for key in meta.annotations.keys() {
        let at = format!("metadata.annotations[{key}]");
        // `nginx.ingress.kubernetes.io/rewrite-target`, `…/use-regex`: requests would reach
        // another path than the one asked for, or not reach the one they should.
        let name = key.rsplit('/').next().unwrap_or(key);
        if name.contains("rewrite") || name.contains("regex") {
            cx.note(
                &at,
                "is refused: kith matches a request's path as it is sent and passes it on unchanged",
            );
        } else if name.split(['-', '.']).any(|word| KEEPS_OUT.contains(&word)) {
            // `…/auth-url`, `…/whitelist-source-range`, `…/server-snippet`, `…/router.middlewares`:
            // taken with a hint, the host would be open to everyone its Ingress kept out.
            cx.note(
                &at,
                "is refused: it keeps some clients out or asks who they are, and kith's edge lets every client in",
            );
        } else if cx.import || key.contains("ingress") {
            cx.hint(&at, "is not used: kith's edge has no such setting");
        }
    }
    let namespace = meta.namespace.as_deref().unwrap_or("default");
    let mut spec = cx.map(root, "spec", "");
    let tls = cx.maps(&mut spec, "tls", "spec");
    if cx.import
        && tls.is_empty()
        && spec
            .get("rules")
            .and_then(Value::as_array)
            .is_some_and(|r| !r.is_empty())
    {
        cx.hint(
            "spec.tls",
            "is empty or absent. Kith serves the host over HTTPS. Supply a certificate or configure ACME.",
        );
    }
    for (i, mut tls) in tls.into_iter().enumerate() {
        // The hosts come from the rules; `secretName` is what is left to report.
        tls.remove("hosts");
        cx.rest(tls, &format!("spec.tls[{i}]"));
    }
    for (i, mut rule) in cx.maps(&mut spec, "rules", "spec").into_iter().enumerate() {
        let rp = format!("spec.rules[{i}]");
        let host = cx.text(&mut rule, "host", &rp);
        let mut http = cx.map(&mut rule, "http", &rp);
        let hp = join(&rp, "http");
        let mut routes = Vec::new();
        for (j, mut path) in cx.maps(&mut http, "paths", &hp).into_iter().enumerate() {
            let pp = format!("{hp}.paths[{j}]");
            let route = cx.text(&mut path, "path", &pp).unwrap_or_else(|| "/".into());
            let kind = cx.text(&mut path, "pathType", &pp);
            let mut backend = cx.map(&mut path, "backend", &pp);
            let bp = join(&pp, "backend");
            let mut svc = cx.map(&mut backend, "service", &bp);
            let sp = join(&bp, "service");
            let name = cx.text(&mut svc, "name", &sp);
            let mut port = cx.map(&mut svc, "port", &sp);
            let (number, port_name) = (cx.num(&mut port, "number", &sp), cx.text(&mut port, "name", &sp));
            cx.rest(port, &join(&sp, "port"));
            cx.rest(svc, &sp);
            cx.rest(backend, &bp);
            cx.rest(path, &pp);
            // ImplementationSpecific (or none) is the controller's to say. nginx's reads a
            // prefix unless `use-regex` is set, which is refused above, so a path with no
            // pattern in it is read as one. One with a pattern is refused: kith would match
            // it as plain text, and no request would reach it.
            let pattern = route.contains(|c| "^$*+?()[]{}|\\".contains(c));
            let exact = match kind.as_deref() {
                Some("Exact") => true,
                Some("Prefix") => false,
                None | Some("ImplementationSpecific") if !pattern => false,
                None | Some("ImplementationSpecific") => {
                    let why = format!("`{route}` is a regular expression, which kith does not match: not translated");
                    cx.note(&join(&pp, "path"), &why);
                    continue;
                }
                Some(other) => {
                    let why = format!("`{other}` is not a path type kith knows: not translated");
                    cx.note(&join(&pp, "pathType"), &why);
                    continue;
                }
            };
            let Some(name) = name else {
                cx.note(&pp, "needs a Service backend: not translated");
                continue;
            };
            routes.push((pp, route, exact, name, number, port_name));
        }
        cx.rest(http, &hp);
        cx.rest(rule, &rp);
        let Some(host) = host else {
            if !routes.is_empty() {
                cx.note(&rp, "needs a host: not translated");
            }
            continue;
        };
        // The Service that keeps the host: the one behind `/`, else the first named.
        let Some((owner_at, owner)) = routes
            .iter()
            .find(|r| r.1 == "/" && !r.2)
            .or(routes.first())
            .map(|r| (join(&r.0, "backend"), r.3.clone()))
        else {
            // (No path, or none that was carried: said, so a host that goes nowhere is no surprise.)
            cx.hint(&rp, "has no path kith carries: nothing is exposed for its host");
            continue;
        };
        let service_of = |r: &Resource, name: &str| {
            r.kind == "Service"
                && r.metadata.name == name
                && r.metadata.namespace.as_deref().unwrap_or("default") == namespace
        };
        let taken = out
            .iter()
            .find(|r| r.kind == "Service" && !service_of(r, &owner) && r.spec["expose"]["host"] == host.as_str());
        if let Some(taken) = taken {
            let why = format!(
                "not translated: {host} already goes to Service `{}`",
                taken.metadata.name
            );
            cx.note(&rp, &why);
            continue;
        }
        if !out.iter().any(|r| service_of(r, &owner)) {
            let why = format!("Service `{owner}` is not there: it is exposed once it is");
            match cx.import {
                true => cx.note(&owner_at, &why),
                false => cx.hint(&owner_at, &why),
            }
            continue;
        }
        // A port by name is the number the Service gives it; a Service not here yet has none.
        let port_of = |name: &str, want: &str| {
            let service = out.iter().find(|r| service_of(r, name))?;
            let ports = service.spec["ports"].as_array()?;
            let port = ports.iter().find(|p| p["name"] == want)?["port"].as_u64()?;
            u16::try_from(port).ok()
        };
        let mut paths = Vec::new();
        for (pp, route, exact, name, number, port_name) in &routes {
            let port = match (number, port_name) {
                (Some(n), _) => u16::try_from(*n).ok().filter(|n| *n != 0),
                (None, Some(want)) => port_of(name, want),
                (None, None) => None,
            };
            let Some(port) = port else {
                let why = format!("is no port of Service `{name}` kith can find: not translated");
                cx.note(&join(pp, "backend.service.port"), &why);
                continue;
            };
            let mut to = json!({ "path": route, "service": name, "port": port });
            if *exact {
                to["exact"] = json!(true);
            }
            paths.push(to);
        }
        let Some(service) = out.iter_mut().find(|r| service_of(r, &owner)) else {
            continue;
        };
        // One `/` to the port kith sends a whole host to anyway: the host as it always was,
        // its bytes passed on unread.
        let first = service.spec["ports"]
            .as_array()
            .and_then(|ports| ports.iter().find(|p| p["protocol"] != "udp"));
        let whole = json!([{ "path": "/", "service": owner, "port": first.map(|p| p["port"].clone()) }]);
        let mut expose = json!({ "host": host, "via": "edge" });
        match paths.is_empty() {
            true => continue,
            false if json!(paths) == whole => {}
            false => expose["paths"] = json!(paths),
        }
        match service.spec.get("expose") {
            None => {
                let mut tried = service.clone();
                tried.spec["expose"] = expose.clone();
                match tried.validated() {
                    Ok(_) => service.spec["expose"] = expose,
                    Err(e) => cx.note(&rp, &format!("not translated: {e}")),
                }
            }
            Some(have) if *have == expose => {}
            Some(_) => cx.note(&rp, "is a second host for its Service: not translated"),
        }
    }
    cx.rest(spec, "spec");
}

/// What a set of Kubernetes objects comes to.
#[derive(Debug, Default)]
pub struct Taken {
    pub resources: Vec<Resource>,
    /// What was taken and changes nothing, one line each (`Kind/name: where why`).
    pub hints: Vec<String>,
    /// What would not be done as it was asked, one line each: who asked for any of it is
    /// better told no than given the rest.
    pub refused: Vec<String>,
}

/// For `kith import`: the kith resources, and all that was left behind in one report.
pub fn translate(objects: Vec<Value>) -> (Vec<Resource>, Vec<String>) {
    let taken = take(objects, true);
    (taken.resources, [taken.refused, taken.hints].concat())
}

/// Kubernetes objects as kith resources. `import`: they become kith files (what only the
/// object as it was sent can hold is then lost, and is said).
pub fn take(objects: Vec<Value>, import: bool) -> Taken {
    let (mut out, mut ingresses) = (Vec::new(), Vec::new());
    let (mut hints, mut report) = (Vec::new(), Vec::new());
    // A stack, so that a List's items come out in their order.
    let mut queue: Vec<Value> = objects.into_iter().rev().collect();
    let mut n = 0;
    while let Some(object) = queue.pop() {
        n += 1;
        let mut root = match object {
            Value::Null => continue,
            Value::Object(m) => m,
            _ => {
                report.push(format!("object {n}: is not a mapping: not translated"));
                continue;
            }
        };
        let kind = root
            .remove("kind")
            .and_then(|k| k.as_str().map(String::from))
            .unwrap_or_default();
        if kind.ends_with("List")
            && let Some(Value::Array(items)) = root.remove("items")
        {
            queue.extend(items.into_iter().rev());
            continue;
        }
        let name = root.get("metadata").and_then(|m| m["name"].as_str()).unwrap_or("?");
        let mut cx = Cx {
            who: if kind.is_empty() {
                format!("object {n}")
            } else {
                format!("{kind}/{name}")
            },
            import,
            hints: Vec::new(),
            refused: Vec::new(),
        };
        let known = [
            "Deployment",
            "StatefulSet",
            "DaemonSet",
            "Service",
            "ConfigMap",
            "Secret",
            "PersistentVolumeClaim",
            "Job",
            "CronJob",
            "Ingress",
            "Pod",
        ];
        if !known.contains(&kind.as_str()) {
            let why = if kind.is_empty() {
                "has no `kind`"
            } else {
                "is a kind kith has nothing for"
            };
            cx.whole(&format!("{why}: not translated"));
            report.append(&mut cx.refused);
            continue;
        }
        root.remove("apiVersion");
        root.remove("status");
        let Some(meta) = cx.meta(&mut root, "") else {
            cx.whole("has no metadata.name: not translated");
            report.append(&mut cx.refused);
            continue;
        };
        if kind == "Ingress" {
            ingresses.push((cx, meta, root));
            continue;
        }
        let mut made = Vec::new();
        match kind.as_str() {
            "Deployment" | "StatefulSet" | "DaemonSet" => workload(&mut cx, &mut root, meta, &kind, &mut made),
            "Pod" => bare_pod(&mut cx, &mut root, meta, &mut made),
            "Service" => service(&mut cx, &mut root, meta, &mut made),
            "ConfigMap" => config_map(&mut cx, &mut root, meta, &mut made),
            "Secret" => secret(&mut cx, &mut root, meta, &mut made),
            "PersistentVolumeClaim" => volume_claim(&mut cx, &mut root, meta, &mut made),
            "Job" => {
                let spec = cx.map(&mut root, "spec", "");
                let (spec, labels) = job_spec(&mut cx, spec, "spec");
                let mut meta = meta;
                merge_labels(&mut cx, "spec.template.metadata.labels", &mut meta.labels, labels);
                made.push(make("Job", meta, spec));
            }
            _ => cron_job(&mut cx, &mut root, meta, &mut made),
        }
        cx.rest(root, "");
        for resource in made {
            let key = resource.key();
            match resource.validated() {
                Ok(resource) => out.push(resource),
                Err(e) => cx.whole(&format!("{key} is not valid: {e}")),
            }
        }
        hints.append(&mut cx.hints);
        report.append(&mut cx.refused);
    }
    // Ingresses last: they change Services that may come after them in the input.
    for (mut cx, meta, mut root) in ingresses {
        ingress(&mut cx, meta, &mut root, &mut out);
        cx.rest(root, "");
        hints.append(&mut cx.hints);
        report.append(&mut cx.refused);
    }
    Taken {
        resources: out,
        hints,
        refused: report,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEN: &str = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
  labels:
    app: web
    app.kubernetes.io/managed-by: Helm
  creationTimestamp: "2024-01-01T00:00:00Z"
spec:
  replicas: 3
  selector:
    matchLabels:
      app: web
  strategy:
    type: Recreate
  template:
    metadata:
      labels:
        app: web
    spec:
      nodeSelector:
        disk: ssd
      containers:
        - name: app
          image: nginx:1.27
          imagePullPolicy: IfNotPresent
          args:
            - serve
          env:
            - name: MODE
              value: prod
            - name: TOKEN
              valueFrom:
                secretKeyRef:
                  name: creds
                  key: token
            - name: LEVEL
              valueFrom:
                configMapKeyRef:
                  name: settings
                  key: level
          ports:
            - containerPort: 8080
              name: http
          resources:
            requests:
              cpu: 500m
              memory: 256Mi
            limits:
              cpu: 500m
          readinessProbe:
            httpGet:
              path: /ready
              port: 8080
            periodSeconds: 5
          livenessProbe:
            tcpSocket:
              port: 8080
          volumeMounts:
            - name: data
              mountPath: /data
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: data
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: db
spec:
  replicas: 1
  serviceName: db
  selector:
    matchLabels:
      app: db
  volumeClaimTemplates:
    - metadata:
        name: pgdata
      spec:
        accessModes:
          - ReadWriteOnce
        resources:
          requests:
            storage: 10Gi
  template:
    metadata:
      labels:
        app: db
    spec:
      containers:
        - name: pg
          image: postgres:16
          volumeMounts:
            - name: pgdata
              mountPath: /var/lib/postgresql
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: agent
spec:
  selector:
    matchLabels:
      app: agent
  template:
    metadata:
      labels:
        app: agent
    spec:
      nodeSelector:
        role: edge
      containers:
        - name: agent
          image: agent:1
---
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: shop
spec:
  type: ClusterIP
  selector:
    app: web
  ports:
    - name: http
      port: 80
      targetPort: 8080
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
data:
  level: debug
---
apiVersion: v1
kind: Secret
metadata:
  name: creds
type: Opaque
data:
  token: aHVudGVyMg==
stringData:
  user: admin
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
  namespace: shop
spec:
  accessModes:
    - ReadWriteMany
  resources:
    requests:
      storage: 1Gi
---
apiVersion: batch/v1
kind: Job
metadata:
  name: migrate
spec:
  backoffLimit: 2
  completions: 1
  template:
    spec:
      restartPolicy: OnFailure
      containers:
        - name: m
          image: migrate:1
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
spec:
  schedule: "0 3 * * *"
  concurrencyPolicy: Forbid
  startingDeadlineSeconds: 300
  successfulJobsHistoryLimit: 5
  failedJobsHistoryLimit: 1
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: c
              image: cleaner:1
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: shop
spec:
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
"#;

    fn run(src: &str) -> (Vec<Resource>, Vec<String>) {
        translate(documents("test", src).unwrap())
    }

    fn find<'a>(all: &'a [Resource], kind: &str, name: &str) -> &'a Resource {
        all.iter()
            .find(|r| r.kind == kind && r.metadata.name == name)
            .unwrap_or_else(|| {
                panic!(
                    "no {kind}/{name} in {:?}",
                    all.iter().map(Resource::key).collect::<Vec<_>>()
                )
            })
    }

    #[test]
    fn import_the_ten_kinds_translate_and_validate() {
        let (all, report) = run(TEN);
        // A headless Service is carried. Kith names each replica under every Service
        // selecting it. The Ingress needs a certificate even without a tls section.
        assert_eq!(
            report,
            [
                "StatefulSet/db: spec.serviceName is taken and changes nothing: kith has no use for it",
                "Ingress/web: spec.tls is empty or absent. Kith serves the host over HTTPS. Supply a certificate or configure ACME.",
            ]
        );
        let kinds: Vec<_> = all.iter().map(|r| r.kind.as_str()).collect();
        for kind in [
            "Workload",
            "NodeWorkload",
            "Service",
            "ConfigMap",
            "Secret",
            "VolumeClaim",
            "Job",
            "CronJob",
        ] {
            assert!(kinds.contains(&kind), "{kind} missing from {kinds:?}");
        }
        for r in &all {
            r.clone().validated().unwrap_or_else(|e| panic!("{}: {e}", r.key()));
        }
    }

    /// `value` at `path` of `at`: `a[].b` is `b` of the first item of the list `a`.
    fn set(at: &mut Value, path: &str, value: Value) {
        let (head, rest) = path
            .split_once('.')
            .map_or((path, None), |(head, rest)| (head, Some(rest)));
        let (key, list) = head.strip_suffix("[]").map_or((head, false), |key| (key, true));
        let mut slot = &mut at[key];
        if list {
            if !slot.is_array() {
                *slot = json!([{}]);
            }
            slot = &mut slot[0];
        }
        match rest {
            Some(rest) => set(slot, rest, value),
            None => *slot = value,
        }
    }

    /// Every row of FIELDS is tried on an object that is taken whole without it: what the
    /// row says becomes of the field is what does.
    #[test]
    fn every_field_is_carried_said_or_refused() {
        let pod = json!({
            "metadata": { "labels": { "app": "web" } },
            "spec": {
                "containers": [{
                    "name": "web", "image": "nginx",
                    "env": [{ "name": "A", "value": "b" }],
                    "ports": [{ "containerPort": 80 }],
                    "volumeMounts": [{ "name": "data", "mountPath": "/data" }],
                    "livenessProbe": { "httpGet": { "path": "/", "port": 80 } },
                }],
                "volumes": [{ "name": "data", "persistentVolumeClaim": { "claimName": "data" } }],
            },
        });
        let claim = json!({ "accessModes": ["ReadWriteOnce"], "resources": { "requests": { "storage": "1Gi" } } });
        let path = json!({ "path": "/", "pathType": "Prefix", "backend": { "service": { "name": "web", "port": { "number": 80 } } } });
        let service = json!({ "kind": "Service", "metadata": { "name": "web" }, "spec": { "selector": { "app": "web" }, "ports": [{ "port": 80 }] } });
        let base = |kind: &str| {
            let selector = json!({ "matchLabels": { "app": "web" } });
            let spec = match kind {
                "Deployment" | "DaemonSet" => json!({ "selector": selector, "template": pod }),
                "StatefulSet" => json!({
                    "selector": selector, "template": pod,
                    "volumeClaimTemplates": [{ "metadata": { "name": "data" }, "spec": claim }],
                }),
                "Job" => json!({ "template": pod }),
                "CronJob" => json!({ "schedule": "0 * * * *", "jobTemplate": { "spec": { "template": pod } } }),
                "Service" => service["spec"].clone(),
                "PersistentVolumeClaim" => claim.clone(),
                "Ingress" => json!({ "rules": [{ "host": "web.example.org", "http": { "paths": [path] } }] }),
                _ => Value::Null,
            };
            let mut object = json!({ "kind": kind, "metadata": { "name": "web" }, "spec": spec });
            match kind {
                "ConfigMap" => object = json!({ "kind": kind, "metadata": { "name": "web" }, "data": { "a": "b" } }),
                "Secret" => object = json!({ "kind": kind, "metadata": { "name": "web" }, "data": { "a": "Yg==" } }),
                _ => {}
            }
            object
        };
        let places = |lines: &[String]| -> Vec<String> {
            let place = |line: &String| {
                let (who, said) = line.split_once(": ").unwrap();
                place(who.split('/').next().unwrap(), said.split(' ').next().unwrap())
            };
            lines.iter().map(place).collect()
        };
        for (row, field, value) in FIELDS {
            let value: Value = serde_json::from_str(value).unwrap_or_else(|e| panic!("{row}: {value}: {e}"));
            let (kind, at) = row.split_once('.').unwrap();
            let pod_at = "spec.template.spec";
            let (kind, at) = match kind {
                "meta" => ("Deployment", format!("metadata.{at}")),
                "podmeta" => ("Deployment", format!("spec.template.metadata.{at}")),
                "pod" => ("Deployment", format!("{pod_at}.{at}")),
                "container" => ("Deployment", format!("{pod_at}.containers[].{at}")),
                "probe" => ("Deployment", format!("{pod_at}.containers[].livenessProbe.{at}")),
                "init" => ("Deployment", format!("{pod_at}.initContainers[].{at}")),
                kind => (kind, at.to_string()),
            };
            let mut object = base(kind);
            // (A check is one of three, and a variable has one value.)
            if ["probe.httpGet", "probe.tcpSocket", "probe.exec"].contains(row) {
                object["spec"]["template"]["spec"]["containers"][0]["livenessProbe"] = json!({});
            }
            if let Some(from) = row.strip_prefix("container.env[].valueFrom.") {
                let mut variable = json!({ "name": "A" });
                if let Some(reference) = from.strip_suffix(".optional") {
                    variable["valueFrom"][reference] = json!({ "name": "s", "key": "k" });
                }
                object["spec"]["template"]["spec"]["containers"][0]["env"][0] = variable;
            }
            // (A volume is one thing: a ConfigMap's files here, not also a claim's; and one
            // file is mounted alone only of such a volume.)
            let files = [
                "pod.volumes[].configMap",
                "pod.volumes[].secret",
                "pod.volumes[].emptyDir",
            ];
            if let Some(kind) = files.iter().find(|kind| row.starts_with(**kind)) {
                let kind = kind.rsplit('.').next().unwrap();
                let named = if kind == "secret" { "secretName" } else { "name" };
                let mut volume = json!({ "name": "data" });
                volume[kind] = if kind == "emptyDir" {
                    json!({})
                } else {
                    json!({ named: "c" })
                };
                if row.contains("items[]") {
                    volume[kind]["items"] = json!([{ "key": "a", "path": "a" }]);
                }
                object["spec"]["template"]["spec"]["volumes"][0] = volume;
            }
            if *row == "container.volumeMounts[].subPath" {
                let volume = json!({ "name": "data", "configMap": { "name": "c" } });
                object["spec"]["template"]["spec"]["volumes"][0] = volume;
            }
            if let Some(from) = row.strip_prefix("container.envFrom[].") {
                let reference = from.strip_suffix(".optional").unwrap();
                let from = json!([{ reference: { "name": "c" } }]);
                object["spec"]["template"]["spec"]["containers"][0]["envFrom"] = from;
            }
            // An init container is a container row for row, so each container row is tried on one
            // as well, and each init row on one: the first container, with its probes taken off,
            // as the only init container.
            let as_init = |object: &Value| {
                let mut object = object.clone();
                let spec = &mut object["spec"]["template"]["spec"];
                let mut first = spec["containers"][0].clone();
                first.as_object_mut().unwrap().retain(|key, _| !key.ends_with("Probe"));
                // (The names differ, so that a row may name the init container `web` too.)
                first["name"] = json!("first");
                spec["containers"][0]["name"] = json!("main");
                spec["initContainers"] = json!([first]);
                object
            };
            let mut variants = vec![(object.clone(), at.clone(), *field)];
            if let Some(rest) = row.strip_prefix("container.") {
                // What an init container says of it is the container's row, unless kith refuses it
                // there by a row of its own (a sidecar's probe or hook).
                let own = FIELDS
                    .iter()
                    .find(|(r, ..)| r.strip_prefix("init.").is_some_and(|r| within(rest, r)));
                let expected = own.map_or(*field, |(_, field, _)| *field);
                variants.push((
                    as_init(&object),
                    at.replace("containers[].", "initContainers[]."),
                    expected,
                ));
            }
            if row.starts_with("init.") {
                variants = vec![(as_init(&object), at.clone(), *field)];
            }
            for (mut object, at, field) in variants {
                // What it is without the field: taken whole, and nothing said.
                let plain = take(vec![object.clone(), service.clone()], false);
                assert!(
                    plain.refused.is_empty() && plain.hints.is_empty(),
                    "{row} at {at}: {plain:?}"
                );
                set(&mut object, &at, value.clone());
                let taken = take(vec![object, service.clone()], false);
                // (A hint on an init container is said under `init.`, which is the row it is under here.)
                let said = places(&taken.hints)
                    .iter()
                    .any(|place| within(place, row) || within(&place.replacen("init.", "container.", 1), row));
                let (hints, refused) = (&taken.hints, &taken.refused);
                match field {
                    Carried => assert!(refused.is_empty() && !said, "{row} at {at}: {hints:?} {refused:?}"),
                    Hint => assert!(refused.is_empty() && said, "{row} at {at}: {hints:?} {refused:?}"),
                    Refused => assert!(!refused.is_empty(), "{row} at {at}: {hints:?}"),
                }
            }
        }
    }

    #[test]
    fn a_headless_service_is_carried_and_an_address_of_its_own_is_said() {
        let (all, report) = run(r#"
apiVersion: v1
kind: Service
metadata: { name: web, namespace: default }
spec: { clusterIP: None, selector: { app: web }, ports: [{ port: 80 }] }
---
apiVersion: v1
kind: Service
metadata: { name: api, namespace: default }
spec: { clusterIPs: [None], selector: { app: web }, ports: [{ port: 80 }] }
---
apiVersion: v1
kind: Service
metadata: { name: db, namespace: default }
spec: { clusterIP: 10.96.0.9, selector: { app: db }, ports: [{ port: 80 }] }
"#);
        assert_eq!(find(&all, "Service", "web").spec["headless"], true);
        assert_eq!(find(&all, "Service", "api").spec["headless"], true);
        let db = find(&all, "Service", "db");
        assert!(db.spec.get("headless").is_none(), "{:?}", db.spec);
        assert!(
            report.iter().any(|line| line.starts_with("Service/db: spec.clusterIP")),
            "{report:?}"
        );
        assert!(
            !report.iter().any(|line| line.contains("web") || line.contains("api")),
            "{report:?}"
        );
    }

    /// Helm sends `clusterIP: ""` for a Service that is to be given an address: that is what kith
    /// does for any Service, so it is taken whole, not headless, and nothing is said of it.
    #[test]
    fn cluster_ip_empty_string_is_taken_as_an_address_to_give() {
        let (all, report) = run(r#"
apiVersion: v1
kind: Service
metadata: { name: web, namespace: default }
spec: { clusterIP: "", clusterIPs: [""], selector: { app: web }, ports: [{ port: 80 }] }
"#);
        let web = find(&all, "Service", "web");
        assert!(web.spec.get("headless").is_none(), "{:?}", web.spec);
        assert_eq!(web.spec["selector"]["app"], "web");
        assert!(report.is_empty(), "{report:?}");
    }

    #[test]
    fn a_liveness_initial_delay_is_the_start_deadline_and_a_readiness_one_is_said() {
        let (all, report) = run(r#"
apiVersion: apps/v1
kind: Deployment
metadata: { name: web, namespace: default }
spec:
  replicas: 1
  selector: { matchLabels: { app: web } }
  template:
    metadata: { labels: { app: web } }
    spec:
      containers:
        - name: web
          image: nginx
          livenessProbe: { tcpSocket: { port: 80 }, initialDelaySeconds: 10 }
          readinessProbe: { tcpSocket: { port: 80 }, initialDelaySeconds: 5 }
        - name: side
          image: nginx
          livenessProbe: { tcpSocket: { port: 81 }, initialDelaySeconds: 0 }
"#);
        let spec = &find(&all, "Workload", "web").spec;
        let containers = spec["template"]["containers"].as_array().unwrap();
        assert_eq!(containers[0]["liveness"]["startSeconds"], 10, "{spec:?}");
        assert!(containers[0]["readiness"].get("startSeconds").is_none(), "{spec:?}");
        assert!(containers[1]["liveness"].get("startSeconds").is_none(), "{spec:?}");
        assert!(
            report
                .iter()
                .any(|line| line.contains("readinessProbe.initialDelaySeconds")),
            "{report:?}"
        );
    }

    #[test]
    fn import_deployment_carries_its_fields() {
        let (all, _) = run(TEN);
        let web = find(&all, "Workload", "web");
        assert_eq!(web.metadata.namespace.as_deref(), Some("shop"));
        assert_eq!(web.metadata.labels["app"], "web");
        assert!(!web.metadata.labels.contains_key("app.kubernetes.io/managed-by"));
        let spec = &web.spec;
        assert_eq!(spec["replicas"], 3);
        assert_eq!(spec["strategy"], "recreate");
        assert_eq!(spec["placement"]["require"]["node.labels.disk"], "ssd");
        let c = &spec["template"]["containers"][0];
        assert_eq!(c["image"], "nginx:1.27");
        assert_eq!(c["pullPolicy"], "ifNotPresent");
        assert_eq!(c["resources"], json!({ "cpu": "500m", "memory": "256Mi" }));
        assert_eq!(c["env"][1]["secret"], json!({ "name": "creds", "key": "token" }));
        assert_eq!(c["env"][2]["configMap"], json!({ "name": "settings", "key": "level" }));
        assert_eq!(
            c["readiness"],
            json!({ "http": { "path": "/ready", "port": 8080 }, "intervalSeconds": 5 })
        );
        assert_eq!(c["liveness"], json!({ "tcp": { "port": 8080 } }));
        assert_eq!(c["volumeMounts"][0], json!({ "volume": "data", "path": "/data" }));
        // It runs as Kubernetes would run it.
        assert_eq!(spec["template"]["pod"], true);
    }

    #[test]
    fn import_statefulset_claim_template_becomes_a_volume_claim() {
        let (all, _) = run(TEN);
        let claim = find(&all, "VolumeClaim", "pgdata-db-0");
        assert_eq!(claim.spec["size"], "10Gi");
        let db = find(&all, "Workload", "db");
        // (Each replica's own: the mount names the claims by what they share.)
        let mount = &db.spec["template"]["containers"][0]["volumeMounts"][0];
        assert_eq!(mount["volume"], "pgdata-db");
        assert_eq!(mount["perReplica"], true);
    }

    #[test]
    fn statefulset_makes_a_claim_for_each_replica_and_scaling_does_not_touch_the_template() {
        let three = TEN.replace("replicas: 1\n  serviceName: db", "replicas: 3\n  serviceName: db");
        let (all, notes) = run(&three);
        for ordinal in 0..3 {
            let claim = find(&all, "VolumeClaim", &format!("pgdata-db-{ordinal}"));
            assert_eq!(claim.spec["size"], "10Gi");
            assert_eq!(claim.spec["provision"], true);
        }
        assert_eq!(
            all.iter()
                .filter(|r| r.kind == "VolumeClaim" && r.metadata.name.starts_with("pgdata-db-"))
                .count(),
            3
        );
        assert!(!notes.iter().any(|n| n.contains("shared by all replicas")), "{notes:?}");
        // The same template at one replica and at three: a scale is not a restart.
        let (one, _) = run(TEN);
        let template = |all: &[Resource]| find(all, "Workload", "db").spec["template"].clone();
        assert_eq!(template(&one), template(&all));
    }

    #[test]
    fn statefulset_claims_are_at_most_what_a_workload_may_have_replicas() {
        let many = TEN.replace(
            "replicas: 1\n  serviceName: db",
            "replicas: 4000000000\n  serviceName: db",
        );
        let (all, _) = run(&many);
        let made = all.iter().filter(|r| r.metadata.name.starts_with("pgdata-db-")).count();
        assert_eq!(made, 1000);
    }

    /// What nearly every chart's pod has, taken as it is written: files from a ConfigMap
    /// and a Secret, an emptyDir, every key of a map as a variable, a variable of the pod
    /// itself, capabilities dropped, not root, and a container that runs first.
    #[test]
    fn import_a_pod_with_files_a_scratch_and_a_container_that_runs_first() {
        let chart = r#"
apiVersion: apps/v1
kind: Deployment
metadata: { name: site }
spec:
  selector: { matchLabels: { app: site } }
  template:
    metadata: { labels: { app: site } }
    spec:
      securityContext: { runAsNonRoot: true }
      initContainers:
        - name: first
          image: busybox
          command: [sh, -c, "cp /etc/site/index /work/index"]
          volumeMounts:
            - { name: conf, mountPath: /etc/site }
            - { name: work, mountPath: /work }
      containers:
        - name: web
          image: nginx
          envFrom:
            - configMapRef: { name: site }
              prefix: SITE_
            - secretRef: { name: keys }
          env:
            - name: POD_IP
              valueFrom: { fieldRef: { fieldPath: status.podIP } }
            - name: ME
              valueFrom: { fieldRef: { apiVersion: v1, fieldPath: metadata.name } }
          securityContext:
            runAsUser: 101
            capabilities: { drop: [ALL] }
          volumeMounts:
            - { name: conf, mountPath: /etc/nginx/nginx.conf, subPath: nginx.conf }
            - { name: tls, mountPath: /etc/tls, readOnly: true }
            - { name: work, mountPath: /work }
            - { name: cache, mountPath: /var/cache/nginx }
      volumes:
        - name: conf
          configMap: { name: site, defaultMode: 0440 }
        - name: tls
          secret:
            secretName: site-tls
            defaultMode: 256
            items: [{ key: tls.key, path: key.pem }]
        - name: work
          emptyDir: {}
        - name: cache
          emptyDir: { medium: Memory }
"#;
        let (all, said) = run(chart);
        assert_eq!(said, Vec::<String>::new());
        for r in &all {
            r.clone().validated().unwrap_or_else(|e| panic!("{}: {e}", r.key()));
        }
        let template = &find(&all, "Workload", "site").spec["template"];
        assert_eq!(
            template["initContainers"][0]["volumeMounts"],
            json!([{ "configMap": "site", "path": "/etc/site", "mode": "0440" }, { "scratch": "work", "path": "/work" }])
        );
        let web = &template["containers"][0];
        assert_eq!(
            web["envFrom"],
            json!([{ "configMap": "site", "prefix": "SITE_" }, { "secret": "keys" }])
        );
        assert_eq!(
            web["env"],
            json!([{ "name": "POD_IP", "field": "address" }, { "name": "ME", "field": "name" }])
        );
        assert_eq!(
            (&web["dropCapabilities"], &web["runAsUser"]),
            (&json!(["all"]), &json!(101))
        );
        assert_eq!(
            (&web["runAsNonRoot"], &template["initContainers"][0]["runAsNonRoot"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(
            web["volumeMounts"],
            json!([
                { "configMap": "site", "path": "/etc/nginx/nginx.conf", "subPath": "nginx.conf", "mode": "0440" },
                { "secret": "site-tls", "path": "/etc/tls", "readOnly": true, "items": { "tls.key": "key.pem" }, "mode": "0400" }, // pragma: allowlist secret
                { "scratch": "work", "path": "/work" },
                { "scratch": "cache", "path": "/var/cache/nginx", "memory": true },
            ])
        );
        // And what kith does not do of them is refused by its place, not dropped.
        let part = chart.replace(
            "{ name: work, mountPath: /work }",
            "{ name: work, mountPath: /work, subPath: a }",
        );
        let more = part.replace("drop: [ALL]", "drop: [ALL], add: [NET_ADMIN]");
        let (made, said) = run(&more);
        let places: Vec<&str> = said.iter().filter_map(|line| line.split(' ').nth(1)).collect();
        let at = "spec.template.spec";
        assert_eq!(
            places,
            [format!("{at}.containers[web].securityContext.capabilities.add")],
            "{said:?}"
        );
        // (A part of an emptyDir or a claim is carried: kith opens it beneath, no link followed.)
        let mounts = &made[0].spec["template"]["containers"][0]["volumeMounts"];
        assert!(
            mounts
                .as_array()
                .unwrap()
                .contains(&json!({ "scratch": "work", "path": "/work", "subPath": "a" })),
            "{mounts}"
        );
        // A volume is from one place, as Kubernetes has it: not the last of those it names.
        let two = chart.replace("emptyDir: {}", "emptyDir: {}\n          configMap: { name: site }");
        let (_, said) = run(&two);
        assert!(
            said.iter()
                .any(|line| line.contains("volumes[work] names more than one source")),
            "{said:?}"
        );
    }

    /// `limits.ephemeral-storage` is what a container may write outside its volumes, and an
    /// emptyDir's `sizeLimit` is added to the first container that mounts it: kith counts
    /// a pod's root and its scratch as one amount. Neither is only said any more.
    #[test]
    fn import_storage_limit_and_size_limit_are_carried() {
        let chart = r#"
apiVersion: apps/v1
kind: Deployment
metadata: { name: site }
spec:
  selector: { matchLabels: { app: site } }
  template:
    metadata: { labels: { app: site } }
    spec:
      containers:
        - name: web
          image: nginx
          resources:
            requests: { ephemeral-storage: 1Gi }
            limits: { ephemeral-storage: 2Gi }
          volumeMounts:
            - { name: work, mountPath: /work }
            - { name: cache, mountPath: /cache }
        - name: side
          image: busybox
          volumeMounts:
            - { name: work, mountPath: /work }
            - { name: logs, mountPath: /logs }
      volumes:
        - name: work
          emptyDir: { sizeLimit: 1Gi }
        - name: cache
          emptyDir: { medium: Memory, sizeLimit: 64Mi }
        - name: logs
          emptyDir: { sizeLimit: 100M }
        - name: spare
          emptyDir: { sizeLimit: 1Gi }
"#;
        let (all, said) = run(chart);
        for r in &all {
            r.clone().validated().unwrap_or_else(|e| panic!("{}: {e}", r.key()));
        }
        let containers = &find(&all, "Workload", "site").spec["template"]["containers"];
        // 2Gi of its own and the 1Gi of `work`; `side` mounts `work` too, and gets `logs`.
        assert_eq!(containers[0]["resources"], json!({ "storage": "3221225472" }));
        assert_eq!(containers[1]["resources"], json!({ "storage": "100M" }));
        // The request is only said; and a memory emptyDir is counted as memory, not here.
        assert!(
            said.iter().any(|line| line.contains("requests.ephemeral-storage")),
            "{said:?}"
        );
        assert!(
            said.iter()
                .any(|line| line.contains("volumes[cache].emptyDir.sizeLimit")),
            "{said:?}"
        );
        assert!(
            !said.iter().any(|line| line.contains("limits.ephemeral-storage")),
            "{said:?}"
        );
        assert!(!said.iter().any(|line| line.contains("volumes[work]")), "{said:?}");
        // `side` had no limit and has one now, its root counted in it too: said, as it is
        // stricter than Kubernetes; and a sizeLimit no container mounts is said to be unused.
        let hinted = |volume: &str, what: &str| {
            said.iter()
                .any(|line| line.contains(&format!("volumes[{volume}].emptyDir.sizeLimit")) && line.contains(what))
        };
        assert!(hinted("logs", "stricter than Kubernetes"), "{said:?}");
        assert!(hinted("spare", "no container mounts"), "{said:?}");
        // What is not a whole number of bytes is refused by its place.
        let (_, said) = run(&chart.replace("ephemeral-storage: 2Gi", "ephemeral-storage: 500m"));
        assert!(
            said.iter()
                .any(|line| line.contains("limits.ephemeral-storage") && line.contains("whole number of bytes")),
            "{said:?}"
        );
    }

    /// A sizeLimit under kith's least `resources.storage` (64Ki), on a container with no limit
    /// of its own, is raised to it rather than refused.
    #[test]
    fn import_size_limit_under_64ki_is_raised() {
        let chart = r#"
apiVersion: apps/v1
kind: Deployment
metadata: { name: tiny }
spec:
  selector: { matchLabels: { app: tiny } }
  template:
    metadata: { labels: { app: tiny } }
    spec:
      containers:
        - name: web
          image: nginx
          volumeMounts: [{ name: work, mountPath: /work }]
      volumes:
        - name: work
          emptyDir: { sizeLimit: 1Ki }
"#;
        let (all, said) = run(chart);
        for r in &all {
            r.clone()
                .validated()
                .unwrap_or_else(|e| panic!("{}: {e}: {said:?}", r.key()));
        }
        let containers = &find(&all, "Workload", "tiny").spec["template"]["containers"];
        assert_eq!(containers[0]["resources"], json!({ "storage": "65536" }));
        // The same for a container's own `limits.ephemeral-storage`.
        let chart = chart.replace("emptyDir: { sizeLimit: 1Ki }", "emptyDir: {}").replace(
            "image: nginx",
            "image: nginx\n          resources: { limits: { ephemeral-storage: 1Ki } }",
        );
        let (all, said) = run(&chart);
        for r in &all {
            r.clone()
                .validated()
                .unwrap_or_else(|e| panic!("{}: {e}: {said:?}", r.key()));
        }
        let containers = &find(&all, "Workload", "tiny").spec["template"]["containers"];
        assert_eq!(containers[0]["resources"], json!({ "storage": "65536" }));
    }

    #[test]
    fn ingress_without_tls_says_kith_serves_https() {
        let mut route = json!({"kind":"Ingress", "metadata":{"name":"site"},
            "spec":{"rules":[{"host":"example.org","http":{"paths":[{"path":"/","pathType":"Prefix",
            "backend":{"service":{"name":"web","port":{"number":80}}}}]}}]}});
        let check = |item: &Value, import| {
            let service = json!({"kind":"Service","metadata":{"name":"web"},
                "spec":{"selector":{"app":"web"},"ports":[{"port":80}]}});
            let got = take(vec![service, item.clone()], import);
            assert!(got.refused.is_empty(), "{:?}", got.refused);
            got.hints
                .iter()
                .any(|line| line.contains("spec.tls") && line.contains("HTTPS"))
        };
        assert!(check(&route, true));
        assert!(!check(&route, false));
        route["spec"]["tls"] = json!([]);
        assert!(check(&route, true));
        route["spec"]["tls"] = json!([{"hosts":["example.org"]}]);
        assert!(!check(&route, true));
        route["spec"] = json!({});
        assert!(!check(&route, true));
    }

    #[test]
    fn node_selector_kubernetes_io_key_is_noted() {
        let pod = json!({"kind":"Pod","metadata":{"name":"web"},
            "spec":{"containers":[{"name":"web","image":"web"}],"nodeSelector":{
                "kubernetes.io/hostname":"worker","topology.kubernetes.io/zone":"east","example.org/region":"west"}}});
        let taken = take(vec![pod.clone()], true);
        assert!(taken.refused.is_empty(), "{:?}", taken.refused);
        for key in ["kubernetes.io/hostname", "topology.kubernetes.io/zone"] {
            assert!(
                taken
                    .hints
                    .iter()
                    .any(|s| s.contains("spec.nodeSelector") && s.contains(key))
            );
        }
        assert!(!taken.hints.iter().any(|s| s.contains("example.org/region")));
        let api = take(vec![pod], false);
        assert!(!api.hints.iter().any(|s| s.contains("nodeSelector")));
        assert_eq!(api.resources, taken.resources);
    }

    #[test]
    fn labels_pod_label_overriding_object_label_is_noted() {
        let pod = json!({"metadata":{"labels":{"app":"site","same":"x"}},"spec":{"containers":[{"name":"web","image":"web"}]}});
        for kind in ["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"] {
            let spec = if kind == "CronJob" {
                json!({"schedule":"0 1 * * *","jobTemplate":{"spec":{"template":pod}}})
            } else {
                json!({"template":pod})
            };
            let object = json!({"kind":kind,"metadata":{"name":"site","labels":{"app":"web","same":"x"}},"spec":spec});
            let got = take(vec![object.clone()], true);
            assert!(got.refused.is_empty(), "{kind}: {:?}", got.refused);
            assert_eq!(got.resources[0].metadata.labels["app"], "site");
            let hints: Vec<_> = got.hints.iter().filter(|s| s.contains("replaces")).collect();
            assert_eq!(hints.len(), 1, "{kind}: {:?}", got.hints);
            assert!(hints[0].contains("metadata.labels") && hints[0].contains("app"));
            assert!(!take(vec![object], false).hints.iter().any(|s| s.contains("replaces")));
        }
    }

    #[test]
    fn import_daemonset_secret_pvc_ingress() {
        let (all, _) = run(TEN);
        assert_eq!(
            find(&all, "NodeWorkload", "agent").spec["selector"],
            json!({ "role": "edge" })
        );
        let secret = find(&all, "Secret", "creds");
        assert_eq!(secret.spec["data"], json!({ "token": "hunter2", "user": "admin" }));
        assert_eq!(find(&all, "VolumeClaim", "data").spec["shared"], true);
        let svc = find(&all, "Service", "web");
        assert_eq!(svc.spec["expose"], json!({ "host": "shop.example.com", "via": "edge" }));
        assert_eq!(svc.spec["ports"][0]["targetPort"], 8080);
        let cron = find(&all, "CronJob", "nightly");
        assert_eq!(cron.spec["concurrency"], "forbid");
        assert_eq!(cron.spec["startingDeadlineSeconds"], 300);
        assert_eq!(cron.spec["successfulJobsHistoryLimit"], 5);
        assert_eq!(cron.spec["failedJobsHistoryLimit"], 1);
        assert_eq!(cron.spec["job"]["template"]["restartPolicy"], "never");
        let job = find(&all, "Job", "migrate");
        assert_eq!(job.spec["retries"], 2);
        assert_eq!(job.spec["template"]["restartPolicy"], "onFailure");
    }

    #[test]
    fn import_reports_what_it_leaves_out_by_path() {
        let (all, report) = run(r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  annotations:
    note: hello
spec:
  template:
    spec:
      affinity:
        podAntiAffinity:
          x: y
      containers:
        - name: app
          image: nginx
          securityContext:
            privileged: true
---
apiVersion: v1
kind: Role
metadata:
  name: lone
---
apiVersion: v1
kind: Service
metadata:
  name: nosel
spec:
  ports:
    - port: 80
---
apiVersion: v1
kind: Secret
metadata:
  name: bad
data:
  a: "!!!"
"#);
        let has = |s: &str| report.iter().any(|l| l == s);
        assert!(
            has("Deployment/web: spec.template.spec.affinity is taken and changes nothing: kith has no use for it"),
            "{report:#?}"
        );
        assert!(
            has("Deployment/web: spec.template.spec.containers[app].securityContext.privileged not translated"),
            "{report:#?}"
        );
        assert!(
            has("Role/lone: is a kind kith has nothing for: not translated"),
            "{report:#?}"
        );
        assert!(
            report.iter().any(|l| l.starts_with("Service/nosel: spec.selector")),
            "{report:#?}"
        );
        assert!(
            report.iter().any(|l| l.starts_with("Secret/bad: data.a is not base64")),
            "{report:#?}"
        );
        // The Deployment and the Secret (less its bad key) still came out.
        assert!(all.iter().any(|r| r.kind == "Workload"));
        assert!(all.iter().any(|r| r.kind == "Secret"));
        assert!(!all.iter().any(|r| r.kind == "Service"));
    }

    #[test]
    fn import_unwraps_lists_and_skips_noise() {
        let (all, report) = run(r#"
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: a
      uid: abc
      resourceVersion: "5"
      managedFields: []
      annotations:
        meta.helm.sh/release-name: x
    data:
      k: v
    status: {}
"#);
        assert_eq!(report, Vec::<String>::new());
        assert_eq!(all.len(), 1);
        assert!(all[0].metadata.annotations.is_empty());
    }

    /// A bare Pod is a Job (it is not run again) or a one-replica Workload (a missing
    /// restartPolicy is Always), marked, its spec taken as a template's and refused by the Pod's paths.
    #[test]
    fn bare_pod_is_a_job_or_a_workload_marked_and_refused_by_its_own_paths() {
        let pod = |policy: &str, extra: &str| {
            let policy = if policy.is_empty() {
                String::new()
            } else {
                format!("  restartPolicy: {policy}\n")
            };
            run(&format!(
                "kind: Pod\nmetadata:\n  name: p\n  labels: {{app: p}}\nspec:\n{policy}{extra}  containers:\n    - {{name: c, image: i}}\n"
            ))
        };
        for (policy, held) in [
            ("Never", "Job"),
            ("OnFailure", "Job"),
            ("Always", "Workload"),
            ("", "Workload"),
        ] {
            let (all, report) = pod(policy, "");
            assert_eq!(report, Vec::<String>::new(), "{policy}");
            let [one] = &all[..] else { panic!("{policy}: {all:?}") };
            assert_eq!((one.kind.as_str(), one.metadata.name.as_str()), (held, "p"), "{policy}");
            assert_eq!(
                one.metadata.annotations.get("kith.dev/pod").map(String::as_str),
                Some("true")
            );
            assert_eq!(one.metadata.labels.get("app").map(String::as_str), Some("p"));
            assert_eq!(one.spec["template"]["containers"][0]["image"], "i", "{policy}");
        }
        assert_eq!(pod("Never", "").0[0].spec["retries"], 0);
        assert_eq!(pod("Always", "").0[0].spec["replicas"], 1);
        // What a template's table refuses, and what only a Pod has, are refused by name.
        for field in [
            "hostNetwork: true",
            "nodeName: n1",
            "activeDeadlineSeconds: 5",
            "hostPID: true",
        ] {
            let (_, report) = pod("Never", &format!("  {field}\n"));
            let name = field.split(':').next().unwrap();
            let said = format!("Pod/p: spec.{name}");
            assert!(report.iter().any(|line| line.starts_with(&said)), "{field}: {report:?}");
        }
    }

    #[test]
    fn import_a_document_that_is_not_a_mapping_is_reported() {
        let (all, report) = run("- 1\n- 2\n");
        assert!(all.is_empty());
        assert_eq!(report.len(), 1);
    }

    #[test]
    fn import_base64_decodes() {
        assert_eq!(unbase64("aHVudGVyMg==").unwrap(), b"hunter2");
        assert_eq!(unbase64("aGk").unwrap(), b"hi");
        assert_eq!(unbase64("").unwrap(), b"");
        assert!(unbase64("a$b").is_none());
        for bad in ["A", "QUJD=zzzz", "aGk=x", "aGl=", "aGk==="] {
            assert!(unbase64(bad).is_none(), "{bad}");
        }
        assert_eq!(unbase64("aGk=\n").unwrap(), b"hi");
    }

    #[test]
    fn import_says_what_helm_hooks_and_shared_hosts_lose() {
        let service = |name: &str| {
            format!(
                "apiVersion: v1\nkind: Service\nmetadata: {{ name: {name} }}\nspec: {{ selector: {{ app: {name} }}, ports: [{{ port: 80 }}] }}\n---\n"
            )
        };
        let path = |path: &str, to: &str| {
            format!(
                "{{ path: {path}, pathType: Prefix, backend: {{ service: {{ name: {to}, port: {{ number: 80 }} }} }} }}"
            )
        };
        let ingress = |name: &str, paths: &str| {
            format!(
                "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {{ name: {name} }}\nspec:\n  rules:\n    - host: shop.example.com\n      http: {{ paths: [{paths}] }}\n---\n"
            )
        };
        let hook = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: migrate\n  annotations: { helm.sh/hook: pre-install, helm.sh/chart: x-1 }\ndata: { a: b }\n";
        let all = [
            service("web"),
            service("api"),
            service("other"),
            ingress("one", &format!("{}, {}", path("/", "web"), path("/api", "api"))),
            ingress("two", &path("/", "other")),
            hook.to_string(),
        ]
        .concat();
        let (resources, report) = run(&all);
        let expose = |name: &str| resources.iter().find(|r| r.metadata.name == name).unwrap().spec["expose"].clone();
        assert_eq!(
            (expose("web"), expose("api"), expose("other")),
            (
                json!({ "host": "shop.example.com", "via": "edge", "paths": [
                    { "path": "/", "service": "web", "port": 80 },
                    { "path": "/api", "service": "api", "port": 80 },
                ] }),
                Value::Null,
                Value::Null
            )
        );
        let said = |what: &str| report.iter().filter(|line| line.contains(what)).count();
        assert_eq!(
            (said("already goes to Service `web`"), said("helm.sh/hook")),
            (1, 1),
            "{report:?}"
        );
        assert_eq!(said("helm.sh/chart"), 0);
    }

    #[test]
    fn an_ingress_carries_its_paths_and_refuses_by_name_what_kith_would_match_otherwise() {
        let src = r#"
apiVersion: v1
kind: Service
metadata: { name: web }
spec: { selector: { app: web }, ports: [{ port: 80 }] }
---
apiVersion: v1
kind: Service
metadata: { name: api }
spec: { selector: { app: api }, ports: [{ name: metrics, port: 9100 }, { name: http, port: 8080 }] }
---
apiVersion: v1
kind: Service
metadata: { name: solo }
spec: { selector: { app: solo }, ports: [{ port: 80 }] }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    nginx.ingress.kubernetes.io/rewrite-target: /$2
    nginx.ingress.kubernetes.io/use-regex: "true"
    nginx.ingress.kubernetes.io/proxy-body-size: 8m
spec:
  rules:
    - host: shop.example.com
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }
          - { path: /api, pathType: Prefix, backend: { service: { name: api, port: { name: http } } } }
          - { path: /healthz, pathType: Exact, backend: { service: { name: api, port: { number: 9100 } } } }
          - { path: /static, pathType: ImplementationSpecific, backend: { service: { name: web, port: { number: 80 } } } }
          - { path: "/img(/|$)(.*)", pathType: ImplementationSpecific, backend: { service: { name: web, port: { number: 80 } } } }
          - { path: /odd, pathType: Glob, backend: { service: { name: web, port: { number: 80 } } } }
          - { path: /gone, pathType: Prefix, backend: { service: { name: api, port: { name: grpc } } } }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: solo }
spec:
  rules:
    - host: solo.example.com
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: solo, port: { number: 80 } } } }] }
"#;
        let taken = take(documents("test", src).unwrap(), true);
        let expose = |name: &str| find(&taken.resources, "Service", name).spec["expose"].clone();
        assert_eq!(
            expose("web"),
            json!({ "host": "shop.example.com", "via": "edge", "paths": [
                { "path": "/", "service": "web", "port": 80 },
                { "path": "/api", "service": "api", "port": 8080 },
                { "path": "/healthz", "exact": true, "service": "api", "port": 9100 },
                { "path": "/static", "service": "web", "port": 80 },
            ] })
        );
        // A host to one Service at the port it is sent to anyway is as it was: its bytes unread.
        assert_eq!(expose("solo"), json!({ "host": "solo.example.com", "via": "edge" }));
        assert_eq!(expose("api"), Value::Null);
        let refused = |what: &str| taken.refused.iter().filter(|line| line.contains(what)).count();
        assert_eq!(
            (
                refused("annotations[nginx.ingress.kubernetes.io/rewrite-target]"),
                refused("annotations[nginx.ingress.kubernetes.io/use-regex]"),
                refused("paths[4].path"),
                refused("`Glob` is not a path type"),
                refused("paths[6].backend.service.port"),
                refused("proxy-body-size"),
            ),
            (1, 1, 1, 1, 1, 0),
            "{:?}",
            taken.refused
        );
        assert_eq!(taken.refused.len(), 5, "{:?}", taken.refused);
        assert!(
            taken.hints.iter().any(|line| line.contains("proxy-body-size")),
            "{:?}",
            taken.hints
        );
    }

    #[test]
    fn an_ingress_that_keeps_clients_out_is_not_made_open_to_all() {
        // Each of these limits who reaches the host where it came from: a hint would leave
        // the host open. On import and on apply alike.
        let nginx = |name: &str| format!("nginx.ingress.kubernetes.io/{name}");
        for key in [
            nginx("auth-url"),
            nginx("auth-type"),
            nginx("auth-tls-verify-client"),
            nginx("whitelist-source-range"),
            nginx("allowlist-source-range"),
            nginx("denylist-source-range"),
            nginx("server-snippet"),
            nginx("configuration-snippet"),
            nginx("satisfy"),
            "traefik.ingress.kubernetes.io/router.middlewares".to_string(),
            "haproxy.org/auth-type".to_string(),
            "haproxy.org/whitelist".to_string(),
            "alb.ingress.kubernetes.io/inbound-cidrs".to_string(),
        ] {
            let src = format!(
                "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: shop\n  annotations:\n    \
                 {key}: \"x\"\nspec:\n  rules:\n    - host: shop.example.com\n      http:\n        paths:\n          \
                 - path: /\n            pathType: Prefix\n            \
                 backend: {{ service: {{ name: web, port: {{ number: 80 }} }} }}\n"
            );
            for import in [true, false] {
                let taken = take(documents("test", &src).unwrap(), import);
                let said = |line: &String| line.contains(&key) && line.contains("keeps some clients out");
                assert!(
                    taken.refused.iter().any(said),
                    "{key} (import {import}): {:?}",
                    taken.refused
                );
            }
        }
        // A name that only has such a word inside another is not one of them.
        let src = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: shop\n  annotations:\n    \
                   example.com/author: me\n    example.com/authority-notes: x\nspec: { rules: [] }\n";
        let taken = take(documents("test", src).unwrap(), true);
        assert!(taken.refused.is_empty(), "{:?}", taken.refused);
    }
}
