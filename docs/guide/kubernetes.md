# Coming from Kubernetes, Helm, Proxmox or compose

## kubectl and Helm, as they are

kithd answers the Kubernetes API on its own port (`/api` and `/apis` beside `/v1`), so `kubectl`
and `helm` (3 and 4) work against a kith cluster with the manifests and charts you already have,
nothing rewritten or migrated. Nothing of Kubernetes runs: no API server, etcd or kubelet. kithd
holds each object as the kith resource it means, and gives it back as it was sent.

A kubeconfig is an Identity's certificate ([Who may do what](access.md#who-may-do-what)):

```sh
kith identity cert alice --out .    # alice.crt, alice.key and the cluster's ca.crt
```

```
# kubeconfig, beside those three files
apiVersion: v1
kind: Config
current-context: kith
clusters:
- name: kith
  cluster: { server: "https://NODE:7443", certificate-authority: ca.crt, tls-server-name: kith }
users:
- name: alice
  user: { client-certificate: alice.crt, client-key: alice.key }
contexts:
- name: kith
  context: { cluster: kith, user: alice }
```

```sh
export KUBECONFIG=$PWD/kubeconfig
kubectl apply -f manifests/               # a directory written for Kubernetes
kubectl rollout status deployment/shop
kubectl get pods -o wide                  # a pod each, with an address of its own
kubectl logs shop-0
helm install site ./chart --wait
```

| Kubernetes | What kith holds |
|---|---|
| Deployment, StatefulSet | a Workload whose replicas are pods (`pod: true`: [a pod](workloads.md#a-replica-as-a-pod)) |
| DaemonSet | a NodeWorkload |
| Job, CronJob | a Job, a CronJob (its Jobs are made by the clock, in UTC, a missed minute made up within `startingDeadlineSeconds`; the last three that succeeded and three that failed are kept, or `successfulJobsHistoryLimit` and `failedJobsHistoryLimit`) |
| Service, Namespace | a Service, a Namespace |
| Ingress | `expose` on the Service behind each host, its `Prefix` and `Exact` paths as `paths`; the Ingress itself is kept to be read back. Refused by name: a path that is a pattern, an annotation that rewrites or matches by pattern, and one that keeps clients out (`auth-*`, an allow or deny list, a snippet, middlewares), which kith's edge would not honour |
| ConfigMap, Secret | a ConfigMap, a Secret (Helm keeps its releases in Secrets: they are kith Secrets) |
| PersistentVolumeClaim | a VolumeClaim that says `provision: true`: a Volume is made for it on a node |
| ServiceAccount, Role, RoleBinding, ClusterRole, ClusterRoleBinding, PodDisruptionBudget, IngressClass | kept as sent (a `KubeObject`), read back, and said to give nothing |
| A bare Pod (a `Pod` sent by `POST` or server-side apply) | a Job when its `restartPolicy` is `Never` or `OnFailure`, a one-replica Workload when it is `Always` or none is said, marked `kith.dev/pod`, with its fields carried as a Deployment's template's are. It is read back as the Pod sent, by its own name (not `NAME-j0`), owned by nothing; `nodeName`, `hostNetwork`, `activeDeadlineSeconds` and the rest kith does not carry are refused by name. Its name is one name space with Jobs, Workloads and their pods (a taken one is a 409 `AlreadyExists`, in either order: a Deployment, StatefulSet, DaemonSet or Job made after a bare Pod named as one of its pods, `NAME-0`, `NAME-j0` or `NAME-n0`, is refused too, whichever replica number), and sending it needs `apply` on the Job or the Workload it becomes. A change to one that is there is refused. `kubectl logs` finds it by its own name, and `exec` finds it as it does any pod (the same 403 for any name when the caller has no right on Jobs or Workloads; a caller with the right on one of them is told 404 for every name the other holds, there or not). `kubectl delete pod NAME` deletes it (it needs `delete` on the Job or the Workload it is held as; the `kith.dev/pod` mark is what tells it from a pod an owner runs, which a delete restarts) |
| Pod, ReplicaSet, Node, Event | made for reading from what kith runs: `kubectl get pods`, `describe`, `logs` (a Deployment's kept revisions are ReplicaSets too, one for each template they held, numbered by the revision that last held it and read only: a write or a delete of one is a `MethodNotAllowed`; a pod's name says what runs it, so a Deployment and a Job of one name make two: a Deployment's or StatefulSet's pods are `NAME-0`, a Job's `NAME-j0` and a DaemonSet's `NAME-n0`) |

What works, by the real clients in the tests (`sh ci/kube.sh`, and `sh ci/kube.sh --vm` for what
needs pods that run):

| Client | What works |
|---|---|
| kubectl | `apply` (client-side and `--server-side`), `create` (deployment, job, `job --from=cronjob/…`, cronjob, configmap, secret, namespace, serviceaccount), `get` (tables, `-o yaml\|json\|wide\|name\|jsonpath`, `-A`, `--watch`, `get all`), `describe`, `diff`, `replace`, `patch` (strategic, merge and `--type json`: the six RFC 6902 operations, a failing `test`, a path not there, or a value nesting past 64 levels refuses the whole patch with a 422, and so does any resource that nests past 64 levels, which is what the log can read back), `label`, `annotate`, `scale`, `expose`, `set image`, `rollout status`, `rollout restart`, `rollout history` and `rollout undo` of a Deployment (with and without `--revision` and `--to-revision`: the history is the revisions kith kept of it, at most 100 and only those made through this API, and an undo is `kith rollback` to the newest revision that held that template, **so unlike Kubernetes's, which restores the template alone, it restores the whole revision: its replicas, labels, annotations and strategy too, and an undo after a `kubectl scale` scales back to what that revision held**; it takes the rights a rollback takes, and it is refused with a 409 if a write landed on the Deployment after kubectl read it (run it again); to the template it has now kubectl says "skipped rollback"), `wait`, `logs` (`-f`, `--tail`, of a pod, a Deployment or a Job), `run NAME --image=IMAGE` (a pod alone: with `--restart=Never` it is a Job, else a one-replica Workload; see the bare Pod above), `delete` (a pod an owner runs restarts that replica in place: the same name, a new start time, the other replicas untouched; it needs `apply` on the Workload; `--dry-run=server` on it restarts nothing, and a delete with a `preconditions` uid or resourceVersion it was not seen with is a 409 that restarts nothing. A bare pod is deleted, not restarted, and needs `delete` on what it is held as; a name that is no pod is `NotFound`. An Ingress is deleted only after the Services it exposed are written without it, so a caller who may not apply those Services is refused and the Ingress and its `expose` stay) |
| helm | `install`, `upgrade`, `rollback`, `uninstall`, `list`, `status`, `history`, `get manifest`, each with and without `--wait`, into a namespace it creates; `test` (a chart's test hook is a bare Pod: Helm 3 makes it by a create and Helm 4 by a server-side apply, and `kubectl delete pod` removes it) |
| Field managers | `kubectl apply --server-side` records [field ownership](#field-ownership) in `metadata.managedFields` for up to 64 managers per object. Changing another manager’s value returns `409 Conflict`. |
| AGE | `kubectl get namespaces` and `get nodes` show the time of the oldest revision the store kept: when it was made, unless the history was trimmed or the node is a worker that runs from a view and holds only what the view carried (an implicit namespace, one that only holds objects, has none) |
| Watches | `kubectl get --watch` reads what the store says changed, so one change among 2000 objects makes and compares one object, not 2000 (it shows what a list shows: the same Roles apply). It reads the kind again when it cannot know what changed: on a worker node that runs from a view, after a change to an Identity, a Role or a RoleBinding, after more than 4096 changed keys, after the store was replaced, and for Namespaces |
| exec, cp | `kubectl exec`, also `kubectl exec -it` (stdin, stdout, stderr and the exit status; with `-t` the process has a terminal of its own and follows the window `kubectl` sends) and `kubectl cp`, both ways (a `tar` run by exec, so the image needs one), for a pod of a Workload or a Job, as the caller who has the `exec` right on what owns the pod. The process runs in the replica's own mount, pid and net namespaces on the node that runs it; asked of another node, the request crosses by the one route that port-forward uses too (`/v1/pod-hop`, between control nodes), which checks the caller and the `exec` right again at the replica's node. A kithd that is not root has one id in a replica: a `tar` that gives files their senders' ids needs `--no-same-owner`. A kube request is unsigned, so where `signing: required` the other node may refuse the hop. `vm.sh --test kube` runs both across two kith OS nodes with the real kubectl, and a person who may only read is refused |
| port-forward | `kubectl port-forward POD LOCAL:REMOTE` (the WebSocket kubectl asks for first; the older `POST` upgrade is refused), for a pod of a Workload or a Job, as the caller who has the `exec` right on what owns the pod (`get` alone is refused, before anything is upgraded). The bytes go both ways to the pod's own address and the port asked, over the node that runs the replica; a connection that moves no byte for 5 minutes ends, and so does a session with no connection that hears nothing (kubectl's pings are heard); a session carries 16 connections and a caller has 8 sessions at a node. The `exec` right is asked again for each new connection (here, and again at the node that runs the replica): a binding taken away refuses the next connection, and ends none that is open. A pod that is not made on its node yet (still starting) is refused, never answered by the host's own ports. TCP only, and not to a NodeWorkload's host unit |
| GitOps | a [Source](packages.md#sources-gitops) follows a repository of Kubernetes manifests as they are; a file's objects are read exactly as the API reads them |
| Every field | accounted for by one table (`crates/kith-kube/src/lib.rs`): carried into the kith resource, or taken with a `Warning:` that it changes nothing (kubectl prints it), or the object is refused with a status that names the field. Nothing is dropped in silence, and `kubectl get -o yaml` gives back what was sent |

Not answered, each refused in words:

| What | Note |
|---|---|
| A write to a resource's `/status` (a controller's, or `kubectl patch --subresource=status`) | `status is kithd's own`, written from what runs, not taken from a client. Reading works |
| `attach`; `exec` or `cp` into a Job's finished run or a NodeWorkload's host unit | `attach` is refused by name, as is a NodeWorkload's host unit and a run that is over |
| An object nested deeper than 64 levels (its own JSON, the fields counted in), on any write (`apply`, a patch, a status, a rollback, an import) | refused with a 422 that says how deep it is and that at most 64 are stored, before anything is written. Objects stored before this bound still read, delete and replace as they did |
| An item of a merge-keyed list (`containers`, `ports`, `env`, `conditions` and the rest) that carries none of the list's keys, and a `$patch: delete` with no key | refused with a 422 that names the list, as Kubernetes answers it: the next apply could not find the item again. A list-level `$patch: replace` names no item and is accepted |
| `kubectl run -it` (an attach), `kubectl top`; CustomResourceDefinitions (so other people's operators), admission webhooks, NetworkPolicy, HorizontalPodAutoscaler | |
| What it is not, and is not meant to become | kith is not a conformant Kubernetes (the conformance tests are not run and would not pass). It takes no CNI, CSI or device plugin (a pod's network, a volume and a device are kith's own), serves no aggregated API, and never starts, fetches or packages Kubernetes: what needs the real thing needs a real cluster |
| In a pod: `hostNetwork`, `hostPID`, `hostIPC`, `hostPath`, `privileged`, added capabilities | kith gives no Workload these, by any API |
| In a pod: a `projected` or `downwardAPI` volume, a mode for one item of a volume, an initContainer with a `restartPolicy` (a sidecar) | What a chart commonly says is carried, as [kith's own fields](workloads.md#what-a-container-is-given): volumes from a ConfigMap, a Secret or an `emptyDir`, `subPath` of any of them, `envFrom`, `fieldRef`, `initContainers`, `runAsNonRoot`, dropped capabilities, and `limits.ephemeral-storage` with a disk `emptyDir`'s `sizeLimit` as `resources.storage` (either under 64Ki raised to it) |
| A CronJob in a time zone other than UTC | write the schedule in UTC |
| `kubectl rollout history` and `undo` of a StatefulSet or a DaemonSet (their history is ControllerRevisions, a kind kith does not make), a change-cause (`--record`), `revisionHistoryLimit` | use `kith history` and `kith rollback` |
| `--cascade=orphan`, `kubectl logs --previous`, `--since`, `--timestamps` | a unit's output is kept as it was written, not when |

What it costs: it is in the one kithd there is and added 0.38 MB to it, and the JSON patch 0.01 MB
more (the budget, then 13 MB, was not raised for it; kithd was 12.72 MB then). With pods and CronJobs kithd with nothing to do holds
7.8 MB of memory, as before (`python3 ci/budgets.py`); a node no client asks runs none of it.

Who may do what is kith's own: a request on `/api` is checked as the same request on `/v1`
would be, for the kith kind it means, by the Roles bound to the certificate's Identity (a
`kubectl patch` needs `get` as well as `apply`; a CronJob needs `apply` on Job, a
PersistentVolumeClaim on Volume). Kubernetes's Roles and ServiceAccounts give nothing. What
kith's own files made is not shown as a Kubernetes object, nor written over through this API.

### Field ownership

To apply to an existing object, replace it or patch it, you need both `get` and `apply`.
Only server-side apply creates a manager. A replace or patch can take a field away from
its manager.

**Conflicts.** A `409 Conflict` names the manager whose field you tried to change or
delete. With `--force-conflicts`, a change transfers ownership to you and a deletion
removes both the field and its ownership.

**Deletion.** Set a field to `null` to remove it. This works without a conflict if nobody
owns it. The same rules apply inside a keyed list, for example to a container's
`resources`.

If you omit a field you previously applied, it disappears unless another manager still
owns it. If you were the only manager of an item's fields and drop them all, the entire
item goes, including any unmanaged fields.

**Paths and lists.** Managers own fields by exact path. An empty mapping (`{}`) sets
only the mapping itself and leaves other managers' fields below it alone.

- A list without a merge key is owned as a whole.
- A port's key includes its number and protocol. TCP is the default. Port 53 can have
  separate TCP and UDP entries.
- A topology spread constraint uses both `topologyKey` and `whenUnsatisfiable`. Two
  constraints can share a topology key if their `whenUnsatisfiable` values differ.

**Patch directives.** Describe the desired object when applying it. Kith returns `422`
for strategic merge directives such as `$patch`, `$retainKeys`, `$setElementOrder/…`
and `$deleteFromPrimitiveList/…`.

### When an exec client leaves

Closing `kubectl exec` ends the command. On a node with a private cgroup for the
session, kithd also stops its children, even those that started a new session.
If a rootless node cannot create that cgroup, it can stop only the command
and its process group. A child that started another session may keep running.

If a command stops reading stdin, kithd reads ahead up to 2 MiB so it can
still notice a disconnect. At that limit, 30 seconds without progress ends
the session, even if the client is still connected. Each successful write
to the command starts a new wait.

## Importing from Kubernetes and Helm

`kith import k8s -f manifests.yaml` (`-f -` reads stdin; `-f` may repeat; a `List` is unwrapped)
prints the kith resources the manifests translate to. `kith import helm ./chart --name shop -n
store -f values.yaml` runs your installed `helm template` and translates what it prints (no
helm: pipe `helm template ... | kith import k8s -f -`). Review the output, then `kith apply -f`
it.

| Kubernetes | kith |
|---|---|
| Deployment, StatefulSet | Workload with `pod: true` (a StatefulSet's `volumeClaimTemplates` each become a VolumeClaim for each replica, `<template>-<name>-<ordinal>`, and its mount is `perReplica`: [each replica its own](storage.md#a-claim-for-each-replica). Scaling down keeps the claims and their data, as Kubernetes does, and scaling up again finds them) |
| DaemonSet, Service | NodeWorkload, Service |
| Ingress | `expose: {host, via: edge, paths}` on the Service behind each host (the one behind `/`, else the first named) |
| ConfigMap, Secret | ConfigMap, Secret (`data` decoded from base64: the output holds the plain text) |
| PersistentVolumeClaim | VolumeClaim, with `provision: true` unless it says `storageClassName: ""` |
| Job, CronJob | Job, CronJob (`startingDeadlineSeconds`, `successfulJobsHistoryLimit` and `failedJobsHistoryLimit` are kept to; a `timeZone` other than UTC is refused) |
| `nodeSelector`, a pod template's labels | a placement requirement; the labels are added to the workload's, since kith Services select on those |
| Not carried over | named on stderr by path, by the table [the Kubernetes API](#kubectl-and-helm-as-they-are) answers by: a field kith has nothing for (`hostNetwork`, an unknown kind, an object that would not validate), such as `not translated: Deployment/web: spec.template.spec.hostNetwork not translated`, and one taken that changes nothing (an `affinity`, most of a `securityContext`). Status, `managedFields`, `uid`, `resourceVersion` and Helm's own labels are ignored, not reported |
| Exit status | 0 everything translated, 1 something is in the report (the output is still printed), 2 the input could not be read |

For an Ingress with rules and no TLS settings, the report reminds you that kith serves
the host over HTTPS. Supply its certificate or configure ACME. A `nodeSelector` that
uses a Kubernetes label such as `kubernetes.io/hostname` still requires that label.
Kith nodes do not set those labels by default. If a pod template and its parent give
a label different values, the pod’s value wins and the report names the label.

Expand YAML anchors and aliases first, for example with `yq 'explode(.)' input.yaml`.

### From a docker-compose file

`kith import compose docker-compose.yml --node n1 -n media` prints the stack as kith resources,
the same way: review, then `kith apply -f` it. This is a one-time translation. For live Compose commands, see the Docker socket below. kith's YAML has no anchors, merge keys or variables: `docker compose config` writes them
out, and a value that still holds a `$` is refused by name.

| compose | kith |
|---|---|
| a service | a Workload with `pod: true` (a network of its own, as in compose) and one container |
| services joined by `network_mode: service:NAME` | containers of NAME's pod: they share `localhost` |
| `ports`, `expose` | a Service of the compose name, and of `container_name` and each network alias, with the container's ports (TCP) |
| a directory (`./config:/config`), a named volume | a Volume on the node `--node` names, and its mount (`:ro` carried) |
| `environment`, `command`, `entrypoint`, `working_dir`, `user` | the same fields of the container |
| `restart` | `restartPolicy` |
| `healthcheck` with `curl` or `wget` of an http address on localhost | a `readiness` probe with its interval, timeout and retries |
| refused by path and name, as `kith import k8s` does | `privileged`, `cap_add`, `sysctls`, `devices` (a [DeviceClaim](hardware.md#claiming-hardware) is how kith gives hardware), `network_mode: host`, `env_file`, `tmpfs`, a UDP port, a port published on the node's own address, a `depends_on` condition (kith waits for nothing: an app retries), two networks in one file (a namespace is one network), an absolute host path (kith takes one in `kith-system` only, and never `/`, `/proc`, `/sys`, `/dev` or a docker socket), two volumes that would make one name, and every key it does not know |
| a variable named like a secret (`PASSWORD`, `TOKEN`, `KEY`) | carried and said: it is in the output as plain text, and a Secret with `envFrom` keeps it out of the Workload |

### From Docker containers

For containers made with `docker run` (no compose file), as when moving off Docker Desktop:
`kith import docker web db --node n1 -n media` runs `docker inspect --type container web db` (no
shell) and reads what it says of each container as the compose service it is, so the table above
holds as it is: the same Workloads, Services and Volumes, and the same refusals by path
(`services.web.privileged`, `services.web.cap_add[0]`, a bind mount as `services.web.volumes[0]`
being an absolute host path). `-f FILE` reads a saved `docker inspect` instead, and `-f -` reads
stdin; with no docker installed, pipe it: `docker inspect web db | kith import docker -f -`.
The exit status is the same: 0, 1 when something was left out, 2 for input that could not be read.

What `docker inspect` says of a container's HostConfig that kith has no setting for is left out
and said by path under compose's name for it, when it is not what docker fills in for nothing:
`mem_limit`, `memswap_limit`, `mem_reservation`, `cpus`, `cpu_shares`, `cpuset`, `blkio_config`,
`pids_limit`, `shm_size`, `oom_kill_disable`, `runtime`, `cgroup_parent`, `pid`, `ipc` and `uts`
(other than private), `userns_mode`, `group_add`, `volumes_from`, `gpus` (DeviceRequests),
`ulimits`, `dns`, `dns_search`, `extra_hosts` and `tmpfs` (`--tmpfs`). A volume name longer than
63 characters (an anonymous docker volume's is 64 hex) is cut to its start and a hash of the whole,
so the Volume's name is one `kith apply` takes. With `-n kith-system` a bind mount is carried as
the node's own host path, and a `note:` line says so: it is not a thing left out, and the exit
status does not change.

The image reference is kept and kith pulls it: no image is moved. A bind mount is not copied.
A container's labels, its image's `Env`, `Cmd` and `Entrypoint` are all in what `docker inspect`
prints, and are carried or said like a compose service's.

Each named volume a Workload mounts also gets a line on stderr, to run after the printed
resources are applied (a Volume must be there before files go in):

```
volume web-data: once applied, copy the docker volume's files in: docker run --rm -v web_data:/v:ro busybox tar -C /v -c . | kith volume put web-data - -n media
```

It is not done for you: kith does not read Docker Desktop's data directory or its VM. Stop the
container first so the files are whole, and see [Files in and out of a
volume](storage.md#files-in-and-out-of-a-volume) for what `kith volume put` takes.

## Coming from Proxmox or docker compose

A guest on a hypervisor is a whole system with one job. On kith the job is a Workload from the
same image the guest would have run, its data a Volume, its name a Service; the system around it
is kith OS. What each kind of guest becomes, and what is still missing:

| A guest that is | Becomes | Today |
|---|---|---|
| a web app with one port and a data directory (a password manager, a search engine, an automation tool, a package repository) | a Workload, a Volume, a Service with `expose` | works |
| an app with its database and helpers beside it (a file cloud, a Git forge) | one pod: the containers share `localhost`; a Volume each | works; a port other than HTTPS (the forge's SSH) is a published port, on the pod's node only |
| a media server with a GPU | a Workload with a `DeviceClaim` on the card | the claim works; transcoding is not tried on a real card |
| a compose stack | [`kith import compose FILE`](#from-a-docker-compose-file) prints it as Workloads, Services and Volumes, and refuses by name what it cannot carry | works for what it carries |
| containers made with `docker run` (Docker Desktop) | [`kith import docker NAME...`](#from-docker-containers) reads `docker inspect` as the same Workloads, Services and Volumes, and prints the line that copies each named volume in | works for what it carries; the copy is a line you run |
| a reverse proxy | kith's own ingress: a Service's `expose`, a certificate by ACME or your own | by host name and by path, with headers set; no rewriting of paths, no login in front of an app, no HTTP/2 to a host read by path |
| a DNS filter | kith's own [DNS](cluster.md#dns) with a `DNSBlockList`: hosts files and filter lists' plain rules | works; no per-client statistics or query log |
| a mail relay, or anything on a port of the LAN that is not HTTPS | a pod whose port says [`publish: true`](workloads.md#a-pod-behind-a-vpn-exit), or a Workload that shares its node's network (root, not a pod) | works; a published port is on one node, the first pod's there to ask for it |
| a VPN endpoint for people (phones, laptops) | kith's own: `kithd --people`, an AccessLevel and `kith peer add` ([Let a person's phone in](access.md#let-a-persons-phone-in)) | kith's own, built |
| an app that must go out through a VPN | a Workload with an [exit](workloads.md#a-pod-behind-a-vpn-exit), its web UI a published port | WireGuard; tested against a provider in a VM, not a real one |
| a VM with no image (an appliance) | a [`vms` unit](hardware.md#virtual-machines) | outbound network only, its disk not a Volume, not on kith OS: not yet |

Moving a guest's data, one guest at a time:

1. Stop the app in the guest, so its files are whole.
2. Apply the Volume its Workload will mount (`kith apply -f app.yaml`; the Workload may wait with
   `replicas: 0`).
3. From a machine that reaches both, send the directory: `ssh GUEST tar -cf - -C /var/lib/app . |
   kith volume put app-data -` (or `kith volume put app-data ./a-copy`). It says how many files
   went in and names any link it left out; see [Files in and out of a
   volume](storage.md#files-in-and-out-of-a-volume) for what it refuses.
4. Start the Workload and look at the app. The files are its user's whatever they were in the
   guest. Keep the old guest stopped, not deleted, until the new one has run a week.

kith does not need the hypervisor gone first: a kith OS image boots as a guest (UEFI, virtio
disk and network), the way to try it beside what runs today. It is tested in QEMU, not on
Proxmox itself: see [As a guest on Proxmox VE](os.md#as-a-guest-on-proxmox-ve).

## The docker command, against kith

The Docker Engine API in front of kith, begun: `kith docker serve [--listen PATH] [--node NAME]` makes a socket
(`docker.sock` beside kithd's, mode 0600 from its first moment; a socket a dead run left is
replaced, one in use is refused) and the `docker` command talks to it with
`DOCKER_HOST=unix://PATH`. It is in the `kith-remote` build (cargo feature `docker`), not in the
default `kith`. kithd provides DNS for containers on named networks. Against a kithd with `signing: required`
it asks for the admin's passphrase once, before it serves (at a terminal, or one line on stdin; over
`--server` it asks for none and serves reads alone),
and refuses to start without it; it never asks in the middle of a call.

Today it answers `docker version`, `docker info` and these container calls, each under any
`/v1.40/` to `/v1.47/` prefix (a client newer or older is told so with a 400, as dockerd does):

- `docker run -d --name NAME IMAGE CMD` (create, then start), `ps`, `ps -a`, `inspect`, `stop`,
  `start`, `restart`, `kill`, `rm -f` and `wait`.
- `docker logs [-f] [--tail N] NAME`: what the container wrote, its two outputs kept apart, and
  with `-f` what it writes after, until it stops. kithd keeps no times, so `--timestamps`,
  `--since` and `--until` are 501. A stopped container's output stays readable on the node that ran
  it (one that never started has none to show).
- `docker run IMAGE CMD` without `-d` (and with `-t`): it prints the output as it comes and
  exits with the container's exit code. With `-t` the output is raw, as it is on a terminal. A
  container with no restart policy runs once: a failure is reported at once, not retried.
- `docker exec [-i] [-t] NAME CMD`, and `docker exec -it NAME sh` on a terminal: the command runs in
  the container's unit through kithd's exec connection, its input is what you type (with `-i`), the
  window size follows your terminal, and its exit code is the command's. Not carried: `exec -d`,
  `--env`, `--workdir`, `--user` and `--privileged` (each is 501, with the reason).
- `docker pull IMAGE[:TAG]` and `docker images`: kithd pulls an image on the node a container starts
  on, so nothing is downloaded here: the pull answers a status line that says so. `docker images`
  lists the images the containers' Workloads and Jobs name, and `docker rmi` is refused (400): an
  image goes with the containers that use it. To support Compose, the bridge
  remembers up to 256 recent pull references for image inspection until the
  bridge exits or a container using that image is removed. A successful
  inspection does not mean a node has downloaded the image.
- `docker volume create|ls|inspect|rm NAME`. A named volume is a kith Volume in the
  `docker` namespace. Start `kith docker serve --node NAME` to choose where new volumes
  live. To run a mounted container, use a cluster node. Each new volume uses
  `data` under its own directory there. Docker shows an empty `Mountpoint`
  because the client has no local path. If an older volume has an absolute
  path, use a new name or correct the Volume in kith. The bridge leaves the
  old record intact.
  Only the `local` driver without options is supported. `docker volume rm` returns 409
  while a container, an init container or a CronJob mounts the volume. A volume outlives
  its containers. A `_` in a Docker name becomes `--` in the kith name. A label keeps
  the original name.
- `docker network create|ls|inspect|rm NAME`, `docker run --network NAME`, and
  `docker network connect|disconnect NAME CONTAINER`. Names group containers for DNS.
  **All networks share the same transport.** A named network provides no traffic
  isolation. Kith refuses `--internal` and static endpoint addresses. A network in
  use returns 409 on removal. The built-in `bridge` stays in place.
- `docker run -v NAME:PATH[:ro] -p HOST:PORT`: the named volume is mounted at PATH, and each
  published port is a port of a Service named as the container that selects it, so
  `kith get service NAME -n docker` shows it. Publishing on one address (not every address), a port
  without a host port, and other protocols than tcp and udp are 501. `docker ps`, `docker port` and
  `docker inspect` do not show a published port yet: their `Ports` are empty, and `kith get service`
  shows it. `docker ps -l` and `-n N` answer the newest containers, stopped ones too.
- `docker kill -s` stops a container with KILL, TERM, INT or QUIT (with or without `SIG`, or by number).
  Any other signal, such as HUP for a reload, is 501: kithd has no signal call, and the container keeps running.

With the socket selected in `DOCKER_HOST`, try an image-based Compose project
with a named volume. Use `--node NAME` on the bridge for volume creation.

```sh
export COMPOSE_PROJECT_NAME=garden
docker compose up -d --no-build
docker compose ps -a
docker compose stop
docker compose down
```

The bridge keeps Compose labels. You can filter containers, networks and volumes
by name and label. For example, `docker network ls --filter name=garden_`
matches names containing `garden_`, including `garden_default`. With several
filters, a result must match at least one of the requested name fragments and
all the requested labels. Name fragments are literal and case-sensitive.

Repeating `up` with
the same settings reuses the container. To change its settings, run `down`
before `up`. In-place replacement and local image builds are unsupported.
Use `down --volumes` to remove the project's volume records as well.

Containers on a named network use a pod network on a node running kithd as root.
Stop an existing container before connecting it to its first named network.
A pod can look up ready peers by service name or network alias. For example,
`web` resolves through `web.docker.svc.cluster.local`. The answer depends on
the networks the caller and peer share. Local peers can have IPv4 and mesh
IPv6 addresses. Peers on another reachable node use mesh IPv6. The file
store alone can exercise the Docker API without running pods or serving DNS.

With `--store FILE`, Docker writes hold `FILE.docker.lock` across the whole operation.
A second bridge writing the same file gets 409 and can retry. Reads remain available.
This lock is local to the file store. When several bridges talk to kithd, avoid removing
a volume while another bridge is creating a container that uses it.

Stdin to a container's main process (`docker run -i`, `docker attach` with stdin) is refused with a
501 that says why: kithd starts the main process with no input and has no way to attach to it.
Give a command its input with `docker exec -i`.

A container is a kith resource in the namespace `docker`, labelled `kith.dev/docker=NAME`, with the
labels its create body gave kept as they are. `kith delete` removes it. A container with
`--restart always` or `unless-stopped` is a Workload (`replicas: 0` while created or stopped, 1
while running): `kith get workload NAME -n docker` shows it. One with `no` (the default, so a plain
`docker run -d`) or `on-failure` is a Job while it runs: `kith get job NAME -n docker` shows it, and
once stopped it is a Workload at `replicas: 0` again, until `docker start` makes the Job anew. A
name is at most 61 characters. Its ID is the SHA-256 of its namespace and name, the same on every run.
`docker rm` deletes the container's Service with it and keeps its named volumes. A create that cannot
make all of its parts (its Workload, its Service, or a volume it makes) leaves none of them behind.

Refused with a 400 and a JSON `message` in Docker's shape: a name Docker or kith would not take; a
security-changing HostConfig field (`privileged`, `capAdd`, `securityOpt`, devices, mounts, host PID,
IPC, UTS, user or cgroup namespaces, `networkMode` host or `container:`); a host-path bind
(`-v /host:/path`); an anonymous volume (`-v /data`); `-P`; `docker rmi`; and a name another resource
in the store already has (a 409).

Answered 501 with a JSON `message`, never left waiting: `ps` with filters other than name or label; ulimits;
`--rm`; memory, CPU and PID limits; DNS, extra hosts and links; a hostname, a health check and a stop
signal; exposed ports that no `-p` publishes; `--tmpfs`, `--volumes-from`, a read-only root and
`--runtime`; other network modes; `docker build`; and any other call not listed above.
A request body sent chunked is 501 too.
