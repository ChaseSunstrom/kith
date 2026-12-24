# Access: who may do what, and what a node refuses

## Who may do what

On a node, whoever can open kithd's socket is the admin: `kith` there may do everything. From
anywhere else, a person or a program calls a node's TLS port (`--listen`) as an **Identity**,
with a certificate from the cluster's CA, and may do what the **Roles** bound to it allow:
nothing, to begin with. Trust, and how to report a hole: [SECURITY.md](../../SECURITY.md).

```sh
kith identity cert alice --out ~/alice    # on the node the cluster was started on
```

writes `alice.crt`, `alice.key` and `ca.crt`, and makes `Identity/alice` if it is not there.
The key is made on the machine that runs the command: only its public half is sent to the
node, which signs it, so the node never has `alice.key`. On a cluster that requires signed requests
whose store format is below 6, that key is refused (the command says so: the format has to be
raised first), and then
`kith identity cert alice --node-key` makes the key on the node, as before.
Then say what she may do:

```yaml
apiVersion: kith.dev/v1
kind: Role
metadata: { name: web-editor }
spec:
  rules:
    - kinds: [Workload, Service, ConfigMap]   # or ['*']
      verbs: [get, list, watch, apply, delete]
      namespaces: [web]                        # left out: everywhere
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: { name: alice-web }
spec:
  role: web-editor
  subjects: [alice]        # Identities by name, or `group:ops` for spec.groups
```

```sh
curl --cacert ca.crt --cert alice.crt --key alice.key \
     --resolve kith:7443:10.0.0.7 https://kith:7443/v1/resources?kind=Workload
```

Every node's certificate is good for the name `kith`. A node nobody can log in to (kith OS has
no shell) has no socket for that: start its kithd with `--claim`, and while the cluster has no
Identity it prints a token at each start (`kith1.<secret>.<the CA's fingerprint>`). Whoever
sends it first to `/v1/claim` becomes an Identity bound to `cluster-admin`:

```sh
curl -k -d "{\"token\":\"$TOKEN\",\"name\":\"root\"}" -H 'Content-Type: application/json' \
     https://10.0.0.7:7443/v1/claim       # {"ca": …, "cert": …, "key": …}: save as ca.crt, root.crt, root.key
```

The token is good once, for an hour, for nothing else (it admits no node), and not once the
cluster has an Identity. Whoever reads the node's console or logs within the hour can claim the
cluster. `-k` means curl does not know the node yet: to rule out a man in the middle, compare
`openssl x509 -noout -fingerprint -sha256` of `https://10.0.0.7:7443/v1/ca` with the token's last
part, and claim with `--cacert`. A join token on such a cluster is asked for over TLS (`POST
/v1/tokens` with the cert and key above), only by an Identity that may apply Nodes, Roles and
RoleBindings (it could give itself every right anyway).

- Refused: 403 and why. `list` and `watch` show only what the caller may see; an apply is all or
  nothing.
- `get` covers a resource, its history and its output (`/v1/logs`); `apply` covers rollback, and
  push to or pull from a registry through kithd (which calls whatever registry is named).
- Kinds in no namespace (Node, Role, KindDefinition…) need a rule without `namespaces`.
- A rule with `names: [canary]` covers only the resources of those kinds called `canary` (exact
  names, no patterns: `*` is refused when the Role is applied; left out or `[]`, every name). The
  Identity may apply, get, delete (and go back, read the history or the logs of) those and no
  others, in the rule's namespaces; `list` and `watch` show it only those. A refusal is the same
  whether the name is stored or not, so it cannot be used to find what exists. A route that
  cannot say which resource it reaches (a kind-wide check) is not covered by a rule with
  `names`: it is refused, never widened. A Kubernetes-API call is checked without a name
  (`Call::allowed` in kube.rs), so a rule with `names` does not grant it: it fails closed. An older kithd
  refuses a Role with `names` (it does not ignore the field), so apply one only once every
  control node is updated. A name limits *which* resource, not what is in it: an agent that may
  apply the UpdatePlan `canary` may change its `release` and `selector`, so never give a rule
  with `names` an UpdatePlan the agent could retarget. Give it the OSRelease and keep the plan:

  ```yaml
  # A release agent for the canary ring: it may write the OSRelease called canary and nothing
  # else. The admin owns the UpdatePlan canary (release: canary, selector: the canary ring); a
  # changed OSRelease canary is a new revision, so that plan rolls again. The agent can write no
  # UpdatePlan and no other release (403).
  apiVersion: kith.dev/v1
  kind: Role
  metadata: { name: canary-roller }
  spec:
    rules:
      - { kinds: [OSRelease], verbs: [get, list, apply, delete], names: [canary] }
  ```
- A template with `seccomp` unconfined or allowing calls, or a container with `userNamespaces`
  (which lets the refused calls back) or `cgroupDelegation` (which makes cgroups on the node), also needs the right to apply `Unconfined` (in no namespace).
- The certificate stands while the Identity's `publicKey` is its key: `kith identity cert` again
  ends the old one, `kith delete identity/alice` all access.
- Grant with care: `apply` on Role, RoleBinding or Identity grants oneself anything, and whoever may apply a Workload runs programs on your nodes. A Release or a Source acts with the rights of whoever applied
  it, and makes nothing they may not apply themselves (see Packages and Sources); deleting one removes what it installed, whoever may delete it.

Every change made through a node, and every refusal (a missing certificate, or one that no longer
stands for its Identity, too), is one line in its audit log (`audit.log` in its state directory,
4 MB, and four older files `.1` to `.4`): when, who, what, how it went. An entry names at most 100
things (`whatLeftOut` counts the rest). `kith audit` shows the last lines, as does `GET /v1/audit` for an Identity with `get` on `Audit` (no custom kind may take
that name). A watch, and a followed `kubectl logs -f`, ends when its Identity is deleted or given another certificate. Permission is
asked again on the leader as an apply, delete or rollback is put in the log, so a RoleBinding
deleted meanwhile stops it; a write already in the log stays.

### A Workload that calls the API

A Workload that calls the cluster (a controller, a gateway) runs as an Identity: the Identity
names the Workloads that may (a namespace, and `names` in it), the Workload says which it is:

```yaml
apiVersion: kith.dev/v1
kind: Identity
metadata: { name: gateway }
spec:
  workloads: [{ namespace: web, names: [proxy] }]
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: proxy, namespace: web }
spec:
  identity: gateway
  template:
    containers: [{ name: proxy, image: registry.example/proxy:1 }]
```

Each container of its pods finds `ca.crt`, `tls.crt`, `tls.key` and `address` (a control node's
`HOST:PORT`) in `/run/kith/identity`, in memory and readable by the container's user alone, and
calls `https://ADDRESS` as `gateway`: what that Identity's Roles allow, nothing else. The pod's
node makes the key; the certificate lasts two hours and is renewed after one, same key, no
restart. It stands only while the store says so (the Identity names the Workload, the Workload
says `identity: gateway` and is placed on that node, the node is there); otherwise it leaves the
files within a minute and is asked for again every ten minutes. Refused at apply: an Identity
that does not name the Workload, one with both `publicKey` and `workloads`, a template with exec
units or VMs (only containers get the files). A node with no directory in memory starts no such
pod. Not yet: an identity provider (OIDC), certificates for people that expire before ten years,
one audit log for the cluster.

## Use kith from a laptop

`kith` on another machine calls a node's TLS port the same way, with the identity's files
(`ca.crt`, and `alice.crt` with `alice.key` beside it, from `kith identity cert` above). Build it
with the `remote` feature; the default `kith` does not link TLS at all:

```sh
cargo build --release -p kith-cli --features remote
kith --server HOST:PORT --identity ~/alice get
kith --server HOST:PORT --identity ~/alice apply -f web.yaml
kith --server HOST:PORT --identity ~/alice logs Workload/web -f
```

`KITH_SERVER` and `KITH_IDENTITY` say the same. `get`, `apply`, `watch`, `logs -f`, and the
tunnels of `run` and `ui` all work over `--server`; `--store` still wins over it
when it is given. HOST:PORT is the node's `--listen` address, and its certificate must be
signed by the cluster's CA and name `kith`: a node of another cluster, or one whose name is
something else, is refused before anything is sent. The identity directory must hold one
`NAME.key` and its `NAME.crt`; a key that anyone but its owner can read is refused, and `kith`
says the `chmod 600` to run. The Roles of the identity decide what it may do, as above.

**On a cluster that says `spec.signing: required`** a change over `--server` asks for the admin's
passphrase, as at a node's socket, and is signed with it. It is then the admin's, whatever the Roles of
the identity allow, so an identity that may only read is enough on the laptop. The passphrase and the key
made from it stay on the laptop. This shuts out a machine that was taken, from anywhere, through any
other control node:

```sh
kith --server HOST:PORT --identity ~/alice delete node/n2
The admin's passphrase, which signs this change:
```

- **What you typed is signed at once:** `apply -f`, `delete`, `rollback --to`, `launch`, `package push`,
  `machine create --node`. Format 10 also accepts `node drain NAME` and `node undrain NAME`.
  The signature covers the requested operation, Node name, spec revision and creation
  entry. The Identity needs `get` on that Node for the plan (including `--dry-run`)
  and the version read before a signed drain or undrain. If either operation fails,
  inspect `kith get node/NAME` before signing again.
- **What is made of the node's answers is shown first.** `switch`, `share`, `renew-tls`, `rollback --base`, `source approve`,
  `controller set`, `admin key`, `machine run`, `machine rm` and `machine create` with no `--node` read
  from the node you call and write that back, and a taken node answers what it likes. `kith` prints all
  that would be signed and asks for a `yes`. With no terminal it sends nothing. More than 64 KiB is not
  asked about: save the resource with `kith get`, read it, and `apply -f` that file. The values of a
  Secret are not printed unasked: each is said by its name, length and SHA-256, and that it came from the
  node. Answer `show` to print them, or `yes` to sign them as they are.
- **The Roles still decide the rest**, with no passphrase: `get`, `diff`, `apply --dry-run`, `run`, a
  volume's files. So does `backup restore`: it writes no spec, so whoever may apply the Backup and
  the Volume may restore. `kith` asks for the passphrase only where kithd says the Roles are not enough,
  which is so when the volume is on another node than the one you call.
- **On a node only:** `kith identity cert`, `kith ca export`, and changes through `kith docker serve`
  (over `--server` it serves reads).

In a script, give the passphrase as one line on stdin, and each manifest as a file: with `apply -f -`
stdin holds the manifest, and the change is refused. A cluster with no admin's key yet gets one with
`kith admin key`, once. Under `required`, `kith logs` of a unit on
another node than the one you call asks for the passphrase as well, at a node's socket and over
`--server`: that node gives the output only for the admin's signature, made for it alone. `kubectl logs` and
`exec`, a replica's restart (`kubectl delete pod`), `volume get`, `volume put` and `image scan` of another
node's things are still refused there: call that node. On an open cluster `kith --server` asks for the passphrase only for
a change of [who signs](#signed-writes-specsigning-required-and-open).

The node needs this version too: an older one never asks for the signature, and the change is refused as
unsigned (`kith` says so). The audit log has a `signed` line for each signature with the identity it
came under and whether it held. Of the ones `kith logs` sends for another node, each that does not hold has
its line, and those that do have one a minute for each identity, unit and signer, with how many came since
the last. An identity that reads more than 32 units in a minute has one line for the rest, and past 256 in
all the rest share one under `several callers`. While the cluster is `open`, one that does not hold counts for nothing:
the Roles decide.

### Contexts: a name for a cluster

A laptop that reaches one cluster does not want the two flags on every line. A context keeps
them under a name, in `~/.config/kith/contexts.yaml` (under `$XDG_CONFIG_HOME` when that is set),
a file `kith` writes itself with mode 0600 in a 0700 directory:

```sh
kith context add lab --server HOST:PORT --identity ~/alice
kith context use lab        # the one kith takes when none is named
kith get                    # the same as kith --server HOST:PORT --identity ~/alice get
kith --context other get    # or KITH_CONTEXT=other
kith context ls             # the current one is starred
kith context rm lab
```

A second `add` of a name replaces it, and the identity directory is kept as a full path. A flag
given as well wins over the entry, each of `--server` and `--identity` on its own. The current
context is left alone when `--store`, `--socket` or `--server` is given (a context named with
`--context` is not). A name the file does not hold, or an identity directory that is gone, is an
error that names the file. The identity is held to its Roles exactly as over `--server`: what they
do not allow is refused.

A node's own certificate is not part of a context: kithd makes it again before it ends and
refuses a deleted Node's or a replaced Identity's at the next handshake (SECURITY.md, "A node's
certificate: its life, its renewal, and its revocation").

## Let a person's phone in

A phone or a laptop that is not a node gets in over WireGuard, with the stock app and nothing
installed on it. It is not on the mesh and not an Identity: it is a **peer** of one node, and
the **level** it is given says what that node lets it reach. Nothing is open until you start a
node for it, as root, on a cluster with `--mesh`:

```sh
kithd --mesh --people --people-endpoint home.example.net:51821 ...
```

`--people` (or `--people=PORT`; 51821 bare) makes the node's second WireGuard device and
its rules; `--people-endpoint` is the address the phone is told to dial, and you forward that UDP
port on your router (kith opens none). A node without the flag has no such device and no such
port, and a peer that names it is on nothing.

A level is a file; the five things it can name are all optional, and a level that names
nothing reaches nothing:

```yaml
apiVersion: kith.dev/v1
kind: AccessLevel
metadata: { name: guest }
spec:
  services: [media/films]   # namespace/name: every TCP port of that Service
  dns: 10.1.0.53            # the resolver the phone is given
  internet: true            # out by the home's own connection (IPv4); or exit: nl-1
---
apiVersion: kith.dev/v1
kind: AccessLevel
metadata: { name: family }
spec: { networks: [10.1.0.0/24], services: ["*"], dns: 10.1.0.53, exit: nl-1 }
```

`networks` are ranges of the home (only inside what `--people-networks A,B` names on that node;
none named, none reached), `api: true` the node's API port, and `exit` an [Exit](workloads.md#a-pod-behind-a-vpn-exit)
that lists the level (`levels: [family]`), so the level's internet leaves by that VPN
provider's tunnel and by no other. A range in `networks` never does, a public one included: it is
reached by a route of the node's own to it, or not at all.

Then add the phone, from the one command or from the web UI's "Add a peer", which draws a QR
code to scan:

```sh
kith apply -f levels.yaml
kith peer add phone-1 --node n1 --level guest     # prints the configuration, once
```

kithd makes the phone's key and keeps only its public half: the private key is in that one
answer, never in the store, the history, the audit or kithd's log, so paste or scan it
before you lose it (`--replace` gives the same name a new key and ends the old
configuration). Whoever has the configuration is that peer, until you take it away:

```sh
kith delete RemotePeer phone-1
```

What bounds a peer is on the node that ends its tunnel, in the kernel's own table
(`inet kith-people`), judged on every packet both ways:

- It reaches **what its level names and nothing else**: the Services, the ranges, the
  resolver, the internet or the Exit. Not the mesh, not another peer, not the node's own ports
  (the API's only with `api`), not a Service of another level.
- Its address is its own: WireGuard drops a packet whose source is another's.
- **A level narrowed, or a peer deleted, holds within 5 seconds**, a connection it has open
  included: no rule lets a reply through on the strength of the connection alone.
- **While kithd starts again, no phone gets in.** On a node started with `--split`, when the process that
  serves the network ends or hangs (40 seconds without a word), every phone comes off the device, so one you
  deleted meanwhile is not left in. The WireGuard app still says it is connected, and nothing answers. A
  phone that sends everything through home has no internet at all until then, unless its tunnel is switched
  off. It works again by itself: within seconds of a crash, after about five minutes when kithd hangs, and
  later where it keeps failing.
- **One phone or level that is wrong costs only itself.** It is left out and the Node's status says why
  (`peopleNotes`); everybody else stays.
- **A node cut off from the cluster serves no phone.** When it has not had a quorum acknowledge
  it (as the leader), or it has not heard its leader and a majority of the nodes (as a follower),
  for 10 seconds, its phones' peers come off the device until it hears again, so a phone deleted
  on the rest of the cluster is cut there too. The levels stay in place; a node in a healthy
  cluster is unaffected. What is left: the 10 seconds themselves, and a follower that reaches a
  majority which cannot reach its leader stays current.
- Past the node, a peer is that node: a host or a NetworkPolicy sees the node's address.
- A peer holds 8 of the Service proxy's places and 2 of 16 API handshakes; keys kithd makes are
  rationed to 5 a minute.

Writing a level or a peer is a cluster-wide right, by kind: whoever may apply an AccessLevel
may widen any level, and put any peer on it. Give it as you would an admin's. What a level does
not hold (DNS over HTTPS around the filter, bandwidth, IPv6 to the internet, a copied
configuration until it is deleted) is in [SECURITY.md](../../SECURITY.md) ("A person's device").
`sh ci/vm.sh --test access` drives it with two phones in virtual machines: a Service reached, a
level narrowed and a peer removed with a connection open, and an Exit's level leaving by it.
### Store backups

A [voter backup](os.md#back-up-a-running-voter) contains Secrets and access
history. Over TLS, use a personal certificate and the admin signing key
even when signing is open. The signature covers the specific voter's name
and the public recipient key supplied on the command line. No Role alone
grants this read. Keep the recipient private key off the cluster.

## Signed writes: `spec.signing: required` and `open`

`spec.signing` on the Cluster is `open` (the default) or `required`. Under `open` a write the
admin did not sign is kept, as it always was: a `curl`, a `kubectl apply`, a registry push,
`kith node claim`, a restore. Under `required` every such write that changes a spec is
refused on every node, when it is applied: an `Apply`, a `Delete`, a rollback or an import
with no signature. A change of status is not one, and is kept, but for one that changes a
Node's certificate or raft id: that is refused too. A refused write changes
nothing and is audited. To make a change under `required`, sign it as a change with the
admin's key; or set `spec.signing: open` first, and back after.

**Turning it on.** Set the admin's key once with `kith admin key`, then `kith apply` the Cluster with
that `adminKey` and `signing: required`, on a node or with `--server`. A change of `spec.signing`, either
way, and of a key that is set is taken only signed with the key that is there, on an open cluster too:
`kith` asks for its passphrase, and for no other change to an open cluster (through a node that has not
caught up, and cannot say how the cluster is set, it asks too: an empty line sends the change unsigned).
With no key set, no passphrase or another one it says so, and nothing changes. A rollback of the Cluster
first says what it does to the key and to `signing`, as the node you call tells it. `kith admin key` on a cluster that has a key asks for the
new passphrase, then for the one until now.

What the cluster writes for itself is signed by the node's own key and held to what it comes
from: a Release's or a Source's renders, a fetched package, a rolling update's cordon, a
custom-kind controller's writes, cron's Jobs, the scheduler's Volumes. Each must have its
owner in the store and stay within the rights of whoever wrote that owner and within what its render may make (its own
namespace, nothing that is in no namespace, no Release, Source or KindDefinition from a Release
or a controller; a Source in `kith-system` alone may make what is in no namespace), so a taken
control node cannot write more than the owner could. A node never signs a change of access (a Role, a
RoleBinding, an Identity, a KindDefinition, the Cluster) nor one of the mesh or the network
policy (an AccessLevel, a RemotePeer, a NetworkPolicy, an Exit), so a Source that brings a KindDefinition
or a Release that renders a NetworkPolicy is refused under `required`: apply those yourself,
signed. Under `required` a Release step that renders a NetworkPolicy applies nothing, and the Release's status says so once. A worker node cannot sign, so the spec writes it
makes for itself (its Devices, Images and Backups) are refused under `required`, and so is a
Blob put through the API.

**When the owner is gone.** Deleting a Source or Release can leave an access rule in force.
With required signing, the leader leaves protected resources in place and logs each remaining
key once. Look for the message about an owner that is gone in the leader's log. Check the
resource and its bindings before deciding whether to keep it.

For example, if the log names `Role/shop`, run `kith get role/shop` and `kith get rolebinding`.
If the role is no longer needed, remove its unused bindings first. Run `kith delete role/shop`
through a control node's local socket, or from a laptop with `--server`, and give the admin passphrase when prompted.
The CLI signs the deletion. Check that `kith get role/shop` reports it missing. You can leave
`signing: required` in place throughout.

## What a node refuses, whatever the cluster says

Some of what the store tells a node to run is the node's own root (an `exec` unit, a root
container, a VM from a node path), so an admin's credential reaches every node. Its owner can
turn each off, there and nowhere else:

```sh
kithd --node-policy hardened              # none of it, and a GPU the only Device handed out
                                          # (also no NodeWorkloads: add host-users to run them)
kithd --node-policy hardened,node-network # the same, but containers that are no pod
kithd --node-policy no-exec-units,no-run  # everything but exec units and `kith run`
```

The words: `exec-units`; `root-containers` (off: no container is root without an id range of its
own, as a pod's on kith OS); `unconfined` (a `seccomp` that is unconfined or allows refused
calls back, which `userNamespaces` does, or a `cgroupDelegation`); `host-users` (containers with `host_users`, a
NodeWorkload's: the node's own users; off, no NodeWorkload runs); `node-network` (containers that are no pod, and virtual machines with `ports`); `vms`; `vm-paths` (a VM's kernel,
firmware or disks as node paths, or a hypervisor other than qemu; `vms` alone runs none of use); `passthrough`; `host-paths` (a Volume in `kith-system` at any path on the node);
`run` (`kith run`); `wipe` (the cluster erasing this node's key or setting duress codes);
`ca-copy` (on the node that holds the CA: [a sealed copy of its key](os.md#keep-a-copy-of-the-cas-key) for whoever the admin signs for);
`devices=gpu+input` (the Device classes a DeviceClaim hands out: `all`, or none after the `=`;
with classes named, only Devices the node listed itself); `low-ports=25+123` (the ports below 1024 a
pod may publish: none unless listed, none under `hardened`); `own-state` (below). `no-` before a word turns it off; they
are read left to right. On kith OS they go at the end of what the config partition says (` --
--node-policy hardened`); elsewhere `KITH_NODE_POLICY` does too.

**kithd's own state is given to no workload.** Its state directory holds the cluster's keys and every
Secret, so a `kith-system` Volume or a VM's kernel, firmware or disk that is that directory, is in it or
contains it (`/`, `/var/lib`, and `/run`, where its keys in memory are) is refused, by any name, and so is the disk
it is on. Whoever signed makes no difference; the unit's status says why. A Volume kithd makes there for a
workload is as it was.

**Before you update**, look at the paths of your `kith-system` Volumes and of your machines' files. An agent
that mounts `/`, `/var/lib` or `/run` (a monitor, a backup) does not start again after it: give it the
directories it needs, `/run/udev` and not `/run`. What runs goes on until it is started again, which may be weeks later.

- To keep a machine's kernel or firmware on a kith OS node, whose only disk this is, make a directory of your own in the state
  directory and name it where kithd is started: `--node-policy own-state=machines` gives
  `/var/lib/kith/machines` and nothing of kithd's. `own-state` alone gives everything there, the keys too.
- **An older kithd does not know this word.** Set it after the update and take it away before you go back: with it
  an older one does not start, and on kith OS it runs as `hardened`, also when the machine goes back by
  itself after an update that failed. kith has no command yet that changes this line on an installed node.
- Where the state is on ZFS or another file system that does not say which disk it is on, no machine is given a
  disk by its device: use a file, or a Volume.
- This is not a wall around a workload that is root on the node: an exec unit, `kith run` and a writable
  `/etc` reach the state another way. `hardened` is what refuses those.

`kithd --split` runs the part that reads the network without root: see [kithd as two processes](#kithd-as-two-processes).

A NodeWorkload (DaemonSet) gets a copy on each matching node whose policy allows its template.
Its containers keep the node's users, so the scheduler skips `hardened` nodes unless you turn
`host-users` back on. A container that creates user namespaces also needs `unconfined`.
A container given a Device, or a mount on a file system that cannot be id-mapped, keeps the
node's users too, whatever `host-users` says.

What a node refuses is not run there, and the Workload says why. The scheduler reads each Node's
`status.policy` (`kith get node/NAME -o yaml`): a Workload or Job asking for what a node refuses
goes to nodes that allow it, and waits, saying so, when none does. A node with no policy does
everything. A word kithd does not know ends its start (kith OS runs `hardened` instead).

Where `exec-units`, `vm-paths` and `run` are all off, kithd also cuts its bounding set at start
to the fourteen a root pod keeps (`KEPT` in `crates/kithd/src/policy.rs`): nothing it starts by
an exec can hold `SYS_MODULE`, `SYS_ADMIN`, `SYS_PTRACE` or any other capability outside them. A
container's own set is its spec's. Not covered: kithd's own threads, root tracing root's
processes or writing `/proc/sys` (`docs/adr-privilege.md`). What this is and is not a defence
against: [SECURITY.md](../../SECURITY.md).

### kithd as two processes

**This is experimental**: it has not run on a node that is in use yet. Try it on one you can do
without, and only with a version whose own test of it has passed: `sh ci/vm.sh --test privilege`, from the
source of the version you install, runs a node with the flag in a virtual machine.

**A node that has the flag already becomes two processes with this update.** Before, the flag gave kithd
one process that asked itself. Take it away before you update, unless you want what is described here. That
goes for a node with `--people` too, which was one process until now: there a level that names an `exit` has
no internet, and shares and backups stop.

`kithd --split` (or `KITH_SPLIT=true`) is off by default. With it kithd is two processes. The one
you start keeps root and does only what is on a typed list. It starts the other, which does all that
reads the network (the API, DNS, ingress, the store) as user 4100, with no capability, a system call
filter, and a view of the node's files that has the state directory and no other disk. Give the node's
policy above with it: `kithd --split --node-policy hardened`. A hole in the second process is then the
cluster's store and not root on the node. Without the policy it is one request from root, for the store
may ask for a container that is.

To try it on a node, start its kithd again with the flag. On kith OS it goes where `--node-policy`
does, and the machine starts again. **Turning the flag on or off restarts the node's containers** (on
kith OS with the machine, elsewhere with kithd, as at any start of it there); what they keep in Volumes
stays. The log says `two processes (--split): the serving part is confined`. What this
kithd cannot read, written for a newer one, is [not started again](cluster.md) until it can.

**To go back**, start kithd without the flag, or with `--split=false` after it. The files of the
state directory that were given to user 4100 are root's again; nothing else differs.

**Before you put an older kithd on the node**, take the flag away and start this one once without it.
An older one does not take the files back, one from before the flag refuses to start with it, and the
one just before this refuses `--split=false`.

**The kernel has to keep users from naming files that are not theirs**: `fs.protected_hardlinks` has to
be 1, and kithd does not split where it is not. kith OS and most distributions set it. Where it is 0:
`sysctl -w fs.protected_hardlinks=1`, and the same setting in a file of `/etc/sysctl.d` for the next start.

**A directory in the state directory that is a link does not work with it** (`volumes` on another disk,
say): kithd says which it is and does not start. Mount the other place there instead:
`mount --bind /mnt/big/volumes /var/lib/kith/volumes`, and a line in `/etc/fstab`.

**After a restore of the state directory by hand, or a time with an older kithd**, start kithd once without
the flag, and then with it. What root wrote there meanwhile stays root's else: the log says so of each file,
and the node does not serve.

**Keep no snapshot of `pki` made of hard links on the same disk** (`cp -al`, `rsync --link-dest`): the
first start with the flag makes a key that has a second name a file of its own, and a later one does not
take it, says so, and the node is not in the mesh. A copy that root made in its place is taken again.

A node started with `--split` does not do these yet:

| What | What you see |
|---|---|
| `--mdns`, joining with `--roaming`, an encrypted Volume, a key or a copy kept for another node's Volume, a VM's disk, a second disk | kithd does not split, and says which it was |
| the internet of a person's level by an `exit` | the Node's `peopleNotes` say so |
| exits, seats, a Workload's Identity, a Volume another node shares | the Workload says so |
| VMs | the Node says `vms: false` in `status.policy`, and they go to other nodes; one that fits nowhere says so in `status.unschedulable` |
| a Volume's files read or written by `kith`, `kith run`, netboot, encrypting a node that runs, adding a FIDO2 key | the command says so |
| giving a Volume to other nodes, keeping copies of one | the Volume's `status.reason` says so |
| backups of a Volume on the node | the Backup's `status.message` says so |
| git Sources, while the node leads the cluster | the Source is in `error`, and says so |
| the house's address, while the node leads the cluster | the log says so; no other node has it meanwhile |

Such a node takes updates of kith OS, with two differences. It keeps the update on its state partition until
it is written, so it needs that much room there (tens of megabytes). And **it takes none before it has a release
key**, where another node takes the key of the first release it sees: give it one with `--release-key`, or
build its image with one.

Where kithd does not split, or the second process does not start, it ends and says why. On kith OS
nothing else would start the machine's kithd. There a node that was never split goes on as one process,
with a warning in its log. One that was waits, says why at its console and tries again, for as long as it
takes: what is in the way may be what somebody who took the second process left there to have root on the
network again. Taking the flag out of the node's config is what makes it one process.

If the second process ends, the first starts another, and containers go on running through that. If the first
ends, so does the second, and what started kithd (systemd, or kith OS) starts both again: **on kith OS
containers go on through that too; on any other system they are started again**, as when kithd is started
again there without the flag. When the second process keeps failing, the first waits longer each time
before it starts another, up to 10 minutes, and says so. One that does not say for 5 minutes that it runs is
ended and started again the same way. On kith OS both are started again where the second one ends in the first
seconds after kithd started, and containers go on through that. **Both end, too, where the second one leaves work behind that takes more than
90 s**: a Volume of very many files being given to its user, or a very big image being unpacked. A Job that
finishes while the second process is away is not run again. A command that runs in a container (`kith exec`) ends with it.

An ext4 file system keeps a twentieth of itself back for root, and one process goes on writing the store
from it when a Volume has filled the disk. On kith OS that is the second process's too. Elsewhere give it
to its group, once: `tune2fs -g 4100 /dev/DISK`, or `resgid=4100` in the mount options.

The second process is still on the node's network: it reaches what listens on the machine's
loopback, and abstract `AF_UNIX` sockets. What is done and what is not is in
[docs/adr-privilege.md](../adr-privilege.md).
