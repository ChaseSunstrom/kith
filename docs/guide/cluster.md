# A cluster

## More than one node

```sh
kithd --listen 192.168.1.10:7443 --name alpha      # first start: makes the cluster's CA
kith node token                                    # on alpha: good once, for an hour
kithd --join 192.168.1.10:7443 --token TOKEN --name beta    # on the other machine
kith get node                                      # on either: alpha and beta, `ready at` their addresses
kith node status                                   # who leads the store, who votes
```

A node that holds the CA and listens on every address (`--listen 0.0.0.0:7443`, or a restart
with no `--listen`) must say where others reach it, `--advertise 192.168.1.10:7443`, or kithd
refuses to start. (A joining node says it by joining; on kith OS, one given an address by its
network says that one.) Identity is kept in `<state>/pki`, so after the first start no `--join`
or `--token` is needed.

Nodes talk TLS with certificates from the cluster's CA: that proves membership, not which
member. Without one, a caller may read the CA certificate and present a join token, nothing
else, and is cut off after 15 s. A token carries its secret, the CA's fingerprint, and the name
and key print of the node that made it: the joiner talks only to that node and names who
answered instead, if anyone else did. (A token from before makers were named still joins, with a
warning, through whichever node answers. A kithd from before cannot use a newer token, "not a
join token": update the joiner first.)

### The store, and who votes

- Every node keeps its own copy of the store (Raft, log in `<state>/raft`). A change made
  anywhere goes to the leader and is answered once more than half the voters have it on disk.
  Reads come from the node's own copy, which can be a moment behind.
- With automatic voter selection, three nodes give you three voters. If one fails, the other two elect a leader within seconds.
  With two nodes (or after one of three is deleted) one votes, since two would stop when either
  did; losing it stops changes until it is back. A node votes only once it has the store.
- Every node tells every other, every two seconds, whom it has heard from. One unheard for ten
  seconds is `unreachable` in `kith get node`, `ready` again when back. A voter unreachable for
  a minute hands its vote to a spare node when voter selection is automatic.
- **Required signing changes voter selection at store format 7.** Kith keeps the current
  voters until the admin signs an apply of the Cluster with the complete list of names
  in `spec.voters`, for example `voters: [alpha, beta, gamma]`. Use the names of your own
  control nodes. Keep the rest of the Cluster spec, including the admin key and
  `signing: required`. A list stored before the upgrade needs a fresh signed apply.
  An omitted or empty list keeps the current voters. Workers cannot vote.
  Sign the full list immediately after the upgrade and check the applied list on
  each control node. Until the format 7 mark, voter selection is still automatic.
  The latest signed Cluster change decides, even if you have several Clusters.
  While signing stays required, deleting the deciding Cluster or submitting conflicting
  lists together keeps the present voters. An approved change already in progress can
  finish first. **Deleting the only Cluster that requires signing ends that protection.**
  Voter selection becomes automatic again. Keep a Cluster with required signing and
  an admin key you control throughout the change.
- Check the voters with `kith node status`. Join a replacement first and wait for it
  to catch up. Apply the new list while the old voters still have a majority.
  Wait until the new list appears on the other nodes before removing the old node.
  A failed voter is no longer replaced automatically. With only one voter, changes
  stop whenever that node is down. If you lose a majority, bring enough of the
  original voters back to reach quorum before changing the list.
- **If the log says that a Raft message is refused**, the node it names is faulty or was
  taken, or this node's clock is far behind. The name is that of the certificate the
  message came with. Check the clocks first (`kith get node/NAME -o yaml` shows its
  `clock`). If they are right, switch that machine off and see that the others elect a leader.
  Where the line says that they cannot go on together, see that entry below first.
- **If a node says at its start that its stored Raft term is higher than others take**, look
  at the logs of the other voters. If they do not say it and go on without this node, delete
  its Node and join it again with an empty state. If they say it too, do not: a new node
  cannot join them, and one that is away for some minutes may not come back.
- **If a node says that its log begins after its store ends**, it stopped, by a power cut say, while it
  took over a snapshot, with a kithd of before the log was kept until that is saved. It does not
  start again, and what is missing is not on it. With a majority of the others up, delete its Node
  and join the machine again with an empty state. That takes the machine's volumes with it: save
  what is only there first. **Not on the node that holds the CA key**, usually the first one: the key
  would go with the state, and no node could join after that. Keep its state as it is. So too if it is the
  only control node, or if no majority is left: only a copy of the store from before helps then.
- **When the voters cannot go on together**: a leader is there and no change is ever taken, or
  none is elected, for minutes, with a majority of them on. The log of one voter then says that
  another node `names` an entry and that another `is committed here`. No restart helps. There are
  two causes:
  - *An old copy of the store was put back beside a newer one.* No machine was taken. With a
    majority of the voters on the old copy, give each other node an empty state and rejoin it,
    one at a time: step 5 of
    [Restoring a whole cluster](os.md#what-an-update-keeps-the-format-of-the-store).
  - *A machine that was taken led*, and told two voters different things. Raft trusts its leader
    and has no defence against that. Keep that machine off.

  In the second case reads still work: save what each remaining control node shows
  (`kith get KIND -o yaml`), as they may differ. Then:
  - where you can log in to the machines and saved each voter's `raft/` before, put it back on
    a majority of them ([Restoring a whole cluster](os.md#what-an-update-keeps-the-format-of-the-store));
  - **on kith OS there is no way to put a store back yet.** Set the machines up anew and
    apply the resources you saved. Their revisions and history are lost.
- **If the node that holds the CA key is lost**, usually the first one, the others run on while a
  majority of the voters is up, but no node can join and no node's certificate is renewed. What it means
  for a recovery is in the OS guide, under backups.
- **If the admin key is lost**, running workloads, status reports and the current
  voters can continue. Changes to access or voters need another trusted admin key
  or the original passphrase. A node certificate cannot replace it. Without either,
  recover from a trusted backup made while you still controlled an admin key.
  Follow the [store upgrade and recovery steps](os.md#what-an-update-keeps-the-format-of-the-store). A backup
  that requires the lost key cannot restore your ability to sign.
- **If a replica cannot verify a snapshot**, keep its state. Check the daemon log
  for the rejected access entry and retry from a member that still has the log.
  If every member has compacted the gap, verify a healthy source first. While
  there is still a majority, remove the affected node from the signed voter list,
  wait for the change to finish, then remove its Node. Join a replacement using
  a fresh token and empty state, let it catch up and sign the new voter list.
- `kith delete node/NAME` removes a member. From the next request its certificate is refused
  (`401`, on the API and between nodes) and it leaves the mesh; nothing restarts. To have it
  back, join it again with a new token (the old certificate stays refused). What it already
  copied it keeps: see SECURITY.md.
- A node that was away while another joined takes the store from the newcomer once a voter it
  knew vouches for it. Reaching none, it asks every five seconds and catches up; only if every
  voter it knew was replaced must it be joined again.
- Tested: `sh ci/vm.sh --test chaos` runs three kith OS VMs with a writer through each, unplugs
  each node's network in turn, resets each mid-write, then resets all three at once. The other
  two always keep taking writes, a cut-off node acknowledges none, and every acknowledged write
  ends up on all three. It does not show lying disks, torn writes, a lossy network or real
  hardware.

### When a voter returns

**A returning machine can still act on old rights until it catches up.**
With required signing, a control node compares access records and Node identities
with its other voters after restart or a long loss of contact. This check gives
a warning. Requests, replication, snapshot installation, leader work and worker
views continue. Two healthy voters can still serve while the third is under repair.

Check `kith get node` or the Node list in the web UI. A machine that
reports `status.accessUnconfirmed: true` is still checking access or has
found a difference. This is the machine's own report. A disconnected
machine may leave a stale report, and older versions omit it. Neither
a missing warning nor a cleared one proves agreement.

Run `kith node status` on the returning host. A message saying **not current**
names any voter that has yet to answer or explains what differed. The daemon
also logs the warning. A laptop asking for signing status gets `current: false`
while confirmation is pending. A brief delay can mean another voter is still
applying the log. A voter serves at most two comparisons at a time, one
per requesting control node. Two busy callers can delay everyone else.
The caller waits up to three seconds. If the server is still sending
the comparison after ten seconds, it closes that connection to free the
place. The check retries automatically. Older voters can lack the
comparison route. Update one voter at a time.

Keep `continuity.json` with the matching state during a restore. If that
file is missing or damaged, the node loses its record of earlier peer keys.
It must rely on the voter list in its local store. In a two-voter cluster
only one other machine confirms that list, so a compromised peer could
confirm a false record. Check it against trusted independent records.
The first copy of a store still needs a trusted source.

If a warning persists, compare live Nodes and access rules with independent
records on a trusted machine. Check names, certificates, trust settings and
the signed voter list. Keep a suspect machine isolated until you can account
for the difference. Restore contact with a voter under repair. If a voter is
gone for good, use the normal signed change to the complete voter list.

If a voter rejoins with a different key, check the replacement's identity
independently. **Sign the complete voter list again** after the replacement
has joined, even if the names stayed the same. The returning voter still
compares with the other machines whose keys it remembers.

If every previous voter key changed, that machine has no independent
confirmation left. Check the new membership and access rules against trusted
records. With a healthy trusted majority, follow the node replacement steps
above to rejoin the affected machine from that majority. If you cannot
establish a trusted majority, recover from a trusted whole-cluster backup
as described in the [OS guide](os.md).

After changing existing access rules or deleting an access resource or Node,
`kith` asks the daemon to check the result on the machines it knows.
**Write succeeded** means the change already committed. If the report names a
machine, check that machine independently before relying on a withdrawal.
Repeating the write cannot establish what a disconnected machine has seen.
A compromised daemon can omit a machine or give a false account of the replies.

### Where work runs

- The leader places each Workload replica on a node with room (`resources`), matching its
  `placement`, not cordoned or tainted, spread out. `kith get workload/NAME -o yaml` shows
  `nodes`, or why one is `unschedulable`; `kith logs` finds a replica wherever it is. A Job runs
  on one node. A new node gets nothing until the leader has heard from it.
- A `NodeWorkload` runs one copy on each node whose labels match `selector` (empty: all), except
  cordoned, `NoExecute`-tainted and lost ones. To label a node: `kith get node/NAME -o yaml`,
  add `metadata.labels`, `kith apply`; copies follow the match. `-o yaml` says which copy number
  runs where, `kith get` shows ready over nodes, and `kith logs nodeworkload/NAME --replica N`
  reads one. With no cluster: one copy if the selector is empty, else none.
- `placement`, a `selector` and an UpdatePlan also see `kith.dev/gpu` (`nvidia`, `amd` or `intel`),
  from the GPUs the node found, without a label on the Node. With cards of several makers it is the
  first of those three, and each has its own, as `kith.dev/gpu-amd: "true"`. A label you put on the
  Node under the same name wins.
- A replica stays put. After its node is unreachable for five minutes (`--lost-after SECONDS`)
  it is started elsewhere and stays there; a Job starts over. A restarted node runs nothing
  until it has caught up with the store, so not while there is no leader, unless its Node says
  `alone: run` ([a node away from its cluster](#a-node-away-from-its-cluster)).

### The mesh

`--mesh` (or `--mesh 51820`, the UDP port) joins the cluster's WireGuard mesh. kithd makes
`kith0` (`--mesh-interface NAME`) itself, with no `wg` or `ip`; it needs the kernel's WireGuard
and CAP_NET_ADMIN, and runs without a mesh, saying so, if they are missing.
It can reuse an existing WireGuard interface with no key or with a key from
`mesh.key` or `mesh.next` in this node’s state directory. It refuses any other
key or interface type. It removes the mesh interface at normal shutdown. The mesh adds 0.08–0.15 ms to a veth round trip of 0.03 ms (`sh ci/mesh_rtt.sh`;
the plan allowed 0.3 ms).

- Without `--mesh` (kith OS's default) a Service still answers the pods of the node it is on:
  kithd puts the Service's address on the loopback, and its status says the address and
  backends as ever. Other nodes' replicas are out of reach, as no mesh carries them.
- A cluster turns the mesh on for kith OS nodes with no reinstall: `spec.mesh: { enabled: true }`
  (`port:` is the UDP port, 51820 without) on its `Cluster`. Every node started without `--mesh`,
  the members already running included, brings `kith0` up within seconds, and takes it down
  again, and goes back to loopback Services, when the switch is removed or set to `false`.
  Nothing restarts. A node started with `--mesh` keeps it whatever the Cluster says. Off is the
  default. At install, `mesh: true` in the answers starts a node with it on.
- Each node gets a stable IPv6 address derived from the CA and its name; `kith get node/NAME -o
  yaml` shows it and the public key (`mesh`), `kith node status` the peers and their last
  handshakes. The private key stays in `<state>/pki`.
- Raft and the node API ride the mesh for LAN-joined nodes too. A node with `--mesh` listens on
  every address (`[::]:7443`, when `bindv6only` is 0 and `--listen` is not given), says so
  (`status.mesh.api`), and once the leader has a handshake with it from the last three minutes
  the leader records its address as the mesh one (derived from the CA and the name, never the
  node's own claim). The current LAN address moves to `status.lan`. A new lease on
  the same card or an explicit `--advertise` updates that field. The tunnel endpoint
  and ingress DNS still read it. It only answers IPv4, loopback and its own mesh
  address on that socket, not another IPv6 address of the machine. A node left out of this (no
  `--mesh`, or listening on one address) stays at its LAN address, and so does a worker; a node
  with no mesh key does not hold the others back, but the leader stays on the LAN while a control
  node has none.
- A blob transfer tries the mesh address first. If the connection fails, it can
  reach the same holder at the LAN address the leader kept. An encrypted node
  also saves both contacts for its next boot, when its tunnel may still be down.
  A roaming node has no LAN fallback.
- The move is reversible: when a moved node stops saying it serves the API on the mesh (it
  restarted without `--mesh`, or with a `--listen` of its own), or the leader's handshake with it
  is more than six minutes old (or missing, once the leader has been looking for six minutes),
  the leader puts the LAN address back in `status.address` and drops `status.lan`. It is
  moved again only on a fresh handshake.
- A peer silent for three minutes is reached through a node with the `edge` role until it
  answers again. The edge machine must forward (`net.ipv6.conf.all.forwarding=1`; kithd warns
  but leaves it alone) and sees what it passes on.

**A laptop** is a node that comes and goes:

```sh
kithd --join HOME:7443 --token "$(…)" --mesh --roaming
```

If the join fails, kithd removes the WireGuard interface it created for that attempt.
An existing interface stays in place. If its key differs from the key in this node's
state, kithd refuses the join before changing the interface. Keep the state directory
for a retry so the node uses the same key.

The cluster then reaches it at its mesh address, through the tunnel it opens from wherever it is
(`spec.roaming: true` on its Node). A roaming node never votes, and what it runs stays its own
however long it is away: nothing moves after `--lost-after`, and nothing new is placed until it
is back. For one gone for good, `kith delete node/NAME`. It must reach at least one node
directly (a public address, or UDP 51820 forwarded at home). Two nodes both behind NAT call
each other where an edge node saw them, which opens a direct path through most home routers;
behind a NAT that gives a new port for each address it sends to, they meet through an edge
node instead. To forbid that:

```yaml
spec:
  roaming: true
  mesh: { relay: never }   # straight to the other node, or not at all
```

`kith node status` says of each peer `direct`, `through an edge node` or `unreachable`. Tunnels
are WireGuard between the nodes' own keys, and kithd's traffic inside them is TLS as well.

**Rotating a node's key.** Do it when the key file may have been read (a disk or backup that left
the building, a node taken apart), or on whatever schedule you keep for keys. Nothing does it for
you, and nothing about it is timed. Name the rotation on the node's Node, and apply it:

```yaml
apiVersion: kith.dev/v1
kind: Node
metadata: { name: n1 }
spec:
  mesh: { rotate: 2026-q4 }   # any name, up to 64 characters, that this node has not rotated under
```

The node makes a new key, which it keeps in memory until it takes the old one's place (`mesh.next`
beside the old one has its public half alone), and says that half (`status.mesh.next`). Each peer it
reaches adds that key as a standby peer, with no addresses until it has shaken hands on it, and says so
(`status.mesh.takes`). When every one has, the node switches its interface to the new key; when every one has shaken hands on it,
the new key replaces `mesh.key` and the node says `status.mesh.rotated`. Until then the old key
is the node's: the file is not touched. If either wait passes two minutes (a peer down, or
withholding its word) the node goes back to the old key and says `status.mesh.failed`; nothing is
lost, and the same name is not tried again, so rotate under a new name to try again. Details to
know:

- One node rotates at a time in a cluster, and only with a peer reached; a node with none is
  refused (it would have nothing to prove the new key with). A node waits while another's rotation
  is under way (it says a `next`), two minutes at most. Two rotations named in the same apply do not
  both switch: the one named first goes on, and the other takes its new key away and waits for it,
  then starts again under its own name. On the first passes after a kithd start, a rotation waits
  for its peers' handshakes for two minutes before it is given up.
- Every peer that is reached has to take the new key. One on an older kithd, which does not, makes
  the rotation revert after two minutes: update the cluster's kithd first. A peer that says a
  `next` and never finishes holds the others back for two minutes, no longer.
- A peer that is off during a rotation (a roaming laptop asleep, a node down) keeps the old public
  key for the rotated node until it is back and has read the store, which then names the new one.
  If it cannot reach the cluster once it is back (every way in went with the old key), join it
  again (`kithd --join`), as for any node that was away too long.
- A peer's standby for the new key lives 120 seconds from when the node first says it. A slow
  first phase (a peer that takes long to answer) can pass that and make the rotation revert; it
  fails safe, on the old key, and you rotate again under a new name.
- The outcome is kept in `mesh.rotated`, beside `mesh.key`, so a node that starts again does not
  repeat a rotation it finished or gave up. A crash between that record and the key switch leaves the
  old key, which counts as given up. One exception: a rotation given up because no peer was reached
  is not kept, so a restart tries it again.
- Traffic between the node and its peers pauses from the switch until their next handshake, up to
  half a minute. If a peer has not shaken hands 45 seconds after the switch, the node sets the key once
  more, and its traffic to the other peers pauses a second time, for a moment. Rotate a node when that is
  fine; the others are not touched.
- After a crash between switching the interface and committing the key,
  kithd recognizes the pending key in `mesh.next` and restores the key in
  `mesh.key`. If the Node still requests a rotation it has yet to acknowledge,
  it tries again. Take the name off once it says `rotated`.
  If the kithd you start after such a crash is an older one, it does not know that key, says that
  `kith0` "has a different key", and the node has no mesh: `ip link del kith0`, and start kithd
  again. (A restart of the machine does the same.)
- It changes the node's key only. The cluster's CA and certificates stay, so `kith node` access
  and kithd's TLS are unchanged; there is no pre-shared key.

### Workers

A node is a control node unless made a worker, which is trusted with less. The token's maker
decides, not the joining machine:

```sh
kith node token --worker             # on alpha: the node this token lets in is a worker
kith node token --worker --ingress   # a worker that serves ingress: it is sent the hosts' certificates too
```

```yaml
apiVersion: kith.dev/v1
kind: Node
metadata: { name: gamma }
spec: { trust: worker }         # or `control`, which is what a Node without it is
```

| A worker | |
|---|---|
| votes | never, and no Raft message from it is taken. A voter made a worker hands its vote on within seconds; to cut one off at once, delete its Node. Fewer than three control nodes: one votes |
| writes | only what it says of itself: its units' state, its Node's `os`, `mesh`, `serves`, `thumbprint` and `alone`, its Devices and Seats, its Volumes' backups and images. Anything else is refused and audited under its name (`kith audit`) |
| answers | no person: point `kith`, a kubeconfig, `curl` and the web UI at a control node (`this node is a worker and answers no one by their rights: ask a control node (ADDRESS)`). `kith logs`, `kith volume put`/`get`, `kith node passphrase`, a restore and `kith run` asked of a worker for another node are refused (`node NAME is a worker: its word for who asked is not taken: ask a control node`); asked of a control node they reach the worker as usual |
| holds | no copy of the store, only a view (below); no blob it is not using; no encrypted Volume's key. Its replica of a Volume takes over only when no control node has one |
| does not yet | order ACME certificates, or write `DNSRecord`/`DNSBlockList` status (it answers DNS; control nodes report) |

To keep something off workers:

```yaml
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: signer }
spec:
  placement: { require: { kith.dev/trust: control } }   # `worker` is the other value
  template:
    containers:
      - name: signer
        image: registry.example.org/signer:1
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: signing-key }
spec:
  trust: control                # given to units on control nodes only
  data: { key: the-key-as-text }
```

Every node has the label `kith.dev/trust` from its `spec.trust`, for placement and
`NodeWorkload` selectors. Anything naming a `trust: control` Secret is placed on control nodes
only (`missing required labels` if none fits), and a worker hands such a Secret to nothing
(`Secret/NAMESPACE/NAME is for control nodes (trust: control), and this node is a worker`). That
covers `env`, `envFrom` and files, not what kithd reads itself (a Backup's S3 Secret, a `tls-`
Secret, the ACME account). `kith apply`, `delete` and `rollback` refuse to make the CA's node a
worker or leave only workers; a Release, a Source, a controller or two changes at once through
two nodes are not checked, and making a node control again repairs it.

**A worker's view** is what every node needs (Nodes, Namespaces, templates, Services,
NetworkPolicies, Volumes, Devices, DNS) plus only the Secrets and ConfigMaps its own units name,
kept in `view.json` and dropped when they leave (on a worker, `kith get secret/other` for a unit
elsewhere is `not found`, and `kith node status` says which change its view is at and who sent
it). With no control node in reach a worker keeps running from its view, starts nothing new, and
follows another control node when its own is gone (`sh ci/vm.sh --test worker`). A node made a
worker erases its store once its first view is written; to make it control again, delete its
Node and rejoin.

**An ingress worker** (the node the internet reaches) also gets every exposed host's `tls-`
Secret and the ACME account's thumbprint (`kith-system/acme`), never its key. It needs a
`--ingress` token. Control nodes started with `--acme` order its certificates once its view
holds the thumbprint (or after ten minutes, retrying such hosts in fifteen minutes), and it
answers the challenges on port 80:

```sh
kithd --acme ...                         # on each control node
kith node token --worker --ingress       # on a control node
kithd --join ADDRESS --token TOKEN --ingress --mesh   # on the edge machine
```

If it is taken, it has every exposed host's key: delete its Node and each `tls-` Secret, and new
keys are ordered (SECURITY.md, "A node that is taken"; design in `docs/adr-workers.md`). To move
it: join the new one, point DNS at it, delete the old Node.

**Mixed versions.** Set `trust` only once every node knows it: an older kithd cannot read a Node
or Secret with it, and an older control node writes whatever a worker sends (update every
control node before an ingress worker joins). A worker that meets only pre-view control nodes
says `this control node is older than workers: update it` and takes the whole store; one that
served ingress before views keeps getting the store, with a warning, until rejoined or given
`ingress: true`.

A Workload, Job or NodeWorkload that uses a field a node's kithd does not know (written for a newer
one, or the node was taken back to its earlier version) goes on running there as it was started, and
each of its units says which field it is. That node starts and changes nothing of it until it is
updated: a replica that ends there after a kithd restart stays down. On kith OS such units also run on
over a restart of kithd, unless its node policy (`--node-policy`) now refuses something it allowed
before: kithd cannot tell whether they use it, and stops them. Elsewhere a restart of kithd stops
every unit, and these are not started again until the node can read them. The status of each says
which it is before you restart, and why afterwards.

### Services across nodes

A `Service` has one mesh address on every node (`kith get service/NAME -o yaml` shows it and its
ready replicas) and the name `<service>.<namespace>.kith`. A TCP connection to it goes to each
ready replica in turn, wherever it runs: kithd relays it, over the mesh if needed, to the
replica's port on `127.0.0.1` (or `::1`). TCP only; a named `targetPort` is a container port of
that name. A kithd restart drops the connections through it.

When a node becomes `unreachable`, Services skip its replicas for new connections. DNS also
leaves them out of headless Service answers and individual replica records. They return when
the node reports ready again. Cached DNS answers can last until their TTL expires. The Workload
can still count those replicas as ready until the scheduler moves them after `--lost-after`.

A Service also has an IPv4 address, `status.addressV4`, for a client with no IPv6: the leader gives
it the first free address of the Service range (`--service-range ADDRESS/BITS` or
`KITH_SERVICE_RANGE`, default `100.87.0.0/16`; give every node the same one), and the Service's name
answers it as an A record beside the AAAA. kithd holds it on the loopback as a /32 and relays a
connection to it as it does one to the mesh address. On a node with `--ingress`, ports 80 and 443
of that address are the ingress's (as those of the mesh address are): a connection to them is
relayed to the Service from a mesh peer, a pod, or a client on the node's own loopback or a Service
address, and from a person of the people's ranges where the node serves people (as on the other
ports); a connection from any other address is closed. A pod reaches those addresses on both
families, as it reaches the others. The range is
refused if it overlaps the pod range, the people ranges or a network a link of the node holds (a
default that overlaps is dropped with a warning: that node serves no IPv4 for Services and answers
no A record, the others do). The default `100.87.0.0/16` is inside `100.64.0.0/10`, the shared
(CGNAT) range Tailscale gives its addresses from: that check sees only the addresses the node holds
when kithd starts, so a Tailscale or a link that comes up later, or on another node, is not
caught. Where such a network is in use, name another range on every node. The next Service gets
the free address after the highest in use, wrapping at the range's end: the address of a deleted
Service is free again at once only if it was the highest, and otherwise after the allocation wraps.
A pod reaches a Service only at its address and a port kithd listens on there (a TCP listener of
the host on a Service's address at any other port is not open to pods, nor is a Service's port that
a host listener on every address already holds: kithd cannot listen there).

A Service with `headless: true` (`clusterIP: None` in Kubernetes) has no address of its own: its
name answers the addresses of its ready replicas, and it cannot be `expose`d. Each ready replica
is also named `NAME-N.SERVICE.NAMESPACE.svc.cluster.local` (a StatefulSet's pod names) under every
Service that selects its Workload. With no ready replica the name still exists: it answers NODATA
(no records), not NXDOMAIN. A Service's name exists exactly, so a wildcard `DNSRecord` no longer
answers it (it answers NODATA for a type the Service has no address for).

Service and Namespace names must each fit in one DNS label. The longest replica name
of a Workload (`NAME-N`) must fit in 63 characters. These rules also apply to new or
changed resources from Releases, Sources and custom controllers. If a template breaks
a rule, the owner reports the error in its status. Correct the template before retrying.
Existing resources remain readable after an upgrade.

- Relaying runs on up to four threads of its own and DNS on one more, so a busy Service holds up
  neither the API nor lookups.
- A node relays 4096 connections at a time (1024 per peer node) and closes one silent for an
  hour. A node at its limit refuses, and the asker tries the next replica (past 64 refusals from
  one node it hangs up, closing a client that had spoken).
- Nodes reuse up to 16 idle connections between them for 30 seconds, but each client's
  connection is still asked for and checked against NetworkPolicy. If the far node gives no
  answer in three seconds, a client that had already spoken is closed rather than replayed to a
  second replica.
- On kith OS (kithd as root), a container's connection to a Service with a replica on the same
  node skips kithd: a cgroup program rewrites the address in the kernel. Only for Services no
  NetworkPolicy covers and IPv6 replicas; such connections are outside the 4096, never
  idle-closed, and keep the client's address. If the kernel refuses the program, kithd says so
  once and relays everything.

A `NetworkPolicy` decides who may connect to the Workloads it selects through a Service: the
first ingress rule that fits wins, none means refused. A published port (`publish`) is held to
them too, for its LAN clients, whose addresses are IPv4. A LAN client names no node, so a deny
by `node` keeps every such client out (the status says `partial` for it). A `cidr` must be an address and a length
within its family (`10.0.0.0/8`, `fd00::/8`; not IPv4 written as IPv6), or the policy is refused
when it is submitted. On ingress a Service's caller comes from a mesh (IPv6) address, which no
IPv4 `cidr` matches: a deny of one keeps those callers out, and the status says `partial` for it.
One already stored
(a log replays what an older version took) whose `cidr` cannot be read fails closed: in a deny
it keeps everything out, in an allow it lets nothing in, and the status says `partial`. A deny
of a `node` on a node with no cluster has no node address to keep out and is left out. Its
egress rules, which decide where a pod may connect, are below.

- **Egress (kith OS as root; pod Workloads and Jobs only):** a `NetworkPolicy`'s egress rules
  hold the pods of the Workloads and Jobs it selects, an exit's pod included. A pod reaches only
  what a rule allows, its DNS included, so a policy that holds a pod names the resolver it
  needs; answers to a connection that came in still pass. kithd writes the rules again when a
  policy changes. Each pod is matched per pod link: its rules are the chain `e-kpN` (`e-kpxN`
  for an exit's pod), and its source address is checked apart, so a packet from another
  address on its link is dropped. Exec and VM Workloads are not held, and nothing is written
  when kithd is not root. Peers are a `node` or a `cidr`; peers by `namespace` or `selector`
  cannot be told apart yet (an allow rule fits nobody, a deny rule everybody), and the status
  says `partial` and why until every rule is written on the node, then `enforced`. Where kithd is not
root, or the policy selects an exec or VM Workload or Job (not held), it stays `partial`. Not tested:
  a policy changing under a running pod; access returning after the policy is deleted.

### Scale to zero: a Service that lets its Workload sleep

A Service may opt in with `spec.scaleToZero: { idle: 15m, start: 60s }` (both durations like
`90s` or `30m`; `idle` from `30s` to `30d`, `start` at most `10m`; unset means off). Its Workload then sleeps after no
connection to the Service for `idle`: no replica runs, `status.asleep` is `true`, and
`spec.replicas` stays as it is (sleep is state, not a spec edit, so `kith apply` of the same file
changes nothing). The first connection to a sleeping Service is held by the kithd it reached
while a replica starts, up to `start`, then passed on as any other; at the deadline, or when 256
connections to that Service already wait, the connection is closed after one line saying why. A
client that hangs up while it waits gives up its place and its wake. Only a client the Workload's
NetworkPolicies let in counts as a connection or wakes anything; a refused one is closed at once.

- **TCP only.** Only a TCP connection to the Service's address wakes it. A datagram wakes
  nothing, so a Service with a `udp` port is refused when applied, and so is a headless one (no
  address a connection could reach). A Workload with no Service, or with any Service that has no
  `scaleToZero`, never sleeps; a sleeping one whose Service loses `scaleToZero` is woken.
- **How idle is counted.** Each node says in its own Node's status which Services it met a
  connection to (`seen`, now while one is open) and which it holds one for (`wake`); the node
  that leads the store reads them. The idle time is therefore right to within about ten seconds
  (the sleep comes `idle` plus ten seconds after the last connection), and the nodes' clocks are
  taken to agree to within a minute (a word dated further ahead than that is ignored, one older
  than a minute and a half is stale). A node that is down stops saying, so its old word does not
  keep a Workload awake.
- **Who can say it.** A node can only keep awake or wake the Services whose Workloads its
  NetworkPolicies let it connect to, those it serves or relays for (a Workload with no policy lets
  every node in). Its word about any other Service is not read. `status.asleep` is the leader's
  alone: a worker's report cannot set, clear or flip it.
- **Kernel path.** A Service that may sleep is passed by kithd, not by the kernel's connect
  hook (the kernel would not count the connection), so it does not have the same-node fast path.
- A Workload that was never seen idle is counted from when the leader first saw it awake, so a
  new Workload does not sleep at once.
- **Rolling update.** Every node applies the same rule to each report that keeps `asleep` (and the
  scheduler's `nodes` and `unschedulable`), so during an OS update use scale to zero only once every
  node runs a kithd that knows this rule: a kithd that does not keep `asleep` would store another
  status for the same entry.

### Rolling updates

For a new Workload revision, nodes replace serving replicas one at a time, starting with the
lowest replica number still on the old revision. A node waits for the others to report their
assigned replicas ready. An unreachable node holds up the update until it recovers or the
scheduler moves its replicas. A replica already down can be replaced immediately.

The replacement starts beside the old replica (its own pod and address, a second copy of the storage limit) and the
old one stops only once the replacement is ready and has been for 3 seconds, the time a Service
on another node is given to move to the new address. So a `replicas: 1` Workload behind a Service
is never without a ready replica.

- **Stopped first.** A replica that holds one of something stops first, as an update did before:
  a volume, a `scratch` mount, a device or seat, the node's own network (a unit that is not in a
  pod, or a kithd that is not root), or CPU and memory the node has no room for twice. The unit's
  `message` in the status says which (`rolling update: replica 0 is stopped first: it mounts a
  volume`). A ConfigMap's files are shared by both copies and not counted: what is written is
  what the new one wants.
- **A replacement that does not come up.** The old replica goes on answering. After 30 seconds
  (plus the `startSeconds` of its liveness probes) the status says what the replacement lacks,
  with its own message, e.g. `replica 0's replacement is not ready after 41 s (web: pulling
  nginx:2: no route to host); the old one still answers`. Change the Workload again to replace
  the replacement; the old replica is let go only once one answers.
- **A kithd restarted in the middle.** Both copies are taken back. The one that runs as the
  Workload says now is the new one (where neither does, the one that started later); the other
  is kept, its network and Service rules with it, until the new one answers, so a restart never
  leaves a replica with nothing running. A replica found running as an older definition, with
  nothing else of it running, is replaced the same way: the new copy starts beside it. A third
  change within that stretch does not tell the copies apart: the older one is kept either way.
- **Where it is said.** With one node, in the Workload's `notes`; with several, in the `message`
  of the replica's units, as each node says only its own.

### Ingress: a host of its own, with a certificate

With `--ingress` (and `--mesh`; for nodes with a public address) a node serves HTTPS on 443 for
every Service with `expose`, by host, passing the connection to the Service's first TCP port;
port 80 redirects. The ports need CAP_NET_BIND_SERVICE. Where another process has one of them, the
node's `status.serves.waiting` (and `kith get node`) says so, and the ingress takes them within half
a minute of their being free, with no restart; certificates are made and renewed meanwhile.

- **Certificates** live in the Secret `tls-<host>` beside the Service (`tls.crt`, `tls.key`,
  PEM): apply your own, or start with `--acme` (`--acme URL` for another directory; the flag
  accepts its terms) to get and renew one from Let's Encrypt. Point the host's DNS at the
  ingress nodes first, and give `--acme` to every control node that may lead (the leader orders
  for ingress workers; under `spec.signing: required` a control node that does not lead orders only once the admin has set `spec.ingress: true` on its Node). `kith get service/NAME -o yaml` shows `tls`; a failure is retried an
  hour later, for either issuer, and the same failure is not written to the status twice. Keys, and the ACME account's (`Secret/kith-system/acme-account`), are Secrets in
  the store.
- **Who renews a certificate.** If you or a Workload supply the Secret, renew it
  yourself. ACME leaves it in place even when its certificate expires. To let ACME
  take over, first check the exposed host and its DNS, then remove the old Secret
  when you can tolerate a gap in service. The next order can create it again.
  Kith records the revision it issued in `kith.dev/tls-issued-revision`. An edit
  gives the Secret a new revision, so an order already in progress cannot replace
  your edit. Older certificates use the issuer and time recorded on the Service.
  On an older Secret without a revision marker, a second or later revision
  written in the same second as the recorded issue could be a renewal or
  your own edit. Kith keeps serving it and waits for your decision.
  `kith get service` shows “TLS owner unknown”, the expiry date and the
  complete `kith renew-tls` command for that certificate. The Service records
  one event when it finds the uncertainty and a second when fewer than 30 days
  remain. Read both in `status.tls.events` with `kith get service/NAME -o yaml`.
  Check who owns the certificate. To keep managing it yourself, replace it
  before it expires. To let ACME renew it, run the displayed command once.
  It checks the namespace, Service, Secret revision and certificate, and
  changes only the renewal annotation. You need permission to read and apply
  the Secret. The current certificate stays in place until renewal succeeds.
- **A name only the LAN knows:** `expose.issuer: cluster` (the default is `acme`) has a CA of
  the cluster's own sign the host's certificate, with no authority asked: the node that holds
  the CA key makes it for 30 days, keeps it in `tls-<host>`, says `tls.source: cluster` in the
  Service's status, and makes a new one in the last third of its life. The signer is a LAN CA,
  apart from the cluster's root: its own key (which never leaves that node) and a certificate
  with X.509 name constraints for the cluster's LAN domains, `home.arpa`, `lan`, `internal` and
  `local` unless a Cluster's `spec.lanDomains` names others. Those must be domains you own: a
  single label outside the four (`com`) and a public suffix from a short list (`co.uk`, `com.au`
  and ten more) are refused, because a CA a phone trusts would sign for a whole public domain. The
  list is partial: a multi-label public suffix it does not have, such as `ac.kr`, is not detected,
  so never name one. `kith ca export [FILE]`, run on the
  CA's node, writes that certificate (never a key) for a phone or laptop to trust once; a device
  that trusts it takes nothing outside those domains from it. Change the domains and the CA's
  certificate is made again (another serial, the same key): on each device remove the old
  certificate, which keeps vouching for the old domains, and import the new. A host outside them, under
  `cluster.local` or `kith`, a single label, a wildcard or an address is refused when applied
  (the domains are checked too once a Cluster names them) and again when signed, and a
  Namespace's `spec.hosts` still keeps the hosts it names. The workloads' `ca.crt` and the mesh
  do not trust the LAN CA. There is no revocation: the short life is it. Changing `issuer` from
  `cluster` to `acme` orders the authority's certificate at once, since the LAN CA's is not the
  authority's; the LAN CA's certificate stays in use until that order succeeds, and a failure is
  said in the status as usual.
- **Bytes as they are:** TLS ends at the ingress and nothing is added; NetworkPolicy sees the
  ingress node. `expose.proxyProtocol: true` sends a PROXY v1 line (`PROXY TCP4 <client>
  <ingress> <client port> <ingress port>`) first; clients inside the mesh send none, so the
  backend must take both.
- **Who has a host:** `expose.host` must be a name a CA issues for (no IP, no `_`, no label
  starting or ending in `-`). Two Services with one host: the one made first has it, and the
  other says `expose: refused`. Edits and trimmed history do not change the order; a Service
  that is deleted gives its host up. (Older clusters keep this once [the store is in format
  2](os.md#what-an-update-keeps-the-format-of-the-store).) A Namespace with `spec: { hosts:
  ['*.example.org', example.org] }` (YAML wants the `*` quoted) keeps those hosts for its own
  Services and exposes no others.
- **Limits:** 1024 connections per port, 64 per source (IPv4 address or IPv6 /64). Idle 5
  minutes on 443 or 30 seconds on 80, closed.

A host whose `expose` has `paths` or `headers` is served as HTTP/1.1:

```yaml
apiVersion: kith.dev/v1
kind: Service
metadata: { name: web }
spec:
  selector: { app: web }
  ports: [{ port: 80 }]
  expose:
    host: shop.example.org
    via: edge
    paths:
      - { path: /, service: web, port: 80 }
      - { path: /api, service: api, port: 8080 }
      - { path: /healthz, exact: true, service: api, port: 9100 }
    headers: { X-Env: prod }
```

The longest fitting path wins (`/api` fits `/api/x`, not `/apiary`; `exact` only itself),
unmatched is 404, and an absent Service or closed port is 502; paths are not decoded or
rewritten. kith sets `Host`, `X-Forwarded-For`, `-Proto`, `-Host` and the Service's `headers`,
and drops what a client claims about its origin (`Forwarded`, other `X-Forwarded-*`,
`X-Real-IP`, headers with `_`). Ambiguous framing gets 400; a head is at most 100 headers, ~64
KiB, 30 seconds. WebSocket is the only upgrade; no HTTP/2, and no `proxyProtocol`.

### A link to one Service, for a while

To show somebody what runs in the cluster, make a link that opens one Service, through a node of
yours that serves ingress at a public address:

```sh
kith share web --host '*.share.example.org' --for 4h
# https://3f0c9a51d2.share.example.org/?kith-share=…
```

- **Before the first one:** a DNS record `*.share.example.org` that names that node, its ports 80 and
  443 open, and an ACME authority set up, as for any exposed host. `--host demo.example.org` takes one
  name instead of a new one each time.
- **The link is the key.** Whoever has it is first shown a page that says whose site this is and until
  when, and goes on with a click; a cookie then opens the host in that browser. Without the link every
  request is answered 403, whatever its path. The host's name is no secret (certificates are published),
  the key is: it is printed once, and the store has its hash only. An app or a `curl` sends the cookie
  itself: `Cookie: __Host-kith-share=KEY`.
- **It ends** at its time (`--for`: 4 hours unless said, 30 days at most) for everyone, open
  connections included, and says so for a day; then the host is served no more. `kith share` makes a
  Service of its own beside the one it shares, `web-share-3f0c9a51d2`: `kith delete` it to end the
  link sooner, for who is in already too, or to clear it away after (the next `kith share` names those
  that ended). A name of your own can be shared again once its last link has ended or is deleted.
- The Service behind it sees HTTP/1.1 requests, with the visitor's address in `X-Forwarded-For`, and
  asks for its own password if it has one: a link lets in whoever it is passed on to. It is
  refused until every node is updated (store format 11).

### A name on the LAN with `NAME.kith.local`

Give a Service a name that devices on your network can find with mDNS. Start the ingress
nodes with both `--ingress` and `--mdns`. The multicast listener is off by default.

```yaml
apiVersion: kith.dev/v1
kind: Service
metadata: { name: web }
spec:
  selector: { app: web }
  ports: [{ port: 80 }]
  lan: {}                # web.kith.local
```

To choose a different name, use `lan: { name: wiki }`. Use one DNS label of up to 63 lower-case
letters, digits and hyphens. By default kith uses the Service name with dots replaced by hyphens.
The first Service to claim a name keeps it. A second claim fails at apply. The Service needs an
address and a TCP port. The first TCP port receives the requests. Namespace host rules apply,
and `expose.host` cannot claim names under `.kith.local`.

**Trust the service.** On the node that holds the CA key, export the public mDNS root.

```sh
kith ca export --mdns mdns-ca.crt
```

Copy the certificate to a client over a trusted channel. Try
`curl --cacert mdns-ca.crt https://web.kith.local/` or install it in the client's trust store.
On clients that enforce its name constraints, this root can certify only DNS names under
`.kith.local`. IP addresses are excluded. Plain `kith ca export` still gives the separate LAN
root used by `expose.issuer: cluster`. Neither command exports a private key or the node CA.

**Discovery.** Each node replies to IPv4 A queries on UDP 5353 with its address on the receiving
interface and a TTL of 120 seconds. It sends at most 20 replies per second and four per source.
By default it uses multicast interfaces that are up, have IPv4 and are outside tunnels.
Limit these with `--mdns-interface enp3s0,wlan0`. There are no unicast replies, AAAA records or
DNS-SD service listings. If multicast cannot reach a device, add the name to its hosts file.

**Renewal.** The CA holder stores the public certificate in ConfigMap `kith-system/mdns-ca`
and each 30-day leaf and key in Secret `tls-NAME.kith.local` beside the Service. It renews leaves
in the last third of their lifetime. When no exposed Service names a LAN name any more, the CA
holder removes its leaf Secret, `tls-NAME.kith.local`, by itself. A Secret under such a name that
the LAN root does not vouch for (one you applied yourself) is kept. A copy of a removed key can
still work until that leaf expires, at most 30 days on.

The root lasts five years. The CA holder logs a warning on startup, and once a day after that,
during the last 180 days. When the root has less than 30 days left, it cannot issue a leaf that
would outlive it, so the CA holder makes a new root on a start, or as soon as it finds the root
cannot cover a leaf, once its clock is confirmed. Where kithd is not the machine's first process,
the machine's own clock is taken as confirmed. Where kithd keeps the clock (the machine's first
process), the clock is confirmed by a time server you name, `kith.ntp` on the kernel command line
or `spec.ntp` in the Cluster: a network's time alone does not confirm it. So on a machine whose
only time is from the network, name a time server, or move `lan.key` and `lan.crt` out of the CA
directory and restart the CA holder to make the new root by hand. Until then it logs why no root
is made, and leaves are not issued under the old one.

A replacement keeps the old root: its certificate is kept as `lan.crt.old` and in `lan.history`, its
key as `lan.key.old`, and the new key and certificate are written after them, each whole. A
replacement cut short by a power cut heals at the next start. The CA holder then makes the root
again, or keeps the pair it finds. It then logs that every client must trust the new root: export
it again and replace the old trust entry on each client. Every leaf is issued again under the new
root. To rotate on purpose, stop the CA holder, move both `lan.key` and `lan.crt` to secure
offline storage and restart it.

### One address for the house

A router can name one address for the whole cluster (as its DHCP server's DNS server, option 6,
or as the target of a port forward) and the cluster answers it from whichever node leads. Give it
in the `Cluster`, in the network of a node's LAN card:

```yaml
apiVersion: kith.dev/v1
kind: Cluster
metadata: {name: home}
spec:
  home:
    address: 192.168.1.250/24
    endpoint: house.example.org:51820   # where a roaming node calls home from outside
```

The leader puts the address on that card, tells the LAN with ARP announcements, and the node's
DNS (`--dns`) answers on it, from it. Every node reads the same `Cluster` and only the confirmed
leader holds the address, for no more than three seconds at a time, renewed twice a second: a
leader that hangs or is cut off loses it by itself, and one that wakes from a pause adds nothing
before a new confirmation. A new leader waits four seconds, asks the LAN with ARP probes whether
something else has the address, and does not take it if so (the log says "the house address ... is
in use by MAC ...: not taken", again as a warning each minute it stays so). In all, the address
moves within about ten seconds of the leader going away (at most 12), and two cards do not answer
for it for longer than the three seconds (a machine frozen by its hypervisor keeps the address
until it runs again and takes it off). A node says why it does not hold it in its log ("not the
confirmed leader", "no card of this node is in its network", "already an address of ... on this
node"), when that changes. The address is checked when the `Cluster` is applied: an IPv4 address
with its prefix length that is not a network or broadcast address, loopback, multicast,
link-local, nor in the default pod and people ranges (100.88.0.0/16, 100.89.0.0/16); and it must
not be one the node already has (a static address or a lease).

Three voters are needed for it to move: with two, the one that is left cannot confirm that it
leads. Choose an address outside the router's DHCP range. ARP cannot stop a hostile host on the
LAN from claiming the address: the holder announces it again when it hears another card answer
for it (at most once a second) and logs the other MAC, but a host that keeps claiming it can
still take traffic. The router forwards UDP 51820 (the mesh port) and TCP 443 to it as well: the
holder answers a WireGuard handshake sent there from that address, and TCP 443 (the ingress)
answers there from the holder, as it does on the nodes' own addresses.

**Calling home from outside.** The holder says so in the `Cluster` (`kith get cluster` shows the
house address, the endpoint, the holder and since when; the next holder replaces it). To let a
roaming laptop in, the router forwards UDP 51820 (the mesh port) and TCP 443 to the house
address, and `endpoint` names the router's public name or address with that port. A laptop (`--roaming`)
that has not shaken hands with the holder for three minutes (as long as any peer is called
silent; a healthy tunnel shakes hands about every two) calls the holder at `endpoint`; it does
not give it to any other node, and a node that calls it from somewhere keeps that address, so
inside the house the laptop is reached where it is. When the leader moves, the forward still
lands on the new holder, as the address moved with it. A name in `endpoint` is looked up beside
the mesh's loop, never holding it: until the first answer the holder is called where it was, the
answer is kept and looked up again each minute (each half minute while it does not resolve), and
kithd logs when it starts or stops resolving, not on each try.

### One time for the cluster

Each node keeps its clock from an SNTP server and from the cluster's leader ([the
OS](os.md)). Name the time server once for every node in the `Cluster`:

```yaml
apiVersion: kith.dev/v1
kind: Cluster
metadata: {name: home}
spec:
  ntp: 192.168.1.1        # ADDRESS or ADDRESS:PORT (123 when left out)
```

Every node reads it at its next check, and asks it alone, as if it had been told
`kith.ntp=`; a change is asked within a minute. A node's own `kith.ntp` (or its installer's
`ntp:`) wins over it. Anything but an address, or an address and port, is refused at apply
naming `spec.ntp`; where two Clusters name different servers, the one with the lowest name is
taken. Like `kith.ntp`, it is the only server asked: a mistyped address leaves the nodes with no
network server to fall back on (the leader still answers).

Two things move a clock that is set by any step:

- **the time server you name**, `kith.ntp` or `spec.ntp`. It is followed alone, and nothing
  outweighs it. While it is silent, the voters do not move a node that it set;
- **a strict majority of all voters**, three at least, whose clocks are set and agree with each
  other within two seconds: their median. Each voter asks the others at each check, the leader too.

Anything else moves it by **ten seconds in all**: the leader, a server the network names (DHCP's,
the gateway), or the two together. The ten seconds come back at 8.6 s a day, more than a clock without
a battery drifts, and there are ten new ones each time a machine boots. So a control node that was taken
moves the others' clocks by some seconds a day at the most, about 80 minutes in a year, also when it says
that a time server set its own (`kith-clock: server` in its answer to `/v1/clock`). A worker trusts its
control node for more than that: it reads the Cluster, `spec.ntp` with it, from that node.

A clock that is not set yet, which reads before 2026, takes the first answer. That is all it is: the
leader corrects one that the network gave, the node is no voice in the others' majority until most
voters or your time server say the same, and the hardware clock is left alone. No time before 2026
is taken from anyone. **Where most of the voters have no clock battery, name a time server**: after a power
cut none of them is set, so there is no majority until your server answers.

**Your time server is asked by SNTP, which is not signed.** A machine on the same network that answers in
its place, one of your nodes that was taken for example, moves every node that asks it by any step. Name one
on a network that you trust, best the node's own router or a server beside it.

**When a node says that its clock is not set**, in its log and in its status
(`kith get node/NAME -o yaml`), it has found another time and not taken it: by how much, whose,
and why. See which is right. If it is the node that is wrong, name a time server that the nodes
reach: put `ntp: ADDRESS` in the Cluster's `spec` (`kith get cluster -o yaml` shows it now) and
`kith apply -f` it. Each node then follows that server within a minute, whatever the step.

**Name it before you set `signing: required`.** A signed change is good for five minutes: a node whose
clock is further than that from your computer's refuses it, and this change too. Then, where the nodes agree
with each other and are all wrong, set your computer's clock to theirs, sign the change, and set it back. A
node that is wrong alone is given its own server, `ntp:`, by installing it anew: its boot line is signed, and
takes nothing by hand.

Do so at the start in a cluster of one or two voters and wherever there are workers: two voters are no
majority, and a worker asks the control node it uses and no one else. Without a server such a
node follows its leader within the ten seconds and what comes back of them, and past that keeps its own
time and says so. A step that was not taken is asked about again after a minute, then less often, to an hour.

A step that the voters made is not a time server's word: it does not confirm the clock, and is not
written to the hardware clock.

- To test: `sh ci/vm.sh --test clockleader` stops three nodes with no time server and starts one
  eight hours ahead: the other two keep their time within five seconds, and step it back.

### Usage over time

Each kithd samples its machine every 10 seconds (CPU, memory, the disk under `--state`, disk
and network rates, load) and each unit of a Workload's replicas (CPU cores from its cgroup's
`cpu.stat`, memory from `memory.current`), and keeps an hour of 10-second points and a day of
5-minute points in memory: a restart starts them empty, and nothing goes through Raft or to
disk. A Workload not seen for an hour is forgotten with its history, and at most 512 are kept.

`GET /v1/metrics?range=15m|1h|6h|24h` on any node answers for all of them: the other nodes'
series are asked over the node-to-node connection, each given 3 seconds, and one that does not
answer is `"missing": true` with empty series. A Workload with replicas on several nodes is
under `NS/NAME` for the first node by name and `NS/NAME@NODE` for each other.

### Not yet

- Workloads have no mesh addresses (Services do); two nodes behind NATs that give a port per
  address meet only through an edge node.
- When only a ConfigMap or Secret changes an environment value, each node rolls its own
  replicas independently. A NodeWorkload still updates all at once.
- A change whose answer was lost with the leader may or may not have happened: `kith get`.
- Start a new node with an empty `--state`. To change a control node’s LAN address,
  restart that node with `--advertise ADDR:PORT` and its existing state. It
  must be able to reach the leader at a known address. The leader can learn
  the new endpoint even if the old listener is gone. On kith OS the address
  can also follow the registered card’s DHCP lease. See [Network cards](os.md).
  If reporting the address fails, restore contact with a majority first.
  As a last resort for a joined node, stop it, run `kith delete node/NAME`
  on a working control node and rejoin with a fresh token and empty state.
- After the cluster reaches [format 9](os.md), a joining control node must tell
  the issuer it can read the current store. Update an older binary before joining.
  A worker receives a view and does not read the store.
- If a roaming join times out, check `kith get node/NAME`. A registration may
  still commit. Retry with the same name, token and state directory so the
  mesh key stays the same. The issuer keeps the pending key in memory while
  the token is valid. A retry of the same registration returns the original
  certificate birth index.
- Only the first node issues join tokens. They expire after an hour and the
  issuer loses them on restart. A completed join spends the token even if
  the reply is lost. If the token is gone, check the Node first. Once you
  know it belongs to the unfinished join, remove it with `kith delete node/NAME`
  and ask for a fresh token. An empty Node with no labels, annotations, status
  or spec fields does not reserve its name. Use `KITH_TOKEN` to keep the token
  out of the process list.
- If a leader recorded a time too far ahead, retry a signed registration
  when the leader reaches the Unix time in the refusal. The issuer may also
  have signed with a fast clock while following another leader. In that case,
  wait for the issuer’s clock to catch up with its earlier signatures. With
  signing open, either clock error allows the earlier two writes. If the
  reply was lost, retry with the same unspent token, node name and mesh key.
- A person's certificate lasts ten years and is not renewed (it goes with the Identity). A node's lasts
  fifteen days and renews itself; it goes with its Node. `kith node status` says when each ends, and
  warns when one is not renewed in time. That is then the node the cluster was started on, which alone
  can make them: it is off, or cannot be reached. The cluster goes on without it while a majority of the
  voters is there, and people's clients for a year ([below](#when-nobody-makes-certificates-any-more)). A node that was off for weeks gets its next one as it comes back. While one
  node runs a kithd from before this, they are made for ten years, and the status names that node.
- `kith` talks only to the kithd on its own machine.

## When nobody makes certificates any more

The node the cluster was started on makes every node's certificates. With it gone, `kith node status` on
any node warns after a week or so, and the nodes go on among themselves. What they show to kubectl, a browser and
`kith --server` lasts 398 days from the last time it was made: after that those clients turn away. Bring that
node back, from its own disk or a copy of it, long before: every node then has new ones within an hour, those
that are over within a minute or two.

If it is too late for that, there are two ways in that ask for no date:

- On a node where you can log in (Linux with kithd beside it), `kith` talks to kithd's own socket, as ever.
- A kith OS machine has no login. Hold it to its key: what its Node says in `status.certificate`
  (`kith get node/NAME -o json`, so note it while all is well, or read it at another node). curl takes that
  key and asks for no certificate's dates, with your own certificate as always:

```sh
PIN=$(printf '%s' "$CERTIFICATE_OF_THE_NODE" | xxd -r -p | base64)
curl -k --pinnedpubkey "sha256//$PIN" --cert cert.pem --key key.pem https://NODE:7443/v1/resources
```

  (`-k` alone would take anybody for the node; the key is what it is known by.)

## Restarting a node on purpose

Drain a node before restarting or upgrading it. A drain cordons it and adds the `kith.dev/drain`
taint (`NoExecute`): movable replicas start elsewhere, and so do those pinned only by a
[replicated Volume](storage.md#replicas) with a copy on another node (the drain hands the Volume
over to that copy, once it is current, and the plan says it moves); ones pinned by a Volume with
no other copy (or a `shared` or `kith-system` one), a Device or placement stay, as does a running
Job (a drain never stops one), and the plan says why, before anything changes. A copy that
cannot be brought up to date leaves the Volume and what mounts it where they are. A virtual machine
that can [move as it runs](hardware.md#virtual-machines) does; any other replica is stopped and
started on the other node.

```sh
kith node drain n1 --dry-run
kith node drain n1
# Wait for the moves, then restart n1.
kith node undrain n1
```

- The plan has one line per Workload, NodeWorkload and Job, saying where it goes or why it stays
  and what happens if the node is lost (waits, or starts over: a hint; the scheduler decides).
- Under open signing, anyone allowed to apply `Node/NAME` can drain or undrain it.
  With `spec.signing: required`, wait for store format 10 and use the admin passphrase.
  A remote client can run `kith --server HOST:PORT --identity DIR node drain NAME` or
  `node undrain NAME` through a control node, including a follower. The Identity needs
  `get` on that Node to see the plan before draining and to read the Node version
  before either signed operation. The admin signs the operation, Node name,
  spec revision and creation entry. Each voter checks these against its own copy.
  A replaced Node can have the same name and revision but a different creation entry.
  If a drain or undrain fails, check `kith get node/NAME` before signing again.
  If one node reports a failure, compare the printed revision with
  `kith get node/NAME` at another control node before draining again.
  A timed-out change may already have taken effect. Review the plan again before
  retrying a drain. Both changes are audited.
- The plan (`GET /v1/drain/NAME`) shows readers of Nodes the lines they may read.
  A dry run changes nothing and needs no admin signature. Ask a control node for
  the plan or the change.
- Undrain lets the node take new replicas again. Replicas that moved stay where
  they are. A cordon you set before the drain stays in effect. A cordon added during
  the drain ends with it. An OS update records its own cordon with the
  `kith.dev/update` taint. When the update ends, a separate drain still keeps
  the node cordoned until you undrain it.
- An older kithd can leave a cordon without a record. A drain that encounters it
  treats it as yours. To lift that cordon after the update and drain have ended,
  remove `spec.unschedulable` from the current Node and apply the change.
  Preserve the other fields and check that no other maintenance needs the cordon.
- An `UpdatePlan` with `drain: true` does this for each node it picks (see [what an update
  does](os.md#rolling-a-release-through-the-cluster)): it drains the node, restarts it once each replica the
  plan says moves runs on another node (a replica that stays holds nothing), and lifts the drain
  when the node is done, the plan is paused or changed, its OSRelease is gone, or the node leaves
  its selector, or the plan is deleted. It waits at most `drainSeconds` (300 unless said, 3600 at
  most). It lifts only a drain it put on: yours, put on first, stays until you undrain. The plan's
  name is in the value of its taints (`plan:NAME`), which is how a deleted plan's drain and cordon
  are found and lifted; a taint without it is never lifted by a plan. A plan that picks a node
  whose drain a deleted plan left takes that drain over. Keep these rules in mind.
  - The taint values `plan:NAME` and `owner;plan:NAME` are reserved for this; do not set them.
  - The plan's name can be read by anyone who may read Nodes (`Node.spec.taints[].value`).
  - During a rolling upgrade, an older kithd reads only the exact value `owner`, so on a node
    with `owner;plan:NAME` it may lift an operator’s cordon or leave it in place.
    Finish the upgrade before you run an UpdatePlan with `drain: true`.
  - A plan lifts only a drain or cordon that carries its own stamp. If an older
    kithd left an unstamped drain, run `kith node undrain NAME` after the plan ends.
    Check for a remaining cordon as described above.

### Checkpointing a long GPU Job

A Job runs to its end on one node, and a drain never stops it. Keep its state on a Volume there:
the program reads its last checkpoint at start. If the node is lost, the Job waits for it and
resumes from that checkpoint (on a Volume with `replicas` it does not wait: once the node is lost
a copy takes over and the Job starts over on it, from the checkpoint of the last sync, as in [a
workload that outlives its node](workloads.md#a-workload-that-outlives-its-node)).

```yaml
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: train-state }
spec: { node: n1, path: train }
---
apiVersion: kith.dev/v1
kind: Job
metadata: { name: train }
spec:
  template:
    containers:
      - name: run
        image: example/train
        command: [sh, -c, 'exec train --checkpoint-dir /state']
        volumeMounts: [{ volume: train-state, path: /state }]
```

The GPU is a `DeviceClaim` ([Hardware](hardware.md#hardware)); the checkpoint format is the
program's. `sh ci/vm.sh --test pods` runs this around a drain: the Job waits while its node is
drained, then resumes from the step it left.

### Encrypting a node that was installed plain

**Check both boot slots.** Every installed kith OS image, including the fallback, must
declare that it can resume encryption after a power cut. A fresh install with one image
only needs that image. If the command names an older image, update the node until
both slots have a compatible release, then retry. The check runs before writing the
key and again at the next boot before the first chunk. A conversion already under
way resumes from its journal.

```sh
kith node drain n1                # nothing may be left running on n1
kith node encrypt n1              # makes n1's key and recovery key, shows the recovery key once, restarts n1
kith node encrypt n1 --cancel     # before that restart: takes the marker and the key away
```

`kith node encrypt` is refused for a node that is not drained (or still runs something), is
already encrypted or marked, or is in its installer. The next start encrypts n1's state in place
before it is opened, and the node comes back as it was, encrypted. A pass that has not begun is
refused, with nothing written, if the state partition is not plain ext4: that start stops, and
the marker stays. Keep the recovery key it shows:
it is shown once, and no log has it. A power cut in the instant between the key and the marker
stops that start with a message naming it; take the lock record off the config partition to start
the node plain again.

**How long it takes.** Every byte of the state partition is read and written back through the key,
in chunks of 256 KiB with a journal beside each, so the pass runs at a fraction of the disk's
copy speed: minutes for a small partition, hours for a large one or a slow disk. n1 is down for
all of it. Its console (and the installer's panel, if the machine has a screen) shows a line a
second: `37% of 61000 MB, 48.2 MB/s, about 11 min left (chunk 37 of 233)`. The estimate is the rate so far, rounded
up. Start it when n1 can be away for that long, with its replicas and Volumes elsewhere.

**A power cut during the pass is not a failure.** The journal says where the pass was. The next
start, with nobody asking, finds it and goes on from there (`kithd: init: encrypting the state in
place, resumed at chunk N of M`); a cut inside that start is the same. Do not run `--cancel`: the
pass has begun, and it is refused. Do not take the disk out to mount the state as plain: part of
it is encrypted. If a start stops with an error naming a chunk (a bad sector, or a partition
whose size changed), the journal is kept and the node does not start as plain: fix the disk and
start again.

**The SSD caveat.** The pass overwrites each sector in place, and that is all it can do. A flash
disk (an SSD, an NVMe drive, an eMMC or SD card) does not write where it is told: its controller
puts new data in a fresh block and keeps the old one, plain, until it needs the space. After the
pass, the state reads as ciphertext through the disk's interface, yet old plain blocks may still
sit in flash the interface cannot reach, and someone who reads the chips, or the disk before the
controller reuses them, may find them. A spinning disk has no such copies, bar a few remapped
bad sectors. So this verb protects against a thief who uses the disk as a disk; against one who
reads the flash, it protects what was written after the pass, and nothing from before.

The remedy is to not leave the plain data there. For a node whose plain state would matter, take it
out of the cluster, erase the whole drive with the drive's own command (`nvme sanitize`, or
`blkdiscard --secure` or `hdparm --security-erase` where the drive supports it; a plain `dd` of
zeros is no remedy on flash), reinstall with `encrypt: true`, and join it again: the state is then
encrypted from its first write. A drive that encrypts itself (an SED) erased by changing its key is
the same remedy. On a rented or virtual disk (a VPS installed by kexec) there is no drive of yours
to erase: ask the provider to destroy the volume and its snapshots, or reinstall on a new volume
and have the old one destroyed. An SD card or eMMC with no secure erase cannot be cleaned: replace
the medium. Whatever the node held in plain before the pass (a Secret, a Volume's key, the
CA key if it started the cluster) may be on the flash still: treat it as read by whoever has the
chips, and make it again if that matters.

## When every node was off

A power cut takes every node at once, and a cluster of [encrypted
nodes](os.md#encrypted-state) must then come back with nobody at a console. It does, when it was
set up for it:

```sh
kith node recovery n1                  # an unattended install showed nobody a recovery key: make one, keep it
kith node seal n1                      # each control node (a voter) keeps its own key in its TPM
kith node seal n2
kith get NodeKey                       # says which nodes are sealed
sh ci/vm.sh --test blackout            # three control nodes (two sealed) and a worker, killed at once, started again
```

- **The machines must start by themselves.** Set the BIOS (or the board's firmware) to
  "Restore on AC power loss: Power On" (or "Last State"), or start them over the network by
  Wake-on-LAN from another machine that stays up. A machine that waits for a button is a node that
  is off.
- **Seal every control node.** A sealed control node opens its state from its own TPM with no node asked,
  so the voters start without each other, elect a leader and a quorum forms. If one voter is not
  sealed it waits for a sealed one to answer, and while it waits it is not a voter. Seal at least
  as many as make a quorum; sealing all of them is the plain rule.
- **Unsealed nodes and workers wait for a sealed node.** A node with no seal (a worker, say) asks
  the control nodes it knows for its key every few seconds, and is handed it as soon as one of
  them is up; nothing is typed. Its workloads start again after that.
- **A node that was changed is refused by its TPM.** One that was updated, or whose firmware
  changed, since it was sealed is not given the key: it asks the cluster for it instead. So after
  every firmware or OS update, check that `kith get NodeKey` still says the node is `sealed`; if
  it does not, seal it again: `kith node seal n1 --off`, then `kith node seal n1`. When every node
  was off and one of them was changed, that one waits for the others, which open from their TPMs;
  from three control nodes on, the cluster does not need it to start (two of three voters are a
  quorum). With two control nodes there is one voter, and that node has to start.
- **The last way is a recovery key.** If no sealed node will open (every TPM was replaced, or the
  machines were moved), type one control node's [recovery
  key](os.md#encrypted-state) at its console. That node opens its state and, with the cluster's
  records in it, hands each of the others its key as they ask: only the one recovery key is
  typed. An install nobody watched (from a URL, or the network) shows the key to nobody, so run
  `kith node recovery n1` ahead of time and keep what it shows; without it there is no last way.

Writes the cluster acknowledged before the cut are there after it: the test checks every one, on
each of the three control nodes. It starts the two sealed ones first and has them elect a leader
with the third still off, then starts the third and a worker, which are handed their keys. Plan
for the quorum, not for one machine: with three control nodes, two sealed and started are enough.

## A node away from its cluster

A node that starts with no leader in reach (a laptop at a café, an edge worker on a bad link)
waits, by default, for one: it starts nothing until a write comes back from the cluster. Set
`alone: run` on its Node and it does not wait forever:

```yaml
apiVersion: kith.dev/v1
kind: Node
metadata: { name: laptop }
spec:
  alone: run   # no leader for 30 s: run what this node's own copy of the store places here
```

After 30 seconds with no leader answering, the node starts the Workloads and NodeWorkloads its
copy places on it. **Jobs are not started alone**: their runs are the cluster's to start, and a Job waits for a leader.
The console says what the node runs alone and its risks, and the Node's status records
`alone: {since, until, risks}`, the time it began and the time a leader answered. The status is
written once a write comes back, because none can before then.

The risks, said on the console and in that status:

- a replica moved off this node while it was away runs twice, since the cluster started it elsewhere;
- a Secret or a ConfigMap changed in the meantime is still the old one here;
- a Job is not started alone.

When a leader answers, the node catches up as it does on any store change: what was moved off is
stopped, and what changed is replaced.

Running alone needs state the node can open by itself: unencrypted, or sealed to its TPM. A node
whose state key the cluster holds cannot run alone: its state opens only once a control node is up
(see [when every node was off](#when-every-node-was-off)), and the `alone` setting is in that
state, so kithd cannot read it before then. Such a node runs nothing alone whatever `alone: run`
says, and waits for a leader as it does without the setting. The setting is not refused for it.

## DNS

```sh
kithd --dns 192.168.1.10:53          # UDP and TCP; port 53 needs root or CAP_NET_BIND_SERVICE
kith apply -f examples/dns.yaml      # a DNSZone and two DNSRecords
dig @192.168.1.10 nas.home.example   # 192.168.1.20
kith get dnsrecord                   # each one says `served`, or why not
```

Every node started with `--dns` answers the same names.

- The cluster's own names, which no zone can take: `<node>.node.kith` (a node's address),
  `<node>.mesh.kith` (its mesh address) and `<service>.<namespace>.kith` (a Service's mesh
  address, where the asked node is on the mesh).
- A `DNSZone` is a domain kithd answers; a `DNSRecord` is a name in it: A, AAAA, CNAME, TXT,
  SRV, NS or PTR, `*.apps` for a wildcard, `@` for the apex. Values are full names.
- **Split horizon.** Zones with the same exact `clients` list form one view. Kith picks
  the whole view with the longest prefix matching the client. The first list in sort
  order wins a tie. A client in both `192.168.0.0/16` and `192.168.1.0/24` gets only
  the `/24` view. Each zone in that view replaces the public zone for its domain.
  Other public zones remain visible. Give related zones the same list.
- **Other names** go to `/etc/resolv.conf`'s resolvers (re-read every few seconds) or
  `--dns-upstream 1.1.1.1,9.9.9.9`, for private-network clients only, so kithd is never an open
  resolver. Point your router's DHCP at a node and the house uses it. A CNAME out of a zone
  comes with the target's addresses. Answers are cached by TTL, an hour at most, 4096 answers or
  1 MiB, in memory; questions with client options (subnet, cookie) are not cached.
- **Exposed hosts** (`expose.host`, see
  [Ingress](#ingress-a-host-of-its-own-with-a-certificate)) under a zone are answered with one A
  record per ingress node's LAN address (IPv4 only), at the zone's TTL and clients; the longer
  zone wins. An A or CNAME DNSRecord of that name overrides them; they beat a `*.apps` wildcard.
  Refused hosts, ones the Namespace does not keep, and nodes that are roaming, unreachable or
  still waiting for their ingress ports are left out.
- **Who serves:** a node's `status.serves` says its `dns` port and `ingress: true`, from its own
  flags (cleared by a restart without them), and `waiting: <why>` while the ingress has not got its
  ports. Its LAN address is the one it was admitted from
  (`status.address`, or `status.lan` once the leader has moved that to the mesh); NAT, a moved node or `127.0.0.1` do not count. A roaming node has its mesh
  address. `kith get node` shows both.

**Block lists** answer names as not there, for `clients` (none: everyone):

```yaml
apiVersion: kith.dev/v1
kind: DNSBlockList
metadata: { name: ads }
spec:
  url: https://lists.example/hosts.txt
  clients: [192.168.0.0/16]
```

- Names come from a ConfigMap key in `kith-system` (`configMap: {name, key}`) or an `https://`
  `url` each node fetches every `interval` (24h default, 5m minimum): a hosts file or plain
  filter rules (`||ads.example^`); other lines are counted and skipped. A name blocks everything
  under it; `answer: unspecified` gives `0.0.0.0`/`::` instead of NXDOMAIN. The cluster's own
  names are answered first.
- `kith get dnsblocklist` says `loaded` or why not; `-o yaml` gives names, skipped lines and
  last read. A failed fetch or a `sha256` mismatch keeps the last good list. A list that holds names
  but does not fit the node's bound, as the lists before it in order fill it, says `error` and is not
  served; it is served again when room frees. A ConfigMap list is read again when its ConfigMap changes.
- Fetches are https only, never to the node's own networks, no redirects, 32 MiB at most; the
  list's host sees each node ask. At most 1,000,000 names per node (8 bytes each), memory only.
  A CNAME alias of a listed name is not blocked unless listed too.

### Forwarding one zone

To keep the house resolver and send one domain (`apps.example.test`) to kithd on `192.0.2.10`:
run `kithd --dns 192.0.2.10:53 --dns-upstream 1.1.1.1,9.9.9.9` (upstreams other than the house
resolver, so nothing loops), then point the resolver at it. These come from each resolver's
documentation, not a device: check your version.

| Resolver | Setting |
|---|---|
| AdGuard Home | Settings, DNS settings, Upstream DNS servers: add `[/apps.example.test/]192.0.2.10:53` above the others |
| dnsmasq | `server=/apps.example.test/192.0.2.10#53`, and `rebind-domain-ok=/apps.example.test/` if rebind protection is on (kithd answers private addresses) |
| Technitium | Zones, Add Zone, "Conditional Forwarder Zone": `apps.example.test`, forwarder `192.0.2.10` |
| UniFi | the gateway's Forward Domain setting (where it sits varies by version) |

kithd then sees the resolver, not each device, as the client: include it in the zone's `clients`
(`[192.0.2.1/32]`). `dig @<house resolver> www.apps.example.test` should give kithd's answer,
and other names the same answer as before.

### Writing the names into the server

Forwarding needs no password and is the better way. For a server that cannot forward a zone, or a
house where nothing should depend on a node to answer, the package
[`packages/home-dns`](../../packages/home-dns) writes the names into it, and removes them when they
go: into AdGuard Home (its DNS rewrites), Technitium (records of a primary zone it has) or a UniFi
gateway (DNS records of its local API). It can also tell the UniFi gateway's DHCP to hand out the
cluster's DNS nodes. First give it an Identity that may list four kinds and nothing more, and the
server's password. (Where the server has no `https://`, add `--set plain=true`: the password then
crosses your network in the clear every 30 seconds, for anybody on it to read.)

```yaml
apiVersion: kith.dev/v1
kind: Namespace
metadata: { name: home-dns }
---
apiVersion: kith.dev/v1
kind: Identity
metadata: { name: home-dns }
spec:
  workloads: [{ namespace: home-dns, names: [home-dns] }]
---
apiVersion: kith.dev/v1
kind: Role
metadata: { name: home-dns }
spec:
  rules:
    - { kinds: [Node, Service, DNSZone, DNSRecord], verbs: [list] }
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: { name: home-dns }
spec: { role: home-dns, subjects: [home-dns] }
---
apiVersion: kith.dev/v1
kind: Secret
metadata: { name: home-dns, namespace: home-dns }
spec:
  data: { user: admin, password: "..." }   # AdGuard Home; `token: "..."` for the other two
```

```sh
kith package render packages/home-dns --name home-dns -n home-dns \
  --set kind=adguard --set url=https://192.0.2.2 --set 'domains=[apps.example.test]' | kith apply -f -
kith logs Workload/home-dns -n home-dns     # what it added and removed, or why it is not in step
```

- **Which names:** the hosts Services expose, at the LAN address of each node that serves ingress,
  and the A, AAAA and CNAME `DNSRecord`s of zones with no `clients`. Only those under `domains`:
  whoever may apply a Service chooses its host, so name a domain that holds nothing else of yours.
- **It changes only what it made.** The list is in a small Volume the package claims. A name that
  has another record in the server is left as it is, and the log says so. If that Volume is lost,
  what it made before counts as yours: remove by hand what should go.
- **To stop using it**, render it once more with `--set remove=true` and apply that: it takes back all it
  made, and what the DHCP handed out before. Then delete it. Deleted without that, its names stay, and
  one day point at an address another device has.
- **Nothing is removed** when the cluster cannot be read, when no node that serves ingress has a LAN
  address, or when more than three names and more than half of what it made (`shrink: 50`) would go
  at once. If that is meant, set `shrink=100` until they are gone.
- **UniFi:** `url` is the gateway's `https://` address, and `pin` the SHA-256 of its certificate
  (`openssl s_client -connect 192.0.2.1:443 </dev/null | openssl x509 -outform der | sha256sum`, once,
  from a network you trust): the key can do all that its maker may, so it is sent to that certificate
  only. A gateway takes no wildcard names. `dhcpNetwork=Home` sets the DNS servers of that network's
  DHCP to the nodes that answer DNS on port 53, three at most, and the gateway last. The nodes get that
  list too: each leaves the other DNS nodes out of whom it asks while the list names anybody else,
  and so asks the gateway. A name one DNS node asks another for is not passed on to a third. Tell them
  `--dns-upstream` where the gateway is not to be asked.
- **What the password can do** is on you: AdGuard Home's is its admin's. Whoever may apply a Workload in
  the package's namespace, or is root on the node it runs on, can read it. Give nobody a grant there.
- Written from the servers' published API descriptions (UniFi Network 10.1) and tried against
  stand-ins of them, not yet against a device.

### This machine's own programs: `--resolver`

`kithd --listen --mesh --resolver` makes `.kith` names work for programs on that machine
(`getent hosts web.default.kith`, `curl`, a browser):

- **What it needs:** the mesh (`--mesh`, or the Cluster's mesh switch; without a mesh nothing is
  registered), systemd-resolved running, and programs that ask it (the usual ones do, through
  `/etc/resolv.conf` or `nss-resolve`). A program that reads its own server list does not.
- **What it does:** kithd answers on `127.0.0.87:53` and, while the mesh interface is up, tells
  systemd-resolved (`resolvectl`) to send the domain `~kith` there on that link, with no default
  route: no other name goes to kithd and no other link changes. It writes no file and never
  touches `/etc/resolv.conf`.
- **It answers this machine only:** `127.0.0.0/8` is not reachable from any other machine. An
  unknown name under `.kith` is answered `NXDOMAIN` by kithd, not forwarded.
- **How it goes:** kithd takes the entry back (`resolvectl revert`) before it takes the interface
  down, and the entry lives in resolved's memory only, so a reboot loses it too (a kithd killed
  outright leaves it while the link stays, and the next one sets it again). It is looked at every
  half minute and set again if resolved forgot it (a restart of resolved). The server is set after
  the domain, so a failure part way never leaves a link that sends every name to kithd. Without
  `/run/systemd/resolve`, kithd says so once and does nothing else. If `127.0.0.87:53` is taken,
  kithd says so and registers nothing.

Not yet: DNSSEC and zone transfers.
