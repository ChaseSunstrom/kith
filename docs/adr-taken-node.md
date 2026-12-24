# A taken control node is not the cluster taken

## What ships today

Kith checks signed requests at the receiving node, limits the writes a node can make
for itself and checks replicated commands on each member. The CLI can sign a request.
The cluster defaults to `open`. For enforcement, update all members to a release with
the same checks, confirm the store has reached format 5 and set `spec.signing: required`.

**Format 5.** Every replica checks how long the leader held a signed request against
the proposal time in the log. The leader supplies that time. It is separate from the
signer's expiry and from the time used for resource revisions.

**Format 4.** A bare command has no `Signed` envelope. With signing required,
`access_sign::bare` enforces the full set of refusals from T-0825, T-0849 and T-0850.

- Every `Apply`, `Delete` and `Rollback` needs a signature, for every resource kind.
  This includes the access rules and the resources that controllers manage.
- A bare `Import` is refused.
- A bare `Patch` cannot name a Node’s `certificate` or `raftId`. A bare `Status`
  or `Report` cannot change either value, including by removing it. Other status
  updates can still travel without a signature.

When a node signs its own work, each member also checks what that node may write.
Every control node can still read the store, including Secrets. Under required signing,
followers verify changes to access on snapshot install. At format 7 an admin must also
approve changes to the voter set. See [Snapshots and voters](#snapshots-and-voters).

**Compatibility rule.** Widening the set of commands refused at apply requires a new store format.
Keep the old decision until every member supports the new rule and the replicated
format mark takes effect. During a rolling update, members running different binaries
must reach the same decision on each log entry. Otherwise replay can produce different
stores from one log. The three changes above already share format 4.

The original proposal below records the threat model, alternatives and estimates
at the time of T-0737. The implementation notes under Slices describe how the checks
evolved. The current limits are collected under What stays open.

## The problem

SECURITY.md says it plainly: a control node that is taken is the cluster taken. Whoever has
root on one control node holds its node certificate and key. With them they can name the
local socket to another node, lead writes, and write whatever a node of the cluster may send.

A worker is held already. It is no member of the Raft group, it is sent a view without the
Secrets, and its writes are checked field by field (docs/adr-workers.md). A control node is
held to none of that, because it must vote, keep the whole store and lead.

What is wanted: a taken control node can no longer act as a person, cannot write what is
not its own to write, and cannot get a forged entry applied on the other nodes. What it
still reads (every Secret) and what the CA node still mints stays open, and is said so below.

## What a taken control node can do today

This section describes the original threat model before signing. See What ships today
for the checks that now limit these actions.

Each door, with where it is.

1. **Name the local socket.** The local socket's API is served as `Caller::Admin`
   (crates/kithd/src/main.rs:872-873). On a hop, the sending node names its caller, and the
   name "local socket" is read back as Admin (crates/kithd/src/access.rs:48). A node
   certificate on a passed-on path takes that name as given
   (crates/kithd/src/access.rs:366-367), and Admin has every right
   (crates/kithd/src/access.rs:104). The run hop does the same with the name in its body
   (crates/kithd/src/api/run.rs:253), and lets Exec through for a node
   (crates/kithd/src/api/run.rs:258).
2. **Name any person.** The paths passed on by name are logs, volume files, a lock's
   passphrase and recovery, and a backup's restore (crates/kithd/src/access.rs:196-208). The
   node that receives one believes the `x-kith-for` header
   (crates/kithd/src/access.rs:41, crates/kithd/src/access.rs:456-459). The senders are
   crates/kithd/src/api.rs:822, crates/kithd/src/crypt.rs:1549,
   crates/kithd/src/backups.rs:958, crates/kithd/src/volume_files.rs:391 and
   crates/kithd/src/api/run.rs:165-193. Nothing the person signed comes with it.
3. **Write as a person through the leader.** The leader's `/v1/raft/write`
   (crates/kithd/src/raft.rs:465) reads the same header from a control node and writes as
   that Identity (crates/kithd/src/raft.rs:493-509). It re-decides the write with `turn`
   (crates/kithd/src/raft.rs:524), against the store, but for the name it was told.
4. **Write as itself, unchecked.** A control node that names no one "is let write as
   itself" (crates/kithd/src/raft.rs:491-492). `turn` checks nothing for a caller that is not
   an Identity, unless the write changes access (crates/kithd/src/raft.rs:680-682). An
   Admin write on a follower is forwarded with no name at all
   (crates/kithd/src/raft.rs:787-788), so the leader cannot tell it from the node's own. A
   worker's writes, by contrast, go through `checked` (crates/kithd/src/worker.rs:501).
5. **Feed the log.** Append, vote and snapshot are open to any control node
   (crates/kithd/src/raft.rs:231-259, crates/kithd/src/cluster.rs:606-607). A taken node
   that wins a vote leads. Members now check signed commands at apply. Under required
   signing they also check access changes in snapshots and, from format 7, voter changes.
6. **Be the controllers.** The leader alone runs the scheduler
   (crates/kithd/src/sched.rs:448), cron (crates/kithd/src/cron.rs:186), updates
   (crates/kithd/src/update.rs:259), Releases (crates/kithd/src/releases.rs:725), Sources
   (crates/kithd/src/sources.rs:876), the registry (crates/kithd/src/registry.rs:578), wasm
   controllers (crates/kithd/src/controllers.rs:365), ingress certificates through ACME
   (crates/kithd/src/ingress.rs:1147) and Service status (crates/kithd/src/services.rs:980).
   Each writes as the node.
7. **Mint certificates, if it is the CA node.** The CA key is loaded only where it is
   (crates/kithd/src/pki.rs:261-266). That node issues node, user and workload certificates
   (crates/kithd/src/pki.rs:125-160). `issue_user` makes the person's key and returns it
   (crates/kithd/src/pki.rs:144), so the CA node saw it.
8. **Read every Secret.** Every control node keeps the whole store.

What holds already: every request with a node certificate looks the Node up and is refused
if it was taken out (crates/kithd/src/cluster.rs:375-381). A worker is refused the Raft
routes and the hops (crates/kithd/src/cluster.rs:652-653, crates/kithd/src/access.rs:359).

## Three layers

1. **Hop callers signed.** A node that passes a caller on also passes the caller's own
   signature over the request. The node that receives it checks the signature, not the
   sending node's word. Closes doors 1 and 2.
2. **A control node's own writes held to its own list.** A write to the leader that no
   person signed is the node's own. The leader holds it to a list of what a node may say
   about itself, as it does a worker's. Closes door 4, and door 3 with layer 1.
3. **The check at apply.** Each log entry carries its signature, and every node checks it
   as it applies the entry. Narrows doors 5 and 6.

Layers 1 and 2 stop a taken node that does not lead. **They do not stop a taken node that
leads.** The leader writes the log itself: what it appends is applied on every node, signed
or not, checked or not (crates/kith-store/src/machine.rs:223-266). And a taken control node
can make itself leader through the vote route (door 5). Only layer 3 closes that, and it is
its own task (captured as T-0742), not part of this build.

## Where the admin's key lives

Today the local socket has no key: it is Admin because it is the socket
(crates/kithd/src/main.rs:872-873), and the CLI talks to nothing else
(crates/kith-cli/src/main.rs:708). Releases say so too: "the local socket has no key"
(crates/kithd/src/releases.rs:48).

Root on a taken node reads any key file on that node, and reads a passphrase as it is
typed at that node's console. So no answer keeps the admin's key safe on a node that is
taken. What an answer can do is keep the key off every node, so that taking one node does
not give it.

The options:

- **A key file.** `kith` keeps a private key in a file and signs with it. On a node, it is
  the node's to read. On a laptop or a phone, it is safe from the nodes, but is one more
  thing to lose, and a stolen laptop has it.
- **A key from a passphrase.** `kith` asks for the cluster's admin passphrase and derives
  the key from it with PBKDF2, in ring. Nothing is kept on any disk.
- **A cluster setting that phases signing in.** Not a key of its own. It says whether an
  unsigned admin is still taken, so a cluster that runs today keeps running.

**Decided: a key derived from a passphrase, never kept on any disk, phased in by a cluster
setting.** Why: it is the one option with nothing to steal from a disk, on a node or off one.
A key file on a node adds nothing over the node's own key. A key file off the nodes is safe
from them but not from the loss of the laptop, and kith has no way to turn a lost one off
short of changing the key everywhere.

How:

- Seed = PBKDF2-HMAC-SHA256(passphrase, salt = the cluster id, 600 000 rounds), 32 bytes.
  The cluster id is the SHA-256 print of the cluster's CA certificate. One passphrase gives
  each cluster its own key.
- The key is Ed25519 from that seed (ring `Ed25519KeyPair::from_seed_unchecked`). Its
  public key is kept in the Cluster resource (crates/kith-api/src/kinds.rs:190-212), as
  `spec.adminKey`.
- The admin signs from a machine that is not a node: a laptop or a phone running `kith`
  over TLS. `kith --server HOST:PORT --identity DIR` (cargo feature `remote`) talks to a node
  over TLS with a client certificate; it does not sign yet. Signing is its own slice.
- At a node's console, `kith` may still sign: it asks for the passphrase, signs that one
  command, and drops the key. **That key is exposed to that node.** If the node is taken,
  or is taken later while the passphrase is still the same, the admin key is taken. The
  docs say so beside the command.

What the console becomes: once the cluster says `required`, an unsigned call on a node's
local socket is the node itself, not Admin. It still reads what the node already holds (the
whole store, its own units and logs), and it may do what layer 2 lets the node write about
itself. A write to the cluster, a hop to another node, or a change of access needs a
signature.

What is lost in convenience: no more "sudo kith apply" at any node with no question asked.
Each cluster write at a console asks for the passphrase, and costs a fraction of a second
of PBKDF2. A session cache is allowed off the nodes only. A forgotten passphrase is a
forgotten admin: the way back is the claim at a new cluster's console
(crates/kithd/src/cluster.rs:767-799), or a Role granted to an Identity beforehand.

The setting: `spec.signing` in the Cluster resource, `open` or `required`. A cluster made
before this is `open`: unsigned "local socket" and `x-kith-for` hops are taken as today, so
nothing that works stops. A new cluster is `required`. Moving to `required` is one signed
write, and is refused until every node reports a kithd that checks signatures (see Rolling
updates). Moving back must be signed by the admin key too, so a taken node cannot.

The first `adminKey` is written while the cluster is `open`, or at the claim. That is trust
on first use, said so. Changing it later must be signed by the old key.

People who use the TLS port with curl or kubectl cannot sign a request. For them the hop
goes away: a node that would pass a person on answers 307 to the node that has the thing,
or the leader for a write. The client follows it, and the far node sees the person's own
certificate. A client that signs (`kith` over TLS, with the key of its certificate) can be
passed on with its signature.

## What a signature binds

One header, `x-kith-signed`, on the request as the signer sent it and as every hop passes it
on unchanged:

```
x-kith-signed: v1; who=<name>; target=<node or *>; expires=<seconds>; nonce=<32 hex>; sig=<base64>
```

The signature is over these bytes, UTF-8, each field ending in one `\n`:

```
kith-signed-v1
<cluster id: the 64-hex SHA-256 print of the CA certificate>
<target: the node's name, or * for a write to the log>
<method, upper case>
<path and query, exactly as sent, percent-encoding kept>
<64-hex SHA-256 of the body; of the empty string for none>
<who: "local socket", an Identity's name, or "node:<name>">
<expires: seconds since 1970, decimal>
<nonce: 32 hex, 16 random bytes>
```

- **who** is checked against `spec.adminKey` (Ed25519) for "local socket", an Identity's
  `publicKey` (P-256 ECDSA, as releases.rs:39-43 reads it) for a person, and the key of its
  node certificate for a node.
- **cluster id** stops a signature for one cluster being used on another.
- **target** stops a hop signed for one node being sent to another. A write to the log is
  signed for `*`: any node may pass it to the leader, and the leader is the target.
- **method, path, query and body** stop it being used for another request.
- **expires** is the signer's clock plus five minutes. A node refuses one past its own clock,
  or more than ten minutes ahead of it (a signer whose clock runs fast). Short, so a copied
  header is soon worth nothing.
- **nonce** stops it being used twice. Each node keeps the nonces it has taken, in memory,
  until they expire, and refuses one seen. The set is bounded by the window: at most what a
  node is sent in ten minutes.

Replay across nodes: a hop names its target, so a header taken at n2 does not pass at n3. A
write signed for `*` could be sent to two nodes, and both pass it to the leader; the leader
keeps one nonce cache, so the second is refused there. A leader that changes loses its
cache, and so does a node that starts again: until layer 3 keeps nonces in the store, a
request can be replayed once across a change of leader or a restart, inside its window, by a
node that saw it pass. Said so; layer 3 ends it.

## Layer 2: what a control node may write for itself

At `/v1/raft/write`, a write with no `x-kith-signed` is the node's own. Today it is let
through (crates/kithd/src/raft.rs:491-492). With layer 2 the leader holds it to a list.

The list is default-deny: a kind not on it is refused. It is built from the worker's
(crates/kithd/src/worker.rs:501): `Patch`, `Status` and `Report` of the node itself and of
what is placed on it, and `Apply` of the few kinds a node makes for itself, each checked
field by field as the worker's are. Then the slice lists every write a control node makes
that does not run on the leader alone (the counts of `submit` and `write` calls per file
are the starting point: crates/kithd/src/raft.rs has 11, ingress.rs 8, crypt.rs 7,
cluster.rs 7), and adds each, by kind and field, or moves it to the leader.

A test walks every kind kith knows (`kith_api::KINDS`, crates/kith-api/src/lib.rs:132) and
fails on one the list does not name, as allowed with its fields or as refused. A new kind
fails CI until someone decides what a node may write of it.

A refused write is said in the audit log with the node's name. The leader's own writes do
not go through `/v1/raft/write`, so the list does not touch the controllers (door 6): that
is layer 3's.

Built (T-0746). The list is `CLASSES` in crates/kithd/src/own_writes.rs: the 38 kinds of
`kith_api::KINDS`, each marked yes or no, and `every_kind_is_classified` fails on a kind
left out. Eleven are yes (Node, Workload, NodeWorkload, Job, Volume, Blob, Backup, Image,
Seat, Device, NodeKey); what they may hold is the worker's own check (worker.rs `patch`,
`status`, `report`, `apply`, `delete`), with the control node's own Node open to any status
field and its raft id only as its name gives it. Rollback, Import and Mark are refused
whatever they name. `held` in raft.rs makes the one call per write, and a refusal is said
on the console (`kithd: refused a control node's own write: NODE: WHY`) and audited under
the node's name.

Open in this layer: under `spec.signing: open` a taken control node can skip the list. It
sends `x-kith-for: local socket` (the admin hand-off, accepted from any node peer) or
`x-kith-worker: NAME` (a worker's write it passes on, taken for any name that is a
worker), and either header takes the write off the control node's own path. Layer 3
(T-0742) closes it, with the signature `required` already refuses both unsigned.

## Layer 3

Out of this task's build; its own task (captured as T-0742). Written down here so layers 1
and 2 are built to fit it.

A new command, `Signed { envelope, signature, command }`, next to the ones in
crates/kith-store/src/lib.rs:61-98. It is gated as `Mark` was: FORMAT goes from 2 to 3
(crates/kith-store/src/lib.rs:39), and no node writes one until every node reads it.

Every node, applying an entry, decides the same way from the entry and its own store only:

1. Checks the signature against the key in its store, as it stands at that entry.
2. Checks the signer may do the command, with the rights in that store
   (`Grants::of`, crates/kithd/src/access.rs:102-131).
3. Checks the nonce. Nonces are kept in the store, per signer, with their `expires`. A nonce
   seen is refused. An entry whose `expires` is five minutes or more before the newest
   `expires` of the same signer is refused, and nonces that old are dropped.
4. Compares the signed expiry with the leader's proposal time from format 5 onward.
   The replicas use the stored values even on replay, so their clocks cannot change the result.

A signer's far-future `expires` affects only that signer's nonce book. A refused
entry is applied as nothing, on every node alike, and counted in the audit log. The stores
stay equal because every input to the decision is in the store or the entry.

The leader's controllers (door 6) write what no person signed: it is derived from what
people signed. Layer 3 signs those entries with the leader's node key and holds each to what
it is derived from:

| Writer | Writes | Checked at apply |
|---|---|---|
| Scheduler (sched.rs:448) | a placement | the Node is in the store, admitted, and fits the template's selectors |
| Releases (releases.rs:725), Sources (sources.rs:876) | what a Release or Source renders | the owner (`kith.dev/owned-by`, releases.rs:29) is in the store, and the write is within its writer's rights (`kith.dev/written-by`, releases.rs:33, with its key print, releases.rs:37), as `writer_may` decides it now (sources.rs:765) |
| Cron, updates, wasm controllers, registry | what their resource asks for | the same: the owner is in the store, and the write is within its writer's rights |
| ACME (ingress.rs:1147) | a host's certificate Secret | the host is named by an Ingress in the store |
| Service status (services.rs:980), any status | status only | a `Status` or `Report` command, no spec |

What a taken leader still can with layer 3: pick among the choices that pass. Put a Pod on
itself if it fits, render a Release wrong within its writer's rights, get a certificate for
a host already routed. The voter and access checks below restrict what the leader can change
when another replica catches up.

## Snapshots and voters

`MarkWitnessed` starts format 7 after all members report support. The replica keeps the
signed request behind a successful write of a Cluster, Role, RoleBinding, Identity or
KindDefinition. One copy covers a whole apply. Status reports leave it in place. The
log and replica snapshots hold these requests, including their bodies. Protect those
files like the store itself. The resource export does not include the requests.

A follower whose **local** Cluster requires signing checks the completed snapshot
before handing it to Raft. It checks again at install, before replacing the saved file
or live state. It starts with the admin keys, signed entry times and nonce records it
already holds. It replays later access requests in log order with the same verifier used
at apply. Every access revision that could become live on rollback must match. A status
change alone needs no new signature. The sender cannot choose the initial key or waive
these checks by changing its own signing setting.

The replica retains the latest request for each live access object and up to 100 recent
access requests, including deletes. It also retains the signed decision that
authorized the current voters. A later change to learners or addresses leaves that
decision in place. An older gap, a missing signature or a change that
cannot be verified from the local state can prevent catch-up by snapshot. In that case
keep the local copy and retry from a member with the intervening log. Before the mark,
a required-signing follower can take a snapshot only if its protected state still agrees.

At format 7, required signing freezes the current voters until the admin signs a Cluster
apply naming the complete set in `spec.voters`. A list left over from an earlier format
does not count. The leader waits for the requested control nodes to catch up and probes
new voters. A follower checks the proposed configuration before append and again at
apply. It checks the old and new majorities separately during joint consensus. A snapshot
can cover both steps. A newer decision cannot prevent completion of an already
admitted joint configuration. An append checks only new entries, after replaying
the locally stored prefix still waiting for apply. A missing prefix first goes
through Raft's log matching. Under required signing at format 7, an access write
needs an admin signature covering the change. To issue an Identity certificate,
have the client generate the key and sign the request containing its public key.

### What survives replication

A receiver has to judge the same entries it will keep. The following checks
apply to a replica that already requires signing.

- **Append.** Entries must start immediately after the previous log ID and stay
  consecutive. With no previous ID the first index is zero. Raft can keep an
  existing entry with the same ID. Compare every such unapplied entry with the
  incoming one until the first ID that would replace the suffix. Applied entries
  already contributed to the local state. Preview a new configuration by replaying
  the intervening local entries and the new batch through that configuration.
  A missing prefix goes back to Raft for log matching without the new entries.
  A preview waits for apply to catch up if the local prefix exceeds 65,536 entries.
- **Ordering.** Serialize preview and append with installation of a complete
  snapshot. Keep the turn until Raft replies even if the caller disconnects.
  On the leader, the format mark, access changes and voter changes take the
  same exclusive turn. A mark stays on the leader that checked the members.
- **Snapshot.** Check the last applied log ID and stored membership against the
  metadata before passing the snapshot to Raft and again before saving it.
  Rebuild access revisions from locally trusted state and signed commands.
  Compare every protected revision that can become live on rollback. A learner
  or address update can move the membership log ID past the voter decision.

The replica reconstructs the fields of `Authority` as follows.

- `requests` holds each retained signed command once, by index. Start with the local
  records. Recheck later commands in order with local signer keys and apply each
  at its recorded position. A vote change cannot occupy that same position.
- `latest` maps a live access object to the request that last changed it. Rebuild
  the map at each successful apply, rollback and delete. One request can supply
  several keys. Deleting one key leaves the others pinned.
- `recent` is the last 100 recorded access requests in order. Rebuild this queue
  from the replay. Expiry can discard a request only when no other field needs it.
- `withdrawn` pins the signed Cluster deletion until the next Cluster decision.
  Compare the reconstructed position with the one supplied. Otherwise a replica
  could go back to following an older signed list after compaction.
- `admission` pins the signed voter decision and the position where it took effect.
  Check it there, before later admin changes. A joint change may finish on the
  decision that admitted it. A later snapshot can span multiple changes, even
  a return to the same voters. Check the final target against its own approval
  and require evidence of the preceding set in a joint configuration.

These checks establish the effects of the records the receiver can verify.
They cannot establish that the sender included an unseen final revocation.
See [What stays open](#what-stays-open).

## Raft's terms

An election is held at a term, a number one higher than the last. Raft takes any higher term it is told of
and keeps it on disk. A voter that is taken or faulty could send the last one there is (2^64 - 1), once, in
an append, a request for a vote, a snapshot or its answer to one of those. Nothing can follow it: openraft
adds one to it, and kithd stops, at every start. The cluster stays down with that voter gone.

**A node takes no term above a ceiling that rises with the time** (T-1825, crates/kithd/src/terms.rs), in
those three messages and in the answers to them. The ceiling is 2^64 - 1 - 2^60 + 2^24 for each second since
1970. Elections are a second apart, so none get near it, and whatever a taken voter pushes the others to is
under it again a second later, with room for the next election. It does not end before the year 3058.

What was looked at and left:

- **A fixed highest term.** A taken voter sends that one. The next election needs the one after it, which
  every node refuses, for good.
- **A bound on the jump past a node's own term.** The taken voter pushes one honest voter ahead by several
  steps and leaves the other. Each is then out of the other's bound, and neither is ever elected. Without
  any bound the two find each other again at once. A bound that stops this has to be the same for all
  nodes, so that what one takes the others do.

**Nor does a node take a log position of a later term than its sender's**, in an append (its entries, the
position before them, the commit) or a snapshot (its last entry, its membership's). No leader's log has one.
Log positions are ordered by term first: an entry of the last term, sent at an ordinary one and said to be
committed, is ahead of all that later leaders write, and nothing is committed again. An entry this node's
log holds already is let through, so that a cluster that took one before, not committed, goes on; but not
as what is committed. A voter there that does not hold it, as it is behind or has purged past it, is refused
it. It is brought up once a snapshot is past the entry, and with the third voter gone that may be never: the
one that leads commits nothing without it, so it makes no such snapshot. A cluster that has
committed one does not go on, with this or without.

**A cluster that is above the ceiling already**, from before there was one, goes on only while its voters are
within 128 elections of each other: each takes the next 128 above its own term. A voter alone holds one every
second or two, so one that was cut off for some minutes stays out, and with a third voter gone the two may
part for good. A new node, at a low term, cannot join it at all. A node says at its start if its stored term
is above the ceiling. A refused message has a line in the log, one a minute for each sender, with the node whose certificate it came
with.

The two honest voters of three, over the real routes and certificates, after the third sent its messages and
was gone:

| what the third voter sent | no bound (before) | a bound on the jump, 2^28 | the ceiling |
|---|---|---|---|
| the last term, in all three messages, to both | no leader in 60 s, 3 of 3 | refused, went on | refused, went on |
| one voter pushed ahead in four steps of 2^28 | 3.1 to 3.9 s | no leader in 60 s, 3 of 3 | 3.1 to 3.9 s |
| the highest term the ceiling takes, to one | not run | not run | 3.4 to 4.1 s |
| the same, to both | not run | not run | 3.4 to 4.2 s |

The times are until a new leader took a write. Each is of three runs, on one busy PC, built with a release
build's settings for assertions and overflow: they show that it recovers, not how fast a real cluster does.

After an entry of the last term, sent at an ordinary one and said to be committed, to both: no leader could
commit in 60 s, 3 of 3, with the ceiling alone. It is refused now.

**What this does not hold:**

- **A taken voter that says it leads can still stop the cluster for good.** It tells two honest voters that
  different entries are committed at the same place, or leaves one behind and gives it a later entry of its
  own. The two then hold different logs that both count, and neither can follow the other: no write in 60 s,
  3 of 3, for each. No bound on a number stops this. Raft trusts who leads and has no defence against it.
  What a node does (T-1837) is to refuse a message that names an entry which is in no log with what it has
  committed, a heartbeat's too, before openraft answers: that takes such a place for held without comparing, and
  a snapshot of a later leader for newer wherever it ends. Entries are in one order, by place and by leader, so
  one ahead of what is committed, or purged, is told as well where it is out of that order. The very entry this
  node's log holds is let through before that: it may be one of a later term from before the update. How far a
  message commits is worked out by place, and only forward, so such an entry takes nothing back. So no
  leader commits a write on the word of a voter that does not hold it, no voter goes back behind what it
  applied, which stopped it, and the log says why nothing goes on. It cannot take back what the taken leader
  itself told both was committed. Where the entry is purged into the snapshot already, is not the last one
  purged and its leader is no later than that one's, a node cannot compare, and takes the place for held; the
  next one it still has tells. A snapshot that ends past everything this node has committed, of a leader no
  earlier, cannot be compared either and is taken: the node then has the leader's store, and what it had
  committed otherwise is gone.
- A taken voter that is still connected can call one election after the other, and so keep the others from
  going on. That was so before. It ends when the machine is shut out or switched off.
- The ceiling is read from each node's clock. A voter whose clock is far ahead during the attack can be pushed
  past what the others take, for as long as their clocks are behind. Setting its clock right does not help: the
  term it took stays. On kith OS a taken leader could bring this about, as a node followed its time by any step.
  Since T-1838 one leader's word, marked as a time server's or not, moves a set clock by ten seconds in all, which
  come back at 8.6 s a day (crates/kithd/src/clock.rs), so that ordinary drift is followed: 53 minutes in a year for
  one node, and about 80 for three voters, as the leader and the one ahead are two of three and bring the other to a
  second past it for nothing. Each boot gives ten new seconds.
  That is below what a certificate lives (a workload's 2 hours, a host's 30 days and more, a node's 15 days), so none
  ends early or lasts longer by much. The other end is the start: a new certificate has to be
  good at a node whose clock is behind. A taken leader can pull two nodes apart, by 20 s at once and 17 s a day after
  that. So a workload's, a host's, a local name's and a node's begin an hour before they are made, and not a minute: that is
  reached in about 200 days. The end is counted from when they are made. A signed request is the tighter margin: it is
  good for five minutes, so nodes that a taken leader has moved for some weeks (three at the least) refuse the
  owner's changes, `spec.ntp` among them where signing is required. The guide says to name the server before that,
  and what to do after. A worker reads the Cluster from its control node, and so has no such bound. More takes the operator's server or a
  strict majority of the voters that are set. Two taken voters of three are that majority. A clock that is not set
  yet takes the first answer, and is no voice for the others then. The operator's server is asked by plain SNTP: a taken
  node on its network that answers in its place moves every node that asks, by any step.
- A node whose clock is wrong and behind, with no time server, cannot join a cluster whose terms were pushed
  near the ceiling: it takes no message of the leader, so it does not learn who leads, whom it would ask for
  the time. Set its clock or name a server (`kith.ntp`). The dates of the leader's certificate do not keep it
  out ([short-lived certificates](#short-lived-node-certificates)).
- A voter whose kithd is older takes every term, and is lost to the attack as before. With three voters, one
  of them taken, both others need the update.

**The way back, where the voters are parted for good**, is the store of before on a majority of them, each its
own copy of one time. Where kithd runs on a system one can log in to, that is done by hand
([Restoring a whole cluster](guide/os.md#what-an-update-keeps-the-format-of-the-store)). **On kith OS there is no
way to put a store back yet**: what is left is to set the machines up anew.

## Rolling updates

Update one member at a time. Format 3 (`MarkSigned`) introduced storage for signed
entries. Format 4 (`MarkChecked`) lets each member check them at apply. The leader
checks the store format before proposing a signed entry.

Some early builds knew format 4 before all of its refusals shipped. Check the releases
on **all** members before requiring signatures. A format number alone cannot tell
those builds apart. The setting itself does not check the installed binaries.

## Slices

These are the original estimates. At the time kithd used about 11.4 MB of the 13.00 MB budget.
ring is linked already (crates/kithd/Cargo.toml: `ring = "0.17"`; ECDSA in
crates/kithd/src/acme.rs:11-12), so Ed25519, PBKDF2 and SHA-256 cost only the code that
calls them.

1. **The admin key and the setting.** `kith` derives the key; `spec.adminKey` and
   `spec.signing` in the Cluster; the console's unsigned call becomes the node. Test: a CLI
   unit test that one passphrase and one cluster id give one key, and another id another;
   an access.rs test that an unsigned socket call under `required` is the node. About
   +15 KB kithd, +20 KB kith.
2. **Layer 1: hop callers signed.** The header, the bytes above, the check where it lands,
   the nonce cache, the 307 for TLS people. Test: access.rs unit tests (an unsigned "local
   socket" hop refused under `required`, a signed one taken, the same nonce twice refused,
   an expired one refused, one for another target refused, another body refused). About
   +60 KB.
3. **Layer 2: a control node's own writes held to its list (built, T-0746).** The default-deny
   list and the test over every kind. Test: raft.rs unit tests (a control node's own Secret
   write refused, its own Report taken). About +20 KB. Open under `spec.signing: open`: the
   admin hand-off and the worker header are taken on a node peer's word until layer 3.

The VM test for slices 1 to 3 extends `ci/vm.sh --test access` (three nodes, n1 leads):

- the admin applies through n2, which does not lead, signed: taken, as the access test
  writes through n2 and n3 today;
- n2 calls n3's run hop and logs with its own node certificate, naming "local socket" and
  an Identity, unsigned: both refused;
- n2 replays a signed header it was sent, to n3 and again to n1: refused;
- n2 posts a RoleBinding to n1's `/v1/raft/write` with its node certificate: refused.

4. **Layer 3: the check at apply** (captured as T-0742). `Signed`, FORMAT 3, the nonce
   store, the table above. Test: machine.rs unit tests that two stores fed one log, one
   entry forged, end equal and without it; a replayed nonce is a no-op; the decision is the
   same with the clock moved. VM: a kithd built with a test-only feature (off in a release,
   so it costs the shipped binary nothing) lets n1 append a forged entry while it leads; n2
   and n3 refuse it, and the stores agree. About +120 KB.

All four: about +215 KB, to about 11.6 MB.

Slice 4 as built (T-0848): the feature is `forge` in crates/kithd (off in every release and
default build; `forge_is_in_no_release_build` checks the router has no route). With it, `POST
/v1/forge` (crates/kithd/src/forge.rs; needs the right to apply a RoleBinding) appends any
`Command` the caller sends to the log as the leader and says whether applying it succeeded.
ci/musl.sh builds it only for `KITHD_FEATURES=forge`, into its own target folder, so the
release binaries are not rebuilt with it; `ci/vm.sh --test access` boots that image
(target/os-forge). The host crafts the entries (ci/vm/forge_entry.py signs with the admin's
Ed25519 key, since a signed header is honoured only on the local socket) after setting
`signing: required` by an admin-signed write: a bare RoleBinding, a Signed entry whose
carried body differs from the signed one, a Signed entry with a replayed nonce, and one whose
signature and body are whole but whose command is not what they make (the `same()` check). n1,
n2 and n3 each refuse all four at apply, audit each refusal, and `GET /v1/resources` lists
agree. A forge build says so on its console at start; `ci/musl.sh` fails a default build that
has the route or that line in it, `os/build.sh` refuses `KITHD_FEATURES` outside
`target/os-forge`, and `ci/budgets.py` builds without it.

### Layer 1a as built (T-0743), and where the code said otherwise

kithd checks the header (crates/kithd/src/access_sign.rs: `verify` is the pure check) on
every request a node passes on with `x-kith-for`, on `kith run`'s hop, on a write passed
to the leader for an Identity, and at the local socket; each sender passes the header it
was sent on unchanged. The CLI signer followed in T-0744. Where the code differs from the
text above, the safe way was taken, and each is said here:

- **A signed change is passed on as it came, or refused.** A signed apply (a Release,
  Source, KindDefinition or Package rollback is an apply as it goes back too), a delete, a
  rollback, a drain or undrain from format 10 and a restore reach the leader or the
  node that has the volume with the same
  method, path (query included), body and `x-kith-signed` header, so the signature holds
  over what arrives. The follower refuses a signed change on a route whose signature
  the leader cannot check. A Mark is the node's own and is allowed through. Unsigned,
  a restore still names the backup it chose with `at=`, and a write reaches the leader as
  a store command. Where a hop rewrites a signed request (a `kith run` spec, a lock's
  body, a volume file put), the leader refuses the mismatch under `required`, so it fails closed. Sign at the node that has the thing, and the
  admin's Cluster changes at the node that leads, until those hops carry as well.
- **`kith logs` carries a second signature, for the node the unit runs on** (T-1360,
  `x-kith-signed-there`): over the path that node is asked, `here=true` included, and with it as
  the target. The node called checks it, asks as its signer and passes it on as `x-kith-signed`, and
  the node with the unit takes it by the rule it had: no rule of who is taken changed. The CLI makes it
  only once the read was refused without it. It learns the node from the one it calls, which may lie:
  a taken one gets one read for each the user makes (`logs -f` makes one a poll), all of the unit the
  user named, at one node, and never a signature for `*`. The node called writes each that does not
  hold to its audit log, and of those that do one a minute for each caller, signer and path.
  Who may read the unit at the node called is still asked of the caller's own Roles.
- **The admin signs over TLS too** (T-1360). With required signing, `kith --server`
  signs apply, delete and rollback. Format 10 adds drain and undrain. Each uses the
  same key and target as at the socket (`who=local socket`, target `*`).
  The TLS port accepts that signature under the certificate of any Identity
  (`access_sign::direct`): the request is then the admin's, relayed and logged as one from a
  socket is, so format 7 can check its access changes in a snapshot. The audit log names the
  Identity it came under, and has a line for one that does not hold too.
  - **A store backup goes directly to the named voter.** Even in open mode,
    TLS requires a personal certificate and the admin signature. The signed
    path includes the voter name and the signed body names the recipient.
    No node relays it. The response contains only the digest and encrypted
    copy. A copy from an untrusted voter can misrepresent its own state.
    Compare independently verified copies from the other voters.
  - **A copy of the CA's key is asked of the node that holds the CA** (T-1844), and takes the
    admin's signature at the socket and in open mode too. Its record is a signed entry
    (`CaCopy`, format 11) that this node makes, for the digest is known only once the file is sealed.
    So the leader takes it from another node, as it takes the certificate route's: only from
    the node the signed path names, only if that holds the CA, and admitted before it is logged. The target
    is `*`, as that node need not lead. Every member holds the entry to the signed node and recipient, and
    writes down which admin's key signed.
  - **Only these operations and restore accept a signature.** The signature is for every node, and on a route
    whose nonce no log entry keeps a taken node could send it again to another: a `kith run`,
    and hold what it runs. Any other route refuses it over an Identity's connection, before
    the body is read.
  - **A restore writes no spec**, so kithd takes it from an Identity by its Roles at the
    volume's own node, unsigned, under `required` too. The CLI asks so first, and signs only
    where kithd refuses that (another node's volume, or no such Role).
  - **What the node says is not signed unseen.** The laptop takes the cluster's id from its
    own `ca.crt`. From `/v1/signing` it takes only whether to sign: a lie there gets an
    unsigned change, which the cluster refuses. But a verb that reads and writes back
    (`switch`, `machine rm`) signs what the node answered, and a taken one answers with what
    it wants signed. So the CLI holds each answer to the kind, namespace and name it asked
    for, shows the whole change and signs it after a `yes` at a terminal; without one it
    sends nothing. Nothing the node said is shortened: only a value out of the user's own
    file is shown as its size and print, and a change of more than 64 KiB is refused. A Secret's
    values alone are not put on a terminal unasked: they are said to be the node's, by length
    and print, and `show` prints them before the `yes`. A verb is of this sort unless its code says its words are the user's own
    (`Backend::typed`). `kith docker serve --server` has nobody to show it to: it serves reads.
  - The key of the certificate itself signs nothing yet.
- **"node:<name>" as a signer** (slice 5): taken only through `own_writes::admit`, with the
  node's own certificate key; see "A node signs its own writes".
- **`required` is not refused while older nodes report**: kithd does not yet say its
  version on its Node. Set it once every node is updated.
- **An unsigned POST that only reads** (`/v1/diff`) is refused at the local socket under
  `required`, like a write: no handler is trusted to read alone.
- **A signed request's body is read whole**, up to 96 MiB, to be hashed. While it comes it
  holds room: one MiB where it is empty (a GET), what its `Content-Length` says, or 96 MiB
  where it says none, given back once it is read. The TLS port's room is 128 MiB, and one
  node may hold 96 MiB of it, so no one node fills it for the others; the admin's socket has
  a room of its own that no peer shares. Identities (people and pods) have a third, of 64 MiB,
  of which one may hold 16 MiB, the most of one body they may send: they take no room from
  the nodes, and one that stalls takes none but its own. Four that stall together fill it, for
  up to 79 s at a time, so a body that says it is of one MiB at most has a room apart, of
  16 MiB, 2 for each. The header is asked first: a pod's, one that is not the admin's, is for
  another node or is out of time is refused with no body read and no room held. A body that stops arriving for 15 s is let go (408),
  and a request that waits 15 s for room is answered 503 (sent again).
- The first `adminKey` is written unsigned, while the cluster is `open`; after that the
  key and `spec.signing` change only by a write the admin signed.

### Layer 3 as built: slice 2 (T-0783)

Slice 1 (T-0779) put `Signed { header, method, path, body, command }` in the store, its
per-signer nonce book, and FORMAT 3 (`MarkSigned`), proposed once every member reads it.
Slice 2 makes the entry mean something:

- **FORMAT 4 (`MarkChecked`).** A T-0779 kithd reads format 3 and refuses every Signed
  entry at apply; one that checks it would take it, and the stores would part in a rolling
  upgrade. So the leader proposes `MarkChecked` only once every member says it reads 4
  (as for 2 and 3), and below 4 every node refuses a Signed entry, as T-0779's does.
- **Format 5 (`MarkTimed`).** The leader waits for every member and joining node to
  report it can read format 5. A slot still on trial holds back the change. For each
  signed proposal the leader supplies `proposed_at` in Unix seconds, replacing any
  time supplied by a forwarding node. The replicas refuse a missing time, a signature
  that expired more than 300 seconds (`SIGNED_SKEW`) before that time, or a proposal
  more than 300 seconds behind the latest accepted time. Exactly 300 seconds is
  allowed for each of these checks. The per-signer nonce rule still applies.
  Taking the nonce records the larger of the previous and proposed times. Snapshots
  keep it and importing resources cannot reset it.
- **The leader writes it.** From format 4, a signed apply, delete or rollback the leader
  applies goes in the log as `Signed`, with the header, method, path (query included) and
  body (base64) it came with, around the command (`Shared::write_as`). Below format 4 it
  is written bare. From format 10 a signed drain or undrain also goes in the log as
  `Signed`. A `kith run` stays bare.
- **The admin signs the operation on a Node.** After `MarkDrain`, a signed POST
  to `/v1/drain/NAME?do=drain&revision=R&born=B` has an empty body. Undrain
  uses `do=undrain` with the same two parameters in that order. The client reads
  both numbers with the plan. R is the spec revision. B is the creation entry,
  zero for a Node that predates that record. The follower forwards the request unchanged.
  The leader and each voter check both numbers and derive one Node apply using the
  same cordon and taint rules. Changing these rules needs a new format. Other fields must
  match. The store preserves live status, so a status report does not change the
  expected command. Older entries retain the rules in effect before the mark.
- **Every node checks it at apply** (`access_sign::admit`, run under the store's lock by
  the hook main.rs hands the state machine), in this order, from the entry and its store
  only. After the time checks above, the signature holds by the store's keys (`access_sign::signature`: `verify` split,
  no clock and no nonce); the target is `*` or the node that wrote the entry; the method,
  path and body make the carried command over that store (re-derived as the route does:
  `stamped`, a release's history for its rollback; never trusted); `Grants::of` lets the
  signer do it, and the admin's key and `spec.signing` change only by the admin; and the
  signer's book takes the nonce. A refusal applies nothing, on every node alike, and is
  written in the audit log as `signed`. The edge keeps its clock and its in-memory nonce
  cache (`verify`, as before).
- **What a kind's admission may rewrite is taken as carried.** A custom kind's module runs
  once, at the leader, and its answer is not deterministic to re-run: for those resources
  only spec, labels and annotations come from the carried command; all else must match.
  An apply's `at` is the leader's and is not compared.
- **The nonce book is capped**: 4096 entries per signer within five minutes of each other
  (`SIGNED_NONCES`), past which a signed entry is refused, so a key can't grow the store
  without bound. Time is only the entries' `expires`.
- **Only the leader moves the format and writes Signed.** `/v1/raft/write` and a control
  node's own writes (`own_writes::checked`) refuse a Signed entry from any other node, and
  a `Mark`, `MarkSigned`, `MarkChecked` or `MarkTimed` above the store's format. One at or below it is a
  no-op and is taken: an older follower's relayed write waits on a `Mark` as its barrier.
  This build's barrier is an empty `Patch`.
- **What slice 2 leaves:**
  - A taken leader can still write any bare `Apply` or `Delete`. Slice 2 stops only
    forged Signed entries. Bare access writes are refused by slice 3 (below); every
    other bare spec write by slice 6 (below).
  - A Signed entry's `at` is not compared on `Apply` or `Rollback`: the revision and
    `born` the leader stamps are taken as carried.
  - Through format 4 a held request can still be applied after expiry until the
    same signer advances its nonce book. Format 5 bounds backdating once a newer
    signed entry advances the stored time. A compromised leader that withholds all
    newer signed entries can still claim an old time. There is no independent
    wall clock at apply. A leader with a valid signature expiring far in the future
    can also advance the stored time too far and prevent later signed writes.
  - A definition or a key that changes between the write and its apply can refuse a
    write the leader took. The signer sends it again.
  - A refused entry replayed from the log is audited again.
  - Controller entries gained signatures in slices 5 and 6.

### Layer 3 as built: slice 3 (T-0825)

Under `spec.signing: required` at format 4, `access_sign::admit` refuses a bare command
that changes access, on every node, from the entry alone (`bare`). It is the same
predicate the leader's edge uses, so a taken leader's bare write is refused by the other
nodes too, and a replay decides alike.

- **What is refused bare:** an `Apply`, `Delete` or `Rollback` of a Role, RoleBinding,
  Identity, KindDefinition or Cluster (`raft::changes_access`, which looks into a Signed
  entry's command), and any `Import`. A `Patch`, `Status` or `Report` is not one: each sets
  a status, never a spec, and access reads spec (what it reads of a Node's status, its
  address, `ca` and `view`, is the node's own, held by layer 2). A refusal applies nothing
  and is audited as `signed`, with the keys it touched as its targets. An open cluster, and a store below format 4, take
  them as before: the hook decides nothing until `Store::checking()`.
- **The certificate route writes its Identity Signed.** The admin signs
  `POST /v1/identities/NAME/certificate` at the CA node's local socket, with the body
  `{"publicKey": PEM}`: the key the person made (`kith identity cert` makes it on the
  person's machine, and only its public half is sent, so the CA node never sees the private
  half; the reply has no key). The CA node signs that key and writes the Identity (with its
  `publicKey`) as a Signed entry around the request. That entry is taken only from store format
  6 (`KEY_SENT_FORMAT`, which is `kith_store::GUARDED`, raised by `MarkGuarded`): a build
  before it refuses every body there, so below 6 the route refuses the key before anything is
  written, the leader refuses to propose it, and `certified` refuses it at apply, all with the
  same message. The command still works with `--node-key` (the node makes the key, as before).
  Unsigned requests are bare Applies, which every build decides alike, so they are not gated.
  Every node takes it through `certified`:
  one `Apply` of the Identity as the store has it, with only a valid P-256 `publicKey`
  changed, and that key the one the admin signed. A forged or changed entry is refused. An
  empty body is still accepted, as older clients send it: the node makes the key, and the
  reply carries it. The route is signed and relayed as an entry, not as the request: a CA
  node that does not lead passes the signed entry to the leader, which admits it before it
  is logged (`admit_before_logging`, the same check every node makes at its apply), and the
  apply decides again. The route answers only on the CA node, which holds the CA key.
- **A signed write sent to a follower over TLS** is relayed as it came (method, path, body
  and header unchanged), and the leader writes it Signed; both nodes apply it alike. Bare,
  the follower and the local socket refuse it, as in layer 1.
- **A node signs its own writes (slice 5, `own_writes`):** under `required`, a node's ACME
  secret, the scheduler's Volume and a cron Job are `Signed` by the node's own key, header
  `who=node:<name>`, path `/v1/own`, carrying `key=<P-256 point>`. The point is accepted only
  when its fingerprint is the one in that Node's `status.certificate`, so another node's key
  is refused, and so is a worker's. The body, parsed, must be the command (compared as values,
  not bytes); the command must be the work of the node that signs it (`made`): the leader's
  scheduler makes a Volume (new, for a claim that says `provision`, all of what
  `volumes::made_for` builds) and its cron a Job (new, all of what `cron::job_for` builds, bar the
  time a kube CronJob's Job is stamped with); a Secret (the ACME account or an exposed host's TLS
  secret) is the leader's, or a non-leader control node's whose own status says it serves ingress
  and whose `spec.ingress` the admin set, which never overwrites the account that is there.
  The nonce is taken once, and a
  retry signs again with a fresh one; a node that cannot sign fails the write under `required`
  rather than send it bare. `own_writes::checked`
  is a pure function of the store and the entry. A follower forwards its signed entry to the
  leader, which accepts it only from the control node named in `who`. Callers use
  `raft::submit_node`. A bare Patch that names a Node's `certificate` or `raftId` is refused at apply
  (`access_sign::bare`) even where it leaves the value as it is (stricter than Status and
  Report below: a Patch has no reason to name either), so a taken node cannot take another's
  identity; so is a bare
  `Status` or `Report` on a Node that leaves either different from what the store holds
  (a Status replaces the status, a Report merges it, and `own_writes` reads the node’s signing key from
  `status.certificate`), where one that leaves them as they are is a normal status and is
  kept. No HTTP route builds a Status or Report for a Node (a worker's is checked by
  `worker::checked`, which refuses one); the guard is for a taken leader's append. Without
  `required` the writes stay bare, as before.
- **What stays bare:** a status `Patch`, a `Status`, a `Report` (but for a Node's
  certificate or raft id, above). Snapshots and membership entries have separate checks
  described above. The forge VM test is slice 4. Slice 5 adds a bare
  Node-certificate Patch and a signed scheduler Volume to it.
- **Slice 6 (T-0850): the rest of the spec writes.**
  - **What is signed.** Under `required` the node's own controllers sign what they derive
    (`raft::submit_node`, or `raft::as_node` where the write goes through `Shared::write`): a
    Release's and a Source's renders and prunes, the registry's fetched Package, the update's
    cordon, a wasm (custom-kind) controller's writes, cron, the device, image and backup
    records, the NodeKey, a wiped Volume and a node's registration.
  - **Held at apply, in one place.** `own_writes::signed` holds each to its owner on every
    node: it calls `releases::writer_may` for every resource the write touches (the owner is in
    the store, and the write is within its writer's rights), refuses to overwrite a resource
    another owner holds, and for a write with no owner falls to the layer 2 `rules`.
  - **Three limits on what a node-signed write may name as its owner (T-1084).**
    - It never changes access (a Role, a RoleBinding, an Identity, a KindDefinition or the
      Cluster, applied or deleted): `writer_may` asks only that the writer may write it, not
      that the Release renders it, so a taken leader could have named a Release whose writer
      may. The kinds that reach the mesh or the network policy (AccessLevel, RemotePeer,
      NetworkPolicy, Exit) are refused as well, applied or deleted. Secret and Backup stay: a
      chart renders both, and the owner's writer must hold them.
    - A fetched Package is one that a Release asks of that Repository by name and version, and
      does not overwrite one that is another's or nobody's (the whole `NAME@print` it says,
      and it names no writer).
    - A missing owner's leftovers are deleted only where a Release, a Source or a
      KindDefinition's kind could have left them.
  - **The owner's writer is the one it says.** A Release or Source a node-signed write names as
    owner says the writer and key its owner says (`kith.dev/written-by`,
    `kith.dev/written-key`; `sources` copies both onto what a Source brings), else a taken
    leader could name a Release written as the admin and then write anything as that Release.
  - **What `within` asks.** The render refuses every cluster-scoped kind and a Release, a
    Source or a KindDefinition (`releases::render`, `controllers::desired`), and keeps a
    Release in its namespace; but that is the render's, and a taken leader signs what it
    likes. So the signed path asks the same itself (`own_writes::within`, after `writer_of`,
    whoever wrote the owner: an admin's writer may write anything, so `writer_may` alone would
    let it through): a namespaced kind, in the owner's own namespace, no status, not the values
    releases are given, and no Release, Source or KindDefinition from a Release or a controller
    (a Source: no Source). Only a Source in `kith-system` may make what is in no namespace (an
    OSRelease, an UpdatePlan), as `sources` lets it.
  - **Custom-kind owners.** A custom-kind owner (a controller) is written by its
    KindDefinition's writer, as the controller proposes; its own resource may be owned (a
    Release makes a GameServer, whose controller makes a Workload), and I kept that chain,
    which is what the controller path does: each step is held to `within` and to that writer,
    so it cannot leave the namespace nor make a Release, and what it may make is what the
    KindDefinition's writer may. The bound, plainly: a taken leader can sign anything the
    KindDefinition's writer may write in the namespace of the owner it names (any namespace
    for an owner that is itself in none), whatever the wasm controller answered: no answer is
    checked, none need exist. The node policy keys (`exec-units`, host network, VMs,
    passthrough) still gate what runs on each node, whoever signed it.
  - **What `within` leaves open, and from which format it does not.** Up to format 5, a Source in
    `kith-system` returns early, so it (and a taken leader that names one) may make any new kind
    that is in no namespace (a Node, a DNS record, a Repository, an OSRelease, an UpdatePlan), as
    `sources` itself lets it, and no cap is applied, so an unbounded number may be signed in the
    owner's namespace. From format 6 both hold no longer: the exception holds only for a Source a
    person wrote (a node's write to a Source it wrote is held to the namespace rule), and a node's
    Apply may give one owner at most 2000 resources, and at most 4000 with what the store keeps
    for it that this Apply does not replace (`own_writes::GUARDED_LIMIT`). A render over 2000
    resources is refused when it is rendered, with its reason (`releases::render`). A Share or a
    public Service stays one that an owner's writer may write. A kind is read however cased.
  - **What a refusal under `required` costs.** A Source that brings a KindDefinition
    (`sources`) and the prune that takes one away, the reaper's delete of an orphaned access
    kind, and a NetworkPolicy a Release renders (the only namespaced kind of these). A person
    applies those, signed, not a Release. A step that would make or prune one of the kinds a
    node never signs (access and network, `own_writes::never_signed`, the one check `signed`
    uses) proposes nothing, and the Release's status says so, once (`releases::refuse_access`),
    instead of every node refusing and auditing the same entry each round.
  - **What remains.** A taken leader can still write, as the writer of an owner that is there,
    any other kind that writer may write, owned by it, and the owner's prune takes it away. The
    table test `own_writes_signed_owned_writes_are_held_to_writer_may_at_apply` names each
    kind. The same entry is refused on every node, and a replay decides alike.
  - **Every other bare write.** Every other bare `Apply`, `Delete`, `Rollback` and `Import` is
    refused at apply (`access_sign::bare`, "a bare write that writes a spec is refused under
    spec.signing: required"); `open` keeps them. The test
    `signed_required_refuses_every_bare_spec_write_of_every_kind_and_open_keeps_them` covers
    every kind; the VM test `access` curls a ConfigMap and forges a bare Apply and Delete, and
    `open` takes the same ones.
- **What it costs:** `kith node claim` (a bare Identity, Role and RoleBinding), a restore
  (`Import`), a kubectl or curl apply, a registry push and an API Blob put are refused under
  `required`; sign them as a change, or set `open` first. A worker node cannot sign, so the
  spec writes a worker makes for itself (its device, image and backup records) are refused
  under `required` too. See Rolling updates for the upgrade order.
  The cordon is checked against the Node as it is (only `unschedulable` and its
  taint change), not by `writer_may`, because a Node carries no writer. The package-pusher
  check is made where the leader fetches, not again at apply.
- **What a taken control node can still do:** a control node the admin set `spec.ingress` on
  (that is how it is let order its own certificates, as a viewed worker is let serve them) can
  still sign a Secret for an exposed host, and the TLS secret that is there (not the account).
  A node whose `spec.ingress` the admin did not set cannot: its own status (`serves.ingress`) is
  not enough. A control node that serves ingress and orders certificates without `spec.ingress`
  set is refused under `required` (the leader's own orders are not).
- **Checked by the leader before it proposes it:** the leader admits a node's own `Signed`
  write before it is logged (`admit_before_logging`), on the store once it has the index the
  node had applied (the `x-kith-applied` header, waited for up to 10 s). So a write every node
  would refuse is refused before it is logged, and audited. Without the header, or past the
  wait, the write is proposed as before and the apply decides, since a store that is behind
  would refuse a valid write. The certificate route's entry is always checked: after the wait,
  on the store as it is, caught up or not, and refused if the check fails. A refused entry
  takes no nonce.
- **What a taken leader can still do:** with a certificate request that has no body (an older
  client), put its own `publicKey` on the Identity: `certified` checks the key is a valid
  P-256 point and that nothing else changed, but not whose it is, as the key is made after the
  signature (see "What stays open"). A request that names its key is held to that key.

## Short-lived node certificates

They were first weighed and left out: a deleted Node ends its certificate at once where the delete is
heard, a copied key renews as the node does, and a cluster that is off past the days would break. They came
later (T-0731), for the one case in which nothing else ends a stolen certificate: a node that is cut
off and never hears of the delete. The first two points still hold; the third is met like this.

- A certificate lasts fifteen days, and the next is asked for after five.
- That it has ended is no wall in the handshake. The node asked lets it in where its own store has the
  Node standing with that very key, and then asks for each request whether it counts
  (`takes_late` in crates/kithd/src/cluster.rs, one function, with a table of every caller and route): for
  what brings nodes back together (Raft's messages, pings, the comparison of voters, the time, the next
  certificate) always, for all else while the node asked is current by its own calls to a majority. While
  it is not, it says so with a 503. A node asks again then with a write of its own, so none of those is lost to a leader
  that was just elected; who signed a write that a node hands on, or writes through a worker, is told, and asks
  again.
- A node that is behind and has no such Node lets it in for Raft's messages alone, and asks the voters it
  knows about it first, as it does for a certificate in its time. Otherwise a machine that joins with a clock
  some days off, or one that was away while another joined that leads by now, would never get the store. (What
  stays: one whose clock is years off that got the voters and not yet the leader's Node, when it is started
  again or half a minute later, asks those voters and can hold them to no key, so their dates count, and it
  gets no further. Set its clock, or join it again.)
- One of ten years counts as ended once it is sixteen days old: a copy of it would be worth ten years
  otherwise. A joined Node that names no key (from before keys were written down) stands by its name for such a
  one, as it did, and not for one that has ended.
- The days do not end a deleted voter with a node that is cut off and counts it, nor a deleted control node with
  the worker that has its view from it. An end would stop the honest survivors of a cluster too: from inside,
  the two are the same.
- A call to another node is held to the key its Node names, so the dates of what answers are not asked.
- One node holds the CA key. With it gone nobody renews, and the others go on by the second point for as
  long as they have a majority, even when all of them were off at once.
- What a node shows as a server is a second certificate, good for 398 days and for nothing else, made anew
  with each short one: a person's client knows no Node to ask, and would be locked out with the days. (Not
  ten years: a deleted node could pose as itself to a person for as long. Not more than 825 days: Apple's
  clients refuse those of a private CA too.)
- A clock that is ahead sees every certificate as ended, and stays in the cluster by the same rules. The node
  with the CA key signs for itself, by its own clock: where the new one would be over already by the newest
  change in its store (its clock says 1970), and before the one it has, it keeps that. Everyone looks at the
  dates of what it is sent, and keeps what it has where the new one has not begun or is over.
- A certificate begins an hour before it is made, for a peer whose clock is behind the signer's.

**Kithds of two ages.** One from before refuses an ended certificate in the handshake. So a short one is
made only once every joined Node has told the CA's node when its own ends, which only a kithd that knows this
does (`ends` in the pings; nothing of it is stored). A node that has not been heard keeps the
cluster at ten years until it has been, and `kith node status` names it. What the node that asks says of
itself is left out: it would get itself one of ten years by that word, and it is the others that would refuse a
short one. A node that goes back to an older
kithd stops saying it: from then on the ones that fall due are made for ten years again, within ten days for every
node. The gap that stays: such a node, and a CA node that is lost in those ten days. The older one
then refuses the others as theirs end, until its kithd is updated.

## When a voter returns

An authentic sequence of signed requests can end before a withdrawal.
Signatures link each operation to its author. Even a linked prefix needs
independent evidence of where the history ends. Votes and acknowledgements
of stored log entries cannot establish which changes a voter applied.
A Node deletion withdraws machine access outside `ACCESS_KINDS`, so a check
of signed access requests alone would miss it.

With signing required, compare with every other voter on return. In a cluster
of three, a returning voter cannot vouch for changes it missed. Asking both
others assumes at most one compromised voter, previously trusted certificate
pins and an independent honest copy that applied the change. Bootstrap still
requires a trusted source. Keep previously confirmed pins locally across a
restart. Also compare the voters seen after catch-up. An approved removal can
retire a pin. Losing the file requires rebuilding from local applied state,
which cannot independently prove what that state omitted.

Normal admission checks still run for log replay and snapshot installation.
The comparison runs separately against the applied state. It asks over
mutually authenticated TLS for evidence at the same log position, including
retained signed requests, access rules and Node identities. A machine behind
that position cannot confirm it. One ahead can only answer if it still has
the same access records and Node identities at the requested position. A
restart, import or snapshot replacement resets that history. Each answer
is limited to 16 MiB. Network waits happen outside the store lock.

Repeat after a contact gap over ten seconds. Elapsed boot time includes
host sleep. A paused virtual machine can have all clocks stopped until
kithd corrects its wall clock. A forward correction over ten seconds
therefore triggers comparison on contact too. Smaller local corrections
and brief elections need no new comparison by themselves. A forward step
by another program more than 250 ms beyond elapsed monotonic time also
starts a comparison. The monotonic time of the last accepted append stays
independent so these checks do not interrupt ordinary worker views.

When the same warning persists, space further comparisons up to a minute
apart. New contact, changed voter pins, another interruption or an installed
snapshot starts a fresh round. Moving log positions update status without
repeating the same warning in the log.

**A returning machine can still act on old rights until it catches up.**
An unavailable or disagreeing voter triggers a status warning and log entry.
The signing route reports `current: false` during comparison or when the
local policy is behind. This is advisory. A previous design held requests,
worker views and snapshot installation pending every other voter's reply.
That stopped a healthy majority after two restarts while a third machine
was being repaired. Ordinary service and leadership now continue throughout.

## What stays open

- **Independent evidence.** A peer holding the same incomplete history
  cannot supply a missing withdrawal. Agreement at one position says nothing
  about later changes. Check against independent trusted records. The CLI also
  asks the daemon to read back access changes on the machines it knows.
  That report cannot vouch for a compromised daemon or an omitted machine.

- **The CA node mints.** Whoever takes the node with the CA key
  (crates/kithd/src/pki.rs:261-266, crates/kithd/src/pki.rs:275) can issue any certificate
  (crates/kithd/src/pki.rs:125-160). With layer 3 a new node certificate still needs a Node
  admitted by a signed write, and a new person's still needs an Identity with that key. The
  person's key is now made on the person's machine (`kith identity cert`, T-1407), and the CA
  node signs only the public half it is sent. `issue_user`, which makes the key on the CA
  node, serves the older clients that send no key (crates/kithd/src/pki.rs:144), so the CA
  node still sees the keys those clients are given.
- **Secrets are readable by any control node.** Every control node keeps the whole store.
  Nothing here changes that. adr-workers.md does it for workers only.
- **A passphrase typed at a taken node.** It is the admin key, taken. Layers 1 to 3 stop a
  taken node the admin does not sign at.
- **Other snapshot contents.** The access and voter checks cover only part of a snapshot.
  The leader still supplies workloads, status and ordinary resource data. A new replica
  needs a trusted first copy. Losing contact with a majority can still stop writes.
- **Choices within the rules.** A taken leader schedules and renders within what passes.
