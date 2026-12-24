# Storage

A `Volume` is a directory on one node. A container mounts one by naming it, or a `VolumeClaim`
bound to one, in its `volumeMounts`:

```yaml
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: db-disk }
spec: { node: n1, path: db, size: 20Gi }
---
apiVersion: kith.dev/v1
kind: VolumeClaim
metadata: { name: db-data }
spec: { size: 10Gi }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: db }
spec:
  template:
    containers:
      - name: run
        image: example/db
        volumeMounts: [{ volume: db-data, path: /var/lib/db }]
```

- The workload runs on the volume's node only, unless the volume is `shared` (below). Volumes on
  two nodes, or a `DeviceClaim` on another node, leave it unplaced (`unschedulable` says why).
- A claim takes the first Volume (by name) of its namespace that is free, big enough, on a node
  matching its `selector`, and `shared` if the claim asks (`status.volume` and `status.message`
  show the pairing). If its Volume is deleted it takes no other: make the Volume again, or
  delete the claim and apply it again.
- `provision: true` on a claim with no Volume makes one of its name and size on the ready node
  with the fewest Volumes. Whoever applies such a claim must be allowed to apply a Volume.
- Once every node runs store format 6, `kith delete Volume/NS/NAME` (and `docker volume rm`) is refused with 409 while
  a Workload, Job, CronJob or NodeWorkload in that namespace uses the Volume: by its name, by a per-replica mount's
  `NAME-0`, `NAME-1`... (only a mount marked `perReplica`), through a claim bound to it (or not yet bound, which counts
  as in use), or as a VM disk. A Job that is over holds nothing and does not count. The refusal names the user and the
  claim it goes through, and is decided in the log, so a mount made at the same time cannot be left without its Volume. A deletion kithd
  makes itself (a prune, a claim that is gone) is not refused: it is as before, and it does not wait for the mount to
  go. Below format 6 the delete is as before.
- Deleting a claim that provisioned its Volume deletes the Volume and its data on its node
  (only the directory kithd made for it; a link inside that points elsewhere is removed, not
  followed), as Kubernetes does by default. To keep the data, put the annotation
  `kith.dev/reclaim: retain` on the claim: the Volume goes and its directory stays, and a later
  claim of the same name that provisions finds that data in its place. A Volume you applied
  yourself is never deleted with a claim, nor is its data: it is free again for another claim.
- The container sees a bind mount (`readOnly: true` for read-only) of
  `<state>/volumes/<namespace>/<name>/<path>`. `path` must be relative, with no `..` or symbolic
  link in it (in `kith-system`, an absolute host path, which is never kithd's own state directory, a
  part of it, or a directory that contains it). A container path that is relative, has
  `..`, or is `/`, `/proc`, `/sys` or `/dev` (or under them) stops the unit. A mount at `/etc`
  stops it too, since it would hide the `resolv.conf` kith binds there: mount under `/etc`, or
  add a mount at `/etc/resolv.conf` (mounts go on parents first, whatever order they are listed in).
  A container that ran with such a mount before fails at its next start. An alias of `/etc` made inside the image is not seen.
- A new Volume's directory is its user's alone (mode 0700): the user of the container that mounts it
  to write. A container that mounts it `readOnly` as another user, here or on another node, and a
  Share of another `uid` read nothing in it until its user lets them in with `chmod`.
- Mounts nest: a Volume at `/data/db` beside a scratch or another Volume at `/data` is mounted under it, not hidden by it,
  whatever order the template lists them in. If the parent is read-only, the child directory must already exist
  inside it. Files previously written there stay on the parent, hidden while the child is mounted.
- A Volume named like a claim is what the claim's workloads mount, even if the claim is bound to
  another Volume. The claim's `status.message` says so, naming the Volume.
- Not yet: `subvolume: true` makes a plain directory; `size` is no quota; an `exec` unit and a
  NodeWorkload mount no Volume (the unit says so; a NodeWorkload's copy has its
  [scratch](workloads.md#what-a-container-is-given)); a writable overlay per container; moving a
  Volume's data when its node changes.

### A claim for each replica

A mount with `perReplica: true` names the *base* of a claim, and replica `i` mounts the claim
(or Volume) `<volume>-<i>`: the claim of a StatefulSet's `volumeClaimTemplates`, which the
Kubernetes layer makes for each replica (`data-db-0`, `data-db-1`, ...).

```yaml
volumeMounts: [{ volume: data-db, perReplica: true, path: /var/lib/db }]
```

- Each replica is placed on the node of its own Volume, so three replicas can be on three nodes.
  A plain mount beside it still puts all of them on its one node.
- A replica whose claim has no Volume, or whose Volume's node is gone, waits (`unschedulable`
  says why) and is never started on an empty directory elsewhere. The others go on.
- Scaling down removes no claim and no data; scaling up again finds them. Deleting a claim is
  what removes its Volume, as above. A claim deleted while its replica is still there is not
  made again until the StatefulSet is applied again, so that replica waits until then. Moving a
  Volume's data to another node is not done.

### Shared volumes

`shared: true` on a Volume lets a workload that mounts it run on any node:

```yaml
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: media }
spec: { node: n1, path: media, shared: true }
```

- The data stays on `n1`; a replica elsewhere mounts it over the mesh (NFS 4.2 over WireGuard)
  under `<state>/remote/n1/<namespace>/<name>`. A workload that also mounts an unshared volume
  goes to that volume's node. Only the cluster's nodes can reach it; a container gets nothing,
  and every node is trusted with it as root.
- It takes the mesh (`--mesh`) and a kernel with the NFS server and NFS 4.2 client (kith OS has
  them); kithd drives the kernel itself and leaves a machine's own NFS server alone. While the
  volume's node is away, a container using it from another node waits (a `hard` mount).
- Not yet: `kith-system`, VMs and non-node machines cannot use one; the data is not copied.

### Shares: a volume for machines that are not nodes

A `Share` gives a Volume to the laptops, televisions and phones on your network:

```yaml
apiVersion: kith.dev/v1
kind: Share
metadata: { name: films }
spec:
  volume: media          # in this namespace
  readOnly: false        # [false]
  uid: 1000              # whoever uses the share is this user on the files [65534, nobody]
  gid: 1000
  nfs:
    clients: [192.168.1.0/24, 192.168.2.7]   # who may mount it over NFS
  users: [ada, grace]    # the Identities that may use it over SMB
```

- **NFS** is served by the volume's node (NFS 4.2, port 2049 of its IPv4 addresses) to the
  addresses in `nfs.clients` only, never the cluster's nodes. `kith get share films -o yaml`
  says the `node` and `path`; on a client, `mount -t nfs4 NODE:PATH /mnt`. Every client is the
  Share's `uid` and `gid` on the files (nobody, 65534, unless you say: name the user a container
  on the volume runs as). One Share gives a volume over NFS (the first by name).
- **SMB** runs on the volume's node. Kith ships a Samba build recipe in
  `packages/nas/image.sh`. From the repository root, build it in the same namespace
  as the share. This example uses node `n1` and the default namespace. The builder
  needs access to Alpine's main and community repositories.

  ```sh
  { echo 'script: |'; sed 's/^/  /' packages/nas/image.sh; } >samba.yaml
  kith package render packages/kith-build --name samba --set node=n1 \
      --set builder=mirror.gcr.io/library/alpine:3.23 --set pod=true -f samba.yaml | kith apply -f -
  kith get image samba-kith-build
  ```

  Wait for the Image to be ready. Set `podPort` to a free TCP port from 1024 to 65535
  so Samba can change groups inside a pod's user namespace. Use a volume on a file
  system that supports id-mapped mounts. Set the package's `uid` and `gid` to the
  owner of the volume's files. The `nas` package defaults to 65533 for both. The
  directory must be writable by that owner for uploads. Avoid 65534 for Samba
  because the image uses it for `nobody`. When upgrading an existing share, check
  the directory owner and set both values explicitly. Changing the package settings
  leaves existing files and their owners in place. In another namespace replace
  `default` in the image name.

  ```sh
  kith apply -f passwords.yaml    # a Secret with a password under each user's name
  kith package render packages/nas --name films \
      --set volume=media --set 'users=[ada,grace]' --set passwords=nas-passwords \
      --set podPort=1445 --set image=localhost:5000/default/samba-kith-build:1 | kith apply -f -
  smbclient //NODE/films-nas -p 1445 -U ada
  ```

  Use the volume node's address for `NODE`. A published port listens on every IPv4
  address of that node. Clients must support choosing the port. Omitting `podPort`
  keeps the original host-network setup on port 445 for images that can run with
  [the node's restricted capabilities](workloads.md#what-a-container-is-kept-from).

  The package makes the Share too (`--set 'nfs.clients=[192.168.1.0/24]'` for NFS beside it).
- A Share's `status` says why it is given to nobody, or where it is (`node`, `path`) and, for
  one that names `nfs.clients`, `served`: whether that node says it serves it (the node lists
  the Shares it serves in its own Node's `status.shares`; `served` is false until it has, and
  while it is down it is what it last said). A Share can have both. If a user
  has no Identity, the Share reports that problem and still lists its NFS address
  and `served` status when its NFS clients can connect. Applying a Share requires
  permission to apply its Volume.
- NFS trusts the client address and has no Kerberos support. Use single addresses
  or a network you trust. Kith refuses ranges wider than a /8 and does not serve
  IPv6 clients. SMB users all write as one user on the volume. A `kith-system`
  Volume cannot be shared.

### Replicas

A Volume can be kept on more than one node, and move when its node is lost:

```yaml
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: data }
spec:
  node: alpha     # where it is to begin with
  path: d
  replicas: 2     # copies in all: this one, and one on another node
  sync: 5m        # how often the others are brought up to date (5m unless said)
```

- The cluster picks the other nodes (`status.replicas`). Every `sync` (at least `10s`), each
  fetches the directory from the node that has the volume (`status.primary`) over the cluster's
  mutual TLS and replaces its own copy; `status.synced-NODE` says when (each replica writes its
  own, so two syncing at once never put the other's time back; `status.synced` is what an older
  kithd wrote, still read). A replica skips the download only when its sync record still
  matches the current primary and the contents are unchanged. Without a matching record,
  it fetches the whole Volume and saves any existing copy as `.PATH.was-TIME`.
- A replica out of contact for `--lost-after` loses its place in `status.replicas`, and another node
  takes it. Back in the cluster it is not a replica, so its sync record goes; when it is given the
  Volume again, its next sync fetches the whole Volume and saves its old copy as `.PATH.was-TIME`.
  Each such outage leaves one more full copy on that node, kept until `spec.keepPrevious` removes it.
- Before upgrading, allow space for another full copy. Earlier versions could leave a
  saved directory after every sync. Check the hidden `.PATH.was-TIME` directories for
  local writes before deleting them or enabling automatic removal with `spec.keepPrevious`.
- When the primary is not heard from for `--lost-after`, the replica that synced last becomes
  primary and workloads that mount the volume are placed there. A node that comes back is not
  given the volume back automatically. Its old directory is kept beside the replica under the
  hidden name `.PATH.was-TIME`. This may be the only copy of writes made after the last sync.
- A replica that the cluster takes off `status.replicas` while its node is away loses its sync
  record then, so when the node comes back and syncs again its copy is saved as `.PATH.was-TIME`
  once more: each such outage leaves one more saved copy. Check them as above, or remove them with
  `spec.keepPrevious`.
- To move the volume back, check `status.replicas` with `kith get volume data -o json`.
  Stop writes first. As an administrator on a control node, run
  `kith volume move data --to alpha` if `alpha` holds a replica. The cluster checks that the
  workloads can move, then asks `alpha` for a final sync. The command reports success only once
  `alpha` is primary. A failed sync leaves the old primary in place. If the command times out,
  check `status.primary`, `status.move` and `status.move-error` before retrying.
- Saved directories stay on disk by default. To remove them
  automatically, set `spec.keepPrevious` on the Volume, for example `keepPrevious: 30d`.
  After each successful sync, the replica removes saved directories older than this age.
- A [drain](cluster.md#restarting-a-node-on-purpose) of the primary's node hands the volume over
  and the workloads that mount it move with it: the cluster asks the copy that synced last (a
  control node's before a worker's) to sync now (`status.handover`), and makes it primary only
  once it says it is current (`status.handover-done`); the old node keeps what it had as
  `.PATH.was-TIME` and syncs from the new primary. A copy that cannot be brought up to date (the sync
  fails, the node is down, no answer in 15 minutes) leaves the volume and its workloads where they
  are: the plan says why (`status.handover-error`), and it is asked again after 60 s, then 5 and
  25 minutes, then every 30 minutes. A node is asked for one volume at a time, so a drain of a node
  with several moves them one after another. The volume goes
  only if every workload that mounts it would then be placed on another node. What the workload
  wrote after that last sync stays in `.PATH.was-TIME` on the old node (a handover is not a
  freeze: stop the workload first to lose nothing).
- **A failover loses what was written after the last sync**, and a copy is the directory as read
  while in use: a database caught mid-write may need its own recovery.
- A restore, a replica's first copy and each sync unpack no more than the Volume's `size` and
  stop with an error when more arrives (no `size`, no cap: a Volume that outgrows it cannot be
  restored from its own Backup).
- After the first, a sync sends what changed: the replica names the pieces (about 1.3 MiB each) of
  the copy it has, and the primary sends the bytes that are in none of them. What is built from
  them must be the primary's archive to the byte, or the whole is fetched. It is sent whole, too,
  while the primary runs an older kithd, and when it is smaller than two pieces. Both nodes still
  read the whole volume when something changed, and the primary at every `sync`: choose a longer
  one for a large volume.
- Not yet: a replicated Volume cannot be `shared` or in `kith-system`.

### Encrypted volumes

A Volume can be kept encrypted on its node's disk, with its key held by the other nodes:

```yaml
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: vault }
spec:
  node: alpha
  path: data
  size: 20Gi        # needed: the volume has all of it from the start (8Mi at least)
  encrypted: true   # said when the Volume is made
```

- On its node the volume is one file of that size, opened through dm-crypt (aes-xts, a 512-bit
  key) and mounted where the volume's directory would be.
- **The key is never on the volume's node's disk.** Other control nodes keep copies and hand the key
  to the volume's node alone, over the cluster's mutual TLS, each time that node opens the
  volume. A disk taken from the node has the file and no key. **When a node's disk is lost,
  delete its Node** (`kith delete node/NAME`), or `kith node lock NAME` if its state is
  encrypted. The other nodes then stop handing out its keys.
- A control node with a [state lock record](os.md#encrypted-state) wraps each key copy with
  its own lock secret. The copy belongs to one volume on one node. Keep that record safe.
  A control node with plain state and no lock record keeps the key in plain form. Protect
  its disk and any backups of its state accordingly.
- **Before upgrading**, check that another control node can supply the key and keep a
  recoverable backup. At startup a holder with a lock secret converts its plain copies to
  format 2 if it has no wrapped copies yet. Once it has a wrapped copy it refuses any
  remaining plain ones until the volume's node sends the same keys again. Allow this to
  finish before restarting the owner. **Do not roll back the last compatible holder.**
  Older daemons can report a format 2 copy as missing. Losing all readable copies makes
  the volume inaccessible.
- Until it is open, a workload that mounts it does not start and says so. **A cluster of one
  node cannot have an encrypted volume**; if every node that keeps the key is gone, so is the
  volume.
- While it is not open, `status.reason` says why (no node has handed over the key, or the key
  the cluster keeps does not open the file), and `kith get volumes` shows it beside the state.
- **Reapply a deleted Volume within a day to recover it. After that, deletion can be
  permanent.** Once the volume has been absent for a day, its node closes and unlinks
  the file. If it is still in use, the node retries later.
- Other control nodes keep the key while the owner reports the file and stays in contact.
  They erase their copies after the owner reports the file gone for a day. A full day
  without contact with the owner can also expire a copy while the Volume is absent.
  This includes a node that is powered off or isolated from the cluster.
- The timer survives restarts. A node without a known leader defers deletion, and so does one
  whose cluster does not confirm within 5 seconds that the node is up to date (its log says so
  once). Keep the system clock accurate across restarts because elapsed downtime counts toward
  the day. Reapplying a Volume cancels deletion once the node sees it.
- An Image of the volume is unencrypted, and so is a Backup unless it says `encryptedWith`.
- Raise `size` and the volume is that big once its node has restarted: it stays open while the node
  runs, and grows when it is opened. Where the disk has no room for it, or its file system cannot be
  grown, it opens as it was, and the Volume's status says so. A smaller `size` changes nothing.
- It cannot be `shared`, have `replicas`, or be in `kith-system`.
- kith OS provides a seed file system. Without the seed, kithd looks for `mkfs.ext4` in
  absolute directories on its `PATH` and runs it with an empty environment. If `PATH` is
  unset, it searches `/usr/sbin:/sbin:/usr/bin:/bin`. An empty `PATH` disables the search.
  Tested in VMs (`sh ci/vm.sh --test share`).

### Blobs

Bytes the cluster keeps by what they are, on more than one node:

```sh
kith blob put backup.tar          # prints the name the bytes are kept under
kith blob get NAME -o backup.tar  # from any node, whichever nodes hold them
```

- A blob's name is the first 62 hex digits of the BLAKE3 hash of its bytes, so the same bytes
  put twice are one file. `put` makes a `Blob` resource (`spec.copies`: 2 unless `--copies`
  says) and answers once the bytes are on the node asked; the other holders fetch them within
  seconds over the cluster's mutual TLS and write themselves into `status.nodes`. A copy that
  does not hash to its name is thrown away; a holder not heard from for a minute is replaced.
- Reading needs `get` on `Blob` in its namespace, putting needs `apply`; a Blob cannot be made
  with `kith apply`, so knowing a name lets no other namespace read it.

#### Limit uploads in a namespace

Set `spec.blobs` on the Namespace to a positive whole number of bytes.
For example, `blobs: 10Gi` allows 10 GiB of distinct content. Omit the
field to leave the namespace without a quota.

- **What counts.** Kith adds up the sizes of the namespace’s Blob resources.
  Each Blob counts once, even if you upload it again or several nodes hold
  a copy. Each namespace has its own quota.
- **Changing the limit.** Lowering it keeps existing content. Backups and
  image builds can still create Blobs. Their sizes count toward the next upload.
- **Deleting a Blob.** Its quota becomes available immediately. Removing the
  file from disk can take longer.
- **Simultaneous uploads.** The store checks the quota again when it records
  an upload. If two writers compete for the last space, one can get a quota
  error after sending all the bytes.

Leave room on disk for temporary files, other namespaces and replicas.

#### Uploads, downloads and copies

- The CLI streams uploads and downloads. When the cluster requires the admin’s signature,
  a local upload must fit in memory so the CLI can sign it before sending. The limit for that
  upload is 64 MiB. Larger uploads stop before any blob bytes are sent.
- With `-o`, a regular file is replaced only after the whole reply arrives. The new file is
  private to the user. Choose a writable file in a directory where you can create files.
  Standard output, pipes and character devices receive bytes as they arrive.
- Each node can fetch up to three missing blobs at once during background replication.
  Requests for the same blob still share one transfer.
- Each node checks one stored file at a time in the background. It waits a day between
  passes and starts a fresh pass after a restart. If a file no longer matches its name,
  the node removes its damaged copy. A node meant to hold the blob then requests it from
  a peer. Recovery requires another good copy.

### Files in and out of a volume

```sh
kith volume put data ./nextcloud-data    # what is in the directory, into the Volume `data`
kith volume put data ./config.php        # or one file, under its name
kith volume get data ./copy              # what is in the Volume, into a directory
tar -cf - -C /srv/app . | kith volume put data -   # a tar you make yourself (`get … -` writes one)
```

- The node that has the Volume does it, whichever node is asked, as one tar stream (`kith` runs
  the machine's own `tar`). A put adds to what is there: a file replaces one of its name,
  nothing else is touched. It arrives first in `.kith-put` and is moved in when the whole stream
  was good, so a refused or cut-short put leaves the Volume as it was. A running container that
  changes the Volume's directories meanwhile can leave a put half moved in: stop it first.
- Files, directories, links and hard links go in, with modes (less setuid and setgid) and times.
  The owner is not carried: they are the user's that the Volume's directory is, the user of the
  container that mounts it (see [What a container is kept
  from](workloads.md#what-a-container-is-kept-from)).
- Refused, with the entry's name: a path that leaves the Volume or goes through a link, a
  device, a pipe, a sparse file, a file where the Volume has a directory or the other way round,
  more bytes than the Volume's `size`, and whatever would leave the node's disk under 64 MiB
  free. A link that points out of the Volume is left out, and the reply names each.
- Both need `apply` on `Volume` and on `Workload` in the namespace: whoever may run a workload
  that mounts the Volume reads and writes the same files. Each is in the audit log. A
  `kith-system` Volume is neither read nor written this way. Unpack a get as an ordinary user,
  not root, which would keep the owners and setuid bits of whatever ran there.
- Not yet: no path inside the Volume to put into or get from.

### Backups

A `Backup` archives a Volume every so often and keeps the last few:

```yaml
apiVersion: kith.dev/v1
kind: Backup
metadata: { name: nightly }
spec:
  volume: data      # a Volume in this namespace
  every: 24h        # a number and s, m, h or d
  keep: 7           # how many are kept (7 unless said)
```

- To run daily at 03:00 UTC, replace `every: 24h` with `schedule: "0 3 * * *"`.
  Choose exactly one. A new Backup takes its first copy right away. Later
  copies follow the interval or the [CronJob](workloads.md#cronjobs) schedule in UTC.
  After a gap the node makes at most one catch-up copy for scheduled times
  in the last eight days. A copy is made an hour apart at least: an `every`
  under `1h`, and a schedule that fires more often than hourly, are refused.
  A scheduled time that falls within an hour of the last copy is made once
  that hour has passed.
- Run `kith backup now nightly` to request a copy at the next controller check
  (normally within ten seconds). The command waits for the new archive or a
  failed attempt. Requests that overlap can share one copy. Use
  `kith backup now nightly --timeout 300` to wait up to five minutes.
  Timing out leaves the request pending. Check `kith get backup nightly -o json`
  before asking again. You need permission to read and apply the Backup and
  to read Volumes and Secrets in its namespace.
- The node the volume is on makes a tar of its directory when one is due and keeps it as a blob
  (`copies`, 2 unless said). `status.backups` lists them, oldest first (`at`, `size`, `blob`).
  One that fails says why in `status.message` and is tried again in ten minutes.
- To an S3-compatible bucket instead:

  ```yaml
  spec:
    volume: data
    every: 24h
    s3:
      endpoint: https://s3.example.org   # objects are endpoint/bucket/prefix…
      bucket: backups
      prefix: kith/                      # optional
      region: us-east-1                  # optional
      secret: s3-keys                    # a Secret here with accessKey and secretKey
  ```

  Requests are signed (AWS Signature Version 4) and go over `https://` only, to the internet or
  the LAN, not to the node itself, a link-local address or the mesh; redirects are not followed.
  On AWS (an endpoint under `amazonaws.com`) each archive is sent in one PUT, which AWS takes up to
  5 GiB: a bigger archive is refused before it is sent, and `status.message` says its size and that
  limit. It is tried again after `every` (six hours with none), since the archive is made whole each
  time. Other S3-compatible stores are not held to that limit; a multipart upload is not made yet.
  Whoever may apply a Backup chooses where the volumes go, so it needs `get` on `Volume` and
  `Secret` as well as `apply` on `Backup`.
- Kith can make up to three backups at once on a node. A restore waits for
  active archives. Stop workloads using the destination before restoring.
- `kith backup restore nightly` restores the newest archive into the original
  volume. Use `--at SECONDS` to choose an `at` value from `status.backups`.
  You need `apply` on `Backup` and `Volume`. Files keep their owner, mode and
  times, with setuid and setgid cleared.
- `kith backup restore nightly --into spare` writes to an existing Volume
  in the same namespace. The destination determines the node and size limit.
  A restore requires an empty destination by default.
- **`--replace` discards the destination’s current files.** Add this flag to
  the preceding command only if you want to replace the contents of `spare`.
  Kith unpacks beside the old directory, then swaps the two and removes
  the displaced directory. Leave room for both copies. If unpacking
  or the swap fails, the original directory stays in place.
- A file with holes (a VM's disk image) is archived as its data and a map of where it goes: the
  holes are not read, kept or sent, and they are holes again after a restore. A kithd from before
  this refuses to restore such an archive when the file has more than four runs of data, and says
  so. An image's layers, a replica's copy and a download still have every byte.
- An archive holds files, directories and links (never followed); pipes, sockets and devices are
  left out. A volume more than 128 directories deep, or with a file kithd cannot read, is not
  archived: the Backup's status says which.
- Not yet: the archive is of the directory as it is while read, not a snapshot: stop what writes
  to it for an exact backup, and the workloads that use a volume before restoring it. Deleting a
  Backup leaves what it made.

**Smaller, and encrypted.** Both are refused until every node is updated (from store format 11 on: a
node of an older version could not take in a Backup that says either):

```yaml
apiVersion: kith.dev/v1
kind: Backup
metadata: { name: nightly }
spec:
  volume: data
  schedule: "0 3 * * *"
  incremental: true              # only what changed since the last whole copy
  encryptedWith: backup-key      # a Secret here with `passphrase`: 20 characters or more
```

- `incremental: true` keeps what changed since the last whole copy (`since` in `status.backups` says
  which), in pieces of about 1.3 MiB. A copy that would be more than half the whole is made whole, and
  so is the first on a node, one after the passphrase changed, one that goes to another place than
  the last, one when the last whole copy is 30 days old, and every one of an encrypted Volume (what is
  compared is a list on the node's own disk).
  A whole copy stays for as long as a kept one needs it, so there can be one or more over `keep`. If it
  is lost, so are those: raise `copies`, or leave `incremental` out where each copy must stand alone.
  Before each one kithd looks whether the whole copy is there as it was made (it reads a Blob; it asks
  a bucket for the object's length and tag, and reads the object where the tag is another), and else makes a whole one, whose `message` in
  `status.backups` says why. A bucket with a rule that deletes what is older than N days takes the
  whole copy first: give it 30 days more than you keep copies. The keys must be allowed to read: with
  keys that may only write each copy is whole, on the bucket's word alone, its `message` says so, and it
  cannot be restored or cleared away with them. A copy the bucket turns out not to have, or to have
  with other bytes, is an error: what is there of it is removed, and the next try is at the next interval.
  The node reads the whole volume every time, and needs room for the archive beside it.
- `encryptedWith` encrypts each copy before it leaves the node, in the cluster's blob store or the
  bucket. It is an [age](https://age-encryption.org) file: **keep the passphrase somewhere outside the
  cluster**, and with it `age -d nightly-….tar.age | tar x` opens a whole copy with no kith at all.
  Without it nobody opens one. A copy of only what changed (`….changes.age`) cannot be opened that
  way: it takes kith to put together. For the day the cluster is gone, have a Backup without
  `incremental`. A passphrase is one line, of characters that can be typed.
- A restore takes the very file that was made, by its hash in `status.backups`: one that was changed,
  or another copy in its place, is refused. (That hash is compared at a restore only: in between, a
  bucket is asked for length and tag. Try a restore into a spare Volume now and then.)
- To change the passphrase, set `passphrase` to the new one and keep the old one in the same Secret
  under a name that starts so (`passphrase-2025`), until no copy made with it is kept.
- A restore opens the copy on the volume's node, and the archive is in kithd's state directory in the
  clear while it is unpacked.

### Images made in the cluster

The cluster can build a container image and run it with no registry outside it. A build is a Job
that leaves the image's files in a Volume; an `Image` is that volume, packed:

```yaml
apiVersion: kith.dev/v1
kind: Image
metadata: { name: hello }
spec:
  volume: hello-root          # its directory is the image's root
  job: hello-build            # made when this Job has succeeded (leave out: made at once)
  tag: "1"                    # latest, unless said
  entrypoint: [/bin/hello]    # and cmd, env (NAME=value), workingDir
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: hello }
spec:
  template:
    containers: [{ name: run, image: "localhost:5000/default/hello:1" }]
```

- The volume's node packs the directory as the image's one layer and keeps it as Blobs. `kith
  get image hello -o yaml` has the `digest` when it is made, or a `message` saying why not.
  Its `copies` raise the Blobs it keeps when it is made again; they never lower one.
  An image unpacked by an earlier kithd keeps its tree: its marker has no unpack version, and
  nothing unpacks it again on update. Unpacking every image on every node at once would be a
  disk burst on each of them, and a tree that running containers use cannot be replaced under
  them. To take up a fix in such an image, delete the Image that names it (`kith delete
  image/NAME`), let the node's image store drop the tree once no Image names it, and apply the
  Image again, so it is pulled and unpacked anew.
- **The registry** is on `127.0.0.1:5000` of every node (`--registry-port`; 0 turns it off), a
  read-only OCI registry: `localhost:5000/NAMESPACE/NAME:TAG` is the Image `NAME` of
  `NAMESPACE`. It answers kithd's own pull and nothing else on the node: it speaks TLS under a
  certificate and a password that kithd makes for each start, so `docker pull` on a node gets
  nothing. A pull whose layers add up to more than 32 GiB is refused before any layer downloads.
- **The `kith-build` package** renders a Volume on the node you name, a Job that runs your
  script in a builder image with the volume at `/out` (as root), and the Image. Nothing
  privileged builds: no daemon, no nested containers.

  ```sh
  kith package render packages/kith-build --name hello --set node=n1 \
      --set builder=registry.example/tools:1 --set tag=2 --set 'entrypoint=[/hello]' \
      --set 'script=cc -static -o /out/hello /src/hello.c' | kith apply -f -
  ```

- **On another image:** `from: NAME` puts the volume's files on the Image `NAME` of the namespace, as
  a layer more: a file takes the place of the one at its path, and none can be taken away. The
  entrypoint, arguments, variables and working directory are that Image's unless said here (an
  `entrypoint` of its own does away with the other's `cmd`). When that Image is made again, so is
  this one, under the same tag: give it a new one, as nodes keep what they pulled. Once it is made it
  needs the other no more. Its Volume must be on a control node, and `from` is taken once every node is
  updated. An image from a registry becomes such a base with a
  build that copies its own builder, once:

  ```sh
  kith package render packages/kith-build --name debian --set node=n1 --set pod=true \
      --set builder=docker.io/library/debian:13-slim --set 'script=cp -ax / /out' | kith apply -f -
  kith package render packages/kith-build --name app --set node=n1 --set from=debian-kith-build \
      --set builder=registry.example/tools:1 --set 'script=cp /src/app /out/app' | kith apply -f -
  ```

- Kith builds an Image once per spec and Job run. Deleting and recreating the Job
  starts a new run even with the same spec. Nodes keep tags they have pulled, so use
  a new tag for a rollout.
- An Image's `status.message` names a missing Volume or a Job that has yet to succeed.
  A failed build reports the error and the delay before the next attempt. Retries
  wait 1 minute, then 5, then 25, then 30 minutes until a build succeeds.
- What runs in a namespace runs that namespace's Images only: a template in `web` naming
  `localhost:5000/default/hello:1` is not started, and says why. Writing an Image takes leave to
  read its Volume, including when a Release or controller creates the Image.
- Not yet: `docker push` into this registry (it takes nothing from outside kithd), or a registry other
  machines can reach. A Dockerfile is built as below. Not tested: a pull on another node.

**From a Dockerfile, to a registry of your own.** kith has no builder: a Job runs
[buildah](https://buildah.io), as a plain user in a user namespace of its own, and pushes what it made.

```yaml
apiVersion: kith.dev/v1
kind: ConfigMap
metadata: { name: hello-src }
spec:
  data:
    Dockerfile: |
      FROM docker.io/library/alpine:3.20
      RUN echo built > /hello
      CMD ["cat", "/hello"]
---
apiVersion: kith.dev/v1
kind: Job
metadata: { name: hello-image }
spec:
  retries: 0
  template:
    containers:
      - name: build
        image: quay.io/buildah/stable:v1.42
        runAsUser: 1000
        userNamespaces: true       # needs the right `unconfined`: see Who may do what
        command:
          - unshare
          - -Urm
          - sh
          - -ec
          - |
            cd /src
            buildah build --tag localhost/out:1 .
            buildah push --authfile /auth/config.json localhost/out:1 "$TO"
        env:
          - { name: TO, value: "docker://registry.example/team/hello:1" }
          - { name: HOME, value: /tmp }
          - { name: TMPDIR, value: /var/lib/containers }
          - { name: BUILDAH_ISOLATION, value: rootless }
          - { name: STORAGE_DRIVER, value: vfs }
          - { name: STORAGE_OPTS, value: vfs.ignore_chown_errors=true }
        volumeMounts:
          - { configMap: hello-src, path: /src }
          - { secret: registry-login, path: /auth }      # config.json, as `podman login` writes it
          - { scratch: work, path: /var/lib/containers }
```

- That namespace holds one user, so every file in the image is root's, and a `RUN` step that becomes
  another user fails. Name another user at run time with `runAsUser`.
- The node pulls it from there like any other image: `image: registry.example/team/hello:1`.

### Remote apps

`kith run --on NODE|SELECTOR [--via PROGRAM] -- APP [ARGS…]` runs a graphical app on another
node and opens its window on this machine, through
[waypipe](https://gitlab.freedesktop.org/mstoeckl/waypipe) over the mesh. `--on` is a node's
name, or labels (`role=display,zone=lab`) for the first ready Node, by name, that has them;
`--via` names the program that carries the window (default `waypipe`). The command line is
passed as written, never through a shell.

- **waypipe must be installed on both ends** (kith does not ship it). The windows are tagged for
  your compositor as a sandboxed program's (`waypipe --secctx dev.kith.run`, Wayland's
  security-context-v1), so that it keeps them from reading the screen or typing as you. A
  waypipe before 0.9, a compositor without that protocol or another `--via` program does not
  take the tag: the app then starts without it, and `kith run` says so.
- **Who may:** only who may run the node itself: a Role rule with `verbs: [exec]` on `kinds:
  [Node]` and no `namespaces` (`admin` has it). The app runs as kithd's user on the node,
  outside any container, so a right in one namespace is never enough. It is checked on the node
  you ask; the other node accepts the hop only from a cluster node, asks its own store whether
  the caller may, and writes its own audit entry with both names (it takes the first node's word
  for who asked: see SECURITY.md).
- **How:** `kith` asks its kithd for a tunnel (`POST /v1/run`); kithd runs the app under
  `waypipe server`, `kith` runs `waypipe client`, and the two are joined. Either end closing
  kills the app and what it started: each run has its own cgroup on the node (where kithd has
  one delegated to it), so a program that left its session with `setsid()` is ended too. Node to
  node, the connection has TCP keepalive, so a node that vanishes without a word is noticed in
  about a minute. If kithd is killed or restarted, the runs it had are left going until the next
  kithd starts with the same state directory, which ends them and removes what they left (a
  kithd with another state directory beside it keeps its own runs). The command line is in the audit
  log: pass no secret.
- **Exit status:** `kith run` ends with the carrier's exit status (the local `waypipe client`,
  or the `--via` program), not the app's: the app's own status does not cross the tunnel. A
  carrier that a signal ended gives 128 plus the signal. An interrupt (Ctrl-C, SIGTERM) kills the
  carrier, removes its directory and ends with 128 plus the signal.
- **Not tested for real:** this was built and tested against stand-in programs. Real waypipe has
  not been run with it: which side of the pair listens, and what its client exits with, are as
  its manual says.
- Not yet: one `kith run` carries one connection; the app's exit status is not returned.
