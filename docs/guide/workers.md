# Test workers on every machine

A test runner on one machine can hand its work to the other machines of the house: a worker on
every node of a kith cluster that takes only the CPU that node leaves, and `kith exec` to put a
tree in and run a command there, from any machine that reaches a node (`--server NODE:7443`, or
a [context](access.md#contexts-a-name-for-a-cluster)).
[examples/sampo-worker.yaml](../../examples/sampo-worker.yaml) is the worker: a NodeWorkload, so
one copy on each node, and one on a node that joins later.

The sending machine needs the `kith` that speaks TLS ([Use kith from a laptop](access.md#use-kith-from-a-laptop));
the default build says `built without the remote feature` to `--server`:

```sh
cargo build --release -p kith-cli --features remote && install target/release/kith ~/.local/bin/kith
K="kith --server NODE:7443 --identity DIR"     # DIR: the identity's ca.crt, NAME.crt, NAME.key
$K exec sampo-worker-n0 -- python3 -c 'import sys; print(sys.version)'
rsync -a --delete -e "$K exec" tree/ sampo-worker-n0:/work/ID/
```

A [context](access.md#contexts-a-name-for-a-cluster) saves the two flags. The lines below are
as a node runs them; elsewhere `$K` goes where they say `kith`:

```sh
kith apply -f examples/sampo-worker.yaml
kith get nodeworkload/sampo-worker -o yaml        # status.nodes: which copy runs on which node
rsync -a --delete -e 'kith exec' tree/ sampo-worker-n1:/work/   # the tree in (only what changed)
kith exec sampo-worker-n1 -- sh -c 'cd /work && python3 -m pytest -q tests/a'
```

- **`kith exec POD COMMAND…`** runs the command in a running container, on whichever node runs
  it: kith's input goes to it, its output and error output come back apart, and its exit code is
  kith's. With a terminal at both ends it gets one. `-c` names a container, `-n` a namespace. A
  pod is `NAME-N` for replica N of a Workload and `NAME-nN` for copy N of a NodeWorkload. It takes
  the `exec` right on what runs it (on a NodeWorkload, also on `Node`: its containers run as the
  node's users); a NodeWorkload's `exec` unit is a process of the host, which it does not enter.
- **Many at once.** A caller has 32 exec sessions open at a node (64 in all), counted at the
  node it reached and again at the node that runs the pod; one more is refused (`429`, "end one
  first"), not queued. While a command runs, a client that reads slowly only holds it back. Once the
  command has ended, a client that takes none of what is left of its output for 10 s loses the
  rest, and its exit status, and the connection is closed. A node takes 8 TLS handshakes at a time from one address and hangs up on
  the rest, which `kith` tries again for up to its `--timeout` (30 s). A copy has its node's cores up to
  `resources.cpu`, so more commands in it at once than that only wait on each other. A command
  starts with 1024 open files and may raise that to the node's limit itself:
  `sh -c 'ulimit -n "$(ulimit -Hn)"; …'`.
- **A tree in.** rsync runs its far end through `-e 'kith exec'`, so a second copy sends only
  what changed. `tar c . | kith exec POD -- tar x -C /work` works too, and needs only tar; a
  Volume of a node's (`kith volume put`) is the way for a tree several units share. Nothing
  removes old trees from `/work`: the client does, or `resources.storage` bounds the copy.
- **Its Python** is the image's tag: name the exact version of the machine that sends the work
  (`python3 --version` there), so a test sees the same interpreter on every node.
- **git and rsync** are unpacked from Debian's packages into a scratch of the copy's when it
  first starts (about 100 MB, once: the scratch outlives a restarted container), and `PATH`,
  `LD_LIBRARY_PATH` and `GIT_EXEC_PATH` point there. That needs no root it can write: a
  container's root is read-only, and so is a pod's where a kithd that is not root runs on a
  kernel that refuses an overlay in a user namespace (linux-hardened does). `/work` is a scratch
  too.
- **A home of its own.** A scratch is anyone's to write (mode `1777`), and some programs refuse a
  home directory that is. One that is `private` is the container's user's alone, mode `0700`, and
  each copy has its own:

  ```yaml
  apiVersion: kith.dev/v1
  kind: NodeWorkload
  metadata:
    name: worker
  spec:
    template:
      containers:
      - name: worker
        image: busybox:1.37
        command: [sleep, "86400"]
        env:
        - name: HOME
          value: /home/worker
        volumeMounts:
        - scratch: home
          path: /home/worker
          private: true
  ```

  The scratch survives container restarts and goes away with the copy.
  Add `memory: true` to the mount to keep it off disk.
  A kithd from before `private` cannot read
  the template and stops the copies it runs, so bring every node up to date before you apply it, and
  take the field out again before a node goes back.
- **Out of the way.** `priority: idle` gives each copy `cpu.idle`, the lowest `io.weight` and a
  `memory.high` at its `resources.memory` ([idle work](workloads.md#idle-work)), so the node's
  own programs come first; `resources.cpu` is a hard `cpu.max` on top, on every node alike.

### Machines that are not kith OS

kithd runs as a user's systemd service on a distribution that has one (README, "First run"),
with the user's own cgroup given to it ([dist/kithd.service](../../dist/kithd.service)):

- **systemd before 254** (Debian 12 has 252) has no `DelegateSubgroup`: drop that line, and
  start kithd through a script that moves itself into a child of the unit's cgroup first, so
  its containers go beside it inside the unit.

  ```sh
  #!/bin/sh
  g=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
  mkdir -p "$g/supervisor" && echo $$ > "$g/supervisor/cgroup.procs"
  exec "$HOME/.local/bin/kithd" "$@"
  ```

- **Two kithds of one user** (a test node beside the real one, say) each put their containers in a
  cgroup of their own, `runtime-` and a hash of their directory, below the user's: the same
  container id in both never shares a cgroup, so one's cleanup cannot end the other's container.
  A kithd from before keeps the containers it started where they are, until they end. A unit's
  `cpu.idle` class ranks among the units of its own kithd, as root's do among the units of `/kith`:
  the kithd's cgroup has normal weight beside the user's own processes.
- **The io weight** needs the `io` controller in the user's cgroup, and systemd gives a user's
  manager `cpu memory pids` only. As root, once: a file
  `/etc/systemd/system/user@.service.d/delegate.conf` that says `[Service]` and
  `Delegate=cpu cpuset io memory pids`, then `systemctl daemon-reload`.
- **Linger** keeps the service up with nobody logged in: `loginctl enable-linger USER` (as root).
- **An LXC container** (Proxmox's too) needs cgroup v2 with its controllers handed in and user
  namespaces, which an unprivileged container with `nesting=1` has (one that runs Docker has
  them already). Nothing else: a rootless kithd's containers make no device, mount nothing of
  the host's, and share the container's network.
- **Ports.** A node listens on 7443 for the others (`--listen 0.0.0.0:7443`; the first node also
  `--advertise ADDRESS:7443`). The node's registry takes 127.0.0.1:5000: where something has that
  port already, `--registry-port` says another, or 0 for none.

### Machines on networks that cannot open connections back

A node is reached at the address its join came from, on the port it serves; the first node at
its `--advertise`. Where a firewall lets one machine open connections to the others but not the
other way (a server network beside a desk's), make that machine the first node and give every
node `127.0.0.1` on a port of its own, carried by ssh connections that machine opens:

| Node | Serves on | Starts with |
|---|---|---|
| desk (first) | 7444 | `--listen 0.0.0.0:7444 --advertise 127.0.0.1:7444` |
| a | 7443 | `--listen 0.0.0.0:7443 --join 127.0.0.1:7444 --token …` |
| b | 7445 | `--listen 0.0.0.0:7445 --join 127.0.0.1:7444 --token …` |

```sh
# on desk, one each, kept up (a systemd user service with Restart=always):
ssh -N -R 127.0.0.1:7444:127.0.0.1:7444 -L 127.0.0.1:7443:127.0.0.1:7443 -R 127.0.0.1:7445:B:7445 A
ssh -N -R 127.0.0.1:7444:127.0.0.1:7444 -L 127.0.0.1:7445:127.0.0.1:7445 -R 127.0.0.1:7443:A:7443 B
```

Each machine then reaches every node at `127.0.0.1:PORT`: its own directly, the others through
desk. The nodes still prove membership to each other with the cluster's certificates; ssh only
carries the bytes. `kith get node` says `ready at 127.0.0.1:PORT` for each.
