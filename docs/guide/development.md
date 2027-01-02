# Working on kith

## Layout

| Where | What it is |
|---|---|
| `crates/kith-yaml` | The strict parser, a serde deserializer that keeps source positions, and a YAML writer |
| `crates/kith-api` | The resource envelope, the built-in kinds, JSON Schemas, and the store (apply, diff, revisions) |
| `crates/kith-cli` | The `kith` command |
| `crates/kith-runtime` | Image pulls and containers |
| `crates/kith-rules` | Test helpers for generating repeatable inputs and finding the shortest sequence of steps that breaks a rule |
| `crates/kith-store` | The replicated store: Raft (`openraft`) with its log in `redb` |
| `crates/kith-dns` | The DNS server: wire format, zones, split horizon, forwarding |
| `crates/kith-sched` | The scheduler, as a pure function from nodes and replicas to a plan |
| `crates/kith-packages` | Packages: templates and values rendered into resources |
| `crates/kith-lang` | kith's own language: its parser and its evaluator, from a `.kith` file to resources |
| `crates/kith-lsp` | `kith-lsp`, the language server for `.kith` files |
| `crates/kith-dm-sys` | The crate of the workspace with the `unsafe` code: device-mapper, loop devices, growing a file system and a partition's new length, by ioctl, for encrypted volumes and kith OS's state |
| `crates/kith-mesh` | The mesh: addresses and peers worked out from the nodes, and the kernel's WireGuard set up over netlink |
| `crates/kith-kube` | Kubernetes objects read as the kith resources they mean, with a table of what becomes of every field: carried over, taken and said to change nothing, or refused |
| `crates/kith-docker` | The Docker Engine API over a Unix socket, for `kith docker serve` (cargo feature `docker`): std only, a thread per connection |
| `crates/regex` | What stands in for the `regex` crate that two dependencies ask for: `regex-lite`, which makes `kithd` 839 kB smaller |
| `crates/unicode-normalization` | What stands in for the `unicode-normalization` crate that `oci-client` asks for: the tables `kithd` already has, which makes it 82 kB smaller |
| `crates/kith-axum` | `axum`, with a `Json` that reads a body by the same code as the rest of `kithd` |
| `crates/kith-tokio` | `tokio`, with a `spawn` that compiles the code around a task once, not for each task |
| `crates/kith-sort` | One compiled sort for short lists |
| `crates/kith-unwind-sys` | The unwinder of the release binaries, which have nothing to unwind by: `unsafe` names for functions that do nothing |
| `crates/kithd` | The daemon: API server, store replica, scheduler, mesh, DNS and Workload controller |
| `sdk/kith-controller` | The SDK for controllers and admission hooks in WebAssembly, with an example (its own workspace: it builds for wasm32) |
| `os/` | kith OS: what builds its image (`build.sh`), an update (`update.sh`) and the installer for a rented machine (`vps.sh`), and the kernel's configuration |
| `packages/` | Packages that come with kith: `web`, `web-kith` (the same in kith's own language), `nas`, `kith-build`, `kith-dev`, `kith-panel`, and the desktops (`gnome`, `hyprland`, `kiosk`, `selkies`) |
| `examples/` | Resources to apply as they are; `examples/session/` is a set of files (a Containerfile, a script, a manifest), and `-f examples/` does not read it |
| `ci/` | The budgets, the benchmark, the VM tests (`vm.sh`), and what measures and photographs the website (`site_numbers.py`, `site_shots.py`) |
| `dist/` | A systemd user unit for agent mode |
| `docs/` | The website (GitHub Pages serves this folder), the pictures the README shows, and `adr-workers.md`, the design for worker nodes (built) |

## Development

Install the WebAssembly target once before running the tests. Without it,
the WASM end-to-end tests skip locally. CI sets `KITH_REQUIRE_WASM=1`,
so a missing target fails the run.

```sh
rustup target add wasm32-unknown-unknown
cargo test --workspace
python3 ci/e2e.py                # the opt-in tests (KITH_E2E=1): clusters, containers, the README's first run; five minutes
cargo clippy --workspace --all-targets -- -D warnings
python3 ci/budgets.py            # binary-size and memory budgets, enforced in CI
python3 ci/bench.py              # the plan's numbers for one node: cached start < 150 ms, 20+ containers under 30 MB of kithd
python3 ci/bench.py --compare    # kith beside Docker: a cached start, a service name's lookup, one request; a runtime that cannot run here says why
```

This repository is public, so what a push would add is looked through before it goes out:
`python3 ci/publish_check.py --words FILE` reads the files at `HEAD` and every commit since
`origin/main` (a secret taken out by a later commit goes out too) for keys, tokens, home folders,
mail and LAN addresses and new authors. It lists the new pictures and files that are not text, for
somebody to open, and the word to say so with (`--seen WORD`). `FILE` is your own list of names that must
stay with you, one a line, kept outside the repository. CI looks at the files alone.

The workspace's tests can run on a kith cluster instead, spread over all its nodes, from a commit
that is not pushed:
`KITH_REMOTE=ADDR KITH_REMOTE_CREDS=DIR sh ci/remote.sh --fan [COMMIT|--tree [CARGO TEST ARGS]]`
(`COMMIT` is `HEAD` unless named; `--tree` is the working tree as it is, a lane's uncommitted
and untracked files too, but no key, certificate or `.env` file; the arguments are `cargo test`'s and `--workspace` unless given), with
DIR holding the cluster's `ca.crt` and a client's `root.crt` and `root.key`.

- **What is sent.** By default, a `git bundle` of `origin/main..COMMIT` goes into the node's
  Volume `ci-NODE`. The node fetches the base commits from GitHub. Set
  `KITH_REMOTE_REPO=bundle` for a cluster without access to the source repository. Both
  `--fan` and `--vm` then send a snapshot of the entire source tree in a single new commit
  without its history. Workers can check it out with an empty cache. Dependencies and
  VM tools may still need network access.
- **The cache.** The same Volume keeps the node's cargo registry, its target folder and the
  checkout, so only what changed builds on a second run. A node whose target folder is over
  `KITH_REMOTE_CACHE_MB` (30000) drops it at the start of a run, and each other cache in the
  Volume at the same size by itself: `os`, `src/target`, `cargo`, `apt` and `xdg`. The copy of the
  image with the VM tests' tools (`vmroot`) has no limit. The Volume stays; its folder
  `volumes/ci/ci-NODE` in the node's state is what to remove to free the disk.
- **The namespace.** CI runs in namespace `ci`, and /dev/kvm is granted only there: every
  Volume, Job and claim the script applies is in `ci`.
- **The split.** Each node lists the workspace's tests (`cargo test -- --list`), keeps the names
  whose hash is its place among the nodes' and runs them (`-- --exact NAMES`, `--no-fail-fast`)
  as a user who is not root, in a pod. Every node builds all of it, so a cold node takes as long
  as one alone; the run time is the longest share's.
- **The result.** One merged report: each node's summary line (tests passed and failed, the
  seconds of its build and of its tests, whether its cache was warm) and `FAILED: NODE: TEST`
  for each failure. The exit is 0, 101 when a test or a build failed, or 2 when a node's Job did
  not run to its end. A second run waits on each node for the first (a lock in the Volume), and
  says so while it waits. While a run waits for its Jobs, each Job's state is printed as it
  changes, with the seconds it took; a connection reset to the API is sent again.
- **No cluster.** With `KITH_REMOTE` unset, or no node answering, `cargo test` runs here with
  the same arguments and exit status, on the working tree.
- **Check it.** `sh ci/remote.sh --self-test` runs offline: the bundle of a commit GitHub lacks,
  shares of 1 to 5 nodes covering each test once, a Job of three nodes against a folder for a
  GitHub, the merged report and the fallback.
- **Out of the way.** Both `--fan` and `--vm` Jobs use
  [`priority: idle`](workloads.md#idle-work) so the node's own work gets first use of CPU and disk.

Measured (2026-12, warm caches, 2581 tests): three kith OS nodes of 16, 8 and 12 threads took
376 s, the slowest share 342 s; the same code on one 16-thread machine at load 26 took 342 s.
In that run the cluster freed the local machine for other work. Kith's workspace gate now
runs `sh ci/remote.sh --tree` on the working tree. Check the merged report for a result from
each node. A local fallback verifies the code but leaves the remote setup untested.

The VM tests (`sh ci/vm.sh --test NAME`) can go to the same cluster:
`KITH_REMOTE=ADDR KITH_REMOTE_CREDS=DIR sh ci/remote.sh --vm TEST[,TEST...] [COMMIT]`.

- **The KVM.** Per node it applies, unchanged on a second run, a Device `ci-kvm-NODE` of the
  node's /dev/kvm (class `other`), granted to namespace `ci` alone, and a shared DeviceClaim
  `ci-kvm-NODE` in `ci` that each Job names. The Job is not privileged: it runs as 1000 in a
  user namespace.
- **The tools.** The Job copies the image's root into the Volume and installs ci/vm.sh's tools
  there with apt (its archives and lists in the Volume too), then runs the test chrooted in it,
  as root of a user namespace of its own. That copy is kept until the image or the list of
  tools changes. `KITH_OS_CACHE`, cargo's registry and its target folder are in the Volume, so
  the kernel builds once per node. Two things differ from a machine of your own: a pod's
  seccomp answers `FS_IOC_SETFLAGS` with "not permitted", which systemd-repart gives up on, so a
  small preloaded library answers "not supported" as tmpfs would; and tar runs with
  `--no-same-owner`, as the user namespace maps one uid only.
- **The split.** The tests are dealt to the nodes in turn, in the order given, and each node
  runs its own one at a time. One merged report names `FAILED: NODE: TEST` for each failure; a test
  that ci/vm.sh skips (no KVM, a tool missing) counts as failed, with its reason: so the tests
  below that skip by design on a Job (`blackout`, `tpm`, `netboot`) keep an all-tests run red.
- **What runs there.** Of the 42 tests `ci/vm.sh --test` knows, the first run on a cluster of three
  nodes (33 of them then) passed 21: alone, image,
  update, modules, disk, rollout, install, vps, access, pods, poddns, nested, outlive, services,
  compose, quota, worker, chaos, home, policy and tunnel (from 30 s warm to 17 minutes for the
  first kernel and image a node builds). rollout gets the checkout's `kith` built first; kube
  goes by `sh ci/kube.sh --vm`, which fetches kubectl and helm. The rest, and why (the fixes
  are made, and not yet run again on a cluster):
  - `init` found no kernel in /boot of a Job, and now boots the image's own (built once, in the
    Volume) when none is there. A Job sets `KITH_VM_BUILD_KERNEL=1` for that; a plain
    `sh ci/vm.sh` with no readable kernel skips, and does not build one.
  - `netboot`, `crypt`, `tpm` and `duress`: the machine installed from the network started
    again into the firmware's UEFI shell, not its disk. Debian's OVMF has a built-in shell and
    no persistent NVRAM. The second start already gave the disk `bootindex=0`; what changed is
    the first start, where the disk now has `bootindex=2` after the network's 1. Whether that
    is what sent the second start to the shell is a guess, and the change is unrun: it needs
    `sh ci/vm.sh --test tpm` and a cluster run before it counts as the fix.
  - `blackout`: the guests find no TPM event log
    (`/sys/kernel/security/tpm0/binary_bios_measurements`) with Debian's OVMF and swtpm, so
    no node seals its key. A Job sets `KITH_VM_NO_TPM_LOG=1`, and with it `blackout`, `tpm`
    and `netboot` skip, with that reason, at the step the log is missing (`netboot` expects the
    log-read error there instead of "this machine has no TPM"). Without it, a run on a machine
    of one's own asserts the TPM texts as before, and fails where its firmware has no log.
  - `share` ("the Share mine does not say where it is") compared a status that has had a
    `served` flag since T-1010: the check accepts it.
  - `kube` ("the claim was refused") is likely the nodes' clocks, hours off; it is not yet
    re-checked, as it waits for the node rollout that carries the clock fix (T-1080).
  - `clock`, `mesh`, `nofile`, `fido2`, `modules-state`, `clockleader`, `handover`, `privilege` and
    `encrypt` came after that run: not yet run on a Job. Nothing in
    them asks more of a Job than the others (`fido2` makes its keys in the guest, on its
    kernel's uhid); a failure there is a difference of the Job to read.
- **The Device.** It is applied only when the cluster has none by that name, or one that is
  wrong (another node or path, or granted to more than `ci`): a second run leaves a right one
  alone. An old Volume `ci-NODE` of the `default`
  namespace (from before Jobs went to `ci`) is not used: remove it with
  `DELETE /v1/resources/Volume/default/ci-NODE`.
- **A pending Job.** A `--vm` Job still pending after `KITH_REMOTE_PENDING` seconds (600 by
  default; at least 1) fails with the DeviceClaim's status message; a fan Job waits as long as its timeout.
  The cache is dropped at the size `KITH_REMOTE_CACHE_MB` gives (30000 MB by default), as the
  fan's is. Both settings must be whole numbers, or the run is refused (exit 64).

Time budgets are medians of five runs on one machine, no VM. `python3 ci/budgets.py --times`
prints them; `python3 ci/budgets.py` holds each to twice the slowest of three medians on main on
the CI runner, rounded up: a ceiling for a regression, not a claim of speed. On a busy machine
each budget is multiplied by its 1-minute load over its CPU count (at least 1, measured once
before the timed runs), so a host shared with other builds does not fail on noise; the CI
runner is quiet, so it holds the budgets as written. A busy machine is also judged on the
fastest of the five runs, not their median (the line says so and prints the median beside it):
each hop waits for a CPU, which slows a run more than the load scales, and the fastest run
waited least, while a regression in kith slows every run. A line reads `ok one DNS answer from
kithd: 2.4 ms (budget 7.0 ms x 1.00 for load = 7.0 ms)`, or `FAIL` and exit 1; a path that
cannot run here (no cgroup of its own for a container, say) is a `FAIL` too, since it has a
budget.

| Time | On the CI runner: the median of five, on three runs on main | Budget |
|---|---|---|
| apply to a running container | 85.3, 88.1, 78.3 ms (before the changes below) | 40 ms |
| a status change reaching a second kithd | 4.7, 4.8, 4.8 ms | 25 ms |
| one DNS answer from kithd | 2.9, 3.1, 3.5 ms | 15 ms |
| boot to ready | 2.5 to 3.7 s to `kithd` answering, in a VM (see `boot` in [ci/compare.txt](../../ci/compare.txt)) | no VM runs in CI |

Numbers to publish come from a machine that does nothing else. `python3 ci/quiet.py --list` names those runs
(beside k3s, up to 3000 containers, the links between nodes); each starts only while the 1-minute load is
under `--load` (4), after at most `--wait` minutes, or not at all (exit 75).

Run `python3 ci/budgets.py --phases` to time 20 starts with the image already on the node.
The script enables `KITH_TIMELINE` for each daemon. Each mark writes `kith-timeline NAME NANOS`
to the log using CLOCK_MONOTONIC. With the variable unset, kithd writes no timing marks.

On the 16-CPU development PC the median time from applying the Workload to seeing it
running fell from **62.93 ms to 16.32 ms**. Repeating the comparison in reverse order gave
17.44 ms for the new build and 64.90 ms for the old one. Each number covers 20 runs of the
static release binaries. The first comparison had a one-minute load of 10.3 for both builds.
The phase medians below are measured independently, so they need not add up to the total.

| Step | Before | After |
|---|---|---|
| CLI and request reaching the handler | 1.66 ms | 1.50 ms |
| Store write (Raft commit and fsync) | 0.42 ms | 0.27 ms |
| Schedule the start | 0.29 ms | 0.18 ms |
| Prepare the unit and parse its image reference | 34.16 ms | 0.02 ms |
| Find the image on the node | 0.22 ms | 0.06 ms |
| Hand off to the runtime | 0.17 ms | 0.03 ms |
| Write and sync the bundle and spec | 0.26 ms | 0.18 ms |
| Fork the build helper | 0.33 ms | 0.12 ms |
| Build with libcontainer (clone3, cgroup and mounts) | 12.75 ms | 9.74 ms |
| Collect the helper | 6.13 ms | 0.11 ms |
| Load container state and set the cgroup | 0.09 ms | 0.07 ms |
| Return to kithd | 0.09 ms | 0.05 ms |
| Start the init process | 0.08 ms | 0.07 ms |
| Commit the status | 0.54 ms | 0.40 ms |
| Observe it with `kith get` polling every 5 ms | 4.94 ms | 3.79 ms |

Common image names and tags take a short path that avoids compiling a regular expression.
Digests and other names outside that subset still use the full OCI parser. The runtime waits
for the helper's process descriptor to become readable and then reaps it. If the kernel
cannot provide or poll that descriptor, the runtime checks for exit every 10 ms. Both paths
keep the same deadline, cleanup and disk syncs.

The local goal is a median under 20 ms. The 40 ms regression budget rounds up twice the
slower local median while we wait for three fresh CI measurements on main (T-0269).

Release binaries are static musl builds: `ring` (C) needs `musl-tools` (Debian/Ubuntu) or
`CC_x86_64_unknown_linux_musl` set to a `zig cc -target x86_64-linux-musl` wrapper.

kithd is linked by the toolchain's own lld with the functions it runs from its start until it
has idled a while first, in the order `crates/kithd/kithd.order` lists. The kernel keeps the
pages around each one a process touches, so kithd idle held 10.50 MB without the order and 4.62
MB with it (`python3 ci/budgets.py`; budget 9.00 MB).

| | |
|---|---|
| **Measured** | Of the binary read from disk, as a node has it: `ci/budgets.py` drops the file's cache and reads it back before starting kithd, so the number is the same right after a build and an hour later. Right after a build, with the file in the page cache as the linker wrote it, the kernel maps fewer pages around each one touched: 8.75 MB without the order, 3.75 with it. On tmpfs the cache cannot be dropped, so the number is that of the file as it is there. The binary is 11.35 MB, as without the order. |
| **Writing it** | `python3 ci/order.py` [updates the startup order](#updating-the-startup-order) on x86_64 Linux. Commit `kithd.order` separately. The `.gitattributes` file marks it as generated so reviewers can collapse it. |
| **Toolchain** | The order is of the one compiler `rust-toolchain.toml` names (rustup installs it): Rust 1.100.0 gave a tenth of these functions other names, and kithd built with it held 5.96 MB, measured right after the build. After naming another, run `python3 ci/order.py` again. With no lld, kithd is linked in the compiler's order with a warning and holds 10.50 MB again (the check then fails, saying there is no lld). |
| **As init** | As the first process of kith OS, kithd does more before it serves (mounts, the state partition, DHCP), none of it in the order file, which is traced from a kithd that is not first and needs no root. What a node does in its first minute is traced: `ci/order.py` asks the traced kithd, on 127.0.0.1, for a TLS request on the node listener, a join token, an apply of a small Workload, a DNS answer and a write through Raft. It says on its console what it holds when told to stop (`kithd: init: told to stop: 10248 kB resident, 8996 kB of it files`), and the VM tests print it: `sh ci/vm.sh --test image`, from the image's own root after one TLS request, 9.3 MB, 8.0 of them files (three runs: 9564, 8924 and 9432 kB; 10.2 to 10.7 MB before the first minute was traced); `sh ci/vm.sh --test init`, from a memory disk and told to stop as soon as it serves, 6.4 MB, 5.4 of them files. No budget holds the VM's number (no VM runs in CI); the 9.00 MB budget is of the build machine's. |
| **Tried, not kept** | Telling the kernel the code is read at random (`MADV_RANDOM`) changed nothing (10.3 to 10.6 MB): the pages it maps around a fault are not read-ahead. Mapping one page a fault where it maps 64 kB (a setting of the whole node, which kith OS leaves) gave 7.7 MB, 5.4 of them code, so most of what kithd holds is code it ran, a page here and there, not the pages around it. Not tried: dropping the pages once it serves, which lowers the number until each is used again. These pages are the kernel's copy of a file, taken back when memory is short; what would lower them is that code linked together too, which the order file does not do yet. |

### Updating the startup order

Run `python3 ci/order.py` when the order check fails, the compiler changes or idle memory
creeps up. A new startup function far from the others can keep up to 64 kB around it in
memory. Rebuild with `sh ci/musl.sh` to link kithd in the new order.

The script builds kithd and traces two starts. It removes each function's breakpoint on
the first hit. It keeps the first run's order and appends functions seen only in the second.

The patterns in `kithd.order` ignore crate prefixes that change with a compiler or dependency
update, the number of an `impl` in its module and the suffix that numbers copies of a function.

- `python3 ci/order.py --stale` reports missing names for each run. It fails if the
  file lacks more than 96 names common to both traces.
- `python3 ci/order.py --check` checks the linked binary in CI. At least 95% of the names
  must still match. At least 80% of those matches and all outlined blocks must lie in
  the first quarter of the code.

### Developing from inside the cluster

[`packages/kith-dev`](../../packages/kith-dev) runs a development workspace on a kith OS node,
alongside a desktop seat if it has one. Choose a node from `kith get nodes` and pass its name
with `--set node=alpha`. **The node is required.** An omitted or empty name stops the render
before it writes any resources.

The Volume holds your checkout and home directory. By default it has one plain copy on that
node and no size limit from the package. With `encrypted=true`, the Volume defaults to **20Gi**.
One long-lived pod mounts it at `mountPath` (also `HOME`) and runs as the `user` you name.
Even when idle, the pod reserves **2 CPUs and 4Gi of memory**. By default it can write up to
50Gi outside the Volume (`reserve`).

Supply your own image with a shell, git, your toolchain and your agent. The package creates
no credentials. If you need them, put them in a Secret and add it to the pod.

- **After its node restarts** the pod starts again with the Volume's files, and nothing that ran in
  it. Name what goes on from there: `--set 'resume="claude --continue"'` runs that command from
  `mountPath` in a tmux session called `resume` each time the pod starts. Include tmux, the
  `xterm` terminfo entry and a UTF-8 locale such as `C.UTF-8` in your image. The package sets
  `TERM=xterm` when you configure a resume command. From a desktop terminal, run
  `kith exec dev-kith-dev-0 -- tmux attach -t resume`. Press Ctrl-B, then `d` to detach.
  After a restart, attach again. The command can recover what it saved on the Volume.
- **To update the cluster from it** give the pod an Identity of its own (`--set identity=dev-roller`)
  that may write one OSRelease and nothing else. You keep the UpdatePlan that names it: a changed
  OSRelease is what makes that plan roll again ([the
  rollout](os.md#rolling-a-release-through-the-cluster)), and who could write the plan could aim it
  elsewhere. With `kith` built with the `remote` feature in the image,
  `kith --server "$(cat /run/kith/identity/address)" apply -f release.yaml` in the pod is
  `dev-roller`'s ([a Workload that calls the API](access.md#a-workload-that-calls-the-api)). You
  apply these yourself; the package makes no right:

```yaml
apiVersion: kith.dev/v1
kind: Identity
metadata: { name: dev-roller }
spec: { workloads: [{ namespace: default, names: [dev-kith-dev] }] }
---
apiVersion: kith.dev/v1
kind: Role
metadata: { name: rolls-dev }
spec: { rules: [{ kinds: [OSRelease], verbs: [get, apply], names: [dev] }] }
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: { name: rolls-dev }
spec: { role: rolls-dev, subjects: [dev-roller] }
```

**Containers of a test's own** need a kernel and a kithd of their own, not the pod's. The pod can start
them: a Job with a [`vms` unit](hardware.md#virtual-machines), applied as its Identity, boots a machine
whose first process starts a kithd and what runs under it, and `kith logs` in the pod reads what that
wrote. `sh ci/vm.sh --test devpod` does it, on a node whose image has QEMU: `ci/vm/devpod.sh` has the Job
and its Role, `ci/vm/devpod-guest.sh` is that first process. The kernel and the initramfs are files on
the node. **Not there yet:** kith's own container tests (`KITH_E2E=1`) as such a Job. Run them with
`sh ci/remote.sh --vm` or `sh ci/vm.sh` (below).

Render, then apply, as two steps: a refused render (an empty node, a name too long) stops the
line, where a pipe into `kith apply` would not.

```sh
kith package render packages/kith-dev --name dev --set node=alpha --set image=registry.example/me/dev:1 \
    --set user=1000 --set 'deviceClaims=[ci-kvm-alpha]' > dev.yaml && kith apply -f dev.yaml
```

For a [workspace that can move](workloads.md#a-workload-that-outlives-its-node), replace
`--set 'deviceClaims=[ci-kvm-alpha]'` with `--set 'deviceClaims=[]' --set replicas=2 --set sync=10s`.
The KVM claim ties the pod to one node. Run builds that need that device as separate Jobs.
Each sync copies the whole home. Both copies are plain on disk, so keep credentials in
Secrets and check where your tools save their login data. After a crash you can lose work
since the last successful sync. A planned drain asks for a final sync before the move.

The release name and `-kith-dev` (the full name, `dev-kith-dev` here) is at most 58 characters.
`--set` reads a value as YAML, so a node whose name is a number (`2`) is a number to it and the
render refuses it: quote it for YAML, `--set 'node="2"'`. `scratch` is not `mountPath` or under
it (the render refuses it): it is the part kept off the Volume.

To take it away, delete the Workload **and** the Volume (`kith delete workload/dev-kith-dev` and
`kith delete volume/dev-kith-dev-work`, in its namespace): the Workload alone leaves the Volume,
and with `replicas` 2 or more its copies keep syncing to other nodes every `sync`, with the
home's files, any login token among them.

Deleting the Volume does not delete its data. kithd removes a Volume's data only when a claim
made it, and this one was applied by hand, so its directory `<state>/volumes/<namespace>/dev-kith-dev-work`
stays on its node and on each copy's node until you remove it there, login token and all. An
encrypted Volume is the exception: its node unlinks the file a day after the Volume is gone, so
reapply it within that day to keep it ([storage](storage.md#encrypted-volumes)).

- **/dev/kvm.** Unset, the claim is `ci-kvm-NODE` for the node you name (as above). Apply the
  Device and the DeviceClaim `ci-kvm-NODE` yourself, in the pod's namespace, as
  [`sh ci/remote.sh --vm`](#testing-on-several-nodes) does for namespace `ci`: that script grants
  its Device to `ci` alone (the Device's `kith.dev/namespaces` label), so for a pod in another
  namespace (`default`, say) the label must name that one too
  ([who may claim what](hardware.md#claiming-hardware)). The pod runs on that node, so
  `sh ci/vm.sh` boots there. `deviceClaims=[]` names none.
- **kith's own container tests are not run by the package.** They start containers, so
  they need a kernel and a kithd of their own. Run `sh ci/remote.sh --vm` from your seat, or
  `sh ci/vm.sh` in the pod on the node that has `/dev/kvm`.
- **What the Volume holds, and what it costs.** It has **one plain copy by default**
  (`replicas: 1`, `encrypted: false`) on its node's disk, so no login token under HOME is spread
  to other disks. For an encrypted copy (the home holds a login token, and the disk of its node
  has the file and no key) set `--set encrypted=true` on kith OS with two nodes or more: an
  encrypted Volume [has no copies](storage.md#encrypted-volumes), so `replicas` stays 1, and it is
  `size: 20Gi`, all of it taken from the start. For copies on other nodes set `replicas` to 2 or
  more **knowingly**: each copy is plain on its node's disk, so a token under HOME is readable on
  every one (keep tokens in a Secret you mount, not in `/work`). A cluster of one node has no node
  for a second copy: the Volume then runs with the one, and its status says so in `short` (`1 of 2
  copies: no other node for the rest`) until a node is there for the copy. Each sync resends the whole Volume, so
  `sync` is long (`6h`) and **`target/`, the cargo registry and rustup's toolchains are off it**:
  the pod sets `CARGO_TARGET_DIR`, `CARGO_HOME` and `RUSTUP_HOME` to `scratch` (`/var/tmp`, the
  container's own disk, which a restart clears). A toolchain the image keeps elsewhere is not
  found there: install one in the pod. The Workload has a bound for that disk, `reserve.storage`
  (`50Gi`: its writable root and scratch together; past it the pod is replaced), so a build cannot
  fill the node's.
- **The node's loss.** With copies (`replicas` 2 or more), the pod restarts on the one that synced
  last, the work as of its last `sync` (commit and push what matters). With one copy, plain or
  encrypted, its node's loss loses the work. The shell is new (`resume`, above, starts what you name).
- **Updating the cluster** is not done by the package, only made possible (`identity`, above).
  With a plan's `selector`, leave the node the pod runs on for last. Not run on a cluster here.

### Testing on several nodes

A plain `cargo test` leaves the opt-in tests out, and GitHub's CI does not run them, so
`python3 ci/e2e.py` is part of every full check before a merge. It names each test that could not run on
your machine (`SKIPPED target: test: why`) and fails when one fails or when the README's first run was
skipped. Before a release, run `python3 ci/e2e.py --release`: the upgrade tests must then run too. Each
stands an older kithd beside today's, built once from its commit and kept in `~/.cache/kith/older`: the last
release's by its tag (`--older REV` names another; while no release has a tag, `UNRELEASED` in the script does).

```sh
KITH_E2E=1 cargo test -q -p kithd --test cluster rig_   # 3 nodes: one behind a NAT, a partition, a heal
python3 ci/e2e.py cluster                               # all of them, with the older kithds an upgrade is tested beside
sh ci/vm.sh                                             # the host's kernel, booted with kithd as init
sh ci/vm.sh --test init                                 # and: it serves, then restarts when told
sh ci/vm.sh --test image                                # kith OS's image: UEFI, verity root, DHCP, state, tampering
sh ci/vm.sh --test update                               # and its two slots: an update, marked good; a broken one, gone back from
sh ci/vm.sh --test chaos                                # three nodes: each cut off in turn, each reset in turn, all reset at once, while writes go on
sh ci/vm.sh --test clockleader                          # three nodes, no time server: one starts 8 h ahead, the others step it back
sh ci/vm.sh --test access                               # three nodes: a RoleBinding deleted while one is cut off; no write after it is kept
sh ci/vm.sh --test fido2                                # a test-build kithd's FIDO2 client against its software key (uhid, hidraw): the hmac-secret each seed says, a withheld touch timed out
sh ci/vm.sh --test pods                                 # two nodes: pods with a network, an address and a root each
sh ci/vm.sh --test quota                                # pods' storage limits held at the write, across a restart
sh ci/vm.sh --test devpod                               # kith-dev's pod: its session after a restart, its Identity's rights, a container in a VM it starts
sh ci/kube.sh                                           # the real kubectl and helm (fetched once, by hash) against kithd
sh ci/kube.sh --vm                                      # and against two nodes, where what they make runs (sh ci/vm.sh --test kube)
KITH_E2E=1 cargo test -q -p kithd init_dhcp             # an address from a real DHCP server (dnsmasq)
sh ci/vm.sh --help                                      # any kernel, initramfs and disk image
```

The `rig_` tests in `crates/kithd/tests/cluster.rs` run again inside `unshare -Urnm` (rootless),
each kithd in its own network namespace with a veth pair to the test's, the router. A node can
sit behind a NAT (SNAT out, only its API port forwarded in, TCP only), its link can be cut and
healed, and `tc netem` latency is added when the kernel has `sch_netem`. Without `KITH_E2E=1`,
user namespaces, `ip`, `iptables` or `nsenter`, a test prints `skipped: ...` and passes. The
edge relay (after 180 s of silence, `QUIET` in `crates/kithd/src/mesh.rs`) is not covered.

`ci/vm.sh`, the launcher the image, installer, update and cluster tests reuse, builds the static
kithd, makes an initramfs whose `/init` is it, boots the host's kernel with it under QEMU and
KVM, and prints the console. `--kernel`, `--initrd` and `--disk` take any other (a disk is
attached `-snapshot`, never written; a `/dev` path is refused). Without QEMU, KVM or a readable
kernel it prints `skipped: ...`, exit 0.
