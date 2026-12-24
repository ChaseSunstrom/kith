# kith OS: kithd as the machine's first process

On a kith OS machine there is the kernel and kithd, nothing else: no systemd, no shell.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../docs/assets/diagrams/os-dark.svg">
  <img src="../../docs/assets/diagrams/os-light.svg" alt="kith OS from power-on: the firmware starts systemd-boot, which starts the newest kernel image that has tries left; the image names the hash of its 6 MB read-only root, of which a changed block is refused; kithd is the first process, reads the config partition and mounts the state partition, the two that no update replaces. An update, one node at a time: an OSRelease signed by the release's key (an update from a stick carries its signature after its last piece, when the image holds release keys) is written into the other slot, the node restarts into it, and it is marked good or the node is back on the old slot after three tries" width="100%">
</picture>

As process 1, kithd:

- mounts `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, the cgroup tree, and the partition labelled
  `state` at `/var/lib/kith` (with none, the state is in memory);
- names the machine `kith.hostname=NAME` from the kernel command line, else `kith-` and the last
  six digits of its first network card's address;
- brings every card up and asks for an address (DHCP, renewed). Where there is none, say
  `kith.ip=10.0.0.5/24,10.0.0.1` (address, gateway) and `kith.dns=9.9.9.9`. A card that comes
  later (plugged in, or its driver loaded after boot) is found within 5 seconds and asks the
  same way, but its lease sets only its own address and the route to its own network: the
  default route, the name servers and the time servers it names are used only if no card that
  is there gave the node one (a card unplugged takes its part with it, so the same card
  plugged in again may give it anew), so a card put on another wire cannot take them over.
  The default route has one owner: a gateway on `kith.ip` keeps it, else the first card of the
  boot that leased a router does, and another card's lease sets its address but not that route
  (its router is not used). The owner lets it go when it is unplugged, loses its cable for two
  scans in a row (a scan every five seconds, so ten seconds without carrier), or its lease runs
  out unrenewed; then the others ask again at once. The card that `kith.ip` gives its address
  keeps its gateway when it has no cable: that card never gives the route up for a lost cable.
  A card that came after the boot holds the way out only until a boot card leases a router.
  Its network must be one of a private block (10/8, 172.16/12, 192.168/16, 100.64/10,
  169.254/16) that overlaps no route the node has; a lease of another is refused and said so.
  The card that had `kith.ip`, plugged in again, gets that address, not a lease. A card that
  came later names the node to the cluster (its address) only when no card of the boot is still
  asking for its first lease (a card is waited for 15 seconds, and after that for as long as
  its link has a carrier: one with no cable never leases, and a late lease refused meanwhile is
  reconsidered when none is waited for). At startup, a scan that finds a card gone
  drops its address. The next boot card with a lease can then name the node. If the
  card with `kith.ip` returns before that choice, its address takes precedence.
  After registration, a control node listening on all addresses remembers the card
  whose lease matches the LAN address the cluster uses. It saves the card and
  address in `published-lease.json` in its state directory. When the lease
  changes, even across a reboot, the node reports its new IPv4 address and
  the same port to the leader before waiting for replication. When the API
  uses the mesh, the leader updates only `status.lan`. The node reports
  once at startup even when its own copy still shows the right address.
  Until the change reaches it, it tries other known control nodes first
  on successive attempts. If a clock correction blocks the signature,
  only an open signing policy allows a retry over authenticated TLS
  without a signature on the report.

  A faster offer on another card does not replace the recorded card at
  boot. Before switching cards, the founding node waits for boot cards
  still requesting their first lease. It waits 15 seconds for a
  card without a lease, and two minutes for one whose link has a carrier.
  With no usable record or the recorded card missing, it then uses its
  current lease. It goes on asking on the recorded card, and goes back to
  that one when it has a lease again, also after a restart. (So a network adapter that was the recorded
  card takes the node's address with it when it is plugged in again on another network: use
  `--advertise` for a node with such an adapter.) A joined node follows a replacement card
  if its lease matches the registered address. If no card matches, as can
  happen behind NAT, a joined node keeps the registered address. To choose
  one explicitly, start the control node with `--advertise ADDR:PORT`.
  Fixed addresses, roaming nodes and workers do not follow a DHCP lease.
  A veth, bridge or tunnel that kithd makes is never asked. (The kernel has PCIe hot-plug, so a card
  put in a slot of a running machine appears; on Intel the IOMMU is off by default, so a PCIe or
  ExpressCard device plugged into a running machine can read all its memory there.) IPv6 on a link is the
  kernel's (router advertisements); there is no DHCPv6;
- keeps the time: a machine has no clock battery to trust, so after the network is up kithd asks
  an SNTP server for the time at start and every hour, and sets the clock when it is more than
  two seconds off. The server is the one you name, `kith.ntp=ADDRESS[:PORT]` (the only one asked
  when set: what a network says is whatever a machine on it sent), or for every node at once the
  Cluster's `spec.ntp` (a node's own `kith.ntp` wins over it; a change is asked within a minute);
  where none is named, the one
  DHCP names (option 42), then the gateway. The cluster's leader (a worker asks its control node)
  is asked too, over the cluster's own TLS. The server you name is followed alone, whatever the
  step, and nothing outweighs it. Before the clock was ever set (it reads before 2026) the first
  answer is enough. After that only that server, or a strict majority of all voters (three at
  least), moves it by any step; the leader and a server the network names move it by ten seconds in
  all, together, which come back at 8.6 s a day, and more is left and said in the status and the log, with what you can do
  ([the time](cluster.md#one-time-for-the-cluster)). A node that runs alone for long, one of two voters and a
  worker should have a server named. A node whose clock is not yet set answers its peers' time
  question with a 503. Each Node's status says its `clock`: the server, the offset and whether it
  stepped it. A step is written to the hardware clock (the RTC, in UTC) too, so a restarted node
  boots with the time it had (not a first answer to a clock that was not set, from the network or the
  leader, unless it is the server you name); a write that
  fails is in the status as `rtcError` and in the log, and the step still counts. A node under the `hardened` policy does not set its clock, either of them: its
  status says the offset and the refusal;
- reads its own arguments after ` -- ` on the command line: `console=ttyS0 kith.hostname=alpha
  -- --listen 0.0.0.0:7443 --advertise 10.0.0.5:7443`;
- collects orphaned processes and says what it says on every console the kernel has;
- stops what it runs, then restarts on Ctrl-Alt-Del or powers off on SIGTERM or the power
  button.

Process 1 is the same binary keeping kithd as a child of its own (`crates/kithd/src/keeper.rs`,
about 120 lines): it reaps what is left to it, writes down how each process ended, and starts
kithd again the moment it ends. What kithd started does not stop with it: pods, containers,
exec units and Jobs keep running, and the next kithd takes each back as it runs (or as it
ended, so a Job's unit is not run again). It serves again within two seconds. What a
restart drops: a container made and not yet started (made again), probes' counts, which
devices are held (SECURITY.md) and what kithd had in memory. If kithd ends ten times in a
minute, it says why and the machine restarts ten seconds later. `sh ci/vm.sh --test outlive`
kills kithd under a pod, an exec unit and a Job and checks all of it.

`sh ci/vm.sh --test init` boots exactly that in QEMU and prints the time to serve.

### The image

```sh
sh os/build.sh --check     # target/os/kith-os.raw (281 MB) and kith-os.qcow2 (19 MB)
sh ci/vm.sh --test image   # boot a copy of it under UEFI in QEMU and check it
```

`os/build.sh` makes a node's whole system without root or touching a disk:

| Part | What it is |
| --- | --- |
| kernel | 6.18, 13 MB, from kernel.org's source at a pinned version and checksum (`os/kernel.config`): no modules, no initramfs; NVMe, SATA, USB and SD storage, the common wired cards, virtio, WireGuard, dm-verity, dm-crypt, KVM, the IOMMU drivers (Intel and AMD). The first build takes ten minutes or so |
| root | a read-only squashfs of about 6 MB: kithd as `/sbin/init`, `kith`, curl's CA bundle. No shell, no libc, no package manager |
| lockdown | the kernel has no kexec (a root workload cannot load an unsigned kernel past verity and the slots) and boots locked down at integrity: no `/dev/mem` write, raw MSR, `ioperm`, unsigned module or hibernation image; `build.sh` refuses a kernel whose `.config` says otherwise |
| verity | the root's dm-verity hash is on the command line inside the one EFI file the firmware starts (systemd's stub, the kernel, the command line), so a changed root is refused block by block |
| disk | GPT: `esp` (systemd-boot, `kith-1-a.efi`), `root-a` and `verity-a`, `root-b` and `verity-b` (empty: an update goes there), `state` (ext4), the only partition a running node writes |

The build is not yet reproducible end to end: kithd is compiled once per run, and systemd's EFI
stub and boot loader come from the building machine.

### A node that needs more: a spec

The image has no driver for graphics, sound or Wi-Fi, and no kernel modules to add one to a
running node. A node that needs one runs an image built for it, from a spec:

```yaml
# os/examples/gpu-amd.yaml
features: [gpu-amd-phoenix]
```

```sh
KITH_OS_VERSION=1.0.1+gpu-amd sh os/build.sh --spec os/examples/gpu-amd.yaml --out target/os-gpu-amd
```

| | |
| --- | --- |
| A feature | a file of its name in `os/features/` (`gpu-amd-phoenix.config`): lines of kernel config merged over `os/kernel.config`, and `# firmware:` lines, what its driver loads. Naming the feature brings both: no file names, no versions |
| Versions | None to choose: the kernel and linux-firmware (`firmware_date` in `os/build.sh`) are the ones this kith pins, as a distribution's release does |
| `firmware:` | Paths or globs in linux-firmware for what no feature knows; built into the kernel too |
| Firmware | Built in, only the files named: a driver starts before any root is mounted, and all of linux-firmware is 640 MB. So a feature is one GPU family, not every GPU of a vendor |
| Refused | A feature there is no file for (the ones there are are listed), a key other than these two, a firmware path linux-firmware does not have |
| The rest | The root, the disk and the update are as without a spec; a spec's kernel is built once and kept, beside the plain one |

The features: `gpu-amd-phoenix`, the GPU of a Ryzen 7040, 8040 or 8000G (Radeon 780M, 760M,
740M), with `/dev/kfd` for compute and the dmem cgroup, so a [GPU share](hardware.md) is a
ceiling there. It costs the kernel 4.2 MB (17.9 MB against 13.5, firmware included), so the
update is 43 MB against 34 and the ESP's two kernels 36 of its 64 MB; the root is the same.
Built and started under UEFI in QEMU, the kernel brings amdgpu up (`amdgpu: Topology: Add CPU
node`) and kithd serves; on a 780M itself it has not run yet.

`gpu-nvidia-pascal`, the nouveau driver and HDMI sound (HDA with its NVIDIA codec) built in, for
an NVIDIA card before Turing (GeForce GTX 10xx, Quadro Pxxx; `os/examples/gpu-nvidia-pascal.yaml`).
Nouveau's display and HDMI sound work on any card before Turing that it knows; the firmware it
brings (`nvidia/gp102` to `gp108`) gives 3D on a desktop Pascal card, GP102 to GP108. There is no
reclocking (the card stays at its boot clock) and no video decode under nouveau, and NVIDIA's own
driver is not part of kith OS. Most of that firmware is named again in linux-firmware's `WHENCE`
(`Link:` lines): `os/firmware.sh` makes the links a glob names, as copy-firmware.sh does, with the
files they point at, and refuses a link out of the tree, a cycle or a glob that names nothing. A
spec for it with `all` is refused (nouveau as modules and built in). Its first real use is a TV
seat: [a TV or kiosk seat](hardware.md#a-tv-or-kiosk-seat).

For [VM units](hardware.md#virtual-machines), add `vms` to the spec or build the example.

```
sh os/build.sh --spec os/examples/vms.yaml --out target/os-vms --check
```

Build on x86-64 with the system QEMU at `/usr/bin/qemu-system-x86_64`, user networking,
`ldd`, SeaBIOS and the virtio network ROM installed. The verified root includes that executable,
its shared libraries and the firmware for a headless q35 machine. These are inputs from the
build host. Use the same package versions to reproduce an image and rebuild when those
packages need updates. The plain image omits QEMU. Both images include KVM for Intel and
AMD. Enable virtualization in the node's firmware and provide the guest kernel or disk
separately. A node running inside another VM needs nested KVM.

`vfio`, to prepare the kernel for handing a PCI card (a GPU, a USB controller) to a virtual
machine: the IOMMU switched on (Intel's, with interrupt remapping) and `vfio-pci` built in
(`os/examples/vfio.yaml`). This feature neither binds a card nor installs QEMU.
Every kith OS kernel, spec or not, has the
IOMMU drivers pinned in `os/kernel.config` (x86's default config already had them), Intel's
off by default as before: nothing on an installed node's command line can turn it on, so the
spec does. Measured: the plain kernel is byte for byte the one it was, 13,489,152 bytes, the
update 34,288,640 and the raw image the same 282 MiB, under its 300 MB budget; the `vfio`
spec's kernel is 13,558,784 bytes (+68 KiB, 69,632 bytes), its update 34,427,904. Booted in
QEMU with a virtual Intel IOMMU (`-machine q35,kernel-irqchip=split -device
intel-iommu,intremap=on`), the plain kernel reads the IOMMU's table and leaves it off, and the
`vfio` one says `DMAR: Intel(R) Virtualization Technology for Directed I/O`, `DMAR-IR: Enabled
IRQ remapping in x2apic mode` and `VFIO - User Level meta-driver version: 0.3`. Passing a real
card through has not been tried: that is on hardware.

A node can say which features it wants itself. kithd matches its PCI cards (`lspci -n` ids) against
the `# pci:` lines of `os/features/` and lists the features that match as `wants` in its Node status.
`kith node features` prints them as a spec, which builds that node's image:

```sh
kith node features n1 > n1.yaml
sh os/build.sh --spec n1.yaml --out target/os-n1
```

A node with no card a feature matches prints `features: []`; a node that runs no kith OS has no
`wants` and the command says so. Only PCI cards are matched. A feature with no `# pci:` line (a
card the catalogue does not list yet) is chosen by hand, as above. A line may give `vendor:*`
instead of a device id, which matches any display card (PCI class 03) of that vendor and not its
audio function, and only one that no feature names by its exact id: `all` has `10de:*`, so a node
with an NVIDIA display card no feature lists wants `all` (nouveau's driver is in it), while a
Pascal card (`10de:1c03`) wants `gpu-nvidia-pascal`, not `all`. A node that also has an AMD Phoenix
or a Pascal GPU and a card of another NVIDIA family (a Turing) wants `all` alone, which build.sh
would refuse with `gpu-amd-phoenix` or `gpu-nvidia-pascal` and whose modules cover those GPUs.

#### The `all` feature: drivers as signed modules

```sh
KITH_OS_VERSION=1.0.1+all sh os/build.sh --spec os/examples/all.yaml --out target/os-all
KITH_OS_SPEC=os/examples/all.yaml sh ci/vm.sh --test image   # boot it in QEMU
sh ci/vm.sh --test modules   # the same image: drivers load at start, on a device added, and a bad signature is refused
sh ci/vm.sh --test disk      # kith node disk add on a disk file, mounted after a restart and listed, removed; a file with a signature refused, another file left alone
```

For a node whose hardware is not known when the image is built, `features: [all]` turns on
kernel modules (`os/features/all.config`): GPUs (amdgpu, i915, xe, nouveau, and NVIDIA's open modules built beside them), sound (HDA and its
codecs, USB audio, Sound Open Firmware), Wi-Fi (iwlwifi, ath9k to ath12k, mt76, rtw88, rtw89)
and the network cards the plain kernel lacks. `firmware: [all]` is all of linux-firmware; a list
of paths there (`amdgpu/*`) is those files, and in both cases the files each module names
(`modinfo -F firmware`) are there too.

- **Signed, per kernel build.** The kernel makes a key of its own at the start of each kernel build (a tree cut short and gone on from has its old key removed first), signs
  every module with it as `modules_install` writes them, and builds the public half in;
  `CONFIG_MODULE_SIG_FORCE` refuses any other module. `build.sh` then deletes the key: the build
  fails if a `signing_key` or a `.pem` is left in the kernel's tree or in the root, and a
  failed build deletes it too. It checks one module's signature against the kernel's own key.
  So the modules of one build load only into that build's kernel, and the kernel of an `all`
  image is not the same bytes from one kernel build to the next (the plain one is). The
  kernel and its modules are cached by the hash of their config, so the key is made when
  they are built, not at each image build.
- **In the root, not the ESP.** `/lib/modules/VER` (with `modules.dep`, `modules.alias`,
  `modules.builtin` and `modules.builtin.modinfo`, so a loader knows what is built in) and
  `/lib/firmware` (with the links linux-firmware lists in `WHENCE`: a driver asks for
  `iwlwifi-cc-a0-77.ucode`, the file is `intel/iwlwifi/`) are in the squashfs under dm-verity,
  block by block like the rest. The ESP stays 64 MB; the root slots grow with the root, so a
  node installed from a plain image has slots too small to be updated to this one.
- **Image sizes.** The plain image still takes 295,715,328 bytes. In a build with
  kernel 6.18.63, the `all` kernel took 13 MiB. Before compression, the 174 modules
  took 109 MiB and the firmware took 2,090 MiB. The squashfs root took 1,017 MiB.
  The disk image took 2,796 MiB raw or 1,040 MiB as qcow2. The update took 1,052 MiB.
  `build.sh --check` allows 4 GiB for the `all` image and 300 MiB for the plain image.
  The installer's memory disk carries the payload and leaves out the modules.
- **NVIDIA's open modules.** `nvidia`, `nvidia-modeset`, `nvidia-uvm` and `nvidia-drm` (not
  `nvidia-peermem`) are built out of tree in the same build, against this kernel, from NVIDIA's
  `open-gpu-kernel-modules` at a version pinned in `build.sh` with its sha256 (a file that is
  not the pinned one is refused). They are signed with the same throwaway key before it is
  deleted, and installed in `/lib/modules/VER/extra`, where `modules.alias` names `nvidia` for
  NVIDIA's cards. They add about 32 MB of modules (`nvidia.ko` 24 MB, `nvidia-modeset` 4 MB,
  `nvidia-uvm` 3.5 MB, `nvidia-drm` 0.25 MB, stripped) and, as the GSP firmware the driver asks
  for (`gsp_ga10x.bin`, `gsp_tu10x.bin`, taken from NVIDIA's release file, which is not
  linux-firmware's), 98 MB in `/lib/firmware/nvidia/VERSION`. Only the kernel side is here: the
  pod brings the CUDA userspace (libraries, `nvidia-smi`) and its own driver version must be the
  same as the modules'. kithd loads `nvidia` before `nouveau` for the same card (nouveau stays
  built, with no blacklist); a card before Turing, which the open modules refuse, goes to
  nouveau. A spec naming both `all` and `gpu-amd-phoenix` is refused (the same driver, built in
  there).

A cluster runs plain and GPU nodes side by side: sign each image's update as its own
`OSRelease` and roll each with its own `UpdatePlan`, the GPU one with a `selector` on a label
those nodes carry (`kith.dev/gpu: amd`, which kith knows from the [card the node
found](cluster.md#where-work-runs); see [Rolling a release through the
cluster](#rolling-a-release-through-the-cluster)). A plain release given to a GPU node takes its
driver away until the next GPU one.

#### A card put in later, or swapped

The plain image has no `/lib/modules`, and kithd then loads nothing. An image that has one
(a spec's kernel built with loadable modules, `modules.alias` and `modules.dep` from
`depmod` beside them) gets its drivers from kithd, the way udev does: before it names the node and brings the
network up (the network card's driver may be one), kithd matches the `modalias` of every
device under `/sys/devices` to `modules.alias` and loads what matches, what it needs first
(`finit_module`), and then, on a thread, does the same for each kernel uevent that adds a
device. A card swapped for another of a kind
the image has a driver for needs no restart. Modules in `modules.builtin` or already in
`/proc/modules` are not loaded; each is tried once, and a failure (a bad signature, a
missing file) is one console line, never an end. Not supported: module parameters,
`modprobe.d` (blacklists, options), soft dependencies. Compressed modules (`.ko.xz`,
`.zst`) are loaded by the kernel itself, from 5.17, if it was built to.

#### Modules on the state partition: `# modules: state`

```sh
sh ci/vm.sh --test modules-state   # the image loads virtio-input from it; ten tampered disks load nothing
```

A feature whose first line is `# modules: state` (`os/features/modules-state-test.config` is the
test's) keeps its modules and the firmware they name out of the root. `build.sh` packs them into
`kith-modules.img` (squashfs, zstd) with a dm-verity tree (`kith-modules.img.verity`), and the
raw image's state partition carries both as `os/modules-a.img(.verity)`. The root, which the
UKI's verity hash covers, pins the tree's root hash, its salt and both sizes in
`/usr/share/kith/modules`, so the chain is the same as the root's: nothing on the state
partition is trusted for what it says, only for its bytes, and those are checked against a hash
the root holds. After the state mounts, kithd takes the slot's image (`kith.slot` on the command
line), opens it without following a link and with the pinned size, attaches it read-only to
loop devices, maps dm-verity with the pinned hash, mounts the squashfs at `/run/kith/modules`
(read-only, nosuid, nodev), points `firmware_class.path` at its `lib/firmware`, and runs the
loader above over its `lib/modules`. A missing, altered, longer, linked or other build's image
loads nothing: one console line (`kithd: init: modules: ...`) and the Node's status (`modules`)
say why, and the node serves as before. The disk and the network come up before the state, so
`build.sh` refuses a block or network driver as a module in such a spec, at the config and
again over the modules built, and a `.ko` in the root fails the build.

An update carries its release's image too: `os/update.sh --modules` names it in the signed
header as two more pieces, `modules` and `modules-verity`, after the four. Before it writes
anything the node checks that the state partition has room for them (short by N bytes: the
update is refused, its other slot as it was), then writes each under `os/modules-<other slot>.img`
through a temporary name, renamed once its sha256 is checked, and only then the slot's kernel
image. The running slot's image is never touched, so a rollback boots the old root with the old
image. The VM test is `sh ci/vm.sh --test modules-state-update`. Not here: NVIDIA's modules.
### Secure Boot: an image signed with your own key

```sh
mkdir -m 700 ~/kith-sb && openssl req -new -x509 -newkey rsa:3072 -nodes -days 3650 -subj '/CN=my kith db/' -keyout ~/kith-sb/db.key -out ~/kith-sb/db.crt
sh os/build.sh --secure-boot ~/kith-sb   # needs sbsign and sbverify (sbsigntools)
```

`--secure-boot KEYDIR` signs systemd-boot (the `BOOTX64.EFI` of both disks) and every kernel
image (slot a and b, so the update's too, and the installer's) with `KEYDIR/db.key` and
`KEYDIR/db.crt`, then checks each against the certificate before it goes into an ESP or the
update (`sh ci/secure-boot-check.sh` does this with a throwaway key, and builds twice to show the same bytes; it needs sbsign, sbverify, mcopy and openssl, and exits 3 without them). The certificate is part of the update's kernel digest, so an update that only signs, or changes the key, is a full one, not a kithd-only one. A firmware that has that certificate as a `db` entry then checks the one file that
carries the root's hash. Without sbsign the build stops with exit 3 (this machine cannot build
it), and a directory without both files is refused (exit 2). The key is only read: it is
never copied into an image, and keep it outside the repo. The signature is not part of what the
TPM measures into PCR 4 (the Authenticode hash leaves it out), so sealing to PCR 4 is as before.

Not done yet: enrolling the certificate. The installer does not write it into the firmware, so
until it does you enroll it by hand (your firmware's setup, or `sbctl`/`virt-fw-vars` on the
variable store); and the netboot image is not signed. Until then an image built with
`--secure-boot` is the same as one without on a firmware with Secure Boot off.

### Updating a node: two slots

```sh
KITH_OS_VERSION=1.0.1 sh os/build.sh   # also writes target/os/kith-os.update (32 MB)
sh ci/vm.sh --test update              # a node updates itself in QEMU, and goes back when it must
```

**On a cluster, the last node you update is where the way back ends.**

1. Back up first. On a host with a service manager, stop kithd on one voter at a time, copy its whole
   `raft/` directory, start it and wait until it has caught up: only these copies lead back later
   ([how](#what-an-update-keeps-the-format-of-the-store)). On Kith OS, take a
   [copy of each running voter](#back-up-a-running-voter). You can check that copy, but no release
   restores it to a node yet, and a node on an older build may not offer it at all.
2. Update one node at a time. Check the first two before you start the third: each answers, its
   peers see its new version, and its workloads run.
3. While one node that keeps the store still runs the old version, the store stays in a format
   that version reads, so an updated node can go back. On Kith OS, release the older system again
   under a newer version ([the floor](#rolling-a-release-through-the-cluster) refuses it under its old one).
4. Once the last node is updated, the store moves to the new format, within about half a minute. The
   old kithd then refuses to start on it, changes nothing it holds, and says so (`… is in format 10 and this
   kithd reads up to format 4: start the kithd that wrote it, or a newer one`). From then on only the
   stopped `raft/` copies of a majority of the voters lead back. On Kith OS there is no way back.

A node runs from one slot (`root-a` or `root-b`); an update is written into the other:

1. kithd checks each piece against the SHA-256 in the update's header as it writes it: the root,
   its verity tree, and last, on the ESP, the kernel image as `kith-N-b+3.efi`. N is one more
   than any other, so the boot loader starts it first; `+3` is three tries, counted down in the
   file's name at each start.
2. A slot whose kithd still runs ten seconds after start is marked good (`slot b is good`; with
   encrypted state the ten seconds start when it is open).
3. A slot that does not come up is restarted until its tries are gone. The boot loader then
   starts the slot that worked, and kithd says `slot a did not come up in 3 tries: this is slot
   b, which ran before it`. Each failed start in a row waits longer, up to ten minutes.

A slot that hangs without a panic is restarted by the hardware watchdog (the kernel has iTCO,
SP5100 and QEMU's i6300esb, with no way out once started): kithd opens `/dev/watchdog` in its
first moments, sets 60 seconds (`kithd: init: watchdog /dev/watchdog: reset after 60 s unless
petted`) and writes to it every ten seconds from a thread of its own, so slow work such as
encrypting the state is no hang. The machine is reset when the kernel or kithd's first process
stops running, and for a slot not yet good the boot loader counts that as a failed try. The
writes stop, and the reset follows, when kithd's runtime has not run for five minutes, or when
it has not begun to run an hour after kithd started. A machine with no watchdog says
`kithd: init: no watchdog` and goes on.

A damaged, cut-short or too-big update is refused, and no kernel image offers the half-written
slot. The state partition is in no slot: the node is the same node after an update, and after
going back. An update can also reach one node from a stick: `dd if=kith-os.update of=/dev/sdX`,
then start the node once with `kith.update=sdX` on its command line. It writes the other slot and
restarts into it, newer or older; one given while its own slot is not yet good is refused.
An image with no release keys (`/etc/kith/release-keys`) checks nothing about who made it:
whoever can change the command line has the machine anyway; its update must still not be under
the node's floor (below) once the state is open, and a node that holds keys a release handed
over asks for their signature as if its image held them. An image that holds keys takes a
stick's update only with a signature by one of them: before `dd`, append what
`sh os/update.sh --sign KEYFILE kith-os.update` prints to the file
(`sh os/update.sh --sign KEYFILE kith-os.update >sig && cat sig >>kith-os.update`). It sits
right after the last piece, which an older kithd never reads, and what follows it is not read
either: a stick written with `dd` has the device's old bytes there. The key is checked as a
release's is: the keys given to kithd, else those a release's handover kept, else the image's,
so a key a handover retired does not sign a stick; the signature is checked over the very header
the node then writes from, and the update's version must not be under the node's floor (below).
An update with none, with another key's, under the floor, or when the key file cannot be read is
refused with the other slot untouched. A node whose image holds keys and whose state is
encrypted takes no update from a stick: the handover that may have retired the image's keys is
in that state, which is not open when the stick is read. Use the cluster's update there.

### Check registry tags before upgrading

Older releases accepted non-ASCII letters in some image tags. Check
workload images, `oci://` Source tags and versions used as package tags
in a registry. Use 1 to 128 ASCII letters, digits, underscores, dots or
hyphens. A tag cannot start with a dot or hyphen. A digest after the tag
does not change these rules.

An upgrade leaves stored objects and running containers in place. An
invalid tag can still prevent the next pull or restart. Publish a valid
tag for the same content and update the references before upgrading.
For a signed package, sign the new version and check the release selects it.

### Upgrading from a release that reports a version before its slot is good

**While any voter still runs an older release, keep automatic whole-cluster
updates off across a store format change.** Older builds can report the target
version as soon as kithd starts. The plan may start the next voter while the
first can still fall back. A slot trial on every voter at once puts the whole
cluster at risk. Read the backup limitations below before deciding to proceed.

1. Before touching any voter, rehearse the exact old and new builds on
   three encrypted guests. Include a fallback and follow this one-voter
   procedure. Verify that the running builds match the rehearsal. Follow
   the [backup procedure](#back-up-a-running-voter) for every voter that
   supports it. Tell the owner which copies cannot be made and that a
   verified copy still cannot be restored here. Obtain explicit approval
   for the upgrade. Check that all voters are healthy, clocks agree, you
   can reach every console and no other update can start. Use one plan.
   Upgrade the leader last. Avoid long gaps between turns because an old
   leader can repeatedly write plan status it does not recognize.
   Check that the
   [Node labels](cluster.md#where-work-runs) you intend to use have no other
   effect on scheduling or access.
2. Set the plan's `spec.selector` to match **exactly one** intended voter,
   for example `selector: { rollout: first }`. Check all Node labels before
   applying the plan. A missing selector selects every node.
3. Wait for the selected voter to reboot and its console to say
   `kithd: init: slot b is good` (or `slot a is good` for slot a).
   A kithd-only handover prints no such line. Wait for the new daemon
   to run for over a minute, then restart that voter once from its
   console to check the staged slot. Wait for the same confirmation.
4. Check that encrypted state is open, that the voter answers directly,
   and that every peer reports the expected version and slot for it.
   Run these checks before the first turn and after each turn. Use each
   voter's address for `server`, your admin identity for `identity` and
   the plan name for `plan`.

   ```sh
   kith --server "$server" --identity "$identity" node status
   kith --server "$server" --identity "$identity" get node -o json
   kith --server "$server" --identity "$identity" get "updateplan/$plan" -o json
   ```

   Check `status.os` on the Node and the plan's `status.nodes` and
   `status.reason`. A plan saying `Done` alone is insufficient. To stop,
   set `paused: true` under `spec` in the plan file and run
   `kith apply -f plan.yaml` in the same cluster context. Check that it
   is paused. A voter already told to go can still restart. If any check
   fails, leave the plan paused.
5. **Get the owner's approval again before selecting the last voter. The
   store can advance its format as soon as that voter joins on the new
   build. This cannot be undone.** An older slot may then fail to open
   the store. On a single-voter cluster this applies to the first turn.
   Only after the checks pass, change the selector to match the next
   voter alone. Repeat until finished. Keep the selector in place until
   the plan is retired.

### Back up a running voter

**This release can make and verify a copy. It has no command to restore it
to a Kith OS node. If a majority of voters is lost, these copies alone cannot
bring the cluster back, on the first upgrade or any later one.**

Kith OS runs kithd as the first process. There is no shell for stopping
the service and copying files. On a release with `store backup`, run the
following commands on the admin's computer. Use a private directory and
encrypted storage for the key and for temporary files. Generate the
recipient once. Keep the private key separate from the copies.

```sh
recipient=$(kithd store-key recovery.key)
digest=$(kith --server "$server" --identity "$identity" store backup \
    --node "$voter" --recipient "$recipient" --output "$voter.copy")
kithd verify-store "$voter.copy" --key recovery.key --sha256 "$digest"
```

Connect to each voter directly with its own server address and name.
The server checks an admin signature over the voter name and recipient,
even on an open cluster over TLS. The local admin socket on a service
host also takes unsigned requests under open signing. Workers and relays
cannot supply copies. Each success must be written to the voter's audit
log, with the node, committed index, digest and first 16 hex digits of
the SHA-256 of the public recipient key bytes. A failed download can still
have a successful audit entry. The client writes the file privately and
publishes it under the requested name only after syncing it. It refuses
to replace an existing file.

Record the SHA-256 printed at creation separately with the voter, time,
format and committed index. Use that trusted digest when verifying
later. Anyone with the public key can encrypt a file. A fresh digest
from a replacement file cannot establish its origin. Verification
decrypts into memory, writes a private disposable store, replays through
the committed index and checks that the result opens again. It reports
the voter, format, index and counts. It starts no workloads and changes
no live cluster. Use a trusted machine. During verification, Ctrl-C, TERM and terminal hangup
take effect after cleanup. A crash or forced kill can leave sensitive files in a
`kith-restore-*` directory under `TMPDIR` or the system temporary directory.
After verification stops, remove any such directory left by that run.

A copy contains a snapshot at the applied index and the committed log
after it. It includes Secrets, access history and wrapped keys. Protect
old copies after any key removal. A voter may lag the leader. Wait for
replication, pause administrative changes and verify a separate copy
from **every** voter. Each has its own cut. There is no simultaneous
cluster-wide snapshot. One export runs per daemon, in memory, with a
64 MiB encrypted file limit and at most 65,536 entries after the snapshot.
The voter allows two minutes to send the response. A full 64 MiB copy
needs about 4.5 Mbit/s of sustained throughput, plus transport overhead.
An interrupt during the final local write waits for the client to finish
saving the copy and printing the digest or to clean up a failed write.
Discard any incomplete download. Retry after catch-up if the log changed
or the voter lagged.
If the copy is too large, stop the upgrade. Preserve the running voters
and their state. Save the accessible resources and workload data separately
as described below. Defer the upgrade if those are insufficient. Deleting
live data to fit the limit can also destroy the history you need.

**A store copy does not hold the cluster CA's key.** If you lose the node
that holds the cluster certificate authority (CA), even verified copies
from every voter cannot restore the original cluster without that key.
Keep [a copy of the CA's key](#keep-a-copy-of-the-cas-key) too.
`kith ca export` gives you a public certificate for services. It cannot
replace the cluster CA private key.

The copy also omits node private keys, the local vote, audit files,
workload volumes, images and external services. Back up workload data
and external services separately. The trial restore cannot reinstall a
machine or replace its identity.

**Keep the original files for every Package you push.** From format 11,
kith can keep [large package files](packages.md) in `blobs/` outside the
store. In that case `kith store backup` saves only their references.
A successful `verify-store` does not check whether those files are
available. You may need to push the package again.

### Keep a copy of the CA's key

The node the cluster began on holds its CA. The admin's key, every
certificate and the signatures in the log belong to that CA, so a cluster
brought back without it is another cluster. First set the policy of that node
([hardened, with `ca-copy`](access.md#what-a-node-refuses-whatever-the-cluster-says)): with the
default policy the admin's key gives the CA's key anyway. Then make one copy, and another when you add or
replace a local root (below). **This is no nightly job:** the cluster can record 256 copies in its life, no
record is ever dropped, and with no room for one it gives no copy.

```sh
recipient=$(kithd store-key ca-recovery.key)         # a key for this alone, not that of the store copies
cluster=$(openssl x509 -in "$identity/ca.crt" -outform der | sha256sum | cut -c1-64)
digest=$(kith --server "$server" --identity "$identity" ca backup \
    --recipient "$recipient" --output ca.copy)
kithd verify-ca ca.copy --key ca-recovery.key --sha256 "$digest" --cluster "$cluster"
```

- **Ask the node that holds the CA**, with `$server` its address. Any other node refuses and names
  it. `kith ca backup` finds its name in the Nodes. Where your Identity may not list them, give it
  with `--node`.
- **It asks for the admin's passphrase, always**, at the node's own socket and with signing open
  too. A cluster with no admin's key gets one with `kith admin key`. Every member must be on store format 11.
- **A hardened node refuses** until its own policy names `ca-copy`: `hardened,ca-copy` in the
  installer's answer or where its kithd is started ([the policy](access.md#what-a-node-refuses-whatever-the-cluster-says)).
- `verify-ca` runs offline. It checks the SHA-256, the key and that each certificate in the file is
  its key's, and says when the CA's certificate ends and what is inside.
- **Always give it `--cluster`,** the id of your cluster from a `ca.crt` that you have already, as above, and never
  from the copy. A node in other hands can say that it holds the CA and seal one of its own making. Only the id tells the
  two apart, and without `--cluster` the command says that it was not checked. `kith ca backup`
  prints the id too, over `--server` from your identity's `ca.crt`. Write the id and the SHA-256 down, apart from
  the file.
- Inside are the CA's key and, where they were made, the keys of the two local roots: `lan.key` for
  `NAME.kith.local` and `lan-ca.key` for the Cluster's `lanDomains`. A root made later is not in an earlier copy.

**Whoever has the file and `ca-recovery.key` is your cluster's CA, for good.** Keep the two in different
places, neither of them in the cluster. Nothing takes a copy back, and nothing replaces the CA of a
running cluster yet.

The cluster keeps a record of every copy: when, from which node, for which recovery key and
signed by which admin's key. `kith node status` on a control node, `kith get cluster` and the UI show it. Each
control node says it on its console and in `kith audit` too. The record is written before the file is
sent, so a copy that broke off is in it as well. The recovery key is shown there by its print:

```sh
printf %s "$recipient" | xxd -r -p | sha256sum | cut -c1-16
```

If there is a copy that you did not ask for, read
[SECURITY.md](../../SECURITY.md) ("A copy of the CA's key"). It also says what this record cannot show: on a node
with the default policy, whoever has the admin's key can read the CA's key without making a copy.

This release has no command that restores from the copy. It is what a later release needs to bring
the same cluster back.

**The first upgrade from an older Kith OS may have no restorable store
backup.** Installing a newer client alone cannot add this endpoint. A
failed slot can fall back before the format advances. After a new format
is committed an old slot may no longer read the store. If a majority
cannot recover on a compatible build, the worst case is loss of the
entire cluster store and its history, including Secrets and access
decisions. Reinstallation and rebuilding the cluster may be necessary.

An export through the resource API can help reconstruct the desired
configuration visible to the caller. Check which Secret values the
caller can actually read and protect the export. Reads can span multiple
revisions. They cannot restore the Raft log, membership, history, nonce
records, withdrawals, private identities or volume contents. Reconcile
revocations and rotate credentials before allowing access again. Decide
whether to accept this risk **before** starting the first upgrade.

### What an update keeps: the format of the store

```sh
cargo test -p kith-store format        # this build reads a state written in formats 1 to 11
```

A node's copy of the cluster's resources is two files in its state, `raft/log.redb` and
`raft/snapshot.json`, each saying its format, 1 through 11 (a file from before the number is 1).
Format 2 keeps when each resource was first made, apart from its history (which is trimmed): it
says which of two Services naming one host was there first. A state stays in format 1 until the
cluster's leader marks the store with one entry in the log, once every other node that keeps the
store has said, within the last half minute, that its kithd reads format 2. Until then the
leader's log names who it waits for and every node orders hosts as before; a node that is down,
or never updated, holds the mark back. From the entry on, a kithd from before refuses the
files. So:

1. **On Kith OS this release can make and check a copy but cannot restore
   it to a node. These copies alone cannot recover a lost majority on this
   or any later upgrade.** Consider the risk above before proceeding.
   Before updating, back the store up on **every voter** that supports it.
   Record the voter names and current store format. Take and verify one
   copy at a time. On a host with a service manager, stop kithd on one
   voter and copy its entire `raft/` directory and the `blobs/` directory
   beside it. Label both copies with that node's name. Restart kithd and
   wait for that voter to catch up before stopping the next. Keep the
   copies together as one backup. Finish this step before starting the
   first update.
2. Update one node at a time. Until the last is updated, any can be put back on its old kithd.
3. Half a minute or less after the last answers, the leader says `the store keeps from now on
   when each resource was first made`. After the mark Kith OS needs a build
   that reads format 2. On service hosts you can also restore the complete
   stopped directories as described below. A cluster of one node has nobody
   to wait for. It can mark the store as soon as the new kithd becomes
   leader and any slot trial has succeeded.
4. Format 3 comes the same way, once every node's kithd says it reads format 3: the leader
   says `the store keeps from now on the nonces of signed entries`. It is format 2 with a book
   of the nonces of signed writes in the log, kept so that each is run once; a kithd that
   reads format 3 refuses every such write for now, and none is written yet.
5. In format 4, every member checks signed writes before applying them.
6. In format 5, the leader records when it proposes each signed write. Every member
   refuses a signature that expired more than five minutes earlier or a proposal
   more than five minutes behind the latest accepted time. Keep the nodes' clocks
   in sync. A node running a slot still on trial holds back the upgrade. Once the
   leader records `MarkTimed`, Kith OS needs a build that reads format 5.
   Only service hosts with stopped directory copies can return to an earlier format.
7. Format 6 starts at `MarkGuarded`. It protects volume deletion and changes
   the checks on a node's own signed writes.
8. Format 7 starts at `MarkWitnessed`. Under required signing, sign the full list
   of voters in the Cluster immediately after the mark. See [voter changes](cluster.md).
   After this mark Kith OS needs a build that reads format 7. The whole-cluster
   recovery steps below apply only to stopped service directories. A trial
   slot holds back each mark.
9. Format 8 starts at `MarkHooks`. Release deletion now runs the recorded
   [delete hooks](packages.md). Once the mark is in the log, use a build
   that reads format 8. Only service hosts can restore stopped directories.

**Format 9** starts at `MarkRegistration`. A new roaming Node, its mesh
address and its certificate key print enter the store in one write.
The node that holds the CA signs this write even if another node leads.
A retry under the same live token, name and mesh key keeps the first
registration index. If a clock correction prevents signing on an open
cluster, the issuer can use the earlier two writes. A join interrupted
before the mark can finish under the same name. A joining control node
must report that it reads the current format.
When a node leaves, a status patch with `mesh: null` now removes the
Node’s `mesh` field. Earlier patches keep their original meaning.
After the mark, use a build that reads format 9. Only service hosts can
restore stopped directories from before the upgrade.

**Format 10** starts at `MarkDrain`. Wait for every member to support it
before using signed `kith node drain` or `kith node undrain`. Each replica
then checks the operation, Node name, spec revision and creation entry.
With required signing, a dry run can still show the plan before the
upgrade. After the mark, use a build that reads format 10. Only service
hosts can restore stopped directories from before the upgrade.

**Format 11** starts at `MarkFields`. A pushed Package can keep
[large files as blobs](packages.md) outside the store. Until the mark,
a drain stops and restarts virtual machines. After the mark, a node
reports the progress of a [live move](hardware.md#virtual-machines)
in the Workload's `status.migrations`. The leader records which
machines shut themselves down in `status.off`.

Every node refuses the following new fields until the mark.
A `vms` unit can specify `ports`. A Source can specify `credentials` and `git.signers`. A KindDefinition
can specify `statusSchema` and `versions`. A Backup can specify
`incremental` and `encryptedWith`, an Image can set `from` and a Service
can choose `expose.link`.

[A copy of the CA's key](#keep-a-copy-of-the-cas-key) waits for the mark
too, as its record is a new entry of the log.

After the mark, use a build that reads format 11. Only service hosts
can restore stopped directories from before the upgrade.

**Restoring a whole cluster from stopped service directories** discards
changes made since the backup. These steps need the original machines'
complete directory copies. An encrypted trial copy is a different file. Never start
one old copy beside a live majority. To repair a single member of a healthy
cluster, let it catch up from that cluster.

1. Verify that you have a consistent backup from a majority of the voters at the
   time of the backup. Check the voter names and the format the backup requires.
   A Volume backup does not include the Raft log or snapshot.
2. Stop kithd on every node and keep it stopped. On each control node set aside
   its entire current `raft/` directory. Leave `blobs/` in place. Preserve
   each machine's own identity.
3. Restore a majority of the original voters, each from **its own** saved
   `raft/` directory. Restore the log and snapshot together. Never copy one
   voter's files to another. If you lack a majority, keep the originals and
   recover the missing copies before proceeding. For each restored voter,
   copy any missing files from its saved `blobs/` into `blobs/`. Each file
   is named by its hash. If no node has a required package file, the
   Release reports an error. Push that package again.
4. Start only those restored voters with a compatible build. Wait for a leader
   and check the voters with `kith node status`. Verify access rules and repeat
   any revocations made after the backup before reopening the cluster.
5. Rejoin the remaining nodes one at a time with empty state. If an old name
   is still registered, follow the [node replacement steps](cluster.md) while
   keeping a majority available. Check each node has caught up before the next.

What there was at the mark counts as made at the time of its oldest revision still kept: a
Service edited more than a hundred times before may count as newer than one that names its host.
Where that matters, keep the host with its Namespace's `hosts` before updating.

- A kithd reads every format up to its own: `crates/kith-store/fixtures/format-1` through
  `format-11` are a state as each format writes it. A build that changes what is written takes the next
  number, adds a fixture and keeps the old ones. A field added to a kind gets a row in
  `kith_store::fields::NEW` with the format it comes with: it is refused until that format's mark.
  A test compares the kinds with `crates/kith-store/fixtures/fields-10.txt`, the fields of format 10.
- A kithd refuses a newer format and changes nothing the store holds (the bytes of `log.redb`
  itself do change: the database writes its own bookkeeping when it is opened and closed). Going back to an older
  release is sure only while the state is in a format that release reads.
- Every `kith_store::Command` is mapped, with no wildcard, to the format that brought it (the
  test `every_command_has_a_format`): adding, renaming or removing one does not compile until it
  is placed, and the newest must equal `FORMAT`.
- The other files of a state carry a format too, and a kithd refuses one newer than it reads, with
  the same words as the store: the audit log (`"format"` on each entry), the image index (`"format"`
  in each `refs/` note) and the lock record (its first line, `kith-lock v1`). A file with no number
  is format 1. The volume key files are format 1: the bare key, with no stamp, so that going back
  to an older kithd still finds the key; a later format begins `kith-volume-key format N`.
  An unpacked image tree (`images/<hex>/`) still uses file format 1. Its `config.json` marker
  records the layers and `"unpack": 2`. This number identifies the unpacker that made the tree.
  Older markers omit it. An update keeps existing trees, including those in use by containers.
  Going back is sure only while every file is in a format that release reads: a kithd that
  refuses a file says which, and the one that wrote it, or a newer, reads it.

#### How nodes check snapshots

The leader sends a snapshot of a store in format 2 or later only to a node
that says it reads that format.

`x-kith-snapshot-format` carries the leader's current store format on each chunk.
The receiver rejects an invalid number or a format above its limit before
reading the body. The format check cannot authenticate the contents.

**During a trial boot**, the receiver advertises only its local store's current
format. This keeps the store readable if the node returns to its previous slot.

**During a rolling update**, the receiver still accepts chunks from older
releases that omit the header.

#### Forwarded requests

A forwarded request carries the caller's identity and has no format number.
If an older node forwards a request without saying who asked, the receiver
refuses it. During the update, contact the responsible node directly.

- For `kith logs`, contact the node running the replica.
- For `kith volume put` or `get`, use the node holding the volume.
- For a restore, use the node holding the **destination** volume.
- For `kith node passphrase`, contact the node whose passphrase you are changing.

#### When to use new fields

Kith refuses a field that came with a newer store format until every node
can read it. Older fields have no such guard. Set `trust` on a Node or Secret
only once every node knows it.

### Rolling a release through the cluster

```sh
sh ci/vm.sh --test rollout             # three nodes in QEMU take a release in turn
```

Sign the update with a key of your own, put the file where every node can fetch it (any web
server), and tell the cluster:

```sh
kith package keygen release.key                  # prints the public key; keep release.key to yourself
sh os/update.sh --sign release.key kith-os.update   # prints the signature
```

```yaml
apiVersion: kith.dev/v1
kind: OSRelease
metadata:
  name: v0-0-2
spec:
  version: 1.0.1
  image: http://files.example/kith-os-1.0.1.update
  publicKey: <what keygen printed>
  signature: <what --sign printed>
---
apiVersion: kith.dev/v1
kind: UpdatePlan
metadata:
  name: everyone
spec:
  release: v0-0-2
  selector: { ring: stable }       # nodes with these labels; without it, every node
  maxUnavailable: 2                # how many at a time (1 unless said)
  windows: ["Sat,Sun 02:00-05:00"] # UTC; `23:00-04:00` is every night; none: any time
  drain: true                      # drain each node (`kith node drain`) before it restarts
  drainSeconds: 300                # how long to wait for what moves to run elsewhere (300 unless said; 3600 at most)
  waitForIdleSeats: true           # a node whose Seat is active or fullscreen waits (idleWaitSeconds, 3600 unless said; 86400 at most)
```

The signature is over the update's header, which names the SHA-256 of every piece, so a node
checks it before it writes a byte, and each piece as it writes it. Refused: a release without a
key, signed by another key, changed after signing, or of another version than it says. So the
address may be plain HTTP.

The header also carries a `kithd` object: the digests of kithd, of the boot file but for the root's
hash, and of the root but for kithd and its os-release. It is signed with the rest. Before it writes,
a node reads it against the header kept for the system it runs, and works out whether only kithd
differs (the kernel and the rest of the root are the same) or the update is a full one. A header
without it, or no kept header, is a full update, and the log says which part differed.

Where only kithd differs, the node does not restart. It writes the other slot as ever, mounts its
root for a moment, and copies the new kithd out of it into `/run/kith/bin`, a tmpfs of its own that
is root-only and mounted exec, nosuid and nodev (`/run` stays noexec). It stages the file only if its
SHA-256 is the signed digest. Then kithd ends with a hand-over, and the machine's first process starts
the staged kithd. Every container keeps running and the new kithd takes them back by their record, as
at any restart of kithd. A staged kithd that fails within a minute is given up for the one that was
running; that end counts toward the ten failures in a minute, a hand-over does not. The root still
says the old version (it is read-only), so the node says the new one from a note in `/run` that holds
only for the kithd it names: a reboot starts the slot that was written, which has the new release whole.

Once the handover succeeds, the minimum accepted version rises. The
machine still runs the older slot. **The next update will restart the
machine**, even if it changes only kithd again. You can let the next plan
do that restart. To choose the time yourself, wait for the trial to end,
then boot the staged slot in a maintenance window. Follow the one-voter
checks above and wait for the console to confirm the slot is good.
A later kithd-only update can then use a handover again.

`sh ci/vm.sh --test handover` (also run by `--test update`) checks on disk
files that the machine keeps its boot ID and the pod keeps its process
through a handover. It checks both reasons for a subsequent restart,
first the version floor and then a change of kernel.

**Which keys a node takes.** Its own only, whatever key an OSRelease names. Give them before the
first release:

| Where | How |
| --- | --- |
| in the image | `KITH_RELEASE_KEY=KEY sh os/build.sh` (commas between several) writes `/etc/kith/release-keys` in the signed root |
| at install | `releaseKey: KEY` in the installer's answers; it goes on kithd's line as `--release-key` |
| to kithd | `--release-key KEY` (or `KITH_RELEASE_KEY`); on kith OS, ` -- --release-key KEY` at the end of the config partition's line |

A key on the config partition (the installer's `releaseKey` too) is taken only if the image holds
none or holds it: the partition is not signed, so it cannot name keys the image does not. Another
key comes by a release's handover (below) or a new image.

A key given to kithd counts first, then the keys a node keeps in its state (`os-release-keys`,
written when it first updates, and by a handover), then the image's. A node with none takes the
key of the first release it updates to and keeps it, and its Node's `status.os.releaseKeys` is
`none` (else `given`, `kept` or `image`). A node with no state partition keeps nothing: give it
its key. A release signed by any other key is refused, and so is one older than the node runs
unless the plan says `allowDowngrade: true`. A new image built with another key does not move
running nodes.

**Where the file comes from.** The address the release names, or where it redirects to (up to 5
redirects, as a GitHub release's download address does to its asset host): each address is
checked and held as the first is, nothing is sent but the request, https never goes back to
http, and a loop or a user and password in an address is refused. No proxy. An
address on the node itself or its own networks (loopback, private, shared, link-local,
multicast) is refused. `--lan-releases` (`lanReleases: true` at install) allows the private
ranges for a release server on the LAN; then whoever may write an OSRelease can have every node
ask any host on them and read in the plan's status whether it answered. Give OSRelease and
UpdatePlan to nobody but the cluster's admin in any case: they decide when nodes restart. A
release agent for the canary ring is the exception a Role can name: `{ kinds: [OSRelease],
verbs: [get, list, apply, delete], names: [canary] }` (see Access), with the plan `canary`
(its selector is the ring) kept by the admin: the agent cannot write any UpdatePlan or any
other release, and a changed release `canary` rolls that plan again.

**Handing over to other keys.** `handover` in a release names the keys that count once a node
runs it (its own among them, if it is to go on counting), signed by the release's key and by one
of the keys named:

```sh
kith package keygen next.key                                   # prints the new public key, NEWKEY
sh os/update.sh --handover release.key kith-os.update NEWKEY   # prints handover.signature
sh os/update.sh --handover next.key kith-os.update NEWKEY      # prints handover.proof
```

```yaml
apiVersion: kith.dev/v1
kind: OSRelease
metadata:
  name: v1-0-2
spec:
  version: 1.0.2
  image: http://files.example/kith-os-1.0.2.update
  publicKey: <the key the nodes have>
  signature: <what --sign printed, with release.key>
  handover:
    keys: [c43685f967c3766aa98d5516f48db84ce1d27db7b480230f8a8e4fab95874d7e]   # 1 to 8
    signature: 63bc974e91261f724d8409a95701ef183622325d0c1d796656d33b50912a6b5a021b7a5779c68228bfa47ddcdd884d46478080a4b5110387db8ffe7a128e1c8a
    proof: 2178dab95346eac739a287cf07fdcda76983016620bd3857a0c0f48433ab9f096b880f0843c5899ef9c89460de046777a5b78faf2ba288d3bcd138ca6a508996
```

A node that takes this release puts the keys aside, and they become its keys once it has started
on 1.0.2 and marked it good (the old ones stay in `os-release-keys.before`): a release signed by
a key left out is refused from then on, and until then an update that does not come up is tried
again under the old keys. A handover not signed by both, or naming no key or more than eight, is
the release refused, and the plan says why. The signatures cover the keys, the release's version
and the update's header, so a handover is good with that release alone. Hand over in a release
numbered higher than the last handover's, and leave the stanza out of the releases after it.

Put out a release without a handover first, and hand over in the next: only a node whose kithd
knows handovers takes one. Keep signing with the old key until every node runs a release that
hands over. A lost key cannot hand over, so hand over to two keys, and keep one where the other
is not.

**The floor.** A node keeps the newest version it ever ran well (`os-release-floor` in its
state, written when the slot is marked good) and takes no release under it, not after falling
back and not with `allowDowngrade: true`. So stolen admin credentials cannot walk a cluster back
to a release with a hole since mended. To go back on purpose, release the older system again
under a newer version, or remove `os-release-floor` at the node. A floor that cannot be read is
not "no floor": the node takes no update until the file says a version or is gone. A stick's
update is held to the floor too when the image holds release keys; with none, a stick is taken
newer or older, on the word of whoever is at the machine.

**The order.** The node that leads picks who goes next: nodes that do not vote on the store
first, `maxUnavailable` at a time; then the voters, one at a time across every UpdatePlan (a
voter another plan has updating or draining is waited for), each only while every other voter
is up, and itself last. A node whose turn it is fetches the file, writes its other slot
and restarts. Every node says what it runs in its Node's status (`os.version`, `os.slot`); the
plan's status says where the rollout is:

```
status:
  phase: Progressing      # or Draining, Done, Waiting (outside its windows, no such release), Paused
  nodes: { n2: done, n3: updating, n4: draining }
```

Once the node has fetched and verified the update, it records the restart
before leaving. From then until acceptance, `status.os.trialVersion`
names the new version and
`status.os.version` carries a marker such as `trial/2`. This keeps older
leaders counting the voter as busy. After acceptance the marker becomes
the release version and `trialVersion` disappears. Other voters wait,
including those in other plans. A fallback pauses the plan even if the
new system briefly answered requests.

The leader allows fifteen minutes from the first trial report, separately
from the download. A kithd-only handover remains on trial through the
keeper's one-minute rollback period. A stalled trial pauses the plan and
keeps the voter out of scheduling if the plan drained it. A late acceptance alone cannot
resume that release. Set `paused: true` and repeat the console and voter
checks above. If the slot was accepted late and every check passes,
point the plan at a new OSRelease for the verified build or change the
existing OSRelease spec. If the slot still cannot be accepted, keep every
other voter running. While the old slot can still read the store, use
the console to restart only the affected voter until the boot loader
falls back. Confirm `status.os.failed` and a healthy cluster. Correct the
cause and prepare a new release. Resume with one voter selected only
after the checks pass. If the old slot cannot read the store or another
voter is down, stop and preserve the voter state for recovery.

If a label or selector changes during the download, the node can lose
its turn. It withdraws the new boot entry and reports the attempt in
`status.os.failed`. If `status.os.why` warns that the entry may still be
armed, check the boot entries at the console before any restart. To try
the same version again, save the plan specs and pause the plans. Wait
for any updates in progress to settle and the plans to release their
drains. Check that all voters are healthy and no slot is on trial.
Remove the plans that still list the node as updating or failed,
or as done for that version. Wait for `status.os.failed` to clear before
recreating the plans with the intended selectors, one voter at a time.

`Paused`, with a `reason`, means a node did not take the release: it refused the file, or the
boot loader gave up after three tries and it is back on its old system (`os.failed` in its
Node's status). Nobody else is given that release until the OSRelease is changed or the plan
names another, and then it starts over. `paused: true` stops it by hand (a node already told to
go finishes). While a voting node is away no other is restarted. A node told to update that says
nothing for fifteen minutes counts as failed. With `waitForIdleSeats: true` a node is picked only
while its Seats last said `idle` (a Seat that has said nothing, or has no holder, is idle, and so is a
node with no Seat); one that says `active` or `fullscreen` is passed over and the plan's `reason`
names the Seat and that it waits. A seat that stays busy lets the node go after `idleWaitSeconds`
(3600 unless said, 86400 at most), and the `reason` says so. `idleWaitSeconds` counts from the node's first wait
while the plan is picking, and that includes the time the node waits for its turn (another node going,
a voter away): a seat that says idle for a moment does not start the count again, but a pause, a closed
window or a node that drops out (unreachable, off the selector) does. A seat that is busy for the
first time when the node's turn has come starts its count there. Unset or false, a Seat is not
looked at. A kithd older than this one, as leader during a mixed-version update, ignores the flag.

With `drain: true` a node picked is drained as `kith node drain` does it: it is cordoned, the
`kith.dev/drain` taint goes on, and what the drain plan says can move starts elsewhere. The plan
says `Draining` (and which node, and how many replicas it waits for) and tells the node to restart only
once each of those is running on another node, or none moves. A replica the plan says stays (pinned
to the node, one a node selector puts on every node, a Job) holds nothing. A node whose replicas
never start elsewhere is let go after `drainSeconds` (300 unless said, and at most 3600), and the
plan's `reason` says how many. The plan never names a replica (it is read by whoever may read UpdatePlans, and a
replica's name belongs to its namespace): `kith node drain NODE --dry-run` names the ones you
may read. When the node is done, or the plan is paused, changed or no longer drains, or its
OSRelease is deleted (or `release` names one that does not exist), or the node no longer matches
the `selector` (a label removed, say), the update's drain is lifted; a drain or cordon you put on
the node first is left as it was. A lift that did not take is asked for again until the node shows
no drain.

### Installing on a machine

```sh
sh os/build.sh                         # also writes target/os/kith-os-installer.raw (460 MB)
sh ci/vm.sh --test install             # the installer in QEMU, onto disks that are files
```

**The installer erases the disk it is given.** Nothing in this repository starts it on a real
machine (the test attaches files as disks to VMs): that is your decision, machine by machine.

Write `kith-os-installer.raw` to a USB stick (`dd if=kith-os-installer.raw of=/dev/sdX`), or
attach it to a VM as its first disk, and start the machine from it (UEFI). It is kith OS started
with `kith.install`: it serves nothing, and asks on the screen and the serial line alike. Its
root and verity tree are labelled `install-root` and `install-verity`, not `root-a`, so it starts
from the stick on a machine whose disk already has kith OS, and installs over it.

A machine or hypervisor that only takes a CD image (UEFI only, 1 GB of memory) takes
`kith-installer.iso`, which `sh os/build.sh` writes beside it (needs xorriso): an El Torito entry
for EFI whose boot file is the in-memory one `kith node netboot` serves (`kith-netboot.efi`, with
the kernel and the installer in it). It asks at the console as from a stick; a CD holds no
answers and is no disk to install on, so for an unattended install use the stick, netboot or
`os/vps.sh`. It is not a USB image (no BIOS boot, no hybrid table); the stick is `kith-os-installer.raw`.

The questions, as the stick asks them:

```
This machine's disks:
  nvme0n1 (256.1 GB, Samsung SSD 970, serial S4EWNX0R123456)
  sda (2000.4 GB, WDC WD20EZRZ, serial WD-WCC4M1234567)
Install kith OS on which (its name, or serial:X)?
The node's name (empty: one made from its network card's address)?
Its address, as 10.0.0.5/24,10.0.0.1 (empty: ask the network)?
Join a cluster? The address of one of its nodes, as 10.0.0.7:7443 (empty: start a new cluster)
The join token (`kith node token` there)?
Keep its state encrypted, the key held by its cluster (yes, or empty: no)?
Everything on nvme0n1 (256.1 GB, Samsung SSD 970, serial S4EWNX0R123456) will be erased, its state NOT encrypted. Type its name again to go on:
```

The encryption answer is `yes` or `y` (in any case) for yes, and empty, `no` or `n` for no; any
other answer is asked again, never taken as no. The last question says whether the state is
encrypted, so the answer is seen before the disk is written.

The disk it was started from is never listed. A removable disk is installed on when named, but
`only` never means one. A disk whose sectors are not 512 bytes (a 4Kn disk, say) is refused by
name before anything on it is erased: kith OS does not start from one. The disk's size is read again just before it is written, and a disk of
another size, or a disk named by serial that now gives another, writes nothing; nor does a
name not typed twice the same. It then copies kith OS to
the disk, reads it back to check, and powers off: take the stick out and start it.

On a screen with 32 bits a pixel (the console's framebuffer), the whole install is drawn in the
look of the [installer's page](../install.html), whatever the answers' source (typed, a file on the
stick, a URL, or the network): each question, then the steps answered as stops on a rail, done one
by one with what was answered at each (never the join token), the disk's write as a bar that moves
with each percent (then, on a disk that held something past the image, "Clearing the disk past kith OS." as a bar of its own, to 100; a sealed state's step after that), and an end screen that says the machine is
powering off (take the installer out, then start it from its disk), held a few seconds before it
does. Paper, the site's colours and font, the stop being worked at in blue. The kernel's own
messages are kept off the picture while it is drawn (the console's log level is turned down, and put
back when the picture is handed back), and a failure is written as text where it can be read. With
no such screen the install is text only, as before. The answers are still typed, one line each, as
above, and the text stays on the serial line. An encrypted install's recovery key is shown on the screen too. When the
answers were typed, that screen holds until a key is pressed, or for five minutes, then clears; with no screen, the
console says "Write this key down, then press Enter." and the install waits for that line the same
way (five minutes at most) before it powers off; an
install that was given its answers (from a file, a URL, or the network) does not stop for it. The
picture is cleared from the text console when the installer hands the screen back. The key is
written to the serial line as before, and to no log or kernel ring.

Without anyone there, put the answers on the stick as `kith-install.yaml` on its first partition
(FAT), or at a URL on the kernel command line (`kith.install=https://10.0.0.2/alpha.yaml`; a
hypervisor gives it as the SMBIOS string `io.systemd.stub.kernel-cmdline-extra=`). Over plain
`http` whoever sits between the machine and the URL could change the answers (the disk, the join
token, the release key), so the URL carries their digest:
`kith.install=http://10.0.2.2/alpha.yaml#sha256=HEX`, where HEX is what `sha256sum alpha.yaml`
prints. The installer refuses plain `http` without that pin, and answers that do not hash to it.
`https` needs no pin.

```yaml
disk: "serial:S4EWNX0R123456"  # or nvme0n1, or `only`: the one disk of a machine that has one, not removable
hostname: alpha
ip: 10.0.0.5/24,10.0.0.1      # without it the network is asked (DHCP)
dns: 10.0.0.1
ntp: 10.0.0.1                 # a time server, ADDRESS or ADDRESS:PORT; the only one asked when set, and followed alone; without it DHCP's (four at most), then the gateway
join:                         # without it the node starts a new cluster
  address: 10.0.0.7:7443
  token: $TOKEN
encrypt: true                 # its state under a key the cluster holds: see "Encrypted state"
releaseKey: $KEY              # kith OS releases signed by this key only: see "Rolling a release"
lanReleases: true             # releases may come from a server on the node's private ranges
mesh: true                    # starts with its WireGuard mesh on (`--mesh`); see "The mesh" in the cluster guide
nodePolicy: hardened          # what the cluster may not have this node do: see "What a node refuses, whatever the cluster says"
```

Then nothing is asked or confirmed: a stick with answers erases the disk they name in whatever
machine it starts. A disk that is not there, `only` on a machine with several, or an unknown
field stops it with the reason on the console and nothing written. [The installer's
page](../install.html) is a form that writes this file in your browser, and checks each answer as
you type.

A kernel's name for a disk (`sda`, `nvme0n1`) can change with the order the disks are found
in; its serial does not. `serial:` names the disk by what the disk itself reports (NVMe,
virtio, SCSI and SATA disks), as listed above, here or at the console: no disk with it, or two,
stops the installer the same way. Two can: a USB case that gives every disk in it one serial, or
an NVMe drive with several namespaces, which all give their controller's. Name such a disk by
its name.

What it was told goes into a small `config` partition of the new disk, which the node reads at
every start as more of its kernel command line: name, address, and kithd's arguments (`--listen
0.0.0.0:7443`, and `--claim` for a new cluster or `--join` with the token). A node that starts a
cluster [offers a claim on its console](access.md#who-may-do-what).

The image's state partition is 32 MB. At its first start on a disk, and whenever the disk was
made longer since, it and its file system grow to the end of the disk (`the state partition now
ends where its disk does: 228936 MB`). `kith.grow=off` keeps the disk as it is, with room for
almost nothing: a large image's first pull fails with `No space left`.

Before growing a plain `state` partition on the verified root disk, kithd checks its first
4 KiB. If blank, it checks the rest. Only a partition containing **all zeros** and large
enough for the 32 MiB filesystem gets initialized. A first boot whose copy of the image was cut
short by a power cut (a blank first 4 KiB, and the rest the image's own) is copied again. The
new filesystem includes project quotas and grows as usual. A large blank partition can take time to check on its first boot.

If the filesystem cannot mount and any data remains, startup stops without formatting
the partition. This also applies if the blank check fails or the partition is too small.
Preserve the disk for recovery. Kithd never initializes an unlocked encrypted mapping.

### As a guest on Proxmox VE

Tried in QEMU with the settings Proxmox gives a VM, not on Proxmox itself. Make a VM with:

- **BIOS: OVMF (UEFI)**, and untick **Pre-Enroll keys** on its EFI disk: the boot file is not
  signed for Secure Boot, so a firmware that enrolled Microsoft's keys refuses it.
- **Disks:** the installer image (`kith-os-installer.raw`, imported with `qm importdisk`) as
  the first disk, and a second disk for the node, 8 GB or more. The installer never lists the disk
  it started from, so the second is the one to name. Its bus can be VirtIO Block, SCSI (VirtIO
  SCSI) or SATA; the serial Proxmox gives each disk works with `serial:`. Detach the installer
  disk after it powers off.
- **CPU: `host`**, as `ci/vm.sh` runs it. A VM with the default `kvm64` has not been tried.
- **Network:** a VirtIO NIC.

The node grows its state partition to the end of the second disk at its first start, and again
after you make the disk longer in Proxmox (`qm resize`) and restart the VM.

### Installing from the network

A node installs the machines beside it: told their network cards' addresses, it answers those
machines when they start from the network and hands each the installer once; the machine
installs kith OS on its disk and joins the node's cluster. The network's DHCP needs no change.

```sh
sh os/build.sh                         # also writes kith-netboot.efi
kith node netboot --image target/os/kith-netboot.efi --mac 52:54:00:12:34:56 --mac 52:54:00:12:34:57
kith node netboot --image target/os/kith-netboot.efi --card enp3s0 --mac 52:54:00:12:34:56   # only on that card
kith node netboot                      # is it on, which machines have the installer, and which wait to join
kith node netboot --approve 52:54:00:12:34:56=7KQM-X4PD   # the code the installed machine shows on its console
kith node netboot --off
sh ci/vm.sh --test netboot             # the same, in QEMU, on a disk that is a file
```

Then set each machine to start from the network (PXE, or UEFI HTTP boot, IPv4) once, or first in its boot order: a
machine that has the installer is not answered again and goes on to its disk. **Everything on
that disk is lost**, and nobody is asked at the machine: name only cards of machines you mean to
erase.

Once installed, the machine shows a code on its console and waits, for an hour or a little more. Say the code
with `--approve`, and it joins; `kith node netboot` says whether the code you said is the one it shows. The boot file crosses the network in the clear, with the token to join: anybody on
that network can read it, but not the code, which only the machine shows. A machine nobody stands at, with no
screen or serial line, is installed with `--unattended`: it joins by itself, and so can whoever read its token
first. The boot file has to hold a kithd as new as the node's; an older one shows no code.
`--disk only` (the default) installs on a machine's one disk and refuses a machine with
several. Use `--disk nvme0n1` to name the disk.

Netboot turns itself off after `--minutes` (30 by default, at most 30: a join token lasts an
hour, and a machine served in the last minute of the window still needs the rest of that hour
to install and join), when the node restarts, or with `--off`. `--card NAME` (the card's name, as
`ip link` shows it) answers on that one card only: TFTP, the HTTP file and the proxy DHCP answer
are bound to that card, so they hear on each of its addresses and on no other card. Without it, every card with an IPv4 address answers. A card the
node does not have is refused, and a netboot that is on stays on. The timer checks both elapsed time and the wall clock. Setting the clock back
cannot extend the elapsed time limit. The wall clock counts time spent suspended, and setting
it forward can end netboot early.

The machine is installed with this node's release keys (as the node holds them when netboot is
turned on) and `--lan-releases`, if the node has them: it takes kith OS releases from the same
keys, not from the first release's. The answers hold 8 keys at most: a node with more, or with
keys it cannot read, does not turn netboot on and says which. A node started
with `--mesh` has the machine start with `mesh: true` as well. A node on the Cluster's
`spec.mesh` does not: the machine has no flag, so it follows the Cluster's switch once it has joined.

The node must be the one that started the cluster (it holds the CA, which makes the join tokens)
and run with `--listen`. An Identity that may apply Nodes, Roles and RoleBindings sends the same
over TLS (`GET` says where it stands, `DELETE` turns it off):

```sh
curl --cacert ca.pem --cert cert.pem --key key.pem --data-binary @target/os/kith-netboot.efi \
    -X PUT 'https://NODE:7443/v1/netboot?macs=52:54:00:12:34:56,52:54:00:12:34:57&minutes=30&disk=only'
```

The boot file goes over TFTP, or over plain HTTP (TCP port 8069, on the node's card addresses only) to firmware that
does UEFI HTTP boot, which is faster: such a machine's DHCP question says `HTTPClient`, and the
node answers it with the URL of its file (`http://NODE:8069/kith-netboot-525400123456-SECRET.efi`).
SECRET is 32 hex digits, random to each machine and made when netboot is turned on: a file named
with the MAC alone, or with a guessed secret, gets a 404, so a host on the network cannot fetch it
by scanning. Either way it is unencrypted and unsigned, with the machine's join token in it, and it goes once,
to a named machine only; any other request gets a 404, and the port is closed when netboot is off.
A request must arrive within 10 seconds. The port takes 16 connections at once. A connection that has not
yet named a machine's secret gives its place to a new one when all 16 are taken: the oldest such connection
of the address holding the most of them, so a host that floods the port cannot shut a machine out. An address
holds two such connections at most, and a third is closed. Once a request names a secret, its connection keeps
its place, and a machine holds two.
A piece of a download not taken within 10 seconds of the one before ends it, and no download runs past an hour.
A TFTP request for a machine's file from another address does not end the transfer in progress.
Anyone on that network segment who claims a named card's address while netboot is on gets that
token (it lets nobody join without the machine's code, but with `--unattended` it lets one node join, for an
hour), and can answer network boots faster than the node: use it on a network you trust, for as short as it takes. Machines must start by UEFI on x86-64
and have 1 GB of memory. HTTPS boot, and HTTP boot over IPv6, are not answered.

### Installing on a rented machine

A machine that cannot start from a stick but runs some Linux you can log in to as root is
installed from that system: `os/vps.sh` loads kith OS's kernel with the installer and the image
in a memory disk and starts it in place of the running kernel (kexec). **The disk named is
erased, the system that ran with it**, and the machine restarts as a kith OS node. You run it,
on that machine; nothing here does.

```sh
sh os/build.sh                         # also writes vmlinuz, kith-install.cpio.zst and vps.sh
scp target/os/vmlinuz target/os/kith-install.cpio.zst target/os/vps.sh root@machine:
scp answers.yaml root@machine:
ssh root@machine sh vps.sh --answers answers.yaml --erase vda
sh ci/vm.sh --test vps                 # the same, in QEMU, on a disk that is a file
```

`answers.yaml` is [the installer's](#installing-on-a-machine), with the disk by its name (`lsblk
-d` shows them). Rented machines mostly have a fixed address and no DHCP: give `ip:` the address
and gateway the machine has now (`ip addr`, `ip route`), or it comes back with no network and no
way in. `--erase` says the disk's name a second time; without it the script asks.

**Have another way in ready** (the provider's console or rescue system): once the installer's
kernel starts, the old system and your login are gone. If the installer refuses the answers the
old system comes back, its disk untouched; if the disk was already being written, or the node
comes up with a wrong address, the console is all there is. The kernel has drivers for virtio,
NVMe and AHCI disks and for virtio, Intel (e1000, e1000e, igb), Realtek r8169 and Broadcom tg3
and bnx2 cards, none for Xen, Hyper-V, VMware or AWS ENA: there it has no network.

The script refuses, with nothing done, a machine that starts by BIOS (`ls /sys/firmware/efi`
tells), one with under 1 GB of memory, one without `kexec` or `cpio`, and a disk that is not
there. A cloud that takes disk images takes `kith-os.raw` or `kith-os.qcow2`.

A cloud image has no installer to tell the node its name and address. Write them into the
image before you upload it: `os/config.sh` takes the image and the installer's answers, and writes
the config the installer would have written for them (the hostname, `ip:`, the join token, release
keys, `mesh:`), into the image's config partition, in place:

```sh
umask 077                                 # the copy and the answers hold the join token in plain text
cp target/os/kith-os.raw node-a.raw
sh os/config.sh node-a.raw answers.yaml   # nothing else in the image changes; a second call replaces the first
qemu-img convert -O qcow2 node-a.raw node-a.qcow2
```

The image and the answers file hold the join token in plain text: keep them to yourself (the
script makes the image readable by you alone), and delete them once the node is up. A token is good
once, for an hour ([a cluster](cluster.md#more-than-one-node)): write the config just before you
launch the node, and do not boot a configured image twice (a second node from it is refused).

`disk:` must be in the answers and is not used. `encrypt: true` (the key is the machine's) and
`size:` (a disk of that machine) are refused, and so is any answer the installer would refuse.
Convert to qcow2 after writing, not before.

### Encrypted state

A node's state partition (its certificates, the store, Secrets, volumes) can be kept under
dm-crypt, with the key not on the machine: the cluster holds it. At each start the node brings
its network up, asks the nodes it knows for its key and only then opens its state. A disk taken
out of its cluster, thrown away, or sent back under warranty opens for nobody. It is chosen when
the machine is installed: `encrypt: true` in the [installer's
answers](#installing-on-a-machine), or `kith node netboot --encrypt`. A node installed plain can be
encrypted where it stands with `kith node encrypt` ([how, how long, and why an SSD keeps old plain
blocks](cluster.md#encrypting-a-node-that-was-installed-plain)); installing with `encrypt: true` is better.

```sh
kith node lock beta                    # the cluster stops handing beta's key out: beta restarts, and waits
kith node unlock beta                  # beta is handed its key again, and starts
kith node wipe beta --erase beta       # the key is forgotten for good: beta's state is gone
kith node seal beta                    # beta's own TPM keeps the key too: it starts with no node asked
kith node seal beta --off              # taken back: beta asks the cluster again
kith node passphrase beta              # asks for one, twice, unseen: typed at beta's console, it opens beta's state away from home
kith node passphrase beta --off        # taken away
kith node pin beta --untried-tpm       # asked of beta's own kithd alone: a PIN, twice, unseen; beta's TPM then opens its state only with it typed at its console
kith node recovery beta                # beta, running, makes a new recovery key and shows it, once: the old one opens no more
                                       # (with `wipe` off in beta's policy both open until the new one is typed at beta's console)
kith node duress beta                  # a duress code for beta, shown once: typed at beta's waiting console, it erases beta's way in
kith node duress --all                 # one code for the whole cluster (--off takes either away)
sh ci/vm.sh --test crypt               # all of it, in QEMU, on a disk that is a file
sh ci/vm.sh --test tpm                 # the seal, with a software TPM (swtpm)
sh ci/vm.sh --test blackout            # every node killed at once and started together: nothing typed
sh ci/vm.sh --test duress              # the new recovery key and the duress code, the same way
```

`lock` is for a machine that is lost or about to leave the house: a locked node that still runs
restarts within moments and waits. `wipe` cannot be undone: the cluster no longer holds the key,
and the node, if it still runs, erases what it would need to ask for it and powers off. Every
control node then snapshots the store and drops its log up to the wipe (SECURITY.md says what
stays).

**FIDO2 security keys.** On a running cluster node, enrol two different keys
together. Follow the prompts on the node’s console. Plug in each key in turn and
touch it twice. If either fails, neither is enrolled.

```sh
kith node key add beta
```

When the cluster cannot answer at startup, either key can unlock the state at the
console. To remove both keys, run `kith node key remove beta`. Removal leaves the
state key unchanged. A lost key can still unlock a copy of the disk made before
removal. Kith’s [FIDO2 tests](../adr-fido2.md) use software stand-ins. Keep a
recovery key available when trying physical keys.

**The recovery key.** The installer shows it once, at the console, when it is done (32 digits in
groups of four): write it down. Typed at a waiting machine's console, it opens the state where
no cluster answers: a laptop away from home, or a cluster whose nodes were all off at once. It
opens a locked node too; only `wipe` of a running node, or a duress code, ends that. A cluster
that must come back from a power cut with nobody there seals its control nodes instead: [When
every node was off](cluster.md#when-every-node-was-off).

An install nobody watched (from a URL, or the network) has a recovery key nobody saw. `kith node
recovery beta` has beta, while it runs, make a new one and show it this once (kept nowhere); the
old one opens beta no more. If the command fails, run it again: the old key may be gone. While
nobody was shown a node's recovery key, `kith get node` and the web UI say so; `kith get NodeKey
beta` says `recoverySeen: true` once it was.

**A duress code.** For whoever is made to open a node. `kith node duress beta` makes one and
shows it this once, 32 digits like a recovery key. Typed at beta's console while it waits for
its key, it erases beta's lock record (the disk's own secret, and with it what the recovery key
and a passphrase opened) and, when a node answers, has the cluster forget beta's key, as `wipe`
does. From then on nothing typed opens beta, the recovery key included: there is no way back.
Codes are made by kith, never chosen; `--off` takes one away. A code works at a node once that
node, running, has heard of it (`kith get nodekey beta` says `duress: true`): one that was off
when it was made takes it for a wrong key.

`kith node duress --all` makes one code for the whole cluster. Typed at the waiting console of
any encrypted node, it does to that node what its own code does, and has the cluster forget the
key of every other node under it. Those nodes run on, drop their TPM seal and passphrase, and
open with their own recovery keys alone until `kith node unlock NAME` has the cluster hold
NAME's key again. A node that joins later is not under it, and it is not made while a node has a
recovery key nobody was shown.

A duress code does not reach a disk copied beforehand: with its recovery key or a passphrase it
had, it still opens, and until a node of the cluster has heard the code such a copy on the
cluster's network is still handed its key (`kith node wipe` it from a node you can reach as
well). Flash may keep old blocks: the record is written over with zeros, and no more is
promised. The record and the request to the cluster show that a code exists (not what it is).
Whoever has the code and can reach a node's port can have the cluster forget without being at
any console: keep a code as you keep a recovery key.

**The machine's own TPM.** `kith node seal beta` lets beta keep its key itself, sealed to its
TPM and to the system it runs: it then opens its state at start with no node asked, which is
what a laptop away from home needs. The TPM gives the key only while PCRs 0, 4, 7, 9, 12 and 15
(SHA-256) stand as they stood when it was sealed:

| PCR | Holds |
| --- | --- |
| 0 | the firmware |
| 4 | what it started: the boot loader and kith OS's boot file, with the kernel and the command line that names the system image by its hash |
| 7 | whether Secure Boot is on and whose keys it trusts |
| 9, 12 | a command line or an initramfs given from outside the boot file |
| 15 | what the node's config partition says (name, addresses, kithd's arguments), which no firmware measures and kithd does itself before it asks for the key |

Started with anything else, the node is refused the key, asks the cluster as before and, once
open, seals again: an update, or new firmware, costs one start that needs the cluster or the
recovery key. (kith OS's boot file is not signed for Secure Boot: where that is off, PCR 7 says
so and no more, and a changed boot file is refused the key by PCR 4.) `kith get NodeKey beta`
says whether the key is sealed, or why not. `--off` takes it back, and a locked or wiped node
drops its seal.

What the seal does not cover: a machine taken whole and started as it is opens its state by
itself, and no lock reaches it until it hears its cluster again. Nor a system taken while it
runs, nor a machine with no TPM. The key crosses the TPM chip's bus encrypted, so probing the
chip's pins reads nothing; but someone on the bus when the seal was made, or who resets the TPM
and replays an allowed start's measurements, can still get it (SECURITY.md). It has run against
a software TPM only, never on a real one.

**A passphrase.** For a machine with no TPM, or whose owner will not have the machine alone be
enough: `kith node passphrase beta` asks for one (eight characters or more, ASCII) and gives it
to beta over the cluster's TLS from any node, which keeps none of it. Beta then takes it at its
console where it takes the recovery key. `kith get NodeKey beta` says `passphrase: true`; giving
another replaces it, and `--off` takes it away. The key is then on the node's disk again, wrapped
under a key drawn from the passphrase (Argon2id): whoever has the disk can try passphrases on
machines of their own, so a short or guessable one is no protection, and the recovery key's 128
random bits no longer stand between a taken disk and its state. A locked node drops its
passphrase when it hears of the lock; one that was off did not. It is another way in, not a
second lock.

**The TPM and a PIN.** `kith node pin beta --untried-tpm` asks for a PIN (6 to 32 digits), twice
and unseen, and gives it to beta's own kithd (its socket, or `POST /v1/lock/beta/pin` at beta's
own address); another node refuses it. From then on beta's TPM opens its state only with that
PIN typed at its console. A copy of the disk opens on no other machine, and on this one only
while its system is the one sealed to. The TPM counts each wrong PIN: beta refuses a PIN that
this TPM's lockout would let be guessed one time in a hundred in a year (it names the shortest
it takes), for random digits only: a date or 123456 is among the first guesses. Setting a PIN
takes the TPM's lockout authorization where it is empty, kept in beta's encrypted state alone;
if that state is lost, only clearing the TPM in the firmware's settings gives it back. After too
many wrong PINs the TPM refuses every PIN for a while; the recovery key and the cluster's key
still open. `--off` takes it away, and so does an update that moves the PCRs (until it is set
again) or locking, then unlocking, beta. It has run against a software TPM only, and is refused
without `--untried-tpm` (a word, not a lock) until the checklist in docs/adr-unlock.md ("On
hardware: the owner's checklist") has run on the machine.

What is and is not protected:

- The cluster holds the key wrapped with a secret only the node's disk has (a `NodeKey` in the
  store): neither the store, nor a backup of it, nor the disk alone opens the state. The disk
  together with a cluster that still hands the key out does, which is what `lock` is for: a
  stolen machine that is not locked, started on the cluster's own network, is handed its key.
- Until another node holds the key it stays on the node's disk: a cluster's first node is not
  protected until a second has joined.
- Whoever may apply NodeKeys (the Role that allows it) can lock and wipe, have a node make a new
  recovery key (and is shown it), and make duress codes, through the `kith node` verbs. A NodeKey
  applied by hand (`kith apply`) is refused for everyone, the admin included: the node writes its
  own key, and only those verbs change the rest.
- The config partition (name, address, the spent join token) and the system are not encrypted.

Not yet: a passphrase and the TPM both asked for, the cluster's key and the TPM both asked for,
a keyboard layout at the console, the disk's secret
kept in the TPM, a duress code that opens a decoy.

### A second disk for a node's data

A machine with a second disk can keep data on it, encrypted as a whole under a key kept in the
node's own state (so a node whose state is not encrypted adds none). Run these where kithd runs
(its own socket, as root): `NODE` is the node that kithd is.

```
kith node disk list NODE                   # the disks it has, and the ones it left alone
kith node disk add NODE SERIAL [--wipe] [--quick]
kith node disk remove NODE ID
```

- `list` shows each disk by its serial (and its id once it is a data disk). Nothing is taken
  that has not been added: a stick, a backup disk or the disk the system runs from is left alone.
- `add` names a disk by its **serial** (as `list` shows it), overwrites it through the
  encryption (a large disk takes hours; `--quick` discards its blocks instead, which is fast
  and shows which regions held data) and mounts it. The node mounts it again at every start. It
  refuses a disk that holds a partition table, a filesystem or any data unless given `--wipe`,
  and always the disk the system runs from.
- `remove` takes the disk's id: its header is zeroed and its key forgotten, so what it holds can
  no longer be read (the disk is not erased). A disk that is not in the machine any more has its
  entry and key forgotten. One in use is refused.
- Who may ask: whoever may apply (`add`), delete (`remove`) or get (`list`) a NodeKey. Each add and
  remove, done or refused, is written to the audit log with who asked and the serial; an add
  and a remove are written again when they begin, since they take long. Never a key.

The design is in [adr-second-disk.md](../adr-second-disk.md).

### Not in kith OS yet

A CD image, starting by BIOS, a watchdog for a kithd that hangs while the kernel runs on, Secure Boot
(the image is not signed), drivers for Wi-Fi and sound, graphics but by a [spec](#a-node-that-needs-more-a-spec), a card plugged in later, IPv6
addresses from the network, arm64.
