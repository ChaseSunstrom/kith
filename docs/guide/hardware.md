# Hardware

Every node lists its own hardware from `/sys` and keeps one `Device` per piece in the store,
applied when it turns up and deleted when it is gone (a rescan every half minute): `kith get
device` lists them. A `Device` is named `NODE-CLASS-NAME` (lower case, cut to 63 characters);
its `spec` has `node`, `class` and the device node as `path`. The class is `gpu` (a DRM card,
`/dev/dri/card0`), `display` (a connector with a screen; no path), `input`
(`/dev/input/event3`), `audio` (a sound card, `/dev/snd/controlC0`), `camera` (`/dev/video0`) or
`usb` (not a hub, `/dev/bus/usb/001/004`).

- **Labels** (a selector can name them). All: `kith.dev/node`, `class`, `kith.dev/discovered:
  "true"`. GPUs and USB devices also `vendor`, `model`; a GPU `driver` and, where known, `vram`
  in bytes, and `dmem`, the region of its memory where its driver gives the kernel's dmem cgroup
  one and kithd can give its containers the controller (`drm/0000:03:00.0/vram`); inputs and sound cards `model`. An input, a camera, a sound card, a GPU and a `pci` device also `identity`: a hash of its serial where it has one (which tells it wherever it is plugged, unless a twin in another place says the same serial), else of its ids and its place on the bus, with the USB bus numbers left out and each root hub named by its USB version (`2.00`, `3.10`). Two devices of one class that report the same serial and ids both get their place in it, so a swap of them is seen. Another device behind the same kernel name (`event3`, `video0`, a card) is taken from its holder: a labelled Device is then listed again for `kith-system` alone, and an unlabelled one is deleted. Two identical devices with no serial behind the same root hub version and port cannot be told apart by it. A USB
  device also `bus`, its port (`1-2`), and `serial`, a hash of its serial where it says one:
  its ids are the stick's own to say, so name one stick by `serial` or `bus` with
  `kith.dev/node`; another serial (or none) in its port takes it from its holder.
- `NODE-seat0` is a `Seat` naming the node's displays, inputs, sound cards and GPUs. A rescan
  refreshes the hardware labels on a discovered `Device` or `Seat` and keeps labels you add
  outside that set, such as `rack`. A worker can only repeat those labels unchanged. A resource
  you write by hand keeps its name. If it hides a discovered one, kithd logs the collision
  once until the name is free again.
- For a device node, use a path under `/dev/` for `spec.path` and every entry in `spec.nodes`.
  Kith rejects empty components, `.` and `..` at apply time. The node checks the paths again
  before granting access to a container.
- Do not name nodes `alpha` and `alpha-gpu`: a Device belongs to the node with the longest name
  that starts it. A join that would take a listed Device is refused.
- **NVIDIA's own driver.** A card on it also has `nodes`: what CUDA, OpenGL and Vulkan open
  beside the card (`/dev/nvidiactl`, `nvidia-uvm`, `nvidia-uvm-tools`, `nvidia-modeset`,
  `/dev/nvidiaN`), those that exist. **Not tried on a real card.**
- **A sound card** also has `nodes`: its own playback PCM nodes (`/dev/snd/pcmC1D3p`, one per
  output, not capture and not another card's), so a claim of it, or of a seat that has it, plays
  sound as well as opening the control node.

### Claiming hardware

A workload names `DeviceClaim`s (same namespace) in its template's `deviceClaims`. A claim names
a `seat`, a `device` or a `selector` over `Device` labels, and `access: exclusive` (default) or
`shared`:

```yaml
apiVersion: kith.dev/v1
kind: DeviceClaim
metadata: { name: render }
spec:
  selector: { class: gpu, kith.dev/node: n1 }
  access: exclusive
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: renderer }
spec:
  template:
    containers: [{ name: run, image: example/renderer }]
    deviceClaims: [render]
```

- The workload runs only on the node of the Devices its claims reach. A selector that matches
  Devices on several nodes takes those of the lowest-named node; add `kith.dev/node` to fix the
  node. Claims that reach two nodes hold nothing (the status says so).
- One workload holds a Device at a time. A second exclusive holder waits (`unschedulable`:
  `waiting for DeviceClaim render, held by Workload/default/renderer`) and takes over when the
  first is gone. `shared` claims may have any number of holders, none beside an exclusive one.
  `kith get deviceclaim render -o yaml` shows `status.node`, `devices`, `holders` or `message`.
- A container gets its Devices' nodes in its own `/dev`, beside `null`, `zero`, `full`,
  `random`, `urandom`, `tty`; a GPU brings its render node (`/dev/dri/renderD*`). A missing
  Device or claim stops the unit and says which. `/dev/mem`, `/dev/kmem`, `/dev/port` and
  `/dev/tpm*` are given to no pod, whatever a Device says. Nor is `/dev/kmsg`, a disk's or
  flash's raw node (`/dev/sg*`, `/dev/nvme0`, `/dev/ng*`, `/dev/mtd*`, `/dev/mapper/control`),
  any block device (`/dev/sda`, `/dev/block/8:0`), a link or a plain file: a Device grants a
  node only if it is a character device that is there, whoever wrote the Device. One path that
  is not (or is missing, an unplugged camera or a driver not yet loaded) stops the unit, and
  its status says which Device and path.
  The kernel subsystems refused are `scsi_generic`, `bsg`, `nvme`, `nvme-generic`, `mtd`,
  `tpm`, `tpmrm`, `msr`, `dax`, `ubi`, `ublk-char`, `vfio`, `i2c-dev`, `nvram`, `cpuid`, `mei`, `watchdog`,
  `vfio-dev`, `uio`, `spidev`, `ipmi`, `usbmon`, `drm_dp_aux` and `drm_dp_aux_dev` (read from
  `/sys/dev/char`), and so are char major 21 (sg) and the misc nodes the kernel reports only as
  `misc`: nvram (10:144), watchdog (10:130), vfio (10:196), mcelog (10:227), snapshot (10:231),
  cpu/microcode (10:184) and hpet (10:228). Where `/sys/dev/char` is there
  and a node's subsystem cannot be read, the node is refused too. This is a list of what to
  refuse, not of what to allow: a Device is set by the admin for hardware no list could name,
  and an allowlist would break it. Other raw nodes may exist; a Device is the admin's grant.
  Given on purpose:
  - `/dev/kvm` (10:232) is given: VM workloads need it.
  - `hidraw` nodes are given: security keys and gamepads are such devices.
  - `/dev/loop-control` (10:237) is given: it does nothing without a block device, which is never granted.
  - `userfaultfd` is given: it is a syscall, not a node a Device grants.
  - `/dev/hwrng` (10:183) is given: it only reads random bytes.
- **On kith OS** a device filter on each container's cgroup checks every open and `mknod`: it
  lets through the usual few, the terminals of the container's own `/dev/pts` and each device it
  was given, and refuses the rest, even to a root pod. A pod that made its own node
  (`/dev/net/tun`), or a FUSE program (`/dev/fuse`; kith OS's kernel has FUSE), needs a `Device` with `class: other` and its `path`,
  claimed. Where kithd is
  your own service there is no filter: no one in a user namespace can make a node.
- The right to apply a `DeviceClaim` and a workload that names it is the grant: a Role rule with
  `kinds: ["*"]` covers both, so give it only to someone you trust with any hardware.

**Who may claim what.** A `Device` or `Seat` is given to namespaces by its label
`kith.dev/namespaces`, a comma-separated list (`default, desktop`). A claim in namespace N
reaches it only if the label lists N, or N is `kith-system`, the cluster's own. With no label, a
`gpu` is open to every namespace, and every other `Device` (`input`, `audio`, `camera`,
`display`, `usb`, `pci`, `other`) and every `Seat` is `kith-system`'s alone. A seat claim also needs
each of the Seat's labelled Devices to be given to N. The label is an admin's
(`metadata.labels`, `kith apply -f`): discovery keeps it, except when the Device's identity
changes (another device is behind its name): a labelled GPU, or any other labelled Device, is then listed for
`kith-system` alone until an admin labels it again. That is the one change of the label a worker may make; it cannot
add, change or drop it otherwise. Removing it refuses a claim at the next pass; its `status.message` says why. A
labelled `Device` or `Seat` whose hardware is gone is kept, so the label is there when it comes
back, and marked `kith.dev/absent: "true"` until then: a claim naming it is refused ("is
absent") and a selector passes over it.

**A share of a GPU's vram.** A `shared` claim may say `share: { vram: 512Mi }`: what it asks of
each Device it holds, counted against the Device's `vram` label. A workload's shares add up; one
that does not fit waits, and its message gives the numbers (`status.share`). On a Device with a
`dmem` label the share is also a ceiling: each of the workload's containers gets the sum of its
shares there as `dmem.max` in its cgroup, and the kernel refuses it more of the GPU's memory
(`status.share.DEVICE.enforced: true`). That is where the driver gives the region (amdgpu, xe,
NVIDIA's) and kithd may hand the controller down to its containers (root, or a delegation with
`dmem`; a kithd that cannot gives its Devices no `dmem` label). Elsewhere a share is
cooperative. Read back on a PC with a Radeon iGPU and kithd as root, a `256Mi` share gave the
container's cgroup `drm/0000:74:00.0/vram 268435456` in `dmem.max`, and the claim `enforced:
true`. Untried: MPS, MIG partitions.

### An app as a workload of its own, in a session's window

A `DeviceClaim` on a seat with `access: client` takes none of the seat's devices, so any number
of workloads hold it beside the session, each on the seat's node, in the session's namespace and
only while a workload of that namespace holds the seat. Each gets the render nodes of the seat's
GPUs and read-only access to the seat's directory `/run/seat`. The session creates its Wayland
and PipeWire sockets there. Set the optional `wayland` and `pipewire` fields on the Seat to the
socket names the session uses. Keep the seat's existing devices and namespace grants.

For example, on a workstation named `office-pc` the seat could look like this.

```yaml
apiVersion: kith.dev/v1
kind: Seat
metadata: { name: office-pc-seat0 }
spec:
  node: office-pc
  devices: [office-pc-gpu-card0]
  wayland: wayland-0
  pipewire: pipewire-0
```

Each name is a single filename of at most 97 bytes. A client container then gets
`WAYLAND_DISPLAY=/run/seat/wayland-0` and `PIPEWIRE_REMOTE=/run/seat/pipewire-0`.
A value set by the workload or imported with `envFrom` wins. An omitted name adds no variable.
The session itself chooses its own environment, including `XDG_RUNTIME_DIR`.

```yaml
apiVersion: kith.dev/v1
kind: DeviceClaim
metadata: { name: office-apps }
spec:
  seat: office-pc-seat0
  access: client
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: editor }
spec:
  template:
    deviceClaims: [office-apps]
    containers:
      - name: editor
        image: example.org/editor:3
```

- The app has its own image, limits, volumes and rollback, and shows as one of the claim's
  `status.holders`. It must run as the session's user: the directory is that user's alone.
- At startup a container with input devices gets a read-only `/run/udev` listing just its
  input events and identifying keyboards and mice, unless it mounts its own database.
  The list follows the input devices as they are plugged in and taken out, with no restart;
  a container that mounts its own database keeps it as it is.
- **Input hot-plug.** An input device plugged in or pulled while a container holds its seat
  appears in or leaves its `/dev/input` at the next scan, with no restart (on kith OS, for a
  container that had an input device at start); elsewhere, or when a changed claim or seat takes
  one away, the unit restarts. Not yet: an app on another node shown in this session; a
  NodeWorkload claim. A client of a session is in it: see [SECURITY.md](../../SECURITY.md).

### Running a Flatpak app in a session

`examples/session/` is a session and one Flatpak app in its window, both in the `desktop`
namespace on the seat `desk-seat0`. After the seat exists, `kith apply -f examples/session/session.yaml`
applies it; put your own image names and app ID in place of the placeholders.

What makes it work:

- **One user.** The session and the app both run as uid 1000 (`runAsUser`), a user the example's
  Containerfile makes. The seat's directory is that user's alone, so an app as another user cannot
  open the sockets in it.
- **The session holds the seat.** `desk-seat` is exclusive, so the session takes the seat's
  devices. `session-start.sh` starts the session bus at `/run/seat/bus` and the compositor on
  `/run/seat/wayland-0`, with `XDG_RUNTIME_DIR=/run/seat`.
- **The app is a client.** `desk-apps` has `access: client`: it takes no seat device, only the
  seat's directory and the render nodes. Its `WAYLAND_DISPLAY` and `DBUS_SESSION_BUS_ADDRESS` point
  at those sockets. Its `XDG_RUNTIME_DIR` is its own, `/run/user/1000`, because the seat's
  directory is read-only to it.
- **A home that lasts.** `HOME` is `/home/app`, a Volume (`app-home`) on the seat's node, so the
  app's data outlives its container. `userNamespaces: true` lets Flatpak's sandbox start, and
  `readOnlyRoot: false` lets it install into the image's root.

Untried: nothing here has run on a seat. Not checked: that Flatpak accepts an absolute
`WAYLAND_DISPLAY`, that weston reaches the DRM device as uid 1000 without the video and render
groups, and that `flatpak run` finds an app installed in the image. The repository does not build
or pull the example image. An app that shares the session's user, bus and seat directory is in the
session's trust: see [SECURITY.md](../../SECURITY.md).

### What a seat keeps for itself

```yaml
apiVersion: kith.dev/v1
kind: Seat
metadata: { name: desk-seat0 }
spec:
  node: desk
  devices: [desk-gpu-card0]
  reserve: { cpu: 4, memory: 8Gi }     # kept for whatever holds the seat
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: training }
spec:
  template:
    containers: [{ name: run, image: registry.example/train:1 }]
    yieldTo: { seat: desk-seat0, when: [fullscreen] }   # step back while a game is up
```

- A seat's `reserve` comes off its node for every workload that does not hold the seat, held or
  not. The holder fits only what it wants beyond it; its units are guaranteed the reserve's
  memory (`memory.min`) and go first for CPU and disk (`cpu.weight` and `io.weight` at 10000;
  all else 100). CPUs are not pinned; a GPU is not shared out (not yet).
- kithd sets `status.activity` of a held seat itself, every few seconds: `fullscreen` while the
  seat's sound card plays (any playback counts, music too), `active` for three minutes after its
  keyboard, mouse or pad is touched (kithd notes only that something came, never what), `idle`
  otherwise. A seat nobody holds is idle, and one with no sound card or input is left as it is.
  A session can report `active`, `idle` or `fullscreen`. Run `kith seat activity desk-seat0 fullscreen`
  when a game takes the screen. Use `kith seat activity desk-seat0 idle` when it finishes.
  The command sends `POST /v1/seats/desk-seat0/activity?state=fullscreen` or the selected state.
  Over TLS, the Identity needs a Role that may apply `Seat`s.
  A change wins for ten minutes, then kithd judges again. Posting the same
  value again does not extend the ten minutes (there is no heartbeat yet): a session that must
  stay `fullscreen` longer than that has a sound card or input that says so. (A POST of the value
  already there, or one made before the node first looks at the seat, is not seen as a POST.) A plan with
  `waitForIdleSeats` waits for a node whose seat is `active` or `fullscreen`.
- A workload with `yieldTo` runs on a twentieth of a CPU on that seat's node while the seat is
  in a state it names, and gets its limit back when the state changes (about ten seconds).
  While a replica yields, its unit's `message` in `status.containers` names the seat and
  activity, for example `yielding CPU to desk-seat0 (fullscreen)`.
  Replicas on other nodes keep their CPU limits.
- A template that says `priority: idle` goes further down: `cpu.idle`, the lowest `io.weight` and
  a `memory.high`, on every node and whatever the seat does. Batch work beside a desktop takes
  only spare cycles (see [idle work](workloads.md#idle-work)).

### A TV or kiosk seat

A PC on a TV that shows one web page (a media server's TV page) is a seat held by one container:
a Wayland compositor (cage) with a browser in it. The seat's sound goes out of the TV's HDMI. The
node runs a kith OS image with the card's driver built in (`gpu-nvidia-pascal` for a GeForce GTX
10xx, `gpu-amd-phoenix` for a Ryzen's GPU: [kith OS](os.md#a-node-that-needs-more-a-spec)).

**The image is yours to build.** kith ships no kiosk image: this recipe starts from stock Alpine
and you build and push one image of your own, with the packages in it, to a registry the nodes
reach. Nothing is installed when the seat starts, so the session needs no root and no network but
the page's:

```dockerfile
FROM docker.io/library/alpine:3.22@sha256:<digest of the Alpine you checked>
RUN apk add --no-cache cage chromium mesa-dri-gallium mesa-gbm alsa-utils wlr-randr font-noto \
 && adduser -D -u 1000 kiosk && addgroup kiosk video && addgroup kiosk audio
USER 1000
```

The page is trusted with the seat: a page that runs in the kiosk reads the seat's keyboards and
pads and sets its sound, so point it only at a server you run, and keep the seat in a namespace of
its own (`tv` below) that no one else's workloads share. The seat and each Device of it are given
to that namespace by their label (`kith.dev/namespaces: tv`: add it under `metadata.labels` of
`kith get seat tv-seat0 -o yaml` and of each of the seat's `kith get device`, and apply them), as
under [who may claim what](#claiming-hardware); until then the claim is refused and says why.

```yaml
apiVersion: kith.dev/v1
kind: Volume
metadata: { name: tv, namespace: tv }
spec: { node: tv, path: tv, size: 1Gi }   # the browser's profile
---
apiVersion: kith.dev/v1
kind: DeviceClaim
metadata: { name: tv, namespace: tv }
spec: { seat: tv-seat0, access: exclusive }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: tv, namespace: tv }
spec:
  replicas: 1
  template:
    deviceClaims: [tv]
    initContainers:
      - name: own-profile        # the Volume is root's: give it to the browser's user, then end
        image: registry.example/tv/kiosk@sha256:<digest>
        runAsUser: 0
        command: [chown, "1000:1000", /data]
        volumeMounts: [{ volume: tv, path: /data }]
    containers:
      - name: session
        image: registry.example/tv/kiosk@sha256:<digest>   # pinned by digest, built as above
        runAsUser: 1000
        runAsNonRoot: true
        userNamespaces: true     # Chromium's own sandbox starts: no --no-sandbox
        resources: { memory: 3Gi }     # no cpu: see below
        volumeMounts: [{ volume: tv, path: /data }]
        env:
          - { name: URL, value: "https://media.example/tv" }
          - { name: CARD, value: NVidia }      # the sound card's id: the audio Device's `model` label
          - { name: PCM, value: "3" }          # its output PCM: see Sound below
          - { name: XDG_RUNTIME_DIR, value: /tmp/run }
          - { name: LIBSEAT_BACKEND, value: noop }
        command:
          - sh
          - -c
          - |
            mkdir -p /tmp/run && chmod 700 /tmp/run
            for i in 0 1 2 3; do amixer -q -c "$CARD" sset "IEC958,$i" on; done
            exec cage -- chromium --kiosk --ozone-platform=wayland --ignore-gpu-blocklist \
              --autoplay-policy=no-user-gesture-required --user-data-dir=/data/profile \
              --alsa-output-device="plughw:CARD=$CARD,DEV=$PCM" "$URL"
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: encode, namespace: tv }
spec:
  template:
    priority: idle              # only spare cycles, and a twentieth of a CPU while the TV is full screen
    yieldTo: { seat: tv-seat0, when: [fullscreen] }
    containers: [{ name: run, image: "registry.example/batch/encode@sha256:<digest>", resources: { memory: 2Gi } }]
```

The seat's sound card is a Device with its playback PCM nodes (`/dev/snd/pcmC1D3p`, one per
output), so the claim gives the container the sound as well as the screen. `userNamespaces: true`
costs something (see [workloads](workloads.md#what-a-container-is-given)): a browser's sandbox
reaches kernel code a plain user never calls, which is why the seat has a namespace to itself.
Not tried: this form, with a user that is not root; the first recipe on a spare PC (a GTX 1060)
and on a Ryzen's GPU ran as root with `--no-sandbox`, and that is what these notes come from.

- **Memory only.** A container's `resources.cpu` is a hard `cpu.max`, and drawing in software
  uses every core. The seat's `reserve` is the browser's guarantee; a Workload beside it that must
  stay out of the way is `priority: idle` with `yieldTo` (the second Workload).
- **The screen's mode.** An LG TV prefers 3840x2160 at 30 Hz and offers 4K at 60 Hz only with
  HDMI Ultra HD Deep Colour on for that input. Pick 1080p at 60 Hz (`wlr-randr --output NAME
  --mode 1920x1080@60Hz` in cage) where drawing is in software.
- **Sound.** NVIDIA's HDMI sound starts with its IEC958 switches off (`amixer sset IEC958,0
  on`, up to `,3`). The output PCM is the one whose ELD control (`iface=PCM,name=ELD,device=N`) is
  not empty, which shows once the compositor has set the mode (`amixer cget` splits the jack
  control's name at its comma, so ask for the ELD). A container does not see `/proc/asound`
  (masked): read `/dev/snd/pcmC*D*p` and ask `amixer`.
- **nouveau.** On Pascal it has no reclocking and no video decode: 4K and HEVC play better on a
  GPU with VAAPI (a Ryzen's Radeon 780M). With the firmware built in, cage needs no `WLR_RENDERER`;
  Chromium needs `--ignore-gpu-blocklist` on nouveau.
- **The image.** It comes from a registry (kith reaches a plain-HTTP registry only on the same
  machine), or from a stock Alpine as above, with `apk add` into the Volume so the next start
  has the packages.
- **`status.activity`.** kithd sets it: `fullscreen` while the HDMI sound plays, so `encode`
  drops to a twentieth of a CPU as a film starts and returns about ten seconds after it stops (a
  session may say better with a POST, as above). A seat with no sound card is judged by its
  inputs only.

### Virtual machines

A template's `vms` are virtual machines, beside or instead of its `containers` and `exec` units,
in a Workload, a Job or anything with a template:

```yaml
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: windows }
spec:
  placement: { require: { node.labels.seat: desk } }
  template:
    deviceClaims: [card]              # a DeviceClaim for a GPU set aside for machines
    vms:
      - name: machine
        firmware: /usr/share/edk2/x64/OVMF.4m.fd
        disks: [{ path: /var/lib/machines/windows.raw }]
        cpus: 8
        memory: 16Gi
        resources: { cpu: 8, memory: 17Gi }   # what it costs the node; else its cpus and memory
```

- A machine starts from a `kernel` (a microVM; `initrd`, `cmdline`) or from its `disks` through
  `firmware`. `memory` is required; `cpus` is 1 unless said. A disk is a raw image
  (`readOnly: true` if it must not be written): a `path` is a file on the node.
- **A disk in a replicated Volume.** `disks: [{ volume: home, file: disk.img, size: 40Gi }]`
  names a [Volume](storage.md) instead of a `path` (one of the two, not both; `file` is
  `disk.img` unless said, one name in the Volume's directory). The machine runs where the
  Volume is, as a container that mounts it does. If the file is missing, kithd creates a sparse
  image of the requested size. It never resizes or overwrites an existing image. A sync copies
  the whole image, including sparse regions, up to the Volume's size limit. If a disk requests
  more than this limit, the scheduler leaves the workload unplaced and reports both sizes in
  its status. This also applies to existing workloads after an upgrade. Raise the Volume's
  `size` to fit the requested disk before upgrading. A Volume without a `size` has no such
  limit. A node without the Volume cannot run the machine. When the Volume
  is handed over to another replica, the machine follows it and starts from the same image. Keep
  one replica of the machine. The hypervisor opens kithd's own hard link to the image (in
  `<state>/vm-images`, which no container mounts, made at every start), so a container that
  shares the Volume cannot swap the image for a link to a node's file. A Volume on another file
  system than the state directory's, and an encrypted Volume, holds no machine's disk: the unit's
  note says so and the machine does not start.
- kithd supervises the hypervisor; the serial console (`console=ttyS0`) is the unit's log: `kith
  logs Workload/windows --unit machine`. `hypervisor: qemu` (default, with KVM) or
  `cloudHypervisor`; the node needs `qemu-system-x86_64` (`-aarch64` on arm64) or
  `cloud-hypervisor` on its PATH, and `/dev/kvm`. A cloud-hypervisor whose `--help` names no `image_type` is
  given no disk: it would guess what a disk is from what the machine wrote on it.
- A kernel, firmware or disk by path is never [kithd's own state](access.md#what-a-node-refuses-whatever-the-cluster-says), nor a disk
  the node itself uses (one with a mounted file system or swap): unmount it there first.
- **Passing a device through (VFIO).** When a template with `vms` requests devices and its
  claims supply no PCI address on the assigned node, `status.notes` explains that the VM
  gets no PCI device. This note does not stop the VM. A VM with no claims needs no passthrough.
  A card bound to `vfio-pci` is a Device of class `pci` whose path is its sysfs directory
  (`/sys/bus/pci/devices/0000:01:00.0`), and it has no device node. A DeviceClaim of it is
  granted only while `vfio-pci` has the card (the kernel's own link says so); a VM unit is given
  its address, and a container is given none of it. A card bound to another driver is refused
  with its claim, and nothing else in the Device API takes a PCI path.
- On kith OS, build the [`vms` spec](os.md#a-node-that-needs-more-a-spec) for QEMU on
  x86-64. The plain image omits the hypervisor. In `sh ci/vm.sh --test vms`, a Job boots a
  guest kernel under nested KVM and its serial output reaches the unit log.
- **Reaching the guest.** QEMU uses NAT for outbound connections. `ports: [{ name: ssh, port:
  8022, guest: 22 }]` brings the node's port 8022 to the guest's 22 (`guest` is `port` unless
  said; `protocol: udp` for UDP). A Service with `targetPort: ssh` reaches it from the whole
  cluster. `publish: true` opens the port at every IPv4 address of the node, for whoever reaches
  the node: a NetworkPolicy is not asked, and a port below 1024 needs the node's policy to list it
  (`--node-policy low-ports=443`). These are ports of the node, so one machine of a node has each:
  the scheduler puts machines that want the same port (two replicas of one, for example), or a
  machine and a pod that publishes it, on different nodes, and `status.unschedulable` says which
  port is missing and whose it is. A port of another namespace is refused at apply. Where
  something else on the node has the port, the unit's status says so and QEMU is not started. A
  node whose policy refuses `nodeNetwork` runs no machine that names ports.
- **Restarts.** With `restartPolicy: always`, the default, a machine that ends is started again.
  With `onFailure` only a guest that switched itself off stays off: one that restarted, and a QEMU
  that was ended by a signal or did not say why it ended, are started again, and the unit's status
  gives the reason. What is off stays off when kithd or its node restarts, and on another node
  after a drain or the loss of its node, until you apply a change to the Workload or restart the
  replica (`kubectl delete pod`). A guest that switches itself off while no kithd runs on its node
  is not heard, and is started again.
- **Bringing in a disk** (a Proxmox VM's, for one). Make it raw where it is, put it in a Volume
  under the name the machine gives it, and start the machine with `size` at least the disk's:

  ```sh
  mkdir import && qemu-img convert -O raw vm-100-disk-0.qcow2 import/disk.img
  kith volume put home import
  ```

- **Moving as it runs.** When its node is [drained](cluster.md#restarting-a-node-on-purpose), or
  emptied for an OS update, a machine moves to another node without a restart if it is the only
  unit of its Workload's template, its disks are read-only images that are on both nodes, it holds
  no device and is not confidential, and both nodes have the same processor and QEMU (`status.vms`
  of a Node says which). The image must be the same file on both: kith does not compare them.
  `status.migrations` of the Workload says how far it is, or why it failed; the stream has 30
  minutes. The first node keeps its machine, stopped, until the second says that the copy runs; if
  it cannot run it, or is lost before it says so, the first one's goes on where it stopped. A
  machine whose move failed, and any other machine, is stopped and started on the other node by
  the drain. A machine that writes to its disk is not moved as it runs yet. Every control
  node must run a kithd that knows this ([store format 11](os.md#what-an-update-keeps-the-format-of-the-store)).
  One machine is moved by hand on the node that leads the cluster, as root (there is no `kith`
  command for it): `curl -X POST --unix-socket /run/kith/kithd.sock
  'http://kith/v1/migrate/Workload/default/windows?replica=0&to=NODE'`.
- Firecracker and automatic driver binding are unavailable. The test covers neither
  cloud-hypervisor nor a physical GPU, and **moving a machine between two real nodes is not
  tested**: two QEMUs of one machine are, and the rest against a stand-in for QEMU.

### Switching one GPU

The switch command transfers an exclusive DeviceClaim between workloads. Switching a real
GPU between a desktop and a VM still needs PCI grants, an IOMMU and a driver handoff. The
[`vfio` spec](os.md#a-node-that-needs-more-a-spec) prepares the kernel. The owner would
have to bind the card to `vfio-pci` because kithd does not change drivers. To switch the
holder of an existing claim named `gpu` between workloads named `windows` and `desktop`:

```sh
kith switch gpu windows   # give the machine the claim
kith switch gpu desktop   # return the claim to the session
```

- A claim's `holder` (exclusive claims only) is the workload that takes the Device ahead of
  others, from a holder of its own namespace; a holder of another keeps it and the named
  workload waits. The current holder stops, then the new one starts, and stays until another
  switch. A card keeps its `pci` label under either driver: `selector: { pci: "0000:01:00.0" }`.
- **What a switch loses.** It takes seconds: the session stops, its windows are lost and the
  desktop comes back as a new session. An app that is its own workload waits for a session to
  hold the seat again; its Volumes are kept.
- Not built: two GPUs at once, a frame relay. **Proven only with stand-ins**: no real GPU, VFIO
  bind or driver unbind was tried.

### Confidential machines

`confidential: true` asks the node's processor to encrypt the memory of a template's machines
(SEV-SNP, TDX). **It is no protection from a node you do not trust.** The node itself says that it
has such a processor, and nothing checks it: there is no attestation, so a node that lies runs the
machine in the clear and you are not told. Nor is the machine's disk encrypted by it: the node reads
the image below. What it adds, on a node whose word you take, is that other software there does not
read the machine's memory.

```yaml
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: sealed }
spec:
  placement: { require: { node.labels.cpu: epyc } }
  template:
    confidential: true
    vms:
      - name: machine
        firmware: /usr/share/edk2/x64/OVMF.amdsev.fd   # one built for SEV-SNP (or TDX)
        disks: [{ path: /var/lib/machines/sealed.raw }]
        memory: 8Gi
```

- A node runs it only if its KVM has SEV-SNP or TDX (`kvm_amd/parameters/sev_snp` or
  `kvm_intel/parameters/tdx` in `/sys/module` reads `Y`). **A node with neither runs none of
  it** and says why in the status' `notes`: a kithd as it is made here never falls back. Only
  `vms` units with a `firmware`, under QEMU: any other unit here is refused at apply.
- The scheduler places it only on a node that says it has one (`status.vms.confidential` of the
  Node: `sev-snp` or `tdx`), and says so where there is none. A node of an older kithd does not
  say, and refuses it itself.
- Not yet: no attestation; containers inside such a machine; cloud-hypervisor. **Not tested: a guest on
  SEV-SNP or TDX hardware**, only QEMU's options and the refusal elsewhere.

### Tried on a real PC

kith OS 1.0.0 on an AMD mini PC (a Ryzen with a Radeon 780M), booted over HTTP from the
firmware, claimed with `--claim`, and a desktop Linux PC beside it on the same LAN:

- **Ran:** images pulled from Docker Hub; two replicas of a web server, ready by an HTTP probe,
  one port with `publish: true` reached from the other PC; pod to pod over IPv4 and IPv6.
- **A desktop on the real screen:** a Workload in `kith-system` claiming the seat (`NODE-seat0`:
  the card and two inputs) runs Alpine's weston (DRM backend, pixman renderer) at 2560x1440 with
  a terminal. seatd in a container cannot make the seat active (there is no VT), so the session
  runs with `LIBSEAT_BACKEND=noop`, as root in its container.
- **The other PC as a worker:** its kithd (not root, a user's process) joined with a worker
  token; Jobs placed on it with `placement: { require: { kith.dev/trust: worker } }` ran an
  `exec` unit and a plain container, their logs read through the first node; `kith delete
  node/NAME` then took it out. **A `pod: true` template does not start on a kithd that is not
  root** ("failed to prepare rootfs").
- **Not working yet:** the GPU has only the firmware's framebuffer (no `amdgpu` in the plain image;
  the `gpu-amd-phoenix` [spec](os.md#a-node-that-needs-more-a-spec) builds it in, not yet run here).
  (A Service used to have no status and its name reached nothing on a node started without
  `--mesh`, which kith OS's default is: now its address is on the node's loopback there, and a pod
  on that node reaches it, T-0723.)
