//! A `vms` unit of a template: a virtual machine, run by a hypervisor that is on the node.
//!
//! kithd runs no machine itself: it works out the hypervisor's command line and runs that
//! as the supervised process an exec unit is (its own cgroup, its output in the unit's log,
//! restarted as the template says). The machine's serial console is the unit's output. Each
//! PCI Device a DeviceClaim of the replica holds is passed through (VFIO): a Device whose
//! path is `/sys/bus/pci/devices/ADDRESS`, which [`crate::devices`] finds for every PCI
//! device bound to `vfio-pci`.
//
// ponytail: kithd does not bind a device to vfio-pci (the node's owner does, on the kernel's
// command line: `vfio-pci.ids=`); a machine reaches out through the hypervisor's own NAT
// under QEMU and has no network under cloud-hypervisor; a disk is a raw image, at a path on
// the node or in a Volume's directory on the node that has the Volume ([`resolve`]); x86-64
// and arm64 machine types only. Each is left for later.
//
// A disk in a Volume is opened by the hypervisor at kithd's own hard link to the image, in
// `<state>/vm-images` that no container mounts, made at every start from the file kithd opened
// without following a link and found regular ([`make_images`]): a container of the same Volume
// that swaps the image for a link afterwards changes nothing the hypervisor opens (T-1283).
//
// ponytail: run the machine as one replica (two would write one image); a Volume on another file
// system than the state directory's (an encrypted one) cannot have a link there, so holds no disk
// (a descriptor handed over the root part's socket, QEMU's `-add-fd`, would lift that).
//
// A template that is `confidential` runs its machines with their memory encrypted by the
// processor (AMD SEV-SNP or Intel TDX), where the node has one of the two; nothing of it
// runs on a node that has neither.
//
// ponytail: QEMU's options as its documentation gives them, never run on such a processor
// here; the scheduler goes by the node's own word that it has one (`says`), and nobody
// outside is shown the guest's measurement (attestation). Those are next.

use crate::volumes::Dir;
use kith_api::kinds::{ExecUnit, Hypervisor, VmDisk, VmUnit};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Where the kernel lists PCI devices, and a Device that is one has its path.
pub const PCI: &str = "/sys/bus/pci/devices";

/// The PCI addresses (`0000:01:00.0`) among the device paths a replica was granted.
pub fn pci(devices: &[PathBuf]) -> Vec<String> {
    // (DOMAIN:BUS:DEVICE.FUNCTION in hex, and nothing else: it goes into an option.)
    let address = |path: &PathBuf| path.to_str().and_then(kith_api::kinds::pci_address).map(str::to_string);
    devices.iter().filter_map(address).collect()
}

/// Claims can name ordinary device nodes. Only a PCI address reaches the hypervisor.
pub fn no_pci_note(vms: usize, claimed: bool, addresses: &[String]) -> Option<&'static str> {
    (vms != 0 && claimed && addresses.is_empty())
        .then_some("The DeviceClaims supplied no PCI address on this node. No PCI device is passed through to the VM.")
}

/// What keeps a guest's memory encrypted, out of reach of the node it runs on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Guard {
    /// AMD SEV-SNP.
    SevSnp,
    /// Intel TDX.
    Tdx,
}

/// What this machine has for that, as its KVM says under `sys` (`/sys`): the processor has
/// it, the firmware has it on, and the kernel uses it.
pub fn guard(sys: &Path) -> Option<Guard> {
    let on = |module: &str, parameter: &str| {
        let said = std::fs::read_to_string(sys.join("module").join(module).join("parameters").join(parameter));
        said.is_ok_and(|said| matches!(said.trim(), "Y" | "1"))
    };
    if on("kvm_amd", "sev_snp") {
        Some(Guard::SevSnp)
    } else {
        on("kvm_intel", "tdx").then_some(Guard::Tdx)
    }
}

/// What a node says in its Node's status (`vms`) of the machines it can run: its processor (`cpu`, a
/// print of what a guest sees of it with `-cpu host`, and `model`, its name), its `qemu`'s version, and
/// what keeps a guest's memory encrypted there (`confidential`), each where it has one. The scheduler
/// places a confidential template by it, and a running machine moves only between two that say the same
/// processor and QEMU: a guest that is moved goes on with the instructions it found at its start.
pub fn says(sys: &Path, cpuinfo: &str, qemu: Option<String>) -> serde_json::Value {
    let of = |field: &str| {
        let line = |line: &str| {
            let (name, value) = line.split_once(':')?;
            (name.trim() == field).then(|| value.trim().to_string())
        };
        cpuinfo.lines().find_map(line)
    };
    // (x86's words, then arm64's. The first processor's: a machine whose cores differ says one of them.)
    let seen = [
        "vendor_id",
        "cpu family",
        "model",
        "stepping",
        "flags",
        "CPU implementer",
        "CPU part",
        "CPU variant",
        "CPU revision",
        "Features",
    ];
    let seen: Vec<String> = seen.iter().filter_map(|field| of(field)).collect();
    let mut said = serde_json::Map::new();
    if !seen.is_empty() {
        said.insert("cpu".into(), crate::devices::hashed(&seen.join("\n")).into());
    }
    if let Some(model) = of("model name") {
        let model: String = model.chars().filter(|c| !c.is_control()).take(64).collect();
        said.insert("model".into(), model.into());
    }
    if let Some(qemu) = qemu {
        said.insert("qemu".into(), qemu.into());
    }
    if let Some(guard) = guard(sys) {
        let guard = match guard {
            Guard::SevSnp => "sev-snp",
            Guard::Tdx => "tdx",
        };
        said.insert("confidential".into(), guard.into());
    }
    said.into()
}

/// The version this node's QEMU says it is (`QEMU emulator version 9.1.0 (…)`), if it has one.
pub fn qemu_version() -> Option<String> {
    let binary = format!("qemu-system-{}", std::env::consts::ARCH);
    let mut command = std::process::Command::new(binary);
    command.arg("--version").stdin(std::process::Stdio::null());
    command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    // (Its end is this thread's to collect, not the reaper's of what units leave behind.)
    let (child, _awaited) = kith_runtime::spawn_awaited(|| command.spawn(), |child| Some(child.id())).ok()?;
    version_of(&String::from_utf8_lossy(&child.wait_with_output().ok()?.stdout))
}

fn version_of(said: &str) -> Option<String> {
    let version = said.lines().next()?.split_once(" version ")?.1;
    let version = version.split_whitespace().next()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_' | '~');
    (version.len() <= 64 && version.chars().all(plain)).then(|| version.to_string())
}

/// Which bit of a page's address says it is encrypted, from what CPUID leaf 0x8000001f gives in EBX.
fn encryption_bit(ebx: u32) -> u32 {
    ebx & 0x3f
}

/// [`encryption_bit`] of this processor (QEMU starts no guest that is told another): 51, as the EPYCs
/// with SEV-SNP have it, where it does not say.
fn encryption_bit_here() -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::__cpuid;
        // (The leaf is asked for only where the processor says it has it.)
        if __cpuid(0x8000_0000).eax >= 0x8000_001f {
            let bit = encryption_bit(__cpuid(0x8000_001f).ebx);
            if bit != 0 {
                return bit;
            }
        }
    }
    51
}

/// What a template's machines run under on a machine that has `guard`: nothing more unless
/// the template is `confidential`, which a machine that has no guard refuses.
pub fn confidential(asked: Option<bool>, guard: Option<Guard>) -> Result<Option<Guard>, String> {
    match (asked == Some(true), guard) {
        (false, _) => Ok(None),
        (true, Some(guard)) => Ok(Some(guard)),
        (true, None) => Err("confidential: this node keeps no guest's memory encrypted \
                             (no AMD SEV-SNP and no Intel TDX that its kernel uses), so nothing of this runs here"
            .into()),
    }
}

/// An image a machine's disk is, in a Volume's directory: made once, if the file is not there.
#[derive(Debug, Clone, PartialEq)]
pub struct Image {
    pub dir: Dir,
    pub file: String,
    /// Its size in bytes (the file is sparse).
    pub size: u64,
}

/// `vm` with each disk that names a Volume given the path of its file on this node (in the
/// directory of the Volume among `volumes`, the Volumes this node holds for the workload, by
/// the name the disk gives), and the images that are to be there before it starts. Nothing is
/// made here: a replica that never starts leaves nothing behind. A Volume this node does not
/// hold is why the machine does not run here.
pub fn resolve(
    vm: &VmUnit,
    state: &Path,
    me: &str,
    volumes: &BTreeMap<String, Dir>,
) -> Result<(VmUnit, Vec<Image>), String> {
    // (As `host_dir` has it: the directory it makes is under the state directory as it really is.)
    let state = state.canonicalize().unwrap_or_else(|_| state.to_path_buf());
    let (mut placed, mut images) = (vm.clone(), Vec::new());
    for disk in &mut placed.disks {
        let Some(name) = &disk.volume else { continue };
        let dir = volumes
            .get(name)
            .ok_or_else(|| format!("disks: volume {name} is not on this node"))?;
        // (An encrypted Volume is its own file system, where kithd has no link to make: see `make_images`.)
        if dir.encrypted {
            return Err(format!(
                "disks: volume {name} is encrypted, and a VM disk cannot live in an encrypted Volume (or in one on another file system than the state directory's)"
            ));
        }
        // (A shared Volume of another node is mounted into a container, and no file of it is a disk.)
        if dir.node != me {
            return Err(format!(
                "disks: volume {name} is on node {}, not on this node",
                dir.node
            ));
        }
        let file = disk.file.clone().unwrap_or_else(|| VmDisk::FILE.into());
        // (The machine is given kithd's own link to the image, never a path a container writes.)
        let at = crate::volumes::images(&state, dir)?.join(&file);
        // (It goes into an option of the hypervisor's: a comma would start another.)
        let at = at
            .to_str()
            .filter(|at| !at.contains(',') && !at.contains(char::is_control));
        disk.path = Some(
            at.ok_or("disks: the state directory has a comma or a control character in its path")?
                .into(),
        );
        let size = disk.size.as_ref().map_or(0.0, |size| size.value()) as u64;
        images.push(Image {
            dir: dir.clone(),
            file,
            size,
        });
    }
    Ok((placed, images))
}

/// Make each image that is not in its Volume's directory yet, a sparse file of its size that only
/// kithd can read. A file that is there is left as the machine wrote it, whatever its size; one
/// that is no regular file (a link, a directory put in its place) is refused. Blocking file I/O.
pub fn make_images(state: &Path, images: &[Image]) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    for Image { dir, file, size } in images {
        let said = |why: &dyn std::fmt::Display| format!("volume {}: {file}: {why}", dir.name);
        let root = crate::root_part::volume(state, dir).map_err(|e| format!("volume {}: {e}", dir.name))?;
        let at = root.held().join(file);
        // (`create_new` is O_EXCL: it makes nothing where a link is, and does not follow one.)
        let made = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&at);
        match made {
            Ok(image) => {
                if let Err(e) = image.set_len(*size) {
                    let _ = std::fs::remove_file(&at);
                    return Err(said(&e));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(said(&e)),
        }
        // The file itself, never what a link there names (O_NOFOLLOW), and not opened (O_PATH: a
        // FIFO put there would block it): the descriptor is what is checked and what is linked.
        let found = kith_dm_sys::open_path(&at, nix::fcntl::OFlag::O_NOFOLLOW.bits());
        let found = std::fs::File::from(found.map_err(|e| said(&e))?);
        if !found.metadata().is_ok_and(|kind| kind.is_file()) {
            return Err(said(&"it is not a regular file"));
        }
        // The machine is given kithd's own link to that file, in a directory no container mounts
        // (made fresh at every start, so a start after the Volume's file was replaced takes the
        // one that is there): a container that swaps the Volume's file for a link afterwards
        // changes nothing the hypervisor opens (T-1283). Another file system than the state
        // directory's (an encrypted Volume's) has no link to make: refused.
        // ponytail: kept until the next start or the Volume's wipe (`volumes::wipe`), where its blocks go too.
        let kept = crate::volumes::images(&state.canonicalize().map_err(|e| said(&e))?, dir)?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&kept)
            .map_err(|e| said(&e))?;
        // (Linked under a name of its own and renamed over the final one, so a start at the same
        // time never finds the machine's link missing.)
        static MADE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let temp = kept.join(format!(
            ".link-{}-{}",
            std::process::id(),
            MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&temp);
        let from = format!("/proc/self/fd/{}", found.as_raw_fd());
        nix::unistd::linkat(None, Path::new(&from), None, temp.as_path(), nix::fcntl::AtFlags::AT_SYMLINK_FOLLOW).map_err(|e| {
            said(&format!(
                "cannot link it into {} ({e}): a Volume on another file system than the state directory's holds no VM disk",
                kept.display()
            ))
        })?;
        let renamed = std::fs::rename(&temp, kept.join(file));
        // (Where the final name is a link to that very file already, rename does nothing and the
        // temporary name stays: removed either way.)
        let _ = std::fs::remove_file(&temp);
        renamed.map_err(|e| said(&e))?;
    }
    Ok(())
}

/// The hypervisor's command line for `vm`, with the PCI devices at `pci` passed through, its
/// memory encrypted by `guard` if there is one (QEMU's options: the spec has no other then).
/// A disk that names a Volume has its path from [`resolve`]: one that has none is left out.
pub fn command(vm: &VmUnit, pci: &[String], guard: Option<Guard>) -> Vec<String> {
    let (cpus, bytes) = (vm.cpus.unwrap_or(1), vm.memory.value() as u64);
    let read_only = |disk: &kith_api::kinds::VmDisk| disk.read_only == Some(true);
    let mut line: Vec<String> = Vec::new();
    let mut say = |words: &[&str]| line.extend(words.iter().map(|word| word.to_string()));
    match vm.hypervisor.as_ref().unwrap_or(&Hypervisor::Qemu) {
        Hypervisor::Qemu => {
            let arm = std::env::consts::ARCH == "aarch64";
            say(&[if arm {
                "qemu-system-aarch64"
            } else {
                "qemu-system-x86_64"
            }]);
            // Nothing it was not told of, no window, and an end (not a restart from inside)
            // when the machine restarts: the template's restart policy decides what then.
            say(&["-nodefaults", "-no-user-config", "-display", "none", "-no-reboot"]);
            say(&[
                "-enable-kvm",
                "-cpu",
                "host",
                "-machine",
                if arm { "virt" } else { "q35" },
            ]);
            say(&["-smp", &cpus.to_string(), "-m", &format!("{}M", bytes >> 20)]);
            let nic = format!("user,model=virtio-net-pci{}", forwards(&vm.ports));
            say(&["-serial", "stdio", "-nic", &nic]);
            if let Some(firmware) = &vm.firmware {
                say(&["-bios", firmware]);
            }
            if let Some(kernel) = &vm.kernel {
                say(&["-kernel", kernel]);
            }
            if let Some(initrd) = &vm.initrd {
                say(&["-initrd", initrd]);
            }
            if let Some(cmdline) = &vm.cmdline {
                say(&["-append", cmdline]);
            }
            for (disk, path) in vm.disks.iter().filter_map(|disk| Some((disk, disk.path.as_ref()?))) {
                let ro = if read_only(disk) { ",readonly=on" } else { "" };
                say(&["-drive", &format!("file={path},format=raw,if=virtio{ro}")]);
            }
            for address in pci {
                say(&["-device", &format!("vfio-pci,host={address}")]);
            }
            // (A later `-machine` adds to the first.)
            match guard {
                // (Where the bit that says a page is encrypted is: `encryption_bit_here`.)
                Some(Guard::SevSnp) => {
                    let hashes = if vm.kernel.is_some() { ",kernel-hashes=on" } else { "" };
                    let ram = format!(
                        "memory-backend-memfd,id=ram0,size={}M,share=true,prealloc=false",
                        bytes >> 20
                    );
                    say(&[
                        "-machine",
                        "confidential-guest-support=guard0,memory-backend=ram0",
                        "-object",
                        &ram,
                    ]);
                    let bit = encryption_bit_here();
                    let guest = format!("sev-snp-guest,id=guard0,cbitpos={bit},reduced-phys-bits=1{hashes}");
                    say(&["-object", &guest]);
                }
                Some(Guard::Tdx) => {
                    say(&["-machine", "confidential-guest-support=guard0,kernel-irqchip=split"]);
                    say(&["-object", "tdx-guest,id=guard0"]);
                }
                None => {}
            }
        }
        Hypervisor::CloudHypervisor => {
            say(&[
                "cloud-hypervisor",
                "--cpus",
                &format!("boot={cpus}"),
                "--memory",
                &format!("size={bytes}"),
            ]);
            say(&["--serial", "tty", "--console", "off"]);
            // (Its firmware is given as the kernel is.)
            if let Some(kernel) = vm.kernel.as_ref().or(vm.firmware.as_ref()) {
                say(&["--kernel", kernel]);
            }
            if let Some(initrd) = &vm.initrd {
                say(&["--initramfs", initrd]);
            }
            if let Some(cmdline) = &vm.cmdline {
                say(&["--cmdline", cmdline]);
            }
            for (disk, path) in vm.disks.iter().filter_map(|disk| Some((disk, disk.path.as_ref()?))) {
                let ro = if read_only(disk) { ",readonly=on" } else { "" };
                say(&["--disk", &format!("path={path}{ro}")]);
            }
            for address in pci {
                say(&["--device", &format!("path={}/", Path::new(PCI).join(address).display())]);
            }
        }
    }
    line
}

/// What QEMU's network option says of `ports`: each of the node's ports goes to the guest's, at the
/// node's loopback address (where a Service of this node or, over the mesh, another reaches it), and
/// at every IPv4 address of the node for one that is published.
fn forwards(ports: &[kith_api::kinds::VmPort]) -> String {
    let forward = |port: &kith_api::kinds::VmPort| {
        let protocol = match port.protocol {
            Some(kith_api::kinds::Protocol::Udp) => "udp",
            _ => "tcp",
        };
        let at = if port.publish == Some(true) {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        let guest = port.guest.unwrap_or(port.port);
        format!(",hostfwd={protocol}:{at}:{}-:{guest}", port.port)
    };
    ports.iter().map(forward).collect()
}

/// What a line of [`command`] begins with, by hypervisor: another exec unit's does not. (Of QEMU's, once its
/// control sockets are in front: [`control`], [`tells`].)
const BEGINS: [&[&str]; 2] = [
    &["-nodefaults", "-no-user-config", "-display", "none", "-no-reboot"],
    &["--cpus"],
];

/// The files of the node in `line`, one that [`command`] made: which word has each, and where in it. (Nothing
/// of another line: an exec unit is the node's root, and opens what it likes.)
fn opens(line: &[String]) -> Vec<(usize, std::ops::Range<usize>)> {
    let Some(what) = machine(line) else { return Vec::new() };
    let mut found = Vec::new();
    let mut at = 1;
    while let [flag, value, ..] = &line[at.min(line.len())..] {
        let whole = 0..value.len();
        // (Of an option with parts: from after `file=` to the comma, which no path has.)
        let part = |name: &str| {
            let from = value.starts_with(name).then_some(name.len())?;
            Some(from..value[from..].find(',').map_or(value.len(), |comma| from + comma))
        };
        let file = match (&what, flag.as_str()) {
            (Hypervisor::Qemu, "-bios" | "-kernel" | "-initrd") => Some(whole),
            (Hypervisor::Qemu, "-drive") => part("file="),
            (Hypervisor::CloudHypervisor, "--kernel" | "--initramfs") => Some(whole),
            (Hypervisor::CloudHypervisor, "--disk") => part("path="),
            // (The kernel's own line is text of the store's, which may say any of the others.)
            (_, "-append" | "--cmdline") => {
                at += 2;
                continue;
            }
            _ => None,
        };
        match file {
            Some(range) => {
                found.push((at + 1, range));
                at += 2;
            }
            None => at += 1,
        }
    }
    found
}

/// The hypervisor of `line`, if [`command`] made it.
fn machine(line: &[String]) -> Option<Hypervisor> {
    let (first, rest) = line.split_first()?;
    let has = |with: &[&str]| rest.windows(with.len()).position(|words| words == with);
    match first.as_str() {
        "qemu-system-x86_64" | "qemu-system-aarch64" if has(BEGINS[0]).is_some() => Some(Hypervisor::Qemu),
        "cloud-hypervisor" if has(BEGINS[1]) == Some(0) => Some(Hypervisor::CloudHypervisor),
        _ => None,
    }
}

/// The machine of `unit` held to files that are given to workloads: each file of the node it names is opened
/// here, judged ([`crate::own_state`]: never kithd's own state, nor the disk that is on), and handed to the
/// hypervisor open, so what has the name by then changes nothing. `images` are its Volumes' images, which
/// kithd made in its state for it. A unit that is no machine is as it was.
pub fn hold(unit: &mut kith_runtime::Unit, images: &[Image], state: &Path) -> Result<(), String> {
    let policy = crate::policy::get();
    hold_under(unit, images, state, &policy)?;
    said_raw(&mut unit.command, &takes_image_type)
}

/// Each disk of Cloud Hypervisor's `line` said to be raw, as it is (QEMU's line says so itself). Not said, it
/// looks at how the disk begins: a machine, or a container that has the Volume the disk is a file of, could
/// write there that it is a layer over another file, and be given any file of the node. One that cannot be
/// told (`takes`) is given no disk.
fn said_raw(line: &mut [String], takes: &dyn Fn(&str) -> Result<bool, String>) -> Result<(), String> {
    if machine(line) != Some(Hypervisor::CloudHypervisor) {
        return Ok(());
    }
    let disks: Vec<usize> = (1..line.len())
        .filter(|at| line[at - 1] == "--disk" && line[*at].starts_with("path="))
        .collect();
    if disks.is_empty() || takes(&line[0])? {
        disks.into_iter().for_each(|at| line[at].push_str(",image_type=raw"));
        return Ok(());
    }
    Err("this node's cloud-hypervisor has no `image_type`: it cannot be told that a disk is raw, and a machine could have it read other files of the node. Use qemu, or a cloud-hypervisor that has it".into())
}

/// Whether the hypervisor `program` takes what kind of image a disk is, as its own help says.
fn takes_image_type(program: &str) -> Result<bool, String> {
    let mut command = std::process::Command::new(program);
    // (Looked for where the unit's own is: `Runtime::exec`.)
    command.arg("--help").env("PATH", kith_runtime::DEFAULT_PATH);
    let said = crate::resolver::output_within(&mut command, std::time::Duration::from_secs(5));
    let said = said.map_err(|e| format!("{program}: {e}"))?;
    Ok(said
        .stdout
        .windows(b"image_type".len())
        .any(|part| part == b"image_type"))
}

fn hold_under(
    unit: &mut kith_runtime::Unit,
    images: &[Image],
    state: &Path,
    policy: &crate::policy::Policy,
) -> Result<(), String> {
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::fs::FileTypeExt;
    if machine(&unit.command).is_none() {
        return Ok(());
    }
    // (As `resolve` has it.)
    let state = state.canonicalize().unwrap_or_else(|_| state.to_path_buf());
    let own = crate::own_state::Own::of(&state);
    let made: Vec<PathBuf> = images
        .iter()
        .map(|image| Ok(crate::volumes::images(&state, &image.dir)?.join(&image.file)))
        .collect::<Result<_, String>>()?;
    for (word, range) in opens(&unit.command) {
        let path = PathBuf::from(&unit.command[word][range.clone()]);
        if made.contains(&path) {
            continue;
        }
        let said = |why: &dyn std::fmt::Display| format!("{}: {why}", path.display());
        let file = crate::own_state::open(&path).map_err(|e| said(&e))?;
        let kind = std::fs::File::from(file.try_clone().map_err(|e| said(&e))?).metadata();
        let kind = kind.map_err(|e| said(&e))?.file_type();
        if !kind.is_file() && !kind.is_block_device() {
            return Err(said(&"a machine is given a file or a disk, and it is neither"));
        }
        let refused = own.refusal(policy, &path, file.as_fd());
        if let Some(why) = refused.or_else(|| crate::own_state::in_use(&path, file.as_fd())) {
            return Err(why);
        }
        let open = format!("/proc/self/fd/{}", file.as_raw_fd());
        unit.command[word].replace_range(range, &open);
        unit.files.push(kith_runtime::Held::new(file));
    }
    let given = unit.command.iter().filter_map(|word| {
        let qemu = word.strip_prefix("vfio-pci,host=");
        qemu.or_else(|| {
            word.strip_prefix("path=")?
                .strip_prefix(PCI)?
                .strip_prefix('/')?
                .strip_suffix('/')
        })
    });
    given
        .filter_map(|address| own.refuses_pci(policy, address))
        .next()
        .map_or(Ok(()), Err)
}

/// The first port of the node that the machine of `line` would have (`forwards`) and that something has
/// already: its QEMU would end at once, and say why in its log alone.
pub fn port_taken(line: &[String]) -> Option<kith_api::kinds::NodePort> {
    let nic = line.iter().skip_while(|word| *word != "-nic").nth(1)?;
    nic.split(",hostfwd=").skip(1).find_map(|forward| {
        let (protocol, at) = forward.split_once(':')?;
        let at: std::net::SocketAddr = at.split_once("-:")?.0.parse().ok()?;
        let udp = protocol == "udp";
        let had = match udp {
            true => std::net::UdpSocket::bind(at).err(),
            false => std::net::TcpListener::bind(at).err(),
        };
        let taken = had.is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse);
        let port = at.port();
        taken.then_some(kith_api::kinds::NodePort { vm: true, udp, port })
    })
}

/// Takes from `vm` what of its published ports the node's policy lists not: a port below 1024 is the
/// node's own but for those (`low`), as a pod's is ([`crate::pods`]). It is there on the node itself
/// all the same; why it is no more than that.
pub fn keep_low(vm: &mut VmUnit, low: &std::collections::BTreeSet<u16>) -> Vec<String> {
    let ports = vm.ports.iter_mut();
    let refused = ports.filter(|port| port.publish == Some(true) && port.port < 1024 && !low.contains(&port.port));
    let why = refused.map(|port| {
        port.publish = None;
        format!(
            "vm {}: port {} is not published: this node's policy lists no such port (`--node-policy low-ports={}` where its kithd is started does)",
            vm.name, port.port, port.port
        )
    });
    why.collect()
}

/// Is `line` a machine's under QEMU?
pub fn is_qemu(line: &[String]) -> bool {
    line.first().is_some_and(|binary| binary.starts_with("qemu-system-"))
}

/// QEMU's options for a control socket at `socket`.
fn qmp_at(socket: &Path) -> Result<Vec<String>, String> {
    let at = match socket.to_str() {
        Some(at) if !at.contains('=') => at,
        _ => return Err(format!("control socket {}: not UTF-8, or has an `=`", socket.display())),
    };
    // (A comma in an option's value is doubled.)
    let at = at.replace(',', ",,");
    Ok(vec!["-qmp".to_string(), format!("unix:{at},server=on,wait=off")])
}

/// The socket in `dir` (its replica's private directory) where the machine `unit` says why it ends: one
/// of its own, for QEMU serves one client at a time at each and this one stays till the end. None where
/// the path is too long for a socket: how the guest ended is not known then.
fn telling(dir: &Path, unit: &str) -> Option<std::path::PathBuf> {
    Some(dir.join(format!("{unit}.end"))).filter(|at| at.as_os_str().len() <= 100)
}

/// Gives QEMU's command `line` the socket [`told`] listens at.
pub fn tells(line: &mut Vec<String>, dir: &Path, unit: &str) -> Result<(), String> {
    if let Some(socket) = telling(dir, unit).filter(|_| is_qemu(line)) {
        // (One of a machine that ran before is not taken for this one's.)
        let _ = std::fs::remove_file(&socket);
        line.splice(1..1, qmp_at(&socket)?);
    }
    Ok(())
}

/// Why the machine `unit` ends, once its QEMU says so: `guest-shutdown` for a guest that switched itself
/// off, `guest-reset` for one that asked for a restart, or another of QMP's reasons. It is waited for on a
/// thread of its own, which goes with the machine; one that ends without a word closes the channel.
pub fn told(dir: &Path, unit: &str) -> Option<tokio::sync::oneshot::Receiver<String>> {
    let socket = telling(dir, unit)?;
    let (say, told) = tokio::sync::oneshot::channel();
    let wait = move || {
        // (A machine runs for as long as it runs: what bounds this is its end.)
        const ALWAYS: std::time::Duration = std::time::Duration::from_secs(100 * 365 * 24 * 3600);
        match crate::qmp::Qmp::connect(&socket, std::time::Duration::from_secs(20), ALWAYS) {
            Ok(mut qmp) => qmp
                .shutdown_reason()
                .map(|why| say.send(why))
                .map(drop)
                .unwrap_or_default(),
            Err(e) => eprintln!("kithd: {}: how its guest ends will not be known: {e}", socket.display()),
        }
    };
    let thread = std::thread::Builder::new().name("vm-end".into()).stack_size(128 << 10);
    thread.spawn(wait).ok().map(|_| told)
}

/// The name of a machine's control socket in its replica's private runtime directory.
pub const CONTROL: &str = "qmp.sock";

/// Gives QEMU's command `line` its control socket at `socket` (QMP, for [`crate::qmp`]; the
/// directory is the replica's alone, mode 0700, and the client makes the socket 0600) and, if
/// `incoming`, an incoming mode that waits to be told where from. Another hypervisor's is left as
/// it is. A `socket` that is not UTF-8, or has an `=` in it, is refused: it goes into an option.
pub fn control(line: &mut Vec<String>, socket: &Path, incoming: bool) -> Result<(), String> {
    if !is_qemu(line) {
        return Ok(());
    }
    let mut flags = qmp_at(socket)?;
    if incoming {
        // (-S: paused when the stream is in, until the cutover starts it.)
        flags.extend(["-S".to_string(), "-incoming".to_string(), "defer".to_string()]);
    }
    line.splice(1..1, flags);
    Ok(())
}

/// `vm` as the exec unit that runs it.
pub fn exec(vm: &VmUnit, devices: &[PathBuf], guard: Option<Guard>) -> ExecUnit {
    ExecUnit {
        name: vm.name.clone(),
        command: command(vm, &pci(devices), guard),
        env: Vec::new(),
        resources: vm.resources.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vm(unit: serde_json::Value) -> VmUnit {
        serde_json::from_value(unit).unwrap()
    }

    /// Every file of the node that a machine is given is found in its line, whichever hypervisor's: one that
    /// were not would be opened by its name, unjudged (T-1847).
    #[test]
    fn a_machines_files_are_all_found_in_its_line() {
        for hypervisor in ["qemu", "cloudHypervisor"] {
            let unit = vm(json!({ "name": "vm", "hypervisor": hypervisor, "memory": "1Gi",
                "kernel": "/k", "initrd": "/i", "cmdline": "-kernel",
                "disks": [{ "path": "/d1" }, { "path": "/d 2", "readOnly": true }] }));
            let line = command(&unit, &["0000:01:00.0".into()], None);
            let found: Vec<&str> = opens(&line).into_iter().map(|(at, range)| &line[at][range]).collect();
            assert_eq!(found, ["/k", "/i", "/d1", "/d 2"], "{hypervisor}: {line:?}");
            let unit = vm(json!({ "name": "vm", "hypervisor": hypervisor, "memory": "1Gi",
                "firmware": "/fw", "disks": [{ "path": "/d" }] }));
            let line = command(&unit, &[], None);
            assert_eq!(opens(&line).len(), 2, "{line:?}");
        }
        let line = |words: &[&str]| words.iter().map(|word| word.to_string()).collect::<Vec<_>>();
        assert!(
            opens(&line(&["qemu-system-x86_64", "-kernel", "/k"])).is_empty(),
            "an exec unit's own"
        );
        assert!(opens(&line(&["sleep", "1"])).is_empty() && opens(&[]).is_empty());
    }

    #[test]
    fn a_disk_is_said_to_be_raw_or_not_given() {
        let unit = |hypervisor: &str| {
            let disks = json!([{ "path": "/d" }, { "path": "/e", "readOnly": true }]);
            let unit = json!({ "name": "vm", "hypervisor": hypervisor, "memory": "1Gi", "kernel": "/k",
                "cmdline": "--disk", "disks": disks });
            command(&vm(unit), &[], None)
        };
        let mut line = unit("cloudHypervisor");
        said_raw(&mut line, &|_| Ok(true)).unwrap();
        let disks: Vec<&String> = line.iter().filter(|word| word.starts_with("path=")).collect();
        assert!(
            disks.len() == 2 && disks.iter().all(|disk| disk.ends_with(",image_type=raw")),
            "{line:?}"
        );
        assert!(
            said_raw(&mut unit("cloudHypervisor"), &|_| Ok(false))
                .unwrap_err()
                .contains("image_type")
        );
        assert!(said_raw(&mut unit("cloudHypervisor"), &|_| Err("gone".into())).is_err());
        // QEMU's line says it already, and is not asked.
        let mut line = unit("qemu");
        said_raw(&mut line, &|_| panic!("asked")).unwrap();
        assert_eq!(line, unit("qemu"));
        assert!(
            line.iter()
                .filter(|word| word.starts_with("file="))
                .all(|disk| disk.contains(",format=raw"))
        );
        assert_eq!(takes_image_type("true"), Ok(false));
        assert!(takes_image_type("/nowhere/hypervisor").is_err());
    }

    #[test]
    fn a_machine_is_given_open_files_and_none_of_kithds_own_state() {
        let dir = crate::scratch::Scratch::canonical("kithd-vm-hold");
        let state = dir.join("state");
        std::fs::create_dir_all(state.join("pki")).unwrap();
        std::fs::write(state.join("pki/ca.key"), "secret").unwrap();
        std::fs::write(dir.join("disk"), "x").unwrap();
        std::os::unix::fs::symlink(state.join("pki/ca.key"), dir.join("link")).unwrap();
        let held = |field: &str, at: &Path, images: &[Image], policy: &str| {
            let mut spec = json!({ "name": "vm", "memory": "1Gi", "firmware": dir.join("disk"), "disks": [] });
            match field {
                "disks" => spec["disks"] = json!([{ "path": at }]),
                field => spec[field] = json!(at),
            }
            let mut unit = kith_runtime::Unit {
                command: command(&vm(spec), &[], None),
                ..kith_runtime::Unit::default()
            };
            // (As the controller has it by then: with its control sockets.)
            tells(&mut unit.command, Path::new("/run/r"), "vm").unwrap();
            control(&mut unit.command, Path::new("/run/r/qmp.sock"), true).unwrap();
            hold_under(&mut unit, images, &state, &policy.parse().unwrap()).map(|()| unit)
        };
        // A file of the node's: open, and by no name.
        let unit = held("disks", &dir.join("disk"), &[], "").unwrap();
        assert_eq!(unit.files.len(), 2);
        assert!(
            !unit.command.iter().any(|word| word.contains(dir.to_str().unwrap())),
            "{:?}",
            unit.command
        );
        for field in ["disks", "kernel", "firmware"] {
            for at in ["state/pki/ca.key", "link"] {
                let why = held(field, &dir.join(at), &[], "")
                    .map(|unit| unit.command)
                    .unwrap_err();
                assert!(why.contains("own-state"), "{field} {at}: {why}");
            }
        }
        assert!(held("disks", &dir.join("link"), &[], "own-state").is_ok());
        let why = |at: &str| {
            held("disks", &dir.join(at), &[], "")
                .map(|unit| unit.command)
                .unwrap_err()
        };
        assert!(why("state").contains("neither") && why("none").contains("No such file"));
        // Its own Volume's image is one kithd made for it in the state; asked for by another, it is the state's.
        let image = Image {
            dir: Dir {
                namespace: "shop".into(),
                name: "db".into(),
                path: "db".into(),
                node: "a".into(),
                encrypted: false,
            },
            file: "disk.img".into(),
            size: 1,
        };
        let at = state.join("vm-images/shop/db/disk.img");
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(&at, "x").unwrap();
        assert!(held("disks", &at, &[], "").is_err());
        let unit = held("disks", &at, &[image], "").unwrap();
        assert!(unit.command.iter().any(|word| word.contains(at.to_str().unwrap())));
        // An exec unit is not looked at.
        let mut other = kith_runtime::Unit {
            command: vec!["cat".into(), state.join("pki/ca.key").to_str().unwrap().into()],
            ..kith_runtime::Unit::default()
        };
        let was = other.command.clone();
        hold_under(&mut other, &[], &state, &"".parse().unwrap()).unwrap();
        assert!(other.command == was && other.files.is_empty());
    }

    /// A machine that waits for a migration is started paused (`-S`): QEMU would otherwise run it the moment the
    /// stream completes, and a source that then fails and resumes would leave it running in two places.
    #[test]
    fn a_machine_waiting_for_a_migration_starts_paused() {
        let line = |incoming| {
            let mut line = vec!["qemu-system-x86_64".to_string(), "-m".to_string(), "64".to_string()];
            control(&mut line, Path::new("/run/r/qmp.sock"), incoming).unwrap();
            line
        };
        let waiting = line(true);
        assert!(waiting.contains(&"-S".to_string()), "{waiting:?}");
        assert!(
            waiting.windows(2).any(|pair| pair == ["-incoming", "defer"]),
            "{waiting:?}"
        );
        assert!(!line(false).contains(&"-S".to_string()));
    }

    /// A kernel started directly under QEMU: the machine as asked, its console on the unit's
    /// output, nothing passed as part of another option.
    #[test]
    fn a_vm_unit_is_a_qemu_command_line() {
        let unit = vm(
            json!({ "name": "vm", "kernel": "/boot/vmlinuz", "initrd": "/boot/initrd", "cmdline": "console=ttyS0 quiet", "cpus": 2,
            "memory": "1Gi", "disks": [{ "path": "/var/d.raw" }, { "path": "/var/ro.raw", "readOnly": true }] }),
        );
        let line = command(&unit, &[], None);
        assert!(line[0].starts_with("qemu-system-"));
        let has = |words: &[&str]| line.windows(words.len()).any(|at| at == words);
        assert!(has(&["-smp", "2", "-m", "1024M"]), "{line:?}");
        assert!(has(&["-kernel", "/boot/vmlinuz"]) && has(&["-initrd", "/boot/initrd"]));
        assert!(
            has(&["-append", "console=ttyS0 quiet"]),
            "the command line is one argument"
        );
        assert!(has(&["-serial", "stdio"]) && has(&["-no-reboot"]) && has(&["-enable-kvm"]));
        assert!(has(&["-drive", "file=/var/d.raw,format=raw,if=virtio"]));
        assert!(has(&["-drive", "file=/var/ro.raw,format=raw,if=virtio,readonly=on"]));
        assert!(!line.iter().any(|word| word.contains("vfio")));
        // From a disk: its firmware, and no kernel.
        let disk = command(
            &vm(
                json!({ "name": "vm", "firmware": "/fw/OVMF.fd", "disks": [{ "path": "/var/d.raw" }], "memory": "512Mi" }),
            ),
            &[],
            None,
        );
        assert!(disk.windows(2).any(|at| at == ["-bios", "/fw/OVMF.fd"]) && !disk.contains(&"-kernel".to_string()));
    }

    #[test]
    fn vm_claim_without_pci_says_so() {
        let paths = [PathBuf::from("/dev/dri/card0")];
        let note = no_pci_note(2, true, &pci(&paths)).expect("claimed devices include no PCI address");
        assert!(note.contains("DeviceClaim") && note.contains("PCI"));
        assert!(no_pci_note(0, true, &[]).is_none());
    }

    #[test]
    fn vm_with_pci_has_no_note() {
        let paths = [PathBuf::from("/sys/bus/pci/devices/0000:01:00.0")];
        assert!(no_pci_note(1, true, &pci(&paths)).is_none());
    }

    #[test]
    fn vm_without_claims_has_no_note() {
        assert!(no_pci_note(1, false, &[]).is_none());
    }

    /// Only a Device that is a PCI device (bound to vfio-pci) is passed through, by its
    /// address as the kernel writes it; a device node, or a path that is not one address, is not.
    #[test]
    fn a_vm_unit_is_given_the_pci_devices_its_claims_hold() {
        let granted: Vec<PathBuf> = [
            "/sys/bus/pci/devices/0000:01:00.0",
            "/dev/dri/card0",
            "/sys/bus/pci/devices/10000:e0:00.1",
            "/sys/bus/pci/devices/0000:01:00.0,x-evil=on",
            "/sys/bus/pci/devices/../../../etc",
            "/sys/bus/pci/devices/0000:01:00.0/driver",
        ]
        .map(PathBuf::from)
        .into();
        let held = pci(&granted);
        assert_eq!(held, ["0000:01:00.0", "10000:e0:00.1"]);
        let unit = vm(
            json!({ "name": "gpu", "firmware": "/fw/OVMF.fd", "disks": [{ "path": "/var/win.raw" }], "memory": "8Gi" }),
        );
        let qemu = exec(&unit, &granted, None);
        assert_eq!(qemu.name, "gpu");
        let has = |line: &[String], words: &[&str]| line.windows(words.len()).any(|at| at == words);
        assert!(has(&qemu.command, &["-device", "vfio-pci,host=0000:01:00.0"]));
        assert!(has(&qemu.command, &["-device", "vfio-pci,host=10000:e0:00.1"]));
        assert_eq!(
            qemu.command.iter().filter(|word| word.starts_with("vfio-pci")).count(),
            2
        );
    }

    /// The same machine under cloud-hypervisor: a microVM.
    #[test]
    fn a_vm_unit_is_a_cloud_hypervisor_command_line() {
        let unit = vm(
            json!({ "name": "vm", "hypervisor": "cloudHypervisor", "kernel": "/boot/vmlinux", "cmdline": "console=ttyS0", "cpus": 4,
            "memory": "256Mi", "disks": [{ "path": "/var/d.raw", "readOnly": true }] }),
        );
        let line = command(&unit, &["0000:01:00.0".to_string()], None);
        let has = |words: &[&str]| line.windows(words.len()).any(|at| at == words);
        assert_eq!(line[0], "cloud-hypervisor");
        assert!(has(&["--cpus", "boot=4", "--memory", "size=268435456"]), "{line:?}");
        assert!(has(&["--kernel", "/boot/vmlinux"]) && has(&["--cmdline", "console=ttyS0"]));
        assert!(has(&["--disk", "path=/var/d.raw,readonly=on"]));
        assert!(has(&["--device", "path=/sys/bus/pci/devices/0000:01:00.0/"]));
        assert!(has(&["--serial", "tty", "--console", "off"]));
    }
    /// A disk that names a Volume is a file in the Volume's directory on this node, and the
    /// sparse image of its size is made there once: what is there is never made again, and
    /// what is no regular file there (a link a container put in its place) is refused.
    #[test]
    fn vm_disk_volume_is_the_volumes_file_made_sparse_once() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let state = crate::scratch::Scratch::new("kith-vm-disk");
        let state = state.canonicalize().unwrap();
        let dir = crate::volumes::Dir {
            namespace: "default".into(),
            name: "home".into(),
            path: "data".into(),
            node: "a".into(),
            encrypted: false,
        };
        let volumes = BTreeMap::from([("home".to_string(), dir)]);
        let unit = vm(
            json!({ "name": "vm", "firmware": "/fw/OVMF.fd", "memory": "1Gi", "disks": [
            { "volume": "home", "size": "64Mi" },
            { "volume": "home", "file": "scratch.img", "size": "1Mi", "readOnly": true },
            { "path": "/var/d.raw" }] }),
        );
        let (placed, images) = resolve(&unit, &state, "a", &volumes).unwrap();
        let root = state.join("volumes/default/home/data");
        let line = command(&placed, &[], None);
        let has = |words: &[&str]| line.windows(words.len()).any(|at| at == words);
        // (Kithd's own links to the images, where no container mounts: T-1283.)
        let kept = state.join("vm-images/default/home");
        assert!(has(&[
            "-drive",
            &format!("file={}/disk.img,format=raw,if=virtio", kept.display())
        ]));
        assert!(has(&[
            "-drive",
            &format!("file={}/scratch.img,format=raw,if=virtio,readonly=on", kept.display())
        ]));
        assert!(has(&["-drive", "file=/var/d.raw,format=raw,if=virtio"]));
        assert_eq!(images.len(), 2, "the disk at a path is no image of the Volume's");
        // (Planning made nothing: a directory made for a replica that never starts is left behind.)
        assert!(!root.exists());

        make_images(&state, &images).unwrap();
        let image = root.join("disk.img");
        let made = std::fs::metadata(&image).unwrap();
        assert!(made.is_file() && made.len() == 64 << 20);
        assert_eq!(made.permissions().mode() & 0o777, 0o600);
        assert!(made.blocks() * 512 < made.len(), "sparse: {} blocks", made.blocks());
        assert_eq!(std::fs::metadata(root.join("scratch.img")).unwrap().len(), 1 << 20);
        // The machine's path is a link to that very file, in a directory only kithd enters.
        assert_eq!(std::fs::metadata(kept.join("disk.img")).unwrap().ino(), made.ino());
        assert_eq!(std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777, 0o700);

        // A second start leaves what the guest wrote, and its size, as they are.
        std::fs::write(&image, b"guest").unwrap();
        make_images(&state, &images).unwrap();
        assert_eq!(std::fs::read(&image).unwrap(), b"guest");
        assert_eq!(std::fs::read(kept.join("disk.img")).unwrap(), b"guest");

        // A link put where the image is, or a directory, is refused and nothing behind it is touched.
        let outside = state.join("outside");
        std::fs::write(&outside, b"mine").unwrap();
        std::fs::remove_file(&image).unwrap();
        std::os::unix::fs::symlink(&outside, &image).unwrap();
        let refused = make_images(&state, &images).unwrap_err();
        assert!(refused.contains("disk.img"), "{refused}");
        assert_eq!(std::fs::read(&outside).unwrap(), b"mine");
        std::fs::remove_file(&image).unwrap();
        std::fs::create_dir(&image).unwrap();
        assert!(make_images(&state, &images).unwrap_err().contains("not a regular file"));

        // No Volume of the name on this node: no machine here, and the reason says which.
        let lacking = resolve(&unit, &state, "a", &BTreeMap::new()).unwrap_err();
        assert!(lacking.contains("home") && lacking.contains("this node"), "{lacking}");
        let elsewhere = resolve(&unit, &state, "b", &volumes).unwrap_err();
        assert!(elsewhere.contains("on node a, not on this node"), "{elsewhere}");
    }

    /// A container of the Volume swaps the image for a link to a node's file after kithd checked
    /// it (T-1283): the path the hypervisor is given is kithd's own and never reaches the link.
    #[test]
    fn a_link_put_in_the_volume_after_the_check_never_reaches_the_hypervisor() {
        use std::os::unix::fs::MetadataExt;
        let state = crate::scratch::Scratch::new("kith-vm-swap");
        let state = state.canonicalize().unwrap();
        let dir = crate::volumes::Dir {
            namespace: "default".into(),
            name: "home".into(),
            path: "data".into(),
            node: "a".into(),
            encrypted: false,
        };
        let volumes = BTreeMap::from([("home".to_string(), dir)]);
        let unit = vm(json!({ "name": "vm", "memory": "1Gi", "disks": [{ "volume": "home", "size": "1Mi" }] }));
        let (placed, images) = resolve(&unit, &state, "a", &volumes).unwrap();
        make_images(&state, &images).unwrap();
        let root = state.join("volumes/default/home/data");
        let image = root.join("disk.img");
        std::fs::write(&image, b"guest").unwrap();
        // (Checked at every start, so the one a restart makes finds it again, as it is now.)
        make_images(&state, &images).unwrap();

        let (qemu, cloud) = (command(&placed, &[], None), {
            let mut other = placed.clone();
            other.hypervisor = Some(Hypervisor::CloudHypervisor);
            command(&other, &[], None)
        });
        // The node's file the container would have the machine write, and the swap.
        let outside = state.join("outside");
        std::fs::write(&outside, b"mine").unwrap();
        std::fs::remove_file(&image).unwrap();
        std::os::unix::fs::symlink(&outside, &image).unwrap();

        for line in [qemu, cloud] {
            let named = line
                .iter()
                .filter_map(|word| {
                    let at = word.strip_prefix("file=").or_else(|| word.strip_prefix("path="))?;
                    Some(at.split(',').next()?.to_string())
                })
                .find(|at| at.ends_with("disk.img"))
                .expect("the line names the disk");
            assert!(
                !Path::new(&named).starts_with(&root),
                "the hypervisor is given a path a container writes: {named}"
            );
            assert_eq!(std::fs::read(&named).unwrap(), b"guest", "{named}");
            assert_ne!(
                std::fs::metadata(&named).unwrap().ino(),
                std::fs::metadata(&outside).unwrap().ino()
            );
        }
        assert_eq!(std::fs::read(&outside).unwrap(), b"mine");

        // The wipe of the Volume takes kithd's link with it (it would keep the blocks), and no
        // temporary name of a start is left in the directory.
        let kept = state.join("vm-images/default/home");
        std::fs::remove_file(&image).unwrap();
        std::fs::write(&image, b"guest").unwrap();
        make_images(&state, &images).unwrap();
        let left: Vec<_> = std::fs::read_dir(&kept)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["disk.img"], "{left:?}");
        crate::volumes::wipe(&state, &volumes["home"]).unwrap();
        assert!(!kept.exists() && !state.join("volumes/default/home").exists());
    }

    /// A VM disk cannot be in an encrypted Volume (its own file system: no link of kithd's to make),
    /// and the machine is refused before it starts, with that said.
    #[test]
    fn a_vm_disk_in_an_encrypted_volume_is_refused_at_placement() {
        let dir = crate::volumes::Dir {
            namespace: "default".into(),
            name: "home".into(),
            path: "data".into(),
            node: "a".into(),
            encrypted: true,
        };
        let unit = vm(json!({ "name": "vm", "memory": "1Gi", "disks": [{ "volume": "home", "size": "1Mi" }] }));
        let said = resolve(
            &unit,
            Path::new("/state"),
            "a",
            &BTreeMap::from([("home".to_string(), dir)]),
        )
        .unwrap_err();
        assert!(said.contains("encrypted") && said.contains("home"), "{said}");
    }

    /// A guest's ports are the node's: at its loopback address for its Services, at every address for one
    /// that is published, and one below 1024 only where the node's policy lists it.
    #[test]
    fn a_vms_ports_are_forwarded_from_the_node() {
        let mut unit = vm(json!({ "name": "vm", "kernel": "/k", "memory": "1Gi", "ports": [
            { "port": 8022, "guest": 22 }, { "port": 53, "protocol": "udp", "publish": true }, { "port": 443, "publish": true },
            { "port": 3389, "publish": true },
        ] }));
        let low = std::collections::BTreeSet::from([53]);
        let why = keep_low(&mut unit, &low);
        assert_eq!(why.len(), 1, "{why:?}");
        assert!(why[0].contains("port 443 is not published") && why[0].contains("low-ports=443"));
        let line = command(&unit, &[], None);
        let nic = line
            .iter()
            .position(|word| word == "-nic")
            .map(|at| line[at + 1].as_str());
        assert_eq!(
            nic,
            Some(
                "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:8022-:22,hostfwd=udp:0.0.0.0:53-:53\
                 ,hostfwd=tcp:127.0.0.1:443-:443,hostfwd=tcp:0.0.0.0:3389-:3389"
            )
        );
    }

    /// What a node says of the machines it runs: a print of its processor that another model, or the
    /// same with another flag, does not share, its QEMU's version, and what encrypts a guest's memory.
    #[test]
    fn a_node_says_its_processor_its_qemu_and_what_encrypts_a_guest() {
        let info = |model: &str, flags: &str, mhz: &str| {
            format!(
                "processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\nmodel\t\t: {model}\n\
                 model name\t: AMD EPYC 7313\nstepping\t: 1\ncpu MHz\t\t: {mhz}\nflags\t\t: {flags}\n\n\
                 processor\t: 1\nvendor_id\t: AuthenticAMD\nmodel\t\t: {model}\nflags\t\t: {flags}\n"
            )
        };
        let nothing = Path::new("/nowhere/at/all");
        let said = says(nothing, &info("1", "fpu sse", "3000"), Some("9.1.0".into()));
        assert_eq!(
            (&said["model"], &said["qemu"]),
            (&json!("AMD EPYC 7313"), &json!("9.1.0"))
        );
        assert!(said["cpu"].as_str().is_some_and(|cpu| cpu.len() == 16) && said["confidential"].is_null());
        // (How fast it goes at the moment is not what it is.)
        assert_eq!(said["cpu"], says(nothing, &info("1", "fpu sse", "1500"), None)["cpu"]);
        assert_ne!(said["cpu"], says(nothing, &info("2", "fpu sse", "3000"), None)["cpu"]);
        assert_ne!(
            said["cpu"],
            says(nothing, &info("1", "fpu sse avx512f", "3000"), None)["cpu"]
        );
        let sys = crate::scratch::Scratch::new("kith-vm-says");
        let at = sys.join("module/kvm_amd/parameters");
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join("sev_snp"), "Y\n").unwrap();
        assert_eq!(says(&sys, "", None), json!({ "confidential": "sev-snp" }));
        let version = |said: &str| version_of(said);
        assert_eq!(
            version("QEMU emulator version 9.1.0 (Debian 1:9.1.0+ds-3)\nCopyright (c)\n").as_deref(),
            Some("9.1.0")
        );
        assert_eq!(version(""), None);
        // An EPYC of family 19h, and one of 17h: what else the word says is not the bit.
        assert_eq!(encryption_bit(0x0000_0173), 51);
        assert_eq!(encryption_bit(0x0000_016f), 47);
    }

    /// A confidential template's machine is started with its memory encrypted by what the
    /// node has, and not at all on a node that has neither SEV-SNP nor TDX.
    #[test]
    fn a_confidential_vm_runs_under_what_the_node_has_and_is_refused_where_it_has_nothing() {
        // What KVM says of itself, as files: a machine with none, an AMD one, an Intel one.
        let says = |module: &str, parameter: &str, value: &str| {
            let sys = crate::scratch::Scratch::new("kith-vm-sys");
            let at = sys.join("module").join(module).join("parameters");
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(at.join(parameter), value).unwrap();
            guard(&sys)
        };
        assert_eq!(
            says("kvm_amd", "sev", "Y\n"),
            None,
            "SEV alone encrypts with a key the host could misuse"
        );
        assert_eq!(says("kvm_amd", "sev_snp", "N\n"), None);
        assert_eq!(says("kvm_amd", "sev_snp", "Y\n"), Some(Guard::SevSnp));
        assert_eq!(says("kvm_intel", "tdx", "N\n"), None);
        assert_eq!(says("kvm_intel", "tdx", "Y\n"), Some(Guard::Tdx));
        assert_eq!(guard(Path::new("/nowhere/at/all")), None);

        // Not asked for: as any machine, whatever the node has. Asked for: only with a guard.
        assert_eq!(confidential(None, Some(Guard::Tdx)), Ok(None));
        assert_eq!(confidential(Some(false), None), Ok(None));
        assert_eq!(confidential(Some(true), Some(Guard::SevSnp)), Ok(Some(Guard::SevSnp)));
        let refused = confidential(Some(true), None).unwrap_err();
        assert!(refused.contains("no AMD SEV-SNP and no Intel TDX"), "{refused}");

        let unit = vm(json!({ "name": "vm", "firmware": "/fw/OVMF.fd", "kernel": "/k", "memory": "2Gi" }));
        let plain = command(&unit, &[], None);
        assert!(
            !plain
                .iter()
                .any(|word| word.contains("guard0") || word.contains("memfd"))
        );
        let has = |line: &[String], words: &[&str]| line.windows(words.len()).any(|at| at == words);
        let snp = command(&unit, &[], Some(Guard::SevSnp));
        let bit = encryption_bit_here();
        assert!(
            has(
                &snp,
                &["-machine", "confidential-guest-support=guard0,memory-backend=ram0"]
            ),
            "{snp:?}"
        );
        assert!(has(
            &snp,
            &[
                "-object",
                "memory-backend-memfd,id=ram0,size=2048M,share=true,prealloc=false"
            ]
        ));
        // (The kernel it was told to start is part of what is measured.)
        assert!(has(
            &snp,
            &[
                "-object",
                &format!("sev-snp-guest,id=guard0,cbitpos={bit},reduced-phys-bits=1,kernel-hashes=on")
            ]
        ));
        assert!(has(&snp, &["-m", "2048M"]) && has(&snp, &["-bios", "/fw/OVMF.fd"]));
        let tdx = command(&unit, &[], Some(Guard::Tdx));
        assert!(
            has(
                &tdx,
                &["-machine", "confidential-guest-support=guard0,kernel-irqchip=split"]
            ),
            "{tdx:?}"
        );
        assert!(has(&tdx, &["-object", "tdx-guest,id=guard0"]) && !tdx.iter().any(|word| word.contains("sev")));
    }
}
