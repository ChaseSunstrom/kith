//! What kithd does when it is the machine's first process (kith OS, PLAN §4.1): it mounts
//! what a system needs, names the machine, and when it is done it restarts or powers off
//! the machine, since process 1 may never exit. Orphans are collected as on any machine
//! (`kith_runtime::reap_orphans`: kithd is a subreaper anyway).
//!
//! Told on the kernel command line: `kith.hostname=NAME`; `kith.ip=ADDRESS/BITS[,GATEWAY]`
//! and `kith.dns=ADDRESS` for a machine whose network gives no addresses (without them
//! every network card asks by DHCP); `kith.ntp=ADDRESS[:PORT]` for a time server (see `clock`); `kith.update=DISK` for an update to install from a
//! disk (see `os`); `kith.grow=off` for a state partition that stays as long as it is on a
//! longer disk (see `gpt`); and whatever follows ` -- `, which the kernel hands
//! to its first process as arguments: kithd's own, as in
//! `console=ttyS0 kith.hostname=alpha -- --listen 0.0.0.0:7443 --advertise 10.0.0.5:7443`.
//!
//! Ctrl-Alt-Del (the kernel turns it into SIGINT) restarts the machine, SIGTERM powers it
//! off, each after kithd has stopped what it runs. So does the power button (what a VPS
//! panel's shutdown presses): kithd reads it from the input devices.

use nix::mount::{MsFlags, mount};
use nix::sys::reboot::{RebootMode, reboot, set_cad_enabled};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};

/// Set when kithd was told to stop with SIGTERM: the machine is to power off, not restart.
pub static POWER_OFF: AtomicBool = AtomicBool::new(false);
/// Set by an update that staged a kithd for the keeper to start (update.rs `node`): this kithd's
/// end is a hand-over (keeper.rs `HANDOVER`), not a restart of the machine.
pub static HANDING_OVER: AtomicBool = AtomicBool::new(false);

/// Whether this kithd's end is a hand-over: the flag is set and no power-off was asked since.
/// Its stop leaves the units running (controller.rs), and [`end`] exits for the keeper.
pub fn handing_over() -> bool {
    HANDING_OVER.load(Ordering::Relaxed) && !POWER_OFF.load(Ordering::Relaxed)
}

/// Woken when the power button is pressed: to be waited for beside SIGTERM, which it is.
pub static BUTTON: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// The kernel's `EV_KEY` event type, and the code of the power button.
const EV_KEY: u16 = 1;
const KEY_POWER: u16 = 116;
/// One `input_event` as a 64-bit kernel writes it: two 8-byte time fields, then a u16 type,
/// a u16 code and an i32 value (1 is a press).
const EVENT: usize = 24;

/// Input events as a device gives them, in whatever pieces a read returns.
#[derive(Default)]
struct Events(Vec<u8>);

impl Events {
    /// Takes the next bytes; whether they complete a press of the power button.
    fn power_pressed(&mut self, bytes: &[u8]) -> bool {
        self.0.extend_from_slice(bytes);
        let whole = self.0.len() / EVENT * EVENT;
        let pressed = self.0.as_chunks::<EVENT>().0.iter().any(|event| {
            event[16..18] == EV_KEY.to_ne_bytes()
                && event[18..20] == KEY_POWER.to_ne_bytes()
                && event[20..24] == 1i32.to_ne_bytes()
        });
        self.0.drain(..whole);
        pressed
    }
}

/// Reads one input device until it goes away; a press of the power button is SIGTERM's.
fn listen(mut device: std::fs::File) {
    use std::io::{ErrorKind, Read};
    let (mut events, mut buf) = (Events::default(), [0u8; EVENT * 16]);
    loop {
        match device.read(&mut buf) {
            Ok(n) if n > 0 => {
                if events.power_pressed(&buf[..n]) {
                    eprintln!("kithd: init: the power button is pressed");
                    POWER_OFF.store(true, Ordering::Relaxed);
                    BUTTON.notify_one();
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // (Nothing more, or the device is gone.)
            _ => return,
        }
    }
}

/// Listens on every input device there is, each in a thread of its own (a read of one
/// waits as long as it takes). Only as the first process; nothing else opens /dev/input.
//
// ponytail: the devices there at this moment. A button that appears later (hot-plug) is
// not heard: watch /dev/input with inotify when a machine needs that.
fn power_button() {
    let found = std::fs::read_dir("/dev/input").into_iter().flatten().flatten();
    for entry in found.filter(|entry| entry.file_name().as_encoded_bytes().starts_with(b"event")) {
        if let Ok(device) = std::fs::File::open(entry.path()) {
            std::thread::spawn(move || listen(device));
        }
    }
}

/// Where a node of kith OS keeps its state: the partition labelled `state` is mounted
/// here, and where there is none (a kernel and kithd alone, as ci/vm.sh boots them) it is
/// in memory.
pub const STATE: &str = "/var/lib/kith";

/// How long kithd has run when the slot it started from is marked good.
const GOOD: std::time::Duration = std::time::Duration::from_secs(10);

pub fn is_init() -> bool {
    FIRST.load(Ordering::Relaxed)
}

/// kithd is the machine's first: kept by process 1 (keeper.rs). Set once, at start.
pub static FIRST: AtomicBool = AtomicBool::new(false);

/// What the kernel command line says to kithd.
#[derive(Debug, Default, PartialEq)]
pub struct Options {
    pub hostname: Option<String>,
    /// The first network card's address, how many bits of it are the network's, the way out.
    pub ip: Option<(Ipv4Addr, u8, Option<Ipv4Addr>)>,
    pub dns: Option<IpAddr>,
    /// A time server to ask (`kith.ntp=ADDRESS[:PORT]`) after the ones the network names (see `clock`).
    pub ntp: Option<std::net::SocketAddr>,
    /// Which of kith OS's two slots this kernel's root is (the image says, not a person).
    pub slot: Option<char>,
    /// A disk under /dev with an update on it, for the other slot (see `os`).
    pub update: Option<String>,
    /// This is the installer (see `install`): the URL of its answers, or empty.
    pub install: Option<String>,
    /// `kith.grow=off`: the state partition stays as long as it is on a longer disk.
    pub keep: bool,
}

/// The address the first process can advertise at startup. A removed card has no say.
pub fn address() -> Option<Ipv4Addr> {
    held().address()
}

/// All live DHCP leases. The card that reaches the cluster need not
/// have been the first to answer. Its index can change across boots.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Lease {
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
}

pub fn leases() -> tokio::sync::watch::Receiver<Vec<Lease>> {
    held().changes()
}

/// The same first-lease grace as the boot address choice. Serialize
/// with got() so a card cannot disappear from WAITING before its lease
/// is visible. Call before borrowing the lease watch.
pub fn awaiting_boot_lease() -> bool {
    let _cards = held();
    names_no_other(&waiting(), std::time::Instant::now(), has_carrier)
}

/// What a node's `config` partition says (the installer wrote it): more of the kernel
/// command line, as its `kith.` words and kithd's own arguments. Of the first only a
/// name and addresses: which slot runs, and whether to install, is the image's to say.
pub fn configured(text: &str) -> (String, Vec<String>) {
    let text = text.split(['\0', '\n']).next().unwrap_or_default();
    // (` -- ` as a word of its own: a name may end in dashes.)
    let text = format!(" {text} ");
    let (kernel, arguments) = text.split_once(" -- ").unwrap_or((&text, ""));
    let ours = |word: &&str| {
        ["kith.hostname=", "kith.ip=", "kith.dns=", "kith.ntp="]
            .iter()
            .any(|key| word.starts_with(key))
    };
    let kernel: Vec<&str> = kernel.split_whitespace().filter(ours).collect();
    (
        kernel.join(" "),
        arguments.split_whitespace().map(str::to_string).collect(),
    )
}

/// The config partition's words for kithd, with each `--release-key` that the signed system
/// does not hold taken out, and what to say of each. `image`: the keys in
/// /etc/kith/release-keys (none: the config may name any), or `None` when that file could
/// not be read (then no config key is taken). The partition is measured by no firmware
/// unless the state is sealed: anyone with the disk can write it, and a key it names would
/// be whose releases, root and all, the node takes.
fn vetted(args: Vec<String>, image: Option<&[String]>) -> (Vec<String>, Vec<String>) {
    let (mut kept, mut said) = (Vec::new(), Vec::new());
    let mut words = args.into_iter();
    while let Some(word) = words.next() {
        let keys = match word.strip_prefix("--release-key") {
            Some("") => words.next().unwrap_or_default(),
            Some(given) if given.starts_with('=') => given[1..].to_string(),
            _ => {
                kept.push(word);
                continue;
            }
        };
        let held: Vec<&str> = keys.split(',').map(str::trim).filter(|key| !key.is_empty()).collect();
        let held: Vec<&str> = match image {
            Some([]) => held,
            Some(image) => held
                .into_iter()
                .filter(|key| {
                    let ours = image.iter().any(|mine| mine == key);
                    if !ours {
                        said.push(format!(
                            "kithd: init: the config partition's --release-key {key} is not one of this system's (/etc/kith/release-keys): it is not taken; a new key comes by a release's handover or a new image"
                        ));
                    }
                    ours
                })
                .collect(),
            None => {
                said.push(
                    "kithd: init: this system's release keys (/etc/kith/release-keys) could not be read: the config partition's --release-key is not taken".to_string(),
                );
                Vec::new()
            }
        };
        if !held.is_empty() {
            kept.extend(["--release-key".to_string(), held.join(",")]);
        }
    }
    (kept, said)
}

/// The keys `--release-key` gives in `args` (after `vetted`: the image's).
fn given_keys(args: &[String]) -> Vec<String> {
    let mut given = Vec::new();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let keys = match word.strip_prefix("--release-key") {
            Some("") => words.next().map_or("", String::as_str),
            Some(keys) if keys.starts_with('=') => &keys[1..],
            _ => continue,
        };
        given.extend(
            keys.split(',')
                .map(str::trim)
                .filter(|key| !key.is_empty())
                .map(str::to_string),
        );
    }
    given
}

/// The slaves of dm-0, the verity device the root is: the one this system runs from.
const ROOT_SLAVES: &str = "/sys/block/dm-0/slaves";

/// The entries of `dir`, sorted; none if it is not there.
fn sorted(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    kith_sort::all(&mut all);
    all
}

/// The slave of dm-0 that the root is on: the first by name, so the same one every time. `booted`
/// and `labelled` both take it here.
fn root_slave(slaves: &std::path::Path) -> Option<std::path::PathBuf> {
    sorted(slaves).into_iter().next()
}

/// The disk this system runs from (`vda`), where its root is a verity device.
pub fn booted() -> Option<String> {
    let under = root_slave(std::path::Path::new(ROOT_SLAVES))?;
    disk(&under)?.into_string().ok()
}

/// What `data_disk::off_ours` is given: whether the root is a verity device, the disk it is read
/// from, and the disk of the partition labelled `state` (read the way `labelled` finds it).
pub fn whose_disks() -> (bool, Option<String>, Option<String>) {
    let verity = std::path::Path::new(ROOT_SLAVES)
        .parent()
        .is_some_and(std::path::Path::exists);
    let state = labelled("state").and_then(|device| {
        let seen = std::path::Path::new("/sys/class/block").join(device.file_name()?);
        disk(&seen)?.into_string().ok()
    });
    (verity, booted(), state)
}

fn static_ip(value: &str) -> Option<(Ipv4Addr, u8, Option<Ipv4Addr>)> {
    let (address, gateway) = match value.split_once(',') {
        Some((address, gateway)) => (address, Some(gateway.parse().ok()?)),
        None => (value, None),
    };
    let (address, bits) = address.split_once('/')?;
    let bits = bits.parse().ok().filter(|bits| *bits <= 32)?;
    Some((address.parse().ok()?, bits, gateway))
}

/// kithd's own arguments among those the kernel hands its first process: it also hands on
/// every bare word it did not know itself (`splash`), ahead of what followed ` -- `.
pub fn arguments(given: impl Iterator<Item = String>) -> Vec<String> {
    let mut given = given.peekable();
    let me = given.next().unwrap_or_default();
    while given.peek().is_some_and(|word| !word.starts_with('-')) {
        given.next();
    }
    std::iter::once(me).chain(given).collect()
}

/// Read `kith.*` from a kernel command line; what is not understood is returned to be said,
/// not fatal: a machine that will not start over a misspelt option helps nobody.
pub fn options(line: &str) -> (Options, Vec<String>) {
    let (mut options, mut unknown) = (Options::default(), Vec::new());
    // (After ` -- ` come the first process's arguments, which are clap's to read.)
    let kernel = line.split(" -- ").next().unwrap_or_default();
    for word in kernel.split_whitespace().filter(|word| word.starts_with("kith.")) {
        if word == "kith.install" {
            options.install.get_or_insert_default();
            continue;
        }
        let name = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        match word.split_once('=') {
            // A hostname is a DNS label, as a Node's name is.
            Some(("kith.hostname", value)) if !value.is_empty() && value.len() <= 63 && value.chars().all(name) => {
                options.hostname = Some(value.into());
            }
            Some(("kith.ip", value)) if static_ip(value).is_some() => options.ip = static_ip(value),
            Some(("kith.dns", value)) if value.parse::<IpAddr>().is_ok() => options.dns = value.parse().ok(),
            Some(("kith.ntp", value)) if crate::clock::server(value).is_some() => {
                options.ntp = crate::clock::server(value)
            }
            // (The first one: the image's own, which what is typed at a boot menu follows.)
            Some(("kith.slot", "a")) => drop(options.slot.get_or_insert('a')),
            Some(("kith.slot", "b")) => drop(options.slot.get_or_insert('b')),
            // (A name in /dev, not a path out of it.)
            Some(("kith.update", value)) if !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric()) => {
                options.update = Some(value.into());
            }
            Some(("kith.grow", "off")) => options.keep = true,
            Some(("kith.install", url)) if url.starts_with("http://") || url.starts_with("https://") => {
                options.install = Some(url.into());
            }
            _ => unknown.push(word.into()),
        }
    }
    (options, unknown)
}

/// The machine's name when it is told none: the same at every start, from the address of
/// its first network card (`mac`, as /sys/class/net/*/address has it).
pub fn name_from(mac: Option<&str>) -> String {
    let digits: String = mac
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect();
    match digits.len() {
        12 if digits != "000000000000" => format!("kith-{}", digits[6..].to_ascii_lowercase()),
        _ => "kith".into(),
    }
}

fn first_mac() -> Option<String> {
    let mut cards: Vec<_> = std::fs::read_dir("/sys/class/net").ok()?.flatten().collect();
    kith_sort::by_key(&mut cards, std::fs::DirEntry::file_name);
    let wired = |card: &std::fs::DirEntry| {
        // (1: Ethernet. The loopback is 772.)
        let kind = std::fs::read_to_string(card.path().join("type")).ok()?;
        (kind.trim() == "1").then(|| std::fs::read_to_string(card.path().join("address")).ok())?
    };
    cards.iter().find_map(wired)
}

/// The name servers `resolvers` last wrote to /run/resolv.conf; None before its first write.
static WRITTEN: std::sync::Mutex<Option<Vec<IpAddr>>> = std::sync::Mutex::new(None);

/// Whether `servers` are not what was last written (`written`): a file that holds them already is
/// not written again, so the node's servers are written when they change, whichever card changed them.
fn differs(written: &Option<Vec<IpAddr>>, servers: &[IpAddr]) -> bool {
    written.as_deref() != Some(servers)
}

fn resolvers(servers: &[IpAddr]) {
    let mut written = WRITTEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !differs(&written, servers) {
        return;
    }
    let lines: String = servers.iter().map(|server| format!("nameserver {server}\n")).collect();
    // (The image's root is read-only: its /etc/resolv.conf points here. Where the root
    // can be written and has none, it is pointed here now.)
    let _ = std::fs::create_dir_all("/etc").and_then(|()| {
        // (A file already there, on a root that can be written, would win over it.)
        let _ = std::fs::remove_file("/etc/resolv.conf");
        std::os::unix::fs::symlink("/run/resolv.conf", "/etc/resolv.conf")
    });
    // (Written whole: kithd reads it again while it runs, and half a file is other resolvers.)
    let whole = std::fs::write("/run/resolv.conf.new", lines)
        .and_then(|()| std::fs::rename("/run/resolv.conf.new", "/run/resolv.conf"));
    match whole {
        Ok(()) => *written = Some(servers.to_vec()),
        Err(e) => eprintln!("kithd: init: writing /run/resolv.conf: {e}"),
    }
}

/// The device of the partition a GPT names `label`, from what /sys says of one block
/// device (its `uevent`).
fn partition<'a>(uevent: &'a str, label: &str) -> Option<&'a str> {
    let said = |key: &str| uevent.lines().find_map(|line| line.strip_prefix(key));
    (said("PARTNAME=") == Some(label)).then(|| said("DEVNAME="))?
}

/// The disk a partition is on: `vda` for `/sys/class/block/vda6`.
fn disk(partition: &std::path::Path) -> Option<std::ffi::OsString> {
    Some(std::fs::canonicalize(partition).ok()?.parent()?.file_name()?.to_owned())
}

/// The device of the partition named `label`. Where the root is a verity device, only
/// a partition of the disk the root is on will do: a stick with a partition named `state`
/// must not become the node's store, nor one named `root-b` its next system. A test finds
/// none, as on a development machine, even where it runs on a kith OS node (a Job's pod sees
/// the node's `/sys`): no test writes the node's own disk.
pub(crate) fn labelled(label: &str) -> Option<std::path::PathBuf> {
    if cfg!(test) {
        return None;
    }
    let slaves = std::path::Path::new(ROOT_SLAVES);
    let verity = slaves.parent().is_some_and(std::path::Path::exists);
    let ours = root_slave(slaves).and_then(|under| disk(&under));
    sorted(std::path::Path::new("/sys/class/block"))
        .into_iter()
        .find_map(|device| {
            let uevent = std::fs::read_to_string(device.join("uevent")).ok()?;
            let name = partition(&uevent, label)?;
            on_ours(verity, ours.as_deref(), disk(&device).as_deref()).then(|| std::path::Path::new("/dev").join(name))
        })
}

/// Whether a partition on `disk` may be taken: any, where there is no verity root (the
/// installer from its stick, a development start); where there is one, only one on the disk
/// it is read from, and none when that disk cannot be read (it fails closed).
fn on_ours(verity: bool, ours: Option<&std::ffi::OsStr>, disk: Option<&std::ffi::OsStr>) -> bool {
    match (verity, ours) {
        (false, _) => true,
        (true, None) => false,
        (true, Some(ours)) => disk == Some(ours),
    }
}

/// The firmware's variables, and the one systemd-boot sets to the partition GUID of the ESP it
/// started kith from.
const EFIVARS: &str = "/sys/firmware/efi/efivars";
const LOADER: &str = "LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
/// The most a firmware variable is read as: this one is 78 bytes.
const VARIABLE_MAX: u64 = 1024;

/// The bytes of the firmware variable `name` in `dir`, or `None` when there is no such one.
fn variable(dir: &std::path::Path, name: &str) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    let file = match std::fs::File::open(dir.join(name)) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("reading {name}: {e}")),
    };
    let mut bytes = Vec::new();
    file.take(VARIABLE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("reading {name}: {e}"))?;
    if bytes.len() as u64 > VARIABLE_MAX {
        return Err(format!("{name} is longer than a firmware variable is"));
    }
    Ok(Some(bytes))
}

/// The GUID a firmware variable's bytes hold: four attribute bytes, then its text as UTF-16LE
/// with a NUL after it. Lower case, as a GPT writes one.
fn partuuid(bytes: &[u8]) -> Result<String, String> {
    let text = bytes.get(4..).ok_or("the firmware's boot partition is not written")?;
    if text.len() % 2 != 0 {
        return Err("the firmware's boot partition is not UTF-16".into());
    }
    let units: Vec<u16> = text
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let text = String::from_utf16(&units).map_err(|_| "the firmware's boot partition is not UTF-16")?;
    let text = text.trim_end_matches('\0').to_ascii_lowercase();
    let shaped = text.len() == 36
        && text.char_indices().all(|(at, c)| match at {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        });
    if !shaped {
        return Err("the firmware's boot partition is not a partition's GUID".into());
    }
    Ok(text)
}

/// Whether the partition the firmware's variable names is one of `guids`, the unique GUIDs of
/// a disk's partitions.
fn holds_boot_partition(variable: &[u8], guids: &[String]) -> Result<bool, String> {
    Ok(guids.contains(&partuuid(variable)?))
}

/// Refuses a root whose disk is not the one the firmware started kith from. Where the root is
/// a verity device, a stick with a copy of the public root and verity partitions, and its own
/// config and state, would boot as the node. systemd-boot sets the variable to its ESP's GUID,
/// and the root's disk must hold a partition of that GUID. With no variable (a kernel started
/// without systemd-boot) the disk goes on unchecked, and that is said. No verity root, nothing
/// to check.
fn check_boot_disk() -> Result<(), String> {
    let Some(disk) = booted() else { return Ok(()) };
    let dir = std::path::Path::new(EFIVARS);
    let efi = std::path::Path::new("/sys/firmware/efi");
    if efi.is_dir() && std::fs::read_dir(dir).map_or(true, |mut all| all.next().is_none()) {
        let quiet = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
        match mount(Some("efivarfs"), EFIVARS, Some("efivarfs"), quiet, None::<&str>) {
            // (Already there: as in `early`.)
            Ok(()) | Err(nix::errno::Errno::EBUSY) => {}
            Err(e) => return Err(format!("mounting the firmware's variables: {e}")),
        }
    }
    let Some(bytes) = variable(dir, LOADER)? else {
        eprintln!("kithd: init: the firmware names no boot partition, so the disk {disk} is not checked against one");
        return Ok(());
    };
    let sectors = std::fs::read_to_string(format!("/sys/block/{disk}/size"))
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .ok_or_else(|| format!("the size of {disk} is not known"))?;
    let opened =
        std::fs::File::open(std::path::Path::new("/dev").join(&disk)).map_err(|e| format!("opening {disk}: {e}"))?;
    let guids = crate::gpt::guids(&opened, sectors).map_err(|e| format!("{disk}: {e}"))?;
    if holds_boot_partition(&bytes, &guids)? {
        Ok(())
    } else {
        Err(format!(
            "the firmware started kith from a partition that {disk} does not hold: its root is not this machine's"
        ))
    }
}

/// Whether the state partition may be grown to the end of its disk at this start: not when the
/// options keep its size, and not while an encryption in place has begun, whose pass is over the
/// partition as it was (the partition's end moving under it would leave its tail plain).
fn may_grow_state(keep: bool, pass_begun: bool) -> bool {
    !keep && !pass_begun
}

/// Whether the state may grow at this start, given the options' `keep` and the node's config
/// partition when it is sealed (`config`): the decision the boot makes before the state is prepared.
fn grow_at_start(keep: bool, config: Option<&std::path::Path>) -> bool {
    may_grow_state(keep, config.is_some_and(pass_begun))
}

/// Whether an encryption in place has begun on the node whose config partition is `config`: its
/// journal holds a pass. A config that cannot be read is taken as begun, so nothing is grown.
fn pass_begun(config: &std::path::Path) -> bool {
    std::fs::File::open(config)
        .ok()
        .and_then(|config| crate::in_place::begun(&config).ok())
        .unwrap_or(true)
}

/// Where the disk this node runs from goes on past its state partition, make the partition
/// end where the disk does (see `gpt`): the image's is 32 MB, whatever it was written to.
/// Check for a blank partition *before* growing it. Otherwise the image's
/// old backup GPT lies inside the extended partition, which is no longer blank.
fn prepare_state(plain: bool, grow: bool) {
    let Some(device) = labelled("state") else { return };
    // Only the plain state on our own verity root disk. Never an encrypted
    // partition or a mapping opened with its key, nor a development host.
    if plain && std::path::Path::new(ROOT_SLAVES).is_dir() {
        match initialize_state(&device, std::path::Path::new("/usr/share/kith/state.ext4")) {
            Ok(true) => eprintln!("kithd: init: initialized empty state on {}", device.display()),
            Ok(false) => {}
            Err(e) => {
                eprintln!("kithd: init: checking or initializing {}: {e}", device.display());
                return;
            }
        }
    }
    if !grow {
        return;
    }
    let Some(disk) = disk(&std::path::Path::new("/sys/class/block").join(device.file_name().unwrap_or_default()))
    else {
        return;
    };
    let said = |what: &str| {
        let text = std::fs::read_to_string(std::path::Path::new("/sys/block").join(&disk).join(what));
        text.ok().and_then(|text| text.trim().parse::<u64>().ok())
    };
    // (A partition table counts in sectors of 512 bytes: a disk that counts otherwise is left.)
    let (Some(512), Some(sectors)) = (said("queue/logical_block_size"), said("size")) else {
        return;
    };
    let opened = std::fs::File::options()
        .read(true)
        .write(true)
        .open(std::path::Path::new("/dev").join(&disk));
    let widened = opened.map_err(|e| e.to_string()).and_then(|disk| {
        let Some(now) = crate::gpt::widen(&disk, sectors, "state")? else {
            return Ok(None);
        };
        // (Refused, the kernel reads the table at the next start, and the state grows then.)
        kith_dm_sys::resize_partition(&disk, now.number, now.start * 512, now.sectors * 512)
            .map_err(|e| format!("its table is written, and the kernel will not take it before the next start: {e}"))?;
        Ok(Some(now.sectors / 2048))
    });
    match widened {
        Ok(Some(size)) => eprintln!("kithd: init: the state partition now ends where its disk does: {size} MB"),
        Ok(None) => {}
        Err(e) => eprintln!("kithd: init: the state partition stays as long as it is: {e}"),
    }
}

/// Whether this start has an encrypted node's state to open (and so a pass to finish first): not
/// the installer's, and not a kithd started again over a state the one before mounted. One started
/// again with the state NOT mounted is the one that follows a kithd that died before it was.
fn opens_sealed(installing: bool, again: bool, state_mounted: bool) -> bool {
    !installing && !(again && state_mounted)
}

/// Encrypt the state partition in place if the node's config partition says it is due (a marker,
/// or a pass the last start did not finish: in_place.rs), under the key the lock record holds,
/// through the mapping `kith-inplace`. After `widen` and before the state is mounted or opened:
/// the state is opened under the same key at the end of this start, as an encrypted node's.
/// An error is a state that is not a plain file system any more or not yet: the caller stops.
fn encrypt_in_place(config: &std::path::Path, record: &crate::crypt::Record) -> Result<(), String> {
    use crate::in_place::{self, Outcome, Point};
    use std::io::Seek;
    let io = |what: &'static str| move |e: std::io::Error| format!("{what}: {e}");
    let rw = |path: &std::path::Path| std::fs::File::options().read(true).write(true).open(path);
    let config = rw(config).map_err(io("opening the config partition"))?;
    let due = in_place::marked(&config).and_then(|marked| Ok(marked || in_place::begun(&config)?));
    if !due.map_err(io("reading the encryption marker"))? {
        return Ok(());
    }
    // Recheck on this boot in case an update landed after the request.
    // Once the journal exists, finish the pass even if the ESP needs repair.
    if !in_place::begun(&config).map_err(io("reading the encryption journal"))? {
        crate::os::in_place_slots()?;
    }
    let device = labelled("state").ok_or("an encryption in place is due, and no partition is labelled state")?;
    let part = rw(&device).map_err(io("opening the state partition"))?;
    let total = (&part)
        .seek(std::io::SeekFrom::End(0))
        .map_err(io("measuring the state partition"))?;
    let resumed = in_place::progress(&config)
        .map_err(io("reading the journal"))?
        .map_or(0, |(done, _)| done);
    // (The line a console and the panel the installer draws on show of the pass, at most one a
    // second, and where a resumed pass resumes. No screen is no panel: the console has the line.)
    let mut meter = in_place::Meter::new(total, in_place::CHUNK, resumed, std::time::Instant::now());
    // (The start line and the panel are said once at_boot has decided on a pass: see `open`.)
    let screen = std::cell::RefCell::new(crate::install::fb::open());
    let (start, percent) = (meter.start_line(), meter.percent(resumed));
    // (ci/vm/encrypt.sh greps the resumed start with a comma after "in place", and a progress line
    // by "in place: N% of N MB": both stay.)
    let joint = if resumed > 0 { "," } else { ":" };
    // (The mapping is the whole partition, as the one that opens the state is: what is written
    // through it here is what that one reads.)
    let open = |key: &[u8; 64], run: &mut dyn FnMut(&dyn in_place::Disk) -> std::io::Result<()>| {
        // (Said only now: at_boot opens the mapping for a pass it runs, and not for a journal it
        // forgets, or a refusal, which say their own.)
        eprintln!("kithd: init: encrypting the state in place{joint} {start}");
        show_pass(&mut screen.borrow_mut(), &start, percent);
        // (One a kithd that died mid-pass left: the pass is resumed from the journal, not the mapping.
        // None is the usual answer, and is not an error.)
        let _ = kith_dm_sys::remove("kith-inplace");
        let mapped = kith_dm_sys::crypt("kith-inplace", &device, 0, total / 512, key)?;
        let through = crate::crypt::opened(&mapped).and_then(|through| run(&through));
        let closed = crate::crypt::unmap("kith-inplace");
        through.and(closed)
    };
    let mut done = resumed;
    let mut hit = |point: Point| {
        if point == Point::ChunkDone {
            done += 1;
            if let Some(line) = meter.due(done, std::time::Instant::now()) {
                eprintln!("kithd: init: encrypting the state in place: {}", line.text);
                show_pass(&mut screen.borrow_mut(), &line.text, line.percent);
            }
        }
        Ok(())
    };
    let ran = in_place::at_boot(&config, &part, total, record.plain_key(), &open, &mut hit);
    match ran.map_err(io("encrypting the state in place"))? {
        Outcome::Encrypted => {
            // (The console only: the panel is cleared when `screen` drops, a moment after, so a
            // final frame would not be seen.)
            eprintln!("kithd: init: the state is encrypted in place");
        }
        Outcome::Cleaned => {
            eprintln!("kithd: init: the state was encrypted in place already: its journal is forgotten")
        }
        Outcome::Nothing => {}
    }
    Ok(())
}

/// Draw a pass's line and its bar on the panel the installer draws on, if there is one. A panel
/// that cannot be drawn on is said of on the console; the pass goes on.
fn show_pass(screen: &mut Option<crate::install::fb::Device>, line: &str, percent: u64) {
    use crate::install::fb::{self, Panel};
    let Some(device) = screen.as_mut() else {
        return;
    };
    let mut frame = device.frame();
    fb::draw_progress(
        &mut frame,
        &[],
        0,
        Some(percent),
        "Encrypting the state in place",
        line,
        "",
    );
    if let Err(e) = device.show(&frame) {
        eprintln!("kithd: init: the picture is not on the screen: {e}");
    }
}

/// How many blocks the ext4 file system with this superblock has, and how long one is.
fn ext4_blocks(superblock: &[u8]) -> Option<(u64, u64)> {
    let word = |at: usize| {
        superblock
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if superblock.get(0x38..0x3A) != Some(&[0x53, 0xEF]) {
        return None;
    }
    // (The upper half counts only where the file system says it has one: 64bit.)
    let upper = if word(0x60)? & 0x80 != 0 { word(0x150)? } else { 0 };
    // (A block is 1 to 64 KiB.)
    let block = 1024u64 << word(0x18).filter(|shift| *shift <= 6)?;
    Some((u64::from(upper) << 32 | u64::from(word(4)?), block))
}

/// Grow the state's file system to the device it is on, where it is smaller: what to say
/// of it. (Not asked of the kernel otherwise: it says a line on the console each time, in
/// the middle of whatever this is saying.)
fn grow(device: &std::path::Path) -> Option<String> {
    use std::os::unix::fs::FileExt;
    // (`kith.grow=off` is for this too: a partition made longer at an earlier start.)
    if std::fs::read_to_string("/proc/cmdline").is_ok_and(|line| options(&line).0.keep) {
        return None;
    }
    let file = std::fs::File::open(device).ok()?;
    let read = || {
        let mut superblock = [0; 1024];
        file.read_exact_at(&mut superblock, 1024).ok()?;
        ext4_blocks(&superblock)
    };
    let (before, block) = read()?;
    let fits = std::io::Seek::seek(&mut &file, std::io::SeekFrom::End(0)).ok()? / block;
    if fits <= before {
        return None;
    }
    match kith_dm_sys::grow(std::path::Path::new(STATE), fits) {
        // (Blocks too few for another group of them are left: nothing grew, nothing is said.)
        Ok(()) => read().filter(|(now, _)| *now > before).map(|(now, _)| {
            format!(
                "kithd: init: the state's file system grown to {} MB",
                (now * block) >> 20
            )
        }),
        Err(e) => Some(format!(
            "kithd: init: the state's file system is not as big as its partition: {e}"
        )),
    }
}

/// An unreadable or damaged partition is never a fresh one. Even a lost
/// superblock can leave an all-zero head. Read just 4 KiB on a normal boot.
fn empty_state(device: &mut impl std::io::Read, mut bytes: u64) -> std::io::Result<bool> {
    if bytes < 4096 {
        return Ok(false);
    }
    let mut head = [0; 4096];
    device.read_exact(&mut head)?;
    if head.iter().any(|&b| b != 0) {
        return Ok(false);
    }
    bytes -= head.len() as u64;
    let mut buf = vec![0; 128 * 1024];
    while bytes != 0 {
        let n = bytes.min(buf.len() as u64) as usize;
        device.read_exact(&mut buf[..n])?;
        if buf[..n].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        bytes -= n as u64;
    }
    Ok(true)
}

/// The head of a state partition, the first bytes of its file system: a first boot's copy of the
/// seed writes the head last, after a sync of the rest, so a blank head is a copy cut before it.
const HEAD: u64 = 4096;

/// The seed of a first boot, opened and checked against a partition of `size` bytes: its file, and
/// its length (a whole ext4 image, as big as the partition at most).
fn checked_seed(seed: &std::path::Path, size: u64) -> std::io::Result<(std::fs::File, u64)> {
    use std::io::Error;
    use std::os::unix::fs::FileExt;
    let seed = std::fs::File::open(seed)?;
    let mut superblock = [0; 1024];
    seed.read_exact_at(&mut superblock, 1024)?;
    let len = seed.metadata()?.len();
    if len < HEAD || len > size || ext4_blocks(&superblock).and_then(|(n, b)| n.checked_mul(b)) != Some(len) {
        return Err(Error::other("invalid state filesystem image or partition too small"));
    }
    Ok((seed, len))
}

/// Read and write through one exclusive open of the unmounted partition.
/// Check the seed's whole extent and that it fits before changing any byte. A blank partition,
/// or one whose copy of the seed was cut part way (see [`cut_copy`]), gets the seed; anything
/// else is left as it is and is `false`.
fn initialize_state(device: &std::path::Path, seed: &std::path::Path) -> std::io::Result<bool> {
    use std::io::{Error, Read, Seek, SeekFrom};
    use std::os::unix::fs::OpenOptionsExt;
    let mut target = std::fs::File::options()
        .read(true)
        .write(true)
        .custom_flags(nix::libc::O_EXCL | nix::libc::O_NOFOLLOW)
        .open(device)?;
    let size = target.seek(SeekFrom::End(0))?;
    target.rewind()?;
    let blank = empty_state(&mut target, size)?;
    // (A seed that does not check is an error for a blank partition, and for one in use is what
    // it always was: left as it is.)
    let (mut seed, len) = match checked_seed(seed, size) {
        Ok(checked) => checked,
        Err(e) if blank => return Err(e),
        Err(_) => return Ok(false),
    };
    if !blank {
        target.rewind()?;
        if !cut_copy(&mut target, &mut seed, len, size)? {
            return Ok(false);
        }
    }
    // (Everything past the head first, synced; then the head, synced. A power cut leaves a blank
    // head or a whole one, never a head over a copy that is not whole.)
    seed.seek(SeekFrom::Start(HEAD))?;
    target.seek(SeekFrom::Start(HEAD))?;
    if std::io::copy(&mut (&mut seed).take(len - HEAD), &mut target)? != len - HEAD {
        return Err(Error::other("short state filesystem image"));
    }
    target.sync_all()?;
    seed.rewind()?;
    target.rewind()?;
    if std::io::copy(&mut (&mut seed).take(HEAD), &mut target)? != HEAD {
        return Err(Error::other("short state filesystem image"));
    }
    target.sync_all()?;
    Ok(true)
}

/// Whether the partition holds a first boot's copy of the seed cut part way, which is to be copied
/// again: each 512-byte sector of the seed's extent is blank or the seed's own (a write torn at a
/// sector leaves some of a block or the head written, the rest blank), and nothing past the extent
/// is set. A used file system that lost its superblock is none of these: its sectors are not the
/// seed's. The head is the first sectors, so it is held to the same rule.
fn cut_copy(
    target: &mut impl std::io::Read,
    seed: &mut impl std::io::Read,
    len: u64,
    size: u64,
) -> std::io::Result<bool> {
    const SECTOR: usize = 512;
    let blank = |part: &[u8]| part.iter().all(|&byte| byte == 0);
    let (mut here, mut want) = (vec![0; SECTOR], vec![0; SECTOR]);
    let mut at = 0;
    // (The head is written last: one that is the seed's whole is a copy that finished, not one cut.)
    let mut head_whole = true;
    while at < size {
        let n = (size - at).min(SECTOR as u64) as usize;
        let inside = len.saturating_sub(at).min(n as u64) as usize;
        target.read_exact(&mut here[..n])?;
        seed.read_exact(&mut want[..inside])?;
        let (copied, past) = here[..n].split_at(inside);
        if !blank(past) || (!blank(copied) && copied != &want[..inside]) {
            return Ok(false);
        }
        if at < HEAD && copied != &want[..inside] {
            head_whole = false;
        }
        at += n as u64;
    }
    Ok(!head_whole)
}

/// Mount the state partition, or say that there is none and keep the state in memory.
fn state() {
    let found = labelled("state");
    let Some(device) = found else {
        let _ = std::fs::create_dir_all(STATE);
        let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
        eprintln!(
            "kithd: init: no partition is labelled state: this node's state is in memory, and gone when it restarts"
        );
        if let Err(e) = mount(Some("tmpfs"), STATE, Some("tmpfs"), flags, Some("mode=0700")) {
            eprintln!("kithd: init: mounting {STATE}: {e}");
        }
        return;
    };
    mount_state(&device)
}

/// Mount the state's file system from `device`: the partition, or what it is under its key.
pub fn mount_state(device: &std::path::Path) {
    let _ = std::fs::create_dir_all(STATE);
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOATIME;
    // Holding each project to its limit, where the file system keeps projects (made since
    // kith OS does); one from before, which keeps none, mounts as it did, its pods counted.
    let mounted = mount(Some(device), STATE, Some("ext4"), flags, Some("prjquota"))
        .or_else(|_| mount(Some(device), STATE, Some("ext4"), flags, None::<&str>));
    match mounted {
        Ok(()) => {
            // (The kernel's own lines about growing first, then this one whole.)
            let grown = grow(device);
            eprintln!("kithd: init: state on {}", device.display());
            if let Some(grown) = grown {
                eprintln!("{grown}");
            }
            // (A feature's modules in an image on the state, where the system pins one.)
            crate::modules::from_state(std::path::Path::new(STATE));
        }
        // (Not in memory instead: the node would come up as a new one, with nothing.)
        Err(e) => {
            eprintln!(
                "kithd: init: mounting {}: {e}: the state partition is damaged",
                device.display()
            );
            end(true)
        }
    }
}

/// The kernel's guards of names, which it leaves off itself and every other system sets at its start: no user
/// gives a file it may not write another name, nor has root follow a link or open a pipe or a file it left in
/// a directory all may write. One that is set to more stays.
fn guard_names(dir: &std::path::Path) {
    for name in [
        "protected_hardlinks",
        "protected_symlinks",
        "protected_fifos",
        "protected_regular",
    ] {
        let at = dir.join(name);
        let set = match std::fs::read_to_string(&at) {
            Ok(is) if is.trim() == "0" => std::fs::write(&at, "1\n"),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        if let Err(e) = set {
            eprintln!("kithd: init: {}: {e}", at.display());
        }
    }
}

/// What the state's file system keeps back for root (ext4: a twentieth of it) kept for the group `group` as
/// well: the serving part of a split node writes the store as that, and a Volume that fills the disk must
/// not stop it, as it does not stop root. Until the file system is mounted again.
pub fn reserve_for(group: u32) {
    use nix::sys::statfs::{EXT4_SUPER_MAGIC, statfs};
    if !statfs(STATE).is_ok_and(|fs| fs.filesystem_type() == EXT4_SUPER_MAGIC) {
        return;
    }
    let flags = MsFlags::MS_REMOUNT | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOATIME;
    let option = format!("resgid={group}");
    let done = mount(None::<&str>, STATE, None::<&str>, flags, Some(option.as_str())).map_err(|e| e.to_string());
    // (Read back: the kernel's word for it.)
    let is = || {
        let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
        let line = mounts.lines().rev().find(|line| line.split(' ').nth(1) == Some(STATE));
        line.is_some_and(|line| {
            line.split(' ')
                .nth(3)
                .is_some_and(|options| options.split(',').any(|has| has == option))
        })
    };
    match done.and_then(|()| is().then_some(()).ok_or("it is not in its options after it".into())) {
        Ok(()) => eprintln!("kithd: init: what {STATE} keeps back for root is the serving part's too ({option})"),
        Err(e) => eprintln!(
            "kithd: init: what {STATE} keeps back for root is not the serving part's ({option}: {e}): a full disk stops its store"
        ),
    }
}

/// What is left to do once kithd's runtime runs: the cards that ask their network for an
/// address.
#[derive(Default)]
pub struct Boot {
    name: String,
    asking: Vec<kith_mesh::Card>,
    /// The link indexes there at boot, the first card (with a command line's address) too.
    seen: Vec<u32>,
    /// The card a command line's address was given to, to give it again if it comes back.
    fixed: Option<Fixed>,
    dns: Option<IpAddr>,
    slot: Option<char>,
    /// kithd's arguments from the node's config partition: ahead of the command line's.
    pub args: Vec<String>,
    /// Set in the installer: the URL of its answers, or empty.
    pub install: Option<String>,
    /// The node's state is encrypted and not mounted yet (see crypt.rs): its lock record,
    /// and the config partition that holds it.
    pub sealed: Option<(crate::crypt::Record, std::path::PathBuf)>,
    /// The lock record whose secret wraps the key copies this node keeps: `sealed`'s, or, started
    /// again over a mounted state (`sealed` is None then), the config partition's.
    pub held: Option<crate::crypt::Record>,
}

/// Told once this node has its state to use: at once where it is not encrypted, and where
/// it is, when it has been opened (crypt.rs), however long the key takes to come.
pub static STATE_OPEN: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// A staged daemon may still be replaced by the keeper even though the
/// running boot entry has no counter. Delay both rollout and store format
/// acceptance through that window. An unknown executable waits too.
fn good_after(exe: Option<&std::path::Path>) -> std::time::Duration {
    if exe.is_none_or(|path| path == std::path::Path::new(crate::keeper::STAGED)) {
        crate::keeper::WINDOW.max(GOOD)
    } else {
        GOOD
    }
}

/// Wait for `open`, then `wait` more. A system that cannot open the node's state is not a
/// good one: marked good while it waited for a key, the boot loader would never go back to
/// the one that could (T-0572).
async fn state_then(open: &tokio::sync::Notify, wait: std::time::Duration) {
    open.notified().await;
    tokio::time::sleep(wait).await;
}

impl Boot {
    pub fn uses_dhcp(&self) -> bool {
        self.fixed.is_none()
    }

    /// Ask for as long as kithd runs (it serves meanwhile). Call inside the runtime.
    pub fn network(self) {
        power_button();
        heartbeat();
        let mut asking = std::collections::HashMap::new();
        for card in self.asking {
            let index = card.index;
            waiting().push((index, card.name.clone(), std::time::Instant::now()));
            let mac = card.mac;
            let keep = crate::dhcp::keep(
                card,
                self.name.clone(),
                got(self.dns, false, index, mac),
                way_of(index, false),
                move || held().holds_way(index),
                |_| Ok(()),
                move || let_go_of_way(index),
            );
            asking.insert(index, tokio::spawn(keep).abort_handle());
        }
        tokio::spawn(rescan(asking, self.seen, self.fixed, self.name.clone(), self.dns));
        let Some(slot) = self.slot else { return };
        crate::os::ON_SLOT.store(true, std::sync::atomic::Ordering::Relaxed);
        // ponytail: good means kithd started, has its state to use, and is still running a
        // little later (one that cannot start ends, and the machine restarts, well within
        // that). Whether the node is healthy in its cluster is the update plan's to judge
        // (T-0073).
        tokio::spawn(async move {
            let wait = good_after(std::env::current_exe().ok().as_deref());
            state_then(&STATE_OPEN, wait).await;
            // (An ESP that does not mount is tried again: the slot stays on trial until one reads it.)
            let settled = tokio::task::spawn_blocking(move || {
                let every = std::time::Duration::from_secs(10);
                crate::os::settle_until_good(every, || crate::os::esp(|esp| crate::os::settle(slot, esp)))
            });
            if let Err(e) = settled.await {
                eprintln!("kithd: init: slot {slot} is not marked good: {e}");
            }
        });
    }
}

/// What the node has been given by a network or its command line: a way out (default
/// route), name servers, time servers.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Has {
    way: bool,
    dns: bool,
    ntp: bool,
}

/// What the cards still present gave the node, by link index.
#[derive(Default)]
struct Held {
    cards: Vec<(u32, Has, Vec<IpAddr>)>,
    late: Vec<u32>,
    /// Eligible addresses in lease order. A fixed address takes precedence.
    addresses: Vec<(u32, Ipv4Addr)>,
    live: Vec<(u32, Lease)>,
    changes: Option<tokio::sync::watch::Sender<Vec<Lease>>>,
    /// Only the latest late lease refused while a boot card is asking.
    pending: Option<(u32, Ipv4Addr)>,
    /// Each DHCP callback belongs to one appearance of its card, even if an index is reused.
    watchers: Vec<(u32, std::sync::Arc<()>)>,
}

impl Held {
    fn watch(&mut self, index: u32) -> std::sync::Weak<()> {
        let token = std::sync::Arc::new(());
        let callback = std::sync::Arc::downgrade(&token);
        self.watchers.push((index, token));
        callback
    }

    fn address(&self) -> Option<Ipv4Addr> {
        self.addresses.first().map(|&(_, address)| address)
    }

    fn changes(&mut self) -> tokio::sync::watch::Receiver<Vec<Lease>> {
        self.changes
            .get_or_insert_with(|| tokio::sync::watch::channel(self.live.iter().map(|(_, lease)| *lease).collect()).0)
            .subscribe()
    }

    fn leased(&mut self, index: u32, lease: Lease) {
        if let Some((_, old)) = self.live.iter_mut().find(|(card, _)| *card == index) {
            if *old == lease {
                return;
            }
            *old = lease;
        } else {
            self.live.push((index, lease));
        }
        self.publish_leases();
    }

    fn publish_leases(&self) {
        if let Some(changes) = &self.changes {
            changes.send_modify(|live| {
                live.clear();
                live.extend(self.live.iter().map(|(_, lease)| *lease));
            });
        }
    }

    fn fixed_address(&mut self, index: u32, address: Ipv4Addr) {
        self.addresses.retain(|(card, _)| *card != index);
        self.addresses.insert(0, (index, address));
    }

    /// Remember every boot lease so the next card can take over on unplug. Renew in place.
    fn lease_address(&mut self, index: u32, address: Ipv4Addr, late: bool, asking: bool) {
        if let Some((_, old)) = self.addresses.iter_mut().find(|(card, _)| *card == index) {
            *old = address;
        } else if sets_address(late, self.address().is_some(), asking) {
            self.addresses.push((index, address));
            if late {
                eprintln!(
                    "kithd: init: no card of the boot is waited for: the node's address is {address}, from a card that came after boot"
                );
            }
        } else if asking && self.address().is_none() {
            self.pending = Some((index, address));
        }
    }

    fn name_pending(&mut self, waited: bool) {
        let Some((index, address)) = self.pending else { return };
        match pending_step(self.address().is_some(), self.has(index), waited) {
            Pending::Keep => return,
            Pending::Forget => {}
            Pending::Name => self.lease_address(index, address, true, false),
        }
        self.pending = None;
    }

    /// What the node has (the tests read it whole; a lease reads what the others hold).
    #[cfg(test)]
    fn all(&self) -> Has {
        self.cards.iter().fold(Has::default(), |all, (_, has, _)| Has {
            way: all.way || has.way,
            dns: all.dns || has.dns,
            ntp: all.ntp || has.ntp,
        })
    }

    /// What the node has from the cards other than `index`: a card's own lease is not a reason
    /// for its next one to be refused.
    fn others(&self, index: u32) -> Has {
        self.cards
            .iter()
            .filter(|(card, ..)| *card != index)
            .fold(Has::default(), |all, (_, has, _)| Has {
                way: all.way || has.way,
                dns: all.dns || has.dns,
                ntp: all.ntp || has.ntp,
            })
    }

    /// The name servers the node has: those of the cards that stand (each card's, in card order, each
    /// server once). When no card stands with any, the ones the cards offered are the node's: a card
    /// whose servers were refused because another's stood, when that card has gone, has its own now.
    fn servers(&self) -> Vec<IpAddr> {
        let union = |standing: bool| {
            let mut cards: Vec<&(u32, Has, Vec<IpAddr>)> =
                self.cards.iter().filter(|(_, has, _)| has.dns == standing).collect();
            kith_sort::by_key(&mut cards, |(card, ..)| *card);
            let mut servers: Vec<IpAddr> = Vec::new();
            for server in cards.into_iter().flat_map(|(_, _, offered)| offered) {
                if !servers.contains(server) {
                    servers.push(*server);
                }
            }
            servers
        };
        let standing = union(true);
        if standing.is_empty() { union(false) } else { standing }
    }

    /// The card `index` gave `what`, and `servers` now: its latest lease replaces what it gave
    /// before (a lease that dropped a router or a name server no longer has it).
    fn add(&mut self, index: u32, what: Has, servers: Vec<IpAddr>) {
        match self.cards.iter_mut().find(|(card, ..)| *card == index) {
            Some(entry) => *entry = (index, what, servers),
            None => self.cards.push((index, what, servers)),
        }
    }

    /// Whether the card `index` has a lease the node holds.
    fn has(&self, index: u32) -> bool {
        self.cards.iter().any(|(card, ..)| *card == index)
    }

    /// The card `index` is gone, and what it gave.
    fn forget(&mut self, index: u32) {
        self.cards.retain(|(card, ..)| *card != index);
        self.late.retain(|card| *card != index);
        self.addresses.retain(|(card, _)| *card != index);
        self.watchers.retain(|(card, _)| *card != index);
        if let Some(at) = self.live.iter().position(|(card, _)| *card == index) {
            self.live.swap_remove(at);
            self.publish_leases();
        }
        if self.pending.is_some_and(|(card, _)| card == index) {
            self.pending = None;
        }
    }

    /// A card may renew its own gateway. A late card yields to any other holder,
    /// and a boot card can take over from a late card. A fixed gateway wins from boot.
    fn way_for(&self, index: u32, late: bool) -> bool {
        if late {
            return !self.others(index).way;
        }
        !self
            .cards
            .iter()
            .any(|(card, has, _)| *card != index && has.way && !self.late.contains(card))
    }

    /// Whether the card `index` holds the way out.
    fn holds_way(&self, index: u32) -> bool {
        self.cards.iter().any(|(card, has, _)| *card == index && has.way)
    }

    /// The card `index` lost its lease or its cable: it no longer holds the way out. Whether it did.
    fn release_way(&mut self, index: u32) -> bool {
        match self.cards.iter_mut().find(|(card, has, _)| *card == index && has.way) {
            Some((_, has, _)) => {
                has.way = false;
                true
            }
            None => false,
        }
    }

    /// A boot card set the way out: the late cards that held it no longer do.
    fn take_from_late(&mut self, index: u32) {
        let late = &self.late;
        for (card, has, _) in self.cards.iter_mut() {
            if *card != index && late.contains(card) {
                has.way = false;
            }
        }
    }

    /// The card `index` came after the boot.
    fn note_late(&mut self, index: u32) {
        if !self.late.contains(&index) {
            self.late.push(index);
        }
    }
}

static HAS: std::sync::LazyLock<std::sync::Mutex<Held>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Held::default()));

fn held() -> std::sync::MutexGuard<'static, Held> {
    HAS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a lease may set. Any, from the cards of the boot; from a card that came after it
/// (a rogue USB card on a wire is one), only what the node has none of: its address and
/// the on-link route are the card's own, the default route, the name servers and the time
/// servers are the node's.
fn may(late: bool, has: Has) -> Has {
    Has {
        way: !late || !has.way,
        dns: !late || !has.dns,
        ntp: !late || !has.ntp,
    }
}

/// What the node has once a lease set what it `may` of what the lease `gave`.
fn took(has: Has, may: Has, gave: Has) -> Has {
    Has {
        way: has.way || (may.way && gave.way),
        dns: has.dns || (may.dns && gave.dns),
        ntp: has.ntp || (may.ntp && gave.ntp),
    }
}

/// What a lease changes on this node. (A name server on the command line is one the
/// network's own may not replace.) A card that came `late` changes only what [`may`] allows.
/// `index` is the card's: what it gave is kept under it, for when it is unplugged.
fn got(told: Option<IpAddr>, late: bool, index: u32, mac: [u8; 6]) -> impl Fn(&crate::dhcp::Lease) + Send + 'static {
    let callback = held().watch(index);
    move |lease| {
        let mut held = held();
        // An in-flight callback may finish after its task was aborted on unplug.
        if callback.upgrade().is_none() {
            return;
        }
        if !late {
            waiting().retain(|(card, ..)| *card != index);
        }
        let asking = late && boot_asking(&waiting(), std::time::Instant::now(), has_carrier);
        held.lease_address(index, lease.address, late, asking);
        held.leased(index, Lease { mac, ip: lease.address });
        let servers: Vec<IpAddr> = match told {
            Some(server) => vec![server],
            None => lease.dns.iter().copied().map(IpAddr::from).collect(),
        };
        // (A boot card's router is the node's way out only where no other card holds it, and a
        // late card's way out gives way to it: the one the kernel was given is the one kept, and
        // what this card did not set is not held.)
        let gave = Has {
            way: way_from_lease(&mut held, index, late, lease.router.is_some()),
            dns: !servers.is_empty(),
            ntp: !lease.ntp.is_empty() || lease.router.is_some(),
        };
        let settled = settle(&mut held, index, late, gave, &servers);
        drop(held);
        if settled.may.ntp {
            crate::clock::learn(&lease.ntp, lease.router.filter(|_| settled.may.way && gave.way));
        }
        if let Some(dns) = settled.dns {
            eprintln!("kithd: init: name servers of the node: {dns:?}");
            resolvers(&dns);
        }
    }
}

/// What a lease of card `index` may set, and the name servers to write.
struct Settled {
    may: Has,
    /// The node's name servers, all cards' (the card's own, as this lease gives them, in place of
    /// its earlier ones); `None` where another card's stand and a card that came later may not
    /// replace them.
    dns: Option<Vec<IpAddr>>,
}

/// Takes a lease of card `index` (`gave` is what it names, `servers` its name servers) into
/// `held`: what the other cards hold decides what it may set, and its entry is replaced by what it
/// took. A card that names none, and no other card's name servers stand, writes none: the node's
/// name servers are then cleared, as a node that moved to a network with none has them.
fn settle(held: &mut Held, index: u32, late: bool, gave: Has, servers: &[IpAddr]) -> Settled {
    let may = may(late, held.others(index));
    let took = took(Has::default(), may, gave);
    held.add(index, took, servers.to_vec());
    Settled {
        may,
        dns: may.dns.then(|| held.servers()),
    }
}

/// A card of the boot that asks by DHCP and has no lease yet (or is gone): its link index,
/// its name, and when it began to ask.
type Waited = (u32, String, std::time::Instant);

static WAITING: std::sync::Mutex<Vec<Waited>> = std::sync::Mutex::new(Vec::new());

fn waiting() -> std::sync::MutexGuard<'static, Vec<Waited>> {
    WAITING.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How long a card of the boot is waited for whatever its link says: its first ask (four
/// DISCOVERs, a second apart) is over well within it, and a link takes a few seconds to come
/// up. After it a card is waited for only while its link has a carrier (a slow DHCP server
/// is one that may answer); one with no cable never leases, and a card that came later may
/// name the node (kithd's `main` waits 60 s for an address, then stops).
const FIRST_LEASE: std::time::Duration = std::time::Duration::from_secs(15);

/// How long a card with a carrier keeps the node from saying the address of another it has: a router that
/// starts with the node after a power cut has answered by then. One on a network with no DHCP server never
/// does, and the node would be at an address it has no more. (It is asked for on; see `cluster::follow_lease`.)
const CABLED_LEASE: std::time::Duration = std::time::Duration::from_secs(120);

/// How often a card of the boot with a carrier is looked at again for a lease.
const POLL: std::time::Duration = std::time::Duration::from_secs(1);

/// How long until no card of the boot is waited for any more, or none when none is waited for
/// now: the most any has left of [`FIRST_LEASE`], and [`POLL`] for one past it that has a
/// carrier (`carrier`, by name).
fn wait_left(
    waiting: &[Waited],
    now: std::time::Instant,
    carrier: impl Fn(&str) -> bool,
) -> Option<std::time::Duration> {
    waiting
        .iter()
        .filter_map(|(_, name, since)| {
            match FIRST_LEASE
                .checked_sub(now.saturating_duration_since(*since))
                .filter(|left| !left.is_zero())
            {
                Some(left) => Some(left),
                None => carrier(name).then_some(POLL),
            }
        })
        .max()
}

/// Whether a link has a carrier (a cable in, a peer there): kernel says in sysfs; a link that
/// cannot be read has none.
fn has_carrier(name: &str) -> bool {
    std::fs::read_to_string(std::path::Path::new("/sys/class/net").join(name).join("carrier"))
        .is_ok_and(|text| text.trim() == "1")
}

/// Whether a card of the boot that has no lease yet keeps the node from saying another card's address.
fn names_no_other(waiting: &[Waited], now: std::time::Instant, carrier: impl Fn(&str) -> bool) -> bool {
    waiting.iter().any(|(_, name, since)| {
        let asked = now.saturating_duration_since(*since);
        asked < FIRST_LEASE || asked < CABLED_LEASE && carrier(name)
    })
}

/// Whether a card of the boot is waited for now (see [`wait_left`]).
fn boot_asking(waiting: &[Waited], now: std::time::Instant, carrier: impl Fn(&str) -> bool) -> bool {
    wait_left(waiting, now, carrier).is_some()
}

/// What to do with the pending late lease: forget it (an address is set, or its card no
/// longer holds the lease), keep it (a card of the boot is still waited for) or name the
/// node by it.
#[derive(Debug, PartialEq)]
enum Pending {
    Forget,
    Keep,
    Name,
}

fn pending_step(address_set: bool, holds: bool, waited: bool) -> Pending {
    if address_set || !holds {
        Pending::Forget
    } else if waited {
        Pending::Keep
    } else {
        Pending::Name
    }
}

/// Whether a lease may offer an address for startup. Among the cards still here,
/// any card of the boot does, a card that came after it only when none has yet and no card
/// of the boot is still asking (its lease, a moment later, is the node's address, not a
/// rogue card's).
fn sets_address(late: bool, set: bool, boot_asking: bool) -> bool {
    !late || (!set && !boot_asking)
}

/// What the card that the command line gave an address supplies: its gateway is the way out
/// (and a time server), and `--dns` the name servers. Nothing of the gateway when the kernel
/// refused the address (`set`): it is not the node's way out then.
fn fixed_gave(gateway: Option<Ipv4Addr>, dns: bool, set: bool) -> Has {
    let gateway = gateway.filter(|_| set);
    Has {
        way: gateway.is_some(),
        dns,
        ntp: gateway.is_some(),
    }
}

/// Whether the card `index` (a boot card, or one that came `late`) may set the node's way out when
/// its lease brings a router: the one rule of the held table, asked when the lease is taken.
fn way_of(index: u32, late: bool) -> impl Fn() -> bool + Send + 'static {
    move || held().way_for(index, late)
}

/// Whether a lease of card `index` with a router sets the way out, recorded in the held table: the
/// way out where the card may have it (see [`Held::way_for`]). A boot card's takes it from the late
/// cards that held it.
fn way_from_lease(held: &mut Held, index: u32, late: bool, router: bool) -> bool {
    if late {
        held.note_late(index);
    }
    let way = router && held.way_for(index, late);
    if way && !late {
        held.take_from_late(index);
    }
    way
}

/// The cards that hold the way out but have had no carrier for two scans in a row, and so let it go
/// (`missed` counts each card's scans without one). The card of the command line keeps its gateway.
fn cards_to_let_go(
    held: &Held,
    cards: &[kith_mesh::Card],
    fixed: Option<[u8; 6]>,
    carrier: impl Fn(&str) -> bool,
    missed: &mut std::collections::BTreeMap<u32, u32>,
) -> Vec<u32> {
    // (A card that is gone, or has its carrier, or holds nothing, starts again from none.)
    missed.retain(|index, _| cards.iter().any(|card| card.index == *index));
    let mut due = Vec::new();
    for card in cards {
        let holder = held.holds_way(card.index) && Some(card.mac) != fixed;
        if !holder || carrier(&card.name) {
            missed.remove(&card.index);
            continue;
        }
        let scans = missed.entry(card.index).or_insert(0);
        *scans += 1;
        if *scans >= NO_CARRIER_SCANS {
            missed.remove(&card.index);
            due.push(card.index);
        }
    }
    due
}

/// How many scans in a row a card holding the way out must have no carrier before it lets go of it:
/// a cable that flaps for a scan is not a reason to move the route.
const NO_CARRIER_SCANS: u32 = 2;

/// A card gave up the way out it held (its lease ran out, or its cable went, the card in place):
/// another card may have it now, and asks for its lease at once, not at its renewal.
fn let_go_of_way(index: u32) {
    let released = held().release_way(index);
    if released {
        crate::dhcp::WAY_FREED.notify_waiters();
    }
}

/// The fixed card `index` (the command line's address, with `gateway` and `dns`) plugged in again:
/// what it gives the node is recorded, and the name servers to write are returned, the node's.
fn fixed_back(
    held: &mut Held,
    index: u32,
    address: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    dns: Option<IpAddr>,
) -> Vec<IpAddr> {
    held.fixed_address(index, address);
    held.add(
        index,
        fixed_gave(gateway, dns.is_some(), true),
        dns.into_iter().collect(),
    );
    held.servers()
}

/// A reason to refuse a lease of `address`/`bits` for the late card `own`, or none: the
/// kernel gives a card a route to its whole network, so a rogue server's `1.2.3.4/1` would
/// send half of IPv4 out of the card, and a `/25` of the node's own network, the node's
/// peers. A late card's network is one in a private block (whole), and no other card's
/// route (`routes`: link, network, prefix length) covers or is covered by it.
fn refuse(address: Ipv4Addr, bits: u8, routes: &[(u32, Ipv4Addr, u8)], own: u32) -> Option<&'static str> {
    let mask = |bits: u8| u32::MAX.checked_shl(32 - u32::from(bits.min(32))).unwrap_or(0);
    let private = [
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
    ];
    let inside = |(block, block_bits): &(Ipv4Addr, u8)| {
        bits >= *block_bits && u32::from(address) & mask(*block_bits) == u32::from(*block)
    };
    if !private.iter().any(inside) {
        return Some("its network is not one of a private block, or is wider than the block");
    }
    let overlaps = |(link, network, network_bits): &(u32, Ipv4Addr, u8)| {
        let both = mask(bits.min(*network_bits));
        *link != own && u32::from(address) & both == u32::from(*network) & both
    };
    routes
        .iter()
        .any(overlaps)
        .then_some("its network overlaps a route the node has")
}

/// What a late card's lease must pass before it is taken ([`refuse`]).
fn admit_late(index: u32) -> impl Fn(&crate::dhcp::Lease) -> std::io::Result<()> {
    move |lease| {
        let routes = kith_mesh::routes4()?;
        match refuse(lease.address, lease.bits, &routes, index) {
            Some(why) => Err(std::io::Error::other(format!(
                "lease {}/{} refused: {why}",
                lease.address, lease.bits
            ))),
            None => Ok(()),
        }
    }
}

/// The command line's address, and the card it was given to.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Fixed {
    mac: [u8; 6],
    ip: (Ipv4Addr, u8, Option<Ipv4Addr>),
}

/// The address a card that came late is to have from the command line, not from a network:
/// the card that was given it, plugged in again (it has the same MAC, and no other card
/// of `found` has: a second one with it asks its network like any other).
fn fixed_for(
    card: &kith_mesh::Card,
    found: &[kith_mesh::Card],
    fixed: Option<Fixed>,
) -> Option<(Ipv4Addr, u8, Option<Ipv4Addr>)> {
    let alone = found.iter().filter(|other| other.mac == card.mac).count() == 1;
    fixed
        .filter(|fixed| alone && fixed.mac == card.mac)
        .map(|fixed| fixed.ip)
}

/// The cards in `found` that came after `seen` (link indexes) and are physical: a USB or
/// hot-plugged card, one whose driver loaded late. Marking a card seen is the caller's,
/// once it is up: one that failed is offered again by the next scan.
fn late(seen: &[u32], found: &[kith_mesh::Card], physical: impl Fn(&kith_mesh::Card) -> bool) -> Vec<kith_mesh::Card> {
    let new = found.iter().filter(|card| !seen.contains(&card.index));
    new.filter(|card| physical(card)).cloned().collect()
}

/// The indexes in `seen` that `found` no longer lists: cards unplugged.
fn gone(seen: &[u32], found: &[kith_mesh::Card]) -> Vec<u32> {
    let there = |index: &u32| found.iter().any(|card| card.index == *index);
    seen.iter().copied().filter(|index| !there(index)).collect()
}

/// A card with a device behind it, not a veth, bridge or tunnel that kithd makes itself:
/// those are never asked for an address.
fn physical(card: &kith_mesh::Card) -> bool {
    physical_under(std::path::Path::new("/sys/class/net"), card)
}

/// [`physical`] over the network class directory `net` (sysfs's, or a test's).
fn physical_under(net: &std::path::Path, card: &kith_mesh::Card) -> bool {
    net.join(&card.name).join("device").exists()
}

/// The cards of `seen` that `found` no longer lists are unplugged: each leaves `seen`, what it
/// gave the node and its wait, and the task asking its network ends (a card plugged in again
/// may give the node anew).
/// Returns whether the node's name servers changed, so that they are written again.
fn forget_gone(
    seen: &mut Vec<u32>,
    found: &[kith_mesh::Card],
    asking: &mut std::collections::HashMap<u32, tokio::task::AbortHandle>,
    held: &mut Held,
    waiting: &mut Vec<Waited>,
) -> bool {
    let before = held.servers();
    for index in gone(seen, found) {
        seen.retain(|seen| *seen != index);
        let owned = held.holds_way(index);
        held.forget(index);
        if owned {
            crate::dhcp::WAY_FREED.notify_waiters();
        }
        waiting.retain(|(card, ..)| *card != index);
        if let Some(task) = asking.remove(&index) {
            task.abort();
        }
    }
    held.servers() != before
}

/// Every few seconds look for cards that came after boot: bring each up and ask its network
/// for an address as the others do, and end the asking of one that is unplugged (what it
/// gave the node is no longer the node's: a card plugged in again may give it anew).
/// `asking` holds the tasks of the cards of the boot, too.
//
// ponytail: a dump of a few links every 5 s, not the kernel's link messages (a netlink
// multicast socket in kith-mesh): that is for a machine that needs it sooner.
async fn rescan(
    mut asking: std::collections::HashMap<u32, tokio::task::AbortHandle>,
    mut seen: Vec<u32>,
    fixed: Option<Fixed>,
    name: String,
    dns: Option<IpAddr>,
) {
    // (Said once each: a card that cannot come up, or a listing that fails, is tried every scan.)
    let (mut cannot, mut listing) = (std::collections::HashSet::<u32>::new(), false);
    // (The scans in a row each card has had no carrier, while it holds the way out.)
    let mut missed = std::collections::BTreeMap::<u32, u32>::new();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let found = match tokio::task::spawn_blocking(kith_mesh::cards).await {
            Ok(Ok((found, _))) => found,
            other => {
                if !std::mem::replace(&mut listing, true) {
                    let why = other.map_or_else(
                        |e| e.to_string(),
                        |e| e.err().map(|e| e.to_string()).unwrap_or_default(),
                    );
                    eprintln!("kithd: init: listing the network cards again: {why}");
                }
                continue;
            }
        };
        listing = false;
        let changed = {
            let mut held = held();
            let mut waiting = waiting();
            let changed = forget_gone(&mut seen, &found, &mut asking, &mut held, &mut waiting);
            if held.pending.is_some() {
                held.name_pending(boot_asking(&waiting, std::time::Instant::now(), has_carrier));
            }
            changed
        };
        if changed {
            // (What the cards still there give is the node's now: the name servers of the one gone are not.)
            let servers = held().servers();
            eprintln!("kithd: init: name servers of the node: {servers:?}");
            resolvers(&servers);
        }
        // A card that is there but has no carrier lets go of the way out it held: its lease may
        // run on for a day, and the cards that were not let have it would wait for it. The card
        // of the command line keeps its gateway.
        let fixed_mac = fixed.as_ref().map(|fixed| fixed.mac);
        let due = cards_to_let_go(&held(), &found, fixed_mac, has_carrier, &mut missed);
        for index in due {
            let_go_of_way(index);
        }
        cannot.retain(|index| found.iter().any(|card| card.index == *index));
        for card in late(&seen, &found, physical) {
            if let Err(e) = kith_mesh::up(card.index) {
                if cannot.insert(card.index) {
                    eprintln!("kithd: init: bringing {} up: {e} (tried every 5 s)", card.name);
                }
                continue;
            }
            cannot.remove(&card.index);
            seen.push(card.index);
            if let Some((address, bits, gateway)) = fixed_for(&card, &found, fixed) {
                match kith_mesh::address4(card.index, address, bits, gateway) {
                    Ok(()) => {
                        // (What it supplies is the node's again: held() was cleared when it went.)
                        let servers = fixed_back(&mut held(), card.index, address, gateway, dns);
                        resolvers(&servers);
                        eprintln!(
                            "kithd: init: {} came after boot: it has {address}/{bits} from the command line",
                            card.name
                        );
                    }
                    Err(e) => {
                        // (Not seen: the next scan gives it again.)
                        seen.retain(|seen| *seen != card.index);
                        eprintln!("kithd: init: giving {} {address}/{bits}: {e}", card.name);
                    }
                }
                continue;
            }
            eprintln!(
                "kithd: init: {} came after boot: asking its network for an address",
                card.name
            );
            let (index, admit) = (card.index, admit_late(card.index));
            let mac = card.mac;
            let keep = crate::dhcp::keep(
                card,
                name.clone(),
                got(dns, true, index, mac),
                way_of(index, true),
                move || held().holds_way(index),
                admit,
                move || let_go_of_way(index),
            );
            asking.insert(index, tokio::spawn(keep).abort_handle());
        }
    }
}

/// How many times the network cards are listed before the listing is given up on.
const LISTINGS: u32 = 5;

/// The network cards' listing, asked again (`pause` apart, up to `LISTINGS` times) until
/// `settled` says the answer will do: a card the kernel is slow to show must not cost the command
/// line's address. The first answer that settles it, or the last answer.
fn listed<T, E>(
    mut list: impl FnMut() -> Result<T, E>,
    settled: impl Fn(&Result<T, E>) -> bool,
    pause: std::time::Duration,
) -> Result<T, E> {
    let mut answer = list();
    for _ in 1..LISTINGS {
        if settled(&answer) {
            break;
        }
        std::thread::sleep(pause);
        answer = list();
    }
    answer
}

/// Links up, and the address the command line gives the first card. The cards returned
/// are left to ask their networks: all of them, or with such an address all but the first.
/// And the link indexes seen, for the scan of cards that come later ([`rescan`]).
fn links(options: &Options) -> (Vec<kith_mesh::Card>, Vec<u32>, Option<Fixed>) {
    // (With an address on the command line, a listing with no card is asked again: the address
    // needs one, and a card the driver is slow to make is not a machine with none.)
    let settled = |answer: &Result<(Vec<kith_mesh::Card>, Option<u32>), _>| {
        answer
            .as_ref()
            .is_ok_and(|(cards, _)| options.ip.is_none() || !cards.is_empty())
    };
    let (cards, loopback) = match listed(kith_mesh::cards, settled, std::time::Duration::from_millis(500)) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("kithd: init: listing the network cards: {e}");
            return (Vec::new(), Vec::new(), None);
        }
    };
    let seen: Vec<u32> = cards.iter().map(|card| card.index).collect();
    let named = cards.iter().map(|card| (card.index, &*card.name));
    for (index, what) in loopback.iter().map(|lo| (*lo, "lo")).chain(named) {
        if let Err(e) = kith_mesh::up(index) {
            eprintln!("kithd: init: bringing {what} up: {e}");
        }
    }
    if let (Some((address, bits, gateway)), Some(card)) = (options.ip, cards.first()) {
        let set = match kith_mesh::address4(card.index, address, bits, gateway) {
            Ok(()) => {
                held().fixed_address(card.index, address);
                crate::clock::learn(&[], gateway);
                eprintln!("kithd: init: {} has {address}/{bits}", card.name);
                true
            }
            Err(e) => {
                eprintln!("kithd: init: giving {} {address}/{bits}: {e}", card.name);
                false
            }
        };
        resolvers(&options.dns.into_iter().collect::<Vec<_>>());
        held().add(
            card.index,
            fixed_gave(gateway, options.dns.is_some(), set),
            options.dns.into_iter().collect(),
        );
        let fixed = Fixed {
            mac: card.mac,
            ip: (address, bits, gateway),
        };
        // (The other cards still ask their networks: a second network is not the first's.)
        return (cards.into_iter().skip(1).collect(), seen, Some(fixed));
    }
    (cards, seen, None)
}

/// What kithd says goes to every console the kernel has (a screen and a serial line, say),
/// not to the last one named alone, which is all a first process is given.
fn consoles() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    let active = std::fs::read_to_string("/sys/class/tty/console/active").unwrap_or_default();
    let open = |name: &str| {
        std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/dev/{name}"))
            .ok()
    };
    let mut all: Vec<std::fs::File> = active.split_whitespace().filter_map(open).collect();
    // (Closed in what kithd starts: a workload must not read what kithd says.)
    let Ok((read, write)) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC) else {
        return;
    };
    if all.len() < 2 || nix::unistd::dup2(write.as_raw_fd(), 2).is_err() {
        return;
    }
    let _ = nix::unistd::dup2(write.as_raw_fd(), 1);
    // (A thread that only reads and writes: it holds nothing a forked child could want.)
    std::thread::spawn(move || {
        let (mut from, mut some) = (std::fs::File::from(read), [0; 4096]);
        while let Ok(read @ 1..) = from.read(&mut some) {
            for console in &mut all {
                let _ = console.write_all(&some[..read]);
            }
        }
    });
}

/// Whether something is mounted at `path`: it is on another device than its parent.
fn mounted(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let path = std::path::Path::new(path);
    let dev = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.dev());
    matches!((dev(path), path.parent().map(dev)), (Ok(a), Some(Ok(b))) if a != b)
}

/// What the first process mounts: (kind, where, flags, options). Nothing runs a program
/// from /dev/shm, /run or /tmp (a container's image and volumes under /run are mounts of
/// their own, with their own flags), so none may.
fn mounts() -> [(&'static str, &'static str, MsFlags, &'static str); 9] {
    let quiet = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    [
        ("proc", "/proc", quiet, ""),
        ("sysfs", "/sys", quiet, ""),
        ("devtmpfs", "/dev", MsFlags::MS_NOSUID, "mode=0755"),
        (
            "devpts",
            "/dev/pts",
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            "gid=5,mode=620,ptmxmode=666",
        ),
        ("tmpfs", "/dev/shm", quiet, "mode=1777"),
        ("tmpfs", "/run", quiet, "mode=0755"),
        // A kithd staged for a hand-over (update.rs `stage`) runs from here, the one place under /run
        // that may run a program: exec, and root's alone (no setuid file, no device, no other user).
        (
            "tmpfs",
            crate::keeper::STAGED_DIR,
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            "mode=0700,size=64m",
        ),
        ("tmpfs", "/tmp", quiet, "mode=1777"),
        ("cgroup2", "/sys/fs/cgroup", quiet, ""),
    ]
}

#[cfg(test)]
mod again {
    use super::opens_sealed;

    /// A kithd started again before the state was mounted (the one before died mid-pass, or before
    /// it opened the state) opens the sealed state, so the pass runs first; one started again over
    /// a mounted state, and the installer, leave it alone.
    #[test]
    fn a_kithd_started_again_before_the_state_is_mounted_finishes_the_pass() {
        assert!(opens_sealed(false, false, false), "the first start");
        assert!(opens_sealed(false, true, false), "started again, nothing mounted");
        assert!(!opens_sealed(false, true, true), "started again over a mounted state");
        assert!(!opens_sealed(true, false, false), "the installer");
        assert!(!opens_sealed(true, true, false), "the installer, again");
    }
}

#[cfg(test)]
mod mounts {
    use super::*;

    fn find(at: &str) -> (MsFlags, &'static str) {
        let (_, _, flags, data) = super::mounts()
            .into_iter()
            .find(|(_, there, _, _)| *there == at)
            .unwrap();
        (flags, data)
    }

    /// /run/kith/bin is mounted exec (no noexec), nosuid, nodev and root-only, after /run, which
    /// stays noexec with everything else that is writable.
    #[test]
    fn the_staged_kithd_has_its_own_exec_nosuid_nodev_root_only_tmpfs_and_run_stays_noexec() {
        let (flags, data) = find("/run/kith/bin");
        assert!(flags.contains(MsFlags::MS_NOSUID | MsFlags::MS_NODEV), "{flags:?}");
        assert!(!flags.contains(MsFlags::MS_NOEXEC), "{flags:?}");
        assert!(data.split(',').any(|o| o == "mode=0700"), "{data}");
        assert!(data.split(',').any(|o| o.starts_with("size=")), "bounded: {data}");
        let all = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
        for at in ["/run", "/tmp", "/dev/shm"] {
            assert!(find(at).0.contains(all), "{at} must stay noexec");
        }
        let order: Vec<_> = super::mounts().iter().map(|m| m.1).collect();
        let at = |p| order.iter().position(|x| *x == p).unwrap();
        assert!(
            at("/run") < at("/run/kith/bin"),
            "mounted on /run, so after it: {order:?}"
        );
    }
}

/// The first things, before anything else of kithd runs. Each is tried and said if it
/// fails: with part of them kithd may still serve, and a console line says what is missing.
/// What process 1 does before it starts kithd (keeper.rs): the file systems every process
/// needs, and the consoles made one.
pub fn first_things() {
    // Ctrl-Alt-Del comes to process 1 as SIGINT instead of restarting the machine at once.
    let _ = set_cad_enabled(false);
    for (kind, at, flags, data) in mounts() {
        let made = std::fs::create_dir_all(at).map_err(|e| e.to_string());
        let mounted = made.and_then(|()| {
            match mount(
                Some(kind),
                at,
                Some(kind),
                flags,
                Some(data).filter(|data| !data.is_empty()),
            ) {
                // (Already there: the kernel may have mounted /dev itself.)
                Ok(()) | Err(nix::errno::Errno::EBUSY) => Ok(()),
                Err(e) => Err(e.to_string()),
            }
        });
        if let Err(e) = mounted {
            eprintln!("kithd: init: mounting {at}: {e}");
        }
    }
    consoles();
}

/// The hardware watchdog (iTCO, SP5100 or QEMU's i6300esb: the kernel has them all).
const WATCHDOG: &str = "/dev/watchdog";
/// The machine is reset this long after the last write to it (the drivers' own defaults differ),
/// and kithd writes every `PET_EVERY`.
const WATCHDOG_SECS: i32 = 60;
pub const PET_EVERY: std::time::Duration = std::time::Duration::from_secs(10);
/// A kithd that has not served (no beat yet) this long after it started is not petted again: a
/// first start encrypts a disk and installs, so it is long. (ponytail: a node that waits for its
/// key longer than this is reset; the serving runtime beats while it waits, so it does not.)
const BOOT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(3600);
/// Once serving has begun, a beat older than this is a runtime that does not run any more.
const STALE: std::time::Duration = std::time::Duration::from_secs(300);
/// When kithd started, and the last beat of its runtime in ms after that, plus one (0: none yet).
static STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
static BEAT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Is the watchdog to be petted, `since_start` after kithd began and `since_beat` after the last
/// beat of its runtime (None: it has not beaten yet)?
pub fn alive(since_start: std::time::Duration, since_beat: Option<std::time::Duration>) -> bool {
    since_beat.map_or(since_start <= BOOT_DEADLINE, |beat| beat <= STALE)
}

/// Writes to `device` every `every` for as long as `alive` says so; the machine is reset
/// soon after it stops.
fn pet(device: &mut impl std::io::Write, every: std::time::Duration, mut alive: impl FnMut() -> bool) {
    while alive() {
        // (A refused write is no reason to stop: the reset is what a failed pet is for.)
        let _ = device.write_all(b"k");
        std::thread::sleep(every);
    }
}

/// Opens the watchdog at `path`, sets its time and pets it from a thread of its own, one that
/// no work of kithd's starves: a hung kernel, or a first process that no longer runs, resets the
/// machine, and the loader counts that as a failed start of the slot (os.rs). Whether there is one:
/// a machine with none is said so and goes on. A kithd started again finds the device open if
/// the one before it still runs it (or the kernel, which never closes it, lets it be opened).
/// (Once: `main` arms it before it looks at how often kithd has failed, and `early` asks again.)
fn watchdog(path: &std::path::Path) -> bool {
    static ARMED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ARMED.get_or_init(|| arm(path))
}

/// The beat as stored in `BEAT` at `elapsed` after kithd started: in ms, plus one (0 is none yet).
fn beat_value(elapsed: std::time::Duration) -> u64 {
    elapsed.as_millis() as u64 + 1
}

/// How long ago the beat stored as `beat` was, `elapsed` after kithd started (None: there was none).
fn since_beat(beat: u64, elapsed: std::time::Duration) -> Option<std::time::Duration> {
    let at = std::time::Duration::from_millis(beat.checked_sub(1)?);
    Some(elapsed.saturating_sub(at))
}

/// Says that kithd runs: the runtime's heartbeat, and the wait of `end`, whose runtime is gone
/// and which is longer than `STALE` (the pet stops when a beat is older).
fn beat() {
    if let Some(started) = STARTED.get() {
        BEAT.store(beat_value(started.elapsed()), Ordering::Relaxed);
    }
}

fn arm(path: &std::path::Path) -> bool {
    let started = *STARTED.get_or_init(std::time::Instant::now);
    // (The thread opens the device: one that cannot start has not armed what nothing would then pet,
    // and a device that was armed would reset the machine in a minute, over and over.)
    let (told, hears) = std::sync::mpsc::channel();
    let path = path.to_owned();
    let spawned = std::thread::Builder::new().stack_size(128 << 10).spawn(move || {
        let mut device = match std::fs::OpenOptions::new().write(true).open(&path) {
            Ok(device) => device,
            Err(e) => {
                eprintln!("kithd: init: no watchdog {}: {e}", path.display());
                let _ = told.send(false);
                return;
            }
        };
        match kith_dm_sys::watchdog_timeout(&device, WATCHDOG_SECS) {
            Ok(secs) => eprintln!(
                "kithd: init: watchdog {}: reset after {secs} s unless petted",
                path.display()
            ),
            Err(e) => eprintln!("kithd: init: watchdog {}: its time is not set: {e}", path.display()),
        }
        let _ = told.send(true);
        pet(&mut device, PET_EVERY, || {
            let elapsed = started.elapsed();
            alive(elapsed, since_beat(BEAT.load(Ordering::Relaxed), elapsed))
        });
    });
    match spawned {
        Ok(_) => hears.recv().unwrap_or(false),
        Err(e) => {
            eprintln!("kithd: init: no watchdog: its thread did not start: {e}");
            false
        }
    }
}

/// The watchdog of the machine, armed (see `watchdog`).
pub fn arm_watchdog() -> bool {
    watchdog(std::path::Path::new(WATCHDOG))
}

/// Beats for as long as the runtime it is spawned on runs (`Boot::network`), which the
/// watchdog's pet watches: a runtime that stops for good is reset after a while.
fn heartbeat() {
    tokio::spawn(async {
        let mut tick = tokio::time::interval(PET_EVERY);
        loop {
            tick.tick().await;
            beat();
        }
    });
}

/// A mapped kith state still needs its lock record after a daemon restart.
/// Keep serving the node on failure, but refuse to store new bare copies.
fn mounted_record(
    record: Option<crate::crypt::Record>,
    device: &std::path::Path,
) -> Result<Option<crate::crypt::Record>, String> {
    if record.is_some() {
        return Ok(record);
    }
    match std::fs::read_to_string(device.join("dm/name")) {
        Ok(name) if name.trim() == "kith-state" => Err("the open kith-state device has no lock record".into()),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && device.is_dir() && !device.join("dm").exists() => {
            Ok(None)
        }
        Err(e) => Err(format!("checking the mounted state device: {e}")),
    }
}

fn state_record(
    record: Option<crate::crypt::Record>,
    state: &std::path::Path,
) -> Result<Option<crate::crypt::Record>, String> {
    use nix::sys::stat::{major, minor};
    use std::os::unix::fs::MetadataExt;
    if record.is_some() {
        return Ok(record);
    }
    let dev = match std::fs::metadata(state) {
        Ok(metadata) => metadata.dev(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("reading the state device: {e}")),
    };
    if major(dev) == 0 {
        return Ok(None);
    }
    let sys = format!("/sys/dev/block/{}:{}", major(dev), minor(dev));
    mounted_record(record, std::path::Path::new(&sys))
}

#[test]
fn lock_record_missing_on_an_open_state_is_refused() {
    let device = crate::scratch::Scratch::new("kith-open-state");
    assert!(mounted_record(None, &device).unwrap().is_none());
    std::fs::create_dir(device.join("dm")).unwrap();
    std::fs::write(device.join("dm/name"), "kith-state\n").unwrap();
    assert!(mounted_record(None, &device).is_err());
    std::fs::write(device.join("dm/name"), "other\n").unwrap();
    assert!(mounted_record(None, &device).unwrap().is_none());
    assert!(mounted_record(None, &device.join("unavailable")).is_err());
}

/// The lock record a kithd started by hand (no keeper, so no [`early`]) holds: read from the config
/// partition as `early` reads it, and refused for bare key copies when it is not read.
pub(crate) fn held_by_hand(state: &std::path::Path) -> Option<crate::crypt::Record> {
    let config = labelled("config");
    match crate::crypt::held_record(None, false, config.as_deref()).and_then(|record| state_record(record, state)) {
        Ok(held) => held,
        Err(why) => {
            crate::crypt::refuse_bare_copies(&why);
            None
        }
    }
}

/// kithd as the machine's first (under the keeper): what it learns of the machine, and, on
/// the machine's first start of it (`again` false), what it does to it once. Started again
/// (`again`), it reads the command line and the config as before and changes nothing: the
/// state is mounted, the TPM measured, the disk grown already.
pub fn early(again: bool) -> Boot {
    // (Before anything that can hang: the disk checks and the encryption below.)
    arm_watchdog();
    guard_names(std::path::Path::new("/proc/sys/fs"));
    // Drivers first (a started-again kithd finds them loaded, and only listens again).
    crate::modules::start();
    // (Before anything is read from the root's disk: see `check_boot_disk`.)
    if !again && let Err(e) = check_boot_disk() {
        eprintln!("kithd: init: {e}");
        end(true);
    }
    let line = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let installing = options(&line).0.install.is_some();
    // What the installer was told of this node, from the disk the node runs from. (The
    // installer itself has none, and keeps nothing: its state is in memory.)
    let told = labelled("config").filter(|_| !installing).and_then(|device| {
        use std::io::Read;
        let mut text = Vec::new();
        let read = std::fs::File::open(device).ok()?.take(64 << 10).read_to_end(&mut text);
        read.ok().map(|_| text)
    });
    let config = told.as_ref().map(|text| configured(&String::from_utf8_lossy(text)));
    let (config, args) = config.unwrap_or_default();
    let image = crate::update::keys_in(std::path::Path::new("/etc/kith/release-keys"));
    let (args, said) = vetted(args, image.as_deref().ok());
    for line in said {
        eprintln!("{line}");
    }
    // (An encrypted state waits for its key, and that for the network: see `main`.)
    // (Started again: an encrypted state was opened by the kithd before, and is mounted.)
    let config_device = labelled("config");
    let sealed = config_device
        .clone()
        .filter(|_| opens_sealed(installing, again, mounted(STATE)));
    let sealed = sealed.and_then(|device| match crate::crypt::Record::read(&device) {
        Ok(record) => Some((record?, device)),
        Err(e) => {
            eprintln!("kithd: init: {e}");
            // (An erased record stays erased: a restart would only find it again.)
            let erased = e == crate::crypt::ERASED;
            POWER_OFF.store(erased, Ordering::Relaxed);
            end(!erased)
        }
    });
    // (The secret the key copies are wrapped under, also when started again over a mounted state, where `sealed` is None.)
    let held = match crate::crypt::held_record(
        sealed.as_ref().map(|(record, _)| record),
        installing,
        config_device.as_deref(),
    )
    .and_then(|record| {
        if !installing && again && mounted(STATE) {
            state_record(record, std::path::Path::new(STATE))
        } else {
            Ok(record)
        }
    }) {
        Ok(held) => held,
        Err(why) => {
            crate::crypt::refuse_bare_copies(&why);
            None
        }
    };
    // What the config says is obeyed below and measured by no firmware: it goes into the
    // TPM before the TPM is asked for the state's key (tpm.rs).
    if let (Some(told), Some(_), false) = (&told, &sealed, again) {
        crate::tpm::measure(told);
    }
    if !installing && !again {
        let grow = grow_at_start(
            options(&line).0.keep,
            sealed.as_ref().map(|(_, config)| config.as_path()),
        );
        prepare_state(sealed.is_none(), grow);
    }
    // (A node with a lock record whose state is to be encrypted in place, before that state is
    // opened under the key the record holds: see `encrypt_in_place`. Also when started again: a
    // kithd that died mid-pass leaves the pass to this one, and the state is not mounted until
    // the pass is done, or the node is off.)
    if let Some((record, config)) = &sealed
        && let Err(e) = encrypt_in_place(config, record)
    {
        // (A journal is said to be kept only where there is one: a refusal before any pass has none.)
        let kept = if pass_begun(config) {
            ", and its journal is kept"
        } else {
            ""
        };
        eprintln!("kithd: init: {e}: the state is not opened{kept}");
        POWER_OFF.store(true, Ordering::Relaxed);
        end(false)
    }
    if !installing && !again && sealed.is_none() {
        state();
    }
    // (The command line after the config: what is typed at a boot menu is the last word.)
    let (options, unknown) = options(&format!("{config} {}", line.split(" -- ").next().unwrap_or_default()));
    for word in unknown {
        eprintln!("kithd: init: `{word}` on the kernel command line is not understood");
    }
    crate::clock::told(options.ntp);
    let name = options
        .hostname
        .clone()
        .unwrap_or_else(|| name_from(first_mac().as_deref()));
    if let Err(e) = nix::unistd::sethostname(&name) {
        eprintln!("kithd: init: naming the machine {name}: {e}");
    }
    // A panic ends kithd, wherever it is: the keeper starts it again, and what runs goes on.
    std::panic::set_hook(Box::new(|info| {
        eprintln!("kithd: {info}");
        std::process::abort();
    }));
    if let (Some(slot), Some(device), false) = (options.slot, &options.update, again) {
        // (The keys a release is taken by, in its order, and its floor: a key a handover retired
        // does not sign a stick, nor does a version under the floor. The state is open here
        // unless it is sealed or this is the installer.)
        let vouch = crate::update::keys(given_keys(&args), std::path::Path::new(STATE))
            .for_stick(!installing && sealed.is_none());
        match crate::os::update(device, slot, &line, vouch) {
            Ok(Some(version)) => {
                eprintln!("kithd: init: kith OS {version} from {device} is in the other slot: starting it");
                end(false)
            }
            Ok(None) => eprintln!("kithd: init: the update on {device} is what runs here already"),
            Err(e) => eprintln!("kithd: init: no update from {device}: {e}"),
        }
    }
    eprintln!("kithd: init: {name} is up");
    let (asking, seen, fixed) = links(&options);
    Boot {
        asking,
        seen,
        fixed,
        dns: options.dns,
        slot: options.slot.filter(|_| !installing),
        name,
        args,
        install: options.install,
        sealed,
        held,
    }
}

/// Is a failed start of the machine this kernel command line started counted? One from a
/// slot is: that is what gets marked good, which clears the count. An installer, or a
/// kernel and kithd alone, never would be.
fn counted(line: &str) -> bool {
    let options = options(line).0;
    options.slot.is_some() && options.install.is_none()
}

/// What this kithd holds in memory, in kB as the kernel counts it: all of it, and the part
/// that is files (its own program, mostly; a file of a memory disk is counted as shared
/// memory, so that is added). Said on the console when the machine's first process is told
/// to stop, so the number of a real node is there to read.
pub fn resident() -> Option<(u64, u64)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name))?;
        line.split_whitespace().next()?.parse().ok()
    };
    Some((kb("VmRSS:")?, kb("RssFile:")? + kb("RssShmem:")?))
}

/// Waits `ticks` ticks, and not the rest of them once `stop` says so; whether it did.
fn rest(ticks: u64, tick: std::time::Duration, stop: impl Fn() -> bool) -> bool {
    for _ in 0..ticks {
        if stop() {
            return true;
        }
        std::thread::sleep(tick);
    }
    stop()
}

/// From now on SIGTERM sets `POWER_OFF`, heard on a thread of its own with a runtime of its
/// own: the runtime that serves is gone when a failed start waits to restart (`end`), and one
/// that is still there does not run between its `block_on`s. So a SIGTERM that comes before
/// serving is kept for `end`, and one that comes during its wait is heard. Once is enough.
pub fn hear_term() {
    use tokio::signal::unix::{SignalKind, signal};
    static HEARD: std::sync::Once = std::sync::Once::new();
    HEARD.call_once(|| {
        let (ready, registered) = std::sync::mpsc::channel();
        let hearing = std::thread::Builder::new().stack_size(256 << 10).spawn(move || {
            let made = tokio::runtime::Builder::new_current_thread().enable_all().build();
            let Ok(runtime) = made else { return };
            runtime.block_on(async {
                let Ok(mut term) = signal(SignalKind::terminate()) else {
                    return;
                };
                // (A kept kithd's mask holds it back: see `keeper::unblock_heard`.)
                crate::keeper::unblock_heard();
                let _ = ready.send(());
                term.recv().await;
                POWER_OFF.store(true, Ordering::Relaxed);
            });
        });
        // (The handler is set before this returns: a SIGTERM from here on is not lost.)
        if hearing.is_ok() {
            let _ = registered.recv();
        }
    });
}

/// kithd is done (it has stopped what it ran): restart the machine or power it off.
/// After a failure it restarts, once the reason has had time to be read on a console. A
/// start that fails again waits longer, the count being on the ESP (see `os::wait`).
pub fn end(failed: bool) -> ! {
    // A kithd-only update (update.rs): the keeper starts the kithd it staged, and nothing is
    // stopped or unmounted: units and the state stay as they are, as at any restart of kithd.
    if handing_over() && !failed {
        eprintln!("kithd: init: handing over");
        std::process::exit(crate::keeper::HANDOVER);
    }
    if failed {
        // (With no ESP to count on, this is the first wait.)
        let counted = std::fs::read_to_string("/proc/cmdline").is_ok_and(|line| counted(&line));
        let wait = match counted.then(|| crate::os::esp(crate::os::failed)) {
            Some(Ok(count)) => crate::os::wait(count),
            Some(Err(e)) => {
                eprintln!("kithd: init: counting the failed start: {e}");
                crate::os::wait(0)
            }
            None => crate::os::wait(0),
        };
        eprintln!("kithd: init: restarting in {} s", wait.as_secs());
        // The power button (its thread outlives the runtime) and SIGTERM (`hear_term`) end
        // the wait, and the machine powers off.
        // ponytail: Ctrl-Alt-Del (SIGINT) restarts at the end of the wait, not at once.
        hear_term();
        // (The wait is up to 600 s and no runtime beats in it: each second does, so the watchdog,
        // armed, does not reset the machine before the file systems are let go of below.)
        rest(wait.as_secs(), std::time::Duration::from_secs(1), || {
            beat();
            POWER_OFF.load(Ordering::Relaxed)
        });
    }
    let off = POWER_OFF.load(Ordering::Relaxed);
    eprintln!("kithd: init: {}", if off { "powering off" } else { "restarting" });
    // ponytail: time for that line to reach the consoles (see `consoles`), not a handshake.
    std::thread::sleep(std::time::Duration::from_millis(200));
    // Written out, then let go of: by now kithd has closed what it had open there. (If
    // not, as after a panic, the file system's journal is what keeps it whole.)
    nix::unistd::sync();
    // (What is mounted from a file of the state, first, and the data disks: both are under it.)
    crate::encrypted::close(std::path::Path::new(STATE));
    crate::data_disk::boot::close(failed);
    // (EINVAL: nothing is mounted there, as in the installer.)
    if let Err(e) = nix::mount::umount(STATE).or_else(|e| if e == nix::errno::Errno::EINVAL { Ok(()) } else { Err(e) })
    {
        eprintln!("kithd: init: unmounting {STATE}: {e}");
    }
    let mode = if off {
        RebootMode::RB_POWER_OFF
    } else {
        RebootMode::RB_AUTOBOOT
    };
    let e = reboot(mode).unwrap_err();
    eprintln!("kithd: init: {e}");
    // Process 1 of a container, not of a machine: there, ending is how to stop or be
    // started again. On a machine the kernel does not refuse its first process this.
    if e == nix::errno::Errno::EPERM {
        std::process::exit(i32::from(failed));
    }
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_pet_writes_to_the_device_every_beat() {
        let mut device = Vec::new();
        let mut beats = 0;
        pet(&mut device, std::time::Duration::ZERO, || {
            beats += 1;
            beats <= 3
        });
        assert_eq!(device, b"kkk");
    }

    #[test]
    fn init_watchdog_without_a_device_is_not_an_error() {
        // (Said on the console, and kithd goes on: a VM or a board may have none.)
        assert!(!watchdog(std::path::Path::new("/nonexistent/watchdog")));
    }

    #[test]
    fn init_pet_stops_when_the_heartbeat_is_stale() {
        use std::time::Duration as D;
        // Booting, and no beat yet: petted until the boot deadline.
        assert!(alive(D::from_secs(60), None));
        assert!(!alive(BOOT_DEADLINE + D::from_secs(1), None));
        // Serving: petted while the beat is fresh, however long ago kithd started.
        assert!(alive(BOOT_DEADLINE * 2, Some(D::from_secs(10))));
        assert!(!alive(BOOT_DEADLINE * 2, Some(STALE + D::from_secs(1))));
    }

    #[test]
    fn init_guards_names_where_the_kernel_does_not_and_leaves_what_is_set() {
        let dir = crate::scratch::Scratch::new("kithd-guard-names");
        let is = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap().trim().to_string();
        for (name, value) in [
            ("protected_hardlinks", "0\n"),
            ("protected_symlinks", "1\n"),
            ("protected_regular", "2\n"),
        ] {
            std::fs::write(dir.join(name), value).unwrap();
        }
        guard_names(&dir);
        assert_eq!(
            ["protected_hardlinks", "protected_symlinks", "protected_regular"].map(is),
            ["1", "1", "2"]
        );
        // (A kernel that has one of them not is no error, and gets no file.)
        assert!(!dir.join("protected_fifos").exists());
    }

    #[test]
    fn init_since_beat_reads_what_a_beat_stores() {
        use std::time::Duration as D;
        // None yet.
        assert_eq!(since_beat(0, D::from_secs(5)), None);
        // A beat at the very start is stored as 1, not as none.
        assert_eq!(beat_value(D::ZERO), 1);
        assert_eq!(since_beat(beat_value(D::ZERO), D::from_secs(5)), Some(D::from_secs(5)));
        // A beat at 3 s, read at 10 s: 7 s ago; a clock that reads earlier than the beat says 0.
        assert_eq!(
            since_beat(beat_value(D::from_secs(3)), D::from_secs(10)),
            Some(D::from_secs(7))
        );
        assert_eq!(since_beat(beat_value(D::from_secs(3)), D::from_secs(2)), Some(D::ZERO));
        // The wait of `end` beats each second for up to 600 s, and the file systems are let go of
        // within STALE of its last beat: the pet is alive through all of it.
        let last = D::from_secs(600);
        assert!(alive(last * 2, since_beat(beat_value(last), last + D::from_secs(60))));
    }

    fn card(index: u32, name: &str) -> kith_mesh::Card {
        kith_mesh::Card {
            index,
            name: name.into(),
            mac: [index as u8; 6],
        }
    }

    fn indexes(cards: &[kith_mesh::Card]) -> Vec<u32> {
        cards.iter().map(|card| card.index).collect()
    }

    #[test]
    fn init_late_cards_are_the_ones_not_seen_and_physical() {
        let found = [card(1, "eth0"), card(2, "eth1"), card(3, "veth9"), card(4, "br0")];
        let physical = |card: &kith_mesh::Card| card.name.starts_with("eth");
        // eth0 was there at boot, eth1 came later; the veth and the bridge never count.
        assert_eq!(indexes(&late(&[1, 3], &found, physical)), [2]);
        assert_eq!(indexes(&late(&[], &found, physical)), [1, 2]);
        assert!(late(&[1, 2, 3, 4], &found, physical).is_empty());
    }

    #[test]
    fn init_late_cards_keep_seen_cards_seen() {
        let found = [card(1, "eth0"), card(2, "eth1")];
        let mut seen = vec![1];
        for _ in 0..3 {
            for card in late(&seen, &found, |_| true) {
                seen.push(card.index);
            }
        }
        // (eth1 is asked once, not on each scan; eth0 not at all.)
        assert_eq!(seen, [1, 2]);
        assert!(late(&seen, &found, |_| true).is_empty());
        assert!(gone(&seen, &found).is_empty());
    }

    #[test]
    fn init_late_cards_retry_and_forget() {
        let found = [card(1, "eth0"), card(2, "eth1")];
        // eth1's up failed: it was not marked seen, so the next scan offers it again.
        assert_eq!(indexes(&late(&[1], &found, |_| true)), [2]);
        assert_eq!(indexes(&late(&[1], &found, |_| true)), [2]);
        // eth1 is unplugged: its index is gone from the dump, and eth0's is not.
        assert_eq!(gone(&[1, 2], &found[..1]), [2]);
    }

    #[test]
    fn lease_changes_publish_each_card_once_and_forget_unplugged_cards() {
        let mut cards = Held::default();
        let make = |card, ip: u32| Lease {
            mac: [card; 6],
            ip: Ipv4Addr::from(ip),
        };
        let (a, b, c) = (make(1, 1), make(2, 2), make(1, 3));
        cards.leased(1, a);
        let mut changes = cards.changes();
        assert_eq!(*changes.borrow_and_update(), [a]);
        cards.leased(2, b);
        assert_eq!(*changes.borrow_and_update(), [a, b]);
        cards.leased(1, a);
        assert!(!changes.has_changed().unwrap());
        cards.leased(1, c);
        assert_eq!(*changes.borrow_and_update(), [c, b]);
        cards.forget(1);
        assert_eq!(*changes.borrow_and_update(), [b]);
        cards.forget(2);
        assert!(changes.borrow_and_update().is_empty());
    }

    #[test]
    fn init_late_card_lease_sets_only_what_the_node_has_none_of() {
        let all = Has {
            way: true,
            dns: true,
            ntp: true,
        };
        let none = Has::default();
        // The cards of the boot set what they are given, whatever is set.
        assert_eq!(may(false, all), all);
        assert_eq!(may(false, none), all);
        // A node with a way out, name servers and time servers: a late card sets none of them.
        assert_eq!(may(true, all), none);
        // A node with none of them: it may.
        assert_eq!(may(true, none), all);
        // A node with a way out and no name servers: only the name servers (and the time).
        let way = Has { way: true, ..none };
        let only = may(true, way);
        assert_eq!(
            only,
            Has {
                way: false,
                dns: true,
                ntp: true
            }
        );
        // What the node has after: what it had, and what the lease gave of what it may set.
        assert_eq!(took(way, only, all), all);
        assert_eq!(took(all, may(true, all), all), all);
        assert_eq!(took(none, may(true, way), Has { way: true, ..none }), none);
        assert_eq!(
            took(none, may(false, none), Has { dns: true, ..none }),
            Has { dns: true, ..none }
        );
    }

    /// What a lease writes is the node's name servers: every card's, in card order, each once. A
    /// card's renewal drops its own, a card that came later writes only where none stand, and the
    /// last card's going, with none left, clears them.
    #[test]
    fn init_a_lease_writes_the_name_servers_of_every_card_the_node_has() {
        let (a, b) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let lease = |held: &mut Held, index: u32, late: bool, servers: &[IpAddr]| {
            let gave = Has {
                dns: !servers.is_empty(),
                ..Has::default()
            };
            settle(held, index, late, gave, servers).dns
        };
        let mut held = Held::default();
        // Card 1 (LAN) names a; card 2 of the boot names b: both are written, in card order.
        assert_eq!(lease(&mut held, 1, false, &[a]), Some(vec![a]));
        assert_eq!(lease(&mut held, 2, false, &[b]), Some(vec![a, b]));
        // A server two cards name is written once.
        assert_eq!(lease(&mut held, 2, false, &[a]), Some(vec![a]));
        assert_eq!(lease(&mut held, 2, false, &[b]), Some(vec![a, b]));
        // Card 1 renews with none: its own are not the node's any more, card 2's are.
        assert_eq!(lease(&mut held, 1, false, &[]), Some(vec![b]));
        // Card 2 is unplugged: no server stands, and the next written clears the node's.
        held.forget(2);
        assert_eq!(held.servers(), Vec::<IpAddr>::new());
        // A card that came later writes what it names where none stand...
        assert_eq!(lease(&mut held, 3, true, &[a]), Some(vec![a]));
        // ...and nothing where another card's stand.
        assert_eq!(lease(&mut held, 4, true, &[b]), None);
        assert_eq!(held.servers(), vec![a]);
    }

    /// A late card whose name servers were refused because a boot card's stood keeps what its lease
    /// offered: when that card goes with none left standing, its servers are the node's.
    #[test]
    fn init_a_refused_leases_servers_stand_when_the_card_that_held_them_goes() {
        let (a, b) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let mut held = Held::default();
        assert_eq!(
            settle(
                &mut held,
                1,
                false,
                Has {
                    dns: true,
                    ..Has::default()
                },
                &[a]
            )
            .dns,
            Some(vec![a])
        );
        let refused = settle(
            &mut held,
            2,
            true,
            Has {
                dns: true,
                ..Has::default()
            },
            &[b],
        );
        assert_eq!(refused.dns, None, "card 1's servers stand: card 2's are refused");
        assert_eq!(held.servers(), [a]);
        held.forget(1);
        assert_eq!(held.servers(), [b], "card 2's offer is the node's once card 1 is gone");
    }

    /// The name servers written follow the node's: an unplugged fixed card that takes the servers it
    /// had away, and a replug that gives them back, each change written, and a repeat not written.
    #[test]
    fn init_the_servers_written_follow_an_unplug_and_a_replug_of_a_fixed_card() {
        let a = IpAddr::from([10, 0, 0, 1]);
        let mut written = None;
        let mut held = Held::default();
        held.add(5, fixed_gave(None, true, true), vec![a]);
        assert!(differs(&written, &held.servers()), "the first write");
        written = Some(held.servers());
        held.forget(5);
        assert!(differs(&written, &held.servers()), "unplugged: the servers are cleared");
        written = Some(held.servers());
        // (The replug of rescan: what it writes is what fixed_back returns.)
        let replugged = fixed_back(&mut held, 5, Ipv4Addr::LOCALHOST, None, Some(a));
        assert!(differs(&written, &replugged), "replugged: the servers are written back");
        written = Some(replugged);
        assert!(
            !differs(&written, &held.servers()),
            "the same servers are not written again"
        );
    }

    #[test]
    fn init_a_card_that_went_supplies_no_more_of_what_it_gave() {
        let way = Has {
            way: true,
            ..Has::default()
        };
        let dns = Has {
            dns: true,
            ..Has::default()
        };
        let mut held = Held::default();
        held.add(2, way, Vec::new());
        held.add(3, dns, Vec::new());
        // With a way out from card 2, a late card may not set another.
        assert!(!may(true, held.all()).way);
        // Card 2 is unplugged and comes back as card 4 (late): it may be the way out again,
        // and what card 3 gave is still the node's.
        held.forget(2);
        assert_eq!(held.all(), dns);
        assert!(may(true, held.all()).way);
        // A card that gave one thing and then another gives the latest only: a lease that
        // dropped the name servers no longer has them.
        held.add(3, way, Vec::new());
        assert_eq!(held.all(), way);
        assert_eq!(held.others(3), Has::default());
        held.forget(3);
        assert_eq!(held.all(), Has::default());
    }

    #[test]
    fn init_a_boot_card_takes_the_way_out_only_where_no_other_card_holds_it() {
        let way = Has {
            way: true,
            ..Has::default()
        };
        let mut held = Held::default();
        // A gateway fixed on the command line (card 2): a DHCP boot card 3 may not replace it.
        held.add(2, way, Vec::new());
        assert!(!held.way_for(3, false));
        // Card 2's own lease is its own to renew.
        assert!(held.way_for(2, false));
        held.forget(2);
        // Two DHCP boot cards: the first to lease a router keeps the way out, and the second's
        // renewal may not take it from the first.
        held.add(3, way, Vec::new());
        assert!(!held.way_for(4, false));
        assert!(held.way_for(3, false));
        // The first is unplugged: the second may have it.
        held.forget(3);
        assert!(held.way_for(4, false));
    }

    #[test]
    fn init_a_card_whose_lease_ran_out_or_cable_went_gives_the_way_out_up() {
        let way = Has {
            way: true,
            ..Has::default()
        };
        let mut held = Held::default();
        // Card 2 holds the route from its DHCP lease; card 3 may not take it while it does.
        held.add(2, way, Vec::new());
        assert!(!held.way_for(3, false));
        // Its lease ran out, or its cable went with the card in place: the route is let go, and
        // the other card may have it. (Once: a second release has nothing to let go.)
        assert!(held.release_way(2));
        assert!(held.way_for(3, false));
        assert!(!held.release_way(2));
    }

    #[test]
    fn init_a_late_card_holds_the_way_out_no_boot_card_may_not_take() {
        let way = Has {
            way: true,
            ..Has::default()
        };
        let mut held = Held::default();
        // A card that came after the boot took the route first: a boot card still asking may take
        // it from there, and a late card may not.
        held.note_late(5);
        held.add(5, way, Vec::new());
        assert!(
            held.way_for(3, false),
            "a boot card's first lease takes it from a late card"
        );
        assert!(!held.way_for(6, true), "a late card does not take it from a holder");
    }

    #[test]
    fn init_a_gateway_the_kernel_refused_is_not_the_way_out() {
        let gateway = Some(Ipv4Addr::new(10, 0, 0, 1));
        assert!(fixed_gave(gateway, false, true).way);
        assert!(
            !fixed_gave(gateway, false, false).way,
            "a refused address's gateway is not the way out"
        );
    }

    /// A DHCP card as the held table and the carrier check see it.
    fn dhcp_card(index: u32) -> kith_mesh::Card {
        kith_mesh::Card {
            index,
            name: format!("card{index}"),
            mac: [index as u8; 6],
        }
    }

    /// A lease with `router` (the card's address is not what the way out is about).
    fn lease_of(router: Option<Ipv4Addr>) -> crate::dhcp::Lease {
        crate::dhcp::Lease {
            address: Ipv4Addr::new(10, 0, 0, 9),
            bits: 24,
            router,
            dns: Vec::new(),
            ntp: Vec::new(),
            server: Ipv4Addr::new(10, 0, 0, 1),
            secs: 3600,
        }
    }

    /// One answer of card `index` as `keep` and `got` make it: told when `answer_tells` says so, and
    /// then the way out the held table records for the card. Whether it was told.
    fn answer(
        held: &mut Held,
        index: u32,
        late: bool,
        had: &mut Option<crate::dhcp::Lease>,
        lease: &crate::dhcp::Lease,
    ) -> bool {
        let way = held.way_for(index, late);
        let holds = held.holds_way(index);
        let told = crate::dhcp::answer_tells(had.as_ref(), lease, way, holds);
        *had = Some(lease.clone());
        if told {
            let way = way_from_lease(held, index, late, lease.router.is_some());
            held.add(index, Has { way, ..Has::default() }, Vec::new());
        }
        told
    }

    /// How a card loses the way out it held: two scans without its carrier (`rescan`'s), or its lease
    /// running out (`keep`'s `lost`).
    #[derive(Clone, Copy, Debug)]
    enum Gone {
        Carrier,
        Expiry,
    }

    fn let_go(
        held: &mut Held,
        missed: &mut std::collections::BTreeMap<u32, u32>,
        cards: &[kith_mesh::Card],
        gone: Gone,
        index: u32,
    ) {
        match gone {
            Gone::Expiry => {
                held.release_way(index);
            }
            Gone::Carrier => {
                for _ in 0..2 {
                    let without = format!("card{index}");
                    let due = cards_to_let_go(held, cards, None, |name: &str| name != without, missed);
                    for due in due {
                        held.release_way(due);
                    }
                }
            }
        }
    }

    #[test]
    fn init_a_card_without_carrier_lets_go_of_the_way_out_on_the_second_scan_in_a_row() {
        let mut held = Held::default();
        held.add(
            2,
            Has {
                way: true,
                ..Has::default()
            },
            Vec::new(),
        );
        let cards = [dhcp_card(2)];
        let mut missed = std::collections::BTreeMap::new();
        let (none, some) = (|_: &str| false, |_: &str| true);
        assert!(
            cards_to_let_go(&held, &cards, None, none, &mut missed).is_empty(),
            "one scan is not enough"
        );
        assert!(cards_to_let_go(&held, &cards, None, some, &mut missed).is_empty());
        // (A flap of one scan does not count: the count starts again.)
        assert!(cards_to_let_go(&held, &cards, None, none, &mut missed).is_empty());
        assert_eq!(cards_to_let_go(&held, &cards, None, none, &mut missed), vec![2]);
        // The card of the command line keeps its gateway, whatever its carrier.
        let mut missed = std::collections::BTreeMap::new();
        for _ in 0..3 {
            assert!(cards_to_let_go(&held, &cards, Some([2; 6]), none, &mut missed).is_empty());
        }
        // A card that does not hold the way out is never let go of it.
        let none_held = Held::default();
        for _ in 0..3 {
            assert!(cards_to_let_go(&none_held, &cards, None, none, &mut missed).is_empty());
        }
    }

    #[test]
    fn init_a_card_that_lost_its_way_out_is_told_back_only_where_nobody_holds_it() {
        let gateway = Ipv4Addr::new(10, 0, 0, 1);
        for gone in [Gone::Carrier, Gone::Expiry] {
            // One card: it loses the way out and gets it back with the same lease.
            let (mut held, mut missed, mut had) = (Held::default(), std::collections::BTreeMap::new(), None);
            let lease = lease_of(Some(gateway));
            assert!(answer(&mut held, 2, false, &mut had, &lease));
            let_go(&mut held, &mut missed, &[dhcp_card(2)], gone, 2);
            assert!(!held.holds_way(2), "{gone:?}: let go");
            assert!(answer(&mut held, 2, false, &mut had, &lease), "{gone:?}: told again");
            assert!(held.holds_way(2), "{gone:?}: recorded as the holder again");

            // Two boot cards: 2 holds the way out, 3 is refused it. When 2 lets go, 3 takes it, and
            // 2 coming back with the same lease is refused.
            let (mut held, mut missed) = (Held::default(), std::collections::BTreeMap::new());
            let cards = [dhcp_card(2), dhcp_card(3)];
            let (mut had2, mut had3) = (None, None);
            answer(&mut held, 2, false, &mut had2, &lease);
            answer(&mut held, 3, false, &mut had3, &lease);
            assert!(!held.holds_way(3), "{gone:?}: a second boot card is refused");
            let_go(&mut held, &mut missed, &cards, gone, 2);
            assert!(
                answer(&mut held, 3, false, &mut had3, &lease),
                "{gone:?}: the other card asks at once"
            );
            assert!(held.holds_way(3) && !held.holds_way(2));
            assert!(
                !answer(&mut held, 2, false, &mut had2, &lease),
                "{gone:?}: 2 back is not told"
            );
            assert!(!held.holds_way(2), "{gone:?}: 2 back does not take it from 3");

            // A boot card and a late card: the late card is refused while the boot card holds it;
            // when the boot card lets go, the late card has it; the boot card's return takes it back.
            let (mut held, mut missed) = (Held::default(), std::collections::BTreeMap::new());
            let cards = [dhcp_card(2), dhcp_card(9)];
            let (mut had2, mut had9) = (None, None);
            answer(&mut held, 2, false, &mut had2, &lease);
            answer(&mut held, 9, true, &mut had9, &lease);
            assert!(!held.holds_way(9), "{gone:?}: a late card is refused");
            let_go(&mut held, &mut missed, &cards, gone, 2);
            assert!(
                answer(&mut held, 9, true, &mut had9, &lease),
                "{gone:?}: the late card has it"
            );
            assert!(held.holds_way(9));
            assert!(
                answer(&mut held, 2, false, &mut had2, &lease),
                "{gone:?}: the boot card is told back"
            );
            assert!(
                held.holds_way(2) && !held.holds_way(9),
                "{gone:?}: the late card no longer holds it"
            );
        }
    }

    /// A late card that holds the way out keeps it when its own lease is renewed: it is the holder,
    /// so only another card is refused it, and a boot card takes it from a late holder.
    #[test]
    fn init_a_late_card_that_holds_the_way_out_may_renew_it() {
        let mut held = Held::default();
        held.note_late(5);
        held.add(
            5,
            Has {
                way: true,
                ..Has::default()
            },
            Vec::new(),
        );
        assert!(
            held.way_for(5, true),
            "the late holder keeps the way out when it renews"
        );
        assert!(!held.way_for(6, true), "another late card is refused");
        assert!(held.way_for(6, false), "a boot card takes it from a late holder");
    }

    /// The way-out rule each card is given, as `keep` and `rescan` are given it: a boot card and a
    /// late card, each refused where another card holds the route, and the holder itself allowed.
    /// (It is the shared table: these cards are forgotten at the end.)
    #[test]
    fn init_the_way_out_rule_each_card_is_given_is_the_held_tables() {
        held().add(
            90,
            Has {
                way: true,
                ..Has::default()
            },
            Vec::new(),
        );
        assert!(
            !way_of(91, false)(),
            "a boot card is refused where another boot card holds it"
        );
        assert!(!way_of(92, true)(), "a late card is refused where a card holds it");
        assert!(way_of(90, false)(), "the holder itself keeps it");
        assert!(way_of(90, true)(), "a late holder keeps it when it renews");
        held().forget(90);
    }

    #[test]
    fn init_a_late_card_that_holds_the_way_out_gives_it_to_a_boot_card_that_leases_a_router() {
        let gateway = Ipv4Addr::new(10, 0, 0, 1);
        let lease = lease_of(Some(gateway));
        let (mut held, mut had9, mut had2) = (Held::default(), None, None);
        assert!(answer(&mut held, 9, true, &mut had9, &lease));
        assert!(held.holds_way(9));
        assert!(answer(&mut held, 2, false, &mut had2, &lease));
        assert!(held.holds_way(2) && !held.holds_way(9));
    }

    #[test]
    fn init_a_late_cards_own_lease_is_not_what_refuses_its_next() {
        let dns = Has {
            dns: true,
            ..Has::default()
        };
        let mut held = Held::default();
        // A late card that was the only one held: its own route and name server are not what
        // refuses its next lease, so the next may name another router and name server.
        held.add(5, Has { way: true, ..dns }, Vec::new());
        assert_eq!(held.others(5), Has::default());
        let next = may(true, held.others(5));
        assert!(next.way && next.dns);
        assert!(held.way_for(5, true), "the same card may renew its gateway");
        // Another card's name server does refuse it.
        held.add(6, dns, Vec::new());
        assert!(!may(true, held.others(5)).dns);
    }

    #[test]
    fn init_a_late_card_may_not_name_the_node_before_a_boot_card_does() {
        // (late, set already, a boot card still asking)
        assert!(sets_address(false, true, true));
        assert!(sets_address(false, false, true));
        assert!(sets_address(true, false, false));
        assert!(!sets_address(true, true, false));
        // The boot card has no lease yet: the late card's is not the node's address.
        assert!(!sets_address(true, false, true));
    }

    #[test]
    fn init_a_boot_card_with_no_cable_is_not_waited_for_after_its_first_ask() {
        let began = std::time::Instant::now();
        let after = |secs| began + std::time::Duration::from_secs(secs);
        let eth = |index| (index, format!("eth{index}"), began);
        let (cabled, bare) = (|_: &str| true, |_: &str| false);
        let waiting = [eth(2)];
        // Asking still (whatever its link says yet): a late card may not name the node.
        assert!(boot_asking(&waiting, after(1), bare));
        // The first ask is over and no lease came, and no cable: the late card may.
        assert!(!boot_asking(&waiting, after(15), bare));
        assert!(sets_address(true, false, boot_asking(&waiting, after(30), bare)));
        // A cabled boot card with a slow server is waited for: the late card may not.
        assert!(boot_asking(&waiting, after(30), cabled));
        assert!(!sets_address(true, false, boot_asking(&waiting, after(300), cabled)));
        // Which card has the cable is told by name.
        let only_eth3 = |name: &str| name == "eth3";
        assert!(!boot_asking(&waiting, after(30), only_eth3));
        assert!(boot_asking(&[eth(2), eth(3)], after(30), only_eth3));
        // None waiting.
        assert!(!boot_asking(&[], began, cabled));
    }

    /// A second card on a network with no DHCP server held back the address of the first for good.
    #[test]
    fn init_a_silent_card_keeps_the_node_from_its_address_for_two_minutes_at_most() {
        let began = std::time::Instant::now();
        let after = |secs| began + std::time::Duration::from_secs(secs);
        let waiting = [(2, "eth0".to_string(), began)];
        let (cabled, bare) = (|_: &str| true, |_: &str| false);
        let held_back = |secs, carrier: &dyn Fn(&str) -> bool| names_no_other(&waiting, after(secs), carrier);
        assert_eq!(
            [1, 14, 15, 30].map(|secs| held_back(secs, &bare)),
            [true, true, false, false]
        );
        assert_eq!(
            [1, 30, 119, 120, 3600].map(|secs| held_back(secs, &cabled)),
            [true, true, true, false, false]
        );
        assert!(!names_no_other(&[], began, cabled));
        // (A card that came after the boot still names no node over a cabled one of the boot.)
        assert!(boot_asking(&waiting, after(3600), cabled));
    }

    #[test]
    fn init_a_late_lease_refused_for_a_waited_boot_card_is_the_nodes_when_the_wait_ends() {
        let began = std::time::Instant::now();
        let after = |secs| began + std::time::Duration::from_secs(secs);
        let secs = std::time::Duration::from_secs;
        // The only card of the boot has no cable; the late card leases at 6 s: refused, and
        // the re-check is due when the boot card's 15 s are over.
        let (cabled, bare) = (|_: &str| true, |_: &str| false);
        let waiting = [(2, "eth0".to_string(), began)];
        assert!(!sets_address(true, false, boot_asking(&waiting, after(6), bare)));
        assert_eq!(wait_left(&waiting, after(6), bare), Some(secs(9)));
        // At 15 s there is no wait left, no address was set: the late card's lease is it.
        assert_eq!(wait_left(&waiting, after(15), bare), None);
        assert!(sets_address(true, false, boot_asking(&waiting, after(15), bare)));
        // The newest card of the boot is the one waited for.
        let two = [(2, "eth0".to_string(), began), (3, "eth1".to_string(), after(4))];
        assert_eq!(wait_left(&two, after(6), bare), Some(secs(13)));
        // A cabled card past its first ask is looked at again every second, for as long as it
        // has the cable and no lease: the re-check never names the node over a slow server.
        assert_eq!(wait_left(&waiting, after(30), cabled), Some(secs(1)));
        // The boot card leased at 10 s (it left the list and set the address): the re-check
        // finds nothing left to wait for and the address set, so it does nothing.
        assert_eq!(wait_left(&[], after(10), cabled), None);
        assert!(!sets_address(true, true, boot_asking(&[], after(15), cabled)));
    }

    #[test]
    fn init_a_pending_late_lease_is_kept_while_a_boot_card_is_waited_for_and_one_at_most() {
        // Waited for: kept. Not waited for, address unset, lease still held: names the node.
        assert_eq!(pending_step(false, true, true), Pending::Keep);
        assert_eq!(pending_step(false, true, false), Pending::Name);
        // An address set meanwhile, or the card gone: forgotten, never named.
        assert_eq!(pending_step(true, true, false), Pending::Forget);
        assert_eq!(pending_step(false, false, false), Pending::Forget);
        // A second refused lease replaces the first: one slot, no thread or task per lease.
        let mut held = Held::default();
        let ip = Ipv4Addr::new(10, 0, 4, 15);
        held.lease_address(3, Ipv4Addr::new(10, 0, 3, 15), true, true);
        held.lease_address(4, ip, true, true);
        assert_eq!(held.pending, Some((4, ip)));
        held.add(4, Has::default(), vec![]);
        held.name_pending(true);
        assert_eq!(held.address(), None);
        held.name_pending(false);
        assert_eq!(held.address(), Some(ip));
    }

    #[test]
    fn init_an_unplugged_card_no_longer_names_the_node() {
        let mut held = Held::default();
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let mut seen = vec![7];
        held.add(7, Has::default(), vec![]);
        let old = held.watch(7);
        held.lease_address(7, ip, false, false);
        assert_eq!(held.address(), Some(ip));
        forget_gone(&mut seen, &[], &mut Default::default(), &mut held, &mut vec![]);
        assert!(!held.has(7));
        assert_eq!(held.address(), None, "a gone card cannot name the node");
        let current = held.watch(7);
        assert!(old.upgrade().is_none());
        assert!(current.upgrade().is_some());
        held.lease_address(7, ip, true, true);
        held.forget(7);
        held.add(7, Has::default(), vec![]);
        held.name_pending(false);
        assert_eq!(held.address(), None, "no old pending lease on a reused index");
    }

    #[test]
    fn init_on_unplug_the_next_boot_card_names_the_node_until_the_fixed_card_returns() {
        let mut held = Held::default();
        let fixed = Ipv4Addr::new(192, 0, 2, 10);
        let other = Ipv4Addr::new(192, 0, 2, 11);
        let renewed = Ipv4Addr::new(192, 0, 2, 12);
        held.fixed_address(3, fixed);
        held.lease_address(4, other, false, false);
        held.lease_address(4, renewed, false, false);
        assert_eq!(held.address(), Some(fixed));
        held.forget(3);
        assert_eq!(held.address(), Some(renewed));
        fixed_back(&mut held, 8, fixed, None, None);
        assert_eq!(held.address(), Some(fixed));
        held.forget(8);
        held.forget(4);
        assert_eq!(held.address(), None);
    }

    #[test]
    fn init_held_knows_the_cards_it_has() {
        let mut held = Held::default();
        assert!(!held.has(4));
        held.add(4, Has::default(), Vec::new());
        assert!(held.has(4));
        held.forget(4);
        assert!(!held.has(4));
    }

    #[test]
    fn init_a_replugged_fixed_card_is_the_way_out_again() {
        let gateway = Some(Ipv4Addr::new(10, 9, 0, 254));
        let mut held = Held::default();
        held.add(1, fixed_gave(gateway, false, true), Vec::new());
        assert!(!may(true, held.all()).way);
        // Unplugged, replugged: set again, and a late card may not take the route from it.
        held.forget(1);
        assert!(may(true, held.all()).way);
        held.add(1, fixed_gave(gateway, false, true), Vec::new());
        assert!(!may(true, held.all()).way);
        assert!(!may(true, held.all()).ntp);
        assert!(may(true, held.all()).dns);
        // With no gateway it supplies nothing of the way out.
        assert_eq!(
            fixed_gave(None, true, true),
            Has {
                way: false,
                dns: true,
                ntp: false
            }
        );
    }

    #[test]
    fn init_late_lease_of_a_network_that_covers_the_nodes_is_refused() {
        let ip = |a, b, c, d| Ipv4Addr::new(a, b, c, d);
        // The node: eth0 (index 1) on 10.0.2.0/24.
        let routes = [(1, ip(10, 0, 2, 0), 24)];
        let own = 5;
        // A network of its own in a private block: taken.
        assert_eq!(refuse(ip(10, 0, 3, 15), 24, &routes, own), None);
        assert_eq!(refuse(ip(192, 168, 1, 5), 24, &routes, own), None);
        // Half of IPv4, or a network of a public name server's: not.
        assert!(refuse(ip(1, 2, 3, 4), 1, &routes, own).is_some());
        assert!(refuse(ip(8, 8, 8, 8), 24, &routes, own).is_some());
        // A private address with a mask wider than its block's.
        assert!(refuse(ip(10, 0, 3, 15), 4, &routes, own).is_some());
        assert!(refuse(ip(192, 168, 1, 5), 8, &routes, own).is_some());
        // The node's own network, or a part of it, or one that holds it.
        assert!(refuse(ip(10, 0, 2, 77), 24, &routes, own).is_some());
        assert!(refuse(ip(10, 0, 2, 130), 25, &routes, own).is_some());
        assert!(refuse(ip(10, 1, 2, 3), 8, &routes, own).is_some());
        // The card's own route (a renewal of the same lease) is not another's.
        assert_eq!(refuse(ip(10, 0, 3, 15), 24, &[(own, ip(10, 0, 3, 0), 24)], own), None);
    }

    #[test]
    fn init_late_card_with_the_static_cards_mac_gets_the_static_config() {
        let ip = (Ipv4Addr::new(10, 0, 0, 5), 24, Some(Ipv4Addr::new(10, 0, 0, 1)));
        let fixed = Some(Fixed { mac: [1; 6], ip });
        let (first, other) = (card(1, "eth0"), card(2, "eth1"));
        // The first card plugged in again (another index, the same MAC): the command line's address.
        let back = kith_mesh::Card {
            index: 7,
            ..first.clone()
        };
        assert_eq!(fixed_for(&back, &[back.clone(), other.clone()], fixed), Some(ip));
        // Another card, or no address on the command line: its network's.
        assert_eq!(fixed_for(&other, &[back.clone(), other.clone()], fixed), None);
        assert_eq!(fixed_for(&back, std::slice::from_ref(&back), None), None);
        // Two cards with that MAC: neither is given it.
        let twin = kith_mesh::Card { index: 8, ..first };
        assert_eq!(fixed_for(&back, &[back.clone(), twin], fixed), None);
    }

    #[test]
    fn init_a_wait_ends_when_its_stop_flag_is_raised() {
        let tick = std::time::Duration::from_millis(5);
        let stop = AtomicBool::new(false);
        // Never raised: all the ticks are waited.
        let started = std::time::Instant::now();
        assert!(!rest(4, tick, || stop.load(Ordering::Relaxed)));
        assert!(started.elapsed() >= tick * 4);
        // Raised meanwhile: the wait ends long before ten minutes.
        let started = std::time::Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(tick * 4);
                stop.store(true, Ordering::Relaxed);
            });
            assert!(rest(100_000, tick, || stop.load(Ordering::Relaxed)));
        });
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // Raised before it starts (a stop kept from before): no tick is waited.
        let started = std::time::Instant::now();
        assert!(rest(100_000, std::time::Duration::from_secs(60), || stop
            .load(Ordering::Relaxed)));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn init_sigterm_is_heard_after_the_runtime_that_took_it_is_gone() {
        // (Puts the flag back, whether the test passes or not.)
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                POWER_OFF.store(false, Ordering::Relaxed);
            }
        }
        let _reset = Reset;
        hear_term();
        POWER_OFF.store(false, Ordering::Relaxed);
        nix::sys::signal::raise(nix::sys::signal::Signal::SIGTERM).unwrap();
        // (A wait of the machine's: ends as soon as the signal has set the flag.)
        let heard = rest(1000, std::time::Duration::from_millis(5), || {
            POWER_OFF.load(Ordering::Relaxed)
        });
        assert!(heard, "SIGTERM set POWER_OFF");
    }

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn the_given_release_keys_are_those_of_both_forms() {
        let given = |text| super::given_keys(&words(text));
        assert_eq!(given("--claim t --release-key A,B --listen x"), ["A", "B"]);
        assert_eq!(given("--release-key=A --release-key C"), ["A", "C"]);
        assert!(given("--claim t --release-key").is_empty() && given("").is_empty());
    }

    #[test]
    fn a_config_release_key_that_the_system_does_not_hold_is_dropped() {
        let image = ["A".to_string()];
        for (config, kept) in [
            (
                "--listen 0.0.0.0:7443 --release-key B --claim t",
                "--listen 0.0.0.0:7443 --claim t",
            ),
            ("--release-key=B --claim t", "--claim t"),
            ("--release-key A,B", "--release-key A"),
            ("--release-key=B,A --listen x", "--release-key A --listen x"),
        ] {
            let (args, said) = vetted(words(config), Some(&image));
            assert_eq!(args, words(kept), "{config}");
            assert_eq!(said.len(), 1, "{config}: {said:?}");
            assert!(
                said[0].contains("--release-key B is not one of this system's"),
                "{said:?}"
            );
        }
        // A file of keys that could not be read: no key of the config is taken.
        let (args, said) = vetted(words("--release-key A --claim t"), None);
        assert_eq!(args, words("--claim t"));
        assert!(said[0].contains("could not be read"), "{said:?}");
    }

    #[test]
    fn a_config_release_key_stays_when_the_system_holds_none_or_the_same() {
        let config = words("--claim t --release-key A,B --listen x");
        assert_eq!(vetted(config.clone(), Some(&[])), (config.clone(), Vec::new()));
        let both = ["B".to_string(), "A".to_string()];
        assert_eq!(vetted(config.clone(), Some(&both)), (config, Vec::new()));
        let none = words("--claim t --listen x");
        assert_eq!(vetted(none.clone(), None), (none, Vec::new()));
    }

    #[test]
    fn slot_trial_covers_the_keepers_entire_rollback_window() {
        let delay = |path| good_after(Some(std::path::Path::new(path)));
        assert_eq!(delay("/sbin/init"), GOOD);
        assert!(delay(crate::keeper::STAGED) >= crate::keeper::WINDOW);
        assert!(good_after(None) >= crate::keeper::WINDOW);
    }

    /// A slot on trial is good only once the node has its state: however long it waits
    /// for a key, the wait before it is marked good has not begun.
    #[tokio::test]
    async fn slot_is_good_only_after_the_state_is_open() {
        let open = std::sync::Arc::new(tokio::sync::Notify::new());
        let wait = std::time::Duration::from_millis(20);
        let waiting = tokio::spawn({
            let open = open.clone();
            async move { state_then(&open, wait).await }
        });
        tokio::time::sleep(wait * 5).await;
        assert!(!waiting.is_finished(), "good before the state is open");
        open.notify_one();
        tokio::time::timeout(wait * 50, waiting).await.unwrap().unwrap();
        // (Opened before anything waits, as on a node whose state is not encrypted: the same.)
        open.notify_one();
        tokio::time::timeout(wait * 50, state_then(&open, wait)).await.unwrap();
    }

    #[test]
    fn init_probe_tells_an_empty_state_from_a_damaged_one() {
        let mut bytes = vec![0; 256 * 1024 + 512];
        let len = bytes.len() as u64;
        assert!(empty_state(&mut &bytes[..], len).unwrap());
        assert!(!empty_state(&mut &bytes[..512], 512).unwrap());
        assert!(empty_state(&mut &bytes[..4096], len).is_err());
        *bytes.last_mut().unwrap() = 1;
        assert!(!empty_state(&mut &bytes[..], len).unwrap());
        bytes.fill(0);
        bytes[1024 + 0x38..1024 + 0x3a].copy_from_slice(&[0x53, 0xef]);
        assert!(!empty_state(&mut &bytes[..], len).unwrap());
        bytes[1024 + 0x18] = 60;
        assert_eq!(ext4_blocks(&bytes[1024..]), None);
        assert!(!empty_state(&mut &bytes[..], len).unwrap());
    }

    #[test]
    fn init_formats_an_empty_state_from_the_seed() {
        use std::fs::{read, write};
        let dir = crate::scratch::Scratch::new("empty-state");
        let device = dir.join("state");
        let seed = dir.join("seed");
        let mut image = vec![0; 8192];
        image[1024 + 0x38..1024 + 0x3a].copy_from_slice(&[0x53, 0xef]);
        image[1024 + 4] = 2;
        image[1024 + 0x18] = 2;
        write(&seed, &image).unwrap();
        let mut bytes = vec![0; 16384];
        bytes[16000] = 1;
        write(&device, &bytes).unwrap();
        assert!(!initialize_state(&device, &seed).unwrap());
        assert_eq!(read(&device).unwrap(), bytes);
        bytes.fill(0);
        write(&device, &bytes[..4096]).unwrap();
        assert!(initialize_state(&device, &seed).is_err());
        assert_eq!(read(&device).unwrap(), &bytes[..4096]);
        write(&device, &bytes).unwrap();
        write(&seed, &image[..2048]).unwrap();
        assert!(initialize_state(&device, &seed).is_err());
        assert_eq!(read(&device).unwrap(), bytes);
        write(&seed, &image).unwrap();
        assert!(initialize_state(&device, &seed).unwrap());
        bytes[..image.len()].copy_from_slice(&image);
        assert_eq!(read(&device).unwrap(), bytes);
        assert!(!initialize_state(&device, &seed).unwrap());
        assert_eq!(read(&device).unwrap(), bytes);
    }

    /// A first boot's copy of the seed cut part way (a blank head, some blocks of the seed) is
    /// copied again, and one over a used file system (a lost superblock, other blocks) is not.
    #[test]
    fn init_a_first_boots_copy_cut_part_way_is_copied_again() {
        use std::fs::{read, write};
        let dir = crate::scratch::Scratch::new("cut-copy");
        let device = dir.join("state");
        let seed = dir.join("seed");
        let mut image = vec![0; 16384];
        image[1024 + 0x38..1024 + 0x3a].copy_from_slice(&[0x53, 0xef]);
        image[1024 + 4] = 4;
        image[1024 + 0x18] = 2;
        image[4096..8192].fill(0x5a);
        image[8192..12288].fill(0x3c);
        image[12288..].fill(0x7e);
        write(&seed, &image).unwrap();
        // The copy wrote block 1 and 2, and not the head nor block 3.
        let mut cut = vec![0; 16384];
        cut[4096..12288].copy_from_slice(&image[4096..12288]);
        write(&device, &cut).unwrap();
        assert!(initialize_state(&device, &seed).unwrap());
        assert_eq!(read(&device).unwrap(), image);
        assert!(
            !initialize_state(&device, &seed).unwrap(),
            "a whole copy is not copied again"
        );
        // A used file system that lost its superblock: a blank head, blocks that are not the seed's.
        let mut used = vec![0; 16384];
        used[4096..8192].fill(0x11);
        write(&device, &used).unwrap();
        assert!(!initialize_state(&device, &seed).unwrap());
        assert_eq!(read(&device).unwrap(), used);
    }

    /// A write torn inside a block, at a sector, is copied again: the sectors written are the
    /// seed's, the rest blank. The head is the seed's first sectors, torn the same way.
    #[test]
    fn init_a_copy_torn_at_a_sector_is_copied_again() {
        use std::fs::{read, write};
        let dir = crate::scratch::Scratch::new("torn-copy");
        let device = dir.join("state");
        let seed = dir.join("seed");
        let mut image = vec![0; 16384];
        // (A boot sector that is not blank, so that a head torn after its superblock is not whole.)
        image[..512].fill(0x33);
        image[1024 + 0x38..1024 + 0x3a].copy_from_slice(&[0x53, 0xef]);
        image[1024 + 4] = 4;
        image[1024 + 0x18] = 2;
        image[4096..8192].fill(0x5a);
        image[8192..12288].fill(0x3c);
        image[12288..].fill(0x7e);
        write(&seed, &image).unwrap();
        // Block 1's first two sectors, block 3's first sector, and the head's superblock sector.
        let mut torn = vec![0; 16384];
        torn[4096..5120].copy_from_slice(&image[4096..5120]);
        torn[12288..12800].copy_from_slice(&image[12288..12800]);
        write(&device, &torn).unwrap();
        assert!(
            initialize_state(&device, &seed).unwrap(),
            "a torn block is copied again"
        );
        assert_eq!(read(&device).unwrap(), image);
        let mut torn_head = vec![0; 16384];
        torn_head[1024..1536].copy_from_slice(&image[1024..1536]);
        write(&device, &torn_head).unwrap();
        assert!(initialize_state(&device, &seed).unwrap(), "a torn head is copied again");
        assert_eq!(read(&device).unwrap(), image);
        // A sector that is neither blank nor the seed's is not a copy cut: it is left as it is.
        let mut other = vec![0; 16384];
        other[4096] = 1;
        write(&device, &other).unwrap();
        assert!(!initialize_state(&device, &seed).unwrap());
        assert_eq!(read(&device).unwrap(), other);
    }

    /// The boot's decision: a plain node grows, a sealed one grows unless its config partition's
    /// journal holds a pass (begun: all of the journal's bytes are set here, as a pass's are).
    #[test]
    fn init_the_state_grows_at_a_start_unless_kept_or_a_pass_has_begun() {
        let dir = crate::scratch::Scratch::new("grow-at-start");
        let config = dir.join("config");
        std::fs::write(&config, vec![0; 1 << 20]).unwrap();
        assert!(grow_at_start(false, None), "a plain node grows");
        assert!(grow_at_start(false, Some(&config)), "a sealed node with no pass grows");
        assert!(!grow_at_start(true, None), "a kept size is kept");
        std::fs::write(&config, vec![0xff; 1 << 20]).unwrap();
        assert!(!grow_at_start(false, Some(&config)), "a begun pass holds the size");
    }

    #[test]
    fn init_a_pass_begun_keeps_the_state_from_growing() {
        assert!(may_grow_state(false, false), "a fresh node grows");
        assert!(!may_grow_state(true, false), "a kept size is kept");
        assert!(
            !may_grow_state(false, true),
            "the widen decision is false while a pass has begun"
        );
    }

    #[tokio::test]
    async fn init_a_card_unplugged_ends_its_asking_and_the_others_keep_theirs() {
        let found = [card(1, "eth0"), card(3, "eth2")];
        let mut seen = vec![1, 2, 3];
        let mut asking: std::collections::HashMap<u32, tokio::task::AbortHandle> = [2, 3]
            .into_iter()
            .map(|index| (index, tokio::spawn(std::future::pending::<()>()).abort_handle()))
            .collect();
        let (two, three) = (asking[&2].clone(), asking[&3].clone());
        let mut held = Held::default();
        held.add(
            2,
            Has {
                way: true,
                ..Has::default()
            },
            Vec::new(),
        );
        held.add(
            3,
            Has {
                dns: true,
                ..Has::default()
            },
            vec![IpAddr::from([10, 0, 0, 3])],
        );
        let mut waiting = vec![(2, "eth1".to_string(), std::time::Instant::now())];
        assert!(
            !forget_gone(&mut seen, &found, &mut asking, &mut held, &mut waiting),
            "card 2 named none"
        );
        assert_eq!(seen, [1, 3]);
        assert_eq!(
            held.all(),
            Has {
                dns: true,
                ..Has::default()
            },
            "what card 3 gave stays"
        );
        assert!(waiting.is_empty(), "card 2 is not waited for");
        assert_eq!(held.servers(), [IpAddr::from([10, 0, 0, 3])], "card 3's servers stay");
        assert!(!asking.contains_key(&2) && asking.contains_key(&3));
        assert!(!three.is_finished(), "the task of a card still there keeps asking");
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert!(two.is_finished(), "the task of the card unplugged is ended");
        // Card 3 is unplugged too: the servers it gave are no longer the node's, so they change.
        let changed = forget_gone(&mut seen, &found[..1], &mut asking, &mut held, &mut waiting);
        assert!(changed, "the node's name servers changed");
        assert!(held.servers().is_empty());
    }

    #[test]
    fn init_physical_is_a_card_with_a_device_behind_it() {
        let dir = crate::scratch::Scratch::new("physical");
        std::fs::create_dir_all(dir.join("eth0/device")).unwrap();
        std::fs::create_dir_all(dir.join("veth9")).unwrap();
        assert!(physical_under(&dir, &card(1, "eth0")));
        assert!(!physical_under(&dir, &card(2, "veth9")), "a veth has no device");
        assert!(!physical_under(&dir, &card(3, "eth1")), "a card that is not there");
    }

    #[test]
    fn init_listing_the_cards_is_asked_again_while_it_fails() {
        let any = |answer: &Result<u32, &str>| answer.is_ok();
        let mut tries = 0;
        let answer = listed(
            || {
                tries += 1;
                if tries < 3 { Err("not yet") } else { Ok(tries) }
            },
            any,
            std::time::Duration::ZERO,
        );
        assert_eq!(answer, Ok(3));
        let mut tries = 0;
        let answer: Result<u32, &str> = listed(
            || {
                tries += 1;
                Err("down")
            },
            any,
            std::time::Duration::ZERO,
        );
        assert_eq!(answer, Err("down"));
        assert_eq!(tries, LISTINGS);
    }

    /// With an address on the command line, a listing with no card is asked again, and one with
    /// cards is not: the retry is for the address's card, which a driver may be slow to make.
    #[test]
    fn init_an_empty_listing_is_asked_again_when_the_command_line_gives_an_address() {
        let settled = |answer: &Result<Vec<u8>, ()>| answer.as_ref().is_ok_and(|cards| !cards.is_empty());
        let mut tries = 0;
        let answer = listed(
            || {
                tries += 1;
                Ok::<_, ()>(if tries < 3 { Vec::new() } else { vec![1] })
            },
            settled,
            std::time::Duration::ZERO,
        );
        assert_eq!(answer, Ok(vec![1]));
        assert_eq!(tries, 3);
    }

    #[test]
    fn init_counts_a_file_systems_blocks() {
        let mut superblock = vec![0u8; 1024];
        assert_eq!(ext4_blocks(&superblock), None);
        superblock[0x38..0x3A].copy_from_slice(&[0x53, 0xEF]);
        superblock[4..8].copy_from_slice(&8192u32.to_le_bytes());
        superblock[0x18] = 2;
        superblock[0x150] = 1;
        assert_eq!(ext4_blocks(&superblock), Some((8192, 4096)));
        superblock[0x60] = 0x80;
        assert_eq!(ext4_blocks(&superblock), Some(((1 << 32) + 8192, 4096)));
        superblock[0x18] = 60;
        assert_eq!(
            (ext4_blocks(&superblock), ext4_blocks(&superblock[..100])),
            (None, None)
        );
    }

    /// With a verity root whose disk cannot be read, no partition is taken (a stick's `state`
    /// would have been); with no verity root, any is, as the installer's stick needs.
    #[test]
    fn labelled_refuses_every_disk_when_dm0_exists_with_no_slave_but_not_when_it_is_absent() {
        let (vda, sdb) = (Some(std::ffi::OsStr::new("vda")), Some(std::ffi::OsStr::new("sdb")));
        assert!(!on_ours(true, None, vda) && !on_ours(true, None, sdb) && !on_ours(true, None, None));
        assert!(on_ours(true, vda, vda) && !on_ours(true, vda, sdb) && !on_ours(true, vda, None));
        assert!(on_ours(false, None, vda) && on_ours(false, None, sdb));
    }

    /// /dev/shm, /run and /tmp are mounted noexec, nosuid and nodev, as /proc and /sys are.
    #[test]
    fn run_tmp_and_shm_are_mounted_noexec() {
        let all = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
        for at in ["/dev/shm", "/run", "/tmp"] {
            let (_, _, flags, _) = mounts().into_iter().find(|(_, there, _, _)| *there == at).unwrap();
            assert!(flags.contains(all), "{at}: {flags:?}");
        }
    }

    /// `booted` and `labelled` read the same slave of dm-0: the first by name, whatever order the
    /// directory lists them in, so the disk of the root is the one a partition label must be on.
    #[test]
    fn booted_and_labelled_read_the_same_slave_of_dm0() {
        let root = crate::scratch::Scratch::new("kith-init-slaves");
        let slaves = root.join("slaves");
        std::fs::create_dir_all(&slaves).unwrap();
        for (disk_name, part) in [("vdb", "vdb2"), ("vda", "vda3")] {
            let dir = root.join("devices").join(disk_name).join(part);
            std::fs::create_dir_all(&dir).unwrap();
            std::os::unix::fs::symlink(&dir, slaves.join(part)).unwrap();
        }
        let first = root_slave(&slaves).expect("a slave of dm-0");
        assert_eq!(first.file_name().and_then(|n| n.to_str()), Some("vda3"));
        assert_eq!(disk(&first).and_then(|d| d.into_string().ok()).as_deref(), Some("vda"));
    }

    #[test]
    fn init_reads_the_kernel_command_line() {
        let read = |line| options(line);
        assert_eq!(read("console=ttyS0 panic=-1"), (Options::default(), vec![]));
        let named = Options {
            hostname: Some("alpha".into()),
            ip: Some(([10, 0, 0, 5].into(), 24, Some([10, 0, 0, 1].into()))),
            dns: Some([9, 9, 9, 9].into()),
            ntp: Some("10.0.0.7:123".parse().unwrap()),
            slot: Some('b'),
            update: Some("sdb".into()),
            install: None,
            keep: false,
        };
        let line = "quiet kith.hostname=alpha kith.ip=10.0.0.5/24,10.0.0.1 kith.dns=9.9.9.9 kith.ntp=10.0.0.7 \
                    kith.slot=b kith.update=sdb";
        assert_eq!(read(line), (named, vec![]));
        // A time server with a port; and not a name (nothing resolves before the network is up).
        assert_eq!(
            read("kith.ntp=10.0.2.2:5123").0.ntp,
            Some("10.0.2.2:5123".parse().unwrap())
        );
        assert_eq!(
            read("kith.ntp=pool.ntp.org").1,
            vec!["kith.ntp=pool.ntp.org".to_string()]
        );
        assert_eq!(read("kith.ip=10.0.0.5/8").0.ip, Some(([10, 0, 0, 5].into(), 8, None)));
        assert_eq!(read("kith.slot=a kith.slot=b").0.slot, Some('a'));
        assert_eq!(
            (read("kith.grow=off").0.keep, read("kith.grow=on").1),
            (true, vec!["kith.grow=on".to_string()])
        );
        // Not a name, or not an option: said, and the machine starts all the same.
        let bad = ["kith.hostname=", "kith.hostname=Al_pha", "kith.nope=1", "kith.hostname"];
        for bad in bad
            .into_iter()
            .chain(["kith.ip=10.0.0.5", "kith.ip=10.0.0.5/33", "kith.ip=x/8", "kith.dns=x"])
            .chain([
                "kith.slot=c",
                "kith.update=../sda",
                "kith.update=",
                "kith.install=ftp://x",
            ])
        {
            assert_eq!(read(bad), (Options::default(), vec![bad.to_string()]), "{bad}");
        }
        // What follows ` -- ` is kithd's own arguments.
        assert_eq!(read("a=b -- --name kith.hostname=x"), (Options::default(), vec![]));
        // The installer: answers from whoever is there, or from a URL.
        assert_eq!(read("kith.slot=a kith.install").0.install, Some(String::new()));
        assert!(counted("quiet kith.slot=b") && !counted("kith.slot=a kith.install") && !counted("quiet"));
        assert_eq!(
            read("kith.install=http://10.0.2.2/a.yaml").0.install.as_deref(),
            Some("http://10.0.2.2/a.yaml")
        );
    }

    #[test]
    fn init_reads_the_node_config_the_installer_wrote() {
        // A name and addresses for the kernel's side, and kithd's arguments; to the first NUL.
        let text = "kith.hostname=alpha kith.ip=10.0.0.5/24 -- --listen 0.0.0.0:7443 --claim\0\0old --junk";
        let (kernel, args) = configured(text);
        assert_eq!(kernel, "kith.hostname=alpha kith.ip=10.0.0.5/24");
        assert_eq!(args, ["--listen", "0.0.0.0:7443", "--claim"]);
        assert_eq!(options(&kernel).0.hostname.as_deref(), Some("alpha"));
        // Which slot runs, what updates it and whether to install are not a config's to say.
        let (kernel, args) = configured("kith.slot=b kith.update=sdb kith.install kith.dns=9.9.9.9 quiet");
        assert_eq!((kernel.as_str(), args.len()), ("kith.dns=9.9.9.9", 0));
        // An empty partition, and one with arguments only.
        assert_eq!(configured("\0\0\0"), (String::new(), vec![]));
        assert_eq!(configured("-- --claim").1, ["--claim"]);
        // A name that ends in dashes is a name, not where the arguments start.
        let (kernel, args) = configured("kith.hostname=a-- -- --claim");
        assert_eq!(
            (kernel.as_str(), args),
            ("kith.hostname=a--", vec!["--claim".to_string()])
        );
        // The command line comes after the config, and is the last word.
        let both = format!("{} {}", configured(text).0, "kith.hostname=beta");
        assert_eq!(options(&both).0.hostname.as_deref(), Some("beta"));
    }

    #[test]
    fn init_takes_its_arguments_from_the_kernel() {
        let given = |words: &[&str]| arguments(words.iter().map(|word| word.to_string()));
        assert_eq!(given(&["/init"]), ["/init"]);
        assert_eq!(given(&["/init", "splash", "rhgb"]), ["/init"]);
        assert_eq!(
            given(&["/init", "splash", "--listen", "a", "b"]),
            ["/init", "--listen", "a", "b"]
        );
    }

    #[test]
    fn init_finds_the_state_partition() {
        let disk = "MAJOR=254\nMINOR=0\nDEVNAME=vda\nDEVTYPE=disk\n";
        let root = "MAJOR=254\nMINOR=2\nDEVNAME=vda2\nDEVTYPE=partition\nPARTN=2\nPARTNAME=root-a\n";
        let state = "MAJOR=259\nMINOR=6\nDEVNAME=nvme0n1p6\nDEVTYPE=partition\nPARTN=6\nPARTNAME=state\n";
        assert_eq!(partition(disk, "state"), None);
        assert_eq!(partition(root, "state"), None);
        assert_eq!(partition(state, "state"), Some("nvme0n1p6"));
    }

    #[test]
    fn init_names_the_machine_from_its_first_card() {
        assert_eq!(name_from(Some("52:54:00:AB:cd:01\n")), "kith-abcd01");
        assert_eq!(name_from(Some("00:00:00:00:00:00")), "kith");
        assert_eq!(name_from(Some("not one")), "kith");
        assert_eq!(name_from(None), "kith");
    }

    /// An `input_event` with the time left zero.
    fn event(kind: u16, code: u16, value: i32) -> Vec<u8> {
        let mut record = vec![0u8; 16];
        record.extend(kind.to_ne_bytes());
        record.extend(code.to_ne_bytes());
        record.extend(value.to_ne_bytes());
        record
    }

    #[test]
    fn power_button_press_is_told_from_other_events() {
        let (sync, key_a, press, release) = (event(0, 0, 0), event(1, 30, 1), event(1, 116, 1), event(1, 116, 0));
        let mut events = Events::default();
        assert!(!events.power_pressed(&[sync.clone(), key_a.clone(), release.clone()].concat()));
        // The code of the power button under another type is not a press, nor is a repeat.
        assert!(!events.power_pressed(&event(2, 116, 1)));
        assert!(!events.power_pressed(&event(1, 116, 2)));
        assert!(events.power_pressed(&[sync, key_a, press.clone(), release].concat()));
        // Split across reads: the press is heard when its last byte comes, and once.
        assert!(!events.power_pressed(&press[..10]));
        assert!(!events.power_pressed(&press[10..23]));
        assert!(events.power_pressed(&press[23..]));
        assert!(!events.power_pressed(&[]));
    }

    /// A firmware variable as the kernel's efivarfs holds one: four attribute bytes, then
    /// `text` as UTF-16LE with its NUL, as systemd-boot writes it.
    fn variable_bytes(text: &str) -> Vec<u8> {
        let mut bytes = vec![7, 0, 0, 0];
        for unit in text.encode_utf16().chain([0]) {
            bytes.extend(unit.to_le_bytes());
        }
        bytes
    }

    const FIRST: &str = "41414141-4141-4141-4141-414141414141";
    const SECOND: &str = "42424242-4242-4242-4242-424242424242";

    #[test]
    fn firmware_variable_names_the_boot_partition_as_its_text() {
        // Written in capitals, as the variable might be: read as the lower case a GPT writes.
        let bytes = variable_bytes("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7");
        assert_eq!(partuuid(&bytes), Ok("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7".into()));
        let guids = [FIRST.to_string(), SECOND.to_string()];
        assert_eq!(holds_boot_partition(&variable_bytes(SECOND), &guids), Ok(true));
        let other = variable_bytes("43434343-4343-4343-4343-434343434343");
        assert_eq!(holds_boot_partition(&other, &guids), Ok(false));
        // A disk with no partitions holds none of them.
        assert_eq!(holds_boot_partition(&variable_bytes(FIRST), &[]), Ok(false));
    }

    #[test]
    fn firmware_variable_text_is_checked_as_it_is_read() {
        let mut odd = variable_bytes(FIRST);
        odd.push(0);
        let mut surrogate = vec![7, 0, 0, 0];
        surrogate.extend([0x00, 0xD8]);
        surrogate.extend(variable_bytes(FIRST)[4..].iter().copied());
        let mut one_more = variable_bytes(FIRST);
        one_more.splice(one_more.len() - 2..one_more.len() - 2, [b'0', 0]);
        let refused = [
            ("nothing after the attributes", vec![7, 0, 0, 0]),
            ("less than the attributes", vec![7, 0]),
            ("an odd number of bytes", odd),
            ("a lone surrogate", surrogate),
            ("not a GUID", variable_bytes("hello")),
            ("a GUID too long", one_more),
            ("a NUL in the middle", variable_bytes(&format!("{FIRST}\0{FIRST}"))),
        ];
        for (what, bytes) in refused {
            assert!(holds_boot_partition(&bytes, &[FIRST.to_string()]).is_err(), "{what}");
        }
        assert!(partuuid(&[]).is_err());
    }

    #[test]
    fn an_absent_firmware_variable_is_none_and_a_huge_one_refused() {
        let dir = crate::scratch::Scratch::new("kith-efivars");
        let name = "LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
        assert_eq!(variable(&dir, name), Ok(None));
        std::fs::write(dir.join(name), variable_bytes(FIRST)).unwrap();
        assert_eq!(variable(&dir, name), Ok(Some(variable_bytes(FIRST))));
        std::fs::write(dir.join(name), vec![0; 1 << 20]).unwrap();
        assert!(variable(&dir, name).unwrap_err().contains("longer"));
    }
}
