//! The node's hardware, listed from `/sys` every half minute as `Device` resources (and
//! one `Seat`, `NODE-seat0`), kept in step with what is found: applied when it turns up,
//! deleted when it is gone. What this makes is labelled `kith.dev/discovered: "true"`, and
//! only that, and only of this node, is ever changed or deleted: a `Device` or `Seat`
//! someone wrote is left alone.
//
// ponytail: a rescan, not udev's uevents: a plugged device shows within 30 s. Uevents
// (netlink) when a claim has to follow a hot-plug at once. The reads are a few dozen small
// files on the daemon's one thread, like the mesh's netlink calls.

use crate::Shared;
use kith_api::{Metadata, Resource, store::Store};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const DISCOVERED: &str = "kith.dev/discovered";
/// On a Device or Seat kept while its hardware is gone (it was given namespaces): no claim gets it.
pub(crate) const ABSENT: &str = "kith.dev/absent";

/// Every label discovery writes. Adding a name here lets a worker set it.
pub(crate) const LABELS: [&str; 14] = [
    DISCOVERED,
    ABSENT,
    "kith.dev/node",
    "class",
    "vendor",
    "model",
    "pci",
    "driver",
    "vram",
    "dmem",
    "function",
    "identity",
    "serial",
    "bus",
];
const EVERY: Duration = Duration::from_secs(30);

/// Who an input device is, behind the event index the kernel gives the next one at once: 16 hex
/// of a hash of its name, where it is plugged (phys), its serial (uniq) and its ids.
fn identity(device: &Path) -> String {
    let parts =
        ["name", "phys", "uniq", "id/vendor", "id/product"].map(|part| read(&device.join(part)).unwrap_or_default());
    hashed(&parts.join("\0"))
}

/// Who the device of a kernel class directory's `device` link is, for a label that tells it from
/// another at the same kernel name (a `video0`, a card): its serial where it has one, which tells it
/// wherever it is plugged (unless a twin, another device in another place, says the same: then its place
/// is in it too, see [`same_identities`]); else its place on the bus, with the bus numbers a boot may give
/// differently taken out. Its ids go in either way. A USB device's ids and serial are its
/// parent's, its interface being the directory the link names.
fn identity_of(device: &Path) -> (String, String) {
    let parent = device.join("..");
    let serial = read(&device.join("serial")).or_else(|| read(&parent.join("serial")));
    let place = place_of(device);
    let parts = [
        if serial.is_some() { String::new() } else { place.clone() },
        serial.unwrap_or_default(),
        read(&device.join("vendor")).unwrap_or_default(),
        read(&device.join("device")).unwrap_or_default(),
        read(&parent.join("idVendor")).unwrap_or_default(),
        read(&parent.join("idProduct")).unwrap_or_default(),
    ];
    (hashed(&parts.join("\0")), place)
}

/// Two devices of one class that say the same serial and ids are told apart by their place, both of
/// them: with neither's place in its identity, a swap of the two at a boot would not be seen. Nodes of one
/// device (a camera's capture and metadata nodes, one `device` link) are one place, so they are not
/// twins: a device's identity changes only when another device in another place says the same.
///
/// Main counted the nodes instead, and put the place into the identity of every one of them. A device
/// that main stored so, with two nodes in one place, is the same device under the plain identity: the
/// identity main stored is returned by name, beside the scan (see [`scan_kept`]), so that a grant is not
/// lost by the rewrite. It is never a label (a label of that name would be an admin's, K-43 review).
fn same_identities(
    found: &mut [Found],
    places: &BTreeMap<(&str, String), String>,
) -> BTreeMap<(&'static str, String), String> {
    let mut kept = BTreeMap::new();
    let mut same: BTreeMap<(&str, String), BTreeSet<String>> = BTreeMap::new();
    let mut nodes: BTreeMap<(&str, String), usize> = BTreeMap::new();
    for (class, name, _, labels) in found.iter() {
        if let Some((_, identity)) = labels.iter().find(|(key, _)| *key == "identity") {
            let place = places
                .get(&(*class, name.clone()))
                .cloned()
                .unwrap_or_else(|| name.clone());
            same.entry((*class, identity.clone())).or_default().insert(place);
            *nodes.entry((*class, identity.clone())).or_default() += 1;
        }
    }
    for (class, name, _, labels) in found.iter_mut() {
        let Some(place) = places.get(&(*class, name.clone())).cloned() else {
            continue;
        };
        let Some((_, identity)) = labels.iter_mut().find(|(key, _)| *key == "identity") else {
            continue;
        };
        let key = (*class, identity.clone());
        let mut was = None;
        if same.get(&key).is_some_and(|places| places.len() > 1) {
            *identity = hashed(&format!("{identity}\0{place}"));
        } else if nodes.get(&key).is_some_and(|n| *n > 1) {
            was = Some(hashed(&format!("{identity}\0{place}")));
        }
        if let Some(was) = was {
            kept.insert((*class, name.clone()), was);
        }
    }
    kept
}

/// Where a device is on the bus: its real sysfs path, as [`bus_free`] makes it ("" where it has none).
fn place_of(device: &Path) -> String {
    std::fs::canonicalize(device)
        .map(|real| bus_free(&real))
        .unwrap_or_default()
}

/// A sysfs path with the USB bus numbers taken out, which a boot may give in another order. A root
/// hub's `usbN` becomes `usb-VERSION` (its USB version, `2.00` or `3.10`, which tells the two root
/// hubs of one controller apart; no bus number does). A device's `N-P` loses its bus `N` and keeps its
/// port `P`, with its interface (`:1.0`). The controller's PCI address and the ports stay.
fn bus_free(real: &Path) -> String {
    let mut walked = std::path::PathBuf::new();
    let mut parts = Vec::new();
    for part in real.components() {
        walked.push(part);
        let std::path::Component::Normal(name) = part else {
            continue;
        };
        let name = name.to_string_lossy();
        if name
            .strip_prefix("usb")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        {
            let version = read(&walked.join("version")).unwrap_or_default();
            parts.push(format!("usb-{version}"));
        } else {
            parts.push(match name.split_once('-') {
                Some((bus, rest)) if !bus.is_empty() && bus.bytes().all(|b| b.is_ascii_digit()) => rest.to_string(),
                _ => name.into_owned(),
            });
        }
    }
    parts.join("/")
}

/// 16 hex of `text`'s sha256: a label that tells two apart and says neither.
pub(crate) fn hashed(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text)[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The names in `dir`, sorted; none if it is not there.
fn names(dir: &Path) -> Vec<String> {
    let listed = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut names: Vec<String> = listed
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    kith_sort::all(&mut names);
    names
}

/// A file's text, trimmed; none if it is missing or empty.
fn read(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(text.trim().to_string()).filter(|text| !text.is_empty())
}

/// The region of the dmem cgroup controller that is the memory of the PCI device at `bus`, and
/// its bytes, as `dmem.capacity` lists it (`drm/0000:03:00.0/vram 2147483648`; NVIDIA's driver
/// writes the domain with 8 digits). The first, where a driver gives more.
fn dmem(sys: &Path, bus: &str) -> Option<(String, String)> {
    let at = |address: &str| {
        let (domain, rest) = address.split_once(':')?;
        Some((u32::from_str_radix(domain, 16).ok()?, rest.to_string()))
    };
    let want = at(bus)?;
    let capacity = std::fs::read_to_string(sys.join("fs/cgroup/dmem.capacity")).ok()?;
    capacity.lines().find_map(|line| {
        let (region, bytes) = line.split_once(' ')?;
        let address = region.split('/').nth(1)?;
        (at(address)? == want && bytes.trim().parse::<u64>().is_ok()).then(|| (region.into(), bytes.trim().into()))
    })
}

/// A PCI or USB id as the kernel writes it (`0x1002`) without the `0x`, lower case.
fn id(path: &Path) -> Option<String> {
    let text = read(path)?.to_ascii_lowercase();
    Some(text.strip_prefix("0x").unwrap_or(&text).to_string())
}

// The `# pci:` ids of os/features (build.rs writes the table from those lines).
include!(concat!(env!("OUT_DIR"), "/os_features.rs"));

/// The kith OS features whose `# pci:` ids a PCI device under `sys` (a `/sys`) has, by name and
/// sorted: what this node's hardware wants of them, for its status (`os.wants`). A feature with
/// no such line is never wanted by hardware: it is chosen by hand. A `vendor:*` id matches a
/// display card (PCI class 03) of that vendor, not its audio function or any card whose class
/// sysfs does not say, and only one that no feature names by its exact id (a Pascal card
/// is `gpu-nvidia-pascal`'s, which `10de:*` of `all` is not for). `all` is wanted alone:
/// build.sh refuses it with `gpu-amd-phoenix` or `gpu-nvidia-pascal` (the same driver, as
/// modules and built in) and its modules cover those cards.
pub fn wants(sys: &Path) -> Vec<&'static str> {
    let pci = sys.join("bus/pci/devices");
    let mut cards = BTreeSet::new();
    let mut displays = BTreeSet::new();
    for name in names(&pci) {
        let dir = pci.join(name);
        let (Some(vendor), Some(device)) = (id(&dir.join("vendor")), id(&dir.join("device"))) else {
            continue;
        };
        if id(&dir.join("class")).is_some_and(|class| class.starts_with("03")) {
            displays.insert((vendor.clone(), device.clone()));
        }
        cards.insert((vendor, device));
    }
    // A display card that a feature names by its exact id is that feature's, not a wildcard's.
    let named = |vendor: &str, device: &str| {
        OS_FEATURES
            .iter()
            .any(|(_, ids)| ids.iter().any(|(v, d)| (*v, *d) == (vendor, device)))
    };
    let mut wanted: Vec<&'static str> = OS_FEATURES
        .iter()
        .filter(|(_, ids)| {
            ids.iter().any(|(vendor, device)| match *device {
                "*" => displays.iter().any(|(v, d)| v == vendor && !named(v, d)),
                _ => cards.contains(&(vendor.to_string(), device.to_string())),
            })
        })
        .map(|(name, _)| *name)
        .collect();
    if wanted.contains(&"all") {
        // (The features `all` conflicts with, as its feature file's `# conflicts:` line names them.)
        let conflicts = OS_CONFLICTS
            .iter()
            .find(|(name, _)| *name == "all")
            .map_or(&[][..], |(_, others)| *others);
        wanted.retain(|name| !conflicts.contains(name));
    }
    wanted
}

/// `text` as a label value: letters, digits, `.`, `_` and `-`; anything else is `_`; 63 at most.
fn label(text: &str) -> String {
    let safe = |c: char| {
        if c.is_ascii_alphanumeric() || "._-".contains(c) {
            c
        } else {
            '_'
        }
    };
    text.trim().chars().take(63).map(safe).collect()
}

/// The digits after `prefix` in `name` (`card0` and `card`: `0`), if that is all there is.
fn number<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = name.strip_prefix(prefix)?;
    (!rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())).then_some(rest)
}

/// One piece of hardware found: its class, the kernel's name for it, its device node and its labels.
type Found = (&'static str, String, Option<String>, Vec<(&'static str, String)>);

/// Whether a name is a PCI address as the kernel writes it: `0000:01:00.0`.
fn is_pci_address(name: &str) -> bool {
    name.len() == 12
        && name.char_indices().all(|(i, c)| match i {
            4 | 7 => c == ':',
            10 => c == '.',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Whether `name` is one step to a card on the PCI bus, as `/sys` names it: [`is_pci_address`], or one whose
/// domain has more digits (`10000:01:00.0`, behind a controller of its own).
pub fn is_pci_place(name: &str) -> bool {
    let (domain, rest) = name.split_once(':').unwrap_or_default();
    (4..=8).contains(&domain.len())
        && domain.bytes().all(|b| b.is_ascii_hexdigit())
        && is_pci_address(&format!("0000:{rest}"))
}

/// The minor NVIDIA's driver gives its card at `address` on the PCI bus, as it says in `proc`.
pub fn minor(proc: &Path, address: &str) -> Option<u32> {
    let said = read(&proc.join("driver/nvidia/gpus").join(address).join("information"))?;
    let minor = |line: &str| line.strip_prefix("Device Minor:")?.trim().parse::<u32>().ok();
    said.lines().find_map(minor)
}

/// [`minor`] of this node: a serving part's `/proc` has processes alone, and its root part is asked.
fn node_minor(address: &str) -> Option<u32> {
    static LAST: std::sync::Mutex<BTreeMap<String, u32>> = std::sync::Mutex::new(BTreeMap::new());
    if !crate::split::serving() {
        return minor(Path::new("/proc"), address);
    }
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    match crate::root_part::more::nvidia(address) {
        Ok(Some(minor)) => drop(last.insert(address.into(), minor)),
        Ok(None) => drop(last.remove(address)),
        // (Not asked of the driver, so nothing new is known: a container's card is not taken for it.)
        Err(e) => eprintln!("kithd: the NVIDIA card at {address}: {e}"),
    }
    last.get(address).copied()
}

/// What NVIDIA's driver has in `dev` for its card at `address` on the PCI bus: the card's
/// own node (`nvidiaN`, N being the minor the driver gives it, by `minor`), and the nodes all
/// its cards share. Only those that are there: the driver makes none itself (its
/// `nvidia-modprobe` does, or udev).
fn nvidia(minor: Minor, dev: &Path, address: &str) -> (Option<String>, Vec<String>) {
    let minor = minor(address);
    let there = |name: String| dev.join(&name).exists().then(|| format!("/dev/{name}"));
    let own = minor.and_then(|minor| there(format!("nvidia{minor}")));
    let shared = ["nvidiactl", "nvidia-uvm", "nvidia-uvm-tools", "nvidia-modeset"];
    (
        own,
        shared.into_iter().filter_map(|name| there(name.to_string())).collect(),
    )
}

/// What `sys` (a `/sys`) says the machine has, as the `Device`s and `Seat` of `node`, sorted by name.
pub fn scan(sys: &Path, node: &str) -> Vec<Resource> {
    scan_kept(sys, node).0
}

/// [`scan`], with the identity main stored each Device with, by its name, where this build's differs
/// (see [`same_identities`]): what [`changes_kept`] reads, and nothing a listing stores.
pub(crate) fn scan_kept(sys: &Path, node: &str) -> (Vec<Resource>, BTreeMap<String, String>) {
    scan_kept_in(sys, &node_minor, Path::new("/dev"), node)
}

/// [`scan`], with the `/proc` and `/dev` in which a driver keeps what `/sys` does not say (the tests').
#[cfg(test)]
fn scan_in(sys: &Path, proc: &Path, dev: &Path, node: &str) -> Vec<Resource> {
    scan_kept_in(sys, &|address| minor(proc, address), dev, node).0
}

/// Who says the minor of NVIDIA's card at an address.
type Minor<'a> = &'a dyn Fn(&str) -> Option<u32>;

fn scan_kept_in(sys: &Path, minor: Minor, dev: &Path, node: &str) -> (Vec<Resource>, BTreeMap<String, String>) {
    let mut found: Vec<Found> = Vec::new();
    // The further nodes that come with a Device, by its class and the kernel's name for it;
    // and NVIDIA's cards that are DRM cards, by their place on the PCI bus.
    let mut also: BTreeMap<(&str, String), Vec<String>> = BTreeMap::new();
    let mut drawing: Vec<String> = Vec::new();
    // Where each device with an identity from its sysfs directory is (for [`same_identities`]).
    let mut places: BTreeMap<(&str, String), String> = BTreeMap::new();
    let drm = sys.join("class/drm");
    for name in names(&drm) {
        let dir = drm.join(&name);
        let card = name.strip_prefix("card").unwrap_or("");
        if number(&name, "card").is_some() {
            let device = dir.join("device");
            let (identity, place) = identity_of(&device);
            places.insert(("gpu", name.clone()), place);
            let mut labels = vec![("identity", identity)];
            labels.extend(id(&device.join("vendor")).map(|vendor| ("vendor", vendor)));
            labels.extend(id(&device.join("device")).map(|model| ("model", model)));
            let driver = std::fs::read_link(device.join("driver")).ok();
            let driver = driver.and_then(|link| Some(label(link.file_name()?.to_str()?)));
            let place = std::fs::canonicalize(&device).ok();
            let place = place.and_then(|real| Some(real.file_name()?.to_str()?.to_string()));
            labels.extend(place.clone().filter(|bus| is_pci_address(bus)).map(|bus| ("pci", bus)));
            let region = place.as_deref().and_then(|bus| dmem(sys, bus));
            if let Some(place) = place.filter(|_| driver.as_deref() == Some("nvidia")) {
                let (own, mut nodes) = nvidia(minor, dev, &place);
                nodes.extend(own);
                also.insert(("gpu", name.clone()), nodes);
                drawing.push(place);
            }
            labels.extend(driver.map(|driver| ("driver", driver)));
            let vram = read(&device.join("mem_info_vram_total")).filter(|bytes| bytes.parse::<u64>().is_ok());
            let vram = vram.or(region.as_ref().map(|(_, bytes)| bytes.clone()));
            labels.extend(vram.map(|bytes| ("vram", bytes)));
            labels.extend(region.map(|(region, _)| ("dmem", region)));
            found.push(("gpu", name.clone(), Some(format!("/dev/dri/{name}")), labels));
        } else if card.split_once('-').is_some_and(|(n, _)| number(n, "").is_some())
            && read(&dir.join("status")).as_deref() == Some("connected")
        {
            found.push(("display", name, None, Vec::new()));
        }
    }
    for name in names(&sys.join("class/input")) {
        if number(&name, "event").is_some() {
            let device = sys.join("class/input").join(&name).join("device");
            let model = read(&device.join("name"));
            let mut labels: Vec<_> = model.map(|model| ("model", label(&model))).into_iter().collect();
            labels.push(("identity", identity(&device)));
            found.push(("input", name.clone(), Some(format!("/dev/input/{name}")), labels));
        }
    }
    for name in names(&sys.join("class/sound")) {
        if let Some(n) = number(&name, "card") {
            let model = read(&sys.join("class/sound").join(&name).join("id"));
            let mut labels: Vec<(&str, String)> = model.map(|model| ("model", label(&model))).into_iter().collect();
            let (identity, place) = identity_of(&sys.join("class/sound").join(&name).join("device"));
            places.insert(("audio", name.clone()), place);
            labels.push(("identity", identity));
            // Its playback PCM nodes come with it (the control node alone plays nothing): the
            // card's own, `pcmC{n}D{d}p`, not card 10's for card 1, and not a capture `…c`.
            let pcm = format!("pcmC{n}D");
            let nodes = names(&sys.join("class/sound"))
                .into_iter()
                .filter(|other| {
                    let device = other.strip_prefix(&pcm).and_then(|rest| rest.strip_suffix('p'));
                    device.is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                })
                .map(|other| format!("/dev/snd/{other}"))
                .collect();
            also.insert(("audio", name.clone()), nodes);
            found.push(("audio", name.clone(), Some(format!("/dev/snd/controlC{n}")), labels));
        }
    }
    for name in names(&sys.join("class/video4linux")) {
        if number(&name, "video").is_some() {
            let (identity, place) = identity_of(&sys.join("class/video4linux").join(&name).join("device"));
            places.insert(("camera", name.clone()), place);
            found.push((
                "camera",
                name.clone(),
                Some(format!("/dev/{name}")),
                vec![("identity", identity)],
            ));
        }
    }
    let usb = sys.join("bus/usb/devices");
    for name in names(&usb) {
        let dir = usb.join(&name);
        let number = |file: &str| read(&dir.join(file))?.parse::<u32>().ok();
        // (Hubs are the machine's wiring, not something to hand to a workload.)
        let (Some(vendor), Some(bus), Some(device)) = (id(&dir.join("idVendor")), number("busnum"), number("devnum"))
        else {
            continue;
        };
        if read(&dir.join("bDeviceClass")).as_deref() == Some("09") {
            continue;
        }
        let mut labels = vec![("vendor", vendor)];
        labels.extend(id(&dir.join("idProduct")).map(|model| ("model", model)));
        // What the stick says of itself (its ids, its serial) any stick can say: where it is
        // plugged (`bus`, the port's path) it cannot. The serial, hashed, tells two apart.
        labels.extend(read(&dir.join("serial")).map(|serial| ("serial", hashed(&serial))));
        labels.push(("bus", name.clone()));
        found.push(("usb", name, Some(format!("/dev/bus/usb/{bus:03}/{device:03}")), labels));
    }
    // PCI devices set aside for virtual machines (bound to `vfio-pci`): they have no device
    // node; their path is their place on the bus, which a `vms` unit passes through.
    let pci = sys.join("bus/pci/devices");
    for name in names(&pci) {
        let dir = pci.join(&name);
        let driver = std::fs::read_link(dir.join("driver")).ok();
        let driver = driver
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str());
        let kind = read(&dir.join("class")).unwrap_or_default();
        // A card on NVIDIA's driver that is no DRM card (the driver loaded to compute, not
        // to draw): a GPU all the same, its node the driver's own.
        if driver == Some("nvidia") && kind.starts_with("0x03") && !drawing.contains(&name) {
            let (identity, place) = identity_of(&dir);
            places.insert(("gpu", name.clone()), place);
            let mut labels = vec![
                ("driver", "nvidia".to_string()),
                ("pci", name.clone()),
                ("identity", identity),
            ];
            labels.extend(id(&dir.join("vendor")).map(|vendor| ("vendor", vendor)));
            labels.extend(id(&dir.join("device")).map(|model| ("model", model)));
            let (own, nodes) = nvidia(minor, dev, &name);
            also.insert(("gpu", name.clone()), nodes);
            found.push(("gpu", name, own, labels));
            continue;
        }
        if driver != Some("vfio-pci") {
            continue;
        }
        // (Its class is `pci`, never `gpu`: a selector for a GPU to draw with must not come
        // to a card that only a machine can use. What it is, is in its `function` label.)
        let function = match kind.get(2..6) {
            Some(display) if display.starts_with("03") => "gpu",
            Some(sound) if sound.starts_with("04") => "audio",
            Some("0c03") => "usb",
            _ => "other",
        };
        let (identity, place) = identity_of(&dir);
        places.insert(("pci", name.clone()), place);
        let mut labels = vec![
            ("driver", "vfio-pci".to_string()),
            ("function", function.to_string()),
            ("pci", name.clone()),
            ("identity", identity),
        ];
        labels.extend(id(&dir.join("vendor")).map(|vendor| ("vendor", vendor)));
        labels.extend(id(&dir.join("device")).map(|model| ("model", model)));
        found.push(("pci", name.clone(), Some(format!("{}/{name}", crate::vm::PCI)), labels));
    }
    let was_by_class_and_name = same_identities(&mut found, &places);
    let mut kept = BTreeMap::new();
    let made = |kind: &str, name: String, labels: BTreeMap<String, String>, spec: Value| Resource {
        api_version: kith_api::API_VERSION.into(),
        kind: kind.into(),
        metadata: Metadata {
            name,
            namespace: None,
            labels,
            annotations: BTreeMap::new(),
            revision: None,
        },
        spec,
        status: None,
    };
    let mut devices: BTreeMap<String, Resource> = BTreeMap::new();
    for (class, name, path, labels) in found {
        let was = was_by_class_and_name.get(&(class, name.clone())).cloned();
        // A name of resources' kind: lower case, `a-z0-9.-`, 63 at most, ending in a letter or digit.
        let dns: String = name
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' { c } else { '-' })
            .collect();
        let full = format!("{node}-{class}-{dns}");
        let full = full.get(..63).unwrap_or(&full).trim_end_matches(['-', '.']).to_string();
        let mut labels: BTreeMap<String, String> =
            crate::resource_index(labels.into_iter().map(|(k, v)| (k.into(), v)));
        labels.insert("kith.dev/node".into(), node.into());
        labels.insert("class".into(), class.into());
        labels.insert(DISCOVERED.into(), "true".into());
        debug_assert!(labels.keys().all(|label| LABELS.contains(&label.as_str())));
        let mut spec = json!({ "node": node, "class": class });
        if let Some(path) = path {
            spec["path"] = path.into();
        }
        if let Some(nodes) = also.remove(&(class, name)).filter(|nodes| !nodes.is_empty()) {
            spec["nodes"] = nodes.into();
        }
        // (Two that come to one name, a node name nearly 63 long: the first keeps it.)
        if !devices.contains_key(&full) {
            if let Some(was) = was {
                kept.insert(full.clone(), was);
            }
            devices.insert(full.clone(), made("Device", full, labels, spec));
        }
    }
    let seated: Vec<&String> = devices
        .iter()
        .filter(|(_, device)| {
            ["gpu", "display", "input", "audio"].contains(&device.spec["class"].as_str().unwrap_or(""))
        })
        .map(|(name, _)| name)
        .collect();
    let seat = (!seated.is_empty()).then(|| {
        let labels = [("kith.dev/node", node), (DISCOVERED, "true")];
        let labels = labels
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        made(
            "Seat",
            // (Cut like the Devices' names: a node's name may be 63 long by itself.)
            format!("{}-seat0", stem(node)),
            labels,
            json!({ "node": node, "devices": seated }),
        )
    });
    (devices.into_values().chain(seat).collect(), kept)
}

/// The names of the store's Devices that are what `found` (this node's own look at its
/// hardware, [`scan`]) says they are: the same class, path and further nodes. A node whose
/// policy names the classes of Device it hands out goes by these alone: the store says what
/// class a Device is, and whoever writes the store could call the node's disk a GPU.
pub fn as_found(store: &Store, found: &[Resource]) -> BTreeSet<String> {
    let same =
        |new: &&Resource| new.kind == "Device" && store.get(&new.key()).is_some_and(|live| live.spec == new.spec);
    found.iter().filter(same).map(|new| new.metadata.name.clone()).collect()
}

/// What a long node name is cut to where its discovered names start (57 of a name's 63).
fn stem(node: &str) -> &str {
    node.get(..57).unwrap_or(node).trim_end_matches(['-', '.'])
}

/// Whose a discovered name is: of the cluster's Nodes whose name and a dash start `name` (or,
/// for a node name of 57 or more, whose cut stem does), those that account for the most of it.
/// So `w-b-gpu-card0` is node `w-b`'s and not node `w`'s, and two long names with one stem both
/// have what starts with it. None where no Node's name starts it.
pub(crate) fn whose<'a>(store: &'a Store, name: &str) -> Vec<&'a str> {
    whose_of(&nodes(store), name)
}

/// The names of the cluster's Nodes.
fn nodes(store: &Store) -> Vec<&str> {
    let nodes = store.list(Some("Node"));
    nodes.map(|node| node.metadata.name.as_str()).collect()
}

/// How much of the discovered name `name` node `node`'s name accounts for; 0 where it does not
/// start it. (A node name of 62 or 63 leaves no room: its Devices' names are its own name.)
fn starts(name: &str, node: &str) -> usize {
    match name.strip_prefix(node) {
        Some(rest) if rest.starts_with('-') || (rest.is_empty() && node.len() >= 62) => node.len() + 1,
        _ if node.len() >= 57 && name.starts_with(stem(node)) => stem(node).len(),
        _ => 0,
    }
}

/// [`whose`], of the Nodes named `nodes`.
fn whose_of<'a>(nodes: &[&'a str], name: &str) -> Vec<&'a str> {
    let most = nodes.iter().map(|node| starts(name, node)).max().unwrap_or(0);
    let has = |node: &&'a str| (most > 0 && starts(name, node) == most).then_some(*node);
    nodes.iter().filter_map(has).collect()
}

/// What a node that joined as `joining` would take from a node that has it: a discovered Device
/// or Seat whose name would then be the new node's alone ([`whose`]), and the node it is of.
/// A join under such a name is refused: whoever holds a join token chooses the node's name, and
/// would choose whose hardware a claim by that name comes to.
pub(crate) fn taken_by(store: &Store, joining: &str) -> Option<(String, String)> {
    let nodes = nodes(store);
    let live = store.list(Some("Device")).chain(store.list(Some("Seat")));
    // (Of a node that is there: what a node that is gone left is taken away by itself.)
    let of = |live: &Resource| live.spec["node"].as_str().unwrap_or_default().to_string();
    live.filter(|live| discovered(live) && of(live) != joining && nodes.contains(&of(live).as_str()))
        .find(|live| {
            let name = &live.metadata.name;
            let most = nodes.iter().map(|node| starts(name, node)).max().unwrap_or(0);
            starts(name, joining) > most
        })
        .map(|live| (live.key(), live.spec["node"].as_str().unwrap_or_default().to_string()))
}

/// Is `resource` one a node's discovery made?
fn discovered(resource: &Resource) -> bool {
    resource
        .metadata
        .labels
        .get(DISCOVERED)
        .is_some_and(|made| made == "true")
}

/// Is `resource` one this node's discovery made?
fn ours(resource: &Resource, node: &str) -> bool {
    discovered(resource) && resource.spec["node"] == node
}

/// The session chooses its socket names. A hardware scan cannot infer them.
pub(crate) const SEAT_SOCKETS: [&str; 2] = ["wayland", "pipewire"];

/// Labels a scan must leave unchanged, including the namespace grant. The
/// ordered map lets the worker check compare both sets without allocating.
pub(crate) fn admin_labels(resource: &Resource) -> impl Iterator<Item = (&String, &String)> {
    resource
        .metadata
        .labels
        .iter()
        .filter(|(key, _)| !LABELS.contains(&key.as_str()))
}

/// A name this node cannot list and its owner. None means a hand-written resource.
type Held = (String, Option<String>);

/// What to do to the store to make this node's discovered `Device`s and `Seat` what was `found`:
/// what to apply (new or changed), the keys to delete (gone), and what of its own it does not
/// list because another node has the name: the name is that node's ([`whose`]), or that node's
/// discovery made one under it.
/// [`changes_kept`] for a scan that kept no identities (the tests' scans).
#[cfg(test)]
fn changes(store: &Store, node: &str, found: &[Resource]) -> (Vec<Resource>, Vec<String>, Vec<Held>) {
    changes_kept(store, node, found, &BTreeMap::new())
}

/// What this node's listing changes, given what its scan found and the identity each Device kept by name
/// (see [`scan_kept`]): a Device stored under the identity main gave it is the same device.
fn changes_kept(
    store: &Store,
    node: &str,
    found: &[Resource],
    kept: &BTreeMap<String, String>,
) -> (Vec<Resource>, Vec<String>, Vec<Held>) {
    let (mut apply, mut held, mut changed) = (Vec::new(), Vec::new(), Vec::new());
    let nodes = nodes(store);
    for new in found {
        let was = kept.get(&new.metadata.name).map(String::as_str);
        let theirs = whose_of(&nodes, &new.metadata.name);
        if !theirs.is_empty() && !theirs.contains(&node) {
            held.push((new.key(), Some(theirs.join(", "))));
            continue;
        }
        match store.get(&new.key()) {
            None => apply.push(new.clone()),
            // A labelled Device keeps its restriction when another device is behind its name: it is
            // listed again for kith-system alone (`relabelled_to_system`, the one write a worker may
            // make of it), until an admin gives it to a namespace. Unlabelled, it is deleted below.
            Some(live)
                if ours(live, node)
                    && identity_changed(live, new)
                    && !stored_as(live, was)
                    && live.metadata.labels.contains_key(crate::claims::NAMESPACES) =>
            {
                eprintln!(
                    "kithd: devices: {}: another device is behind this name now: it stays for kith-system alone until an admin labels it again",
                    new.key()
                );
                let mut wanted = new.clone();
                for (key, value) in admin_labels(live).filter(|(key, _)| key.as_str() != crate::claims::NAMESPACES) {
                    wanted.metadata.labels.insert(key.clone(), value.clone());
                }
                wanted
                    .metadata
                    .labels
                    .insert(crate::claims::NAMESPACES.into(), crate::volumes::SYSTEM.into());
                apply.push(wanted);
            }
            // Another device behind the same name (an input's event index, given to the next one
            // at once): deleted this pass, its grant and holder with it, and listed as new at the next.
            Some(live) if ours(live, node) && identity_changed(live, new) && !stored_as(live, was) => {
                eprintln!(
                    "kithd: devices: {}: another device is behind this name now: it is taken from its holder and listed again at the next pass",
                    new.key()
                );
                changed.push(new.key());
            }
            Some(live) if ours(live, node) => {
                let mut wanted = new.clone();
                for (key, value) in admin_labels(live) {
                    wanted.metadata.labels.insert(key.clone(), value.clone());
                }
                if live.kind == "Seat" {
                    for field in SEAT_SOCKETS {
                        if let Some(name) = live.spec.get(field) {
                            wanted.spec[field] = name.clone();
                        }
                    }
                }
                if live.metadata.labels != wanted.metadata.labels || live.spec != wanted.spec {
                    apply.push(wanted);
                }
            }
            Some(live) if discovered(live) => {
                held.push((
                    new.key(),
                    Some(live.spec["node"].as_str().unwrap_or_default().to_string()),
                ));
            }
            Some(_) => held.push((new.key(), None)),
        }
    }
    let live = store.list(Some("Device")).chain(store.list(Some("Seat")));
    // Gone from this machine. And, by a control node (a worker leaves those to one: another
    // node's Device is not its to delete): of a node the cluster has no more, or under a name
    // that is another node's (made before that node joined), so that node gets its name.
    let worker = crate::access::is_worker(store, node);
    let left = |live: &Resource| {
        let of = live.spec["node"].as_str().unwrap_or_default();
        let misnamed = || {
            let theirs = whose_of(&nodes, &live.metadata.name);
            !theirs.is_empty() && !theirs.contains(&of)
        };
        let no_more = of != node && !nodes.contains(&of);
        discovered(live) && !worker && (no_more || misnamed())
    };
    // (A Device or Seat an admin gave namespaces is kept while its hardware is gone, so the label
    // is there when it is found again: only a node that is gone or misnamed takes it away.)
    let labelled = |live: &Resource| live.metadata.labels.contains_key(crate::claims::NAMESPACES);
    let missing = |live: &Resource| ours(live, node) && !found.iter().any(|new| new.key() == live.key());
    let mut gone = Vec::new();
    for live in live {
        if missing(live) && !labelled(live) || left(live) {
            gone.push(live.key());
        } else if missing(live) && !live.metadata.labels.contains_key(ABSENT) {
            // (Kept, it is marked absent: a claim would give its holder a /dev path not there.)
            let mut marked = live.clone();
            marked.metadata.labels.insert(ABSENT.into(), "true".into());
            apply.push(marked);
        }
    }
    gone.extend(changed);
    // (What this pass takes away holds nothing: the name is listed at the next.)
    held.retain(|(key, _)| !gone.contains(key));
    (apply, gone, held)
}

/// Whether `new`, written over `live` by a worker, is the one relabel discovery makes of a labelled
/// Device whose identity changed: the grant moves to exactly `kith-system`, the identity or serial is
/// the one that changed, and every other admin label is as it was. Nothing else: the node, the name
/// and the rest are `worker::apply`'s to hold to their own rules (which this is an exception to).
pub(crate) fn relabelled_to_system(live: &Resource, new: &Resource) -> bool {
    let others = |resource: &Resource| -> BTreeMap<String, String> {
        admin_labels(resource)
            .filter(|(key, _)| key.as_str() != crate::claims::NAMESPACES)
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    };
    live.kind == "Device"
        && new.kind == "Device"
        && identity_changed(live, new)
        && new.metadata.labels.get(crate::claims::NAMESPACES).map(String::as_str) == Some(crate::volumes::SYSTEM)
        && others(live) == others(new)
}

/// Whether `live` said who it is (an input's or a camera's identity, a stick's serial) and `new` says
/// another, or nothing: a stick that keeps its serial to itself is not the one that told it. A
/// Device stored before it had the label says nothing, so it is not taken for a change.
fn identity_changed(live: &Resource, new: &Resource) -> bool {
    ["identity", "serial"].iter().any(|label| {
        let was = live.metadata.labels.get(*label);
        was.is_some() && was != new.metadata.labels.get(*label)
    })
}

/// Whether `live` is the Device that a scan says main stored as `was` (its identity with the place, see
/// [`same_identities`]): the same device as the plain identity names, so only its label is rewritten.
fn stored_as(live: &Resource, was: Option<&str>) -> bool {
    was.is_some_and(|was| live.metadata.labels.get("identity").map(String::as_str) == Some(was))
}

/// Whether a pass of discovery's writes stops at the failure `e`. A refusal (`Invalid`: of that batch or
/// key, as a control node answers it, and a worker's view says it too) is about that change, and the rest
/// go on; any other failure is the leader's, and each of the rest would wait out its own.
fn stops_the_pass(e: &kith_api::store::Error) -> bool {
    !matches!(e, kith_api::store::Error::Invalid(_))
}

/// What to say of the names held: each once, and again only when what is held changes.
fn held_lines(said: &mut Vec<Held>, held: Vec<Held>) -> Vec<String> {
    if *said == held {
        return Vec::new();
    }
    let line = |(key, node): &Held| {
        let Some(node) = node else {
            return format!("kithd: devices: this node's {key} is not listed: a hand-written resource has that name");
        };
        format!(
            "kithd: devices: this node's {key} is not listed: node {node} has that name (give one of the \
             two nodes another name; or, if {node} should not have it, delete that {key})"
        )
    };
    let lines = held.iter().filter(|entry| !said.contains(entry)).map(line).collect();
    *said = held;
    lines
}

/// Keep the store's `Device`s and `Seat` of this node as `/sys` says, until stopped.
/// `dmem`: whether this node's containers' cgroups have the dmem controller. Where they have not,
/// no Device of its says it has a region: a share on it is no ceiling here.
pub async fn run(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>, dmem: bool) {
    // (Alone, in agent mode, a node has no name to put on them.)
    let Some(cluster) = &shared.cluster else { return };
    let (sys, me) = (Path::new("/sys"), cluster.me.name.as_str());
    if !sys.join("class").is_dir() {
        return eprintln!("kithd: devices: no /sys/class here: no hardware is listed");
    }
    // The first look soon after start, the rest every half minute.
    let mut wait = Duration::from_secs(5);
    let mut said = Vec::new();
    loop {
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = stopping.changed() => break,
        }
        wait = EVERY;
        let (mut found, kept) = scan_kept(sys, me);
        if !dmem {
            found
                .iter_mut()
                .for_each(|device| drop(device.metadata.labels.remove("dmem")));
        }
        let (resources, relabels, gone, held) = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let (resources, gone, held) = changes_kept(&state.store, me, &found, &kept);
            // A relabel to kith-system goes in an Apply of its own: a worker's check refuses a batch
            // whole when one of its resources is refused, and the rest of this node's would wait with it.
            let (relabels, resources): (Vec<Resource>, Vec<Resource>) = resources.into_iter().partition(|new| {
                state
                    .store
                    .get(&new.key())
                    .is_some_and(|live| relabelled_to_system(live, new))
            });
            (resources, relabels, gone, held)
        };
        drop(found);
        for line in held_lines(&mut said, held) {
            eprintln!("{line}");
        }
        let batches: Vec<Vec<Resource>> = relabels
            .into_iter()
            .map(|one| vec![one])
            .chain(std::iter::once(resources).filter(|rest| !rest.is_empty()))
            .collect();
        write_pass(batches, gone, |command| shared.submit_node(command)).await;
    }
}

/// One pass of discovery's writes to the store: each batch of listings in order, then each key's delete. A
/// refusal (`Invalid`) is about that batch or key, and the rest go on. Any other failure is the leader's, and
/// the pass stops there: the rest would each wait out their own failure, and the next pass tries them. `submit`
/// sends one command to the store.
async fn write_pass<Fut>(
    batches: Vec<Vec<Resource>>,
    gone: Vec<String>,
    mut submit: impl FnMut(kith_store::Command) -> Fut,
) where
    Fut: std::future::Future<Output = Result<kith_store::Done, kith_api::store::Error>>,
{
    for resources in batches {
        let at = kith_api::store::now();
        if let Err(e) = submit(kith_store::Command::Apply { resources, at }).await {
            eprintln!("kithd: devices: listing this node's hardware: {e}");
            if stops_the_pass(&e) {
                return;
            }
        }
    }
    for key in gone {
        if let Err(e) = submit(kith_store::Command::Delete { key: key.clone() }).await {
            eprintln!("kithd: devices: taking {key} away: {e}");
            if stops_the_pass(&e) {
                return;
            }
            continue;
        }
        // (So that one that went can be traced: the hardware is gone, its node is, or the
        // name is another node's.)
        eprintln!("kithd: devices: {key} is no longer listed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory for a made-up `/sys` (never the real one).
    fn tree(name: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::new(&format!("kith-devices-{name}"))
    }

    /// The fake `/sys` is the guard's: dropping it removes the directory from TMPDIR.
    #[test]
    fn scratch_guard_tree_is_removed_with_the_test() {
        let dir = tree("guard");
        let path = dir.to_path_buf();
        assert!(path.is_dir());
        drop(dir);
        assert!(!path.exists(), "{path:?} was left behind");
    }

    fn put(root: &Path, file: &str, text: &str) {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// The `# pci:` ids of os/features as build.rs wrote them: gpu-amd-phoenix's four, and
    /// nothing for a feature with no such line.
    #[test]
    fn os_wants_table_has_every_feature_pci_ids() {
        let gpu = OS_FEATURES
            .iter()
            .find(|(name, _)| *name == "gpu-amd-phoenix")
            .expect("gpu-amd-phoenix is in the table");
        assert_eq!(
            gpu.1.to_vec(),
            vec![("1002", "15bf"), ("1002", "15c8"), ("1002", "1900"), ("1002", "1901")]
        );
        let all = OS_FEATURES
            .iter()
            .find(|(name, _)| *name == "all")
            .expect("all is in the table");
        assert_eq!(all.1.to_vec(), vec![("10de", "*")]);
        // Pascal's display functions (a GTX 1060 6GB, a GTX 1050 Ti, a GT 1030), not its audio's.
        let pascal = OS_FEATURES
            .iter()
            .find(|(name, _)| *name == "gpu-nvidia-pascal")
            .expect("gpu-nvidia-pascal is in the table");
        for id in ["1c03", "1c82", "1d01", "1b06", "1b80"] {
            assert!(pascal.1.contains(&("10de", id)), "{id}");
        }
        for id in ["10ef", "10f0", "10f1", "0fb8", "0fb9", "1e04"] {
            assert!(!pascal.1.contains(&("10de", id)), "{id}");
        }
        assert!(OS_FEATURES.iter().all(|(_, ids)| !ids.is_empty()));
    }

    /// `all` declares its conflicts in its feature file (`# conflicts:`), which build.rs puts in
    /// OS_CONFLICTS: the two GPU features that share its driver, and no other feature's.
    #[test]
    fn os_conflicts_table_has_the_conflicts_all_declares() {
        let all = OS_CONFLICTS
            .iter()
            .find(|(name, _)| *name == "all")
            .expect("all declares conflicts");
        assert_eq!(all.1.to_vec(), vec!["gpu-amd-phoenix", "gpu-nvidia-pascal"]);
        assert_eq!(OS_CONFLICTS.len(), 1, "{OS_CONFLICTS:?}");
    }

    /// A made-up PCI bus under `root`, with a card for each (vendor, device) as sysfs shows it.
    fn cards(root: &Path, cards: &[(&str, &str)]) {
        for (n, (vendor, device)) in cards.iter().enumerate() {
            let dir = format!("bus/pci/devices/0000:0{n}:00.0");
            put(root, &format!("{dir}/vendor"), &format!("{vendor}\n"));
            put(root, &format!("{dir}/device"), &format!("{device}\n"));
        }
    }

    #[test]
    fn os_wants_names_the_feature_of_each_card_it_matches_once() {
        let root = tree("os-wants-match");
        cards(
            &root,
            &[("0x1002", "0x15bf"), ("0x1002", "0x1900"), ("0x8086", "0x1234")],
        );
        assert_eq!(wants(&root), ["gpu-amd-phoenix"]);
    }

    #[test]
    fn os_wants_is_empty_with_no_card_it_matches_or_no_bus() {
        let root = tree("os-wants-none");
        assert!(wants(&root).is_empty());
        cards(&root, &[("0x8086", "0x1234"), ("0x1002", "0x73bf")]);
        assert!(wants(&root).is_empty());
    }

    /// One PCI function under `root` with its PCI class as sysfs writes it (`0x030000`).
    fn function(root: &Path, address: &str, vendor: &str, device: &str, class: &str) {
        let dir = format!("bus/pci/devices/{address}");
        put(root, &format!("{dir}/vendor"), &format!("{vendor}\n"));
        put(root, &format!("{dir}/device"), &format!("{device}\n"));
        put(root, &format!("{dir}/class"), &format!("{class}\n"));
    }

    #[test]
    fn os_wants_all_for_an_nvidia_display_card_no_feature_names() {
        // A Turing card (an RTX 2080 Ti, VGA, 0x1e04) and a 3D controller (0x0302), both class 03.
        let root = tree("os-wants-nvidia");
        function(&root, "0000:01:00.0", "0x10de", "0x1e04", "0x030000");
        assert_eq!(wants(&root), ["all"]);
        let root = tree("os-wants-nvidia-3d");
        function(&root, "0000:01:00.0", "0x10de", "0x20b0", "0x030200");
        assert_eq!(wants(&root), ["all"]);
    }

    /// A Pascal card (a GTX 1060, 0x1c03) is named by gpu-nvidia-pascal's own ids: it wants that
    /// feature and not `all`, whose `10de:*` is for the cards no feature names.
    #[test]
    fn os_wants_gpu_nvidia_pascal_for_a_pascal_card_and_not_all() {
        let root = tree("os-wants-pascal");
        function(&root, "0000:01:00.0", "0x10de", "0x1c03", "0x030000");
        function(&root, "0000:01:00.1", "0x10de", "0x10f1", "0x040300");
        assert_eq!(wants(&root), ["gpu-nvidia-pascal"]);
        // With an AMD Phoenix card as well: both features, not `all`.
        function(&root, "0000:05:00.0", "0x1002", "0x15bf", "0x030000");
        assert_eq!(wants(&root), ["gpu-amd-phoenix", "gpu-nvidia-pascal"]);
        // With a Turing card too, `all` alone: its modules cover the Pascal card (build.sh refuses
        // all with gpu-nvidia-pascal, one driver as modules and built in).
        let root = tree("os-wants-pascal-turing");
        function(&root, "0000:01:00.0", "0x10de", "0x1c03", "0x030000");
        function(&root, "0000:02:00.0", "0x10de", "0x1e04", "0x030000");
        assert_eq!(wants(&root), ["all"]);
    }

    #[test]
    fn os_wants_not_all_for_an_nvidia_audio_function_alone_or_no_nvidia() {
        let root = tree("os-wants-nvidia-audio");
        function(&root, "0000:01:00.1", "0x10de", "0x10f1", "0x040300");
        assert!(wants(&root).is_empty());
        // A class that cannot be read does not make a wildcard match.
        let root = tree("os-wants-nvidia-noclass");
        cards(&root, &[("0x10de", "0x1e04")]);
        assert!(wants(&root).is_empty());
        // Another vendor's display card.
        let root = tree("os-wants-intel-display");
        function(&root, "0000:00:02.0", "0x8086", "0x1912", "0x030000");
        assert!(wants(&root).is_empty());
    }

    #[test]
    fn os_wants_all_alone_for_a_node_with_amd_phoenix_and_nvidia() {
        // build.sh refuses all with gpu-amd-phoenix (one driver, modules and built in): all
        // has the AMD driver as modules, so it alone covers both cards.
        let root = tree("os-wants-both");
        function(&root, "0000:01:00.0", "0x10de", "0x1e04", "0x030000");
        function(&root, "0000:05:00.0", "0x1002", "0x15bf", "0x030000");
        assert_eq!(wants(&root), ["all"]);
    }

    fn laptop(root: &Path) {
        put(root, "class/drm/card0/device/vendor", "0x1002\n");
        put(root, "class/drm/card0/device/device", "0x73BF\n");
        put(root, "class/drm/card0/device/mem_info_vram_total", "17163091968\n");
        std::fs::create_dir_all(root.join("class/drm/card0/device")).unwrap();
        std::os::unix::fs::symlink(
            "../../../bus/pci/drivers/amdgpu",
            root.join("class/drm/card0/device/driver"),
        )
        .unwrap();
        put(root, "class/drm/card0-HDMI-A-1/status", "connected\n");
        put(root, "class/drm/card0-DP-1/status", "disconnected\n");
        put(root, "class/drm/renderD128/dev", "226:128\n");
        put(root, "class/input/event3/device/name", "AT Translated Set 2 keyboard\n");
        put(root, "class/input/mouse0/device/name", "not an event\n");
        put(root, "class/sound/card0/id", "PCH\n");
        put(root, "class/sound/controlC0/dev", "116:2\n");
        put(root, "class/video4linux/video0/name", "Integrated Camera\n");
        for (name, class, bus, device) in [("1-2", "00", "1", "4"), ("usb1", "09", "1", "1")] {
            let dir = format!("bus/usb/devices/{name}");
            put(root, &format!("{dir}/idVendor"), "046d\n");
            put(root, &format!("{dir}/idProduct"), "c52b\n");
            put(root, &format!("{dir}/bDeviceClass"), &format!("{class}\n"));
            put(root, &format!("{dir}/busnum"), &format!("{bus}\n"));
            put(root, &format!("{dir}/devnum"), &format!("{device}\n"));
        }
        put(root, "bus/usb/devices/1-2:1.0/bInterfaceClass", "03\n");
    }

    fn get<'a>(found: &'a [Resource], name: &str) -> &'a Resource {
        found
            .iter()
            .find(|r| r.metadata.name == name)
            .unwrap_or_else(|| panic!("no {name}"))
    }

    /// A sound card's Device lists its own playback PCM nodes (`pcmC{n}D{d}p`): not another
    /// card's whose number starts the same (card 1 and card 10), not a capture node (`…c`).
    #[test]
    fn an_audio_card_lists_its_own_playback_pcm_nodes() {
        let root = tree("audio-pcm");
        for (card, id) in [(0, "PCH"), (1, "HDMI"), (10, "USB")] {
            put(&root, &format!("class/sound/card{card}/id"), &format!("{id}\n"));
            put(&root, &format!("class/sound/controlC{card}/dev"), "116:2\n");
        }
        for pcm in [
            "pcmC0D0p",
            "pcmC0D0c",
            "pcmC0D3p",
            "pcmC1D3p",
            "pcmC1D7p",
            "pcmC1D7c",
            "pcmC10D0p",
            "pcmC10D1p",
            "pcmC10D0c",
        ] {
            put(&root, &format!("class/sound/{pcm}/dev"), "116:16\n");
        }
        let found = scan(&root, "n1");
        let nodes = |name: &str| get(&found, name).spec["nodes"].clone();
        assert_eq!(
            nodes("n1-audio-card0"),
            json!(["/dev/snd/pcmC0D0p", "/dev/snd/pcmC0D3p"])
        );
        assert_eq!(
            nodes("n1-audio-card1"),
            json!(["/dev/snd/pcmC1D3p", "/dev/snd/pcmC1D7p"])
        );
        assert_eq!(
            nodes("n1-audio-card10"),
            json!(["/dev/snd/pcmC10D0p", "/dev/snd/pcmC10D1p"])
        );
        assert_eq!(get(&found, "n1-audio-card1").spec["path"], "/dev/snd/controlC1");
        // A card with no PCM (no sound to play) lists none.
        let root = tree("audio-no-pcm");
        put(&root, "class/sound/card0/id", "PCH\n");
        assert!(get(&scan(&root, "n1"), "n1-audio-card0").spec.get("nodes").is_none());
    }

    #[test]
    fn a_made_up_sys_gives_its_devices_and_seat0() {
        let root = tree("laptop");
        laptop(&root);
        let found = scan(&root, "n1");
        let names: Vec<&str> = found.iter().map(|r| r.metadata.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "n1-audio-card0",
                "n1-camera-video0",
                "n1-display-card0-hdmi-a-1",
                "n1-gpu-card0",
                "n1-input-event3",
                "n1-usb-1-2",
                "n1-seat0"
            ]
        );
        let gpu = get(&found, "n1-gpu-card0");
        assert_eq!(gpu.kind, "Device");
        assert_eq!(
            gpu.spec,
            json!({ "node": "n1", "class": "gpu", "path": "/dev/dri/card0" })
        );
        // (Its identity is a hash of its place and ids: there, and not compared here.)
        let mut labels = gpu.metadata.labels.clone();
        assert!(labels.remove("identity").is_some_and(|id| id.len() == 16));
        let want = [
            ("vendor", "1002"),
            ("model", "73bf"),
            ("driver", "amdgpu"),
            ("vram", "17163091968"),
            ("kith.dev/node", "n1"),
            ("class", "gpu"),
            ("kith.dev/discovered", "true"),
        ];
        assert_eq!(
            labels,
            want.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
        );
        assert_eq!(
            get(&found, "n1-display-card0-hdmi-a-1").spec,
            json!({ "node": "n1", "class": "display" })
        );
        let key = get(&found, "n1-input-event3");
        assert_eq!(key.spec["path"], "/dev/input/event3");
        assert_eq!(key.metadata.labels["model"], "AT_Translated_Set_2_keyboard");
        assert_eq!(get(&found, "n1-audio-card0").spec["path"], "/dev/snd/controlC0");
        assert_eq!(get(&found, "n1-audio-card0").metadata.labels["model"], "PCH");
        assert_eq!(get(&found, "n1-camera-video0").spec["path"], "/dev/video0");
        let usb = get(&found, "n1-usb-1-2");
        assert_eq!(usb.spec["path"], "/dev/bus/usb/001/004");
        assert_eq!(
            (&usb.metadata.labels["vendor"], &usb.metadata.labels["model"]),
            (&"046d".to_string(), &"c52b".to_string())
        );
        let seat = get(&found, "n1-seat0");
        assert_eq!(seat.kind, "Seat");
        let devices = [
            "n1-audio-card0",
            "n1-display-card0-hdmi-a-1",
            "n1-gpu-card0",
            "n1-input-event3",
        ];
        assert_eq!(seat.spec, json!({ "node": "n1", "devices": devices }));
        assert_eq!(seat.metadata.labels["kith.dev/discovered"], "true");
        // What it makes, the store takes.
        let mut store = Store::default();
        for resource in found {
            store.apply(resource).unwrap();
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A card on NVIDIA's driver brings the driver's own nodes with it: those every card
    /// shares and its own, by the minor the driver says, and only those that are there.
    /// With no DRM card (the driver loaded to compute, not to draw) it is found on the PCI bus.
    #[test]
    fn an_nvidia_card_lists_the_drivers_nodes_with_it() {
        let root = tree("nvidia");
        let (sys, proc, dev) = (root.join("sys"), root.join("proc"), root.join("dev"));
        for (address, minor) in [("0000:01:00.0", 1), ("0000:02:00.0", 0), ("0000:03:00.0", 2)] {
            let dir = format!("bus/pci/devices/{address}");
            put(&sys, &format!("{dir}/vendor"), "0x10de\n");
            put(&sys, &format!("{dir}/device"), "0x2684\n");
            put(&sys, &format!("{dir}/class"), "0x030000\n");
            std::os::unix::fs::symlink("../../drivers/nvidia", sys.join(&dir).join("driver")).unwrap();
            let said = format!("Model: \t\t NVIDIA GeForce\nIRQ:   \t\t 130\nDevice Minor: \t {minor}\n");
            put(&proc, &format!("driver/nvidia/gpus/{address}/information"), &said);
        }
        // (A card behind a volume management device is in a domain of five digits.)
        put(
            &proc,
            "driver/nvidia/gpus/10000:01:00.0/information",
            "Device Minor: 5\n",
        );
        assert_eq!(minor(&proc, "10000:01:00.0"), Some(5));
        assert!(is_pci_place("10000:01:00.0") && is_pci_place("0000:01:00.0"));
        for no in [
            "..",
            "",
            "10000:01:00.0/..",
            "000:01:00.0",
            "123456789:01:00.0",
            "0000:01:00",
        ] {
            assert!(!is_pci_place(no), "{no}");
        }
        // The first draws (nvidia-drm made it a card); the others do not.
        std::fs::create_dir_all(sys.join("class/drm/card1")).unwrap();
        let card = sys.join("class/drm/card1/device");
        std::os::unix::fs::symlink("../../../bus/pci/devices/0000:01:00.0", card).unwrap();
        // (No nvidia-uvm-tools, and no node for the third card.)
        for node in ["nvidiactl", "nvidia-uvm", "nvidia-modeset", "nvidia0", "nvidia1"] {
            put(&dev, node, "");
        }
        let found = scan_in(&sys, &proc, &dev, "n1");
        let shared = ["/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-modeset"];
        let card = get(&found, "n1-gpu-card1");
        assert_eq!(card.spec["path"], "/dev/dri/card1");
        assert_eq!(
            card.spec["nodes"],
            json!([shared[0], shared[1], shared[2], "/dev/nvidia1"])
        );
        assert_eq!(card.metadata.labels["driver"], "nvidia");
        let compute = get(&found, "n1-gpu-0000-02-00.0");
        assert_eq!(compute.spec["path"], "/dev/nvidia0");
        assert_eq!(compute.spec["nodes"], json!(shared));
        assert_eq!(compute.metadata.labels["vendor"], "10de");
        // A card whose own node is not there is listed, and has nothing of its own to give.
        let bare = get(&found, "n1-gpu-0000-03-00.0");
        assert_eq!(bare.spec, json!({ "node": "n1", "class": "gpu", "nodes": shared }));
        // The card that draws is one Device, not two.
        assert_eq!(found.iter().filter(|r| r.spec["class"] == "gpu").count(), 3);
        // What it makes, the store takes.
        let mut store = Store::default();
        for resource in found {
            store.apply(resource).unwrap();
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A serving part's `/proc` has processes alone: a card has its node by the number the root part says.
    #[test]
    fn an_nvidia_card_has_its_node_where_proc_says_nothing_of_the_driver() {
        let root = tree("nvidia-split");
        let (proc, dev) = (root.join("proc"), root.join("dev"));
        put(&dev, "nvidia0", "");
        std::fs::create_dir_all(proc.join("1")).unwrap();
        assert_eq!(minor(&proc, "0000:01:00.0"), None);
        let said = nvidia(
            &|address| (address == "0000:01:00.0").then_some(0),
            &dev,
            "0000:01:00.0",
        );
        assert_eq!(said.0.as_deref(), Some("/dev/nvidia0"));
    }

    /// A PCI device bound to vfio-pci is a Device a vm unit can be given: named for its place
    /// on the bus, which is its path; no part of the seat. One with any other driver is not.
    #[test]
    fn a_pci_device_set_aside_for_vm_units_is_a_device_and_not_of_the_seat() {
        let root = tree("vfio");
        laptop(&root);
        for (address, class, driver) in [
            ("0000:01:00.0", "0x030000", "vfio-pci"),
            ("0000:01:00.1", "0x040300", "vfio-pci"),
            ("0000:02:00.0", "0x020000", "e1000e"),
        ] {
            let dir = format!("bus/pci/devices/{address}");
            put(&root, &format!("{dir}/class"), &format!("{class}\n"));
            put(&root, &format!("{dir}/vendor"), "0x10de\n");
            put(&root, &format!("{dir}/device"), "0x2684\n");
            std::fs::create_dir_all(root.join("bus/pci/drivers").join(driver)).unwrap();
            let link = root.join(&dir).join("driver");
            std::os::unix::fs::symlink(root.join("bus/pci/drivers").join(driver), link).unwrap();
        }
        let found = scan(&root, "n1");
        let gpu = get(&found, "n1-pci-0000-01-00.0");
        // (A PCI device has an identity like a card's, so a swap at its address is another one.)
        assert!(gpu.metadata.labels.get("identity").is_some_and(|id| id.len() == 16));
        assert_eq!(
            gpu.spec,
            json!({ "node": "n1", "class": "pci", "path": "/sys/bus/pci/devices/0000:01:00.0" })
        );
        assert_eq!(gpu.metadata.labels["driver"], "vfio-pci");
        assert_eq!(
            (
                gpu.metadata.labels["class"].as_str(),
                gpu.metadata.labels["function"].as_str()
            ),
            ("pci", "gpu")
        );
        assert_eq!(
            (
                gpu.metadata.labels["vendor"].as_str(),
                gpu.metadata.labels["model"].as_str()
            ),
            ("10de", "2684")
        );
        assert_eq!(get(&found, "n1-pci-0000-01-00.1").metadata.labels["function"], "audio");
        assert!(!found.iter().any(|device| device.metadata.name.contains("0000-02")));
        let seat = get(&found, "n1-seat0");
        let seated = seat.spec["devices"].as_array().unwrap();
        assert!(
            !seated.iter().any(|name| name.as_str().unwrap().contains("-pci-")),
            "{seated:?}"
        );
        // And it is what a vm unit is given.
        let path = std::path::PathBuf::from(gpu.spec["path"].as_str().unwrap());
        assert_eq!(crate::vm::pci(&[path]), ["0000:01:00.0"]);
    }

    /// A Device of a card or a PCI device carries its PCI address as the `pci` label, whichever
    /// driver has it: that is how a `vm` unit's card is found again, and what `kith switch` names.
    #[test]
    fn a_device_carries_its_pci_address_as_a_label_under_either_driver() {
        let root = tree("pci-label");
        for (address, driver) in [
            ("0000:04:00.0", "amdgpu"),
            ("0000:01:00.0", "nvidia"),
            ("0000:03:00.0", "nvidia"),
            ("0000:02:00.0", "vfio-pci"),
        ] {
            let dir = format!("bus/pci/devices/{address}");
            put(&root, &format!("{dir}/class"), "0x030000\n");
            put(&root, &format!("{dir}/vendor"), "0x10de\n");
            put(&root, &format!("{dir}/device"), "0x2684\n");
            std::os::unix::fs::symlink(format!("../../drivers/{driver}"), root.join(&dir).join("driver")).unwrap();
        }
        // Two of them draw: their DRM cards point at the PCI device.
        for (card, address) in [("card0", "0000:04:00.0"), ("card1", "0000:01:00.0")] {
            std::fs::create_dir_all(root.join("class/drm").join(card)).unwrap();
            let link = root.join("class/drm").join(card).join("device");
            std::os::unix::fs::symlink(format!("../../../bus/pci/devices/{address}"), link).unwrap();
        }
        let found = scan_in(&root, &root.join("proc"), &root.join("dev"), "n1");
        assert_eq!(get(&found, "n1-gpu-card0").metadata.labels["pci"], "0000:04:00.0");
        assert_eq!(get(&found, "n1-gpu-card1").metadata.labels["pci"], "0000:01:00.0");
        assert_eq!(
            get(&found, "n1-gpu-0000-03-00.0").metadata.labels["pci"],
            "0000:03:00.0"
        );
        assert_eq!(
            get(&found, "n1-pci-0000-02-00.0").metadata.labels["pci"],
            "0000:02:00.0"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A card whose driver gives the dmem cgroup a region of its memory carries the region as
    /// the `dmem` label (by its PCI address: NVIDIA's writes the domain with 8 digits), and the
    /// region's size as its `vram` where the driver says no other.
    #[test]
    fn a_card_with_a_dmem_region_names_it() {
        let root = tree("dmem");
        for (card, address) in [
            ("card0", "0000:04:00.0"),
            ("card1", "0000:01:00.0"),
            ("card2", "0000:05:00.0"),
        ] {
            put(&root, &format!("bus/pci/devices/{address}/vendor"), "0x10de\n");
            std::fs::create_dir_all(root.join("class/drm").join(card)).unwrap();
            let link = root.join("class/drm").join(card).join("device");
            std::os::unix::fs::symlink(format!("../../../bus/pci/devices/{address}"), link).unwrap();
        }
        put(
            &root,
            "bus/pci/devices/0000:04:00.0/mem_info_vram_total",
            "4294967296\n",
        );
        put(
            &root,
            "fs/cgroup/dmem.capacity",
            "drm/0000:04:00.0/vram 2147483648\nnvidia/00000000:01:00.0/vidmem 17094934528\n",
        );
        let found = scan_in(&root, &root.join("proc"), &root.join("dev"), "n1");
        let label = |name: &str, label: &str| get(&found, name).metadata.labels.get(label).cloned();
        assert_eq!(label("n1-gpu-card0", "dmem").as_deref(), Some("drm/0000:04:00.0/vram"));
        assert_eq!(label("n1-gpu-card0", "vram").as_deref(), Some("4294967296"));
        assert_eq!(
            label("n1-gpu-card1", "dmem").as_deref(),
            Some("nvidia/00000000:01:00.0/vidmem")
        );
        assert_eq!(label("n1-gpu-card1", "vram").as_deref(), Some("17094934528"));
        assert_eq!(
            (label("n1-gpu-card2", "dmem"), label("n1-gpu-card2", "vram")),
            (None, None)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn no_hardware_is_no_devices_and_no_seat() {
        let root = tree("empty");
        assert!(scan(&root, "n1").is_empty());
        put(&root, "bus/usb/devices/usb1/bDeviceClass", "09\n");
        put(&root, "class/drm/renderD128/dev", "226:128\n");
        assert!(scan(&root, "n1").is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_long_node_name_still_makes_valid_names() {
        let root = tree("long");
        put(&root, "class/video4linux/video0/name", "x\n");
        put(&root, "class/input/event3/device/name", "k\n");
        let found = scan(&root, &"n".repeat(58));
        assert_eq!(found.len(), 3, "a camera, a keyboard and the seat");
        let mut store = Store::default();
        for resource in found {
            store.apply(resource).unwrap();
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    fn written(source: &str) -> Resource {
        Resource::from_source(source).unwrap().remove(0).unwrap()
    }

    /// A node that names the classes of Device it hands out goes by its own look at its
    /// hardware: a Device the store calls something else, or one only the store has, is not one.
    #[test]
    fn a_device_is_as_found_only_while_the_store_says_what_the_node_found() {
        let root = tree("forged");
        laptop(&root);
        let found = scan(&root, "n1");
        let mut store = Store::default();
        for resource in &found {
            store.apply(resource.clone()).unwrap();
        }
        let devices = found.iter().filter(|r| r.kind == "Device").count();
        assert!(
            devices > 0 && as_found(&store, &found).len() == devices,
            "every Device, and no Seat"
        );
        // Whoever writes the store calls the node's keyboard a GPU, and adds a disk as one.
        let mut forged = found.iter().find(|r| r.spec["class"] == "input").unwrap().clone();
        forged.spec["class"] = "gpu".into();
        store.apply(forged.clone()).unwrap();
        store
            .apply(written(
                "apiVersion: kith.dev/v1\nkind: Device\nmetadata: { name: n1-gpu-disk }\nspec: { node: n1, class: gpu, path: /dev/sda }",
            ))
            .unwrap();
        let named = as_found(&store, &found);
        assert_eq!(named.len(), devices - 1);
        assert!(!named.contains(&forged.metadata.name) && !named.contains("n1-gpu-disk"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn seat_sockets_survive_discovery_and_device_changes() {
        let root = tree("sockets");
        laptop(&root);
        let mut found = scan(&root, "n1");
        let mut store = Store::default();
        for mut resource in found.clone() {
            if resource.kind == "Seat" {
                resource.spec["wayland"] = serde_json::json!("wayland-5");
                resource.spec["pipewire"] = serde_json::json!("pw_1");
            }
            store.apply(resource).unwrap();
        }
        assert!(changes(&store, "n1", &found).0.is_empty());
        let seat = found.iter_mut().find(|r| r.kind == "Seat").unwrap();
        seat.spec["devices"] = serde_json::json!([]);
        let (updates, _, _) = changes(&store, "n1", &found);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].spec["wayland"], "wayland-5");
        assert_eq!(updates[0].spec["pipewire"], "pw_1");
        assert_eq!(updates[0].spec["devices"], serde_json::json!([]));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn what_is_gone_is_deleted_and_what_someone_wrote_is_kept() {
        let root = tree("diff");
        laptop(&root);
        let found = scan(&root, "n1");
        let mut store = Store::default();
        for resource in &found {
            store.apply(resource.clone()).unwrap();
        }
        // Nothing changed: nothing to do.
        assert_eq!(changes(&store, "n1", &found), (vec![], vec![], vec![]));
        // Another node's discovered one, one written by hand (with a name discovery would use, too).
        // (While the cluster has no Node n2 it is taken away; with one, it is n2's to keep.)
        let theirs = scan(&root, "n2");
        store.apply(theirs[0].clone()).unwrap();
        assert_eq!(changes(&store, "n1", &found).1, [theirs[0].key()]);
        // (Not by a worker: another node's Device is not its to delete.)
        let mut as_worker = store.clone();
        let worker = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: n1 }\nspec: { trust: worker }";
        as_worker.apply(written(worker)).unwrap();
        assert_eq!(changes(&as_worker, "n1", &found), (vec![], vec![], vec![]));
        store
            .apply(written(
                "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: n2 }\nspec: {}",
            ))
            .unwrap();
        assert_eq!(changes(&store, "n1", &found), (vec![], vec![], vec![]));
        let hand = "apiVersion: kith.dev/v1\nkind: Device\nmetadata: { name: HAND }\nspec: { node: n1, class: gpu }";
        store.apply(written(&hand.replace("HAND", "n1-gpu-card7"))).unwrap();
        store.apply(written(&hand.replace("HAND", "n1-camera-video0"))).unwrap();
        store
            .apply(written(
                &hand
                    .replace("HAND", "n1-seat1")
                    .replace("Device", "Seat")
                    .replace(", class: gpu", ""),
            ))
            .unwrap();
        // The camera and the GPU's driver are gone, the keyboard is another.
        let mut now = found.clone();
        now.retain(|r| r.metadata.name != "n1-camera-video0" && r.metadata.name != "n1-usb-1-2");
        let gpu = now.iter_mut().find(|r| r.metadata.name == "n1-gpu-card0").unwrap();
        gpu.metadata.labels.insert("driver".into(), "radeon".into());
        let (apply, delete, _) = changes(&store, "n1", &now);
        let applied: Vec<&str> = apply.iter().map(|r| r.metadata.name.as_str()).collect();
        // (The hand-written n1-camera-video0 is not ours: not deleted, and not found either.)
        assert_eq!(applied, ["n1-gpu-card0"]);
        assert_eq!(delete, ["Device/n1-usb-1-2"]);
        // A hand-written one under a name discovery would make is not overwritten.
        let (apply, _, _) = changes(&store, "n1", &found);
        assert!(apply.iter().all(|r| r.metadata.name != "n1-camera-video0"));
        // A machine without hardware loses all its own, and only its own.
        let (_, delete, _) = changes(&store, "n1", &[]);
        assert_eq!(delete.len(), found.len() - 1, "all but the camera someone wrote over");
        assert!(!delete.contains(&"Device/n1-gpu-card7".to_string()));
        assert!(!delete.contains(&"Seat/n1-seat1".to_string()));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn node(name: &str, trust: &str) -> Resource {
        let node = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: NAME }\nspec: { trust: TRUST }";
        written(&node.replace("NAME", name).replace("TRUST", trust))
    }

    #[test]
    fn longest_name_has_a_discovered_name() {
        let mut store = Store::default();
        let (long_a, long_b) = (format!("{}aaa", "n".repeat(57)), format!("{}bbb", "n".repeat(57)));
        for name in ["w", "w-b", "w-b-x", &long_a, &long_b] {
            store.apply(node(name, "worker")).unwrap();
        }
        assert_eq!(whose(&store, "w-gpu-card0"), ["w"]);
        assert_eq!(whose(&store, "w-b-gpu-card0"), ["w-b"]);
        assert_eq!(whose(&store, "w-b-seat0"), ["w-b"]);
        assert_eq!(whose(&store, "w-b-x-seat0"), ["w-b-x"]);
        assert_eq!(whose(&store, &format!("{}-seat0", "n".repeat(57))), [&long_a, &long_b]);
        assert_eq!(whose(&store, &format!("{long_a}-gp")), [&long_a]);
        // (Not a name that only begins like a node's: `wb-…` is not `w`'s.)
        assert!(whose(&store, "wb-gpu-card0").is_empty() && whose(&store, "x-gpu-card0").is_empty());
        // A node name of 63 is its Devices' name whole: its own, not a shorter node's that starts it.
        let short = "z".repeat(58);
        let full = format!("{short}-abcd");
        for name in [&short, &full] {
            store.apply(node(name, "worker")).unwrap();
        }
        assert_eq!(whose(&store, &full), [&full]);
        assert_eq!(whose(&store, &format!("{short}-gpu")), [&short]);
    }

    /// A node is not let in under a name that would take a discovered Device's name from the
    /// node that has it; its own from before (it joins again) and a tie are no hindrance.
    #[test]
    fn longest_name_is_not_taken_by_a_node_that_joins() {
        let root = tree("join");
        laptop(&root);
        let mut store = Store::default();
        store.apply(node("w", "worker")).unwrap();
        let found = scan(&root, "w");
        for resource in &found {
            store.apply(resource.clone()).unwrap();
        }
        let gpu = found.iter().find(|r| r.metadata.name.starts_with("w-gpu-")).unwrap();
        assert_eq!(taken_by(&store, "w-gpu"), Some((gpu.key(), "w".to_string())));
        assert_eq!(taken_by(&store, "w-b"), None);
        assert_eq!(taken_by(&store, "x"), None);
        // A long name's Devices (named by its cut stem) are not taken by a name that is the stem
        // and more, which ties; the stem itself as a name would take them.
        let long = format!("{}-abcd", "z".repeat(58));
        store.apply(node(&long, "worker")).unwrap();
        for resource in scan(&root, &long) {
            store.apply(resource).unwrap();
        }
        assert_eq!(taken_by(&store, &format!("{}-abce", "z".repeat(58))), None);
        assert!(taken_by(&store, &"z".repeat(57)).is_some_and(|(_, of)| of == long));
        // (Its own, left from before it was deleted: it joins again.)
        store.delete("Node/w").unwrap();
        assert_eq!(taken_by(&store, "w"), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A name of this node's that another node's discovery made a Device under is not listed, and
    /// said once: again only when what is held changes. A hand-written resource keeps its name too.
    #[test]
    fn held_names_are_reported_once_without_replacing_a_persons_device() {
        let root = tree("held");
        laptop(&root);
        let found = scan(&root, "n1");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        store.apply(node("n", "worker")).unwrap();
        let mut theirs = found[0].clone();
        theirs.spec["node"] = "n".into();
        theirs.metadata.labels.insert("kith.dev/node".into(), "n".into());
        store.apply(theirs.clone()).unwrap();
        let hand = "apiVersion: kith.dev/v1\nkind: Device\nmetadata: { name: HAND }\nspec: { node: n, class: gpu }";
        store
            .apply(written(&hand.replace("HAND", &found[1].metadata.name)))
            .unwrap();
        let (apply, gone, held) = changes(&store, "n1", &found);
        assert_eq!(held, [(found[0].key(), Some("n".to_string())), (found[1].key(), None)]);
        assert_eq!(apply.len(), found.len() - 2, "neither is written over");
        assert!(gone.is_empty(), "a worker takes nothing of another node's away");
        let mut said = Vec::new();
        let lines = held_lines(&mut said, held.clone());
        assert!(
            lines.len() == 2
                && lines[0].contains(&found[0].key())
                && lines[0].contains("node n ")
                && lines[1].contains("hand-written"),
            "{lines:?}"
        );
        assert!(held_lines(&mut said, held).is_empty(), "said once");
        assert_eq!(
            held_lines(&mut said, Vec::new()),
            Vec::<String>::new(),
            "and nothing when it is free again"
        );
        // A name that is another node's (this node is named as that one and a class): not listed.
        store.apply(node("n1-gpu", "worker")).unwrap();
        let (apply, _, held) = changes(&store, "n1", &found);
        let gpu = found.iter().find(|r| r.metadata.name.starts_with("n1-gpu-")).unwrap();
        assert!(held.contains(&(gpu.key(), Some("n1-gpu".to_string()))), "{held:?}");
        assert!(apply.iter().all(|r| r.key() != gpu.key()));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A discovered Device under a name that is another node's, made before that node joined, is
    /// taken away by a control node's pass (not by a worker's), so that node gets its name.
    #[test]
    fn taken_back_is_a_name_made_before_its_node_joined() {
        let root = tree("back");
        laptop(&root);
        let mut store = Store::default();
        store.apply(node("c", "control")).unwrap();
        store.apply(node("w", "worker")).unwrap();
        // `w` made what `w-b`'s discovery would, while there was no `w-b`.
        let mut early = scan(&root, "w-b").remove(0);
        early.spec["node"] = "w".into();
        early.metadata.labels.insert("kith.dev/node".into(), "w".into());
        store.apply(early.clone()).unwrap();
        assert!(
            changes(&store, "c", &[]).1.is_empty(),
            "w's, while no node has a longer name"
        );
        store.apply(node("w-b", "worker")).unwrap();
        assert_eq!(changes(&store, "c", &[]).1, [early.key()]);
        assert!(changes(&store, "w-b", &[]).1.is_empty(), "not by a worker");
        // Once it is gone, the node that joined lists its own under the name.
        let mut after = store.clone();
        after.delete(&early.key()).unwrap();
        let found = scan(&root, "w-b");
        let (apply, _, held) = changes(&after, "w-b", &found);
        assert!(apply.iter().any(|r| r.key() == early.key()) && held.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_pass_keeps_labels_it_does_not_own() {
        let root = tree("extra-labels");
        laptop(&root);
        let found = scan(&root, "n1");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        for fresh in &found {
            let mut old = fresh.clone();
            old.metadata.labels.insert("rack".into(), "lab".into());
            old.metadata.labels.insert("driver".into(), "obsolete".into());
            old.metadata.labels.insert(ABSENT.into(), "true".into());
            store.apply(old).unwrap();
        }
        let (apply, gone, _) = changes(&store, "n1", &found);
        assert!(gone.is_empty());
        assert_eq!(apply.len(), found.len());
        for updated in apply {
            let fresh = found.iter().find(|r| r.key() == updated.key()).unwrap();
            let mut expected = fresh.metadata.labels.clone();
            expected.insert("rack".into(), "lab".into());
            assert_eq!(updated.metadata.labels, expected);
            store.apply(updated).unwrap();
        }
        assert!(changes(&store, "n1", &found).0.is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_shadowed_device_is_said_once() {
        let root = tree("shadowed");
        laptop(&root);
        let found = scan(&root, "n1");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        let mut said = Vec::new();
        let mut notice = |store: &Store| held_lines(&mut said, changes(store, "n1", &found).2);
        for device in &found[..2] {
            let mut hand = device.clone();
            hand.metadata.labels.remove(DISCOVERED);
            store.apply(hand).unwrap();
            let lines = notice(&store);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].contains(&device.key()) && lines[0].contains("hand-written"));
            assert!(notice(&store).is_empty());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// An admin's `kith.dev/namespaces` on this node's Device is not one discovery takes back: a
    /// pass writes the Device without it only if it is written over, and it is not.
    #[test]
    fn an_admins_namespaces_label_is_kept_by_discovery() {
        let root = tree("namespaces");
        laptop(&root);
        let found = scan(&root, "n1");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        let mut labelled = found[0].clone();
        labelled
            .metadata
            .labels
            .insert("kith.dev/namespaces".into(), "ops".into());
        store.apply(labelled.clone()).unwrap();
        let (apply, gone, _) = changes(&store, "n1", &found);
        let lost = apply.iter().any(|r| {
            r.key() == labelled.key() && r.metadata.labels.get("kith.dev/namespaces").map(String::as_str) != Some("ops")
        });
        assert!(!lost, "a pass writes the Device back without the label");
        assert!(gone.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A labelled Device is kept while its hardware is gone: deleted, it would take its label
    /// with it, and found again it would come back without the namespaces it was given.
    #[test]
    fn a_labelled_device_is_kept_while_its_hardware_is_gone() {
        let root = tree("kept");
        laptop(&root);
        let found = scan(&root, "n1");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        for resource in &found {
            store.apply(resource.clone()).unwrap();
        }
        let mut labelled = get(&found, "n1-gpu-card0").clone();
        labelled
            .metadata
            .labels
            .insert("kith.dev/namespaces".into(), "ops".into());
        store.apply(labelled.clone()).unwrap();
        // Its card is gone: it stays, and nothing else of the store is deleted.
        let without: Vec<Resource> = found
            .iter()
            .filter(|r| r.metadata.name != "n1-gpu-card0")
            .cloned()
            .collect();
        let (apply, gone, _) = changes(&store, "n1", &without);
        assert!(gone.is_empty(), "{gone:?}");
        // Marked absent, so no claim resolves to its missing /dev path.
        let marked = apply.iter().find(|r| r.key() == labelled.key()).expect("marked absent");
        assert_eq!(marked.metadata.labels.get(ABSENT).map(String::as_str), Some("true"));
        store.apply(marked.clone()).unwrap();
        assert!(changes(&store, "n1", &without).0.is_empty(), "marked once");
        // Found again, with a driver it did not have: written back with the label it has.
        let mut back = found.clone();
        back.iter_mut()
            .find(|r| r.metadata.name == "n1-gpu-card0")
            .unwrap()
            .metadata
            .labels
            .insert("driver".into(), "radeon".into());
        let (apply, gone, _) = changes(&store, "n1", &back);
        assert!(gone.is_empty());
        let written = apply
            .iter()
            .find(|r| r.key() == labelled.key())
            .expect("found again, it is written");
        assert_eq!(
            written.metadata.labels.get("kith.dev/namespaces").map(String::as_str),
            Some("ops")
        );
        assert!(!written.metadata.labels.contains_key(ABSENT), "there again");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_input_device_carries_an_identity_label() {
        let root = tree("identity");
        laptop(&root);
        put(&root, "class/input/event3/device/phys", "isa0060/serio0/input0\n");
        put(&root, "class/input/event3/device/id/vendor", "0001\n");
        put(&root, "class/input/event3/device/id/product", "0001\n");
        let identity = |root: &Path| {
            let found = scan(root, "n1");
            get(&found, "n1-input-event3").metadata.labels.get("identity").cloned()
        };
        let first = identity(&root).expect("an identity label");
        assert!(
            first.len() == 16 && first.chars().all(|c| c.is_ascii_hexdigit()),
            "{first}"
        );
        // Another device at the same index: another identity, by its phys, or by its uniq alone.
        put(&root, "class/input/event3/device/phys", "usb-0000:00:14.0-2/input0\n");
        let other = identity(&root).unwrap();
        assert_ne!(first, other);
        put(&root, "class/input/event3/device/uniq", "a4:5e:60:00:00:01\n");
        assert_ne!(other, identity(&root).unwrap());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A camera, a sound card or a GPU is a Device of its kernel name too: another one at the same
    /// name (`video0`) is told apart by its serial or its place, so it is deleted (grant and holder
    /// with it) and listed again, not kept with the namespaces an admin gave the first. A Device
    /// stored before it had the label is not deleted for that: nothing says it changed.
    #[test]
    fn a_camera_swapped_behind_its_name_is_another_device_and_an_old_one_is_kept() {
        let root = tree("camera-swap");
        laptop(&root);
        put(&root, "class/video4linux/video0/device/serial", "CAM-A\n");
        let found = scan(&root, "n1");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        for resource in &found {
            store.apply(resource.clone()).unwrap();
        }
        let camera = get(&found, "n1-camera-video0").clone();
        let identity = camera.metadata.labels.get("identity").cloned();
        assert!(identity.is_some(), "{:?}", camera.metadata.labels);
        let mut granted = camera.clone();
        granted
            .metadata
            .labels
            .insert("kith.dev/namespaces".into(), "ops".into());
        store.apply(granted.clone()).unwrap();
        // The same camera: nothing to do, and its grant stays.
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty() && apply.is_empty(), "{gone:?} {apply:?}");
        // Another camera at video0: its grant moves to kith-system alone, in the same listing (not a
        // delete, which a worker may not make of a labelled Device), and the admin's other labels stay.
        put(&root, "class/video4linux/video0/device/serial", "CAM-B\n");
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty(), "{gone:?}");
        let relabelled = apply.iter().find(|r| r.key() == granted.key()).expect("relabelled");
        assert_eq!(
            relabelled
                .metadata
                .labels
                .get(crate::claims::NAMESPACES)
                .map(String::as_str),
            Some("kith-system")
        );
        // The same name, and no identity label on what was stored (made before there was one): kept.
        let mut old = camera.clone();
        old.metadata.labels.remove("identity");
        store.apply(old).unwrap();
        put(&root, "class/video4linux/video0/device/serial", "CAM-C\n");
        let (_, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty(), "{gone:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A camera taken away and another put at its name while it is marked absent is another Device:
    /// the marked one keeps its identity label, so the change is seen and the grant goes with it.
    #[test]
    fn a_camera_swapped_while_absent_is_another_device() {
        let root = tree("absent-swap");
        laptop(&root);
        put(&root, "class/video4linux/video0/device/serial", "CAM-A\n");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        for resource in &scan(&root, "n1") {
            store.apply(resource.clone()).unwrap();
        }
        let mut granted = get(&scan(&root, "n1"), "n1-camera-video0").clone();
        granted
            .metadata
            .labels
            .insert(crate::claims::NAMESPACES.into(), "ops".into());
        store.apply(granted.clone()).unwrap();
        // Taken away: kept, marked absent, with its identity.
        std::fs::remove_dir_all(root.join("class/video4linux/video0")).unwrap();
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty(), "{gone:?}");
        let marked = apply.iter().find(|r| r.key() == granted.key()).expect("marked absent");
        assert!(marked.metadata.labels.contains_key(ABSENT));
        assert_eq!(
            marked.metadata.labels.get("identity"),
            granted.metadata.labels.get("identity")
        );
        store.apply(marked.clone()).unwrap();
        // Another camera at video0 in its place: it is another device, so its grant moves to kith-system.
        put(&root, "class/video4linux/video0/device/serial", "CAM-B\n");
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty(), "{gone:?}");
        let relabelled = apply.iter().find(|r| r.key() == granted.key()).expect("relabelled");
        assert_eq!(
            relabelled
                .metadata
                .labels
                .get(crate::claims::NAMESPACES)
                .map(String::as_str),
            Some("kith-system")
        );
        assert_ne!(
            relabelled.metadata.labels.get("identity"),
            marked.metadata.labels.get("identity")
        );
    }

    /// A USB camera is the same Device whichever bus its controller is numbered on at a boot: its
    /// identity hashes its serial and ids, or its place with the bus numbers taken out.
    #[test]
    fn a_usb_camera_keeps_its_identity_when_its_bus_is_numbered_another_way() {
        let root = tree("usb-bus");
        let identity = |root: &Path| identity_of(&root.join("class/video4linux/video0/device")).0;
        // The camera's interface, on the port `port` of the root hub `bus`, under a controller.
        let plug = |bus: &str, port: &str| {
            let dir = root.join(format!("devices/pci0000:00/0000:00:14.0/{bus}/{port}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("idVendor"), "046d\n").unwrap();
            std::fs::write(dir.join("idProduct"), "0825\n").unwrap();
            let interface = dir.join(format!("{port}:1.0"));
            std::fs::create_dir_all(&interface).unwrap();
            let link = root.join("class/video4linux/video0/device");
            let _ = std::fs::remove_file(&link);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&interface, &link).unwrap();
        };
        plug("usb1", "1-2");
        let on_one = identity(&root);
        plug("usb3", "3-2");
        assert_eq!(identity(&root), on_one, "the same camera on another bus");
        // With a serial, the place is not part of it: the serial tells it wherever it is.
        std::fs::write(root.join("devices/pci0000:00/0000:00:14.0/usb3/3-2/serial"), "CAM-9\n").unwrap();
        let with_serial = identity(&root);
        plug("usb1", "1-2");
        std::fs::write(root.join("devices/pci0000:00/0000:00:14.0/usb1/1-2/serial"), "CAM-9\n").unwrap();
        assert_eq!(identity(&root), with_serial, "the serial tells it, wherever it is");
        std::fs::write(root.join("devices/pci0000:00/0000:00:14.0/usb1/1-2/serial"), "CAM-8\n").unwrap();
        assert_ne!(identity(&root), with_serial);
    }

    /// A labelled GPU whose identity changes stays restricted: it is listed again for kith-system
    /// alone, so no workload of another namespace may claim it until an admin labels it again.
    #[test]
    fn a_labelled_gpu_whose_identity_changes_stays_restricted() {
        let root = tree("gpu-restricted");
        laptop(&root);
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        let found = scan(&root, "n1");
        for resource in &found {
            store.apply(resource.clone()).unwrap();
        }
        let mut granted = get(&found, "n1-gpu-card0").clone();
        granted
            .metadata
            .labels
            .insert(crate::claims::NAMESPACES.into(), "ops".into());
        store.apply(granted.clone()).unwrap();
        // Another card at card0: its model is another, so its identity is.
        put(&root, "class/drm/card0/device/device", "0x7300\n");
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(!gone.contains(&granted.key()), "{gone:?}");
        let listed = apply.iter().find(|r| r.key() == granted.key()).expect("listed again");
        assert_eq!(
            listed
                .metadata
                .labels
                .get(crate::claims::NAMESPACES)
                .map(String::as_str),
            Some("kith-system")
        );
        assert!(!crate::claims::given(listed, "ops"));
        assert!(!crate::claims::given(listed, "default"));
        assert!(crate::claims::given(listed, "kith-system"));
        // Unlabelled, a GPU is every namespace's: that is what a labelled one must not become.
        assert!(listed.metadata.labels.contains_key(crate::claims::NAMESPACES));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `command` as worker `name` makes it: what a control node holds it to (`worker::checked`).
    fn as_worker(store: &Store, name: &str, command: kith_store::Command) -> Result<kith_store::Command, String> {
        let nothing = |_: &str| false;
        let who = crate::worker::Worker {
            name,
            prefix: None,
            held: &nothing,
        };
        crate::worker::checked(store, &who, command)
    }

    /// Worker `n1`, with a GPU and a camera its admin labelled `ops`, then both cards replaced: the
    /// listing discovery writes is what the worker is held to. Returns the store and that listing.
    fn relabelled_by_a_worker() -> (Store, Vec<Resource>, crate::scratch::Scratch) {
        let root = tree("worker-relabel");
        laptop(&root);
        put(&root, "class/video4linux/video0/device/serial", "CAM-A\n");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        let found = scan(&root, "n1");
        for resource in &found {
            store.apply(resource.clone()).unwrap();
        }
        for key in ["n1-gpu-card0", "n1-camera-video0"] {
            let mut live = get(&found, key).clone();
            live.metadata
                .labels
                .insert(crate::claims::NAMESPACES.into(), "ops".into());
            store.apply(live).unwrap();
        }
        put(&root, "class/drm/card0/device/device", "0x7300\n");
        put(&root, "class/video4linux/video0/device/serial", "CAM-B\n");
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty(), "{gone:?}");
        (store, apply, root)
    }

    /// A worker's labelled Devices whose identity changed are listed for kith-system alone, and the
    /// listing passes the worker's own check, resource by resource. The exception is narrow: another
    /// node's Device, another namespace, no identity change, or another admin label moved, are refused.
    #[test]
    fn a_worker_relabel_to_kith_system_passes_its_checks_and_nothing_else() {
        let (store, apply, _root) = relabelled_by_a_worker();
        let relabelled: Vec<&Resource> = apply
            .iter()
            .filter(|r| r.metadata.labels.get(crate::claims::NAMESPACES).map(String::as_str) == Some("kith-system"))
            .collect();
        assert_eq!(relabelled.len(), 2, "{apply:?}");
        // Each one, in an Apply of its own, passes; so does the whole listing.
        for resource in &apply {
            let one = kith_store::Command::Apply {
                resources: vec![resource.clone()],
                at: kith_api::store::now(),
            };
            as_worker(&store, "n1", one).unwrap_or_else(|e| panic!("{}: {e}", resource.key()));
        }
        let whole = kith_store::Command::Apply {
            resources: apply.clone(),
            at: kith_api::store::now(),
        };
        as_worker(&store, "n1", whole).expect("the whole listing passes, as one batch");
        // The exception is narrow. Another namespace:
        let mut other_ns = relabelled[0].clone();
        other_ns
            .metadata
            .labels
            .insert(crate::claims::NAMESPACES.into(), "default".into());
        let apply_of = |r: Resource| kith_store::Command::Apply {
            resources: vec![r],
            at: kith_api::store::now(),
        };
        assert!(as_worker(&store, "n1", apply_of(other_ns)).is_err());
        // Without an identity change (the stored Device, with its grant moved):
        let stored = store.get(&relabelled[0].key()).unwrap().clone();
        let mut same_identity = stored.clone();
        same_identity
            .metadata
            .labels
            .insert(crate::claims::NAMESPACES.into(), "kith-system".into());
        assert!(as_worker(&store, "n1", apply_of(same_identity)).is_err());
        // Another admin label moved along with it:
        let mut more = relabelled[0].clone();
        more.metadata.labels.insert("tier".into(), "gold".into());
        assert!(as_worker(&store, "n1", apply_of(more)).is_err());
        // Another node's Device, with the same change of identity:
        let mut theirs = relabelled[0].clone();
        theirs.metadata.name = "n2-gpu-card0".into();
        theirs.spec["node"] = "n2".into();
        assert!(as_worker(&store, "n1", apply_of(theirs)).is_err());
    }

    /// A labelled camera on a worker whose identity changes is not deleted (a worker's delete of a
    /// labelled Device is refused): its grant is listed as kith-system's, so the next pass has nothing.
    #[test]
    fn a_labelled_camera_swapped_on_a_worker_is_relabelled_not_deleted() {
        let (store, apply, _root) = relabelled_by_a_worker();
        let camera = apply
            .iter()
            .find(|r| r.key() == "Device/n1-camera-video0")
            .expect("listed");
        assert_eq!(
            camera
                .metadata
                .labels
                .get(crate::claims::NAMESPACES)
                .map(String::as_str),
            Some("kith-system")
        );
        let one = kith_store::Command::Apply {
            resources: vec![camera.clone()],
            at: kith_api::store::now(),
        };
        as_worker(&store, "n1", one).expect("the worker's own relabel");
        assert!(as_worker(&store, "n1", kith_store::Command::Delete { key: camera.key() }).is_err());
    }

    /// Two cameras of one model that say one serial and ids are told apart by their places: both carry
    /// the place in their identity, so a swap of the two at a boot changes each one's identity.
    #[test]
    fn two_devices_with_one_serial_and_ids_get_their_places() {
        let root = tree("twin-serial");
        let devices = root.join("devices/pci0000:00/0000:00:14.0");
        for (cam, port) in [("cam-a", "1-2"), ("cam-b", "3-2")] {
            let dir = devices.join(cam);
            put(
                &root,
                &format!("devices/pci0000:00/0000:00:14.0/{cam}/serial"),
                "SAME\n",
            );
            put(
                &root,
                &format!("devices/pci0000:00/0000:00:14.0/{cam}/idVendor"),
                "046d\n",
            );
            put(
                &root,
                &format!("devices/pci0000:00/0000:00:14.0/{cam}/idProduct"),
                "0825\n",
            );
            let interface = dir.join(format!("{port}:1.0"));
            std::fs::create_dir_all(&interface).unwrap();
        }
        let point = |video: &str, cam: &str, port: &str| {
            let link = root.join(format!("class/video4linux/{video}/device"));
            let _ = std::fs::remove_file(&link);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(devices.join(cam).join(format!("{port}:1.0")), &link).unwrap();
        };
        point("video0", "cam-a", "1-2");
        point("video1", "cam-b", "3-2");
        let found = scan(&root, "n1");
        let id0 = get(&found, "n1-camera-video0").metadata.labels["identity"].clone();
        let id1 = get(&found, "n1-camera-video1").metadata.labels["identity"].clone();
        assert_ne!(id0, id1, "one serial is not one device");
        // Swapped at a boot: video0 is now the camera that was video1, and it keeps its own place.
        point("video0", "cam-b", "3-2");
        point("video1", "cam-a", "1-2");
        let swapped = scan(&root, "n1");
        assert_ne!(get(&swapped, "n1-camera-video0").metadata.labels["identity"], id0);
        assert_eq!(get(&swapped, "n1-camera-video0").metadata.labels["identity"], id1);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A worker's request to relabel a Device to kith-system is taken only for one an admin labelled: the
    /// worker may change that label, not add one. Its check is the request's (`worker::checked`), so a
    /// replayed entry is decided as it was (K-43 review).
    #[test]
    fn a_worker_relabels_only_a_device_an_admin_labelled() {
        let device = |labels: &str| {
            let source = format!(
                "apiVersion: kith.dev/v1\nkind: Device\nmetadata:\n  name: n1-camera-video0\n  labels: {{{labels}}}\nspec: {{node: n1, class: camera}}\n"
            );
            Resource::from_source(&source).unwrap().remove(0).unwrap()
        };
        let asks = |live: Resource, new: Resource| {
            let mut store = Store::default();
            store.apply(node("n1", "worker")).unwrap();
            store.apply(live).unwrap();
            let command = kith_store::Command::Apply {
                resources: vec![new],
                at: kith_api::store::now(),
            };
            as_worker(&store, "n1", command).is_ok()
        };
        let swapped = device("identity: new, kith.dev/namespaces: kith-system, kith.dev/discovered: 'true'");
        let labelled = device("identity: old, kith.dev/namespaces: default, kith.dev/discovered: 'true'");
        assert!(asks(labelled, swapped.clone()), "a labelled Device's relabel is taken");
        let unlabelled = device("identity: old, kith.dev/discovered: 'true'");
        assert!(
            !asks(unlabelled, swapped),
            "a worker adds the admin's label where there is none"
        );
    }

    /// A camera with two nodes that main stored under its place, granted to a namespace, is the same device
    /// now: its identity label is rewritten to the plain one, and its grant stays (K-43 review). Nothing is
    /// relabelled to kith-system and nothing is listed as gone.
    #[test]
    fn a_camera_stored_by_main_with_two_nodes_keeps_its_grant() {
        let root = tree("camera-main-form");
        let cam = root.join("devices/pci0000:00/0000:00:14.0/cam-a");
        put(&root, "devices/pci0000:00/0000:00:14.0/cam-a/serial", "SAME\n");
        put(&root, "devices/pci0000:00/0000:00:14.0/cam-a/idVendor", "046d\n");
        put(&root, "devices/pci0000:00/0000:00:14.0/cam-a/idProduct", "0825\n");
        std::fs::create_dir_all(cam.join("1-2:1.0")).unwrap();
        for video in ["video0", "video1"] {
            let link = root.join(format!("class/video4linux/{video}/device"));
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(cam.join("1-2:1.0"), &link).unwrap();
        }
        let (found, kept) = scan_kept(&root, "n1");
        let plain = get(&found, "n1-camera-video0").metadata.labels["identity"].clone();
        let was = kept["n1-camera-video0"].clone();
        assert_ne!(was, plain, "main's identity is not the plain one");
        // The Device as main stored it: its identity with the place, and the namespace an admin gave it.
        let mut live = get(&found, "n1-camera-video0").clone();
        live.metadata.labels.insert("identity".into(), was);
        live.metadata
            .labels
            .insert(crate::claims::NAMESPACES.into(), "default".into());
        let mut store = Store::default();
        store.apply(live).unwrap();
        let (apply, gone, _) = changes_kept(&store, "n1", &scan_kept(&root, "n1").0, &kept);
        assert!(gone.is_empty(), "{gone:?}");
        let camera = apply
            .iter()
            .find(|r| r.key() == "Device/n1-camera-video0")
            .expect("its identity label is rewritten");
        assert_eq!(camera.metadata.labels["identity"], plain);
        assert_eq!(
            camera
                .metadata
                .labels
                .get(crate::claims::NAMESPACES)
                .map(String::as_str),
            Some("default")
        );
        assert!(
            !camera.metadata.labels.contains_key("identity-was"),
            "no label carries it"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A label named `identity-was` is an admin's like any other, for a worker's write at apply too: one that
    /// adds, changes or drops it is refused by `worker::apply` (which runs at apply for a control node's own
    /// writes), so an old build and a new one decide alike (K-43 review).
    #[test]
    fn a_label_named_identity_was_is_an_admins_at_apply() {
        let device = |labels: &str| {
            let source = format!(
                "apiVersion: kith.dev/v1\nkind: Device\nmetadata:\n  name: n1-camera-video0\n  labels: {{{labels}}}\nspec: {{node: n1, class: camera}}\n"
            );
            Resource::from_source(&source).unwrap().remove(0).unwrap()
        };
        let applies = |live: Resource, new: Resource| {
            let mut store = Store::default();
            store.apply(node("n1", "worker")).unwrap();
            store.apply(live).unwrap();
            let nothing = |_: &str| false;
            let who = crate::worker::Worker {
                name: "n1",
                prefix: None,
                held: &nothing,
            };
            let mut new = new;
            crate::worker::apply(&store, &who, &mut new, false).is_ok()
        };
        let plain = device("kith.dev/discovered: 'true'");
        let with = device("identity-was: x, kith.dev/discovered: 'true'");
        assert!(
            !applies(plain.clone(), with.clone()),
            "a worker adds the label: refused"
        );
        assert!(
            !applies(with.clone(), device("identity-was: y, kith.dev/discovered: 'true'")),
            "changes it: refused"
        );
        assert!(!applies(with.clone(), plain), "drops it: refused");
        assert!(applies(with.clone(), with), "a listing that keeps it is taken");
    }

    /// An admin's label named `identity-was` is kept by a listing, and never taken for a scan's identity.
    #[test]
    fn a_listing_keeps_an_admins_label_named_identity_was() {
        let root = tree("admin-identity-was");
        put(&root, "devices/pci0000:00/0000:00:14.0/cam-a/serial", "SAME\n");
        put(&root, "devices/pci0000:00/0000:00:14.0/cam-a/idVendor", "046d\n");
        put(&root, "devices/pci0000:00/0000:00:14.0/cam-a/idProduct", "0825\n");
        let cam = root.join("devices/pci0000:00/0000:00:14.0/cam-a");
        std::fs::create_dir_all(cam.join("1-2:1.0")).unwrap();
        let link = root.join("class/video4linux/video0/device");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(cam.join("1-2:1.0"), &link).unwrap();
        // Live: another identity behind the name (so it is relabelled), namespaces, and an admin's note.
        let mut live = get(&scan(&root, "n1"), "n1-camera-video0").clone();
        live.metadata.labels.insert("identity".into(), "old".into());
        live.metadata
            .labels
            .insert(crate::claims::NAMESPACES.into(), "default".into());
        live.metadata.labels.insert("identity-was".into(), "admin-note".into());
        let mut store = Store::default();
        store.apply(live.clone()).unwrap();
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty(), "{gone:?}");
        let camera = apply
            .iter()
            .find(|r| r.key() == live.key())
            .expect("the relabel is listed");
        assert_eq!(
            camera.metadata.labels.get("identity-was").map(String::as_str),
            Some("admin-note")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The writes of a pass go through `write_pass`: a refused batch or key is said and the rest go on, and a
    /// failure that is the leader's stops the pass (K-43 review: the two loops are tested through it).
    #[tokio::test]
    async fn a_pass_goes_on_past_a_refusal_and_stops_at_a_lost_leader() {
        let label = |command: &kith_store::Command| match command {
            kith_store::Command::Apply { .. } => "apply".to_string(),
            kith_store::Command::Delete { key } => format!("delete {key}"),
            _ => "other".to_string(),
        };
        let sent = std::sync::Mutex::new(Vec::new());
        write_pass(
            vec![vec![], vec![]],
            vec!["Device/a".into(), "Device/b".into()],
            |command| {
                let first = sent.lock().unwrap().is_empty();
                sent.lock().unwrap().push(label(&command));
                async move {
                    match first {
                        true => Err(kith_api::store::Error::Invalid("refused".into())),
                        false => Ok(kith_store::Done::Nothing),
                    }
                }
            },
        )
        .await;
        assert_eq!(
            sent.into_inner().unwrap(),
            ["apply", "apply", "delete Device/a", "delete Device/b"]
        );
        let sent = std::sync::Mutex::new(Vec::new());
        write_pass(vec![vec![], vec![]], vec!["Device/a".into()], |command| {
            sent.lock().unwrap().push(label(&command));
            async { Err::<kith_store::Done, _>(kith_api::store::Error::Io("no leader".into())) }
        })
        .await;
        assert_eq!(sent.into_inner().unwrap(), ["apply"]);
    }

    /// A pass of the writes stops at a failure that is not a refusal (the leader lost), and goes on past
    /// a refusal of one batch or key (K-43 review: a view worker's refusal is a refusal, not a lost leader).
    #[test]
    fn a_refusal_does_not_stop_the_pass_and_a_lost_leader_does() {
        assert!(!stops_the_pass(&kith_api::store::Error::Invalid("refused".into())));
        assert!(stops_the_pass(&kith_api::store::Error::Io("no leader".into())));
    }

    /// The two nodes of one camera (its capture and metadata nodes, one `device` link and one serial) are one
    /// place: a second node does not change the identity of the first, as a twin's would (K-04 review).
    #[test]
    fn two_nodes_of_one_device_are_not_twins() {
        let root = tree("one-camera-two-nodes");
        let cam = root.join("devices/pci0000:00/0000:00:14.0/cam-a");
        put(&root, "devices/pci0000:00/0000:00:14.0/cam-a/serial", "SAME\n");
        put(&root, "devices/pci0000:00/0000:00:14.0/cam-a/idVendor", "046d\n");
        put(&root, "devices/pci0000:00/0000:00:14.0/cam-a/idProduct", "0825\n");
        std::fs::create_dir_all(cam.join("1-2:1.0")).unwrap();
        let point = |video: &str| {
            let link = root.join(format!("class/video4linux/{video}/device"));
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(cam.join("1-2:1.0"), &link).unwrap();
        };
        point("video0");
        let alone = get(&scan(&root, "n1"), "n1-camera-video0").metadata.labels["identity"].clone();
        point("video1");
        let found = scan(&root, "n1");
        assert_eq!(
            get(&found, "n1-camera-video0").metadata.labels["identity"],
            alone,
            "a second node of one device is not a twin"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Two root hubs of one controller (USB 2 and USB 3) each have port 2: a camera on each has another
    /// identity, since the root hub's version is kept in its place. The bus numbers are not.
    #[test]
    fn two_root_hubs_of_one_controller_tell_their_ports_apart() {
        let root = tree("root-hubs");
        let controller = "devices/pci0000:00/0000:00:14.0";
        put(&root, &format!("{controller}/usb1/version"), "2.00\n");
        put(&root, &format!("{controller}/usb2/version"), "3.10\n");
        let plug = |bus: &str, port: &str| {
            let dir = root.join(format!("{controller}/{bus}/{port}"));
            std::fs::create_dir_all(dir.join(format!("{port}:1.0"))).unwrap();
            std::fs::write(dir.join("idVendor"), "046d\n").unwrap();
            std::fs::write(dir.join("idProduct"), "0825\n").unwrap();
            let link = root.join("class/video4linux/video0/device");
            let _ = std::fs::remove_file(&link);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(dir.join(format!("{port}:1.0")), &link).unwrap();
        };
        let identity = |root: &Path| identity_of(&root.join("class/video4linux/video0/device")).0;
        plug("usb1", "2-2");
        let on_two = identity(&root);
        plug("usb2", "2-2");
        assert_ne!(identity(&root), on_two, "port 2 of USB 2 is not port 2 of USB 3");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The kernel gives an event index to the next device plugged in at once: a Device whose
    /// identity changed behind its name is deleted, grant and holder with it, and listed again
    /// at the next pass as new; one whose identity is the same keeps its namespaces.
    #[test]
    fn a_device_taken_by_another_behind_the_same_index_is_deleted_not_kept() {
        let root = tree("taken");
        laptop(&root);
        put(&root, "class/input/event3/device/phys", "usb-0000:00:14.0-2/input0\n");
        let found = scan(&root, "n1");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        for resource in &found {
            store.apply(resource.clone()).unwrap();
        }
        let mut granted = get(&found, "n1-input-event3").clone();
        granted
            .metadata
            .labels
            .insert("kith.dev/namespaces".into(), "ops".into());
        store.apply(granted.clone()).unwrap();
        // The same device: nothing to do, and its grant stays.
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty() && apply.is_empty(), "{gone:?} {apply:?}");
        // A keyboard in the gamepad's place: another device, so the grant is kith-system's alone now,
        // listed in place (a worker may not delete a labelled Device, so it is not deleted).
        put(&root, "class/input/event3/device/name", "Some Keyboard\n");
        put(&root, "class/input/event3/device/phys", "usb-0000:00:14.0-3/input0\n");
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty(), "{gone:?}");
        let relabelled = apply.iter().find(|r| r.key() == granted.key()).expect("relabelled");
        assert_eq!(
            relabelled
                .metadata
                .labels
                .get("kith.dev/namespaces")
                .map(String::as_str),
            Some("kith-system")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_usb_device_is_labelled_with_its_hashed_serial_and_its_port() {
        let root = tree("usb-serial");
        laptop(&root);
        put(&root, "bus/usb/devices/1-2/serial", "ABC123\n");
        let found = scan(&root, "n1");
        let labels = &get(&found, "n1-usb-1-2").metadata.labels;
        let serial = &labels["serial"];
        assert!(
            serial.len() == 16 && serial.chars().all(|c| c.is_ascii_hexdigit()),
            "{serial}"
        );
        assert!(!serial.contains("abc123"));
        assert_eq!(labels["bus"], "1-2");
        // A stick that says no serial has no serial label, and still its port.
        std::fs::remove_file(root.join("bus/usb/devices/1-2/serial")).unwrap();
        let found = scan(&root, "n1");
        let labels = &get(&found, "n1-usb-1-2").metadata.labels;
        assert!(!labels.contains_key("serial"));
        assert_eq!(labels["bus"], "1-2");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_usb_stick_with_another_serial_in_the_same_port_is_taken_away() {
        let root = tree("usb-swap");
        laptop(&root);
        put(&root, "bus/usb/devices/1-2/serial", "ABC123\n");
        let found = scan(&root, "n1");
        let mut store = Store::default();
        store.apply(node("n1", "worker")).unwrap();
        for resource in &found {
            store.apply(resource.clone()).unwrap();
        }
        let mut granted = get(&found, "n1-usb-1-2").clone();
        granted
            .metadata
            .labels
            .insert("kith.dev/namespaces".into(), "ops".into());
        store.apply(granted.clone()).unwrap();
        let (apply, gone, _) = changes(&store, "n1", &scan(&root, "n1"));
        assert!(gone.is_empty() && apply.is_empty(), "{gone:?} {apply:?}");
        // Another stick with the same ids, in the same port: another serial, or none at all. Its
        // labelled grant moves to kith-system alone, listed in place: not deleted, not kept for `ops`.
        let listed_for_system = |(apply, gone, _): (Vec<Resource>, Vec<String>, Vec<Held>)| {
            assert!(gone.is_empty(), "{gone:?}");
            let stick = apply.iter().find(|r| r.key() == granted.key()).expect("relabelled");
            stick.metadata.labels.get("kith.dev/namespaces").cloned()
        };
        put(&root, "bus/usb/devices/1-2/serial", "XYZ999\n");
        assert_eq!(
            listed_for_system(changes(&store, "n1", &scan(&root, "n1"))).as_deref(),
            Some("kith-system")
        );
        std::fs::remove_file(root.join("bus/usb/devices/1-2/serial")).unwrap();
        assert_eq!(
            listed_for_system(changes(&store, "n1", &scan(&root, "n1"))).as_deref(),
            Some("kith-system")
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
