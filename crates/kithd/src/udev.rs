//! The part of udev's database a session needs to recognise its own input devices.
//! Read kernel capabilities only, never events or the host's udev database.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

fn entry(ev: &str, key: &str, rel: &str, abs: &str, props: &str) -> String {
    // sysfs prints bitmaps highest word first, in 64-bit words on our kernels.
    let word = |s: &str| u64::from_str_radix(s.trim(), 16).unwrap_or_default();
    let mut data = String::from("E:ID_INPUT=1\n");
    let ev = word(ev);
    if ev & 2 == 0 {
        // no EV_KEY
        return data;
    }
    // Six words: BTN_TOUCH (0x14a) and the tool buttons (0x140 to 0x14f) are in the sixth.
    let mut keys = [0; 6];
    for (k, bits) in keys.iter_mut().zip(key.split_ascii_whitespace().rev()) {
        *k = word(bits);
    }
    // Keys below BTN_MISC, excluding KEY_RESERVED. A keyboard has KEY_ESC through KEY_S.
    if keys[0] & !1 != 0 || keys[1..4].iter().any(|&w| w != 0) {
        data.push_str("E:ID_INPUT_KEY=1\n");
        if keys[0] & 0xffff_fffe == 0xffff_fffe {
            data.push_str("E:ID_INPUT_KEYBOARD=1\n");
        }
    }
    // An absolute pointer: ABS_X and ABS_Y (the lowest word is printed last).
    let absolute = ev & 8 != 0 && abs.split_ascii_whitespace().next_back().map_or(0, word) & 3 == 3;
    // INPUT_PROP_DIRECT: a screen that is touched where it shows, not a pad that is not.
    let direct = word(props) & 2 != 0;
    let finger = keys[5] & (1 << 5) != 0; // BTN_TOOL_FINGER, 0x145
    let touch = keys[5] & (1 << 10) != 0; // BTN_TOUCH, 0x14a
    let pen = keys[5] & ((1 << 0) | (1 << 11)) != 0; // BTN_TOOL_PEN, 0x140, and BTN_STYLUS, 0x14b
    let left = keys[4] & (1 << 16) != 0; // BTN_LEFT, 0x110
    // One kind of pointer per device, the first of these that holds (libinput takes a device only as
    // the kind it is tagged): a pen or stylus is a tablet; a finger tool on a pad is a touchpad; an
    // absolute pointer with a mouse button that is not direct is a mouse (a VM's tablet); touch, or a
    // direct screen, is a touchscreen. A relative pointer with the left button is a mouse.
    let kind = if absolute && pen {
        "TABLET"
    } else if absolute && !direct && finger {
        "TOUCHPAD"
    } else if absolute && !direct && left {
        "MOUSE"
    } else if absolute && (touch || direct) {
        "TOUCHSCREEN"
    } else if ev & 4 != 0 && word(rel) & 3 == 3 && left {
        "MOUSE"
    } else {
        ""
    };
    if !kind.is_empty() {
        data.push_str(&format!("E:ID_INPUT_{kind}=1\n"));
    }
    data
}

fn device(node: &Path) -> io::Result<Option<(String, String)>> {
    let dev = std::fs::read_to_string(node.join("dev"))?;
    let Some(minor) = dev.trim().strip_prefix("13:").and_then(|s| s.parse::<u32>().ok()) else {
        return Ok(None);
    };
    let caps = node.join("device/capabilities");
    let read = |name: &str| std::fs::read_to_string(caps.join(name));
    Ok(Some((
        format!("data/c13:{minor}"),
        entry(
            &read("ev")?,
            &read("key")?,
            &read("rel")?,
            &read("abs").unwrap_or_default(),
            &std::fs::read_to_string(node.join("device/properties")).unwrap_or_default(),
        ),
    )))
}

pub fn files(sys: &Path, nodes: &[PathBuf]) -> io::Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    for path in nodes {
        let Some(event) = path.to_str().and_then(|s| s.strip_prefix("/dev/input/")) else {
            continue;
        };
        if !event
            .strip_prefix("event")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        match device(&sys.join("class/input").join(event)) {
            Ok(Some((file, data))) => {
                files.insert(file, data);
            }
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {} // unplugged
            Err(e) => return Err(e),
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udev_entry_for_a_keyboard() {
        assert_eq!(
            entry("3", "fffffffffffffffe", "0", "", ""),
            "E:ID_INPUT=1\nE:ID_INPUT_KEY=1\nE:ID_INPUT_KEYBOARD=1\n"
        );
        // A device with a single power key is not a keyboard.
        assert_eq!(
            entry("3", "100000000000000 0", "0", "", ""),
            "E:ID_INPUT=1\nE:ID_INPUT_KEY=1\n"
        );
    }

    #[test]
    fn udev_entry_for_a_mouse() {
        assert_eq!(
            entry("7", "10000 0 0 0 0", "103", "", ""),
            "E:ID_INPUT=1\nE:ID_INPUT_MOUSE=1\n"
        );
        assert_eq!(entry("7", "10000 0 0 0 0", "1", "", ""), "E:ID_INPUT=1\n");
    }

    #[test]
    fn udev_entry_for_an_other_input_device() {
        assert_eq!(entry("1", "", "", "", ""), "E:ID_INPUT=1\n");
        assert_eq!(entry("1", "fffffffe", "3", "", ""), "E:ID_INPUT=1\n");
        assert_eq!(entry("3", "bad-data", "0", "", ""), "E:ID_INPUT=1\n");
    }

    /// A touchpad: absolute X and Y, a finger tool (BTN_TOOL_FINGER, 0x145) and BTN_LEFT, not direct.
    #[test]
    fn udev_entry_for_a_touchpad_is_tagged_as_one() {
        let pad = entry("a", "20 10000 0 0 0 0", "0", "3", "0");
        assert!(pad.contains("E:ID_INPUT_TOUCHPAD=1\n"), "{pad}");
    }

    /// A touchscreen: absolute X and Y, BTN_TOUCH (0x14a), direct (INPUT_PROP_DIRECT).
    #[test]
    fn udev_entry_for_a_touchscreen_is_tagged_as_one() {
        let screen = entry("a", "400 0 0 0 0 0", "0", "3", "2");
        assert!(screen.contains("E:ID_INPUT_TOUCHSCREEN=1\n"), "{screen}");
    }

    /// A pen tablet: absolute X and Y and BTN_TOOL_PEN (0x140).
    #[test]
    fn udev_entry_for_a_tablet_is_tagged_as_one() {
        let pen = entry("a", "1 0 0 0 0 0", "0", "3", "0");
        assert!(pen.contains("E:ID_INPUT_TABLET=1\n"), "{pen}");
    }

    /// A VM's tablet: an absolute pointer with mouse buttons is taken as a mouse.
    #[test]
    fn udev_entry_for_an_absolute_pointer_with_buttons_is_a_mouse() {
        let tablet = entry("a", "10000 0 0 0 0", "0", "3", "0");
        assert!(tablet.contains("E:ID_INPUT_MOUSE=1\n"), "{tablet}");
    }

    /// The pointer kinds an entry carries, by name.
    fn pointer_kinds(entry: &str) -> Vec<&'static str> {
        ["TOUCHPAD", "TOUCHSCREEN", "TABLET", "MOUSE"]
            .into_iter()
            .filter(|kind| entry.contains(&format!("E:ID_INPUT_{kind}=1\n")))
            .collect()
    }

    /// A device is one kind of pointer, though its features may be of two: a pen display (touch and a
    /// pen tool, direct) is a tablet, not a touchscreen as well.
    #[test]
    fn udev_entry_gives_a_pen_display_one_kind() {
        assert_eq!(pointer_kinds(&entry("a", "401 0 0 0 0 0", "0", "3", "2")), ["TABLET"]);
    }

    /// A pad with a finger tool and a pen tool is a tablet only.
    #[test]
    fn udev_entry_gives_a_pad_with_a_pen_one_kind() {
        assert_eq!(pointer_kinds(&entry("a", "21 0 0 0 0 0", "0", "3", "0")), ["TABLET"]);
    }

    /// An absolute pointer with mouse buttons and touch (not direct) is a mouse, and only one.
    #[test]
    fn udev_entry_gives_an_absolute_pointer_with_buttons_and_touch_one_kind() {
        assert_eq!(
            pointer_kinds(&entry("a", "400 10000 0 0 0 0", "0", "3", "0")),
            ["MOUSE"]
        );
    }

    /// An absolute pointer with only touch, not direct, is given a kind: a touchscreen.
    #[test]
    fn udev_entry_gives_an_absolute_touch_pointer_a_kind() {
        assert_eq!(
            pointer_kinds(&entry("a", "400 0 0 0 0 0", "0", "3", "0")),
            ["TOUCHSCREEN"]
        );
    }
}
