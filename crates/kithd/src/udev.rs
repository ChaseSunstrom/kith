//! The part of udev's database a session needs to recognise its own input devices.
//! Read kernel capabilities only, never events or the host's udev database.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

fn entry(ev: &str, key: &str, rel: &str) -> String {
    // sysfs prints bitmaps highest word first, in 64-bit words on our kernels.
    let word = |s: &str| u64::from_str_radix(s.trim(), 16).unwrap_or_default();
    let mut data = String::from("E:ID_INPUT=1\n");
    let ev = word(ev);
    if ev & 2 == 0 {
        // no EV_KEY
        return data;
    }
    let mut keys = [0; 5];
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
    // EV_REL, REL_X and REL_Y, BTN_LEFT (0x110).
    if ev & 4 != 0 && word(rel) & 3 == 3 && keys[4] & (1 << 16) != 0 {
        data.push_str("E:ID_INPUT_MOUSE=1\n");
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
        entry(&read("ev")?, &read("key")?, &read("rel")?),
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
            entry("3", "fffffffffffffffe", "0"),
            "E:ID_INPUT=1\nE:ID_INPUT_KEY=1\nE:ID_INPUT_KEYBOARD=1\n"
        );
        // A device with a single power key is not a keyboard.
        assert_eq!(entry("3", "100000000000000 0", "0"), "E:ID_INPUT=1\nE:ID_INPUT_KEY=1\n");
    }

    #[test]
    fn udev_entry_for_a_mouse() {
        assert_eq!(entry("7", "10000 0 0 0 0", "103"), "E:ID_INPUT=1\nE:ID_INPUT_MOUSE=1\n");
        assert_eq!(entry("7", "10000 0 0 0 0", "1"), "E:ID_INPUT=1\n");
    }

    #[test]
    fn udev_entry_for_an_other_input_device() {
        assert_eq!(entry("1", "", ""), "E:ID_INPUT=1\n");
        assert_eq!(entry("1", "fffffffe", "3"), "E:ID_INPUT=1\n");
        assert_eq!(entry("3", "bad-data", "0"), "E:ID_INPUT=1\n");
    }
}
