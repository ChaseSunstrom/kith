//! The static release binary, as shipped (ci/musl.sh): kithd aborts on a panic and never
//! unwinds, so its unwind tables (a seventh of it) are not linked in, by the script kith's
//! are left out with (../kith-cli/no-unwind.ld); and the addresses to set right when it
//! starts are written packed (some 600 kB less: the start files of Rust's own musl read
//! them so).
//!
//! Where the toolchain has its own lld, that links it, and puts the functions kithd runs
//! from its start until it idles next to each other, in the order `kithd.order` lists them
//! (ci/order.py writes it): the kernel keeps in memory the pages around each one a process
//! touches, so the same code scattered over the binary held 7 MB of it resident, and
//! together under 2.
//! Without that lld, GNU ld links it as before, in the order the compiler gave.
use std::path::{Path, PathBuf};

fn main() {
    // Let libtest count opt-in cluster cases as ignored on a normal run.
    println!("cargo::rustc-check-cfg=cfg(kith_e2e)");
    println!("cargo::rerun-if-env-changed=KITH_E2E");
    if std::env::var_os("KITH_E2E").is_some() {
        println!("cargo::rustc-cfg=kith_e2e");
    }
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    write_site(&dir, &out);
    write_ui(&dir, &out);
    features_table();
    println!("cargo::rerun-if-changed=../kith-cli/no-unwind.ld");
    println!("cargo::rerun-if-changed=kithd.order");
    println!("cargo::rerun-if-changed=no-unwind-lld.ld");
    let musl = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "musl");
    // (The profile's name: the build script is not told that the profile aborts.)
    if !musl || !std::env::var("PROFILE").is_ok_and(|profile| profile == "release") {
        return;
    }
    // Written where cargo builds (see kith-cli's build.rs).
    let script = out.join("no-unwind.ld");
    let unwind = include_str!("../kith-cli/no-unwind.ld");
    let arg = |arg: String| println!("cargo::rustc-link-arg-bins={arg}");
    match lld() {
        Some(lld) => {
            // (lld takes no `INSERT` with a discard: it has the script's own form, and the
            // order is in it, a line for each function's section.)
            // (A function the compiler thinks seldom runs is in `.text.unlikely.NAME`. Each
            // line of the file is a name as a pattern: ci/order.py says of what.)
            let hot: String = include_str!("kithd.order")
                .lines()
                .map(|name| format!("    *(.text.{name} .text.unlikely.{name})\n"))
                .collect();
            let (template, place) = (include_str!("no-unwind-lld.ld"), "    /* kithd.order */\n");
            assert!(
                template.contains(place),
                "no-unwind-lld.ld no longer says where the order goes"
            );
            let lld_script = template.replace(place, &hot);
            std::fs::write(&script, lld_script).unwrap();
            arg("-fuse-ld=lld".into());
            arg(format!("-B{}", lld.display()));
            // Where every function ended up, for ci/order.py (the binary itself is stripped),
            // under the names the linker knows them by: the ones the order file must have.
            arg(format!("-Wl,-Map={}", out.join("kithd.map").display()));
            arg("-Wl,--no-demangle".into());
            // Let lld share string suffixes and remove redundant jumps between sections.
            arg("-Wl,-O2".into());
        }
        None => {
            println!("cargo::warning=no lld in this toolchain: kithd is linked in the compiler's order");
            std::fs::write(&script, unwind).unwrap();
        }
    }
    arg(format!("-Wl,-T,{}", script.display()));
    arg("-Wl,--no-eh-frame-hdr".into());
    arg("-Wl,-z,pack-relative-relocs".into());
}

/// Compress the public text assets once. GzEncoder omits the source name and timestamp.
fn write_ui(dir: &Path, out: &Path) {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;
    println!("cargo::rerun-if-changed=ui");
    for file in std::fs::read_dir(dir.join("ui")).unwrap() {
        let path = file.unwrap().path();
        if !matches!(path.extension().and_then(|e| e.to_str()), Some("js" | "html" | "css")) {
            continue;
        }
        let compressed = out.join(format!("{}.gz", path.file_name().unwrap().to_str().unwrap()));
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&std::fs::read(path).unwrap()).unwrap();
        std::fs::write(compressed, encoder.finish().unwrap()).unwrap();
    }
}

/// What the installer's picture (src/install/fb.rs) is drawn with, written to OUT_DIR/site.rs:
/// the colours of docs/site.css's first `:root` block (read here, not copied: a colour the
/// site changes is the one the installer draws), and the glyphs of kithd's font, one per
/// printable ASCII character from the space on, nine rows of five bits each (two of them below the baseline).
fn write_site(dir: &Path, out: &Path) {
    println!("cargo::rerun-if-changed=../../docs/site.css");
    println!("cargo::rerun-if-changed=font/glyphs.txt");
    let css = std::fs::read_to_string(dir.join("../../docs/site.css")).expect("docs/site.css");
    let root = css.find(":root {").expect("docs/site.css has a :root block");
    let block = &css[root..];
    let block = &block[..block.find('}').expect("the :root block closes")];
    let mut code = String::new();
    for line in block.lines() {
        let Some((name, value)) = line.trim().strip_prefix("--").and_then(|rest| rest.split_once(':')) else {
            continue;
        };
        let Some(hex) = value.trim().trim_end_matches(';').strip_prefix('#') else {
            continue;
        };
        if hex.len() != 6 {
            continue;
        }
        let [r, g, b] = [0, 2, 4].map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("a hex colour"));
        let name = name.trim().replace('-', "_").to_uppercase();
        code += &format!("#[allow(dead_code)]\npub const SITE_{name}: [u8; 3] = [{r:#04x}, {g:#04x}, {b:#04x}];\n");
    }
    let font = std::fs::read_to_string(dir.join("font/glyphs.txt")).expect("kithd's font");
    let glyphs: Vec<[u8; 9]> = font
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let rows: Vec<&str> = line.split_whitespace().collect();
            assert!(
                rows.len() == 9 && rows.iter().all(|row| row.len() == 5),
                "a glyph is nine rows of five (seven to the baseline, two below it): {line}"
            );
            let mut glyph = [0u8; 9];
            for (bits, row) in glyph.iter_mut().zip(rows) {
                *bits = u8::from_str_radix(row, 2).expect("a row of 0s and 1s");
            }
            glyph
        })
        .collect();
    assert_eq!(
        glyphs.len(),
        95,
        "the font has a glyph for each printable ASCII character"
    );
    code += "#[allow(dead_code)]\npub const GLYPHS: [[u8; 9]; 95] = [\n";
    for glyph in &glyphs {
        code += &format!("    {glyph:?},\n");
    }
    code += "];\n";
    std::fs::write(out.join("site.rs"), code).expect("OUT_DIR/site.rs");
}

/// os/features' `# conflicts:` lines as `OS_CONFLICTS` (devices.rs and build.sh refuse a pair), and
/// its `# pci:` lines as `OS_FEATURES` (devices.rs matches the PCI bus against it): each
/// feature that has some, by name, with its vendor and device ids as sysfs writes them (or
/// `vendor:*`). A line that is not `vendor:device` in hex (or `vendor:*`), or a `#pci:`/`# PCI:` line not written `# pci:`, stops the
/// build, so a typo is not a card never matched. kithd is only built in this repository, so a
/// missing os/features stops it too (a kithd that matches nothing would say so to nobody).
fn features_table() {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("os_features.rs");
    let dir = Path::new("../../os/features");
    // (A directory: cargo looks at every file in it.)
    println!("cargo::rerun-if-changed=../../os/features");
    let listed = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut files: Vec<PathBuf> = listed
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "config"))
        .collect();
    files.sort();
    let known: Vec<String> = files
        .iter()
        .map(|file| file.file_stem().unwrap().to_string_lossy().into_owned())
        .collect();
    let mut table = String::from("pub const OS_FEATURES: &[(&str, &[(&str, &str)])] = &[\n");
    let mut conflicts = String::from("pub const OS_CONFLICTS: &[(&str, &[&str])] = &[\n");
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let name = file.file_stem().unwrap().to_str().unwrap();
        // A feature's `# conflicts:` names the features it does not go with: each must be a feature.
        // A line that reads as one loosely (`#conflicts:`, `# CONFLICTS :`) but is not written
        // `# conflicts:` stops the build, as a misspelt `# pci:` does, rather than being ignored.
        let mut others: Vec<String> = Vec::new();
        for line in text.lines() {
            let loose: String = line.split_whitespace().collect();
            if !loose.to_ascii_lowercase().starts_with("#conflicts:") {
                continue;
            }
            let rest = line
                .strip_prefix("# conflicts:")
                .unwrap_or_else(|| panic!("{}: '{line}' is not written `# conflicts: feature …`", file.display()));
            for other in rest.split_whitespace() {
                if !known.iter().any(|feature| feature == other) {
                    panic!(
                        "{}: `# conflicts:` names '{other}', which is no feature",
                        file.display()
                    );
                }
                others.push(format!("{other:?}"));
            }
        }
        if !others.is_empty() {
            conflicts.push_str(&format!("    ({name:?}, &[{}]),\n", others.join(", ")));
        }
        let ids: Vec<(String, String)> = text
            .lines()
            .filter(|line| {
                let loose: String = line.split_whitespace().collect();
                // (`#pci:`, `# PCI :`, …; not `# PCIe …`, a comment's word.)
                loose.to_ascii_lowercase().starts_with("#pci:")
            })
            .map(|line| {
                line.strip_prefix("# pci:")
                    .unwrap_or_else(|| panic!("{}: '{line}' is not written `# pci: vendor:device …`", file.display()))
            })
            .flat_map(str::split_whitespace)
            .map(|pair| {
                let hex = |id: &str| id.len() == 4 && id.bytes().all(|b| b.is_ascii_hexdigit());
                match pair.split_once(':') {
                    // (`vendor:*`: any display card of the vendor, devices.rs checks the class.)
                    Some((vendor, device)) if hex(vendor) && (hex(device) || device == "*") => {
                        (vendor.to_ascii_lowercase(), device.to_ascii_lowercase())
                    }
                    _ => panic!(
                        "{}: '{pair}' in a `# pci:` line is not vendor:device in hex (or vendor:*)",
                        file.display()
                    ),
                }
            })
            .collect();
        if ids.is_empty() {
            continue;
        }
        let pairs: Vec<String> = ids
            .iter()
            .map(|(vendor, device)| format!("(\"{vendor}\", \"{device}\")"))
            .collect();
        table.push_str(&format!("    ({name:?}, &[{}]),\n", pairs.join(", ")));
    }
    table.push_str("];\n");
    conflicts.push_str("];\n");
    std::fs::write(&out, table + &conflicts).unwrap();
}

/// The directory of the toolchain's `ld.lld` (the one rustc itself links with where lld is
/// its default), if it has one.
fn lld() -> Option<PathBuf> {
    let rustc = std::env::var("RUSTC").ok()?;
    let sysroot = std::process::Command::new(rustc)
        .args(["--print", "sysroot"])
        .output()
        .ok()?;
    let sysroot = String::from_utf8(sysroot.stdout).ok()?;
    let host = std::env::var("HOST").ok()?;
    let dir = Path::new(sysroot.trim())
        .join("lib/rustlib")
        .join(host)
        .join("bin/gcc-ld");
    dir.join("ld.lld").exists().then_some(dir)
}
