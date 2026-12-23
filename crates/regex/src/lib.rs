//! What the crates.io packages under kithd get when they ask for `regex` (`[patch.crates-io]`
//! in the workspace's Cargo.toml): regex-lite, by the same authors. kith itself has no regex;
//! oci-spec has two (an image's name, a process's CPUs) and libcontainer six (the lines of
//! resctrl's schemata), and the engine and Unicode tables behind those eight were 839 kB of kithd.
//!
//! The difference: `\w`, `\d` and `\s` mean ASCII only, as all eight inputs are by their
//! formats. Matching stays linear in the input, so a name cannot make it hang.
//! Seen from outside: an image's tag with a letter that is not ASCII, which OCI does not
//! allow, was read, and even pulled with a digest behind it. It is no image name now. The same
//! holds for what else is read as one: a Source's `spec.oci` tag and a package's version there.
pub use regex_lite::*;

#[cfg(test)]
mod tests {
    use super::{Regex, RegexBuilder};

    /// The six of libcontainer 0.7 (process/intel_rdt.rs), which nothing else here runs: a
    /// syntax regex-lite does not have would be a panic when a container starts.
    #[test]
    fn libcontainers_patterns_build_and_match() {
        let mb = Regex::new(r"^MB:(?:\s|;)*(?:\w+\s*=\s*\w+)?(?:(?:\s*;+\s*)+\w+\s*=\s*\w+)*(?:\s|;)*$").unwrap();
        assert!(mb.is_match("MB:0=70;1=20"));
        assert!(mb.is_match("MB: ; 0 = 70 ;; 1=20 ;"));
        assert!(!mb.is_match("MB:0=70 1=20"));
        assert!(!mb.is_match("L3:0=70"));
        let l3 = Regex::new(
            r"^(?:L3|L3DATA|L3CODE):(?:\s|;)*(?:\w+\s*=\s*[[:xdigit:]]+)?(?:(?:\s*;+\s*)+\w+\s*=\s*[[:xdigit:]]+)*(?:\s|;)*$",
        )
        .unwrap();
        assert!(l3.is_match("L3CODE:0=ff;1=00f0"));
        assert!(!l3.is_match("L3:0=xyz"));
        let other = Regex::new(
            r"^[A-Za-z0-9]+:(?:\s|;)*(?:\w+\s*=\s*[[:xdigit:]]+)?(?:(?:\s*;+\s*)+\w+\s*=\s*[[:xdigit:]]+)*(?:\s|;)*$",
        )
        .unwrap();
        assert!(other.is_match("L2:0=f"));
        for (pattern, line, want) in [
            (r"(\w+)\s*=\s*(\w+)", "MB:0=70;1 = 20", [("0", "70"), ("1", "20")]),
            (
                r"(\w+)\s*=\s*0*([[:xdigit:]]+)",
                "L3:0=00ff;1=0f0",
                [("0", "ff"), ("1", "f0")],
            ),
            (r"(\w+)\s*=\s*([[:xdigit:]]+)", "L2:0=0f;1=3", [("0", "0f"), ("1", "3")]),
        ] {
            let found: Vec<_> = Regex::new(pattern)
                .unwrap()
                .captures_iter(line)
                .map(|c| (c.get(1).unwrap().as_str(), c.get(2).unwrap().as_str()))
                .collect();
            assert_eq!(found, want, "{pattern}");
        }
    }

    /// oci-spec 0.10's check of `execCPUAffinity`, and the builder it makes an image's name with
    /// (that pattern itself: kith-runtime's image tests).
    #[test]
    fn oci_specs_patterns_build_and_match() {
        let cpus = Regex::new(r"^(\d+(-\d+)?)(,\d+(-\d+)?)*$").unwrap();
        assert!(cpus.is_match("0-3,7,9-10"));
        assert!(!cpus.is_match("0-3,"));
        assert!(!cpus.is_match("0-3\n"));
        assert!(
            RegexBuilder::new(r"^[\w][\w.-]{0,127}$")
                .size_limit(10 * (1 << 21))
                .build()
                .is_ok()
        );
    }

    /// Who asks for regex, by Cargo.lock: the crates whose patterns are read above, at the
    /// versions they were read at (oci-client asks and uses none; protobuf-codegen's one runs
    /// in a build). For another crate or version, a patch release too, read its patterns first:
    /// syntax that regex-lite lacks is a panic at first use, which ends kithd. One that an owner
    /// writes, or that every replica has to judge alike (`Spec::check`, a store's apply), must
    /// not come here: `\w`, `\d` and what is refused differ from the engine of an older node.
    #[test]
    fn only_the_crates_whose_patterns_were_read_ask_for_regex() {
        let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock")).unwrap();
        let mut found = Vec::new();
        for package in lock.split("[[package]]").filter(|p| p.contains("\n \"regex\",")) {
            let line = |key: &str| package.lines().find_map(|l| l.strip_prefix(key)?.strip_suffix('"'));
            found.push(format!(
                "{} {}",
                line("name = \"").unwrap(),
                line("version = \"").unwrap()
            ));
        }
        assert_eq!(
            found,
            [
                "libcontainer 0.7.0",
                "oci-client 0.18.0",
                "oci-spec 0.10.0",
                "protobuf-codegen 3.7.2"
            ]
        );
    }
}
