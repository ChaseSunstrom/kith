//! A sealed copy of the cluster's CA for its owner (T-1844): `ca.key` with the two local roots beside
//! it, encrypted to a recovery key. It has a format of its own, so that neither copy is taken for the
//! other: a kind and a version, the cluster's id, the node it came from, and then each file as its name,
//! its length and its text ([`Kept`]).

use super::*;
use crate::pki::kept::Kept;

/// How every version of the format begins.
pub(super) const KIND: &str = "kith ca ";
const VERSION: &str = "1";
const BAD: &str = "invalid copy of a CA";

/// The text that is sealed. Made in memory of its whole size at once: one that grew would leave its first
/// bytes behind, unwiped.
#[cfg_attr(not(test), allow(dead_code))]
fn clear(id: &str, node: &str, kept: &Kept) -> Zeroizing<Vec<u8>> {
    let files: usize = kept.files().map(|(name, text)| name.len() + text.len() + 24).sum();
    let size = KIND.len() + VERSION.len() + id.len() + node.len() + 3 + files;
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    let mut put = |text: &str| out.extend_from_slice(text.as_bytes());
    put(&format!("{KIND}{VERSION}\n{id}\n{node}\n"));
    for (name, text) in kept.files() {
        put(&format!("{name} {}\n", text.len()));
        put(text);
    }
    debug_assert!(out.len() <= size, "the text was moved as it grew");
    out
}

/// A copy opened, and found whole: its CA is the cluster's it names, and every key its certificate's.
pub struct Copy {
    pub id: String,
    /// The node it came from.
    pub node: String,
    /// When the CA's certificate ends, in seconds since 1970.
    pub ends: u64,
    pub kept: Kept,
}

impl Copy {
    /// Opens the file `copy` with the private key in the file `key`, if its digest is the `trusted` one.
    pub fn open(copy: &Path, key: &Path, trusted: &str) -> Result<Copy> {
        Copy::read(&opened(copy, key, trusted)?)
    }

    fn read(mut rest: &[u8]) -> Result<Copy> {
        fn line<'a>(rest: &mut &'a [u8]) -> Result<&'a str> {
            let end = rest.iter().position(|b| *b == b'\n').ok_or(BAD)?;
            let line = std::str::from_utf8(&rest[..end]).map_err(|_| BAD)?;
            *rest = &rest[end + 1..];
            Ok(line)
        }
        if rest.starts_with(b"kith store ") {
            return Err("this is a copy of a store, not of a CA: kithd verify-store reads it");
        }
        match line(&mut rest)?.strip_prefix(KIND) {
            Some(VERSION) => {}
            Some(_) => return Err("a copy of a CA in a format this kithd does not know: use a newer one"),
            None => return Err(BAD),
        }
        let (id, node) = (line(&mut rest)?.to_string(), line(&mut rest)?.to_string());
        kith_api::check_name(&node).map_err(|_| BAD)?;
        let mut kept = Kept::default();
        while !rest.is_empty() {
            let (name, length) = line(&mut rest)?.split_once(' ').ok_or(BAD)?;
            let length = length.parse().map_err(|_| BAD)?;
            let (text, after) = rest.split_at_checked(length).ok_or(BAD)?;
            let text = std::str::from_utf8(text).map_err(|_| BAD)?;
            kept.add(name, Zeroizing::new(text.to_string()))?;
            rest = after;
        }
        let (own, ends) = kept.check()?;
        if own != id {
            return Err("the CA in this copy is not that of the cluster it names");
        }
        Ok(Copy { id, node, ends, kept })
    }
}

/// What `kithd verify-ca` says of it: nothing of a key but that it is there.
impl std::fmt::Display for Copy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inside: Vec<&str> = self
            .kept
            .files()
            .map(|(name, _)| name)
            .filter(|name| name.ends_with(".key"))
            .collect();
        let ends = crate::backups::stamp(self.ends);
        write!(
            f,
            "verified the CA of cluster {}\nfrom {}, its certificate ends {}-{}-{}\ninside: {}\n\
             Compare the cluster's id with the one you wrote down when the copy was made.",
            self.id,
            self.node,
            &ends[..4],
            &ends[4..6],
            &ends[6..8],
            inside.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::Ca;

    struct Made {
        dir: Scratch,
        ca: Ca,
        id: String,
        recipient: String,
        clear: Zeroizing<Vec<u8>>,
    }

    fn made() -> Made {
        let dir = Scratch::new().unwrap();
        let ca = Ca::create().unwrap().keep_in(&dir.0.join("pki"));
        ca.lan(&[]).unwrap();
        ca.lan_root_when(true).unwrap();
        let id = crate::pki::fingerprint(&ca.cert).unwrap();
        let recipient = generate(&dir.0.join("recovery")).unwrap();
        let clear = clear(&id, "elm", &ca.kept().unwrap());
        Made {
            dir,
            ca,
            id,
            recipient,
            clear,
        }
    }

    impl Made {
        /// `text` sealed and written to a file: the file, and its digest.
        fn sealed(&self, text: &[u8]) -> (PathBuf, String) {
            let sealed = recipient_key(&self.recipient).unwrap().seal(&mut OsRng, text).unwrap();
            let path = self.dir.0.join("copy");
            fs::write(&path, &sealed).unwrap();
            (path, checksum(&sealed))
        }

        fn refused(&self, text: &[u8]) -> &'static str {
            let (path, digest) = self.sealed(text);
            Copy::open(&path, &self.dir.0.join("recovery"), &digest)
                .err()
                .expect("refused")
        }
    }

    #[test]
    fn a_ca_copy_opens_for_its_recipient_alone_and_says_what_is_inside() {
        let made = made();
        let (path, digest) = made.sealed(&made.clear);
        let key = made.dir.0.join("recovery");
        let sealed = fs::read(&path).unwrap();
        let secret = fs::read_to_string(made.dir.0.join("pki/lan.key")).unwrap();
        let secret = secret.lines().nth(1).unwrap();
        assert!(made.clear.windows(secret.len()).any(|w| w == secret.as_bytes()));
        assert!(!sealed.windows(secret.len()).any(|w| w == secret.as_bytes()));

        let copy = Copy::open(&path, &key, &digest).unwrap();
        assert_eq!((copy.id.as_str(), copy.node.as_str()), (made.id.as_str(), "elm"));
        let said = copy.to_string();
        assert!(
            said.contains(&made.id) && said.contains("inside: ca.key, lan.key, lan-ca.key"),
            "{said}"
        );
        let year = crate::backups::stamp(copy.ends)[..4].to_string();
        assert!(said.contains(&format!("ends {year}-01-01")), "{said}");
        for (name, text) in copy.kept.files().filter(|(name, _)| name.ends_with(".key")) {
            assert!(!said.contains(text.lines().nth(1).unwrap()), "{name} is said");
        }
        // The same CA: what the copy signs, a node of the old one takes.
        let (_, again) = copy.kept.found(&made.dir.0.join("new"), "omega", None).unwrap();
        assert_eq!(crate::pki::fingerprint(&again.cert).unwrap(), made.id);

        let other = made.dir.0.join("other");
        generate(&other).unwrap();
        assert!(Copy::open(&path, &other, &digest).is_err());
        assert!(Copy::open(&path, &key, &checksum(b"another")).is_err());
        for at in [0, 40, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            fs::write(&path, &changed).unwrap();
            assert!(Copy::open(&path, &key, &digest).is_err());
            // Even where the digest is made to fit it.
            assert!(Copy::open(&path, &key, &checksum(&changed)).is_err());
        }
    }

    #[test]
    fn a_ca_copy_that_is_not_whole_or_not_its_clusters_is_refused() {
        let made = made();
        let text = std::str::from_utf8(&made.clear).unwrap();
        let other = Ca::create().unwrap();
        let id = crate::pki::fingerprint(&other.cert).unwrap();
        let kept = made.ca.kept().unwrap();
        assert!(
            made.refused(&clear(&id, "elm", &kept))
                .contains("not that of the cluster")
        );
        // Another cluster's certificate beside this one's key.
        let mut foreign = Kept::default();
        for (name, text) in kept.files() {
            let text = if name == "ca.crt" { other.cert.as_str() } else { text };
            foreign.add(name, Zeroizing::new(text.to_string())).unwrap();
        }
        assert!(
            made.refused(&clear(&id, "elm", &foreign))
                .contains("not its certificate's")
        );
        assert!(
            made.refused(text.replacen("ca 1", "ca 2", 1).as_bytes())
                .contains("newer")
        );
        for wrong in [
            text[..text.len() - 1].to_string(),
            format!("{text}more"),
            format!("{text}ca.key 0\n"),
            text.replacen("\nelm\n", "\nElm/..\n", 1),
            text.replacen("lan.key ", "lan.kex ", 1),
            text.replacen("lan.key ", "lan.key 9", 1),
            text.replacen("lan.key ", "lan.key -", 1),
            String::new(),
        ] {
            made.refused(wrong.as_bytes());
        }
    }

    #[test]
    fn neither_copy_is_taken_for_the_other() {
        let made = made();
        assert!(made.refused(b"kith store 1\nid\nelm\n{}").contains("verify-store"));
        let (path, digest) = made.sealed(&made.clear);
        let key = made.dir.0.join("recovery");
        assert!(inspect(&path, &key, &digest).is_err_and(|why| why.contains("verify-ca")));
        let words = |digest: &str| {
            [
                "kithd",
                "verify-ca",
                path.to_str().unwrap(),
                "--key",
                key.to_str().unwrap(),
                "--sha256",
                digest,
            ]
            .map(String::from)
        };
        let code = |args: &[String]| format!("{:?}", offline(args).expect("one of its commands"));
        assert_eq!(code(&words(&digest)), format!("{:?}", std::process::ExitCode::SUCCESS));
        assert_ne!(code(&words("0")), format!("{:?}", std::process::ExitCode::SUCCESS));
        assert_ne!(
            code(&words(&digest)[..3]),
            format!("{:?}", std::process::ExitCode::SUCCESS)
        );
    }
}
